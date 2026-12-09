"""
Native Windows scanner backend for disk_investigator.
Provides a resilient, scoped fallback scanner using Python 3.12 os.scandir.
Strictly adheres to safety rules: does not follow junctions or symlinks.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes
import os
import stat
import sys
import threading
from typing import List, Optional, Set, Tuple

from ..models import BackendKind, FileSystemNode, NodeKind, ScanStatus, SizeSemantics
from ..path_policy import (
    canonicalize_path,
    determine_node_kind,
    is_cloud_sync_path,
    is_protected_system_path,
    is_reparse_point,
)
from .base import ScannerBackend

_FILE_ATTRIBUTE_SPARSE_FILE = 0x0200
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_FILE_ATTRIBUTE_COMPRESSED = 0x0800
_FILE_ATTRIBUTE_OFFLINE = 0x1000
_FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
_CLOUD_OR_REPARSE_FILE_ATTRS = (
    _FILE_ATTRIBUTE_REPARSE_POINT
    | _FILE_ATTRIBUTE_OFFLINE
    | _FILE_ATTRIBUTE_RECALL_ON_OPEN
    | _FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)
_ALLOCATED_SPECIAL_ATTRS = _FILE_ATTRIBUTE_SPARSE_FILE | _FILE_ATTRIBUTE_COMPRESSED
_INVALID_FILE_SIZE = 0xFFFFFFFF

_KERNEL32_GCS = None
if sys.platform == "win32":
    try:
        import ctypes.wintypes as _wintypes

        _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _k32.GetCompressedFileSizeW.argtypes = [
            _wintypes.LPCWSTR,
            ctypes.POINTER(_wintypes.DWORD),
        ]
        _k32.GetCompressedFileSizeW.restype = _wintypes.DWORD
        _KERNEL32_GCS = _k32
    except Exception:
        _KERNEL32_GCS = None


def _win32_extended_path(path: str) -> str:
    if len(path) >= 248 and not path.startswith("\\\\?\\") and not path.startswith("\\\\.\\"):
        if path.startswith("\\\\"):
            return "\\\\?\\UNC\\" + path[2:]
        return "\\\\?\\" + path
    return path


def get_file_size_pair(path: str, st: os.stat_result) -> Tuple[int, int]:
    """
    Returns (logical_bytes, allocated_bytes) for an already-stat'd file without hydrating cloud files.
    Uses Win32 GetCompressedFileSizeW on sparse/compressed NTFS files.
    """
    logical = int(getattr(st, "st_size", 0) or 0)
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return logical, 0

    attrs = int(getattr(st, "st_file_attributes", 0) or 0)
    if attrs & (_FILE_ATTRIBUTE_OFFLINE | _FILE_ATTRIBUTE_RECALL_ON_OPEN | _FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS):
        return logical, 0

    if _KERNEL32_GCS is not None and (attrs & _ALLOCATED_SPECIAL_ATTRS):
        import ctypes.wintypes as _wintypes

        high = _wintypes.DWORD(0)
        ctypes.set_last_error(0)
        lo = _KERNEL32_GCS.GetCompressedFileSizeW(_win32_extended_path(path), ctypes.byref(high))
        err = ctypes.get_last_error()
        if not (lo == _INVALID_FILE_SIZE and err != 0):
            return logical, (int(high.value) << 32) | int(lo)

    return logical, logical


def get_path_size_pair(path: str) -> Tuple[int, int]:
    """Returns (logical_bytes, allocated_bytes) for a file path via os.lstat."""
    st = os.lstat(path)
    return get_file_size_pair(path, st)


def _walk_subtree_stats(
    start_dir: str,
    max_files: Optional[int],
    visited_lock: threading.Lock,
    visited_dirs: Set[Tuple[int, int]],
) -> Tuple[int, int, int, bool]:
    total_logical = 0
    total_allocated = 0
    count = 0
    clean = True
    stack = [start_dir]

    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        is_junc = hasattr(entry, "is_junction") and entry.is_junction()
                        if is_junc or entry.is_symlink():
                            continue

                        if entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            log_b, alloc_b = get_file_size_pair(entry.path, st)
                            total_logical += log_b
                            total_allocated += alloc_b
                            count += 1
                            if max_files is not None and count >= max_files:
                                return total_logical, total_allocated, count, False
                        elif entry.is_dir(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            attrs = int(getattr(st, "st_file_attributes", 0) or 0)
                            if attrs & _CLOUD_OR_REPARSE_FILE_ATTRS:
                                continue
                            dev = int(getattr(st, "st_dev", 0) or 0)
                            ino = int(getattr(st, "st_ino", 0) or 0)
                            if dev and ino:
                                key = (dev, ino)
                                with visited_lock:
                                    if key in visited_dirs:
                                        continue
                                    visited_dirs.add(key)
                            stack.append(entry.path)
                    except (OSError, PermissionError):
                        clean = False
                        continue
        except (OSError, PermissionError):
            clean = False
            continue

    return total_logical, total_allocated, count, clean


def _fast_dir_stats(
    dir_path: str,
    max_files: Optional[int] = None,
    max_workers: Optional[int] = None,
) -> Tuple[int, int, int, bool]:
    """
    Rapidly sums logical and Win32 allocated sizes of all files under dir_path without building tree nodes.
    Returns (logical_bytes, allocated_bytes, file_count, completed_cleanly).
    Uncapped by default (max_files=None), skips junctions/symlinks/reparse dirs,
    detects cycles via (st_dev, st_ino), and scans multi-subdirectory trees in parallel.
    """
    visited_lock = threading.Lock()
    visited_dirs: Set[Tuple[int, int]] = set()
    try:
        root_st = os.lstat(dir_path)
        if stat.S_ISLNK(root_st.st_mode) or (
            int(getattr(root_st, "st_file_attributes", 0) or 0) & _FILE_ATTRIBUTE_REPARSE_POINT
        ):
            return 0, 0, 0, True
        if root_st.st_dev and root_st.st_ino:
            visited_dirs.add((int(root_st.st_dev), int(root_st.st_ino)))
    except (OSError, PermissionError):
        return 0, 0, 0, False

    if max_files is not None or max_workers == 1:
        return _walk_subtree_stats(dir_path, max_files, visited_lock, visited_dirs)

    total_logical = 0
    total_allocated = 0
    count = 0
    clean = True
    subdirs: List[str] = []

    try:
        with os.scandir(dir_path) as it:
            for entry in it:
                try:
                    is_junc = hasattr(entry, "is_junction") and entry.is_junction()
                    if is_junc or entry.is_symlink():
                        continue
                    if entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        log_b, alloc_b = get_file_size_pair(entry.path, st)
                        total_logical += log_b
                        total_allocated += alloc_b
                        count += 1
                    elif entry.is_dir(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        attrs = int(getattr(st, "st_file_attributes", 0) or 0)
                        if attrs & _CLOUD_OR_REPARSE_FILE_ATTRS:
                            continue
                        if st.st_dev and st.st_ino:
                            key = (int(st.st_dev), int(st.st_ino))
                            if key in visited_dirs:
                                continue
                            visited_dirs.add(key)
                        subdirs.append(entry.path)
                except (OSError, PermissionError):
                    clean = False
                    continue
    except (OSError, PermissionError):
        return 0, 0, 0, False

    if not subdirs:
        return total_logical, total_allocated, count, clean

    worker_cap = max_workers if (max_workers and max_workers > 1) else min(8, max(2, os.cpu_count() or 4))
    if len(subdirs) >= 2 and worker_cap > 1:
        with ThreadPoolExecutor(max_workers=min(worker_cap, len(subdirs))) as pool:
            futures = [
                pool.submit(_walk_subtree_stats, sd, None, visited_lock, visited_dirs)
                for sd in subdirs
            ]
            for fut in futures:
                s_log, s_alloc, s_cnt, s_clean = fut.result()
                total_logical += s_log
                total_allocated += s_alloc
                count += s_cnt
                if not s_clean:
                    clean = False
    else:
        for sd in subdirs:
            s_log, s_alloc, s_cnt, s_clean = _walk_subtree_stats(sd, None, visited_lock, visited_dirs)
            total_logical += s_log
            total_allocated += s_alloc
            count += s_cnt
            if not s_clean:
                clean = False

    return total_logical, total_allocated, count, clean


def _fast_dir_size(dir_path: str, max_files: Optional[int] = None) -> Tuple[int, int, bool]:
    """
    Rapidly sums logical sizes of all files under dir_path without building tree nodes.
    Returns (total_bytes, file_count, completed_cleanly).
    Skips junctions and symlinks to prevent infinite loops.
    """
    total_logical, _, count, clean = _fast_dir_stats(dir_path, max_files=max_files)
    return total_logical, count, clean


class NativeWindowsBackend(ScannerBackend):
    """Scoped native filesystem scanner with strict Windows reparse point safety."""

    @property
    def name(self) -> BackendKind:
        return BackendKind.NATIVE

    def is_available(self) -> bool:
        return True  # Always available in Python on Windows

    def _scan_dir(
        self,
        path: str,
        current_depth: int,
        max_depth: int,
        only_dir: bool,
        collapse_node_modules: bool,
    ) -> FileSystemNode:
        canon_path = canonicalize_path(path)
        base_name = os.path.basename(canon_path) or canon_path
        kind = determine_node_kind(canon_path)
        is_reparse = is_reparse_point(canon_path)
        is_cloud = is_cloud_sync_path(canon_path)
        is_sys = is_protected_system_path(canon_path)

        mtime = None
        try:
            mtime = os.path.getmtime(canon_path)
        except (OSError, PermissionError):
            pass

        # If it's a junction or symlink, never recurse into it
        if is_reparse or kind in (NodeKind.JUNCTION, NodeKind.SYMLINK):
            return FileSystemNode(
                path=canon_path,
                canonical_path=canon_path,
                name=base_name,
                kind=kind,
                logical_bytes=0,
                allocated_bytes=0,
                reclaimable_bytes=None,
                size_semantics=SizeSemantics.EXACT,
                mtime=mtime,
                source_backend=BackendKind.NATIVE,
                scan_status=ScanStatus.SKIPPED,
                error="Reparse point / junction skipped by safety policy",
                is_reparse_point=True,
                is_cloud_sync=is_cloud,
                is_protected_system=is_sys,
                children_complete=True,
                children=[],
            )

        # Handle collapsed directory (e.g. node_modules)
        if collapse_node_modules and base_name.lower() == "node_modules":
            sz, alloc_sz, _, complete = _fast_dir_stats(canon_path)
            return FileSystemNode(
                path=canon_path,
                canonical_path=canon_path,
                name=base_name,
                kind=NodeKind.DIRECTORY,
                logical_bytes=sz,
                allocated_bytes=alloc_sz,
                reclaimable_bytes=None,
                size_semantics=SizeSemantics.ALLOCATED if complete else SizeSemantics.ESTIMATED,
                mtime=mtime,
                source_backend=BackendKind.NATIVE,
                scan_status=ScanStatus.COMPLETE if complete else ScanStatus.PARTIAL,
                is_reparse_point=is_reparse,
                is_cloud_sync=is_cloud,
                is_protected_system=is_sys,
                children_complete=False,
                children=[],
            )

        children: List[FileSystemNode] = []
        total_logical_bytes = 0
        total_allocated_bytes = 0
        scan_status = ScanStatus.COMPLETE
        scan_error = None
        children_complete = True
        depth_limit_dir_entries: List[Tuple[os.DirEntry, str, bool, bool]] = []

        try:
            with os.scandir(canon_path) as it:
                entries = list(it)

            for entry in entries:
                try:
                    entry_path = entry.path
                    canon_entry = canonicalize_path(entry_path)
                    child_is_cloud = is_cloud_sync_path(canon_entry)
                    child_is_sys = is_protected_system_path(canon_entry)
                    entry_is_junc = hasattr(entry, "is_junction") and entry.is_junction()
                    entry_is_sym = entry.is_symlink()

                    if entry_is_junc or entry_is_sym:
                        if not only_dir or entry.is_dir(follow_symlinks=False):
                            child_node = FileSystemNode(
                                path=canon_entry,
                                canonical_path=canon_entry,
                                name=entry.name,
                                kind=NodeKind.JUNCTION if entry_is_junc else NodeKind.SYMLINK,
                                logical_bytes=0,
                                allocated_bytes=0,
                                size_semantics=SizeSemantics.EXACT,
                                source_backend=BackendKind.NATIVE,
                                scan_status=ScanStatus.SKIPPED,
                                error="Reparse point / junction skipped",
                                is_reparse_point=True,
                                is_cloud_sync=child_is_cloud,
                                is_protected_system=child_is_sys,
                                children_complete=True,
                                children=[],
                            )
                            children.append(child_node)
                        continue

                    if entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        file_sz, alloc_sz = get_file_size_pair(entry_path, st)
                        total_logical_bytes += file_sz
                        total_allocated_bytes += alloc_sz
                        if not only_dir:
                            child_node = FileSystemNode(
                                path=canon_entry,
                                canonical_path=canon_entry,
                                name=entry.name,
                                kind=NodeKind.FILE,
                                logical_bytes=file_sz,
                                allocated_bytes=alloc_sz,
                                size_semantics=SizeSemantics.ALLOCATED,
                                mtime=st.st_mtime,
                                source_backend=BackendKind.NATIVE,
                                scan_status=ScanStatus.COMPLETE,
                                is_cloud_sync=child_is_cloud,
                                is_protected_system=child_is_sys,
                                children_complete=True,
                                children=[],
                            )
                            children.append(child_node)

                    elif entry.is_dir(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        attrs = int(getattr(st, "st_file_attributes", 0) or 0)
                        if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                            child_node = FileSystemNode(
                                path=canon_entry,
                                canonical_path=canon_entry,
                                name=entry.name,
                                kind=NodeKind.JUNCTION,
                                logical_bytes=0,
                                allocated_bytes=0,
                                size_semantics=SizeSemantics.EXACT,
                                source_backend=BackendKind.NATIVE,
                                scan_status=ScanStatus.SKIPPED,
                                error="Reparse point / junction skipped",
                                is_reparse_point=True,
                                is_cloud_sync=child_is_cloud,
                                is_protected_system=child_is_sys,
                                children_complete=True,
                                children=[],
                            )
                            children.append(child_node)
                            continue

                        if current_depth < max_depth:
                            child_node = self._scan_dir(
                                entry_path,
                                current_depth + 1,
                                max_depth,
                                only_dir,
                                collapse_node_modules,
                            )
                            total_logical_bytes += child_node.logical_bytes
                            if child_node.allocated_bytes is not None:
                                total_allocated_bytes += child_node.allocated_bytes
                            children.append(child_node)
                        else:
                            depth_limit_dir_entries.append(
                                (entry, canon_entry, child_is_cloud, child_is_sys)
                            )

                except (OSError, PermissionError) as e:
                    # Inaccessible child item does not abort sibling processing
                    children.append(
                        FileSystemNode(
                            path=canonicalize_path(entry.path),
                            canonical_path=canonicalize_path(entry.path),
                            name=entry.name,
                            kind=NodeKind.OTHER,
                            logical_bytes=0,
                            allocated_bytes=None,
                            source_backend=BackendKind.NATIVE,
                            scan_status=ScanStatus.INACCESSIBLE,
                            error=str(e),
                            children_complete=False,
                            children=[],
                        )
                    )

            if depth_limit_dir_entries:
                if len(depth_limit_dir_entries) >= 2:
                    worker_cap = min(8, max(2, os.cpu_count() or 4), len(depth_limit_dir_entries))
                    with ThreadPoolExecutor(max_workers=worker_cap) as pool:
                        futures = [
                            (
                                entry,
                                canon_entry,
                                child_is_cloud,
                                child_is_sys,
                                pool.submit(_fast_dir_stats, entry.path, None, 1),
                            )
                            for entry, canon_entry, child_is_cloud, child_is_sys in depth_limit_dir_entries
                        ]
                        stats_results = [
                            (entry, canon_entry, child_is_cloud, child_is_sys, fut.result())
                            for entry, canon_entry, child_is_cloud, child_is_sys, fut in futures
                        ]
                else:
                    stats_results = [
                        (
                            entry,
                            canon_entry,
                            child_is_cloud,
                            child_is_sys,
                            _fast_dir_stats(entry.path),
                        )
                        for entry, canon_entry, child_is_cloud, child_is_sys in depth_limit_dir_entries
                    ]

                for entry, canon_entry, child_is_cloud, child_is_sys, (dir_sz, alloc_sz, _, dir_complete) in stats_results:
                    total_logical_bytes += dir_sz
                    total_allocated_bytes += alloc_sz
                    children.append(
                        FileSystemNode(
                            path=canon_entry,
                            canonical_path=canon_entry,
                            name=entry.name,
                            kind=NodeKind.DIRECTORY,
                            logical_bytes=dir_sz,
                            allocated_bytes=alloc_sz,
                            size_semantics=SizeSemantics.ALLOCATED if dir_complete else SizeSemantics.ESTIMATED,
                            source_backend=BackendKind.NATIVE,
                            scan_status=ScanStatus.COMPLETE if dir_complete else ScanStatus.PARTIAL,
                            is_cloud_sync=child_is_cloud,
                            is_protected_system=child_is_sys,
                            children_complete=False,
                            children=[],
                        )
                    )

        except (PermissionError, OSError) as e:
            scan_status = ScanStatus.INACCESSIBLE
            scan_error = str(e)
            children_complete = False

        # Sort children largest first
        children.sort(key=lambda x: x.logical_bytes, reverse=True)

        # Propagate child partial/inaccessible issues up to parent
        if any(c.scan_status in (ScanStatus.PARTIAL, ScanStatus.INACCESSIBLE) for c in children):
            if scan_status == ScanStatus.COMPLETE:
                scan_status = ScanStatus.PARTIAL
            parent_size_semantics = SizeSemantics.ESTIMATED
        else:
            parent_size_semantics = SizeSemantics.ALLOCATED

        return FileSystemNode(
            path=canon_path,
            canonical_path=canon_path,
            name=base_name,
            kind=NodeKind.DIRECTORY,
            logical_bytes=total_logical_bytes,
            allocated_bytes=total_allocated_bytes,
            reclaimable_bytes=None,
            size_semantics=parent_size_semantics,
            mtime=mtime,
            source_backend=BackendKind.NATIVE,
            scan_status=scan_status,
            error=scan_error,
            is_reparse_point=is_reparse,
            is_cloud_sync=is_cloud,
            is_protected_system=is_sys,
            children_complete=children_complete,
            children=children,
        )

    def scan(
        self,
        path: str,
        depth: int = 1,
        max_entries: Optional[int] = None,
        only_dir: bool = False,
        min_size_bytes: Optional[int] = None,
        collapse_node_modules: bool = True,
    ) -> FileSystemNode:
        canon_path = canonicalize_path(path)
        if not os.path.exists(canon_path):
            return FileSystemNode(
                path=canon_path,
                canonical_path=canon_path,
                name=os.path.basename(canon_path) or canon_path,
                kind=NodeKind.OTHER,
                logical_bytes=0,
                source_backend=BackendKind.NATIVE,
                scan_status=ScanStatus.INACCESSIBLE,
                error="Path does not exist",
            )

        if os.path.isfile(canon_path):
            sz, alloc_sz = get_path_size_pair(canon_path)
            return FileSystemNode(
                path=canon_path,
                canonical_path=canon_path,
                name=os.path.basename(canon_path),
                kind=NodeKind.FILE,
                logical_bytes=sz,
                allocated_bytes=alloc_sz,
                size_semantics=SizeSemantics.ALLOCATED,
                mtime=os.path.getmtime(canon_path),
                source_backend=BackendKind.NATIVE,
                scan_status=ScanStatus.COMPLETE,
            )

        root = self._scan_dir(
            canon_path,
            current_depth=1,
            max_depth=max(1, depth),
            only_dir=only_dir,
            collapse_node_modules=collapse_node_modules,
        )

        if min_size_bytes and min_size_bytes > 0:
            root.children = [c for c in root.children if c.logical_bytes >= min_size_bytes]

        if max_entries and max_entries > 0:
            if len(root.children) > max_entries:
                root.children_complete = False
            root.children = root.children[:max_entries]

        return root
