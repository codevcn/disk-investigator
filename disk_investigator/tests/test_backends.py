"""
Unit tests for Dust and Native backends.
"""

import os
import tempfile
import unittest
from disk_investigator.backends import DustBackend, NativeWindowsBackend
from disk_investigator.models import BackendKind, NodeKind


class TestBackends(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_path = self.temp_dir.name

        # Create subdirectories and test files
        self.sub_a = os.path.join(self.base_path, "sub_a")
        self.sub_b = os.path.join(self.base_path, "sub_b")
        os.makedirs(self.sub_a)
        os.makedirs(self.sub_b)

        with open(os.path.join(self.sub_a, "file1.txt"), "wb") as f:
            f.write(b"x" * 1024)  # 1 KB

        with open(os.path.join(self.sub_b, "file2.txt"), "wb") as f:
            f.write(b"y" * 2048)  # 2 KB

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_native_backend(self):
        backend = NativeWindowsBackend()
        self.assertTrue(backend.is_available())
        node = backend.scan(self.base_path, depth=2)
        self.assertEqual(node.kind, NodeKind.DIRECTORY)
        self.assertGreaterEqual(node.logical_bytes, 3072)
        self.assertEqual(len(node.children), 2)

    def test_native_backend_max_entries_sets_children_incomplete(self):
        backend = NativeWindowsBackend()
        # Scan with max_entries=1 on a folder with 2 subdirs
        node = backend.scan(self.base_path, depth=1, max_entries=1)
        self.assertEqual(len(node.children), 1)
        self.assertFalse(node.children_complete)

    def test_native_backend_partial_propagation(self):
        from disk_investigator.models import ScanStatus, SizeSemantics
        backend = NativeWindowsBackend()
        # In a deep hierarchy where child reaches depth limit or partial error
        node = backend.scan(self.base_path, depth=1)
        # depth=1 means sub_a and sub_b were scanned at max_depth=1 with _fast_dir_size
        # which has dir_complete=True and children_complete=False for children
        self.assertFalse(node.children[0].children_complete)

    def test_dust_backend_if_available(self):
        backend = DustBackend()
        if not backend.is_available():
            self.skipTest("Dust CLI not installed")

        node = backend.scan(self.base_path, depth=2)
        self.assertEqual(node.source_backend, BackendKind.DUST)
        self.assertGreater(node.logical_bytes, 0)
        self.assertGreaterEqual(len(node.children), 1)

    def test_native_sparse_allocated_bytes_and_uncapped_parallel_walk(self):
        import subprocess
        from types import SimpleNamespace
        from disk_investigator.backends.native_windows import _fast_dir_stats, get_file_size_pair

        sub_c = os.path.join(self.base_path, "sub_c")
        sub_d = os.path.join(self.base_path, "sub_d")
        os.makedirs(sub_c, exist_ok=True)
        os.makedirs(sub_d, exist_ok=True)
        with open(os.path.join(sub_c, "c.bin"), "wb") as f:
            f.write(b"c" * 4096)
        with open(os.path.join(sub_d, "d.bin"), "wb") as f:
            f.write(b"d" * 4096)

        sparse_file = os.path.join(sub_c, "sparse.bin")
        with open(sparse_file, "wb") as f:
            f.truncate(1024 * 1024)
        p1 = subprocess.run(["fsutil", "sparse", "setflag", sparse_file], capture_output=True)
        p2 = subprocess.run(
            ["fsutil", "sparse", "setrange", sparse_file, "0", str(1024 * 1024)],
            capture_output=True,
        )

        # Default uncapped walk walks all 4 subdirectories cleanly (in parallel)
        log_b, alloc_b, count, complete = _fast_dir_stats(self.base_path)
        self.assertTrue(complete)
        self.assertEqual(count, 5)
        self.assertEqual(log_b, 1024 + 2048 + 4096 + 4096 + 1024 * 1024)
        if p1.returncode == 0 and p2.returncode == 0:
            self.assertLess(alloc_b, log_b)
            self.assertEqual(alloc_b, 1024 + 2048 + 4096 + 4096)

        # NativeWindowsBackend scan populates allocated_bytes accurately
        node = NativeWindowsBackend().scan(self.base_path, depth=1)
        self.assertIsNotNone(node.allocated_bytes)
        if p1.returncode == 0 and p2.returncode == 0:
            self.assertLess(node.allocated_bytes, node.logical_bytes)

        # Explicit max_files limit still returns incomplete=False cleanly
        _, _, trunc_count, trunc_ok = _fast_dir_stats(self.base_path, max_files=2)
        self.assertFalse(trunc_ok)
        self.assertEqual(trunc_count, 2)

        # Cloud recall / offline placeholders must report allocated_bytes=0 without hydration
        cloud_st = SimpleNamespace(st_size=50_000_000, st_mode=0, st_file_attributes=0x00400000)
        c_log, c_alloc = get_file_size_pair(sparse_file, cloud_st)
        self.assertEqual(c_log, 50_000_000)
        self.assertEqual(c_alloc, 0)


if __name__ == "__main__":
    unittest.main()
