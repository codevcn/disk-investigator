# Filesystem Safety & NTFS Verification (v3.0.0)

## 1. Path Normalization & Boundary Refusals
- All candidate paths undergo Win32 canonicalization (`canonicalize_path` resolving Windows 8.3 short aliases and normalized case/slashes).
- Immediate hard blocks (`is_critical_boundary`, `is_protected_system_path`, `is_cloud_sync_path`, `is_network_share`) refuse:
  - Drive roots, `C:\Windows`, `Program Files`, user profile roots (`C:\Users\<Name>`)
  - Network/UNC shares (`\\server\share`) and removable drives
  - Cloud sync folders (OneDrive, Dropbox, Google Drive, iCloud)
  - Alternate Data Streams (`path:stream`) and cloud placeholder attributes (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`, etc.)
  - Hardlinks (`nNumberOfLinks > 1`) on file targets

## 2. NTFS Identity & Stat-Tree Fingerprinting (`sha256-stat-tree-v1`)
- `file_identity.py` captures:
  - Volume serial number (`dwVolumeSerialNumber`), 128-bit `FileIdInfo` (`FILE_ID_128`), and 64-bit integer file creation/write timestamps via `GetFileInformationByHandleEx` / `GetFileInformationByHandle`.
  - Complete ancestor chain check (`has_reparse_point_ancestor`) ensuring no parent folder is a symlink or directory junction.
  - For directories, a bounded streaming `sha256-stat-tree-v1` digest (capping at `250,000` entries and `120.0s`) encoding normalized relative paths, types, 64-bit sizes/timestamps, and reparse attributes. If ANY nested junction or budget ceiling is encountered, `snap.complete` becomes `False` and planning/execution fails closed.

## 3. Windows COM `IFileOperation` & Recycle Bin Verification
- Pure `ctypes` vtable bindings invoke `CLSID_FileOperation` (`IFileOperation`) + custom `IFileOperationProgressSink` COM object.
- **PreDeleteItem Hook**: Re-verifies NTFS `FileIdInfo`, timestamps, reparse chain, and tree fingerprint right before the shell executes deletion, returning `E_ABORT` (`hr=0x80004004`) if any drift occurred.
- **PostDeleteItem Semantics**: Checks `hrDelete` (`S_OK` or `COPYENGINE_S_DONT_PROCESS_CHILDREN` `0x00270008`), verifies recycled destination item via `IShellItem::GetDisplayName(SIGDN_FILESYSPATH)`, and classifies missing-source + null-destination as `ExecutionStatus.UNCERTAIN` (never `SUCCESS`).
- **Pre-Flight BitBucket Check**: Reads `SHQueryRecycleBinW` and BitBucket registry capacity/NukeOnDelete settings on NTFS fixed drives.
