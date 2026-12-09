# Technical Debt & Deferred Verification Register (v3.0.0 Pre-release)

## Deferred Post-Release Verification Register (Mandatory GA Blockers)

All items below (`PV01–PV05`) remain **mandatory blockers for any General Availability (`GA`) release** and cannot be waived by pre-release review acceptance:

| ID | Deferred Requirement | GA Blocker | Current Host Coverage |
|---|---|---|---|
| `PV01` | Native Windows verification of live OS-disabled Recycle Bin (`NukeOnDelete=1` / Explorer policy) | **Yes** | Unit-tested fail-closed eligibility (`RECYCLE_BIN_DISABLED`, `RECYCLE_BIN_POLICY_DISABLED`); public preview disables destructive recycle (`RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION`). |
| `PV02` | Native Windows verification of Recycle Bin quota exhaustion & eviction safety under live `SHQueryRecycleBinW` stress | **Yes** | Unit-tested multi-item pending byte threshold (`RECYCLE_BIN_EVICTION_RISK`); live VM toggle deferred. |
| `PV03` | Packaged executable verification on a clean, Python-free Windows 11 VM (`Level B`) | **Yes** | Host-isolated external-CWD + Python-stripped-`PATH` verification (`Level A`) passes locally across all 3 compiled EXEs. |
| `PV04` | Native isolated Windows Registry `HKCU\Environment\Path` add/remove/restore verification without `DISK_INVESTIGATOR_SKIP_PATH_UPDATE` | **Yes** | Winreg logic & rollback tested via `winreg` mocks and `DISK_INVESTIGATOR_SKIP_PATH_UPDATE=1` host guard. |
| `PV05` | Full regression suite verification after re-enabling destructive COM recycle execution for future `v3.0.1+` GA release | **Yes** | Native COM `IFileOperation` recycle/restore & `PreDeleteItem` pass on disposable fixtures (`recycle_backend=WindowsIFileOperationBackend()`). |

## Resolved Backlog Items
- **`UNINSTALL-FINAL-06` (`test_real_windows_junction_escape_is_rejected`)**: Resolved fixture missing parent `cache/` directory; now creates a real Windows NTFS junction and passes with zero skips (`0` unauthorized skips across full suite).

## Operational Constraints
- **Non-Admin Environment Scope**: Disk Investigator operates under standard non-admin user privileges (`is_admin=False`); system-owned protected directories remain strictly excluded by design.
