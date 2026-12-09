# Standard Operator & Agent Workflow (v3.0.0)

1. **Preflight Environment Check (Optional)**
   - Run `disk-investigator doctor` to verify NTFS volumes, Recycle Bin readiness, and available scanners.
2. **Discover Capabilities**
   - Run `disk-investigator discover-capabilities` to identify installed browsers, IDEs, runtimes, toolchains, and AI agents.
3. **Investigate Storage (Read-Only)**
   - Prefer `disk-investigator --compact investigate --summary` first (~90% smaller JSON: `by_domain`, `by_action`, and top 15 largest findings across 21 declarative rules, Windows OS bloat, gaming launchers, and legacy detectors). Use `--domain <name>` and/or `--top N` for focused follow-ups, or omit `--summary` for full `evidence[]` forensics.
   - Present the breakdown clearly by `domain`, `recommended_action`, and byte counts (including `allocated_bytes` when reported). Highlight `BLOCK` and `REVIEW_ONLY` (`INVESTIGATION_ONLY`) items explicitly without suggesting deletion.
4. **Generate Cleanup Plan v3**
   - Run `disk-investigator cleanup-plan` to create an HMAC-signed, time-bounded `plan_<id>` containing only verified cleanable caches.
   - Show the user every candidate `item_id`, exact canonical path, byte count, `action_type`, and process guard.
5. **Mandatory Dry-Run Verification**
   - Ask which `item_id` numbers the user wants to clean, then run (without `--apply`):
     `disk-investigator execute-plan <plan_id> --items <ids>`
6. **Human-Gated Execution (`--apply`)**
   - Once the user explicitly instructs execution of those items, run:
     `disk-investigator execute-plan <plan_id> --items <ids> --apply`
   - Inform the user that the native **Disk Investigator - Cleanup Authorization** dialog will appear on their desktop and wait for them to review and click Confirm directly.
7. **Post-Execution Report**
   - Report the exact JSON output (`status`, `reason_code`, `recycle_bin`, `measured_reclaimed_bytes`, `skipped_items`, and any `UNCERTAIN` notice). Never run external verification deletes or re-apply automatically after `UNCERTAIN`.
