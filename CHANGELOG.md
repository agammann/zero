# Changelog

## 1.0.7

- Inspect a virtual processing receipt and find the build inventory in the source archive.

## 1.0.6

- Fix name exclusions so `?.log` excludes `İ.log`. Patterns such as `??.log` that matched the lowercase spelling still exclude it.

## 1.0.5

- Reject malformed schedules such as `every-every-3` and `every-+3` before task registration. Use `every-3` for every three days. Review existing tasks in Task Scheduler because upgrading leaves them in place.
- Apply the same filter checks when creating and loading profiles. Name exclusions now accept up to 128 Unicode characters, even when they take more than 128 UTF-8 bytes.
- Show how many files the preview omits beyond 15 paths. Shorten long paths in the middle so both ends remain visible.
- **Versions 1.0.3 and earlier process drops immediately.** Open `Zero.exe` without files and confirm it says “preview only” before dropping anything.

## 1.0.4

- **Released versions 1.0.3 and earlier process drops immediately.** Double-click `Zero.exe` first and check for “preview only” before dropping anything.
- Drops and bare paths now open a selection preview. Closing it does nothing further. Explicit processing is permanent.
- The hosted Windows check verifies the visible preview and unchanged files in both the build and extracted package. It passes the same bare paths as Explorer without simulating a physical drag.

## 1.0.3

- Accept valid leading state options for help and version without resolving or initializing state, accessing signing credentials or changing an existing error log.
- Check informational argument handling with a missing bound directory and retained error and recovery records.
- Document the persistent Credential Manager effects of the full unit and core verification suites.

## 1.0.2

- Sign new pending recovery records with a key in the current Windows user's Credential Manager. Older unsigned records stop automatic recovery and remain for operator review.
- Authenticate saved profiles, remote enrollment, and interrupted remote working snapshots before they can drive file processing. Older unsigned profiles and enrollment remain intact until reviewed and recreated. Interrupted remote work requires individual review.
- Keep new receipt and remote-result signing keys in the current user's Credential Manager. Run `--init-signing-key` once per state directory before issuing receipts or remote signatures. Legacy state-held keys are never imported or rotated automatically; review and archive them privately before an explicit rotation, then re-enroll remote peers with newly trusted public keys.
- Update pinned serde, serde_json, zeroize, sha2, and ed25519-dalek dependencies. Verify previously signed receipts, results, and remote commands with fixed compatibility fixtures.

## 1.0.1

- Read release artifacts through one verified file descriptor, with a 64 MiB bound and checks for path replacement or mutation while reading.
- Exercise ordinary files, linked paths, oversized files, path swaps and concurrent growth in the Windows release-reader test.
- Keep file processing, profiles, signed receipts and remote-job formats compatible with 1.0.0.

## 1.0.0

- Windows selected-file cleanup, profiles, filters, signed receipts and authenticated queue jobs retain the 0.6.2 formats.
- Help, version and empty-selection startup do not attempt pending recovery; unknown options fail before processing.
- Update serde_json to 1.0.151.
- Run scheduler subprocesses without creating console windows; retain their exit status and output when registration or readback fails.
- Matching source and Windows ZIPs, standalone executable, complete file manifests, compiler/build receipts and SHA-256 checksums.
- Staged builds preserve previous successful output; release packaging refuses changed inputs and existing output.
- Newcomer, developer, upgrade and recovery instructions, disposable executable checks and pinned release CI.

## 0.6.2

- Register scheduled executable and arguments as separate XML fields, verify the stored action before enabling it, and verify again after enabling.
- Add an explicit state directory for profiles, signing keys, recovery and remote jobs so callers can choose a location shared with Task Scheduler. Existing state is not migrated.
- Bind new scheduled actions to the chosen directory identity and refuse missing or replaced state before recovery or key access. Tasks in explicit stores have separate identity-qualified names; default task names remain compatible.
- Include the state and scheduler modules in source release archives.

## 0.6.1

- Reject non-ASCII text in hexadecimal keys, signatures, and job IDs with a normal error instead of panicking at a UTF-8 character boundary. File processing and receipt formats are unchanged.
- Package release archives correctly when the packaging script is invoked from another working directory.
- Add direct download and first-run guidance, a command reference, and Windows build prerequisites.

## 0.6.0

- Refuse selected files that contain named Windows data streams before any encryption or overwrite. The app cannot overwrite those streams through its current file handle, so processing them would give a misleading result.
- Add `--preview` for a read-only check of explicitly selected files and folders. It uses the same preflight rules and storage summary as saved-profile previews, without adding a confirmation step to drag-and-drop runs.
- Show failures with an error dialog and identify a processed file if optional receipt creation fails after its removal.
- Clear one-byte plaintext change-detection buffers on exit. The AES-256-GCM, logical readback, key clearing, and selected-file-only sequence remains the same.

## 0.5.0

- Add read-only storage-context assessment for each explicitly selected file. Preview and local completion dialogs report the observed drive category, file system, and shared-block capability.
- Include the storage assessment in new signed receipts and aggregate storage context in new signed remote results. Verification of earlier receipts and results remains supported.
- Keep file and folder scope. Zero does not query physical drive type, issue device sanitization commands, wipe free space, or remove backups and snapshots.

## 0.4.0

- Add optional extension, modified-age, and filename-exclusion filters to saved profiles. Existing profiles remain unfiltered.
- Add a read-only profile preview showing matching files and skip counts before a profile is run or scheduled.
- Apply profile filters to local, scheduled, and authenticated remote jobs, with a second check immediately before each file is processed.
- Keep direct file and folder drops literal and leave volume roots unsupported.

## 0.3.1

- Remove whole-volume selection. The `--volume` command now stops without processing selected files.
- Refuse volume-root folder aliases after resolving their canonical path.
- Keep explicit file and folder selection, saved profiles, scheduling, receipts, and remote profile jobs.

## 0.3.0

- Add recursive folder drops, saved profiles, and Windows Task Scheduler jobs.
- Add an explicit local volume-root command with Windows, executable, and app-state volume protection. It performs file-level cleanup and skips root system entries.
- Add interruption recovery records and file-identity checks before every destructive file operation.
- Add optional Ed25519-signed receipts with a user-scoped DPAPI-protected signing key.
- Add authenticated remote profile jobs through a user-managed shared directory, signed results, local snapshots, and replay protection.
- Add storage, remote-job, and third-party dependency documentation.

The volume path has passed rejection tests for the system volume and ordinary folders. A full run on a separate physical volume has not been verified. Zero does not claim physical-media sanitization, historical-copy removal, or certified erasure.
