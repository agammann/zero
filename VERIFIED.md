# Zero verification

The v1 checks cover Windows 11 x64 selected-file cleanup and its supported local scheduling environment. They use new disposable files, separate explicit state directories and uniquely identified temporary tasks. Existing user files, profiles and tasks are outside the selected fixtures. The full suite can read or create Zero signing keys in the current Windows account's Credential Manager. Use a disposable account for those checks.


## Bare-path preview check

The Windows job runs the core checks against both the build and the extracted Windows package. The preview check launches each executable with a bare file path and then a bare folder path, as supplied by an Explorer drop. It checks the visible native dialog, listed paths, count and preview-only message, closes the dialog and verifies normal exit, unchanged directories and file hashes. The child uses the disposable fixture for local app data. This exercises argument handling without performing an Explorer drag or invoking the Shell drop target.

## November 17, 2026 informational command checks

Version 1.0.2 refused help and version after a leading `--state-dir` and replaced an existing quiet-mode error log. Version 1.0.3 separates state-option syntax from state resolution. Informational commands return before initializing state, checking a bound directory or accessing signing credentials. The added parser regression uses a missing fixture directory. The executable core journey also checks retained error and recovery records and rejected trailing arguments.

Local checks used Rust and Cargo 1.98.1 with the Windows GNU target and Node 24.19.0. Formatting and all five release-artifact reader tests passed. Windows Application Control blocked Cargo's generated `quote` and `serde_json` build helpers with error 4551, so the local compilation and selected unit suite did not complete. The full build, credential-backed tests, destructive core journey and paired-package checks remain required on the existing disposable Windows CI runner. No local processing, credential initialization, queue or scheduled-task operation was run for this change.

The repeatable build checks formatting, unit tests, Clippy, executable version and exact source inputs. `scripts/verify-core.ps1` checks the actual executable with disposable selections, sibling preservation, signed receipt verification and tampering, saved-profile filters and duplicate protection, corrupt-profile preservation, informational commands and the disabled whole-volume command. `BUILD.json` and the paired package manifests tie these checks to the delivered source and executable.

Local release acceptance additionally checks the visible usage/preview dialogs, unchanged previewed bytes, actual Task Scheduler registration and readback, one manually started profile task, a naturally triggered minute agent with a signed request/result, replay prevention, bound-state refusals and removal of the exact test tasks. Package acceptance extracts fresh source and Windows editions and builds the source edition again. Release CI produces another executable with its own digest; the public Windows package is checked separately after download.

These checks verify current logical file operations. They do not establish physical-media erasure, historical-copy removal, cross-machine queue delivery, recurrence across days or reboots, operation while signed out or on battery, or independent forensic certification. The default tasks require a signed-in, awake, AC-powered Windows session. See [storage and recovery](STORAGE_AND_KEY_MODEL.md) and [remote job trust](REMOTE_JOBS.md).

The October 8 acceptance uses 32 unit tests, twelve executable core checks and visible usage/preview inspection. A separate twelve-registration test covers repeated calendar changes. A 64 MiB disposable profile task is stopped while Task Scheduler reports Running, then retried; the selected file had already completed when termination was observed, no pending record remained, and its unrelated sibling stayed unchanged. This checks task termination and retry, rather than a mid-file recovery. The unit suite separately checks recovery after a recorded interruption and refusal of a replaced file identity. The source ZIP is built with Windows PowerShell 5.1, and changed or extra delivery files are refused before extraction.
