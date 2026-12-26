# Zero

Zero is a free, open-source Windows app that processes and removes the files and folders you explicitly select. It works locally without an account, subscription, or API key.

**[Preview a fictional folder](https://project-demos.alx21.chatgpt.site/zero/)** · [Demo source](https://github.com/agammann/zero/blob/main/docs/try-it.html)

This example uses sample names only. It cannot read or change your files.

Version 1.0.6 targets Windows 11 x64. It authenticates persistent processing state and stores signing keys in the current Windows user's Credential Manager. Read [upgrade and recovery](#upgrade-and-recovery) before using an older state directory.

[Download Zero 1.0.6 for Windows](#quick-use) · [Read the storage model](STORAGE_AND_KEY_MODEL.md) · [Build from source](#build-and-test)

**Check your build before dropping files.** Released versions 1.0.3 and earlier process drops immediately. Double-click `Zero.exe` first and confirm it says “preview only”. Version 1.0.6 previews up to 32 files or folders, including nested ordinary files, whether you drop them onto the executable or pass bare paths. Closing the dialog does nothing further. Zero does not retain a vault. Volume roots are refused; Zero has no whole-device operation.

**What happens if you just close the preview?** In the [Windows check for version 1.0.4](VERIFIED.md#bare-path-preview-check), Zero lists `Atlas notes.txt` and a nested `Crater list.txt` in a fictional folder. Closing the preview leaves both file hashes unchanged.

For each file, Zero writes an AES-256-GCM encrypted stage on the same volume, authenticates that stage, replaces the selected file's current logical contents with the verified ciphertext, clears its working key, overwrites the file once with random bytes, checks the logical readback, and deletes it. It rejects reparse points, files with other hard links, named data streams, and unsupported file attributes. The whole selection is inspected before the first file is changed, with a limit of 100,000 files.

**Zero is destructive.** A processed file cannot be restored through Zero. If a batch fails, earlier files stay processed. Backups, snapshots, cloud copies, old blocks, and device-reserved storage may still hold data. Read [the storage and key model](STORAGE_AND_KEY_MODEL.md) before using Zero for sensitive files. Zero has no independent security audit or forensic certification; the Windows executable is unsigned.

## Storage context

During inspection, Zero makes read-only Windows queries for each selected file's drive category, file-system name, and whether the file system reports shared-block support. The profile preview shows a summary before any file is processed; the completion dialog summarizes processed files. New optional signed receipts record the observed context for each processed file, and signed remote results include aggregate counts. Ordinary local drops write no persistent assessment by default.

"Fixed" is a Windows drive category; it does not tell Zero whether the underlying media is an HDD, SSD, or virtual device. A file system reporting shared-block support does not prove that a particular file's blocks are shared. A query failure is shown as unknown. These observations do not detect old blocks, snapshots, backups, cloud replicas, or device-reserved storage, and they do not establish physical-media erasure. Zero does not open a physical drive or issue a device sanitization command. The actual selected-file cleanup sequence is the same on all reported storage categories.

## Quick use

*Illustration of the Zero 1.0.4 dialog when opened without files (first sentence only).* See the [bare-path preview check for the Windows package](VERIFIED.md#bare-path-preview-check).

| Zero |
| --- |
| Drag files or folders onto Zero.exe to **preview only**. |
| <kbd>OK</kbd> |

1. Download [Zero-1.0.6-Windows.zip](https://github.com/agammann/zero/releases/download/v1.0.6/Zero-1.0.6-Windows.zip) for Windows 11 x64. This version previews dropped files. **Versions 1.0.3 and earlier process drops immediately.**
2. Open [SHA256SUMS](https://github.com/agammann/zero/releases/download/v1.0.6/SHA256SUMS) and find the line for `Zero-1.0.6-Windows.zip`. In PowerShell, run `Get-FileHash .\Zero-1.0.6-Windows.zip -Algorithm SHA256` from the download folder. Stop if the full hash differs.
3. Extract the entire ZIP into a new folder. Double-click the extracted `Zero.exe` without any files. **Stop if the dialog does not say “preview only”.**
4. For your first preview, drag a folder containing only disposable copies onto the extracted `Zero.exe`. Close the preview and confirm the copies are still there.

The ZIP includes the documentation, `RELEASE.json` with the source commit and executable hash, and `BUILD.json` with the compiler and checks. No installer is needed.

### PowerShell commands

To inspect a selection without changing it, run `./Zero.exe --preview "D:\Disposable\example.txt"` in PowerShell. The preview lists up to 15 file paths, reports how many more it omits and shows the observed storage context. An ellipsis (…) marks the middle of a shortened path. Previewing does not create a vault or perform recovery. Bare paths also preview. Only if you intend permanent removal, run `.\Zero.exe --process "D:\Disposable\example.txt"`. This re-inspects the current selection and processes it without another prompt. Direct processing also removes empty selected folders.

The advanced commands below are run from PowerShell. Put `--quiet` first to suppress result dialogs; failures return exit code 1 and are normally written to `last-error.txt` in the selected state directory, which defaults to `%LOCALAPPDATA%\Zero`.

| Task | Command |
| --- | --- |
| Show usage / version | `.\Zero.exe --help` / `.\Zero.exe --version` |
| Inspect files without changing them | `.\Zero.exe --preview "D:\Disposable"` |
| Run an existing saved selection | `.\Zero.exe --profile DownloadsClean` |
| List saved selections | `.\Zero.exe --profiles` |
| Verify a signed receipt | `.\Zero.exe --verify-receipt "D:\Receipts\receipt.json" "D:\trusted-public-key.hex"` |

Help and version accept valid leading state options without resolving the directory, accessing credentials or changing `last-error.txt`. Opening Zero without a selection does not start recovery or processing. An unknown option is refused before pending recovery. To select a file whose name starts with `--`, supply its full absolute path.

Preview commands use a visible dialog and do not accept `--quiet`. Profile runs keep their selected folders for reuse. If a batch stops, read the error before retrying: earlier files may already be gone, and an interrupted file operation may be completed on a later processing run.

## Saved and scheduled selections

Create a named profile without changing the selected files, then run or schedule it:

```powershell
.\Zero.exe --create-profile DownloadsClean "D:\Drop Folder"
.\Zero.exe --preview-profile DownloadsClean
.\Zero.exe --profile DownloadsClean
.\Zero.exe --schedule DownloadsClean daily 23:30
.\Zero.exe --unschedule DownloadsClean
```

Scheduling uses Windows Task Scheduler under the current user. Stay signed in to that Windows account and keep the computer awake and connected to AC power. These tasks do not start on battery power and stop if the computer switches to battery. Cadences are `daily`, `weekdays`, or `every-N` for 1–30 days, followed by local `HH:MM` time. A profile keeps its selected folders in place so a later scheduled run can process newly added files. Files absent when the task runs are skipped. Task failures can be inspected in `last-error.txt` and Task Scheduler. A scheduled run has no confirmation prompt.

### Choosing a shared state location

`--state-dir` requires version 0.6.2 or newer. Version 0.6.1 does not support it; do not pass this option to that version.

Use the leading `--state-dir` option to choose an absolute directory for profiles, public keys, recovery records, remote enrollment and job history. Current receipt, remote-result, and recovery-record signing keys are held in the current Windows user's Credential Manager. Put `--state-dir` after `--quiet`, if used, and before the command. Use the same location for subsequent commands:

```powershell
.\Zero.exe --state-dir "D:\Zero State" --create-profile DownloadsClean "D:\Drop Folder"
.\Zero.exe --state-dir "D:\Zero State" --preview-profile DownloadsClean
.\Zero.exe --state-dir "D:\Zero State" --schedule DownloadsClean daily 23:30
.\Zero.exe --state-dir "D:\Zero State" --unschedule DownloadsClean
```

Some packaged Windows hosts redirect AppData. A caller and Task Scheduler can then see different directories under the same path and Windows account. Choose a deliberate local state directory outside that redirected location, and keep it outside every selected folder. This option does not copy or migrate existing profiles, keys or job history; a different directory is a separate state store. Continue using the original location for its existing records and trust identity.

New profile and remote-agent tasks retain the chosen state path and its Windows directory identity. They refuse a missing or replaced directory before recovery, key access or processing. This refusal returns exit code 1 without writing `last-error.txt` into an unverified directory; inspect Task Scheduler and the state location before scheduling again. Earlier tasks need to be recreated to gain this check. Task registration stores the executable and arguments separately and checks their exact stored values before enabling the task, then checks again. An unsuccessful check retains a disabled task for inspection; if disabling cannot be confirmed, the error says so. The executable path is limited to 260 UTF-16 units. The executable, quoting, separator, arguments and terminating null must fit Windows' 32,767-unit process command-line limit.

Tasks created with `--state-dir` use names beginning `Zero@` that include the directory identity and distinguish profile tasks from remote agents. Two explicit stores can therefore use the same profile or device name. Commands without this option keep the legacy `Zero-<profile>` and `Zero-Agent-<device>` names. Use the same default or explicit command form when removing a task. If an explicit store is removed or replaced, inspect and remove its old exact task in Task Scheduler; Zero does not fall back to deleting another store's or a legacy task.

The state check does not bind selected files, receipt destinations or the shared queue across different filesystem views. Use paths those contexts can access consistently; preview the selection from the intended execution environment. It does not change the normal same-run file-identity checks or recurring-profile behavior.

Filters are optional when creating a saved profile. This example includes `.log` and `.tmp` files last modified at least 30 days ago, except names starting with `keep`:

```powershell
.\Zero.exe --create-profile OldLogs --include-ext .log,.tmp --older-than-days 30 --exclude-name "keep*" "D:\Drop Folder"
.\Zero.exe --preview-profile OldLogs
.\Zero.exe --profile OldLogs
```

`--include-ext` accepts a comma-separated list and may be repeated; matching is case-insensitive.

`--exclude-name` matches only the file name, ignoring case. You can repeat the option and use up to 128 Unicode characters per pattern. `*` matches any sequence and `?` matches one original Unicode scalar value. For example, `?.log` excludes `İ.log`. Lowercasing `İ` produces two values, `i` and a combining dot. Zero also keeps matches against the lowercase spelling, so `??.log` still excludes that file. Preview saved profiles after upgrading to see which files they skip.

`--older-than-days` uses the file's last-modified time and full 24-hour days. Omit any option to leave that rule off. The preview reads the current selection, shows up to 15 matching paths and counts skipped files, and does not encrypt or delete anything. It can be run again before scheduling. Profiles saved without filters stay unfiltered. Direct drag-and-drop remains literal; filters apply only to saved profiles and are checked again immediately before each file is processed. A scheduled or remote run may see a different matching set from the preview if files have changed.

## Optional signed receipts

Receipts are off by default. To write a signed JSON record for each successfully processed file, pass a directory outside the selected folders:

```powershell
.\Zero.exe --init-signing-key
.\Zero.exe --process --receipts "D:\Zero Receipts" "D:\Disposable\example.txt"
.\Zero.exe --create-profile WithReceipts --receipts "D:\Zero Receipts" "D:\Drop Folder"
.\Zero.exe --export-key "D:\Zero Receipts\trusted-public-key.hex"
.\Zero.exe --verify-receipt "D:\Zero Receipts\zero-REPLACE.json" "D:\Zero Receipts\trusted-public-key.hex"
```

Initialize receipt and remote-result signing explicitly once for each state directory before requesting a receipt, exporting a key, or using remote jobs. The persistent Ed25519 signing seed is held in the current Windows user's Credential Manager and is bound to that state directory's Windows identity. Later runs under the same Windows account, including its scheduled tasks, reuse it. A missing credential stops receipt-backed file processing and agent polling before a selected file changes. The per-file AES key is still cleared after use. Transfer and trust the public key independently of the receipt. New receipts include the observed storage context. A valid signature attests that this app signed the listed actions and observations; it cannot prove physical erasure, historical-copy removal, or that the signing computer was uncompromised.

## Authenticated remote jobs

Zero can use a shared directory as a job queue. This may be a user-managed sync folder or SMB share; Zero provides no hosted relay. The controller signs a request for a device and one pre-enrolled profile. The target's one-minute Windows task verifies the controller signature and local allowlist, applies the target's saved-profile filters, records the exact selected file identities for restart, processes them, and signs a result. A completed job ID is recorded locally so replaying the same request does not process newly added files.

On the controller:

```powershell
.\Zero.exe --init-signing-key
.\Zero.exe --export-key "D:\controller-public.hex"
```

On the target, first create a local profile. Transfer the controller public key to it through a trusted channel, then enroll only the intended profile:

```powershell
.\Zero.exe --create-profile RemoteClean "D:\Drop Folder"
.\Zero.exe --init-signing-key
.\Zero.exe --enroll LaptopA "D:\Shared Zero Queue" "D:\controller-public.hex" RemoteClean
.\Zero.exe --export-key "D:\target-public.hex"
```

Back on the controller, trust the target public key through a separate channel, then queue and verify a job:

```powershell
.\Zero.exe --send "D:\Shared Zero Queue" LaptopA RemoteClean
.\Zero.exe --verify-result "D:\Shared Zero Queue\LaptopA\results\result-JOBID.json" "D:\target-public.hex"
```

Run `--agent` manually to poll once, or `--remove-agent` on the target to remove its scheduled poller and enrollment. The queue must reach the target for delivery. Anyone who can control the queue can delay or delete jobs and results, but cannot authorize a different profile without the enrolled controller signing key. The target profile and its files are controlled by the target Windows user. A signed result reports the app's actions, files missing on retry, files skipped because they no longer match filters, and observed storage context for files completed during that attempt; it is not a physical erasure certificate. See [remote job design](REMOTE_JOBS.md).

## Build and test

> **Before you test** — Some unit tests and the core verification script can read or create persistent signing keys in your Windows Credential Manager. A temporary state directory still uses your account's credential store. Use a disposable Windows account if you want to keep those changes separate.

Clone the repository or extract [Zero-1.0.6-Source.zip](https://github.com/agammann/zero/releases/download/v1.0.6/Zero-1.0.6-Source.zip) from the release. A build outside Git needs the `RELEASE.json` inventory in that archive. The **Code → Download ZIP** option on GitHub omits it.

See [BUILD.md](BUILD.md) for Rust 1.98.1, the Windows C++ prerequisites and release checks. From the project root, run the following commands.

```powershell
.\build-windows.ps1
.\scripts\verify-core.ps1 -Executable .\build\Zero.exe
```

The build checks formatting, all unit tests and Clippy, then writes `build\Zero.exe` and its source/compiler receipt. A failed build keeps the previous successful output. `Cargo.lock` pins dependencies; [third-party notices](THIRD_PARTY_NOTICES.md) include their licenses. The disposable core check uses a new fixture directory and never selects your saved profiles or files. See [verification scope](VERIFIED.md).

`.\package-release.ps1` creates matching versioned Windows and source ZIPs, `Zero.exe` and checksums in a fresh `release-artifacts` directory. Package checking verifies exact source blobs and the delivered executable. The Windows source is MIT licensed; no account or API credential is needed.

## Upgrade and recovery

Extract a new Windows release into a separate directory. Do not delete or replace an existing state directory to upgrade: it contains profiles, recovery records, trust keys and remote job history. Version 1.0.2 authenticates new persistent state and refuses older unsigned records and state-held signing keys. The procedures below cover pending recovery, profile and enrollment recreation, interrupted remote work, and explicit signing-key rotation. Keep receipt public keys available independently for verifying old records.

Existing scheduled tasks point to their original executable. Unschedule them using the original executable and the same default or explicit state option, then schedule again using the new executable after checking its preview. Keep the executable in that stable path. For an agent, use `--remove-agent` with its original state, then enroll the new executable with the same trusted controller key and selected profiles. Keep queue and completed-job records; removing them weakens replay protection.

A failed scheduled job is visible in Task Scheduler's Last Run Result and normally in the selected state's `last-error.txt`. A mismatched bound state refuses access without writing into the replacement directory. Stop the affected exact task in Task Scheduler before investigating. Never redirect an old task at a new empty state store merely to clear an error. Corrupt profiles or recovery records remain available for inspection. Processing commands attempt to finish an interrupted exact file identity; they cannot recover the original plaintext. Read [the recovery sequence](STORAGE_AND_KEY_MODEL.md) before retrying.

Builds with signed recovery records keep their signing key in the current Windows user's Credential Manager, outside the chosen state directory. The same Windows account can verify the record on a later scheduled run. If Credential Manager is unavailable or its key is lost, automatic recovery stops and leaves the record and file for manual review.

These builds also leave an older unsigned `pending-*.json` record untouched and stop automatic recovery. If this happens during an upgrade, stop the affected tasks and inspect the record before any retry. To finish a verified, intentionally selected file, copy only that record to a new state directory writable only by your Windows account, create a profile for an empty disposable folder there with the older Zero executable that wrote the record, and run that empty profile with the same private state directory. The older executable will attempt recovery before processing the empty profile. Confirm that the intended file is gone and the copied record was removed; only then archive the original unsigned record and resume the upgraded task. If the record's source is unfamiliar or the file must be preserved, leave the record and file untouched for manual review. Do not run the older executable against a state directory other users can write.

Saved profiles, remote enrollment, and interrupted remote working snapshots are also authenticated by current builds. Their signatures are bound to the state directory's Windows identity; a saved profile is also bound to its name. Moving or copying these records to another state store requires operator review and re-creation. Older unsigned versions remain intact, but processing stops until an operator reviews them. Before upgrading a scheduled profile, stop its task, inspect the saved paths and filters, archive the old profile file, then recreate the same profile name from the intended selections with the current executable and verify its preview before restarting the task. For remote enrollment, stop the poller, review its queue, controller key, and allowed profiles, archive the old enrollment, then enroll again with the trusted controller public key. An old interrupted remote snapshot may describe partly processed files; keep it and its signed command for manual review. Do not delete or resume it merely to clear the error. If an old enrollment prevents `--remove-agent`, remove its exact task in Task Scheduler after inspection. Use a state directory writable only by the operator account throughout migration.

An older `receipt-signing-key.dpapi` or `receipt-public-key.hex` in a state store blocks `--init-signing-key` when no Credential Manager key exists. Zero does not import an unauthenticated legacy key or silently rotate the signing identity. Stop receipt-backed and remote tasks, keep the old public key in a separately trusted location for verifying historical receipts and results, and archive both old key files in a private operator-only location before an explicit rotation. After reviewing outstanding jobs, remove the archived key files from the active state store, run `--init-signing-key`, and export and pin the new public key independently. Remote targets must be re-enrolled with a controller's new public key; controllers must pin a target's new public key before trusting new results. Do not treat a public key still inside a broadly writable state store as proof of the old signing identity. If the old key must be preserved for future signing, keep the task stopped until a trusted migration procedure is available.

### Scheduler verification: 2026-10-02

A Windows 11 run in a signed-in session on AC power checked version 0.6.2 with fresh local state and disposable files:

- Registered and read back daily, weekday and every-three-day profile schedules, plus the one-minute agent. Executable paths containing spaces and combined profile command lines of 266 and 268 UTF-16 units retained their full arguments.
- Started one profile task through Task Scheduler and verified its signed receipt. The agent then ran on its minute trigger, processed one signed request and produced a result that passed signature verification.
- Two explicit state stores used the same profile name without replacing or removing each other's task. The second store's task was never started. An unrelated sentinel file stayed unchanged, and all test tasks were removed.
- Missing or mismatched bound state, a malformed state identity and a relative state option were refused. The 31 unit tests, formatting, Clippy and an offline release build also passed. The 20-file source archive was extracted and compiled offline.

This verifies one profile execution and one naturally triggered agent request. It does not establish recurrence across days or reboots, operation while signed out or on battery, cross-machine queue delivery, or physical-media erasure.

Zero is available under the [MIT License](LICENSE).
