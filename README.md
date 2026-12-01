# Sentinel

A local file integrity monitor for macOS. Sentinel records a trusted SHA-256
snapshot of the folders you choose, tells you when files are created, modified,
deleted or renamed, and explains each change in plain language.

> [!WARNING]
> **Sentinel is not antivirus software and does not replace it.** It detects that
> files changed. It cannot tell whether a change is malicious, and it never
> blocks, removes or quarantines anything.

Everything stays on your Mac. Sentinel makes no network connections and never
modifies, deletes or runs the files it monitors.

## Screenshots

Taken from the running app using throwaway demo folders.

![Overview page showing files that differ from the trusted baseline](docs/screenshots/overview.png)

![Activity page with a modified configuration file and its explanation](docs/screenshots/activity.png)

| Monitored Folders | Security Reports |
| --- | --- |
| ![Monitored Folders page](docs/screenshots/folders.png) | ![Security Reports page](docs/screenshots/reports.png) |

## Features

- **Folder monitoring** with High, Medium or Low importance, pause and resume.
- **Trusted baselines**: path, size, SHA-256, modification time and type of every
  file. A baseline is only replaced after you confirm it.
- **Real-time detection** with Watchdog, plus manual integrity scans and a scan at
  startup to catch changes made while Sentinel was closed.
- **Event types**: created, modified, deleted, renamed, restored (matches the
  baseline again) and check failed (could not be verified).
- **Transparent priority**: every label states the rule that produced it. There are
  no numeric threat scores.
- **Explanations**: what happened, why it matters and what to investigate.
- **History** with search and filters by date, event type, priority and folder.
- **Reports** in CSV and JSON.
- **Careful file handling**: symbolic links are not followed, unreadable files are
  reported as unverified, large files are hashed in the background.

## How it works

1. **Add a folder.** Sentinel checks that it is readable and within the size limits
   (20,000 files and 10 GB by default, adjustable in Settings).
2. **Create a baseline** while you trust the folder's contents. Every file is
   hashed and stored as the reference.
3. **Monitor.** When macOS reports activity, Sentinel waits for it to settle, reads
   the affected files again and compares them with what it last saw.
4. **Review.** Each real difference becomes one event, stored with its priority and
   explanation. The same change is not recorded twice, even after a restart.
5. **Accept changes** you expected by rebuilding the baseline.

### SHA-256 integrity checking

A hash function turns the contents of a file into a short fixed-length
"fingerprint". SHA-256 produces 64 hexadecimal characters:

```
"abc"  ->  ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

The same contents always give the same fingerprint. Changing even one character
gives a completely different one, and it is not practical to craft a different
file with the same SHA-256. So if a file's current hash differs from the hash in
the baseline, its contents have changed, even when its name, size and
modification date look identical. A hash cannot show *what* changed, *who*
changed it or *why*, and the file cannot be recovered from it. Sentinel stores
hashes, never file contents.

### Detecting changes is not detecting malware

| File integrity monitoring (Sentinel) | Malware detection (antivirus) |
| --- | --- |
| "This file is different from the reference." | "This file looks or behaves like known harmful software." |
| Compares your files with your own snapshot. | Uses signatures, behaviour analysis and threat intelligence. |
| Flags harmless updates and harmful tampering alike. | Tries to separate harmful from harmless. |
| Says nothing about files that were already bad at snapshot time. | Can recognise a bad file that has never changed. |

Software updates, saving a document and syncing all change files. Treat an event
as a prompt to ask "did I expect this?", not as evidence of an attack.

### Priority rules

An event's priority is the **higher** of the folder's importance and the level for
the file type:

| File type | Level |
| --- | --- |
| Programs (by extension, program header, app bundle or execute permission) | High |
| Sign-in, shell, startup and credential files (`.zshrc`, `.env`, `.ssh/`, `LaunchAgents/`, keys) | High |
| Scripts, other configuration files, symbolic links | Medium |
| Documents, media and everything else | Low |

A file restored to its baseline content is always Low. A rename is rated using
whichever of the two names is more sensitive. Each event is also labelled
*Integrity change detected*, *Potentially noteworthy change* or *Integrity check
incomplete*. No label means "confirmed malicious".

The rules are in [`app/risk.py`](app/risk.py).

## Installation (macOS)

Requires Python 3.11 or newer with a PySide6 build available for it. Sentinel has
been tested with Python 3.13 on Apple Silicon. With Homebrew:

```bash
brew install python@3.13
```

Then download Sentinel and set it up:

```bash
git clone https://github.com/Eashan-Parekh/sentinel.git
```

```bash
cd sentinel
```

```bash
python3.13 -m venv .venv
```

```bash
.venv/bin/pip install -r requirements.txt
```

## Launching

```bash
.venv/bin/python main.py
```

Monitoring runs only while Sentinel is open. macOS may ask you to allow access to
folders such as Desktop or Documents; when launched from a terminal, the prompt
names the terminal app.

Data is stored in `~/Library/Application Support/Sentinel/sentinel.db`. To use
another location (for example while developing):

```bash
SENTINEL_DATA_DIR="$PWD/data" .venv/bin/python main.py
```

Do not monitor the folder that contains the database; Sentinel refuses it.

## Running tests

```bash
.venv/bin/pip install -r requirements-dev.txt
```

```bash
.venv/bin/python -m pytest
```

Tests use temporary directories only and need no internet access. Interface tests
run off-screen. The live monitoring tests rely on real filesystem notifications,
so they take a few seconds.

## Example workflow

1. Create a practice folder:
   ```bash
   mkdir -p ~/sentinel-demo && echo "debug = false" > ~/sentinel-demo/app.conf
   ```
2. Launch Sentinel, open **Monitored Folders**, choose **Add folder…**, pick
   `sentinel-demo`, and confirm **Create baseline**.
3. Change something:
   ```bash
   echo "debug = true" > ~/sentinel-demo/app.conf && echo 'echo hi' > ~/sentinel-demo/run.sh
   ```
4. Within a few seconds **Activity** shows a *Modified* and a *Created* event.
   Select one to read the explanation, priority reason, full path and hashes.
5. Open **Security Reports** and export CSV or JSON. Save it outside the monitored
   folder.
6. If the changes were intended, select the folder, choose **Rebuild baseline…**
   and confirm.

## Report format

**JSON** has four top-level keys:

| Key | Contents |
| --- | --- |
| `report` | `format`, `format_version` (1), generation time, filters used, disclaimer |
| `summary` | Event totals by priority and event type |
| `folders` | Path, importance, baseline details, current differences, last check |
| `events` | Time, type, file name, relative and previous path, priority and reason, explanations, hashes, sizes, source |

**CSV** is a single table with a `record_type` column: one `folder` row per folder
(baseline information) and one `event` row per change. Columns that do not apply
are empty. Values beginning with `=`, `+`, `-`, `@`, tab or carriage return get a
leading apostrophe so spreadsheets do not run file names as formulas; use JSON if
you need exact names.

All timestamps are UTC. Reports contain file paths and hashes, so review them
before sharing.

## Technical architecture

```
main.py                 start-up, single-instance lock, clean shutdown
app/                    core logic, no GUI imports
  integrity.py          safe walking and SHA-256 hashing
  scanner.py            baselines, scans and the shared change detection
  monitoring.py         Watchdog handler and debouncing queue
  engine.py             single background worker, tasks and health checks
  folders.py            which folders may be monitored
  risk.py               priority rules
  explanations.py       plain-language text
  database.py           SQLite schema and queries
  reports.py            CSV and JSON export
  models.py, config.py  data types and settings
ui/                     PySide6 pages, components and style
tests/                  pytest suite
```

```
Watchdog thread --paths--> ChangeQueue --settled batch--+
                                                        v
Interface --tasks--> Engine worker --> scanner --> SQLite
    ^                      |
    +----- Qt signals -----+
```

- **One worker thread** performs all hashing and change recording, so a scan can
  never race a live check. The interface thread stays responsive.
- **Notifications are hints.** Sentinel decides what happened by reading the files,
  so duplicate or mislabelled notifications do not create wrong events.
- **State and events are saved in one transaction.** `baseline_files` holds the
  trusted reference; `file_state` holds what was last seen. An event is recorded
  only when a new observation differs from `file_state`.
- **Contained reads.** Files are opened one path component at a time with
  `O_NOFOLLOW`, so a link cannot redirect a read outside the monitored folder.

Database tables: `folders`, `snapshots`, `baseline_files`, `file_state`, `events`,
`scans`, `settings`.

## Technologies

Python, [PySide6](https://doc.qt.io/qtforpython-6/) (Qt),
[Watchdog](https://github.com/gorakhargosh/watchdog), SQLite, `hashlib` and
pytest.

## Limitations

**Security**

- Not antivirus. No malware analysis, blocking or remediation.
- A baseline only shows change since it was made. If files were already tampered
  with, they are trusted.
- The database is not tamper-proof. Software running as your user could alter it
  or stop Sentinel.
- Sentinel cannot tell which person or program made a change.

**What is not detected**

- Changes to permissions, ownership, extended attributes or timestamps alone.
- Creation or removal of empty folders.
- Anything matching an ignore pattern (temporary and partial-download files by
  default), including everything inside a folder whose name matches.
- Intermediate states: a file changed and changed back between two checks.
- Changes while Sentinel is closed are found by the next scan, with the time of
  detection rather than the time of the change.

**How changes are reported**

- Renames are inferred from identical content (and file ID). A file renamed *and*
  edited between checks, moved over an existing file, or one of several identical
  files with new IDs is reported as separate events. A copy followed by deleting
  the original can be reported as a rename.
- Rapid successive changes are merged. A file that never stops changing is
  reported as unverified.
- If a folder is missing or unreadable, Sentinel says it cannot check it; it does
  not report the contents as deleted.
- A subfolder that loses read permission may only be noticed at the next scan.
- Cloud-only (not downloaded) files are not downloaded and show as unverified.
- Symbolic links are tracked by their target path; the target is not read.

**Practical**

- File count and size limits apply when adding a folder and creating a baseline.
- Ignore-pattern changes apply to a folder after its baseline is rebuilt.
- Runs from source: no signed `.app`, menu bar mode, login item or notifications.
- Developed and tested on macOS on Apple Silicon only.

## Future improvements

- Signed and notarised `.app` bundle with an optional menu bar mode.
- macOS notifications for High-priority events.
- Scheduled periodic scans.
- Permission and ownership change detection.
- Marking events as reviewed, and accepting individual files into the baseline.
- A signed or externally stored baseline to make database tampering evident.
- Per-folder ignore rules and history retention settings.
- Continuous integration and testing on more Python and macOS versions.

## License

[MIT](LICENSE)
