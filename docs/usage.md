# Using TDRT

Every command takes `--case <directory>` (or the `TDRT_CASE` environment variable). A case is one
investigation: a folder holding the database and everything derived from the source.

```
<case>/
  case.sqlite     sources, filesystem entries, scan candidates, recordings, checkpoints, audit log
  recovered/      recordings as found on the medium (deleted, orphaned, carved), never modified
  decrypted/      locally decrypted copies
  repaired/       salvaged or reconstructed video (derived; originals are kept)
  telemetry/      per-clip CSV / JSON, tracks.gpx, map.html
  thumbs/         preview thumbnails
  export/         exported trees with manifests
  reports/        provenance.json / .csv, summary.json, report.html, timeline.csv / .json
  keys/           keystore.json: decryption keys. SECRET. Never share or commit.
  logs/           tdrt.log (tokens and keys are masked)
```

Recordings still listed by the filesystem are read in place from the image and are not copied
into the case unless a later step needs a file (or you pass `recover --include-active`).

## Commands

### `tdrt devices [--all] [--json]`
Lists attached storage devices and their partitions without reading their contents. Removable
devices only, unless `--all`.

### `tdrt image <source> <dest.dd|.raw|.img>`
Byte-for-byte image of a device or volume, including unallocated space.

- SHA-256 is computed during acquisition and stored in `<dest>.tdrt.json`.
- A second pass re-reads the source and compares it with the image (`--no-verify` to skip).
- Unreadable sectors are zero-filled in the image and listed with their offsets.
- `--resume` continues an interrupted acquisition; `--overwrite` replaces an existing image.
- Refuses to write the image onto the device being imaged.
- With `--case`, the image is registered as the case source with its acquisition hash.

Whole-disk sources need administrator / root rights. For formal work, attach the device through a
hardware write blocker.

### `tdrt inspect [source] [--hash] [--list deleted|hidden|all] [--json]`
Partition table (MBR, GPT, or a bare volume), then for each exFAT volume: boot region (main and
backup, with checksums), geometry, allocation bitmap, and every active and deleted directory entry
reachable from the root, including the contents of deleted directories. `--hash` records a SHA-256
for an image that was not created by `tdrt image`.

### `tdrt scan [source] [--start N --end N] [--unallocated-only] [--no-deep] [--workers N] [--restart]`
Signature scan that does not depend on the filesystem. It records *candidates*, not conclusions.

- `--start` / `--end` scan a selected region (`0x1000`, `10M`, `2G` are accepted).
- `--unallocated-only` scans only space the bitmap marks free, plus anything outside analysed volumes.
  It is faster but skips file slack (the unused tail of each file's last cluster), where older data
  survives on Tesla drives. Use a full scan when that matters.
- `--no-deep` skips the search for headless H.264 runs.
- The scan checkpoints as it goes. Interrupt it and run it again to continue; `--restart` starts over.

### `tdrt recover [source] [--index-only] [--include-active]`
Merges three kinds of evidence, strongest first: active entries, deleted or orphaned entry sets,
and signature hits with no entry. Each recording gets its byte ranges, how they were derived, and
which ranges are known to be overwritten. Recovered copies go to `<case>/recovered/`.

### `tdrt decrypt [--sign-in] [--keys-only] [--offline] [--import-keys FILE] [--vin VIN] [--token-file FILE] [--id N]`
See "Encrypted recordings" in the README. Reports three things separately: whether a key is
available, whether decryption succeeded, and whether the decrypted video passes validation.

- `--sign-in` opens Tesla's sign-in page in its own browser window (Chrome, Edge or Chromium, with
  a temporary profile that is deleted afterwards). Sign in with the account that owns the vehicle;
  the tool then reads the access token that page holds, and nothing else. Close the window to
  abandon it. `TDRT_BROWSER` selects a browser.
- Other token sources, in order: `TDRT_TESLA_TOKEN`, `--token-file`, a hidden prompt. A token may be
  pasted with or without its `Bearer ` prefix. An expired token is reported as such before
  anything is sent. Tokens last about eight hours.
- `--keys-only` fetches and stores keys without decrypting. Stored keys do not expire.
- `--offline` never contacts Tesla and uses stored or imported keys only.
- `--import-keys` reads a `{file_id: key}` JSON file (hex or base64 keys).
- `--vin` is only needed when a container's own VIN field is damaged.
- Decryption is refused up front if the case drive lacks the space for the output. Use `--id` to
  decrypt selected recordings.

To copy a token by hand instead: sign in at <https://dashcam.tesla.com>, open the browser developer
tools (Network tab), drop one encrypted clip on the page, select the `/api/1/decrypt/batch` request
and copy the value after `Authorization: Bearer`.

### `tdrt validate` / `tdrt repair [--decode] [--thumbs] [--redo]`
`validate` checks MP4 structure and that sampled frames are well-formed video; `--decode` also
decodes every clip with FFmpeg; `--thumbs` extracts a preview per clip. Byte-identical recordings
are linked as duplicates. `repair` validates, then salvages damaged recordings into
`<case>/repaired/`:

| Situation | Operation | Timing of the result |
|---|---|---|
| Index (`moov`) survives, file head overwritten | Rebuild the fixed 48-byte file head | Original index |
| Part of the video overwritten, or index lost | Copy every surviving run of well-formed video bit-exact, each from its first keyframe, using the recording's own parameter sets (from its index or first keyframe); remux | Frame rate from the recording's own index if it survives, else from intact recordings of the same picture size; frames evenly spaced, gaps closed up |
| Fragment with no parameter sets of its own | As above, with parameter sets borrowed from an intact recording, recorded as borrowed | As above |
| Video with no complete keyframe | Nothing is produced; the reason is recorded | n/a |

### `tdrt metadata [--redo]`
Extracts Tesla's SEI telemetry from every viewable clip: per-clip CSV and JSON, a combined
`tracks.gpx` and `map.html`. GPX points carry a time only when an absolute start is known.
Tesla documents telemetry for firmware 2025.44.25 or later on HW3 and above, and notes it may be
absent while parked; a clip without telemetry is reported as such. Headless video fragments are
read too (in frame order, with no times), which is where telemetry from long-deleted plain clips
can survive.

### `tdrt timeline [--from WHEN] [--to WHEN] [--camera NAME] [--all]`
Builds the time index and writes `timeline.csv` / `timeline.json`. With a period, lists the
recordings that overlap it and counts the candidates whose time is unresolved (they might fall
inside it; `--all` lists them). Times are vehicle local time: `2026-11-03`, `"2026-11-03 10:05"`
or `2026-11-03_10-05-30`.

Each timestamp keeps its identity: file name (clip start), event folder (event time), filesystem
created / modified / accessed, encrypted container key block, MP4 creation time, MP4 duration.
The index reports disagreements between them, gaps between consecutive clips and cameras missing
from a time slot.

### `tdrt export [dest] [--layout tesla|chrono|flat] [--from --to] [--link] [--all-encrypted] [--grid]`

```
TeslaCam/                 intact recordings whose folder, start time and camera are known
TeslaCam/EncryptedClips/  original encrypted containers as found
Partial/                  damaged recordings as found (overwritten ranges zero-filled)
Repaired/                 salvaged or reconstructed video
MultiCam/                 synchronised multi-camera mosaics (--grid; re-encoded, derived)
Unresolved/               folder, start time or camera not established; descriptive names only
manifest.csv / .json      every file with recording id, origin, class, source offset and SHA-256
```

In-car playback of an exported tree is not tested by this tool.

### `tdrt report [--out DIR] [--show-vin]` / `tdrt audit [--rehash-image] [--no-report]`
`report` writes the provenance record of every recording and an HTML summary; VINs are masked
unless `--show-vin`. `audit` also re-verifies every stored file against its recorded hash,
optionally re-hashes the source image, and checks that no key material or token appears in the
database, logs or reports. Exit status 4 means the audit found a problem.

### `tdrt run [source] [--only STEP] [--skip STEP] ...`
Runs `inspect, scan, recover, decrypt, validate, repair, metadata, timeline, export, report` in
order, or the steps chosen with `--only` / `--skip` (both repeatable).

- Scan: `--unallocated-only`, `--no-deep`, `--workers N` (also used by decryption).
- Decryption: `--sign-in`, `--token-file FILE` or `TDRT_TESLA_TOKEN`, `--keys-only`, `--offline`,
  `--import-keys FILE`, `--vin VIN`. `run` never asks for a token at a hidden prompt; without one
  it uses stored or imported keys and reports the rest as not requested.
- Validation: `--decode`, `--thumbs`.
- Timeline and export: `--from`, `--to`, `--layout`, `--export-dest DIR`, `--grid`.
- Reports: `--show-vin`. The run ends with the audit, and exits with status 4 if it found a problem.
- `--json` prints every step's result as JSON instead of progress.

### `tdrt gui`
Opens the graphical interface on the case given with `--case` (or lets you choose one):

```bash
tdrt --case cases/A123 gui
```

| Tab | Use |
|---|---|
| Devices & imaging | "Refresh devices" lists removable devices (tick the box to include fixed disks). Select one and "Create forensic image", or "Use selected as source" to work on a device directly, which is not recommended |
| Recover | Tick the steps to run and press "Run selected steps". Options: unallocated-only scan, deep scan, decode test, thumbnails, parallel workers. The decryption box takes a token ("Sign in to Tesla" fills it in), a VIN if a header's own is unreadable, or a key file to import. The log below shows each step |
| Recordings | One row per recording, coloured by class. Filter by period (vehicle local time), camera and class. Selecting a row shows its full provenance; "Play" opens the best playable file, "Make preview" extracts a thumbnail, "Show telemetry" jumps to the telemetry tab |
| Timeline | One lane per camera for the recordings that pass the filter. Dashed bars have an estimated start; a red outline means timestamp sources disagree. Click a bar to select the recording |
| Telemetry & map | Track and speed / steering / accelerator / brake traces for the selected recording, or every GPS track in the case. "Open map in browser" shows the street map |
| Export & report | Choose a layout and destination and "Export"; "Write reports + audit" produces the provenance reports and the audit result |

The token is held in memory only and is cleared from the box when a run completes. Closing the
window while a job is running asks first; imaging and scanning resume where they stopped.

## Long runs: time, disk space, sleep

Read this before starting a whole drive. The figures are from one 115 GiB drive on an NVMe disk;
see [genuine-media-review.md](genuine-media-review.md).

**Where the time goes.** Imaging and its verification pass are limited by the USB device (about
150 MB/s each). The raw scan took 14 minutes with 8 workers. Filesystem analysis and recovery took
about a minute together. Decrypting everything, 113.5 GB of output, took about three and a half
minutes of running time. Validation is quick when it only checks structure; with `--thumbs` or
`--decode` it starts FFmpeg once per clip, one clip at a time, so its duration is the number of
clips multiplied by the cost of one FFmpeg run.

**Keep the environment on a local disk.** Starting FFmpeg from a virtual environment on a network
share (a WSL path opened from Windows is one) took about two seconds in one measurement, against
0.02 s from a local disk. On a few thousand clips that is the whole difference between a few
minutes and well over an hour. `TDRT_FFMPEG` can point at a local FFmpeg if the environment has
to stay where it is.

**Progress.** A progress bar, rate and time remaining are shown for imaging and the raw scan only.
The other steps print a count now and then (every 25 recordings when decrypting, every 100 when
validating or extracting telemetry, every 200 when exporting). A step that has printed nothing for
a while is still working. In the window, the status line keeps the last scan figure on display
during later steps: read the log, not the status line.

**Parallelism.** `--workers` (the "Parallel workers" box) applies to the raw scan and to
decryption. Validation, repair, telemetry extraction, export and the audit process one recording
at a time.

**Sleep.** TDRT does not stop the computer from sleeping. A sleeping computer pauses the job, which
carries on when it wakes, so a step can look as though it ran all night when it needed minutes.
Turn sleep off for the run (on Windows: Settings, System, Power; or
`powercfg /change standby-timeout-ac 0`), and leave a laptop on mains power with the lid open.

**Cancelling and resuming.** Imaging and the raw scan can be cancelled at any moment and resume
where they stopped. Other steps finish before a cancel takes effect. Decryption skips recordings
it has already decrypted. Validation saves its results when it finishes, so interrupting it loses
them (thumbnails already written are reused). `recover` rewrites its recovered copies on every run.

**Disk space.** On top of the image itself:

| What | Size | Where |
|---|---|---|
| Deleted and unlisted recordings as found | whatever survives of them | `<case>/recovered/` |
| Decrypted copies | about the size of the encrypted recordings | `<case>/decrypted/` |
| Export | a second copy of everything exported, unless `--link` | `<case>/export/` or the destination |

Two to three times the size of the drive is a safe allowance. Decryption refuses to start without
room for its output. The export does not check; use `--link` (hard links, same disk only) or a time
window (`--from` / `--to`) to keep it small.

## Troubleshooting

| Symptom | Cause and remedy |
|---|---|
| `Tesla rejected the token (HTTP 401)` | The token has expired (they last about eight hours), or it is not a token for Tesla's dashcam service. Sign in again with `--sign-in`. A token pasted with its `Bearer ` prefix is accepted |
| Keys "not requested" | No token was supplied and no stored key matches. Run `tdrt decrypt --sign-in`, signed in as the vehicle's owner. Keys live only in `<case>/keys/keystore.json`, so a new or recreated case has none and they must be fetched again |
| "in-vehicle key only" | `event.json` and `thumb.png` in encrypted event folders. They cannot be decrypted off the car; this is not an error |
| Decryption stops with a message about free space | The output needs about as much room as the encrypted recordings. Free space, or decrypt selected recordings with `--id` |
| `Access is denied` / `Permission denied` opening a device | Whole-disk access needs Administrator / root. On Windows a volume letter (`E:`) can often be imaged without elevation |
| Decode tests, thumbnails or remuxing are "skipped" | No FFmpeg was found. Install the `ffmpeg` extra, put FFmpeg on `PATH`, or set `TDRT_FFMPEG` |
| `the graphical interface needs Tk` | Install Tk (`sudo apt install python3-tk`) |
| The sign-in window does not open | No Chrome, Edge or Chromium was found. Install one, or set `TDRT_BROWSER` to its path |
| A step appears to have hung | See "Progress" and "Sleep" above. `<case>/logs/tdrt.log` records what ran |
| A recording is "unverified" | It was located but its content cannot be checked yet, typically because it is still encrypted |

## Exit status

`0` success, `1` error, `2` usage, `3` image does not match its acquisition hash, `4` audit found
problems, `130` interrupted.

## Using the engine from Python

```python
from tdrt.engine import Case
from tdrt.workflow import WorkflowOptions, run_workflow

case = Case("cases/A123")
results = run_workflow(case, WorkflowOptions(source="evidence/A123.dd", steps=("inspect", "scan", "recover")))
for rec in case.db.query("SELECT id, origin, status, original_path FROM recordings ORDER BY id"):
    print(rec)
case.close()
```
