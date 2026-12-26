# Tesla Dashcam Recovery Toolkit (TDRT)

[![tests](https://github.com/JMTechnical/TDRT/actions/workflows/ci.yml/badge.svg)](https://github.com/JMTechnical/TDRT/actions/workflows/ci.yml)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)
![python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)

Open-source forensic recovery for Tesla Dashcam and Sentry Mode recordings: from a USB device to
recovered videos, driving telemetry and an investigation report, with every result traceable to a
byte offset in a hashed disk image.

TDRT works on recordings that are still listed, deleted, fragmented, partly overwritten or left
with no filesystem entry at all, and on both plain MP4 and the encrypted containers introduced with
firmware 2026.20.

> **Status: 0.1.0, pre-release.** The engine, command line and graphical interface are complete
> and covered by automated tests against *synthetic* media with known ground truth. The toolkit has
> been run against **one** genuine drive (one vehicle, encryption on). That review found and fixed
> ten defects the synthetic tests had passed, and confirmed the filesystem analysis, container
> parsing, timestamp handling, telemetry decoding and, against Tesla's live key service,
> decryption (byte-identical to plain copies on the same drive).
>
> One drive is one data point. Read [docs/genuine-media-review.md](docs/genuine-media-review.md)
> and [docs/open-questions.md](docs/open-questions.md) before relying on a result, validate the
> tool on known media of your own first, and see
> [Performance and known limitations](#performance-and-known-limitations) below.

## Contents

- [What it does](#what-it-does)
- [Install](#install)
- [Quick start](#quick-start)
- [Graphical interface](#graphical-interface)
- [Forensic principles](#forensic-principles)
- [Encrypted recordings and your Tesla account](#encrypted-recordings-and-your-tesla-account)
- [Performance and known limitations](#performance-and-known-limitations)
- [Measured on synthetic data](#measured-on-synthetic-data)
- [Documentation](#documentation)
- [Contributing and security](#contributing-and-security)
- [Licence](#licence)

## What it does

| Phase | Command | What you get |
|---|---|---|
| Acquisition | `tdrt devices`, `tdrt image` | Read-only, hashed (SHA-256), resumable raw image; unreadable sectors logged; verification pass |
| Filesystem | `tdrt inspect` | Partition table, exFAT boot/FAT/bitmap analysis, active and deleted entries with timestamps |
| Raw scan | `tdrt scan` | Filesystem-independent signature scan: containers, MP4, `moov`, entry sets, sidecars, headless H.264 |
| Recovery | `tdrt recover` | Recordings rebuilt from entries and scan hits, with exactly which byte ranges are lost |
| Decryption | `tdrt decrypt` | Keys fetched with the owner's Tesla account, decryption done locally, three outcomes reported separately |
| Video | `tdrt validate`, `tdrt repair` | Structural and decode validation; salvage of damaged recordings into separate files |
| Telemetry | `tdrt metadata` | Embedded SEI telemetry as CSV / JSON / GPX and a map |
| Timeline | `tdrt timeline` | One time index across every timestamp source; search by period; gaps and conflicts |
| Export | `tdrt export` | Tesla-compatible tree, by date, or flat, with a hashed manifest |
| Reporting | `tdrt report`, `tdrt audit` | Provenance per recording (JSON / CSV / HTML); integrity and leaked-secret audit |
| All of it | `tdrt run`, `tdrt gui` | The whole workflow in one command, or in a window |

## Install

**Requirements**

- Python 3.10 or later, on Windows or Linux. macOS is expected to work but has not been run on hardware.
- For the graphical interface: Tk (included with Python on Windows; `python3-tk` on Debian / Ubuntu).
- Optional: FFmpeg, for decode tests, thumbnails, remuxing and multi-camera layouts. The `ffmpeg`
  extra below installs a bundled binary; a system FFmpeg on `PATH`, or `TDRT_FFMPEG=/path/to/ffmpeg`,
  works equally well. Without FFmpeg everything else still runs and reports those steps as skipped.
- Optional: Chrome, Edge or Chromium, for the Tesla sign-in window.
- Administrator / root rights only to image a whole disk. Everything after imaging works on the
  image file and needs no privileges.

**Windows (PowerShell)**

```powershell
git clone https://github.com/JMTechnical/TDRT.git
cd TDRT
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[ffmpeg,gui]"
tdrt --version
```

**Linux**

```bash
sudo apt install python3-venv python3-tk        # Tk is only needed for the GUI
git clone https://github.com/JMTechnical/TDRT.git
cd TDRT
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -e ".[ffmpeg,gui]"
tdrt --version
```

The extras: `ffmpeg` adds the bundled FFmpeg binary; `gui` adds Pillow for preview thumbnails in the
window; `dev` adds both plus pytest.

> **Put the virtual environment and your case folders on a local disk.** FFmpeg is started once
> per clip for thumbnails and decode tests. Started from an environment on a network share
> (including a WSL path such as `\\wsl.localhost\...` opened from Windows) each start took about
> two seconds in one measurement, against 0.02 s from a local disk: the difference between minutes
> and hours on a full drive.

## Quick start

Try it on generated data first. This writes a small synthetic "USB stick" containing every case
the toolkit handles, plus the ground truth of what was planted:

```bash
python scripts/make_test_image.py demo
tdrt --case demo/case run demo/tesla_usb.img --offline --import-keys demo/tesla_usb.keys.json
tdrt --case demo/case timeline --from "2026-11-03 10:00" --to "2026-11-03 10:02"
tdrt --case demo/case gui
```

The demo image's video is placeholder data behind valid headers, so players will not show a
picture. Add `--real-video` to `make_test_image.py` (needs FFmpeg) for clips that decode.

A real investigation, step by step:

```bash
tdrt devices                                             # find the USB device
tdrt --case cases/A123 image /dev/sdb evidence/A123.dd   # hashed image; needs root / Administrator
tdrt --case cases/A123 run --offline                     # analyse the image, never the device
tdrt --case cases/A123 decrypt --sign-in                 # owner signs in on Tesla's page; decrypts locally
tdrt --case cases/A123 run --only validate --only repair --only metadata --only timeline --only export --only report
tdrt --case cases/A123 timeline --from "2026-11-03 17:40" --to "2026-11-03 18:10" --all
tdrt --case cases/A123 audit --rehash-image
```

On Windows a device is `\\.\PhysicalDrive2` or a volume letter such as `E:`. Every phase is
resumable or idempotent: run a command again and it continues or repeats safely.

A *case* is one investigation: a folder holding the database and everything derived from the
source. It contains recovered footage, positions and decryption keys, so treat it as evidence and
never commit or share it. [docs/usage.md](docs/usage.md) describes every command and the case layout.

## Graphical interface

```bash
tdrt --case cases/A123 gui
```

The window is a view over the same engine as the command line (`tdrt.workflow`); nothing is decided
in the interface that the commands do not also do.

| Tab | What it is for |
|---|---|
| Devices & imaging | List attached devices, choose a source, create and verify a forensic image |
| Recover | Tick the steps to run, set scan and validation options, sign in to Tesla or import keys, run, and follow the log |
| Recordings | Every recording with its class, confidence, origin and encryption state; filter by time, camera and class; preview, play, show provenance |
| Timeline | One lane per camera; gaps, estimated times and conflicting timestamps are marked |
| Telemetry & map | GPS track, speed, steering, accelerator and brake for a recording, or all tracks together |
| Export & report | Export in a chosen layout; write the provenance reports and run the audit |

## Forensic principles

- **The source is never written to.** Sources are opened read-only and the source classes have no
  write path. This is software read-only access, not a guarantee: for formal work use a hardware
  write blocker, image the device, and analyse the image.
- **Nothing is fabricated.** Overwritten ranges are zero-filled and listed, never filled with other
  data. Unknown times and cameras are reported as *unresolved*, not guessed. Repaired or
  reconstructed video is written to separate files with every operation recorded; originals are kept.
- **Every result carries provenance:** source image hash, physical offset, cluster runs, original
  name, recovery method, sizes, encryption / key / decryption / validation status, hashes, each
  timestamp source with its confidence, missing ranges and repair operations.
- **Four classes, kept apart:** *confirmed*, *partial*, *unverified*, *unrecoverable*.
- **Absence is not evidence.** Dashcam storage is a rolling buffer the vehicle overwrites in normal
  use. Not finding a recording does not show that none was made, or that one was deleted on purpose.
  Reports and the timeline say so wherever a gap is shown.

## Encrypted recordings and your Tesla account

Since firmware 2026.20 clips are stored as encrypted containers under `TeslaCam/EncryptedClips/`.
Each clip's key can only be released by Tesla to the vehicle's owner.

- TDRT sends **only header metadata** (file id, VIN, key id, timestamp, wrapped key, public key) and
  only to `https://*.tesla.com`. Video never leaves your machine; decryption is local.
- **Signing in:** `tdrt decrypt --sign-in` (or "Sign in to Tesla" in the GUI) opens Tesla's own
  sign-in page in a separate browser window with a throwaway profile. You sign in there; your
  password goes only to Tesla. The tool then uses the short-lived access token from that session.
- Alternatively a token can be supplied through `TDRT_TESLA_TOKEN`, `--token-file`, or a hidden
  prompt. A token is never accepted as a command-line flag, never written to disk, and is masked
  in logs. Tokens last about eight hours.
- `--keys-only` fetches and stores the keys without decrypting. Keys do not expire, so decryption
  can then be run later with `--offline` and no token.
- Keys are stored only in `<case>/keys/keystore.json`. **If the case folder is deleted the keys go
  with it** and must be fetched again with a fresh sign-in. `tdrt audit` checks that no key
  material appears in the database, logs or reports.
- `event.json` and `thumb.png` inside encrypted event folders use a key held in the vehicle. They
  are reported as *in-vehicle key only* and cannot be decrypted off the car by any current tool.
- You must be authorised to access the vehicle's recordings. TDRT does not bypass Tesla's
  authorisation; without the owner's token, encrypted clips stay encrypted and are reported as such.

## Performance and known limitations

Measured on the one genuine drive reviewed so far: a 115 GiB image on an NVMe disk, 8 workers.

| Step | Time | Notes |
|---|---|---|
| Imaging, plus verification pass | about 150 MB/s each | Limited by the USB device |
| Filesystem analysis | 12 s | 1,883 live and 194 deleted file entries |
| Raw scan of the whole image | 14 min (about 141 MiB/s) | Parallel; checkpointed and resumable |
| Recovery | about 1 min | Including copying 44 GiB of deleted and unlisted recordings into the case |
| Decryption | about 3.5 min of running time | 2,790 containers, 113.5 GB written; parallel |
| Validation with thumbnails or decode tests | minutes to hours | One clip at a time, one FFmpeg start per clip; see the install note above |

What to know before a long run. These are open defects, not design choices, and they head the
[roadmap](docs/roadmap.md):

- **Progress is only shown for imaging and the raw scan.** The other steps add a line to the log
  every 25 to 500 items and move neither the progress bar nor the rate and time-remaining
  figures. In the window, the status line goes on showing the last scan figure while later steps run.
- **Only the raw scan and decryption use the worker setting.** Validation, repair, telemetry
  extraction, export and the audit each process one recording at a time.
- **Nothing keeps the computer awake.** If it sleeps, the job pauses until it wakes, and a step that
  takes minutes can appear to have taken all night. Disable sleep for the duration of a run.
- **Only imaging and the raw scan can be cancelled part-way.** Elsewhere a cancel takes effect when
  the current step ends.
- **Disk space.** Decrypted output is about the size of the encrypted data, deleted and unlisted
  recordings are copied into the case, and an export copies again unless `--link` is given. Allow
  two to three times the size of the drive on top of the image. Decryption checks free space
  before it starts; the export does not.
- **Repeated work.** `recover` rewrites its recovered copies each time it is run. Validation saves
  its results only when it finishes, so an interrupted one starts again (thumbnails already written
  are kept).

Further limits: one genuine drive reviewed; macOS untested; only exFAT is analysed at the
filesystem level (the raw scan applies to anything); H.265 salvage is not implemented; a container
with no directory entry is assumed contiguous; the largest image analysed is 115 GiB; in-car
playback of an exported tree is untested.

## Measured on synthetic data

`python scripts/evaluate.py` builds the reference image, runs the workflow and scores it against
ground truth. On the development machine (512 MiB image, free space filled with random noise,
decodable H.264, 4 workers):

| Metric | Result |
|---|---|
| Planted objects found | 37 / 37 |
| Fully surviving objects recovered bit-exact | 30 / 30 |
| Damaged objects reported with exactly the lost ranges | 4 / 4 |
| Recordings wrongly presented as confirmed | 0 |
| Spurious candidate recordings | 0 |
| Start times from file names | 26 / 26 exact |
| Raw scan throughput | 380 to 490 MiB/s across runs |
| Peak memory of the workflow | about 170 MiB |

These describe behaviour on synthetic data built from the public format documentation. They are not
a claim about recovery rates on genuine media. See [docs/testing.md](docs/testing.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/usage.md](docs/usage.md) | Each command, the case folder, the graphical interface, long runs, troubleshooting |
| [docs/formats.md](docs/formats.md) | Tesla's storage, encryption and telemetry formats as implemented |
| [docs/architecture.md](docs/architecture.md) | Modules, data model, how results are derived |
| [docs/testing.md](docs/testing.md) | Test methodology, acceptance criteria, cross-checking with The Sleuth Kit |
| [docs/genuine-media-review.md](docs/genuine-media-review.md) | The first run against a genuine drive, and what it changed |
| [docs/open-questions.md](docs/open-questions.md) | What is confirmed on genuine media and what is not |
| [docs/roadmap.md](docs/roadmap.md) | Phases, what is next, criteria for 1.0 |
| [docs/requirements.md](docs/requirements.md) | The original project brief |
| [docs/references.md](docs/references.md) | Projects this builds on, and their licences |
| [CHANGELOG.md](CHANGELOG.md) | What changed |

`examples/` holds a complete investigation as a shell script, as a PowerShell script, and through
the Python API.

## Contributing and security

Observations from genuine media are the most useful contribution: see
[CONTRIBUTING.md](CONTRIBUTING.md). **Never attach or commit footage, VINs, positions, tokens,
keys, disk images or case folders**, in issues, pull requests or anywhere else.
`python scripts/check_repo.py` checks the tree for the usual accidents and runs in CI.

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Licence

MIT, see [LICENSE](LICENSE).

TDRT is an independent project. It is not affiliated with, authorised or endorsed by Tesla, Inc.
"Tesla" is a trademark of Tesla, Inc., used here only to describe what the software works with.
Use it only on media and accounts you are authorised to examine.
