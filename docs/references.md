# References and licences

Projects reviewed for this toolkit, what was taken from each, and the licence position. Licence
identifiers are as reported by the GitHub API on 2026-12-24; check the repository itself before
reusing anything.

**No source code from any of these projects is included in TDRT.** Formats and protocols were
implemented from their documentation and descriptions. External programs (FFmpeg, The Sleuth Kit)
are run as separate processes and are not linked.

| Project | Used for | Licence as declared | Position |
|---|---|---|---|
| [teslamotors/dashcam](https://github.com/teslamotors/dashcam) | `dashcam.proto` field numbers and the SEI framing in `sei_extractor.py`; Tesla's stated firmware / hardware requirements | **None declared** | Field numbers and wire layout are facts about a format, re-implemented independently in `telemetry/sei.py`. No file is copied. Do not copy code from it without a licence |
| [XGxF3/tesla-dashcam-decrypt](https://github.com/XGxF3/tesla-dashcam-decrypt) | Write-up of the container layout, page IV derivation and the key request / response shape | README states MIT, but **no licence file is detected** | Layout re-implemented independently in `encryption/` and `decryption/`. No code copied |
| [umstandsheini/te_camhub](https://github.com/umstandsheini/te_camhub) | Second, independent description of the same container; the vehicle-only (`_CONSOLE`) behaviour of `event.json` / `thumb.png`; the mid-write empty key block | MIT | Used as documentation to cross-check the layout. No code copied |
| [QloudLTD/teslacam-format](https://github.com/QloudLTD/teslacam-format) | Folder layout, naming, cameras, `event.json` fields, `moov`-last property, 128 KiB cluster size, the statement that 2026.20 leaves the layout unchanged | MIT | Documentation only |
| [sleuthkit/sleuthkit](https://github.com/sleuthkit/sleuthkit) | Reference forensic implementation to compare exFAT results against | Not detected by GitHub; the project documents a mix of IBM Public License, Common Public License and GPL v2 by component | Not bundled, not linked. `scripts/compare_tsk.py` runs a user-installed `fls` |
| [GreatEmerald/RecoverExFAT](https://github.com/GreatEmerald/RecoverExFAT) | Prior art for recovering exFAT data when headers are lost | GPL-3.0 | Reviewed for approach only. GPL code must not be copied into this MIT project |
| [cgsecurity/testdisk](https://github.com/cgsecurity/testdisk) (TestDisk, PhotoRec) | Prior art for partition recovery and signature carving | GPL-2.0 | As above: approach only, no code |
| [FFmpeg/FFmpeg](https://github.com/FFmpeg/FFmpeg) | Decode tests, thumbnails, stream-copy remuxing, multi-camera mosaics | LGPL 2.1 or later, or GPL depending on build options | Run as an external program. Optional. The `ffmpeg` extra installs `imageio-ffmpeg`, which downloads a separately licensed FFmpeg build |

## Specifications

- Microsoft, *exFAT file system specification*: boot region, FAT, allocation bitmap, directory entry sets, checksums.
- ISO/IEC 14496-12 (ISO base media file format) and 14496-15 (AVC file format): boxes, sample tables, `avcC`.
- ITU-T H.264: NAL unit types, SPS syntax, SEI, emulation prevention.
- eCryptfs on-disk format: header markers, Tag 3 / Tag 11 packets, extent IV derivation.
- Protocol Buffers encoding (wire types, varints).
- UEFI specification: GUID partition table.

## Runtime dependencies

| Package | Licence | Why |
|---|---|---|
| NumPy | BSD-3-Clause | Vectorised signature scanning, bitmap handling, page decryption |
| cryptography | Apache-2.0 or BSD-3-Clause | AES |
| imageio-ffmpeg (optional) | BSD-2-Clause; bundles an FFmpeg binary under its own licence | FFmpeg when none is installed |
| Pillow (optional) | MIT-CMU (HPND) | Thumbnails in the GUI |

The telemetry decoder is a small hand-written protobuf reader, so the `protobuf` package and
generated code are not needed.

## Reuse notes for contributors

- Prefer documentation and specifications over reading implementation code under an incompatible
  or missing licence.
- Never paste code from a GPL project into this repository.
- When adding a dependency, record it and its licence here.
