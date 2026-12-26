# Open questions

What the automated tests cannot settle, because they need genuine Tesla recordings and genuine
recordings are deliberately not committed to this repository.

Status values: **Confirmed (1 drive)** means observed on the single genuine drive reviewed so far
(see [genuine-media-review.md](genuine-media-review.md)): one six-camera vehicle, encryption on.
One drive is one data point, not a rule. **Open** means implemented from public documentation and
checked on synthetic data only.

If you can test against your own media, please report what you find (firmware version and hardware
generation included) without attaching footage, VINs, positions or keys. See CONTRIBUTING.md.

## Format and behaviour

| # | Question | Status | What was found / current behaviour |
|---|---|---|---|
| 1 | Does the container layout hold across firmware versions after 2026.20? | Confirmed (1 drive), **including decryption** | All 3,721 container headers on the drive had version 3, extent 4096 x 2, and every clip's size matched its header. Six containers decrypted byte-identical to the plain copies the car had also written. Other layouts are refused |
| 2 | Do encrypted clips live under `EncryptedClips/` or in the ordinary folders? | Confirmed (1 drive): under `TeslaCam/EncryptedClips/{RecentClips,SavedClips}` | Recognised by content in either place |
| 3 | Is the first 48 bytes of every plain clip fixed (`ftyp` 32 + `free` 8 + `mdat` header 8)? | Confirmed (1 drive, 6 clips) | Head reconstruction is only applied when the index says the first chunk is at offset 48 |
| 4 | Do clips carry SPS/PPS in-band at every keyframe? | Answered (1 drive): **no, once only**, with the first keyframe of the file | Video after a damaged region has no parameter sets of its own; they are taken from the recording's index or first keyframe, else borrowed and recorded as borrowed |
| 5 | How are files allocated on a car-formatted drive? | Answered (1 drive): 128 KiB clusters; 86% of files contiguous (NoFatChain), 14% fragmented with FAT chains, up to 21 runs | Deleted files kept a usable chain or contiguity flag in 191 of 193 cases |
| 6 | What do exFAT timestamps on a car-written drive mean? | Answered (1 drive): stored in UTC with the offset field valid and set to +00:00; file names are local time. A clip's entry is *created when the clip is closed* (name + about 62 s). "Modified" has 2 s granularity and no sub-second part, so it reads up to 3 s **before** "created" | UTC offset derived correctly for both summer and winter entries |
| 7 | What does the key-block timestamp denote? | Answered (1 drive): the time the clip was closed (name time + clip length + about 2 s) | Used to estimate the start of containers with no name: within 5 s for 88%, within 60 s for 99.7% of 1,758 clips whose names are known |
| 8 | Is the MP4 `mvhd` creation time reliable? | **Open, with a warning**: on the only plain clips available it was 35 s earlier than the file-name time | Used only as a labelled estimate at confidence 0.5 |
| 9 | Key service behaviour: batch limits, rate limits, error strings, token lifetime | Partly answered (1 account): 2,757 keys in batches of 20 with no refusal or rate limiting; tokens last 8 hours; a malformed header gets a bare 401. Error strings for refused keys not seen | Batches of 20, retries with back-off, errors reported per file |
| 10 | Does the key service release keys for containers recovered from unallocated space? | Confirmed (1 drive): keys released for all 976; in a sample of 20, the 16 treated as contiguous decrypted to valid clips | The rest of the 976 have not been decrypted |
| 11 | Does a tree written by `tdrt export --layout tesla` play in the vehicle? | Open | Untested. The export README says so |
| 12 | H.265 clips: do any vehicles write them? | Not on the reviewed drive (H.264 High profile, about 36 fps) | H.265 tracks are recognised by validation; carving and salvage are H.264-only |
| 13 | Camera sets on newer vehicles | Six cameras on the reviewed drive, names as documented | Unknown suffixes are kept in the name, camera reported unresolved |
| 14 | `events.json` on firmware 2025.38 and later | The reviewed drive uses `event.json` (encrypted, in-vehicle key). `events.json` not seen | Both names accepted |
| 15 | Is embedded telemetry decoded correctly? | Confirmed (1 drive): 27,631 frames over 17 decrypted clips and 16 frames from file slack decode to plausible values with increasing frame counters and no unknown fields | Autopilot states other than the default were not present in the sample |

## Other verification

| # | Question | Status |
|---|---|---|
| 16 | Agreement with an independent exFAT implementation | On the reviewed drive the active listing equals Windows' own exFAT driver exactly (1,883 files, 48 folders, no size differences). `scripts/compare_tsk.py` has still not been run against a live Sleuth Kit install |
| 17 | macOS device listing and raw device access | Implemented from `diskutil` documentation; not run on a Mac |
| 18 | Linux raw block device access | Image files are tested on Linux; a real block device is not |
| 19 | Windows device access | A removable **volume** (`E:`) was imaged without elevation, 115 GiB at about 150 MB/s, verified identical on re-read. Whole-disk access (`\\.\PhysicalDriveN`) needs Administrator and was not exercised |
| 20 | Large images | 115 GiB analysed: inspect 12 s, raw scan 835 s (about 141 MiB/s), recovery 13 s, decryption of 2,790 containers (113.5 GB) about 3.5 minutes of running time. Peak memory was not measured. Nothing above 115 GiB has been tried, and the steps that are not parallel (see [usage.md](usage.md), "Long runs") have not been timed to completion on a whole drive |
| 21 | Media with genuinely unreadable sectors | The reviewed drive had none. Handling is tested with a simulated failing source only |

## Limits that are by design

- `event.json` and `thumb.png` in encrypted event folders cannot be decrypted off the vehicle.
- A recording whose clusters have been fully reused is gone. TDRT reports that it existed (if an
  entry survives) and that its content is unrecoverable.
- A deleted, encrypted container whose header page is overwritten cannot be decrypted: the header
  carries the material needed to request the key.
- A container found with no directory entry is assumed contiguous. On the reviewed drive 14% of
  files were fragmented, so roughly that share of such containers can be expected to decrypt only
  in part. This cannot be detected until a key is available.
- Software read-only access is not a write blocker.
