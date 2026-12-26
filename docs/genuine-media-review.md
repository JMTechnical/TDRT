# Review against a genuine drive

TDRT 0.1.0 was built and tested on synthetic media only. This records the first run against a
genuine Tesla USB drive, what it confirmed, and what it broke. No footage, identifiers, positions
or keys from that drive are in this repository; only structural observations are.

**The drive:** 124 GB, exFAT, formatted by the car; one vehicle with six cameras; encryption
enabled; recordings spanning about three weeks, with directory remnants several months older. The
drive had previously been opened on a Windows PC, which had written to it (see "Handling" below).

**Method:** the volume was imaged read-only (`tdrt image`), verified against a second full
read, and everything else was run on the image: inspect, scan, recover, decrypt, validate, repair,
metadata, timeline, export, report, audit. The image hash was unchanged at the end. Decryption
was first run offline with no key; later the owner supplied an access token and it was run against
Tesla's live key service (see "Decryption" below). Finally the whole workflow was run from the
graphical interface (see "The whole workflow in one run" below).

## Defects found and fixed

Every one of these passed the synthetic test suite before the review.

| # | Defect | Consequence on the genuine drive | Fix | Regression test |
|---|---|---|---|---|
| 1 | A renamed folder leaves a deleted entry for its old name pointing at the same cluster. The directory walk followed the stale entry first | **64 live files were reported as deleted, under the folder's old name** | A deleted directory entry is followed only after every live directory is known, and never into a cluster a live directory owns | `test_renamed_directory_keeps_its_live_files...` |
| 2 | FFmpeg's output stage warns about irregular or repeated frame timestamps, which genuine clips have. Any FFmpeg message counted as a decode error | With `--decode`, **every intact genuine clip failed the decode test**; recovered clips would have been demoted to "partial" | Only demuxer / decoder messages count; timestamp warnings are reported separately | `test_irregular_frame_timestamps_are_not_reported_as_decode_errors` |
| 3 | "Modified before created" was treated as a discrepancy | It is normal on genuine media (see timestamps below): nearly every recording would have been flagged | Differences within the 2 s granularity are ignored; a larger lead is reported neutrally as a file placed there after it was written | reference scenario now writes timestamps as the car does |
| 4 | Salvage assumed parameter sets (SPS/PPS) recur at every keyframe | They occur once per file. **Video after a damaged region would have been dropped** | Every surviving run is salvaged using the recording's own parameter sets (index, else first keyframe), else borrowed ones | `deleted_overwritten_middle` now requires both sides of the hole |
| 5 | A cluster owned by a live file was treated as wholly that file's data | Plain video left in **file slack** (the unused tail of a 128 KiB cluster) was found by the scan, then zeroed | For content-identified candidates, slack is not counted as overwritten; the owning file is named in the notes | `test_video_left_in_file_slack_is_recovered_with_its_telemetry` |
| 6 | Telemetry was only read from clips with a container | Telemetry in headless fragments was ignored | Fragments are walked NAL by NAL | same test |
| 7 | A file in the encrypted folder tree with unrecognisable content was labelled "encrypted" | One unidentifiable file was asserted to be encrypted on no evidence | For a readable live file, "encrypted" is left unknown and a note says why | same test |
| 8 | A salvaged stream could end with a telemetry packet whose picture was cut off; a fragment with no complete keyframe was reported as lacking parameter sets | Spurious decoder error; wrong explanation | Non-picture data is written only with its picture; the reason given is the real one | `test_video_runs_are_converted...` |
| 9 | Content hashes of zero-filled, incomplete recordings were used for duplicate detection | Unrelated damaged recordings could be linked as duplicates | Only complete content is compared | covered by the scenario |
| 10 | The GUI passed a pasted token through unchanged, so `Bearer <token>` was sent as `Bearer Bearer <token>` | **Tesla answered HTTP 401 to a perfectly valid token**; the first real decryption attempt failed | Tokens are normalised in one place (prefix, quotes, line breaks); an expired or wrong-audience token is explained before anything is sent | `test_a_token_pasted_with_its_prefix_or_line_breaks_still_works` |

A further change was made and then partly withdrawn during the review: counting slack as surviving
data for *deleted directory entries* turned 43 long-overwritten clips from "unrecoverable" into
"partial" with nothing to show for it. What an old entry's clusters hold now cannot be attributed
to it by position, so reused clusters remain lost to a deleted entry in full.

## What the drive confirmed

- **exFAT analysis.** After fix 1 the active listing matched Windows' exFAT driver exactly:
  1,883 files, 48 folders, no size differences. Cluster size 128 KiB, both boot regions valid,
  dirty flag set. 194 deleted file entries and 18 deleted folders were found.
- **Moved files.** 75 deleted entries pointed at the clusters of live files: the car moves clips
  from `RecentClips` into an event folder by renaming. They were reported as superseded entries,
  not as lost recordings. A further 48 deleted entries were earlier *copies* of live files (identical
  container header at a different location).
- **Encrypted containers.** 3,721 headers found by the raw scan; 1,866 belong to live files. Every
  header had the expected layout, one VIN throughout, plausible timestamps, and each live clip's
  size equalled what its header implies. 976 clip containers and 824 sidecar containers had no
  directory entry at all; 135 of those have another file's header inside their span and are
  reported as partial. File ids were unique across all distinct containers.
- **Sidecars.** `event.json` and `thumb.png` in encrypted event folders are containers with an
  empty key block and the `_CONSOLE` key name: in-vehicle key only, as documented.
- **Plain clips** (six, one per camera): the 48-byte head is as assumed; `moov` last; one H.264
  High-profile track at about 36 fps with irregular frame durations; 2896 x 1876 for the front
  camera and 1448 x 938 for the others. All validate and decode.
- **Timestamps and UTC offset:** see open questions 6 and 7. The offset was derived as +60 min for
  summer entries and 0 for winter ones, which is right for the drive's region.
- **Event folders.** Clips in a genuine event folder start up to about 11 minutes before the
  folder's time and never after it. The "clip starts after the event time of its folder" check
  fired only for a folder that had been created by hand on a PC.
- **Telemetry.** 16 frames in three slack fragments decoded cleanly: version, gear, frame counter,
  speed, accelerator, steering angle, position, heading and acceleration were present (fields at
  their default value are omitted by the encoding), frame counters were consecutive, values
  plausible, and there were no unknown fields. One fragment was made playable with parameter sets borrowed
  from an intact clip of the same picture size and decoded without error.
- **Performance** on 115 GiB: imaging about 150 MB/s plus a verification pass; inspect 12 s; raw
  scan 835 s (about 141 MiB/s with 8 workers, well below the figure measured on small synthetic
  images held in the file cache); recovery index 13 s. Decryption and validation timings are under
  "The whole workflow in one run".

## Decryption

Verified against Tesla's live key service with the owner's token:

- **Ground truth.** The six newest clips exist on the drive both plain and encrypted. All six
  containers decrypted to files **byte-identical** to the plain ones. This confirms the header
  layout, the key request, AES-128-CBC with 4096-byte pages and the page IV derivation.
- **Containers with no directory entry.** Keys were released for all 976. Of a sample of 20, the
  16 that recovery had treated as contiguous decrypted to structurally valid clips of the expected
  length; the 4 it had flagged as cut short by another file's header decrypted in part, with the
  lost pages reported. Deleted, encrypted footage is therefore recoverable in practice.
- **The key service.** 2,757 keys were returned in batches of 20 (about 140 requests in under four
  minutes) with no refusals and no rate limiting. A request needs only the bearer token and JSON
  body; the `id` in each item is a handle chosen by the client and echoed back. An access token is
  a JWT for the `dashcam` client, valid for 8 hours. A malformed `Authorization` header gets a
  bare HTTP 401.
- Stored keys do not expire: once fetched (`tdrt decrypt --keys-only`), decryption needs no token.
- **Telemetry over whole clips.** 17 of the decrypted clips carried telemetry: 27,631 frames,
  typically one per video frame, with increasing frame counters, plausible values and no unknown
  fields. Clips recorded while parked carried none, as Tesla documents.

## The whole workflow in one run

The complete workflow was then started from the graphical interface on the same image, with 8
workers, and left unattended. It produced no wrong result, but it was reported as very slow, with
status messages that made no sense. Both complaints were accurate, and the main cause was not the
one first suspected. **None of these is fixed yet**; they head the [roadmap](roadmap.md) and are
described for users in [usage.md](usage.md).

| Observation | Cause |
|---|---|
| Decryption appeared to take eleven hours | It took about three and a half minutes of running time: 2,790 containers, 113.5 GB written, roughly half a gigabyte a second. The computer went to sleep on its idle timer two minutes into the step and stayed asleep until morning. Nothing in the toolkit asks the system to stay awake |
| The status line showed a scan rate and "0:00:00 left" for the rest of the run | Only imaging and the raw scan report progress. Later steps write a count to the log now and then and never touch the status line or the progress bar |
| Validation gave no sign of progress, and nothing from it was kept | It processes one clip at a time, writes a count to the log every 100 clips, and saves its results only when it finishes. The run ended before it did, so the case held no validation result for the newly decrypted clips |
| A thumbnail or a decode test costs over a second per clip | Measured afterwards on the decrypted clips. Almost all of a thumbnail's cost was starting FFmpeg, which lived in a virtual environment on a network share: one to two seconds per start there, against 0.02 s from a local disk. One at a time that gave 0.8 clips a second; eight at a time, still from the share, about 33 (overlapping runs appear to keep the program loaded); 32 at a time was slower again |
| Decode tests gain much less from running several at once | 0.5 clips a second one at a time, 1.4 with eight at once, 1.0 with sixteen. FFmpeg already decodes on several threads, so many at once probably oversubscribe the processor |
| The recovery step copied 44 GiB into the case again | It rewrites its recovered copies on every run, changed or not |
| The export would not have fitted | It copies every exported file by default; after decryption the case disk no longer had room for a second copy, and the export does not check |

Step timings from that run and the earlier ones, on an NVMe disk: filesystem analysis 12 s; raw
scan 835 s; recovery about a minute including the 44 GiB of copies; decryption as above.

## New observations about the format

- Each folder holds a `-README_en-GB.txt` (the language tag presumably follows the car's
  setting). In the plain tree it is plain text; inside `EncryptedClips` event folders it is itself
  an encrypted container *with* a key block. It explains the two ways to view encrypted clips and
  that clips can be decrypted in the car with the padlock button.
- The newest clips existed twice: plain in `TeslaCam/RecentClips` and encrypted, under the same
  name, in an event folder. For all six, the container header declares exactly the plain file's
  size and the container is that size padded to 4096 plus the 8192-byte header. **This is a ready-made ground truth for decryption:** with the owner's
  key, the decrypted container must equal the plain file byte for byte.
- On those plain clips the MP4 creation time was 35 s earlier than the time in the file name.
  Unexplained; one sample.
- Tesla drives have a lot of slack: clusters are 128 KiB and containers are multiples of 4 KiB, so
  each file leaves up to 124 KiB of older data behind. `scan --unallocated-only` does not look
  there; a full scan does.

## Not verified by this review

- A real sign-in through the new sign-in window (`--sign-in`). It was checked against a local
  stand-in for Tesla's page and opened against the real page without signing in; the first real
  use will be the owner's.
- All 976 containers found without a directory entry: 20 were decrypted. 14% of live files were
  fragmented, so some of the rest should be expected to decrypt only in part.
- In-car playback of an export; anything on a second vehicle, another firmware version, or a
  drive with encryption off.

## Handling

Two things about the drive itself, relevant to anyone treating such a drive as evidence:

- It had been mounted on Windows without a write blocker. Windows had created
  `System Volume Information` on it, and a folder had been created and renamed, and files copied
  into it, on a PC. TDRT's timeline flagged those files (created long after they were last
  modified; clips "starting after" their folder's time).
- The volume was mounted while it was imaged. The verification pass showed no change between the
  two reads, but only a hardware write blocker can guarantee that.
