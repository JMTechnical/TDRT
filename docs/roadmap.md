# Roadmap

## Phases

| Phase | Scope | State |
|---|---|---|
| 1 | Forensic imaging; partition tables; exFAT analysis of active and deleted entries | Implemented, tested on synthetic images |
| 2 | Raw scan; recovery of deleted, fragmented, orphaned and unlisted recordings | Implemented, tested |
| 3 | Encrypted container detection; owner-authorised key retrieval; local decryption | Implemented; verified against Tesla's live key service on one drive (byte-identical to plain copies) |
| 4 | Video validation and repair | Implemented; decode-level checks need FFmpeg |
| 5 | Telemetry extraction; unified timeline | Implemented, tested |
| 6 | Export, Tesla-compatible reconstruction, provenance reports, audit | Implemented; **in-car playback untested** |
| 7 | Graphical interface; distribution | GUI implemented (Tk); packaging beyond `pip install` not started |

"Implemented, tested" means: covered by the automated suite against synthetic ground truth on
Windows and Linux. Phases 1 to 6 and the graphical interface have also been run on one genuine
drive ([genuine-media-review.md](genuine-media-review.md)). What remains is tracked in
[open-questions.md](open-questions.md). The brief these phases come from is
[requirements.md](requirements.md).

## Next: long runs

The first whole-drive run through the graphical interface showed that the workflow is hard to
live with on a full drive, although no result was wrong. These come first because they decide
whether the tool is usable at all on real media. Measurements are in
[genuine-media-review.md](genuine-media-review.md).

1. **Progress for every step.** Items done, bytes, rate and time remaining for recovery,
   decryption, validation, repair, telemetry, export and the audit, through one mechanism shared
   by the command line and the window; a status line that always describes the step that is
   running; elapsed time for steps with nothing to count.
2. **Parallel validation, telemetry, export and audit**, honouring the worker setting, with the
   database written from one thread. Thumbnails and decode tests are separate FFmpeg processes
   and gain most.
3. **Keep the computer awake** while a job runs, and say so when that is not possible.
4. **Cancel anywhere, lose nothing.** Every step checks for cancellation and saves as it goes, so
   an interrupted validation resumes instead of starting again.
5. **Stop repeating work.** Do not re-copy recovered files that have not changed; reuse the hash
   computed during decryption instead of reading each decrypted file again; hash while writing.
6. **Disk space.** Check free space before an export; link instead of copying when the destination
   is on the same disk; say how much each step will need before it starts.

## Next: correctness and coverage

Ordered by how much they reduce the risk of a wrong answer in a real investigation.

1. **Decrypt only a period of interest.** Decryption currently takes everything with a key, which
   for a full drive means output as large as the drive. Selecting by time window (the timeline
   already estimates times for containers with no name) would make an incident-focused run small.
2. **More genuine media.** One drive has been reviewed. Repeat on other vehicles, hardware
   generations, firmware versions, and a drive with encryption off (whole plain clips with
   telemetry). Record outcomes as format notes, not footage.
3. **Fragmented containers without a directory entry.** About 14% of files on the reviewed drive
   were fragmented, so a like share of carved containers will decrypt only in part. Once a key is
   available, page-level decryption can test candidate cluster orderings.
4. **Live cross-check with The Sleuth Kit** on the same images, in CI where TSK is available.
5. **In-car playback test** of an exported Tesla tree, and adjust the export to what the vehicle
   accepts.
6. **Large-image behaviour:** measure memory on a 115 GiB case and on 256 GB to multi-terabyte
   images; replace per-cluster arrays with run-length structures if memory requires it; consider
   memory-mapped scanning for image files.
7. **More filesystems:** FAT32 and ext4 directory analysis (the car also accepts them). Today
   only the raw scan applies there.
8. **H.265 salvage**, if any vehicle is confirmed to record it.
9. **Distribution:** PyPI release, signed standalone builds for Windows and Linux, a reproducible
   build recipe.
10. **Interface:** in-window synchronised multi-camera playback; an offline map (the HTML map
   currently loads tiles from openstreetmap.org); E01 / AFF4 image formats as inputs.
11. **Sign-in:** the sign-in window depends on where Tesla's page keeps its token. If that
    changes, fall back to watching the page's own requests; exercise it on Linux and macOS.

## Acceptance criteria for a 1.0 release

- Open questions 1 to 11 answered on genuine media from at least two hardware generations.
- A whole drive can be processed unattended: every step reports progress, survives interruption
  and uses the available cores (the "long runs" list above).
- Agreement with The Sleuth Kit demonstrated on shared images, differences explained.
- The synthetic acceptance criteria in [testing.md](testing.md) still hold.
- Behaviour documented for images of at least 1 TB.
- A second person has reproduced a recovery from the written instructions alone.
