# Tesla dashcam formats, as implemented

What TDRT assumes about the data a Tesla writes, where each assumption comes from, and where the
public sources disagree. Sources are listed in [references.md](references.md). What has and has
not been confirmed on genuine media is tracked in [open-questions.md](open-questions.md); the
first genuine drive examined is described in [genuine-media-review.md](genuine-media-review.md).
"Observed" below refers to that one drive.

## Storage layout

```
TeslaCam/
    RecentClips/                         rolling buffer, loose files, one per camera per minute
    SavedClips/YYYY-MM-DD_HH-MM-SS/      one folder per manual save, named by event time
    SentryClips/YYYY-MM-DD_HH-MM-SS/     one folder per Sentry event
    EncryptedClips/...                   see "Where encrypted clips live" below
```

- Clip name: `YYYY-MM-DD_HH-MM-SS-<camera>.mp4`. The time is the **start of that one-minute
  chunk in vehicle local time**, with no zone. The event folder name is the **time of the event**,
  so a folder's clips usually start before the folder's own timestamp.
- Cameras recognised: `front`, `back`, `left_repeater`, `right_repeater`, `left_pillar`,
  `right_pillar`. Any other suffix is kept in the name but the camera is reported as unresolved;
  some vehicles are reported to record an additional camera.
- Sidecars in event folders: `event.json` (or `events.json` on newer software) and `thumb.png`.
  `event.json` holds `timestamp` (local, no zone), `city`, `est_lat`, `est_lon`, `reason`, `camera`.
- Observed: every folder also holds a `-README_en-GB.txt` explaining encrypted clips (plain text in
  the plain tree; an encrypted container with a key block inside encrypted event folders).
- Observed: the car moves a clip from `RecentClips` into an event folder by renaming it, which
  leaves a deleted directory entry pointing at the same clusters; it also makes copies.
- A drive formatted by the car is exFAT with 128 KiB clusters (observed). About one file in seven
  was fragmented. Because containers are multiples of 4 KiB, almost every file leaves slack: up to
  124 KiB of whatever an earlier file wrote in that cluster.
  FAT32, ext3 and ext4 are also accepted by the car. TDRT analyses exFAT; on other filesystems
  the raw scan still applies but directory entries are not read (see [roadmap.md](roadmap.md)).

## Plain clips (MP4)

ISO base media file, one H.264 video track, written in this order:

```
ftyp   32 bytes   major brand mp42; compatible mp42 mp41 isom iso2
free    8 bytes   empty
mdat              length-prefixed (AVCC, 4-byte) NAL units: the video
moov              index, written LAST, once the minute is complete
```

Observed: one track, H.264 High profile, about 36 fps with irregular frame durations (some of
zero), 2896 x 1876 for the front camera and 1448 x 938 for the others. SPS and PPS appear in the
video data **once**, with the first keyframe of the file, and in the index (`avcC`); later
keyframes do not repeat them.

Consequences TDRT relies on:

- A clip cut short has video in `mdat` but no `moov`. It is classified `truncated` or `no_moov`,
  and its frames are salvaged from the NAL structure.
- When only the tail of a file survives, the `moov` still describes every frame. The recovery
  step finds orphan `moov` boxes, derives where the file began, and the repair step restores the
  fixed 48-byte head (`ftyp` + `free` + `mdat` header). This is applied only when the index says
  the first chunk starts at offset 48; otherwise the head is not reconstructed.
- Video that survives after a damaged region carries no parameter sets. They are taken from the
  same recording's index or first keyframe; only a fragment with neither borrows them from an
  intact recording of the same picture size, and that is recorded.
- FFmpeg warns about the irregular frame timestamps of intact clips. Those warnings are not
  decode errors and are reported separately.
- Nothing assumes a file is contiguous. Cluster runs come from the FAT, the exFAT NoFatChain
  flag, or an assumption that is labelled as one.

## Encrypted clips (firmware 2026.20 and later)

An eCryptfs-style per-file container. The layout below is the one implemented; it agrees with the
two independent public descriptions (the XGxF3 write-up and te_camhub's port of Tesla's viewer code).

| Offset | Size | Field |
|---|---|---|
| `0x0000` | 8 | plaintext size, big-endian |
| `0x0008` | 4 + 4 | marker pair; `m1 XOR m2 == 0x3C81B7F5` identifies the format |
| `0x0010` | 4 | version `3`, flags `0x000002` |
| `0x0014` | 4 | header extent size, `4096` |
| `0x0018` | 2 | header extent count, `2` |
| `0x001A` | var | eCryptfs Tag 3 packet (passphrase-wrapped key), then Tag 11 naming the key `_CONSOLE` |
| `0x1000` | 4 | key id |
| `0x1004` | 65 | EC public key (uncompressed point) |
| `0x1045` | 17 | VIN |
| `0x1056` | 8 | timestamp, seconds since the Unix epoch, big-endian |
| `0x105E` | 44 | wrapped file key |
| `0x2000` | ... | payload: AES-128-CBC in 4096-byte pages |

- Page IV: `MD5( MD5(file_key) || ASCII(page_number) zero-padded to 32 bytes )`, page numbers in
  decimal starting at `0`. Each page is independent, so a damaged page costs only that page.
- The file id sent to Tesla is the 16 bytes at offset 4, formatted as a UUID.
- Key retrieval: `POST https://dashcam.tesla.com/api/1/decrypt/batch` with the owner's bearer
  token and, per file, `id`, `vin`, `key_id`, `timestamp`, `wrapped_key`, `public_key`. The reply
  carries a base64 AES-128 key per file, or an error.
- **Vehicle-only containers.** `event.json` and `thumb.png` in encrypted event folders have an
  all-zero block at `0x1000`: their key is wrapped with a passphrase held in the vehicle and is
  not available from Tesla. TDRT reports them as `vehicle_only`. A *clip* with an all-zero block
  is reported the same way; te_camhub describes this as a clip captured before its key block was
  written.
- **Unknown layouts are not guessed.** A container whose version or extent fields differ is
  reported as an unrecognised layout and is not decrypted. One layout is not assumed for every
  firmware version.

### Where encrypted clips live

The public sources disagree. te_camhub places encrypted clips under `TeslaCam/EncryptedClips/`;
the teslacam-format reference says the folder layout is unchanged by 2026.20 and that
`EncryptedClips` predates it and serves another purpose.

TDRT does not depend on the answer: a container is recognised by its header wherever it is found,
including in unallocated space. The folder is only consulted when a file's first bytes are gone
(a deleted file under `EncryptedClips/` whose head is overwritten is treated as an encrypted
container that cannot be decrypted, rather than searched for plain video). On export, encrypted
originals are written under `TeslaCam/EncryptedClips/<kind>/`.

## Embedded telemetry

H.264 SEI NAL units (type 6, payload type 5, user data unregistered) carrying a protobuf
`SeiMetadata` message, as published in Tesla's `dashcam.proto` and `sei_extractor.py`:

| # | Field | Type | # | Field | Type |
|---|---|---|---|---|---|
| 1 | version | uint32 | 9 | brake_applied | bool |
| 2 | gear_state | PARK / DRIVE / REVERSE / NEUTRAL | 10 | autopilot_state | NONE / SELF_DRIVING / AUTOSTEER / TACC |
| 3 | frame_seq_no | uint64 | 11 | latitude_deg | double |
| 4 | vehicle_speed_mps | float | 12 | longitude_deg | double |
| 5 | accelerator_pedal_position | float | 13 | heading_deg | double |
| 6 | steering_wheel_angle | float | 14 to 16 | linear_acceleration_mps2_x / y / z | double |
| 7, 8 | blinker_on_left / right | bool | | | |

- Tesla states the requirements as firmware 2025.44.25 or later and HW3 or above, and that the
  data may be absent while parked.
- protobuf omits default values, so a field that is absent means "zero / false / not sent", and
  TDRT reports only fields actually present.
- Frame times come from the MP4 sample table. When the index is lost, frames are reported in
  order with no time: none is invented.

## Timestamps

| Source | Meaning | Time basis |
|---|---|---|
| Clip file name | start of the recording chunk | vehicle local, no zone |
| Event folder name | time of the event | vehicle local, no zone |
| `event.json` `timestamp` | time of the event | vehicle local, no zone |
| exFAT created / modified / accessed | file system activity | as stored; UTC offset only if the entry marks one valid |
| Container key block | when the key block was written | UTC |
| MP4 `mvhd` creation time | when the recording began | UTC |
| MP4 duration | length of the recording | n/a |

Observed behaviour of directory times on a car-written drive: they are UTC, with the offset field
marked valid and set to +00:00. A clip's entry is created when the clip is *closed*, about 62 s
after the time in its name. "Modified" is written with 2 s granularity and no sub-second part, so
it normally reads up to 3 s before "created"; a much larger lead means the file was put there
later (saved, decrypted or copied). The container key-block time is likewise the time the clip was
closed. On the only plain clips available, the MP4 creation time was 35 s earlier than the name.

The vehicle's UTC offset is not stored anywhere directly. TDRT derives it per calendar date by
pairing local times in names with UTC times in the same object's directory entry, and only uses
it to cross-check sources against each other. If it cannot be derived, UTC-based timestamps are
reported but not compared with local ones.

## exFAT structures used

Boot region (main and backup, each with a checksum sector), FAT, allocation bitmap, and directory
entry sets (File `0x85`, Stream Extension `0xC0`, File Name `0xC1`; the same with the in-use bit
cleared for deleted entries). Deletion clears the in-use bits and the bitmap; the data and, for
fragmented files, usually the FAT chain remain until reused. See Microsoft's exFAT specification.
