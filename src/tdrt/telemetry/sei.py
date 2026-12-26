"""Tesla SEI telemetry (dashcam.proto / SeiMetadata) extraction and export.

Follows Tesla's reference extractor (github.com/teslamotors/dashcam): telemetry is carried in
H.264 SEI user-data-unregistered NAL units as a protobuf message. Only fields actually present
in the stream are reported; nothing is interpolated or invented.
"""
from __future__ import annotations

import csv
import json
import struct
from datetime import datetime, timedelta
from html import escape
from typing import Callable, Iterable, Optional

from ..video import mp4
from ..video.h264 import iter_avcc_nals, scan_chains, strip_emulation_prevention

Reader = Callable[[int, int], bytes]

GEARS = {0: "PARK", 1: "DRIVE", 2: "REVERSE", 3: "NEUTRAL"}
AUTOPILOT = {0: "NONE", 1: "SELF_DRIVING", 2: "AUTOSTEER", 3: "TACC"}

# field number -> (name, kind); mirrors dashcam.proto
FIELDS = {
    1: ("version", "uint"), 2: ("gear_state", "gear"), 3: ("frame_seq_no", "uint"),
    4: ("vehicle_speed_mps", "float"), 5: ("accelerator_pedal_position", "float"),
    6: ("steering_wheel_angle", "float"), 7: ("blinker_on_left", "bool"), 8: ("blinker_on_right", "bool"),
    9: ("brake_applied", "bool"), 10: ("autopilot_state", "autopilot"), 11: ("latitude_deg", "double"),
    12: ("longitude_deg", "double"), 13: ("heading_deg", "double"), 14: ("linear_acceleration_mps2_x", "double"),
    15: ("linear_acceleration_mps2_y", "double"), 16: ("linear_acceleration_mps2_z", "double"),
}
COLUMNS = ["frame", "t"] + [name for name, _ in FIELDS.values()]
_WIRE = {"uint": 0, "gear": 0, "autopilot": 0, "bool": 0, "float": 5, "double": 1}


def _varint(data: bytes, pos: int) -> tuple[int, int]:
    v = shift = 0
    while True:
        b = data[pos]
        pos += 1
        v |= (b & 0x7F) << shift
        if not b & 0x80:
            return v, pos
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


def decode_sei_metadata(payload: bytes) -> Optional[dict]:
    """Decode a SeiMetadata protobuf message. Returns None if it is not a well-formed message."""
    out: dict = {}
    pos = 0
    unknown = 0
    try:
        while pos < len(payload):
            tag, pos = _varint(payload, pos)
            num, wire = tag >> 3, tag & 7
            if num == 0:
                return None
            if wire == 0:
                val, pos = _varint(payload, pos)
            elif wire == 1:
                val = payload[pos:pos + 8]
                pos += 8
                if len(val) != 8:
                    return None
            elif wire == 5:
                val = payload[pos:pos + 4]
                pos += 4
                if len(val) != 4:
                    return None
            elif wire == 2:
                n, pos = _varint(payload, pos)
                if pos + n > len(payload):
                    return None
                val = payload[pos:pos + n]
                pos += n
            else:
                return None
            spec = FIELDS.get(num)
            if spec is None:
                unknown += 1
                continue
            name, kind = spec
            if _WIRE[kind] != wire:
                return None
            if kind == "float":
                val = struct.unpack("<f", val)[0]
            elif kind == "double":
                val = struct.unpack("<d", val)[0]
            elif kind == "bool":
                val = bool(val)
            elif kind == "gear":
                val = GEARS.get(val, f"UNKNOWN_{val}")
            elif kind == "autopilot":
                val = AUTOPILOT.get(val, f"UNKNOWN_{val}")
            out[name] = val
    except (IndexError, ValueError, struct.error):
        return None
    if not out:
        return None
    if unknown:
        out["unknown_fields"] = unknown
    return out


def sei_payload(nal: bytes) -> Optional[bytes]:
    """Protobuf payload of a Tesla SEI NAL (type 6, user_data_unregistered), per Tesla's extractor."""
    if len(nal) < 4 or nal[0] & 0x1F != 6 or nal[1] != 5:
        return None
    for i in range(3, len(nal) - 1):
        if nal[i] == 0x42:
            continue
        if nal[i] == 0x69 and i > 2:
            return strip_emulation_prevention(nal[i + 1:-1])
        break
    return None


def _nals_in(buf: bytes, nal_len: int):
    p = 0
    while p + nal_len < len(buf):
        n = int.from_bytes(buf[p:p + nal_len], "big")
        if n == 0 or p + nal_len + n > len(buf):
            return
        yield buf[p + nal_len:p + nal_len + n]
        p += nal_len + n


def extract(read: Reader, size: int) -> dict:
    """Extract per-frame telemetry. ``t`` is seconds from clip start when a sample table exists."""
    res = {"frames": [], "method": None, "video_frames": 0}
    boxes = mp4.top_level_boxes(read, size)
    mdat = next((b for b in boxes if b.type == b"mdat"), None)
    moov_box = next((b for b in boxes if b.type == b"moov" and not b.truncated), None)
    moov = mp4.parse_moov(read(moov_box.offset, moov_box.size)) if moov_box and moov_box.size <= mp4.MAX_MOOV else None
    v = moov.video if moov else None
    if v and v.codec == "h264" and v.sample_count:
        res["method"] = "sample_table"
        times = v.sample_times()
        samples = v.samples()
        res["video_frames"] = len(samples)
        for i, (off, n) in enumerate(samples):
            for nal in _nals_in(read(off, min(n, 2048)), v.nal_length_size):
                if nal[0] & 0x1F != 6:
                    continue
                payload = sei_payload(nal)
                meta = decode_sei_metadata(payload) if payload else None
                if meta:
                    res["frames"].append({"frame": i, "t": round(times[i], 4) if i < len(times) else None, **meta})
                    break
    else:
        # no usable index: walk the video itself. With an mdat box that is the media data; with no
        # container at all (a carved fragment) it is every run of well-formed NAL units found.
        res["method"] = "sequential" if mdat is not None else "nal_scan"
        spans = [(mdat.offset + mdat.header, min(mdat.end, size))] if mdat is not None else \
            [(c["start"], c["end"]) for c in scan_chains(read, size)]
        frame = 0
        for start, end in spans:
            pending = None
            for _, nal in iter_avcc_nals(read, start, end):
                t = nal[0] & 0x1F
                if t == 6:
                    payload = sei_payload(nal)
                    pending = decode_sei_metadata(payload) if payload else None
                elif t in (1, 5):
                    if pending:
                        res["frames"].append({"frame": frame, "t": None, **pending})
                    pending = None
                    frame += 1
        res["video_frames"] = frame
    return res


def summarise(frames: list[dict]) -> dict:
    """Compact description for the case database."""
    if not frames:
        return {"frames_with_telemetry": 0}
    gps = [(f["latitude_deg"], f["longitude_deg"]) for f in frames
           if f.get("latitude_deg") and f.get("longitude_deg")]
    speeds = [f["vehicle_speed_mps"] for f in frames if "vehicle_speed_mps" in f]
    s = {"frames_with_telemetry": len(frames), "gps_points": len(gps),
         "fields_seen": sorted({k for f in frames for k in f} - {"frame", "t"}),
         "gears": sorted({f["gear_state"] for f in frames if "gear_state" in f}),
         "autopilot_states": sorted({f["autopilot_state"] for f in frames if "autopilot_state" in f})}
    if speeds:
        s["max_speed_mps"] = round(max(speeds), 3)
    if gps:
        s["first_position"], s["last_position"] = list(gps[0]), list(gps[-1])
    seq = [f["frame_seq_no"] for f in frames if "frame_seq_no" in f]
    if seq:
        s["frame_seq_range"] = [min(seq), max(seq)]
    return s


def write_csv(frames: Iterable[dict], path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS + ["unknown_fields"], extrasaction="ignore", restval="")
        w.writeheader()
        for fr in frames:
            w.writerow(fr)


def write_json(frames: list[dict], path, meta: Optional[dict] = None) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"meta": meta or {}, "frames": frames}, f, indent=1)


def _points(frames: Iterable[dict]):
    for fr in frames:
        lat, lon = fr.get("latitude_deg"), fr.get("longitude_deg")
        if lat and lon and -90 <= lat <= 90 and -180 <= lon <= 180:
            yield fr, lat, lon


def write_gpx(tracks: list[dict], path) -> int:
    """tracks: [{'name', 'frames', 'start_utc': datetime|None}]. <time> is only written when
    an absolute UTC start is known for the clip; otherwise points carry no time at all."""
    n = 0
    with open(path, "w", encoding="utf-8") as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n<gpx version="1.1" creator="tdrt" '
                'xmlns="http://www.topografix.com/GPX/1/1">\n')
        for trk in tracks:
            f.write(f"<trk><name>{escape(str(trk.get('name', '')))}</name><trkseg>\n")
            start: Optional[datetime] = trk.get("start_utc")
            for fr, lat, lon in _points(trk["frames"]):
                f.write(f'<trkpt lat="{lat:.7f}" lon="{lon:.7f}">')
                if start is not None and fr.get("t") is not None:
                    ts = (start + timedelta(seconds=fr["t"])).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
                    f.write(f"<time>{ts}</time>")
                if "vehicle_speed_mps" in fr:
                    f.write(f"<extensions><speed>{fr['vehicle_speed_mps']:.3f}</speed></extensions>")
                f.write("</trkpt>\n")
                n += 1
            f.write("</trkseg></trk>\n")
        f.write("</gpx>\n")
    return n


_MAP_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>TDRT telemetry map</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>html,body,#map{height:100%;margin:0}#info{position:absolute;z-index:1000;top:8px;right:8px;
background:#fff;padding:6px 10px;font:13px sans-serif;border-radius:4px;max-width:40%}</style></head>
<body><div id="map"></div><div id="info">Map tiles load from openstreetmap.org; the track data is
embedded in this file. Click a point for telemetry.</div><script>
const tracks = __DATA__;
const map = L.map('map');
L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',{maxZoom:19,
  attribution:'&copy; OpenStreetMap contributors'}).addTo(map);
const colours=['#d62728','#1f77b4','#2ca02c','#ff7f0e','#9467bd','#8c564b'];
let bounds=[];
tracks.forEach((t,i)=>{ if(!t.points.length) return;
  const ll=t.points.map(p=>[p[0],p[1]]); bounds=bounds.concat(ll);
  L.polyline(ll,{color:colours[i%colours.length],weight:4}).addTo(map).bindPopup(t.name);
  t.points.filter((p,j)=>j%t.step===0).forEach(p=>L.circleMarker([p[0],p[1]],{radius:3,
    color:colours[i%colours.length]}).addTo(map).bindPopup(
    `<b>${t.name}</b><br>t=${p[2]} s<br>speed=${p[3]===null?'n/a':(p[3]*3.6).toFixed(1)+' km/h'}`+
    `<br>heading=${p[4]===null?'n/a':p[4].toFixed(1)}`)); });
if(bounds.length) map.fitBounds(bounds); else map.setView([0,0],2);
</script></body></html>"""


def write_map_html(tracks: list[dict], path) -> int:
    data = []
    total = 0
    for trk in tracks:
        pts = [[round(lat, 7), round(lon, 7), fr.get("t"), fr.get("vehicle_speed_mps"), fr.get("heading_deg")]
               for fr, lat, lon in _points(trk["frames"])]
        total += len(pts)
        data.append({"name": escape(str(trk.get("name", ""))), "points": pts, "step": max(1, len(pts) // 60)})
    with open(path, "w", encoding="utf-8") as f:
        f.write(_MAP_HTML.replace("__DATA__", json.dumps(data).replace("</", "<\\/")))
    return total
