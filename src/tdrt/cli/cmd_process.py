"""tdrt decrypt / validate / repair / metadata"""
from __future__ import annotations

import json
import os
import sys

from ..util import mask_vin
from .common import add_source, need_recordings, open_case


def _say(msg: str) -> None:
    print(f"  {msg}", flush=True)


def cmd_decrypt(args) -> int:
    from ..decryption.batch import decrypt_case, have_token_hint
    from ..decryption.keys import obtain_token
    case = open_case(args)
    try:
        need_recordings(case)
        token = None
        if not args.offline:
            token = obtain_token(args.token_file, prompt=False)
            if not token and args.sign_in:
                from ..decryption.signin import sign_in
                token = sign_in(on_status=_say)
            elif not token and sys.stdin.isatty() and not args.no_prompt:
                token = obtain_token(prompt=True)
        stats = decrypt_case(case, token=token, vin=args.vin, workers=args.workers, only_ids=args.id or None,
                             import_keys=args.import_keys, store_keys=not args.no_store_keys, redo=args.redo,
                             base_url=args.key_service_url, allow_non_tesla_host=args.allow_non_tesla_host,
                             batch_size=args.batch_size, keys_only=args.keys_only, progress=_say)
        shown = dict(stats, vins=stats["vins"] if args.show_vin else [mask_vin(v) for v in stats["vins"]])
        if args.json:
            print(json.dumps(shown, indent=2))
            return 0
        s = stats
        print(f"encrypted recordings: {s['encrypted_recordings']} "
              f"({s['duplicates_skipped']} second entries for the same file, {s['already_done']} already decrypted)")
        if shown["vins"]:
            print("vehicle(s): " + ", ".join(shown["vins"]))
        print(f"1. keys:       {s['keys_already_stored'] + s['keys_fetched']} available "
              f"({s['keys_fetched']} fetched now), {s['keys_unavailable']} refused or unavailable, "
              f"{s['keys_not_requested']} not requested, {s['vehicle_only']} in-vehicle key only, "
              f"{s['header_unusable']} with an unusable header")
        if s.get("keys_only"):
            print(f"2. decryption: not run (--keys-only). {s['keys_available']} recordings have a stored key; "
                  "decrypt them any time with 'tdrt decrypt --offline' (no token needed)")
        else:
            print(f"2. decryption: {s['decrypted_ok']} complete, {s['decrypted_partial']} partial, "
                  f"{s['decrypt_failed']} failed")
            print(f"3. validation: {s['validated_ok']} decrypted recordings pass structural MP4 validation")
        if s.get("key_service_error"):
            print(f"key service: {s['key_service_error']}")
        if s["keys_not_requested"] and not token:
            print("\n" + have_token_hint())
        return 0
    finally:
        case.close()


def cmd_validate(args, repair: bool = False) -> int:
    from ..video import ffmpeg
    from ..video.pipeline import repair_case, validate_case
    case = open_case(args)
    try:
        need_recordings(case)
        v = validate_case(case, decode=args.decode, thumbs=args.thumbs, redo=args.redo, progress=_say)
        r = repair_case(case, redo=args.redo, progress=_say) if repair else None
        if args.json:
            print(json.dumps({"validate": v, "repair": r} if repair else v, indent=2))
            return 0
        print(f"validated {v['checked']} viewable clips: {v['valid']} valid, {v['truncated']} truncated, "
              f"{v['no_moov']} without index, {v['corrupt']} corrupt, {v['not_mp4']} not MP4; "
              f"{v['duplicates']} newly marked as duplicates")
        if args.decode:
            print(f"decode test: {v['decode_ok']} of {v['decode_tested']} decode without error")
        if args.thumbs:
            print(f"thumbnails: {v['thumbnails']} in {os.path.join(args.case, 'thumbs')}")
        if (args.decode or args.thumbs) and not ffmpeg.available():
            print("FFmpeg not found (install it, set TDRT_FFMPEG, or 'pip install tdrt[ffmpeg]'); "
                  "decode tests and thumbnails were skipped")
        if r is not None:
            print(f"repair: {r['candidates']} damaged recordings examined: {r['repaired_playable']} with a playable "
                  f"result, {r['stream_only']} with a raw video stream only, {r['nothing_salvaged']} with nothing "
                  f"salvageable")
            print(f"repaired outputs are in {os.path.join(args.case, 'repaired')}; originals are unchanged")
            if not ffmpeg.available():
                print("FFmpeg not found: salvaged streams were not remuxed or decode-checked")
        return 0
    finally:
        case.close()


def cmd_repair(args) -> int:
    return cmd_validate(args, repair=True)


def cmd_metadata(args) -> int:
    from ..telemetry.pipeline import extract_case
    case = open_case(args)
    try:
        need_recordings(case)
        s = extract_case(case, redo=args.redo, progress=_say)
        if args.json:
            print(json.dumps(s, indent=2))
            return 0
        print(f"examined {s['clips_examined']} clips: {s['clips_with_telemetry']} carry telemetry "
              f"({s['frames_with_telemetry']} frames, {s['gps_points']} GPS points); "
              f"{s['clips_still_encrypted']} still encrypted and not examined")
        print(f"per-clip CSV/JSON in {os.path.join(args.case, 'telemetry')}"
              + ("; combined: " + ", ".join(s["outputs"]) if s["outputs"] else ""))
        print(s["note"])
        return 0
    finally:
        case.close()


def register(sub) -> None:
    p = sub.add_parser("decrypt", help="fetch authorised keys and decrypt encrypted recordings locally")
    add_source(p)
    p.add_argument("--vin", help="VIN, only needed when a container's own VIN field is unreadable")
    p.add_argument("--token-file", help="file holding the Tesla bearer token (or set TDRT_TESLA_TOKEN)")
    p.add_argument("--no-prompt", action="store_true", help="never ask for the token interactively")
    p.add_argument("--sign-in", action="store_true",
                   help="open Tesla's sign-in page in a browser window and use the token from that session")
    p.add_argument("--keys-only", action="store_true",
                   help="fetch and store the keys but do not decrypt yet (decrypt later with --offline)")
    p.add_argument("--offline", action="store_true", help="do not contact Tesla; use stored / imported keys only")
    p.add_argument("--import-keys", metavar="JSON", help="import keys from a {file_id: key} JSON file")
    p.add_argument("--no-store-keys", action="store_true", help="keep fetched keys in memory only")
    p.add_argument("--id", type=int, action="append", help="only this recording id (repeatable)")
    p.add_argument("--workers", type=int, default=min(8, os.cpu_count() or 4))
    p.add_argument("--batch-size", type=int, default=20, help="files per key request")
    p.add_argument("--redo", action="store_true", help="decrypt again even if a decrypted copy exists")
    p.add_argument("--show-vin", action="store_true", help="print VINs in full")
    p.add_argument("--key-service-url", help="override the key service base URL (testing)")
    p.add_argument("--allow-non-tesla-host", action="store_true",
                   help="permit a key service that is not https://*.tesla.com (testing against a mock only)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_decrypt)

    for name, func, text in (("validate", cmd_validate, "structural (and optional decode) validation of viewable video"),
                             ("repair", cmd_repair, "validate, then salvage video from damaged recordings")):
        p = sub.add_parser(name, help=text)
        add_source(p)
        p.add_argument("--decode", action="store_true", help="also decode every clip with FFmpeg")
        p.add_argument("--thumbs", action="store_true", help="extract a preview thumbnail per clip")
        p.add_argument("--redo", action="store_true")
        p.add_argument("--json", action="store_true")
        p.set_defaults(func=func)

    p = sub.add_parser("metadata", help="extract embedded vehicle telemetry (CSV / JSON / GPX / map)")
    add_source(p)
    p.add_argument("--redo", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_metadata)
