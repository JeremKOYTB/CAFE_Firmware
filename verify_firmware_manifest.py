import argparse
import hashlib
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import requests

from wiiu_constants import CDN_HOSTS, CDN_PATH, WIIU_BOOT1_TID, normalize_tid
from wiiu_crypto_nus import parse_tmd
from wiiu_nand import parse_ticket_bucket_versions, parse_versions_bin_bytes, scan_raw_nand_titles
from wiiu_packager_dat import build_all_waves_plan

PARTS = (
    ("MLC", os.path.join("MLC", "sys", "title")),
    ("SLC", os.path.join("SLC", "sys", "title")),
    ("vWii", os.path.join("SLCCMPT", "title")),
)
VWII_DUMP_TO_NUS = (("00000001", "00000007"), ("00010002", "00070002"), ("00010008", "00070008"))
FACTORY_ONLY = {"0007000248435445"}


def nus_tid(part: str, tid: str) -> str:
    if part == "vWii":
        for a, b in VWII_DUMP_TO_NUS:
            if tid.startswith(a):
                return b + tid[8:]
    return tid


def scan_dump(root: str) -> Dict[str, dict]:
    titles: Dict[str, dict] = {}
    for part, sub in PARTS:
        base_dir = os.path.join(root, sub)
        if not os.path.isdir(base_dir):
            continue
        for dp, _dn, fn in os.walk(base_dir):
            if "title.tmd" not in fn:
                continue
            with open(os.path.join(dp, "title.tmd"), "rb") as fh:
                raw = fh.read()
            tmd = parse_tmd(raw)
            tid = nus_tid(part, f"{tmd.title_id:016x}")
            titles[f"{part}/{tid}"] = {
                "version": tmd.title_version,
                "tmd_sha256": hashlib.sha256(raw).hexdigest(),
                "contents": [
                    {"id": c.id, "index": c.index, "type": c.type, "size": c.size, "sha1": c.hash.hex()}
                    for c in tmd.contents
                ],
            }
    return dict(sorted(titles.items()))


def scan_versions_bin(root: str) -> Dict[str, int]:
    path = os.path.join(root, "SLC", "sys", "security", "versions.bin")
    if not os.path.isfile(path):
        return {}
    with open(path, "rb") as fh:
        return dict(sorted(parse_versions_bin_bytes(fh.read()).items()))


def scan_sys_tickets(root: str) -> Dict[str, int]:
    base = os.path.join(root, "SLC", "sys", "rights", "ticket", "sys")
    if not os.path.isdir(base):
        return {}
    out: Dict[str, int] = {}
    for dp, _dn, fn in os.walk(base):
        for name in sorted(fn):
            if name.lower().endswith(".tik"):
                with open(os.path.join(dp, name), "rb") as fh:
                    out.update(parse_ticket_bucket_versions(fh.read()))
    return dict(sorted(out.items()))


def write_manifest(
    path: str,
    tag: str,
    titles: Dict[str, dict],
    versions_bin: Dict[str, int],
    sys_tickets: Optional[Dict[str, int]] = None,
    seeprom_boot1: Optional[int] = None,
) -> None:
    lines = [
        "[meta]",
        f"tag={tag}",
        "source=authentic console dump (TMDs, versions.bin, system ticket versions, and boot1 version; no console-unique data)",
    ]
    if seeprom_boot1 is not None:
        lines.append(f"seeprom_boot1_version={seeprom_boot1}")
    lines.append("")
    lines.append("[versions_bin]")
    for tid, ver in sorted(versions_bin.items()):
        lines.append(f"{tid}\t{ver}")
    lines.append("")
    lines.append("[sys_tickets]")
    for tid, ver in sorted((sys_tickets or {}).items()):
        lines.append(f"{tid}\t{ver}")
    lines.append("")
    lines.append("[titles]")
    for key, info in sorted(titles.items()):
        lines.append(f"{key}\t{info['version']}\t{info['tmd_sha256']}")
    lines.append("")
    lines.append("[contents]")
    for key, info in sorted(titles.items()):
        for c in info["contents"]:
            lines.append(f"{key}\t{c['id']:08x}\t{c['index']}\t{c['type']}\t{c['size']}\t{c['sha1']}")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def read_manifest(path: str) -> dict:
    meta: Dict[str, str] = {}
    versions_bin: Dict[str, int] = {}
    sys_tickets: Dict[str, int] = {}
    titles: Dict[str, dict] = {}
    section = ""
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
                continue
            if section == "meta":
                if "=" in line:
                    k, v = line.split("=", 1)
                    meta[k] = v
            elif section == "versions_bin":
                tid, ver = line.split("\t", 1)
                versions_bin[tid] = int(ver)
            elif section == "sys_tickets":
                tid, ver = line.split("\t", 1)
                sys_tickets[tid] = int(ver)
            elif section == "titles":
                key, ver, tmd_sha = line.split("\t", 2)
                titles[key] = {"version": int(ver), "tmd_sha256": tmd_sha, "contents": []}
            elif section == "contents":
                key, cid_hex, cidx, ctype, csize, csha1 = line.split("\t", 5)
                if key in titles:
                    titles[key]["contents"].append({
                        "id": int(cid_hex, 16),
                        "index": int(cidx),
                        "type": int(ctype),
                        "size": int(csize),
                        "sha1": csha1,
                    })
    boot1_val = int(meta["seeprom_boot1_version"]) if "seeprom_boot1_version" in meta else None
    return {
        "tag": meta["tag"],
        "source": meta.get("source", ""),
        "seeprom_boot1_version": boot1_val,
        "versions_bin": versions_bin,
        "sys_tickets": sys_tickets,
        "titles": titles,
    }


def cmd_build(args: argparse.Namespace) -> None:
    seeprom_boot1: Optional[int] = None
    if args.nand_dir:
        scanned = scan_raw_nand_titles(Path(args.nand_dir))
        titles = scanned["titles"]
        versions_bin = scanned["versions_bin"]
        sys_tickets = scanned.get("sys_tickets", {})
        sinfo = scanned.get("seeprom", {})
        if sinfo.get("boot1_copy0_crc_ok"):
            seeprom_boot1 = int(sinfo["boot1_copy0_version"])
    elif args.dump:
        titles = scan_dump(args.dump)
        versions_bin = scan_versions_bin(args.dump)
        sys_tickets = scan_sys_tickets(args.dump)
    else:
        raise ValueError("Provide either --dump or --nand-dir")

    write_manifest(args.out, args.tag, titles, versions_bin, sys_tickets=sys_tickets, seeprom_boot1=seeprom_boot1)
    print(
        f"Manifest written: {args.out} ({len(titles)} titles, {len(versions_bin)} versions.bin, {len(sys_tickets)} sys_tickets)",
        flush=True,
    )


def plan_for_tag(tag: str) -> Dict[str, int]:
    head = tag.split("-")[0]
    suffix = head[-1].upper() if head[-1].isalpha() else "U"
    region = {"E": "EUR", "U": "USA", "J": "JPN"}[suffix]
    waves = build_all_waves_plan("tid,region,t,u\n", target_filter=tag, regions_filter=[region])
    plan: Dict[str, int] = {}
    for entry in waves[0]["entries"]:
        for part, lst in entry["partitions"].items():
            for tid, ver in lst:
                plan[f"{part}/{normalize_tid(tid)}"] = ver
    return plan


def _tmd_len(b: bytes) -> int:
    ver = b[0x180]
    n = int.from_bytes(b[0x1DE:0x1E0], "big")
    return (0xB04 + n * 0x30) if ver == 1 else (0x1E4 + n * 0x24)


def _check_single_nus_tmd(session: requests.Session, item: Tuple[str, dict]) -> Tuple[str, bool, str]:
    k, v = item
    tid = k.split("/")[1]
    tmd = None
    for host in CDN_HOSTS:
        try:
            r = session.get(f"http://{host}{CDN_PATH}/{tid}/tmd.{v['version']}", timeout=15)
            if r.status_code == 200:
                tmd = r.content
                break
        except requests.RequestException:
            continue
    if tmd is None:
        return k, False, f"[NUS  ] {k} v{v['version']} not downloadable"
    if v.get("tmd_sha256") and hashlib.sha256(tmd[: _tmd_len(tmd)]).hexdigest() != v["tmd_sha256"]:
        return k, False, f"[NUS  ] {k} v{v['version']} TMD differs from console dump"
    return k, True, ""


def cmd_check(args: argparse.Namespace) -> None:
    man = read_manifest(args.manifest)
    truth = {k: v["version"] for k, v in man["titles"].items()}
    plan = plan_for_tag(man["tag"])
    errors = 0

    seep_boot1 = man.get("seeprom_boot1_version")
    if seep_boot1 is not None:
        boot1_key = f"SLC/{WIIU_BOOT1_TID}"
        if boot1_key in plan:
            if plan[boot1_key] == seep_boot1:
                print(f"[PROOF] {boot1_key} v{seep_boot1} confirmed by console SEEPROM boot1_params", flush=True)
            else:
                print(f"[SEEP ] {boot1_key}: plan v{plan[boot1_key]} != SEEPROM v{seep_boot1}", flush=True)
                errors += 1

    for tid, ver in sorted(man.get("versions_bin", {}).items()):
        part_key = f"SLC/{tid}" if f"SLC/{tid}" in plan else (f"MLC/{tid}" if f"MLC/{tid}" in plan else f"SLC/{tid}")
        if part_key in truth:
            if truth[part_key] != ver:
                print(f"[VBIN ] {part_key}: TMD v{truth[part_key]} != versions.bin v{ver}", flush=True)
                errors += 1
        elif part_key in plan:
            if plan[part_key] == ver:
                print(f"[PROOF] {part_key} v{ver} confirmed by console versions.bin", flush=True)
                truth[part_key] = ver
            else:
                print(f"[VBIN ] {part_key}: plan v{plan[part_key]} != versions.bin v{ver}", flush=True)
                errors += 1

    for tid, ver in sorted(man.get("sys_tickets", {}).items()):
        part_key = f"SLC/{tid}" if f"SLC/{tid}" in plan else (f"MLC/{tid}" if f"MLC/{tid}" in plan else f"SLC/{tid}")
        if part_key in truth:
            if truth[part_key] != ver:
                print(f"[TIK  ] {part_key}: dump v{truth[part_key]} != sys ticket v{ver}", flush=True)
                errors += 1
        elif part_key in plan:
            if plan[part_key] == ver:
                print(f"[PROOF] {part_key} v{ver} confirmed by console SLC system ticket", flush=True)
                truth[part_key] = ver
            else:
                print(f"[TIK  ] {part_key}: plan v{plan[part_key]} != sys ticket v{ver}", flush=True)
                errors += 1

    for k in sorted(set(plan) - set(truth)):
        print(f"[EXTRA] {k} v{plan[k]} is planned but absent from console dump", flush=True)
        errors += 1

    for k in sorted(set(truth) - set(plan)):
        if k.split("/")[1] in FACTORY_ONLY:
            print(f"[NOTE ] {k} v{truth[k]} is in console dump but factory-only (not on NUS)", flush=True)
        else:
            print(f"[MISS ] {k} v{truth[k]} is in console dump but missing from plan", flush=True)
            errors += 1

    for k in sorted(set(plan) & set(truth)):
        if plan[k] != truth[k]:
            print(f"[VER  ] {k}: plan v{plan[k]} != dump v{truth[k]}", flush=True)
            errors += 1

    if args.nus:
        items = [(k, v) for k, v in sorted(man["titles"].items()) if k.split("/")[1] not in FACTORY_ONLY]
        extra_proven = [
            (k, {"version": truth[k], "tmd_sha256": ""})
            for k in sorted(set(truth) - set(man["titles"]))
            if k.split("/")[1] not in FACTORY_ONLY
        ]
        all_items = items + extra_proven
        session = requests.Session()
        ok = 0
        try:
            with ThreadPoolExecutor(max_workers=16) as pool:
                for _k, matched, msg in pool.map(lambda it: _check_single_nus_tmd(session, it), all_items):
                    if matched:
                        ok += 1
                    else:
                        print(msg, flush=True)
                        errors += 1
        finally:
            session.close()
        print(f"NUS check: {ok}/{len(all_items)} TMD(s) verified against Nintendo CDN ({len(items)} byte-identical)", flush=True)

    print("RESULT:", "OK - plan matches authentic console dump" if errors == 0 else f"{errors} problem(s)", flush=True)
    sys.exit(1 if errors else 0)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build and verify console-backed Wii U firmware manifests.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="Build a .manifest file from an extracted dump or raw NAND directory.")
    b.add_argument("--dump", help="Path to extracted dump folder (MLC/SLC/SLCCMPT).")
    b.add_argument("--nand-dir", help="Path to raw NAND dump folder (MLC.BIN, SLC.BIN, SLCCMPT.BIN, otp.bin, seeprom.bin).")
    b.add_argument("--tag", required=True, help="Regional firmware tag (e.g. 1.0.2U).")
    b.add_argument("--out", required=True, help="Output .manifest path.")
    b.set_defaults(fn=cmd_build)

    c = sub.add_parser("check", help="Check firmware plan (and optionally NUS TMDs) against a console .manifest.")
    c.add_argument("--manifest", required=True, help="Path to .manifest file.")
    c.add_argument("--nus", action="store_true", help="Also verify every TMD against Nintendo CDN.")
    c.set_defaults(fn=cmd_check)

    args = parser.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
