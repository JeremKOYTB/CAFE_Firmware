import os
from typing import Dict, List, Optional, Tuple

from wiiu_constants import AUTHENTIC_BUILDS_BY_REGION, REGION_SUFFIX, format_regional_tag
from wiiu_packager_dat import build_wave_release_notes

PARTS = ("SLC", "MLC", "vWii")
MANIFEST_EXT = ".tsv"


def manifest_path(directory: str, reg_tag: str) -> str:
    return os.path.join(directory, f"{reg_tag}{MANIFEST_EXT}")


def write_build_manifest(
    directory: str,
    entry: dict,
    titles_by_part: Dict[str, List[Tuple[str, int, str]]],
    build_date: Optional[str],
) -> str:
    os.makedirs(directory, exist_ok=True)
    lines = [
        f"reg_tag={entry['reg_tag']}",
        f"wave_tag={entry['wave_tag']}",
        f"region={entry['region']}",
        f"fw_str={entry['fw_str']}",
        f"pre_prefix={entry['pre_prefix']}",
        f"build_date={build_date or ''}",
        "",
    ]
    for part in PARTS:
        for tid, version, name in titles_by_part.get(part, []):
            lines.append(f"{part}\t{tid}\t{int(version)}\t{name}")
    path = manifest_path(directory, entry["reg_tag"])
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    return path


def load_build_manifest(directory: str, reg_tag: str) -> Optional[dict]:
    path = manifest_path(directory, reg_tag)
    if not os.path.isfile(path):
        return None
    meta: Dict[str, str] = {}
    titles: Dict[str, List[Tuple[str, int, str]]] = {part: [] for part in PARTS}
    in_body = False
    with open(path, "r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.rstrip("\r\n")
            if not in_body:
                if line == "":
                    in_body = True
                    continue
                if "=" in line:
                    key, val = line.split("=", 1)
                    meta[key] = val
            elif line:
                parts = line.split("\t", 3)
                if len(parts) == 4 and parts[0] in titles:
                    titles[parts[0]].append((parts[1], int(parts[2]), parts[3]))
    return {
        "reg_tag": meta["reg_tag"],
        "wave_tag": meta["wave_tag"],
        "region": meta["region"],
        "fw_str": meta["fw_str"],
        "pre_prefix": meta.get("pre_prefix", ""),
        "build_date": meta.get("build_date") or None,
        "titles": titles,
    }


def manifest_versions(manifest: dict) -> Dict[str, int]:
    return {tid: int(version) for part in PARTS for tid, version, _name in manifest["titles"][part]}


def previous_build_tag(region: str, fw_str: str, pre_prefix: str) -> Optional[str]:
    builds = AUTHENTIC_BUILDS_BY_REGION[region]
    for index, (fw, pre, _vdata) in enumerate(builds):
        if fw == fw_str and pre == pre_prefix:
            if index == 0:
                return None
            prev_fw, prev_pre, _ = builds[index - 1]
            return format_regional_tag(prev_fw, REGION_SUFFIX[region], prev_pre)
    raise KeyError(f"{fw_str} {pre_prefix} is not a known build for {region}")


def finalize_wave_notes(directory: str, wave_tag: str) -> Tuple[str, str]:
    results: List[dict] = []
    for name in sorted(os.listdir(directory)):
        if not name.endswith(MANIFEST_EXT):
            continue
        manifest = load_build_manifest(directory, name[: -len(MANIFEST_EXT)])
        if manifest is None or manifest["wave_tag"] != wave_tag:
            continue
        previous_tag = previous_build_tag(manifest["region"], manifest["fw_str"], manifest["pre_prefix"])
        if previous_tag is None:
            prev_versions: Optional[Dict[str, int]] = {}
        else:
            previous = load_build_manifest(directory, previous_tag)
            prev_versions = manifest_versions(previous) if previous else None
        results.append({
            "region": manifest["region"],
            "reg_tag": manifest["reg_tag"],
            "zip_name": "",
            "zip_sha256": "",
            "ext_zip_name": "",
            "ext_zip_sha256": "",
            "identity": {"latest_build_date": manifest.get("build_date")},
            "titles_by_part": {
                part: [(tid, int(version), title_name) for tid, version, title_name in manifest["titles"][part]]
                for part in PARTS
            },
            "prev_versions": prev_versions,
        })
    if not results:
        raise FileNotFoundError(f"No build manifest found for wave {wave_tag} in {directory}")
    return build_wave_release_notes(wave_tag, results)
