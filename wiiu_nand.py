from __future__ import annotations

import argparse
import hashlib
import os
import re
import struct
import sys
import time
import xml.etree.ElementTree as ET
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from wiiu_constants import (
    EXTRA_KEY_ENV_SHA1,
    FST_MAGIC,
    OTP_COMMON_KEY_OFFSET,
    WIIU_COMMON_KEY_SHA1,
)
from wiiu_crypto_nus import parse_tmd

SECTOR_SIZE_DEFAULT = 0x200
PHYSICAL_BLOCK_SIZE = 0x2000
LOG2_PHYSICAL_BLOCK = 13
WFS_VERSION = 0x01010800
WFS_EPOCH_OFFSET = 946684800

RECOVERY_USR_CANDIDATES = (0x800, 0x1000)
RECOVERY_SYS_CANDIDATES = (
    ("sys", 0x342000),
    ("sys_boot", 0x33EC00),
)

OTP_MIN_SIZE = 0x400
OTP_WII_COMMON_KEY_OFFSET = 0x014
OTP_VWII_NAND_KEY_OFFSET = 0x058
OTP_SEEPROM_KEY_OFFSET = 0x0A0
OTP_VWII_COMMON_KEY_OFFSET = 0x0D0
OTP_SLC_KEY_OFFSET = 0x170
OTP_MLC_KEY_OFFSET = 0x180

SEEPROM_SIZE = 0x200
SEEPROM_BOOT_PARAMS_OFFSETS = (0x1C0, 0x1D0, 0x1E0)


def _align_pow2(n: int) -> int:
    return 1 if n <= 1 else (1 << (n - 1).bit_length())


def parse_nintendo_xml_bytes(raw_bytes: bytes) -> ET.Element:
    text = raw_bytes.rstrip(b"\x00").strip().decode("utf-8", errors="replace")
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        sanitized = re.sub(r"<(/?)(\d)", r"<\1_\2", text)
        sanitized = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", sanitized)
        sanitized = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", sanitized)
        return ET.fromstring(sanitized)


def decompress_yaz0(data: bytes) -> bytes:
    if len(data) < 16 or data[:4] != b"Yaz0":
        raise ValueError("Invalid Yaz0 header")
    uncompressed_size = struct.unpack_from(">I", data, 4)[0]
    out = bytearray()
    src = 16
    code = 0
    bits = 0
    n_data = len(data)

    while len(out) < uncompressed_size:
        if bits == 0:
            if src >= n_data:
                raise ValueError("Premature end of Yaz0 stream")
            code = data[src]
            src += 1
            bits = 8
        if code & 0x80:
            if src >= n_data:
                raise ValueError("Missing literal byte in Yaz0 stream")
            out.append(data[src])
            src += 1
        else:
            if src + 1 >= n_data:
                raise ValueError("Truncated back-reference in Yaz0 stream")
            b1 = data[src]
            b2 = data[src + 1]
            src += 2
            dist = ((b1 & 0x0F) << 8) | b2
            n = b1 >> 4
            if n == 0:
                if src >= n_data:
                    raise ValueError("Missing extended length byte in Yaz0 stream")
                length = data[src] + 0x12
                src += 1
            else:
                length = n + 2
            copy_src = len(out) - (dist + 1)
            if copy_src < 0:
                raise ValueError("Negative back-reference offset in Yaz0 stream")
            for _ in range(length):
                out.append(out[copy_src])
                copy_src += 1
        code <<= 1
        bits -= 1
    return bytes(out)


def decompress_zlb(data: bytes) -> bytes:
    if data[:4] == b"ZLB\x00":
        for hdr_len in (16, 8):
            try:
                return zlib.decompress(data[hdr_len:])
            except zlib.error:
                continue
    for off in range(min(32, len(data) - 2)):
        if data[off] == 0x78 and data[off + 1] in (0x01, 0x5E, 0x9C, 0xDA):
            try:
                return zlib.decompress(data[off:])
            except zlib.error:
                continue
    return zlib.decompress(data)


def verify_rpx_rpl_bytes(data: bytes) -> None:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("Invalid ELF header")
    e_shoff = struct.unpack_from(">I", data, 32)[0]
    e_shentsize, e_shnum = struct.unpack_from(">HH", data, 46)
    if e_shentsize != 0x28 or e_shoff + e_shentsize * e_shnum > len(data):
        raise ValueError("ELF section table out of bounds")
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_type, sh_flags, _, sh_offset, sh_size = struct.unpack_from(">IIIII", data, off + 4)
        if (sh_flags & 0x08000000) and sh_size > 4 and sh_type != 8:
            if sh_offset + sh_size > len(data):
                raise ValueError(f"Section {i} truncated")
            expected_len = struct.unpack_from(">I", data, sh_offset)[0]
            inflated = zlib.decompress(data[sh_offset + 4 : sh_offset + sh_size])
            if len(inflated) != expected_len:
                raise ValueError(f"Section {i} decompressed size mismatch ({len(inflated)} != {expected_len})")


def verify_archive_or_executable(name: str, data: bytes) -> Optional[str]:
    ext = Path(name).suffix.lower()
    if ext == ".xml":
        parse_nintendo_xml_bytes(data)
        return "xml"
    if ext == ".szs":
        decompress_yaz0(data)
        return "szs"
    if ext == ".zlb":
        decompress_zlb(data)
        return "zlb"
    if ext in (".pack", ".arc"):
        raw = data
        if raw[:4] == b"Yaz0":
            raw = decompress_yaz0(raw)
        elif raw[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
            raw = zlib.decompress(raw)
        if raw[:4] not in (b"SARC", b"U\xaa8-"):
            raise ValueError(f"Unexpected archive magic: {raw[:4]!r}")
        return "arc"
    if ext in (".rpx", ".rpl"):
        verify_rpx_rpl_bytes(data)
        return "rpx_rpl"
    return None


@dataclass(slots=True)
class OtpKeys:
    wiiu_common_key: bytes
    vwii_common_key: bytes
    wii_common_key: bytes
    seeprom_key: bytes
    slc_key: bytes
    mlc_key: bytes
    vwii_nand_key: bytes
    console_mode: str
    common_keys_verified: bool


def extract_nand_keys_from_otp(otp_path: Path) -> OtpKeys:
    data = otp_path.read_bytes()
    if len(data) < OTP_MIN_SIZE:
        raise ValueError(f"OTP image too small ({len(data)} bytes, expected >= {OTP_MIN_SIZE})")

    wiiu_ck = data[OTP_COMMON_KEY_OFFSET : OTP_COMMON_KEY_OFFSET + 16]
    vwii_ck = data[OTP_VWII_COMMON_KEY_OFFSET : OTP_VWII_COMMON_KEY_OFFSET + 16]
    wii_ck = data[OTP_WII_COMMON_KEY_OFFSET : OTP_WII_COMMON_KEY_OFFSET + 16]

    ck_ok = (
        hashlib.sha1(wiiu_ck).hexdigest() == WIIU_COMMON_KEY_SHA1
        and hashlib.sha1(vwii_ck).hexdigest() == EXTRA_KEY_ENV_SHA1["VWII_COMMON_KEY"]
        and hashlib.sha1(wii_ck).hexdigest() == EXTRA_KEY_ENV_SHA1["WII_COMMON_KEY"]
    )

    sec_lvl = int.from_bytes(data[0x020:0x024], "big")
    if sec_lvl == 0:
        mode = "Factory"
    elif (sec_lvl & 0x18000000) == 0x08000000:
        mode = "Devkit"
    else:
        mode = "Retail"

    return OtpKeys(
        wiiu_common_key=wiiu_ck,
        vwii_common_key=vwii_ck,
        wii_common_key=wii_ck,
        seeprom_key=data[OTP_SEEPROM_KEY_OFFSET : OTP_SEEPROM_KEY_OFFSET + 16],
        slc_key=data[OTP_SLC_KEY_OFFSET : OTP_SLC_KEY_OFFSET + 16],
        mlc_key=data[OTP_MLC_KEY_OFFSET : OTP_MLC_KEY_OFFSET + 16],
        vwii_nand_key=data[OTP_VWII_NAND_KEY_OFFSET : OTP_VWII_NAND_KEY_OFFSET + 16],
        console_mode=mode,
        common_keys_verified=ck_ok,
    )


def _seeprom_block_crc_ok(block: bytes) -> bool:
    if len(block) != 16:
        return False
    stored = struct.unpack_from(">I", block, 12)[0]
    return (zlib.crc32(block[:12]) & 0xFFFFFFFF) == stored


def decrypt_seeprom_bytes(raw: bytes, seeprom_key: Optional[bytes] = None) -> Tuple[bytes, bool]:
    if len(raw) < SEEPROM_SIZE:
        raise ValueError(f"SEEPROM image too small ({len(raw)} bytes, expected >= {SEEPROM_SIZE})")
    buf = bytearray(raw[:SEEPROM_SIZE])
    if all(_seeprom_block_crc_ok(bytes(buf[off : off + 16])) for off in SEEPROM_BOOT_PARAMS_OFFSETS):
        return bytes(buf), False
    if seeprom_key is None or len(seeprom_key) != 16:
        raise ValueError("Encrypted SEEPROM requires a 16-byte SEEPROM key from otp.bin")
    algo = algorithms.AES(seeprom_key)
    for off in SEEPROM_BOOT_PARAMS_OFFSETS:
        dec = Cipher(algo, modes.ECB()).decryptor()
        buf[off : off + 16] = dec.update(bytes(buf[off : off + 16])) + dec.finalize()
    return bytes(buf), True


def parse_seeprom_info(seeprom_path: Path, seeprom_key: Optional[bytes] = None) -> dict:
    dec, was_encrypted = decrypt_seeprom_bytes(seeprom_path.read_bytes(), seeprom_key=seeprom_key)
    board_type, board_rev, boot_src, ddr3_size_mb, ddr3_speed = struct.unpack_from(">HHHHH", dec, 0x042)
    console_type = struct.unpack_from(">H", dec, 0x05C)[0]

    b0_cfg0, b0_cfg1, b0_nand_cfg, b0_nand_bank = struct.unpack_from(">HHII", dec, 0x1C0)
    b1_ver0, b1_sec0 = struct.unpack_from(">HH", dec, 0x1D0)
    b1_ver1, b1_sec1 = struct.unpack_from(">HH", dec, 0x1E0)

    return {
        "was_encrypted": was_encrypted,
        "board_type": f"0x{board_type:04X}",
        "board_revision": f"0x{board_rev:04X}",
        "boot_source": f"0x{boot_src:04X}",
        "ddr3_size_mb": ddr3_size_mb,
        "ddr3_speed_code": f"0x{ddr3_speed:04X}",
        "console_type": f"0x{console_type:04X}",
        "boot0_config_crc_ok": _seeprom_block_crc_ok(dec[0x1C0:0x1D0]),
        "boot0_config0": f"0x{b0_cfg0:04X}",
        "boot0_config1": f"0x{b0_cfg1:04X}",
        "boot0_nand_config": f"0x{b0_nand_cfg:08X}",
        "boot0_nand_bank": f"0x{b0_nand_bank:08X}",
        "boot1_copy0_version": b1_ver0,
        "boot1_copy0_sector": b1_sec0,
        "boot1_copy0_crc_ok": _seeprom_block_crc_ok(dec[0x1D0:0x1E0]),
        "boot1_copy1_version": b1_ver1,
        "boot1_copy1_sector": b1_sec1,
        "boot1_copy1_crc_ok": _seeprom_block_crc_ok(dec[0x1E0:0x1F0]),
    }


def parse_versions_bin_bytes(data: bytes) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for off in range(0x40, len(data) - 15, 16):
        entry = data[off : off + 16]
        if entry == b"\xff" * 16:
            continue
        tid = entry[:8].hex()
        if tid[:8] in ("00050010", "0005001b", "00050030"):
            out[tid] = int.from_bytes(entry[12:14], "big")
    return out


def parse_ticket_bucket_versions(data: bytes) -> Dict[str, int]:
    out: Dict[str, int] = {}
    pos = 0
    n = len(data)
    while pos + 0x2A4 <= n:
        sig = struct.unpack_from(">I", data, pos)[0]
        if sig not in (0x00010000, 0x00010001, 0x00010003, 0x00010004):
            break
        tik_ver = data[pos + 0x1BC]
        dev_id = struct.unpack_from(">I", data, pos + 0x1D8)[0]
        tid = data[pos + 0x1DC : pos + 0x1E4].hex()
        tver = struct.unpack_from(">H", data, pos + 0x1E6)[0]
        tik_len = 0x2A4 if tik_ver == 0 else (0x2A4 + struct.unpack_from(">I", data, pos + 0x2A8)[0])
        if tik_len < 0x2A4:
            break
        if dev_id == 0 and tid[:8] in ("00050010", "0005001b", "00050030"):
            out[tid] = tver
        pos += tik_len
    return out


class SffsReader:
    CLUSTERS_TOTAL = 32768
    PAGES_PER_CLUSTER = 8
    PAGE_DATA_SIZE = 0x800
    CLUSTER_DATA_SIZE = 0x4000
    RAW_SIZE = CLUSTERS_TOTAL * CLUSTER_DATA_SIZE
    ECC_SIZE = CLUSTERS_TOTAL * PAGES_PER_CLUSTER * 0x840

    def __init__(self, path: Path, key: bytes):
        self.path = path
        self.key = key
        self._aes = algorithms.AES(key)
        self._fh = open(path, "rb")
        self.file_size = path.stat().st_size
        if self.file_size >= self.ECC_SIZE:
            self.has_ecc = True
            self.cluster_stride = self.PAGES_PER_CLUSTER * 0x840
        elif self.file_size >= self.RAW_SIZE:
            self.has_ecc = False
            self.cluster_stride = self.CLUSTER_DATA_SIZE
        else:
            self._fh.close()
            raise ValueError(f"{path.name}: unexpected SFFS size ({self.file_size} bytes)")

        self.magic = ""
        self.generation = 0
        self.fat: List[int] = []
        self.entries: List[dict] = []
        self._entries_by_path: Optional[Dict[str, dict]] = None
        self._load_superblock()

    def close(self) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None

    def __enter__(self) -> SffsReader:
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.close()

    def _read_cluster_raw(self, cluster_idx: int) -> bytes:
        self._fh.seek(cluster_idx * self.cluster_stride)
        if not self.has_ecc:
            return self._fh.read(self.CLUSTER_DATA_SIZE)
        raw_ecc = self._fh.read(self.cluster_stride)
        out = bytearray(self.CLUSTER_DATA_SIZE)
        for p in range(self.PAGES_PER_CLUSTER):
            src_off = p * 0x840
            dst_off = p * 0x800
            out[dst_off : dst_off + 0x800] = raw_ecc[src_off : src_off + 0x800]
        return bytes(out)

    def _decrypt_cluster(self, enc: bytes) -> bytes:
        dec = Cipher(self._aes, modes.CBC(b"\x00" * 16)).decryptor()
        return dec.update(enc) + dec.finalize()

    def _load_superblock(self) -> None:
        best_gen = -1
        best_cluster = -1
        best_magic = ""
        for cand in range(0x7F00, 0x8000, 0x10):
            self._fh.seek(cand * self.cluster_stride)
            hdr = self._fh.read(12)
            if len(hdr) < 12:
                continue
            magic = hdr[:4]
            if magic not in (b"SFS!", b"SFFS"):
                continue
            gen = int.from_bytes(hdr[4:8], "big")
            if gen > best_gen:
                best_gen = gen
                best_cluster = cand
                best_magic = magic.decode("ascii")

        if best_cluster < 0:
            raise ValueError(f"{self.path.name}: no valid SFS!/SFFS superblock found")

        sb_buf = bytearray()
        for i in range(16):
            sb_buf.extend(self._read_cluster_raw(best_cluster + i))

        self.magic = best_magic
        self.generation = best_gen
        fat_off = 0x0C
        self.fat = list(struct.unpack_from(f">{self.CLUSTERS_TOTAL}H", sb_buf, fat_off))
        fst_off = fat_off + self.CLUSTERS_TOTAL * 2
        self.entries = []
        for idx in range(6143):
            off = fst_off + idx * 0x20
            if off + 0x20 > len(sb_buf):
                break
            mode = sb_buf[off + 12]
            if mode == 0:
                self.entries.append({"mode": 0})
                continue
            name = sb_buf[off : off + 12].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            sub, sib, size, uid, gid, _x3 = struct.unpack_from(">HHIIHI", sb_buf, off + 0x0E)
            self.entries.append({
                "mode": mode,
                "name": name,
                "sub": sub,
                "sib": sib,
                "size": size,
                "uid": uid,
                "gid": gid,
            })

    def _walk(self, idx: int = 0, prefix: str = "") -> List[Tuple[str, dict]]:
        results: List[Tuple[str, dict]] = []
        if not (0 <= idx < len(self.entries)):
            return results
        ent = self.entries[idx]
        ftype = ent["mode"] & 0x03
        if ftype == 2:
            cur_path = prefix if idx == 0 else (f"{prefix}/{ent['name']}" if prefix else ent["name"])
            if idx != 0:
                results.append((cur_path, ent))
            child = ent["sub"]
            seen: Set[int] = set()
            while child != 0xFFFF and 0 <= child < len(self.entries) and child not in seen:
                seen.add(child)
                results.extend(self._walk(child, cur_path))
                child = self.entries[child]["sib"]
        elif ftype == 1:
            cur_path = f"{prefix}/{ent['name']}" if prefix else ent["name"]
            results.append((cur_path, ent))
        return results

    def list_all(self) -> List[Tuple[str, dict]]:
        return self._walk(0, "")

    def read_file(self, entry: dict) -> bytes:
        size = entry["size"]
        if size == 0:
            return b""
        cluster = entry["sub"]
        out = bytearray()
        visited: Set[int] = set()
        while len(out) < size and cluster < 0x8000:
            if cluster in visited or len(visited) >= self.CLUSTERS_TOTAL:
                raise ValueError("Corrupted SFFS cluster chain (cycle)")
            visited.add(cluster)
            out.extend(self._decrypt_cluster(self._read_cluster_raw(cluster)))
            cluster = self.fat[cluster]
        if len(out) < size:
            raise ValueError(f"Truncated SFFS cluster chain ({len(out)} < {size} bytes)")
        return bytes(out[:size])

    def find_file(self, target_path: str) -> Optional[dict]:
        if self._entries_by_path is None:
            self._entries_by_path = {
                p.lower(): ent for p, ent in self.list_all() if (ent["mode"] & 0x03) == 1
            }
        return self._entries_by_path.get(target_path.strip("/").lower())

    def extract_all(self, out_dir: Path, prefix_filter: str = "") -> dict:
        t0 = time.time()
        out_dir.mkdir(parents=True, exist_ok=True)
        norm_filter = prefix_filter.strip("/").lower()
        files_extracted = 0
        bytes_extracted = 0
        errors: List[str] = []
        for p, ent in self.list_all():
            if norm_filter and not p.lower().startswith(norm_filter):
                continue
            dst = out_dir / p
            if (ent["mode"] & 0x03) == 2:
                dst.mkdir(parents=True, exist_ok=True)
            else:
                try:
                    data = self.read_file(ent)
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(data)
                    files_extracted += 1
                    bytes_extracted += len(data)
                except Exception as exc:
                    errors.append(f"{p}: {exc}")
        return {
            "files_extracted": files_extracted,
            "bytes_extracted": bytes_extracted,
            "errors": errors,
            "elapsed_s": round(time.time() - t0, 2),
        }


def verify_sffs_image(path: Path, key: bytes, label: str, verify_vwii_contents: bool = False) -> dict:
    t0 = time.time()
    errors: List[str] = []
    with SffsReader(path, key) as reader:
        items = reader.list_all()
        files = [(p, e) for p, e in items if (e["mode"] & 0x03) == 1]
        dirs = [(p, e) for p, e in items if (e["mode"] & 0x03) == 2]
        used_clusters = sum(1 for v in reader.fat if v < 0x8000 or v == 0xFFFE)
        bad_clusters = sum(1 for v in reader.fat if v == 0xFFFB)

        files_ok = 0
        bytes_verified = 0
        tmd_checked = 0
        tmd_ok = 0
        xml_checked = 0
        xml_ok = 0
        vwii_contents_checked = 0
        vwii_contents_ok = 0

        file_cache: Dict[str, bytes] = {}
        for p, ent in files:
            try:
                data = reader.read_file(ent)
                files_ok += 1
                bytes_verified += len(data)
                lp = p.lower()
                if verify_vwii_contents and (lp.endswith(".app") or lp in ("shared1/content.map", "sys/uid.sys", "sys/cert.sys")):
                    file_cache[lp] = data
                if lp.endswith(".tmd"):
                    tmd_checked += 1
                    tmd = parse_tmd(data)
                    tmd_ok += 1
                    if verify_vwii_contents:
                        file_cache[lp] = data
                elif lp.endswith(".xml"):
                    xml_checked += 1
                    parse_nintendo_xml_bytes(data)
                    xml_ok += 1
            except Exception as exc:
                errors.append(f"[{label}] /{p}: {exc}")

        if verify_vwii_contents:
            cmap_raw = file_cache.get("shared1/content.map")
            uid_raw = file_cache.get("sys/uid.sys")
            cert_raw = file_cache.get("sys/cert.sys")
            if cmap_raw is None:
                errors.append(f"[{label}] Missing shared1/content.map")
            if uid_raw is None:
                errors.append(f"[{label}] Missing sys/uid.sys")
            if cert_raw is None:
                errors.append(f"[{label}] Missing sys/cert.sys")
            content_map: Dict[bytes, str] = {}
            if cmap_raw is not None:
                for off in range(0, len(cmap_raw) - 27, 28):
                    content_map[cmap_raw[off + 8 : off + 28]] = cmap_raw[off : off + 8].decode("ascii", errors="replace")
            uid_tids: Set[int] = set()
            if uid_raw is not None:
                for off in range(0, len(uid_raw) - 11, 12):
                    tid_int, _ = struct.unpack_from(">QI", uid_raw, off)
                    if tid_int != 0:
                        uid_tids.add(tid_int)

            for lp, raw_tmd in sorted(file_cache.items()):
                if not lp.startswith("title/") or not lp.endswith("/title.tmd"):
                    continue
                tmd = parse_tmd(raw_tmd)
                if uid_tids and tmd.title_id not in uid_tids:
                    errors.append(f"[{label}] Title {tmd.title_id:016x} missing from sys/uid.sys")
                base = lp.rsplit("/", 1)[0]
                for c in tmd.contents:
                    vwii_contents_checked += 1
                    if c.type & 0x8000:
                        sname = content_map.get(c.hash)
                        if not sname:
                            errors.append(f"[{label}] Shared content {c.id:08x} for {tmd.title_id:016x} missing from content.map")
                            continue
                        app_key = f"shared1/{sname.lower()}.app"
                    else:
                        app_key = f"{base}/{c.id:08x}.app"
                    raw_app = file_cache.get(app_key)
                    if raw_app is None:
                        errors.append(f"[{label}] Missing content {app_key} for {tmd.title_id:016x}")
                        continue
                    if len(raw_app) != c.size or hashlib.sha1(raw_app).digest() != c.hash:
                        errors.append(f"[{label}] SHA-1/size mismatch on {app_key} for {tmd.title_id:016x}")
                    else:
                        vwii_contents_ok += 1

        return {
            "label": label,
            "magic": reader.magic,
            "generation": reader.generation,
            "ecc": reader.has_ecc,
            "dirs": len(dirs),
            "files_checked": len(files),
            "files_ok": files_ok,
            "bytes_verified": bytes_verified,
            "used_clusters": used_clusters,
            "bad_clusters": bad_clusters,
            "tmd_checked": tmd_checked,
            "tmd_ok": tmd_ok,
            "xml_checked": xml_checked,
            "xml_ok": xml_ok,
            "vwii_contents_checked": vwii_contents_checked,
            "vwii_contents_ok": vwii_contents_ok,
            "errors": errors,
            "elapsed_s": round(time.time() - t0, 2),
        }


def build_wfs_aes_iv(byte_size: int, iv_val: int, total_sectors: int, sector_size: int) -> bytes:
    return struct.pack(
        ">IIII",
        byte_size & 0xFFFFFFFF,
        iv_val & 0xFFFFFFFF,
        total_sectors & 0xFFFFFFFF,
        sector_size & 0xFFFFFFFF,
    )


def decrypt_wfs_block(
    raw_bytes: bytes,
    aes_algo: algorithms.AES,
    iv_val: int,
    total_sectors: int,
    sector_size: int,
) -> bytes:
    if not raw_bytes:
        return b""
    iv = build_wfs_aes_iv(len(raw_bytes), iv_val, total_sectors, sector_size)
    return Cipher(aes_algo, modes.CBC(iv)).decryptor().update(raw_bytes)


def check_wfs_metadata_hash(block_bytes: bytes) -> bool:
    if len(block_bytes) < 0x18:
        return False
    stored_hash = block_bytes[0x04:0x18]
    patched = block_bytes[:0x04] + (b"\xFF" * 20) + block_bytes[0x18:]
    return hashlib.sha1(patched).digest() == stored_hash


def _apply_case_bitmap(lower_name: str, case_bitmap: bytes) -> str:
    out = []
    n_bmp = len(case_bitmap)
    for i, ch in enumerate(lower_name):
        byte_idx = i >> 3
        is_upper = bool(case_bitmap[byte_idx] & (1 << (i & 7))) if byte_idx < n_bmp else False
        out.append(ch.upper() if is_upper else ch.lower())
    return "".join(out)


def restore_metadata_block_iv_parameters(
    f_mlc,
    mlc_size: int,
    aes_algo: algorithms.AES,
    phys_block_number: int,
    block_size: int,
    area_start_phys_block: int = 0,
) -> Tuple[bool, int, int, int, int]:
    offset = phys_block_number * PHYSICAL_BLOCK_SIZE
    if offset < 0 or offset + block_size > mlc_size:
        return False, 0, 0, 0, 0
    f_mlc.seek(offset)
    raw = f_mlc.read(block_size)
    if len(raw) < block_size:
        return False, 0, 0, 0, 0

    guess_sec_sz = SECTOR_SIZE_DEFAULT
    guess_total_sec = mlc_size // guess_sec_sz
    dec = decrypt_wfs_block(raw, aes_algo, 0, guess_total_sec, guess_sec_sz)
    dwords = struct.unpack_from(">IIII", dec, 0)
    patched = dec[:4] + (b"\xFF" * 20) + dec[24:]
    hdw = struct.unpack_from(">III", hashlib.sha1(patched).digest(), 0)

    real_iv1 = (dwords[1] ^ hdw[0]) & 0xFFFFFFFF
    real_total_sec = (guess_total_sec ^ dwords[2] ^ hdw[1]) & 0xFFFFFFFF
    real_sec_sz = (guess_sec_sz ^ dwords[3] ^ hdw[2]) & 0xFFFFFFFF

    if real_sec_sz == 0 or (real_sec_sz & (real_sec_sz - 1)) != 0 or not (0x200 <= real_sec_sz <= 0x1000):
        return False, 0, 0, 0, 0

    dec2 = decrypt_wfs_block(raw, aes_algo, real_iv1, real_total_sec, real_sec_sz)
    if not check_wfs_metadata_hash(dec2):
        return False, 0, 0, 0, 0

    log2_sec = real_sec_sz.bit_length() - 1
    delta_sectors = (phys_block_number - area_start_phys_block) << (LOG2_PHYSICAL_BLOCK - log2_sec)
    area_xor_wfs_iv = (real_iv1 - delta_sectors) & 0xFFFFFFFF
    return True, area_xor_wfs_iv, real_iv1, real_total_sec, real_sec_sz


class WfsQuotaReader:
    def __init__(
        self,
        f_mlc,
        mlc_size: int,
        aes_algo: algorithms.AES,
        total_sectors: int,
        sector_size: int,
        root_device_iv: int,
        phys_block_number: int,
        parent: Optional[WfsQuotaReader] = None,
        header_iv_override: Optional[int] = None,
        header_read_size: int = PHYSICAL_BLOCK_SIZE,
        synthetic_header_block: Optional[bytes] = None,
    ):
        self.f_mlc = f_mlc
        self.mlc_size = mlc_size
        self.aes_algo = aes_algo
        self.total_sectors = total_sectors
        self.sector_size = sector_size
        self.log2_sector_size = sector_size.bit_length() - 1
        self.root_device_iv = root_device_iv
        self.phys_block_number = phys_block_number
        self.parent = parent

        self.is_root_area = phys_block_number == 0
        header_offset = 0x60 if self.is_root_area else 0x18

        if synthetic_header_block is not None:
            self.header_block = synthetic_header_block
            self.header_hash_ok = True
        else:
            raw = self._read_raw(phys_block_number * PHYSICAL_BLOCK_SIZE, header_read_size)
            if len(raw) < header_read_size:
                self._init_empty()
                return
            iv = (
                header_iv_override
                if header_iv_override is not None
                else (self.parent.calc_iv(phys_block_number) if self.parent is not None else 0)
            )
            self.header_block = decrypt_wfs_block(raw, self.aes_algo, iv, self.total_sectors, self.sector_size)
            self.header_hash_ok = check_wfs_metadata_hash(self.header_block)

        if len(self.header_block) < header_offset + 0x60:
            self._init_empty()
            return

        ah = self.header_block[header_offset : header_offset + 0x60]
        (
            self.area_iv,
            self.blocks_count,
            self.root_dir_blk,
            self.shadow_dir_1,
            self.shadow_dir_2,
            self.depth,
            self.block_size_log2,
            self.large_block_size_log2,
            self.cluster_block_size_log2,
            self.area_type,
            _,
            self.remainder_blocks_count,
        ) = struct.unpack_from(">IIIIIBBBBBBH", ah, 0)

        self.block_size = (1 << self.block_size_log2) if (12 <= self.block_size_log2 <= 16) else PHYSICAL_BLOCK_SIZE
        self.large_block_size = (1 << self.large_block_size_log2) if (15 <= self.large_block_size_log2 <= 19) else 0x10000
        self.cluster_block_size = (1 << self.cluster_block_size_log2) if (18 <= self.cluster_block_size_log2 <= 22) else 0x80000

        self.fragments: List[Tuple[int, int]] = []
        for i in range(8):
            f_blk, f_cnt = struct.unpack_from(">II", ah, 0x1C + i * 8)
            if f_cnt > 0:
                self.fragments.append((f_blk, f_cnt))

        qa_off = header_offset + 0x60
        if self.area_type == 1 and qa_off + 0xF08 <= len(self.header_block):
            max_f, _frag_log2, frag_cnt = struct.unpack_from(">HHI", self.header_block, qa_off)
            if 1 <= frag_cnt <= 480 and max_f == 480:
                ext_frags = []
                for i in range(frag_cnt):
                    f_blk, f_cnt = struct.unpack_from(">II", self.header_block, qa_off + 8 + i * 8)
                    if f_cnt > 0:
                        ext_frags.append((f_blk, f_cnt))
                if ext_frags:
                    self.fragments = ext_frags

    def _init_empty(self) -> None:
        self.header_block = b""
        self.header_hash_ok = False
        self.area_iv = 0
        self.blocks_count = 0
        self.root_dir_blk = 0
        self.block_size = PHYSICAL_BLOCK_SIZE
        self.large_block_size = 0x10000
        self.cluster_block_size = 0x80000
        self.block_size_log2 = 13
        self.fragments = []

    def _read_raw(self, byte_offset: int, size: int) -> bytes:
        if byte_offset < 0 or byte_offset + size > self.mlc_size:
            return b""
        self.f_mlc.seek(byte_offset)
        return self.f_mlc.read(size)

    def calc_iv(self, physical_block_number: int) -> int:
        base_xor = (self.area_iv ^ self.root_device_iv) & 0xFFFFFFFF
        delta_sectors = (physical_block_number - self.phys_block_number) << (LOG2_PHYSICAL_BLOCK - self.log2_sector_size)
        return (base_xor + delta_sectors) & 0xFFFFFFFF

    def to_physical_block_number(self, area_block_number: int) -> int:
        shift = self.block_size_log2 - LOG2_PHYSICAL_BLOCK
        if shift >= 0:
            return self.phys_block_number + (area_block_number << shift)
        return self.phys_block_number + (area_block_number >> (-shift))

    def to_physical_block_number_fragmented(self, area_block_number: int) -> int:
        if not self.fragments or self.parent is None:
            return self.to_physical_block_number(area_block_number)
        rem_area_blks = area_block_number
        parent_shift = self.block_size_log2 - self.parent.block_size_log2
        for frag_parent_blk, frag_parent_cnt in self.fragments:
            frag_area_cnt = (frag_parent_cnt >> parent_shift) if parent_shift >= 0 else (frag_parent_cnt << (-parent_shift))
            if rem_area_blks < frag_area_cnt:
                offset_in_parent = (rem_area_blks << parent_shift) if parent_shift >= 0 else (rem_area_blks >> (-parent_shift))
                return self.parent.to_physical_block_number(frag_parent_blk + offset_in_parent)
            rem_area_blks -= frag_area_cnt
        return self.to_physical_block_number(area_block_number)

    def load_metadata_block(self, area_block_number: int, read_size: Optional[int] = None) -> Tuple[bytes, bool]:
        read_sz = read_size if read_size is not None else self.block_size
        mappers = [self.to_physical_block_number]
        if self.parent is not None and self.fragments:
            mappers.append(self.to_physical_block_number_fragmented)
        for mapper in mappers:
            phys_blk = mapper(area_block_number)
            raw = self._read_raw(phys_blk * PHYSICAL_BLOCK_SIZE, read_sz)
            if len(raw) == read_sz:
                dec = decrypt_wfs_block(raw, self.aes_algo, self.calc_iv(phys_blk), self.total_sectors, self.sector_size)
                if check_wfs_metadata_hash(dec):
                    return dec, True
        phys_blk = self.to_physical_block_number(area_block_number)
        raw = self._read_raw(phys_blk * PHYSICAL_BLOCK_SIZE, read_sz)
        dec = decrypt_wfs_block(raw, self.aes_algo, self.calc_iv(phys_blk), self.total_sectors, self.sector_size) if raw else b""
        return dec, False

    def load_data_block(
        self,
        area_block_number: int,
        data_size: int,
        unit_size: int,
        expected_hash: bytes,
        encrypted: bool = True,
    ) -> Tuple[bytes, bool]:
        mappers = [self.to_physical_block_number]
        if self.parent is not None and self.fragments:
            mappers.append(self.to_physical_block_number_fragmented)
        candidate_sizes: List[int] = []
        for align in (self.sector_size, 0x1000, PHYSICAL_BLOCK_SIZE, unit_size):
            sz = ((data_size + align - 1) // align) * align
            if sz <= unit_size and sz not in candidate_sizes:
                candidate_sizes.append(sz)
        if unit_size not in candidate_sizes:
            candidate_sizes.append(unit_size)

        last_dec = b""
        zero_hash = expected_hash == b"\x00" * 20
        for mapper in mappers:
            phys_blk = mapper(area_block_number)
            iv = self.calc_iv(phys_blk)
            for read_sz in candidate_sizes:
                raw = self._read_raw(phys_blk * PHYSICAL_BLOCK_SIZE, read_sz)
                if len(raw) < read_sz:
                    continue
                if not encrypted:
                    if zero_hash or hashlib.sha1(raw).digest() == expected_hash or hashlib.sha1(raw[:data_size]).digest() == expected_hash:
                        return raw[:data_size], True
                    if not last_dec:
                        last_dec = raw[:data_size]
                    continue
                dec = decrypt_wfs_block(raw, self.aes_algo, iv, self.total_sectors, self.sector_size)
                if not last_dec:
                    last_dec = dec[:data_size]
                if zero_hash or hashlib.sha1(dec).digest() == expected_hash or hashlib.sha1(dec[:data_size]).digest() == expected_hash:
                    return dec[:data_size], True
        return last_dec, False


def parse_directory_block_entries(dir_block: bytes, area: WfsQuotaReader) -> Tuple[List[Tuple[bytes, dict]], int, bool]:
    blk_len = len(dir_block)
    if blk_len < 0x40:
        return [], 0, False
    blk_flags = struct.unpack_from(">I", dir_block, 0)[0]
    is_root_tree = bool(blk_flags & 0x40000000) and not bool(blk_flags & 0x20000000)
    root_ptr, records_count = struct.unpack_from(">HH", dir_block, 0x38)
    if not (0x40 <= root_ptr < blk_len - 4):
        return [], records_count, records_count == 0

    found_entries: List[Tuple[bytes, dict]] = []
    seen_meta: Set[int] = set()
    visited_nodes: Set[int] = set()
    visited_leaves: Set[int] = set()

    def decode_entry_at(meta_off: int, lower_name_bytes: bytes) -> None:
        if meta_off in seen_meta or meta_off + 0x2C > blk_len:
            return
        seen_meta.add(meta_off)
        (
            flags, size_on_disk, ctime, mtime, _unk, file_or_quota_size,
            dir_blk_num, _owner, _group, _mode, meta_log2_sz, size_cat, fname_len,
        ) = struct.unpack_from(">IIIIIIIIIIBBB", dir_block, meta_off)
        bitmap_len = (fname_len + 7) // 8
        base_meta_sz = 0x2B + bitmap_len
        if meta_off + base_meta_sz > blk_len:
            return
        bitmap_bytes = dir_block[meta_off + 0x2B : meta_off + base_meta_sz]
        if lower_name_bytes == b"\xFF\xFF\xFF\xFF":
            real_name = "<WFS_INTERNAL_ROOT>"
        else:
            real_name = _apply_case_bitmap(lower_name_bytes.decode("ascii", errors="replace"), bitmap_bytes)
        found_entries.append((
            dir_block,
            {
                "name": real_name,
                "is_dir": bool(flags & 0x80000000),
                "is_quota": (flags & 0xC0000000) == 0xC0000000,
                "quota_blk_log2": 12 if (flags & 0x10000000) else 13,
                "is_link": bool(flags & 0x04000000),
                "is_unencrypted": bool(flags & 0x02000000),
                "flags": flags,
                "ctime": ctime,
                "mtime": mtime,
                "size_on_disk": size_on_disk,
                "file_size": file_or_quota_size,
                "dir_block_number": dir_blk_num,
                "metadata_log2_size": meta_log2_sz,
                "size_category": size_cat,
                "meta_off": meta_off,
                "base_meta_sz": base_meta_sz,
            },
        ))

    def walk(ptr: int, prefix: bytes, in_parent_tree: bool) -> None:
        if ptr in visited_nodes or not (0x40 <= ptr < blk_len - 4):
            return
        visited_nodes.add(ptr)
        prefix_len = dir_block[ptr]
        keys_cnt = dir_block[ptr + 1]
        if keys_cnt == 0 or keys_cnt > 128 or prefix_len > 128:
            return
        c_start = ptr + 2 + prefix_len
        c_end = c_start + keys_cnt
        if c_end > blk_len:
            return
        infix = dir_block[ptr + 2 : c_start]
        keys = dir_block[c_start:c_end]
        has_leaf = keys[0] == 0
        extra_leaf = 2 if (in_parent_tree and has_leaf) else 0
        node_end = ptr + _align_pow2(2 + prefix_len + keys_cnt * 3 + extra_leaf)
        if node_end > blk_len or c_end > node_end - (keys_cnt * 2 + extra_leaf):
            return
        for i in range(keys_cnt):
            ch = keys[i]
            if i == 0 and has_leaf and in_parent_tree:
                leaf_blk_num = struct.unpack_from(">I", dir_block, node_end - 4)[0]
                if leaf_blk_num != 0 and leaf_blk_num not in visited_leaves:
                    visited_leaves.add(leaf_blk_num)
                    leaf_blk, leaf_ok = area.load_metadata_block(leaf_blk_num)
                    if leaf_ok:
                        leaf_entries, _, _ = parse_directory_block_entries(leaf_blk, area)
                        found_entries.extend(leaf_entries)
            else:
                pos_from_end = (i + 1) * 2 + (2 if (in_parent_tree and has_leaf and i > 0) else 0)
                child_p = struct.unpack_from(">H", dir_block, node_end - pos_from_end)[0]
                if child_p == 0:
                    continue
                if ch == 0:
                    decode_entry_at(child_p, prefix + infix)
                else:
                    walk(child_p, prefix + infix + bytes([ch]), in_parent_tree)

    walk(root_ptr, b"", is_root_tree)
    count_ok = True if (is_root_tree or visited_leaves) else (len(found_entries) == records_count)
    return found_entries, records_count, count_ok


def _entry_metadata_items(dir_block: bytes, entry: dict, item_size: int, count: int) -> bytes:
    items_bytes = item_size * count
    alloc_sz = _align_pow2(entry["base_meta_sz"] + items_bytes)
    end_off = entry["meta_off"] + alloc_sz
    return dir_block[end_off - items_bytes : end_off]


def read_wfs_file_stream(dir_block: bytes, entry: dict, area: WfsQuotaReader, fout=None) -> Tuple[Optional[bytes], bool, int, int, str]:
    fsize = entry["file_size"]
    sha256_h = hashlib.sha256()
    if fsize == 0:
        return (b"" if fout is None else None), True, 0, 0, sha256_h.hexdigest()

    cat = entry["size_category"]
    encrypted = not entry["is_unencrypted"]
    buf = bytearray() if fout is None else None

    if cat == 0:
        start = entry["meta_off"] + entry["base_meta_sz"]
        inline = dir_block[start : start + fsize]
        ok = len(inline) == fsize
        if ok:
            if fout is not None:
                fout.write(inline)
            else:
                buf.extend(inline)
            sha256_h.update(inline)
        return (bytes(buf) if buf is not None else None), ok, 1, (1 if ok else 0), sha256_h.hexdigest()

    if cat in (1, 2):
        unit_sz = area.block_size if cat == 1 else area.large_block_size
        count = (entry["size_on_disk"] + unit_sz - 1) // unit_sz
        items_slice = _entry_metadata_items(dir_block, entry, 0x18, count)
        if len(items_slice) < count * 0x18:
            return None, False, count, 0, ""
        refs = [
            (struct.unpack_from(">I", items_slice, i * 0x18)[0], items_slice[i * 0x18 + 4 : i * 0x18 + 24])
            for i in range(count - 1, -1, -1)
        ]
        rem = fsize
        checked = matched = 0
        for blk_num, sha_exp in refs:
            if rem <= 0:
                break
            to_read = min(rem, unit_sz)
            chunk, ok = area.load_data_block(blk_num, to_read, unit_sz, sha_exp, encrypted=encrypted)
            checked += 1
            if ok:
                matched += 1
            if fout is not None:
                fout.write(chunk)
            else:
                buf.extend(chunk)
            sha256_h.update(chunk)
            rem -= to_read
        return (bytes(buf) if buf is not None else None), (checked == matched and rem == 0), checked, matched, sha256_h.hexdigest()

    if cat == 3:
        cluster_sz = area.cluster_block_size
        large_sz = area.large_block_size
        large_per_cluster = cluster_sz // large_sz
        area_blks_per_large = large_sz // area.block_size
        count = (entry["size_on_disk"] + cluster_sz - 1) // cluster_sz
        items_slice = _entry_metadata_items(dir_block, entry, 0xA4, count)
        if len(items_slice) < count * 0xA4:
            return None, False, count, 0, ""
        rem = fsize
        checked = matched = 0
        for i in range(count - 1, -1, -1):
            rec = items_slice[i * 0xA4 : (i + 1) * 0xA4]
            c_blk = struct.unpack_from(">I", rec, 0)[0]
            for j in range(large_per_cluster):
                if rem <= 0:
                    break
                to_read = min(rem, large_sz)
                chunk, ok = area.load_data_block(
                    c_blk + j * area_blks_per_large, to_read, large_sz, rec[4 + j * 20 : 4 + (j + 1) * 20], encrypted=encrypted
                )
                checked += 1
                if ok:
                    matched += 1
                if fout is not None:
                    fout.write(chunk)
                else:
                    buf.extend(chunk)
                sha256_h.update(chunk)
                rem -= to_read
        return (bytes(buf) if buf is not None else None), (checked == matched and rem == 0), checked, matched, sha256_h.hexdigest()

    if cat == 4:
        cluster_sz = area.cluster_block_size
        large_sz = area.large_block_size
        large_per_cluster = cluster_sz // large_sz
        area_blks_per_large = large_sz // area.block_size
        total_clusters = (entry["size_on_disk"] + cluster_sz - 1) // cluster_sz
        clusters_per_meta = min((area.block_size - 0x18) // 0xA4, 48)
        meta_blks_cnt = (total_clusters + clusters_per_meta - 1) // clusters_per_meta
        items_slice = _entry_metadata_items(dir_block, entry, 4, meta_blks_cnt)
        if len(items_slice) < meta_blks_cnt * 4:
            return None, False, meta_blks_cnt, 0, ""
        meta_nums = [struct.unpack_from(">I", items_slice, i * 4)[0] for i in range(meta_blks_cnt - 1, -1, -1)]
        rem = fsize
        checked = matched = clusters_done = 0
        for m_blk_num in meta_nums:
            m_blk, m_ok = area.load_metadata_block(m_blk_num)
            if not m_ok:
                return None, False, checked + 1, matched, ""
            for c_i in range(clusters_per_meta):
                if clusters_done >= total_clusters or rem <= 0:
                    break
                rec = m_blk[0x18 + c_i * 0xA4 : 0x18 + (c_i + 1) * 0xA4]
                c_blk = struct.unpack_from(">I", rec, 0)[0]
                for j in range(large_per_cluster):
                    if rem <= 0:
                        break
                    to_read = min(rem, large_sz)
                    chunk, ok = area.load_data_block(
                        c_blk + j * area_blks_per_large, to_read, large_sz, rec[4 + j * 20 : 4 + (j + 1) * 20], encrypted=encrypted
                    )
                    checked += 1
                    if ok:
                        matched += 1
                    if fout is not None:
                        fout.write(chunk)
                    else:
                        buf.extend(chunk)
                    sha256_h.update(chunk)
                    rem -= to_read
                clusters_done += 1
        return (bytes(buf) if buf is not None else None), (checked == matched and rem == 0), checked, matched, sha256_h.hexdigest()

    return None, False, 0, 0, ""


@dataclass
class WfsNode:
    name: str
    wfs_path: str
    is_dir: bool
    is_quota: bool = False
    size: int = 0
    mtime: int = 0
    area: Optional[WfsQuotaReader] = None
    dir_block: Optional[bytes] = None
    entry: Optional[dict] = None
    children: List[WfsNode] = field(default_factory=list)


class WfsMlcSession:
    def __init__(self, mlc_path: Path, mlc_key: bytes):
        self.mlc_path = mlc_path
        self.aes_algo = algorithms.AES(mlc_key)
        self.f_mlc = open(mlc_path, "rb")
        self.mlc_size = mlc_path.stat().st_size
        self.mode = ""
        self.total_sectors = self.mlc_size // SECTOR_SIZE_DEFAULT
        self.sector_size = SECTOR_SIZE_DEFAULT
        self.root_device_iv = 0
        self.root_nodes: List[WfsNode] = []
        self.scan_stats = {
            "quota_areas": 0,
            "meta_blocks_checked": 0,
            "meta_blocks_ok": 0,
            "tree_counts_mismatch": 0,
            "dirs": 0,
            "files": 0,
            "total_bytes": 0,
        }

    def close(self) -> None:
        if self.f_mlc:
            self.f_mlc.close()
            self.f_mlc = None

    def __enter__(self) -> WfsMlcSession:
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.close()

    def _open_normal_root(self) -> Optional[WfsQuotaReader]:
        for blk_sz in (PHYSICAL_BLOCK_SIZE, 0x1000):
            self.f_mlc.seek(0)
            raw = self.f_mlc.read(blk_sz)
            if len(raw) < blk_sz or not any(raw):
                continue
            total_sec = self.mlc_size // SECTOR_SIZE_DEFAULT
            sec_sz = SECTOR_SIZE_DEFAULT
            dec = decrypt_wfs_block(raw, self.aes_algo, 0, total_sec, sec_sz)
            ok = check_wfs_metadata_hash(dec)
            if not ok:
                ok_r, _xor_iv, iv32, r_sec, r_sec_sz = restore_metadata_block_iv_parameters(
                    self.f_mlc, self.mlc_size, self.aes_algo, 0, blk_sz, 0
                )
                if ok_r and iv32 == 0:
                    total_sec, sec_sz = r_sec, r_sec_sz
                    dec = decrypt_wfs_block(raw, self.aes_algo, 0, total_sec, sec_sz)
                    ok = check_wfs_metadata_hash(dec)
            if not ok or len(dec) < 0x60:
                continue
            dev_iv, ver, dev_type, _pad = struct.unpack_from(">IIHH", dec, 0x18)
            if ver != WFS_VERSION:
                continue
            self.total_sectors = total_sec
            self.sector_size = sec_sz
            self.root_device_iv = dev_iv
            self.mode = f"Normal (WFS v0x{ver:08X}, type=0x{dev_type:04X})"
            return WfsQuotaReader(
                self.f_mlc, self.mlc_size, self.aes_algo, total_sec, sec_sz,
                root_device_iv=dev_iv, phys_block_number=0, synthetic_header_block=dec,
            )
        return None

    def _open_recovery_areas(self) -> List[Tuple[str, WfsQuotaReader, int]]:
        usr_info = None
        for cand_blk in RECOVERY_USR_CANDIDATES:
            for blk_sz in (PHYSICAL_BLOCK_SIZE, 0x1000):
                ok, root_xor_iv, _iv32, total_sec, sec_sz = restore_metadata_block_iv_parameters(
                    self.f_mlc, self.mlc_size, self.aes_algo, cand_blk, blk_sz, 0
                )
                if ok:
                    usr_info = (cand_blk, blk_sz, root_xor_iv, total_sec, sec_sz)
                    break
            if usr_info:
                break
        if not usr_info:
            raise RuntimeError("Unable to open MLC WFS image: verify MLC key matches this dump")

        usr_blk, usr_blk_sz, root_xor_iv, total_sec, sec_sz = usr_info
        self.total_sectors = total_sec
        self.sector_size = sec_sz
        wfs_iv: Optional[int] = None
        discovered_sys: List[Tuple[str, int, int]] = []
        log2_sec = sec_sz.bit_length() - 1
        for sys_name, sys_blk in RECOVERY_SYS_CANDIDATES:
            if sys_blk * PHYSICAL_BLOCK_SIZE + PHYSICAL_BLOCK_SIZE > self.mlc_size:
                continue
            iv_try = (root_xor_iv + (sys_blk << (LOG2_PHYSICAL_BLOCK - log2_sec))) & 0xFFFFFFFF
            self.f_mlc.seek(sys_blk * PHYSICAL_BLOCK_SIZE)
            raw_b = self.f_mlc.read(PHYSICAL_BLOCK_SIZE)
            dec_b = decrypt_wfs_block(raw_b, self.aes_algo, iv_try, total_sec, sec_sz)
            if check_wfs_metadata_hash(dec_b) and len(dec_b) >= 0x38:
                sub_area_iv, _cnt, sub_root_dir = struct.unpack_from(">III", dec_b, 0x18)
                sub_b_log2 = dec_b[0x2C]
                sub_bsz = (1 << sub_b_log2) if (12 <= sub_b_log2 <= 16) else PHYSICAL_BLOCK_SIZE
                sub_root_phys = sys_blk + (sub_root_dir << max(0, sub_b_log2 - LOG2_PHYSICAL_BLOCK))
                ok_sub, sub_xor_iv, _, _, _ = restore_metadata_block_iv_parameters(
                    self.f_mlc, self.mlc_size, self.aes_algo, sub_root_phys, sub_bsz, sys_blk
                )
                if ok_sub:
                    wfs_iv = (sub_xor_iv ^ sub_area_iv) & 0xFFFFFFFF
                discovered_sys.append((sys_name, sys_blk, sub_bsz))

        wfs_iv = 0 if wfs_iv is None else wfs_iv
        self.root_device_iv = wfs_iv
        root_area_iv = (root_xor_iv ^ wfs_iv) & 0xFFFFFFFF
        self.mode = f"Legacy WFS (/usr @ 0x{usr_blk:X})"

        b_log2 = usr_blk_sz.bit_length() - 1
        synthetic = bytearray(usr_blk_sz)
        struct.pack_into(">I", synthetic, 0x00, 0x00C00000)
        struct.pack_into(
            ">IIIIIBBBBBBH", synthetic, 0x60,
            root_area_iv, 0, usr_blk, 0, 0, 0, b_log2, b_log2 + 3, b_log2 + 6, 1, 0, 0,
        )
        root_area = WfsQuotaReader(
            self.f_mlc, self.mlc_size, self.aes_algo, total_sec, sec_sz,
            root_device_iv=wfs_iv, phys_block_number=0, synthetic_header_block=bytes(synthetic),
        )
        mounts: List[Tuple[str, WfsQuotaReader, int]] = [("usr", root_area, usr_blk)]
        for sys_name, sys_blk, sys_bsz in discovered_sys:
            sys_area = WfsQuotaReader(
                self.f_mlc, self.mlc_size, self.aes_algo, total_sec, sec_sz,
                root_device_iv=wfs_iv, phys_block_number=sys_blk, parent=root_area, header_read_size=sys_bsz,
            )
            if sys_area.header_hash_ok:
                mounts.append((sys_name, sys_area, sys_area.root_dir_blk))
        return mounts

    def scan(self) -> List[WfsNode]:
        root_area = self._open_normal_root()
        mounts = [("", root_area, root_area.root_dir_blk)] if root_area is not None else self._open_recovery_areas()
        visited_dirs: Set[Tuple[int, int]] = set()
        self.root_nodes = []

        def scan_dir(area: WfsQuotaReader, dir_blk_num: int, rel_path: str, target_list: List[WfsNode]) -> int:
            visit_key = (area.phys_block_number, dir_blk_num)
            if visit_key in visited_dirs:
                return 0
            visited_dirs.add(visit_key)
            dir_blk, meta_ok = area.load_metadata_block(dir_blk_num)
            self.scan_stats["meta_blocks_checked"] += 1
            if not meta_ok:
                return 0
            self.scan_stats["meta_blocks_ok"] += 1
            entries_with_blk, _rec_cnt, count_ok = parse_directory_block_entries(dir_blk, area)
            if not count_ok:
                self.scan_stats["tree_counts_mismatch"] += 1

            total_sz = 0
            for item_blk, ent in entries_with_blk:
                if ent["name"] == "<WFS_INTERNAL_ROOT>":
                    continue
                child_rel = f"{rel_path}/{ent['name']}" if rel_path else ent["name"]
                if ent["is_quota"]:
                    self.scan_stats["dirs"] += 1
                    self.scan_stats["quota_areas"] += 1
                    sub_phys = area.to_physical_block_number(ent["dir_block_number"])
                    hdr_sz = 1 << ent["quota_blk_log2"]
                    sub_quota = WfsQuotaReader(
                        self.f_mlc, self.mlc_size, self.aes_algo, self.total_sectors, self.sector_size,
                        root_device_iv=area.root_device_iv, phys_block_number=sub_phys, parent=area, header_read_size=hdr_sz,
                    )
                    if not sub_quota.header_hash_ok and area.fragments:
                        sub_phys = area.to_physical_block_number_fragmented(ent["dir_block_number"])
                        sub_quota = WfsQuotaReader(
                            self.f_mlc, self.mlc_size, self.aes_algo, self.total_sectors, self.sector_size,
                            root_device_iv=area.root_device_iv, phys_block_number=sub_phys, parent=area, header_read_size=hdr_sz,
                        )
                    node = WfsNode(
                        name=ent["name"], wfs_path=child_rel, is_dir=True, is_quota=True,
                        mtime=ent["mtime"], area=sub_quota, entry=ent,
                    )
                    if sub_quota.header_hash_ok:
                        node.size = scan_dir(sub_quota, sub_quota.root_dir_blk, child_rel, node.children)
                    total_sz += node.size
                    target_list.append(node)
                elif ent["is_dir"]:
                    self.scan_stats["dirs"] += 1
                    node = WfsNode(
                        name=ent["name"], wfs_path=child_rel, is_dir=True,
                        mtime=ent["mtime"], area=area, entry=ent,
                    )
                    node.size = scan_dir(area, ent["dir_block_number"], child_rel, node.children)
                    total_sz += node.size
                    target_list.append(node)
                else:
                    self.scan_stats["files"] += 1
                    fsize = ent["file_size"]
                    self.scan_stats["total_bytes"] += fsize
                    total_sz += fsize
                    target_list.append(
                        WfsNode(
                            name=ent["name"], wfs_path=child_rel, is_dir=False, size=fsize,
                            mtime=ent["mtime"], area=area, dir_block=item_blk, entry=ent,
                        )
                    )
            target_list.sort(key=lambda n: (not n.is_dir, n.name.lower()))
            return total_sz

        for mount_name, area, start_blk in mounts:
            self.scan_stats["quota_areas"] += 1
            if mount_name == "":
                scan_dir(area, start_blk, "", self.root_nodes)
            else:
                self.scan_stats["dirs"] += 1
                mnode = WfsNode(name=mount_name, wfs_path=mount_name, is_dir=True, is_quota=True, area=area)
                mnode.size = scan_dir(area, start_blk, mount_name, mnode.children)
                self.root_nodes.append(mnode)

        self.root_nodes.sort(key=lambda n: (not n.is_dir, n.name.lower()))
        return self.root_nodes

    def find_by_parts(self, parts: List[str]) -> Optional[WfsNode]:
        cur = self.root_nodes
        found = None
        for p in parts:
            low = p.lower()
            found = next((n for n in cur if n.name.lower() == low), None)
            if found is None:
                return None
            cur = found.children
        return found

    def read_node_bytes(self, node: WfsNode) -> Optional[bytes]:
        if node.is_dir or node.area is None or node.dir_block is None or node.entry is None:
            return None
        data, ok, _, _, _ = read_wfs_file_stream(node.dir_block, node.entry, node.area, fout=None)
        return data if ok else None

    def iter_files(self, roots: Optional[List[WfsNode]] = None) -> List[WfsNode]:
        out: List[WfsNode] = []

        def collect(node: WfsNode) -> None:
            if node.is_dir:
                for ch in node.children:
                    collect(ch)
            else:
                out.append(node)

        for rn in (roots if roots is not None else self.root_nodes):
            collect(rn)
        return out

    def verify_integrity(self, deep_formats: bool = True) -> dict:
        t0 = time.time()
        all_files = self.iter_files()
        counts = {"xml": 0, "szs": 0, "zlb": 0, "arc": 0, "rpx_rpl": 0}
        errors: List[str] = []
        files_ok = 0
        bytes_verified = 0
        blocks_checked = 0
        blocks_matched = 0
        tmd_checked = 0
        tmd_ok = 0
        fst_checked = 0
        fst_ok = 0

        if self.scan_stats["meta_blocks_checked"] != self.scan_stats["meta_blocks_ok"]:
            errors.append(
                f"[MLC] Metadata SHA-1 mismatch ({self.scan_stats['meta_blocks_ok']}/{self.scan_stats['meta_blocks_checked']})"
            )
        if self.scan_stats["tree_counts_mismatch"] != 0:
            errors.append(f"[MLC] Radix tree records_count mismatch count={self.scan_stats['tree_counts_mismatch']}")

        for fnode in all_files:
            if fnode.area is None or fnode.dir_block is None or fnode.entry is None:
                errors.append(f"[MLC] /{fnode.wfs_path}: missing WFS metadata")
                continue
            data, ok, b_chk, b_ok, _ = read_wfs_file_stream(fnode.dir_block, fnode.entry, fnode.area, fout=None)
            blocks_checked += b_chk
            blocks_matched += b_ok
            if not ok or data is None:
                errors.append(f"[MLC] /{fnode.wfs_path}: data block SHA-1 failure ({b_ok}/{b_chk})")
                continue
            files_ok += 1
            bytes_verified += len(data)
            lname = fnode.name.lower()
            try:
                if lname == "title.tmd":
                    tmd_checked += 1
                    parse_tmd(data)
                    tmd_ok += 1
                elif lname == "title.fst":
                    fst_checked += 1
                    if data[:4] != FST_MAGIC:
                        raise ValueError(f"Invalid FST magic {data[:4]!r}")
                    fst_ok += 1
                elif deep_formats:
                    kind = verify_archive_or_executable(fnode.name, data)
                    if kind is not None:
                        counts[kind] += 1
            except Exception as exc:
                errors.append(f"[MLC] /{fnode.wfs_path}: {exc}")

        return {
            "mode": self.mode,
            "meta_blocks_checked": self.scan_stats["meta_blocks_checked"],
            "meta_blocks_ok": self.scan_stats["meta_blocks_ok"],
            "tree_counts_mismatch": self.scan_stats["tree_counts_mismatch"],
            "dirs": self.scan_stats["dirs"],
            "files_checked": len(all_files),
            "files_ok": files_ok,
            "bytes_verified": bytes_verified,
            "blocks_checked": blocks_checked,
            "blocks_matched": blocks_matched,
            "tmd_checked": tmd_checked,
            "tmd_ok": tmd_ok,
            "fst_checked": fst_checked,
            "fst_ok": fst_ok,
            "format_counts": counts,
            "errors": errors,
            "elapsed_s": round(time.time() - t0, 2),
        }

    def extract(self, out_dir: Path, roots: Optional[List[WfsNode]] = None) -> dict:
        t0 = time.time()
        out_dir.mkdir(parents=True, exist_ok=True)
        files_extracted = 0
        files_sha1_ok = 0
        bytes_extracted = 0
        errors: List[str] = []

        def walk_extract(node: WfsNode) -> None:
            nonlocal files_extracted, files_sha1_ok, bytes_extracted
            dst = out_dir / Path(node.wfs_path)
            if node.is_dir:
                dst.mkdir(parents=True, exist_ok=True)
                for ch in node.children:
                    walk_extract(ch)
                if node.mtime > 0:
                    ts = node.mtime + WFS_EPOCH_OFFSET
                    try:
                        os.utime(dst, (ts, ts))
                    except OSError:
                        pass
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                files_extracted += 1
                with open(dst, "wb") as fout:
                    _, ok, b_chk, b_ok, _ = read_wfs_file_stream(node.dir_block, node.entry, node.area, fout=fout)
                if ok:
                    files_sha1_ok += 1
                    bytes_extracted += node.size
                    if node.mtime > 0:
                        ts = node.mtime + WFS_EPOCH_OFFSET
                        try:
                            os.utime(dst, (ts, ts))
                        except OSError:
                            pass
                else:
                    errors.append(f"[MLC] /{node.wfs_path}: SHA-1 failure ({b_ok}/{b_chk})")

        for rn in (roots if roots is not None else self.root_nodes):
            walk_extract(rn)

        return {
            "files_extracted": files_extracted,
            "files_sha1_ok": files_sha1_ok,
            "bytes_extracted": bytes_extracted,
            "errors": errors,
            "elapsed_s": round(time.time() - t0, 2),
        }


def locate_nand_files(dump_dir: Path) -> Dict[str, Optional[Path]]:
    lookup = {p.name.lower(): p for p in dump_dir.iterdir() if p.is_file()}

    def pick(*names: str) -> Optional[Path]:
        for name in names:
            if name in lookup:
                return lookup[name]
        return None

    return {
        "otp": pick("otp.bin"),
        "seeprom": pick("seeprom.bin", "seeprom_decrypted.bin"),
        "seeprom_decrypted": pick("seeprom_decrypted.bin"),
        "slc": pick("slc.bin", "slc.raw"),
        "slccmpt": pick("slccmpt.bin", "slccmpt.raw"),
        "mlc": pick("mlc.bin", "mlc.raw", "mlc.full.img"),
    }


def scan_raw_nand_titles(dump_dir: Path) -> dict:
    files = locate_nand_files(dump_dir)
    if not files["otp"]:
        raise FileNotFoundError(f"otp.bin not found in {dump_dir}")
    otp = extract_nand_keys_from_otp(files["otp"])
    if not otp.common_keys_verified:
        raise ValueError("OTP standard common key SHA-1 verification failed")

    seeprom_info = parse_seeprom_info(files["seeprom"], otp.seeprom_key) if files["seeprom"] else {}
    versions_bin: Dict[str, int] = {}
    sys_tickets: Dict[str, int] = {}
    titles: Dict[str, dict] = {}

    if files["slc"]:
        with SffsReader(files["slc"], otp.slc_key) as slc:
            vb_ent = slc.find_file("sys/security/versions.bin")
            if vb_ent is not None:
                versions_bin = parse_versions_bin_bytes(slc.read_file(vb_ent))
            for p, ent in slc.list_all():
                if (ent["mode"] & 0x03) != 1:
                    continue
                lp = p.lower()
                if lp.startswith("sys/rights/ticket/sys/") and lp.endswith(".tik"):
                    sys_tickets.update(parse_ticket_bucket_versions(slc.read_file(ent)))
                elif lp.startswith("sys/title/") and lp.endswith("/title.tmd"):
                    raw = slc.read_file(ent)
                    tmd = parse_tmd(raw)
                    tid = f"{tmd.title_id:016x}"
                    titles[f"SLC/{tid}"] = {
                        "version": tmd.title_version,
                        "tmd_sha256": hashlib.sha256(raw).hexdigest(),
                        "contents": [
                            {"id": c.id, "index": c.index, "type": c.type, "size": c.size, "sha1": c.hash.hex()}
                            for c in tmd.contents
                        ],
                    }

    if files["mlc"]:
        with WfsMlcSession(files["mlc"], otp.mlc_key) as mlc:
            mlc.scan()
            sys_title = mlc.find_by_parts(["sys", "title"])
            if sys_title is not None:
                for hi_node in sys_title.children:
                    if not hi_node.is_dir or len(hi_node.name) != 8:
                        continue
                    for lo_node in hi_node.children:
                        if not lo_node.is_dir or len(lo_node.name) != 8:
                            continue
                        code_node = next((c for c in lo_node.children if c.name.lower() == "code"), None)
                        tmd_node = next((c for c in code_node.children if c.name.lower() == "title.tmd"), None) if code_node else None
                        if tmd_node is None:
                            continue
                        raw = mlc.read_node_bytes(tmd_node)
                        if not raw:
                            continue
                        tmd = parse_tmd(raw)
                        tid = f"{tmd.title_id:016x}"
                        titles[f"MLC/{tid}"] = {
                            "version": tmd.title_version,
                            "tmd_sha256": hashlib.sha256(raw).hexdigest(),
                            "contents": [
                                {"id": c.id, "index": c.index, "type": c.type, "size": c.size, "sha1": c.hash.hex()}
                                for c in tmd.contents
                            ],
                        }

    if files["slccmpt"]:
        vwii_map = (("00000001", "00000007"), ("00010002", "00070002"), ("00010008", "00070008"))
        with SffsReader(files["slccmpt"], otp.vwii_nand_key) as vwii:
            for p, ent in vwii.list_all():
                if (ent["mode"] & 0x03) == 1 and p.lower().startswith("title/") and p.lower().endswith("/title.tmd"):
                    raw = vwii.read_file(ent)
                    tmd = parse_tmd(raw)
                    tid = f"{tmd.title_id:016x}"
                    for a, b in vwii_map:
                        if tid.startswith(a):
                            tid = b + tid[8:]
                            break
                    titles[f"vWii/{tid}"] = {
                        "version": tmd.title_version,
                        "tmd_sha256": hashlib.sha256(raw).hexdigest(),
                        "contents": [
                            {"id": c.id, "index": c.index, "type": c.type, "size": c.size, "sha1": c.hash.hex()}
                            for c in tmd.contents
                        ],
                    }

    return {
        "seeprom": seeprom_info,
        "versions_bin": dict(sorted(versions_bin.items())),
        "sys_tickets": dict(sorted(sys_tickets.items())),
        "titles": dict(sorted(titles.items())),
    }


def verify_nand_dump(dump_dir: Path) -> bool:
    files = locate_nand_files(dump_dir)
    if not files["otp"]:
        print(f"[FAIL] OTP missing in {dump_dir}", flush=True)
        return False

    otp = extract_nand_keys_from_otp(files["otp"])
    all_ok = True
    if otp.common_keys_verified:
        print(f"[PASS] OTP: mode={otp.console_mode}, retail common key SHA-1 fingerprints verified", flush=True)
    else:
        print(f"[FAIL] OTP: common key SHA-1 verification failed (mode={otp.console_mode})", flush=True)
        all_ok = False

    if files["seeprom"]:
        sinfo = parse_seeprom_info(files["seeprom"], otp.seeprom_key)
        crc_ok = sinfo["boot0_config_crc_ok"] and sinfo["boot1_copy0_crc_ok"] and sinfo["boot1_copy1_crc_ok"]
        dec_match = True
        if files["seeprom_decrypted"] and files["seeprom"] != files["seeprom_decrypted"]:
            dec_bytes, _ = decrypt_seeprom_bytes(files["seeprom"].read_bytes(), otp.seeprom_key)
            dec_match = dec_bytes == files["seeprom_decrypted"].read_bytes()
        if crc_ok and dec_match:
            print(
                f"[PASS] SEEPROM: board={sinfo['board_type']} rev={sinfo['board_revision']} ddr3={sinfo['ddr3_size_mb']}MB "
                f"boot1=v{sinfo['boot1_copy0_version']}/v{sinfo['boot1_copy1_version']} (CRC32 OK)",
                flush=True,
            )
        else:
            print(f"[FAIL] SEEPROM: crc_ok={crc_ok} decrypted_ref_match={dec_match}", flush=True)
            all_ok = False

    if files["slc"]:
        res = verify_sffs_image(files["slc"], otp.slc_key, "SLC", verify_vwii_contents=False)
        if not res["errors"] and res["files_ok"] == res["files_checked"]:
            print(
                f"[PASS] SLC ({res['magic']} gen={res['generation']} ecc={res['ecc']}): "
                f"{res['files_ok']}/{res['files_checked']} files ({res['bytes_verified']} B), "
                f"{res['tmd_ok']} TMDs, {res['xml_ok']} XMLs, bad_clusters={res['bad_clusters']} ({res['elapsed_s']}s)",
                flush=True,
            )
        else:
            print(f"[FAIL] SLC: {len(res['errors'])} error(s), first={res['errors'][:3]}", flush=True)
            all_ok = False

    if files["slccmpt"]:
        res = verify_sffs_image(files["slccmpt"], otp.vwii_nand_key, "SLCCMPT", verify_vwii_contents=True)
        if not res["errors"] and res["files_ok"] == res["files_checked"] and res["vwii_contents_ok"] == res["vwii_contents_checked"]:
            print(
                f"[PASS] SLCCMPT ({res['magic']} gen={res['generation']} ecc={res['ecc']}): "
                f"{res['files_ok']}/{res['files_checked']} files ({res['bytes_verified']} B), "
                f"{res['tmd_ok']} TMDs, {res['vwii_contents_ok']}/{res['vwii_contents_checked']} vWii contents SHA-1 OK ({res['elapsed_s']}s)",
                flush=True,
            )
        else:
            print(f"[FAIL] SLCCMPT: {len(res['errors'])} error(s), first={res['errors'][:3]}", flush=True)
            all_ok = False

    if files["mlc"]:
        with WfsMlcSession(files["mlc"], otp.mlc_key) as mlc:
            mlc.scan()
            res = mlc.verify_integrity(deep_formats=True)
        fc = res["format_counts"]
        if not res["errors"] and res["files_ok"] == res["files_checked"] and res["blocks_matched"] == res["blocks_checked"]:
            print(
                f"[PASS] MLC ({res['mode']}): {res['files_ok']}/{res['files_checked']} files ({res['bytes_verified']} B), "
                f"{res['meta_blocks_ok']}/{res['meta_blocks_checked']} meta SHA-1, "
                f"{res['blocks_matched']}/{res['blocks_checked']} data SHA-1, "
                f"TMD={res['tmd_ok']}, FST={res['fst_ok']}, XML={fc['xml']}, SZS={fc['szs']}, "
                f"ZLB={fc['zlb']}, ARC={fc['arc']}, RPX/RPL={fc['rpx_rpl']} ({res['elapsed_s']}s)",
                flush=True,
            )
        else:
            print(f"[FAIL] MLC: {len(res['errors'])} error(s), first={res['errors'][:3]}", flush=True)
            all_ok = False

    print(f"RESULT: {'PASS' if all_ok else 'FAIL'}", flush=True)
    return all_ok


def main() -> None:
    parser = argparse.ArgumentParser(description="Wii U NAND (MLC WFS / SLC / SLCCMPT / OTP / SEEPROM) inspector, verifier & extractor.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify OTP, SEEPROM, SLC, SLCCMPT, and MLC integrity.")
    p_ver.add_argument("--dump-dir", type=Path, required=True)

    p_ins = sub.add_parser("inspect", help="Inspect non-personal firmware and title summary of a NAND dump.")
    p_ins.add_argument("--dump-dir", type=Path, required=True)

    p_ext = sub.add_parser("extract", help="Extract MLC, SLC, and/or SLCCMPT partitions.")
    p_ext.add_argument("--dump-dir", type=Path, required=True)
    p_ext.add_argument("--out", type=Path, required=True)
    p_ext.add_argument("--part", choices=("all", "mlc", "slc", "slccmpt"), default="all")
    p_ext.add_argument("--sys-only", action="store_true")

    args = parser.parse_args()
    if args.cmd == "verify":
        sys.exit(0 if verify_nand_dump(args.dump_dir) else 1)

    if args.cmd == "inspect":
        info = scan_raw_nand_titles(args.dump_dir)
        sinfo = info["seeprom"]
        if sinfo:
            print(
                f"SEEPROM: board={sinfo['board_type']} rev={sinfo['board_revision']} ddr3={sinfo['ddr3_size_mb']}MB "
                f"boot1=v{sinfo['boot1_copy0_version']}/v{sinfo['boot1_copy1_version']}",
                flush=True,
            )
        print(f"versions.bin entries: {len(info['versions_bin'])}", flush=True)
        print(f"Installed system TMDs: {len(info['titles'])}", flush=True)
        for key, entry in info["titles"].items():
            print(f"  {key}: v{entry['version']} (tmd_sha256={entry['tmd_sha256'][:16]}...)", flush=True)
        return

    if args.cmd == "extract":
        files = locate_nand_files(args.dump_dir)
        if not files["otp"]:
            raise FileNotFoundError(f"otp.bin not found in {args.dump_dir}")
        otp = extract_nand_keys_from_otp(files["otp"])
        errors: List[str] = []
        if args.part in ("all", "slc") and files["slc"]:
            with SffsReader(files["slc"], otp.slc_key) as slc:
                res = slc.extract_all(args.out / "SLC", prefix_filter="sys" if args.sys_only else "")
            print(f"[SLC] Extracted {res['files_extracted']} files ({res['bytes_extracted']} B) in {res['elapsed_s']}s", flush=True)
            errors.extend(res["errors"])
        if args.part in ("all", "slccmpt") and files["slccmpt"]:
            with SffsReader(files["slccmpt"], otp.vwii_nand_key) as vwii:
                res = vwii.extract_all(args.out / "SLCCMPT")
            print(f"[SLCCMPT] Extracted {res['files_extracted']} files ({res['bytes_extracted']} B) in {res['elapsed_s']}s", flush=True)
            errors.extend(res["errors"])
        if args.part in ("all", "mlc") and files["mlc"]:
            with WfsMlcSession(files["mlc"], otp.mlc_key) as mlc:
                mlc.scan()
                roots = [mlc.find_by_parts(["sys"])] if args.sys_only else mlc.root_nodes
                roots = [r for r in roots if r is not None]
                res = mlc.extract(args.out / "MLC", roots=roots)
            print(
                f"[MLC] Extracted {res['files_sha1_ok']}/{res['files_extracted']} files ({res['bytes_extracted']} B) in {res['elapsed_s']}s",
                flush=True,
            )
            errors.extend(res["errors"])
        if errors:
            for e in errors[:20]:
                print(f"[ERROR] {e}", flush=True)
            sys.exit(1)


if __name__ == "__main__":
    main()
