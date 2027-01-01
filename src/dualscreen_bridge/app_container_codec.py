"""Volvo SPA Sensus IHU (0x1201) USB 免签应用侧载 VBF (`31667039` Gracenote, `DATA/CDDB` & `SPA_APPLICATION`) 打包/解包/校验工具.

与主仓 `dualscreen_bridge.container_header_parser` 100% 类型与接口兼容, 零外部非标准库依赖 (内联可选 C 加速与纯 Python Volvo `0x10` MSB-first LZSS 编解码):
- **IHU 3.2 首选免签通道 (`pack-gracenote`, `31667039` `EXE`, `0x10` LZSS 双模块)**:
  模块 1 `P=HDD3\\deploytemp\\` 写 `..\\Qt\\0x<PackageID>\\app\\...`,
  模块 2 `P=SD\\deploytemp\\` 写 `..\\Qt\\{APPICON,OTAICON}\\0x<PackageID>001.png`.
  强制门禁:
    1. `PackageID` 落在 `0x00000050..0x000000FF` 且避开全部已知原厂/本仓/社区占用槽位;
    2. `PartNumber` 严格匹配 `^\\d{8}[A-Z]{2}$` 且禁止跨槽位撞号 (防 `QtArbiter` 冷启动删包与 60s 连环硬重启);
    3. `ManifestFile.ini` 强制携带 UTF-16LE BOM (`FF FE`) + 4 张 RGBA PNG 图标齐全.
- **轻量备选通道 (`pack-cddb`, `32218469` `DATA/CDDB`, `0x00` 未压缩)**
- **历史语音通道 (`pack-app` / `inject-into-stock` / `restore-speech`, `31494215` `EXE/SpeechDB`, `0x10` LZSS)**
"""

from __future__ import annotations

import argparse
import binascii
import ctypes
import hashlib
import io
import json
import ntpath
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path

from dualscreen_bridge.container_header_parser import VbfBlock, VbfFile

SPEECH_PART_NUMBER = "31494215"
CDDB_PART_NUMBER = "32218469"
GRACENOTE_PART_NUMBER = "31667039"
GRACENOTE_BLOCK_NAME = "CDDB_17_13_300"
GRACENOTE_V_TAG = "050806110F00"
GRACENOTE_SECTION_CODE = 0x46
IHU_ECU_ADDRESS = 0x1201
DEFAULT_W_TAG = "001"
DEFAULT_V_TAG = "083402140E00"
CDDB_DESC_BANNER = "SPA_PPLICATION  "
CDDB_V_TAG = "0103110F1400"
CDDB_ROW_WIDTH = 76

# Sensus IHU 3.2 实车验证小 PackageID 区间 (0x50..0xFF) 与全局占用避碰注册表
SMALL_PACKAGE_ID_MIN = 0x00000050
SMALL_PACKAGE_ID_MAX = 0x000000FF
DEFAULT_SMALL_PACKAGE_ID = 0x000000CA  # S90 左侧 DIM 副屏侧载守护默认无冲突槽位 (99536202AA)

KNOWN_COMMUNITY_PACKAGE_IDS: dict[int, str] = {
    0x0000005A: "Plex",
    0x0000007A: "sensus-sdk minimal_app",
    0x0000007B: "sensus-sdk example_app",
    0x00000080: "aoihu FileExport",
    0x00000081: "Sensus Capture",
    0x00000082: "SensusProbe (upstream)",
    0x00000083: "SensusProbe (upstream alt)",
    0x00000090: "Legacy CarPlay experimental slot 0x90",
    0x00000092: "Legacy CarPlay experimental slot 0x92",
    0x00000095: "VolvoGodJul",
    0x00000098: "S90DiagPro",
    0x0000009A: "Glance",
    0x000000A7: "Dash Text",
    0x000000A8: "SensusControl",
    0x000000B5: "Slint Showcase",
    0x000000B6: "Stopwatch",
    0x000000B9: "Lysview / carplayPLUS / DIM Test",
    0x000000BA: "Files",
    0x000000BB: "NES Player",
    0x000000BE: "VolvAmp",
    0x000000C1: "SPAppstore (Homebrew)",
    0x000000C2: "OpenSensusStore",
    0x000000C5: "Senscloud",
    0x000000C7: "Kuras LT",
    0x000000C8: "VolStore (0xC8)",
    0x000000C9: "S90CarPlay Receiver",
    0x000000CE: "Legacy CarPlay auxiliary slot 0xCE",
    0x000000D0: "SensusDoom",
    0x000000D1: "OpenIHU Diagnostics",
    0x000000D2: "SensusAuto",
    0x000000D3: "SensusWeather",
    0x000000D4: "IHUeMMCDump",
    0x000000D5: "RemoteLogger",
    0x000000D6: "SensusFuel",
    0x000000D7: "IHUNORDump / PSXensus",
    0x000000D9: "Lichess",
    0x000000DA: "Android Auto+",
    0x000000DB: "CarPlay Full",
    0x000000DC: "CarPlay Core Example",
    0x000000DF: "sensushome (Home Assistant)",
    0x000000E0: "sensusvpn (WireGuard)",
    0x000000E1: "fmplay Radio",
    0x000000E3: "Supernova",
    0x000000E4: "Feature Scan",
    0x000000E5: "Android Auto+ (CN fork)",
    0x000000E6: "CarPlay Wide",
    0x000000E9: "klusekP/SensusCarPlay",
    0x000000EA: "Podcast",
    0x000000EB: "klusekP/SensusCarPlay (aux)",
    0x000000EC: "Sensus Play",
    **{pid: f"Supernova Web App #{pid - 0xF0 + 1}" for pid in range(0x000000F0, 0x000000F8)},
}

# 已知槽位专属 PartNumber 映射 (跨包复用同一 PartNumber 会触发 QtArbiter RecoveryQtFolder 删包重启)
KNOWN_RESERVED_PART_NUMBERS: dict[str, int] = {
    "49000185AA": 0x000000B9,
    "99535041AA": 0x000000C1,
    "99535042AA": 0x000000C2,
    "99535048AA": 0x000000D3,
    "99536149AA": 0x00000095,
    "99536152AA": 0x00000098,
    "99536168AA": 0x000000A8,
    "99536200AA": 0x000000C8,
    "99536201AA": 0x000000C9,
    "99536212AA": 0x000000D4,
    "99536215AA": 0x000000D7,
}

PART_NUMBER_RE = re.compile(r"^\d{8}[A-Z]{2}$")

SENSUS_NAME_LANGS: tuple[str, ...] = (
    "ARABIC", "BULGARIAN", "CHINESE_SIMPLIFIED", "CHINESE_TRADITIONAL", "CHINESE_MANDARIN",
    "CZECH", "DANISH", "DUTCH", "ENG_AU", "ENG_UK", "ENG_US", "ESTONIAN", "FINNISH",
    "FLEMISH", "FRENCH_CA", "FRENCH_EU", "GERMAN", "GREEK", "HUNGARIAN", "ITALIAN",
    "JAPANESE", "KOREAN", "LATVIAN", "LITHUANIAN", "NORWEGIAN", "POLISH", "PORT_BR",
    "PORT_EU", "ROMANIAN", "RUSSIAN", "SLOVAK", "SLOVENE", "SPANISH_EU", "SPANISH_US",
    "SWEDISH", "THAI", "TURKISH",
)
# 保留原厂固件包自身的节名拼写 (含 CHINESE_SIMPLIED 与 FLEMMISH)
SENSUS_TTS_LANGS: tuple[str, ...] = (
    "ARABIC", "CHINESE_SIMPLIED", "CHINESE_TRADITIONAL", "DANISH", "DUTCH",
    "ENG_AU", "ENG_UK", "ENG_US", "FINNISH", "FLEMMISH", "FRENCH_CA", "FRENCH_EU",
    "GERMAN", "ITALIAN", "JAPANESE", "KOREAN", "PORT_BR", "PORT_EU", "RUSSIAN",
    "SPANISH_EU", "SPANISH_US", "SWEDISH",
)


# --------------------------------------------------------------------------- 内联 Volvo 0x10 LZSS (可选本机 C 加速 + 纯 Python 100% 确定性回退)

_FAST_LZSS_C_SOURCE = r"""
#include <stdint.h>
#include <string.h>

int volvo_lzss_compress(
    const uint8_t *s,
    size_t n,
    uint8_t *out,
    size_t out_cap,
    int eof_bits,
    size_t *out_len
) {
    int32_t head[65536];
    int32_t prev[1024];
    for (int i = 0; i < 65536; i++) head[i] = -1;
    memset(prev, 0, sizeof(prev));

    uint32_t acc = 0;
    int nb = 0;
    size_t olen = 0;
    size_t p = 0;

    while (p < n) {
        int best_len = 0;
        size_t best_pos = 0;
        if (p + 1 < n) {
            uint16_t key0 = (uint16_t)(((uint16_t)s[p] << 8) | s[p + 1]);
            int32_t c = head[key0];
            int maxl = (n - p < 17) ? (int)(n - p) : 17;
            int tries = 0;
            while (c >= 0 && (p - (size_t)c) <= 1000 && tries < 64) {
                if (((c + 1) & 1023) != 0) {
                    int ln = 0;
                    const uint8_t *sc = s + c;
                    const uint8_t *sp = s + p;
                    while (ln < maxl && sc[ln] == sp[ln]) ln++;
                    if (ln > best_len) {
                        best_len = ln;
                        best_pos = (size_t)c;
                        if (best_len == maxl) break;
                    }
                }
                int32_t nx = prev[c & 1023];
                if (nx >= c) break;
                c = nx;
                tries++;
            }
        }
        int adv;
        if (best_len >= 2) {
            acc = (acc << 15) | (uint32_t)((((best_pos + 1) & 1023u) << 4) | (uint32_t)(best_len - 2));
            nb += 15;
            adv = best_len;
        } else {
            acc = (acc << 9) | 0x100u | (uint32_t)s[p];
            nb += 9;
            adv = 1;
        }
        while (nb >= 8) {
            if (olen >= out_cap) return -1;
            out[olen++] = (uint8_t)((acc >> (nb - 8)) & 0xFFu);
            nb -= 8;
        }
        acc &= (1u << nb) - 1u;
        for (int k = 0; k < adv; k++) {
            if (p + 1 < n) {
                uint16_t key = (uint16_t)(((uint16_t)s[p] << 8) | s[p + 1]);
                prev[p & 1023] = head[key];
                head[key] = (int32_t)p;
            }
            p++;
        }
    }

    acc <<= eof_bits;
    nb += eof_bits;
    while (nb >= 8) {
        if (olen >= out_cap) return -1;
        out[olen++] = (uint8_t)((acc >> (nb - 8)) & 0xFFu);
        nb -= 8;
    }
    if (nb > 0) {
        if (olen >= out_cap) return -1;
        out[olen++] = (uint8_t)((acc << (8 - nb)) & 0xFFu);
    }
    *out_len = olen;
    return 0;
}

int volvo_lzss_decompress(
    const uint8_t *d,
    size_t d_len,
    uint8_t *out,
    size_t out_cap,
    int strict_trunc,
    size_t *out_len
) {
    uint8_t win[1024];
    memset(win, 0, sizeof(win));
    uint32_t r = 1;
    size_t pos = 0;
    size_t nbits = d_len * 8;
    size_t olen = 0;

    while (pos + 9 <= nbits) {
        size_t bi = pos >> 3;
        uint32_t b0 = d[bi];
        uint32_t b1 = (bi + 1 < d_len) ? d[bi + 1] : 0;
        uint32_t b2 = (bi + 2 < d_len) ? d[bi + 2] : 0;
        uint32_t v = (b0 << 16) | (b1 << 8) | b2;
        int sh = 23 - (int)(pos & 7);
        if ((v >> sh) & 1u) {
            uint8_t c = (uint8_t)((v >> (sh - 8)) & 0xFFu);
            pos += 9;
            if (olen >= out_cap) return -1;
            out[olen++] = c;
            win[r] = c;
            r = (r + 1) & 1023u;
        } else {
            if (pos + 11 > nbits) break;
            uint32_t idx = (v >> (sh - 10)) & 0x3FFu;
            if (idx == 0) break;
            if (pos + 15 > nbits) {
                if (strict_trunc) return -2;
                break;
            }
            uint32_t ln = ((v >> (sh - 14)) & 0xFu) + 2u;
            pos += 15;
            if (olen + ln > out_cap) return -1;
            for (uint32_t k = 0; k < ln; k++) {
                uint8_t c = win[(idx + k) & 1023u];
                out[olen++] = c;
                win[r] = c;
                r = (r + 1) & 1023u;
            }
        }
    }
    *out_len = olen;
    return 0;
}
"""

_FAST_LIB: ctypes.CDLL | None = None
_FAST_LIB_TRIED = False


def _find_host_c_compiler() -> str:
    candidates = [
        r"C:\Tools\llvm-mingw-20261215-ucrt-x86_64\bin\clang.exe",
        shutil.which("clang") or "",
        shutil.which("gcc") or "",
        shutil.which("cc") or "",
    ]
    for c in candidates:
        if not c or not Path(c).is_file():
            continue
        try:
            res = subprocess.run([c, "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            if res.returncode == 0:
                return c
        except OSError:
            continue
    return ""


def _load_fast_lzss_lib() -> ctypes.CDLL | None:
    global _FAST_LIB, _FAST_LIB_TRIED
    if _FAST_LIB_TRIED:
        return _FAST_LIB
    _FAST_LIB_TRIED = True

    cc = _find_host_c_compiler()
    if not cc:
        return None

    ext = ".dylib" if sys.platform == "darwin" else ".dll" if os.name == "nt" else ".so"
    arch = os.environ.get("PROCESSOR_ARCHITECTURE", "")
    digest = hashlib.sha256(f"{sys.platform}:{arch}:{_FAST_LZSS_C_SOURCE}".encode()).hexdigest()[:16]
    cache_dir = Path(tempfile.gettempdir()) / "dualscreen_bridge_fast_lzss_cache"
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        so_path = cache_dir / f"fast_lzss_{digest}{ext}"
        if not so_path.is_file():
            tmp_c = cache_dir / f"fast_lzss_{digest}_{os.getpid()}.c"
            tmp_so = cache_dir / f"fast_lzss_{digest}_{os.getpid()}{ext}"
            tmp_c.write_text(_FAST_LZSS_C_SOURCE, encoding="ascii")
            try:
                cmd = [cc, "-O3", "-shared"]
                if os.name != "nt":
                    cmd.append("-fPIC")
                cmd.extend([str(tmp_c), "-o", str(tmp_so)])
                subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                os.replace(tmp_so, so_path)
            finally:
                tmp_c.unlink(missing_ok=True)
                tmp_so.unlink(missing_ok=True)
        lib = ctypes.CDLL(str(so_path))
        lib.volvo_lzss_compress.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.volvo_lzss_compress.restype = ctypes.c_int
        lib.volvo_lzss_decompress.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.volvo_lzss_decompress.restype = ctypes.c_int
        _FAST_LIB = lib
    except Exception:
        _FAST_LIB = None
    return _FAST_LIB


def _fast_lzss_compress(data: bytes, *, eof_bits: int = 15) -> bytes | None:
    lib = _load_fast_lzss_lib()
    if lib is None:
        return None
    cap = (len(data) * 9 + 7) // 8 + 16
    out_buf = (ctypes.c_uint8 * cap)()
    out_len = ctypes.c_size_t(0)
    rc = lib.volvo_lzss_compress(data, len(data), out_buf, cap, eof_bits, ctypes.byref(out_len))
    if rc != 0:
        return None
    return ctypes.string_at(out_buf, out_len.value)


def _fast_lzss_decompress(data: bytes, *, strict_trunc: bool = False) -> bytes | None:
    lib = _load_fast_lzss_lib()
    if lib is None:
        return None
    cap = max(len(data) * 4 + 256, 4096)
    max_cap = max(len(data) * 20 + 65536, 1 << 26)
    while cap <= max_cap:
        out_buf = (ctypes.c_uint8 * cap)()
        out_len = ctypes.c_size_t(0)
        rc = lib.volvo_lzss_decompress(data, len(data), out_buf, cap, 1 if strict_trunc else 0, ctypes.byref(out_len))
        if rc == 0:
            return ctypes.string_at(out_buf, out_len.value)
        if rc == -2:
            raise ValueError("truncated LZSS stream")
        cap *= 4
    return None


def lzss_compress_vbf(plain: bytes) -> bytes:
    """压缩为 Volvo VBF `data_format_identifier=0x10` 流 (MSB-first LZSS: 10-bit offset 1..1023, 4-bit len 2..17)."""
    if not isinstance(plain, bytes):
        plain = bytes(plain)
    fast = _fast_lzss_compress(plain, eof_bits=15)
    if fast is not None:
        return fast

    window = bytearray(1024)
    wpos = 1
    buckets: dict[int, list[int]] = {}
    out = bytearray()
    bit_buf = 0
    bit_cnt = 0

    def put_bits(val: int, nbits: int) -> None:
        nonlocal bit_buf, bit_cnt
        bit_buf = (bit_buf << nbits) | val
        bit_cnt += nbits
        while bit_cnt >= 8:
            bit_cnt -= 8
            out.append((bit_buf >> bit_cnt) & 0xFF)
            bit_buf &= (1 << bit_cnt) - 1

    def advance_byte(b: int) -> None:
        nonlocal wpos
        prev_pos = (wpos - 1) & 0x3FF
        if prev_pos != 0:
            key = (window[prev_pos] << 8) | b
            lst = buckets.setdefault(key, [])
            if prev_pos in lst:
                lst.remove(prev_pos)
            lst.append(prev_pos)
            if len(lst) > 16:
                del lst[0]
        window[wpos] = b
        wpos = (wpos + 1) & 0x3FF

    n = len(plain)
    i = 0
    while i < n:
        best_off = 0
        best_len = 0
        max_len = min(17, n - i)
        if max_len >= 2:
            key = (plain[i] << 8) | plain[i + 1]
            cand_list = buckets.get(key)
            if cand_list:
                for cand in reversed(cand_list):
                    if window[cand] != plain[i]:
                        continue
                    mlen = 0
                    sim_off = cand
                    sim_wpos = wpos
                    overwritten: dict[int, int] = {}
                    while mlen < max_len:
                        wb = overwritten.get(sim_off, window[sim_off])
                        if wb != plain[i + mlen]:
                            break
                        overwritten[sim_wpos] = wb
                        sim_wpos = (sim_wpos + 1) & 0x3FF
                        sim_off = (sim_off + 1) & 0x3FF
                        mlen += 1
                    if mlen >= 2 and mlen > best_len:
                        best_len = mlen
                        best_off = cand
                        if best_len == max_len:
                            break
        if best_len >= 2:
            put_bits((best_off << 4) | (best_len - 2), 15)
            for k in range(best_len):
                advance_byte(plain[i + k])
            i += best_len
        else:
            b = plain[i]
            put_bits(0x100 | b, 9)
            advance_byte(b)
            i += 1

    put_bits(0, 15)
    if bit_cnt > 0:
        out.append((bit_buf << (8 - bit_cnt)) & 0xFF)
    return bytes(out)


def lzss_decompress_vbf(data: bytes) -> bytes:
    """解压 Volvo VBF `data_format_identifier=0x10` (MSB-first LZSS: 10-bit offset, 4-bit len+2, win=1024@1)."""
    if not isinstance(data, bytes):
        data = bytes(data)
    fast = _fast_lzss_decompress(data, strict_trunc=False)
    if fast is not None:
        return fast

    nbits = len(data) * 8
    pos = 0
    window = bytearray(1024)
    wpos = 1
    out = bytearray()

    while pos < nbits:
        flag = (data[pos >> 3] >> (7 - (pos & 7))) & 1
        pos += 1
        if flag:
            if pos + 8 > nbits:
                break
            b = 0
            for _ in range(8):
                b = (b << 1) | ((data[pos >> 3] >> (7 - (pos & 7))) & 1)
                pos += 1
            out.append(b)
            window[wpos] = b
            wpos = (wpos + 1) & 0x3FF
        else:
            if pos + 14 > nbits:
                break
            val = 0
            for _ in range(14):
                val = (val << 1) | ((data[pos >> 3] >> (7 - (pos & 7))) & 1)
                pos += 1
            off = val >> 4
            if off == 0:
                break
            length = (val & 0x0F) + 2
            for _ in range(length):
                b = window[off]
                out.append(b)
                window[wpos] = b
                wpos = (wpos + 1) & 0x3FF
                off = (off + 1) & 0x3FF
    return bytes(out)


def _vbf_data_format(vbf: VbfFile) -> int:
    """从 `dualscreen_bridge.container_header_parser.VbfFile` 安全提取 `data_format_identifier` (`0x00` 或 `0x10`)."""
    cached = getattr(vbf, "data_format", None)
    if isinstance(cached, int):
        return cached
    dfm = re.search(rb"data_format_identifier\s*=\s*(0x[0-9A-Fa-f]+|\d+)", vbf.header)
    return int(dfm.group(1), 0) if dfm else 0x00


def _block_decompressed(blk: VbfBlock, data_fmt: int) -> bytes:
    """从 `dualscreen_bridge.container_header_parser.VbfBlock` 获取解压后明文载荷 (同时缓存于实例 `.decompressed`)."""
    cached = getattr(blk, "decompressed", None)
    if isinstance(cached, (bytes, bytearray)) and (len(cached) > 0 or len(blk.data) == 0):
        return bytes(cached)
    plain = lzss_decompress_vbf(blk.data) if data_fmt == 0x10 else blk.data
    if binascii.crc_hqx(plain, 0xFFFF) != blk.crc16:
        raise ValueError(f"block @0x{blk.addr:08X} decompressed CRC16 mismatch")
    setattr(blk, "decompressed", plain)
    return plain


def parse_vbf(raw: bytes) -> VbfFile:
    """解析并校验 `0x00` / `0x10` VBF, 返回主仓兼容的 `dualscreen_bridge.container_header_parser.VbfFile` 实例."""
    h_pos = raw.find(b"header")
    i = raw.find(b"{", h_pos) if h_pos >= 0 else -1
    if i < 0:
        raise ValueError("not a VBF: no header")
    depth = 0
    while True:
        c = raw[i : i + 1]
        if c == b"{":
            depth += 1
        elif c == b"}":
            depth -= 1
            if depth == 0:
                break
        elif not c:
            raise ValueError("VBF header not closed")
        i += 1
    h = i + 1
    header, body = raw[:h], raw[h:]
    m = re.search(rb"file_checksum\s*=\s*(0x[0-9A-Fa-f]+|\d+)", header)
    if m and (binascii.crc32(body) & 0xFFFFFFFF) != int(m.group(1), 0):
        raise ValueError("VBF file_checksum mismatch")
    dfm = re.search(rb"data_format_identifier\s*=\s*(0x[0-9A-Fa-f]+|\d+)", header)
    data_fmt = int(dfm.group(1), 0) if dfm else 0x00
    if data_fmt not in (0x00, 0x10):
        raise ValueError(f"unsupported VBF data_format_identifier=0x{data_fmt:02X}")

    blocks: list[VbfBlock] = []
    pos = 0
    while pos + 8 <= len(body):
        addr, n = struct.unpack_from(">II", body, pos)
        if pos + 10 + n > len(body):
            raise ValueError("VBF truncated block")
        data = body[pos + 8 : pos + 8 + n]
        (crc,) = struct.unpack_from(">H", body, pos + 8 + n)
        plain = lzss_decompress_vbf(data) if data_fmt == 0x10 else data
        if binascii.crc_hqx(plain, 0xFFFF) != crc:
            raise ValueError(f"block @0x{addr:08X} CRC16 mismatch")
        blk = VbfBlock(addr, data, crc)
        setattr(blk, "decompressed", plain)
        blocks.append(blk)
        pos += 10 + n
    if pos != len(body):
        raise ValueError("VBF trailing garbage")
    vbf = VbfFile(header, blocks)
    setattr(vbf, "data_format", data_fmt)
    return vbf


# --------------------------------------------------------------------------- 数据模型


@dataclass
class SpaSubEntry:
    index: int
    section_code: int
    count: int
    block_name: str
    dest_path: str
    filename: str
    uncompressed_len: int
    load_addr: int
    crc32: int
    virtual_offset: int


@dataclass
class SpaApplicationManifest:
    sw_part_number: str
    sw_version: str
    sw_part_type: str
    ecu_address: int
    data_format: int
    total_payload_bytes: int
    w_tag: str
    v_tag: str
    entries: list[SpaSubEntry]


# --------------------------------------------------------------------------- 解析 SPA_APPLICATION / SPA_PPLICATION


def _parse_block0_descriptor_records(b0_text: str) -> tuple[str, int, int, str, str, list[dict], list[dict]]:
    if '"SPA_APPLICATION"' not in b0_text and f'"{CDDB_DESC_BANNER}"' not in b0_text:
        raise ValueError("Block 0 is neither an SPA_APPLICATION nor an SPA_PPLICATION manifest")

    desc_part = b0_text.split("sw_part_number")[0]
    quoted = re.findall(r'"([^"]*)"', desc_part)
    if not quoted or quoted[0] not in ("SPA_APPLICATION", CDDB_DESC_BANNER):
        raise ValueError("Malformed SPA_APPLICATION / SPA_PPLICATION description array")
    banner = quoted[0]
    is_cddb_data = banner == CDDB_DESC_BANNER
    flat = "".join(quoted[1:])

    m_hdr = re.match(r"M=([0-9A-Fa-f]+),Z=([0-9A-Fa-f]+),W=([^,]+),V=([^,]+),", flat)
    if not m_hdr:
        raise ValueError(f"Unrecognized SPA descriptor prefix: {flat[:64]!r}")
    m_raw = m_hdr.group(1)
    m_count = int(m_raw, 10) if (is_cddb_data and m_raw.isdigit()) else int(m_raw, 16)
    z_total = int(m_hdr.group(2), 16)
    w_tag, v_tag = m_hdr.group(3), m_hdr.group(4)
    rest = flat[m_hdr.end() :]

    sec_pat = re.compile(
        r"S=([0-9A-Fa-f]+),N=([0-9A-Fa-f]+),B=([^,]*),L=([0-9A-Fa-f]+),A=([0-9A-Fa-f]+),C=([0-9A-Fa-f]+),P=([^,]*),"
    )
    file_pat = re.compile(r"F=([^,]+),a=([0-9A-Fa-f]+),l=([0-9A-Fa-f]+),i=([0-9A-Fa-f]+)(?:,|$)")

    sections: list[dict] = []
    files: list[dict] = []
    pos = 0
    for _ in range(m_count):
        ms = sec_pat.match(rest, pos)
        if not ms:
            raise ValueError(f"Failed parsing section spec at: {rest[pos:pos+80]!r}")
        sec = {
            "S": int(ms.group(1), 16),
            "N": int(ms.group(2), 16),
            "B": ms.group(3),
            "L": int(ms.group(4), 16),
            "A": int(ms.group(5), 16),
            "C": int(ms.group(6), 16),
            "P": ms.group(7),
        }
        sections.append(sec)
        pos = ms.end()
        if file_pat.match(rest, pos):
            for _ in range(sec["N"]):
                mf = file_pat.match(rest, pos)
                if not mf:
                    raise ValueError(f"Failed parsing interleaved file spec at: {rest[pos:pos+80]!r}")
                files.append(
                    {
                        "F": mf.group(1),
                        "a": int(mf.group(2), 16),
                        "l": int(mf.group(3), 16),
                        "i": int(mf.group(4), 16),
                    }
                )
                pos = mf.end()

    while pos < len(rest):
        mf = file_pat.match(rest, pos)
        if not mf:
            raise ValueError(f"Failed parsing file spec at: {rest[pos:pos+80]!r}")
        files.append(
            {
                "F": mf.group(1),
                "a": int(mf.group(2), 16),
                "l": int(mf.group(3), 16),
                "i": int(mf.group(4), 16),
            }
        )
        pos = mf.end()

    if sum(s["N"] for s in sections) != len(files):
        raise ValueError(
            f"Section chunk sum ({sum(s['N'] for s in sections)}) != file count ({len(files)})"
        )
    return banner, m_count, z_total, w_tag, v_tag, sections, files


def parse_spa_application(vbf: VbfFile, raw_vbf: bytes | None = None) -> SpaApplicationManifest:
    """解析并校验 Block 0 中的 `SPA_APPLICATION` 或 `SPA_PPLICATION  ` 内层容器描述表."""
    if not vbf.blocks:
        raise ValueError("VBF has no blocks")
    data_fmt = _vbf_data_format(vbf)
    b0_plain = _block_decompressed(vbf.blocks[0], data_fmt)
    b0_text = b0_plain.decode("latin1")
    banner, _, z_total, w_tag, v_tag, sections, files = _parse_block0_descriptor_records(b0_text)

    if len(vbf.blocks) != 1 + len(files):
        raise ValueError(f"VBF block count ({len(vbf.blocks)}) != 1 + {len(files)}")

    entries: list[SpaSubEntry] = []
    f_cursor = 0
    expected_pos = len(vbf.header) + 10 + len(b0_plain) + 8
    for sec_idx, sec in enumerate(sections):
        n_chunks = sec["N"]
        chunk_plains = []
        running_mod_addr = sec["A"]
        for _ in range(n_chunks):
            fl = files[f_cursor]
            blk = vbf.blocks[f_cursor + 1]
            plain = _block_decompressed(blk, data_fmt)
            if len(plain) != fl["l"]:
                raise ValueError(
                    f"Sub-file #{f_cursor} ({fl['F']}) length mismatch: plain={len(plain)} vs l={fl['l']}"
                )
            if banner == CDDB_DESC_BANNER:
                joined_win = f"{sec['P']}\\{fl['F']}" if sec["P"] else fl["F"]
                rel_norm = ntpath.normpath(joined_win.lstrip("\\/"))
                if ".." in rel_norm.split("\\"):
                    raise ValueError(f"Install path for {fl['F']} does not resolve cleanly: {joined_win!r}")
                if fl["a"] != expected_pos:
                    raise ValueError(
                        f"Descriptor offset 0x{fl['a']:08X} for {fl['F']} != expected 0x{expected_pos:08X}"
                    )
                if data_fmt == 0x00 and raw_vbf is not None and raw_vbf[fl["a"] : fl["a"] + fl["l"]] != plain:
                    raise ValueError(
                        f"Descriptor offset 0x{fl['a']:08X} for {fl['F']} does not point at its raw data"
                    )
                if data_fmt == 0x10 and n_chunks > 1 and blk.addr != running_mod_addr:
                    raise ValueError(
                        f"Block addr 0x{blk.addr:08X} for {fl['F']} != expected module offset 0x{running_mod_addr:08X}"
                    )
            expected_pos += len(blk.data) + 10
            running_mod_addr += len(plain)
            chunk_plains.append(plain)
            entries.append(
                SpaSubEntry(
                    index=fl["i"],
                    section_code=sec["S"],
                    count=n_chunks,
                    block_name=sec["B"],
                    dest_path=sec["P"],
                    filename=fl["F"],
                    uncompressed_len=fl["l"],
                    load_addr=blk.addr,
                    crc32=zlib.crc32(plain) & 0xFFFFFFFF,
                    virtual_offset=fl["a"],
                )
            )
            f_cursor += 1
        combined = b"".join(chunk_plains)
        if len(combined) != sec["L"]:
            raise ValueError(f"Section #{sec_idx} ({sec['B']}) total len {len(combined)} != L={sec['L']}")
        comb_crc = zlib.crc32(combined) & 0xFFFFFFFF
        if comb_crc != sec["C"]:
            raise ValueError(
                f"Section #{sec_idx} ({sec['B']}) CRC32 mismatch: actual=0x{comb_crc:08X} vs C=0x{sec['C']:08X}"
            )

    actual_z = sum(e.uncompressed_len for e in entries)
    if actual_z != z_total:
        raise ValueError(f"Z total mismatch: header=0x{z_total:08X} vs sum=0x{actual_z:08X}")

    return SpaApplicationManifest(
        sw_part_number=vbf.field("sw_part_number"),
        sw_version=vbf.field("sw_version"),
        sw_part_type=vbf.field("sw_part_type") or "EXE",
        ecu_address=int(vbf.field("ecu_address") or "0x1201", 0),
        data_format=data_fmt,
        total_payload_bytes=z_total,
        w_tag=w_tag,
        v_tag=v_tag,
        entries=entries,
    )


# --------------------------------------------------------------------------- 构造器: PBR / PNG / Manifest / VBF


def make_hdd_p0_fat32_pbr() -> bytes:
    """生成 512 B Sensus `HDD_P0` (12.0 GB FAT32, hiddSec=0x8800) 引导扇区 BPB."""
    sec = bytearray(512)
    sec[0:3] = b"\xeb\x58\x90"
    sec[3:11] = b"MSDOS5.0"
    struct.pack_into(
        "<HBHBHHBHHHIII",
        sec,
        11,
        512,
        16,
        0x201E,
        2,
        0,
        0,
        0xF8,
        0,
        63,
        255,
        0x00008800,
        0x01800000,
        0x00002FF1,
    )
    struct.pack_into("<HHIHHH", sec, 40, 0, 0, 2, 1, 6, 0)
    sec[64] = 0x80
    sec[66] = 0x29
    struct.pack_into("<I", sec, 67, 0x488469E4)
    sec[71:82] = b"NO NAME    "
    sec[82:90] = b"FAT32   "
    sec[510:512] = b"\x55\xaa"
    return bytes(sec)


def make_rgba_png(
    width: int = 84,
    height: int = 84,
    rgb: tuple[int, int, int] = (24, 92, 180),
) -> bytes:
    """用纯标准库生成任意尺寸合法 8-bit RGBA PNG 图标 (带自适应圆角深蓝底与白色内描边)."""
    r, g, b = rgb
    radius = max(4, min(width, height) // 10)
    border_lo = max(2, radius // 2 - 1)
    border_hi = border_lo + max(1, min(width, height) // 48)
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        for x in range(width):
            dx = min(x, width - 1 - x)
            dy = min(y, height - 1 - y)
            if dx < radius and dy < radius and (radius - dx) ** 2 + (radius - dy) ** 2 > radius**2:
                rows.extend((0, 0, 0, 0))
            elif border_lo <= dx <= border_hi or border_lo <= dy <= border_hi:
                rows.extend((235, 242, 255, 255))
            else:
                rows.extend((r, g, b, 255))

    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), level=9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def make_rgba_png_84(rgb: tuple[int, int, int] = (24, 92, 180)) -> bytes:
    return make_rgba_png(84, 84, rgb=rgb)


def validate_small_package_id(package_id: int, allow_any_id: bool = False) -> None:
    """校验 Sensus `PackageID`: 强制落在 `0x50..0xFF` 且避开全部已知占用槽位."""
    if not (0x00000001 <= package_id <= 0xFFFFFFFF):
        raise ValueError("package_id must be a 32-bit unsigned integer")
    if package_id in KNOWN_COMMUNITY_PACKAGE_IDS:
        owner = KNOWN_COMMUNITY_PACKAGE_IDS[package_id]
        raise ValueError(
            f"PackageID 0x{package_id:08X} conflicts with {owner}; pick an unoccupied slot (e.g. 0x000000CA)"
        )
    if not allow_any_id and not (SMALL_PACKAGE_ID_MIN <= package_id <= SMALL_PACKAGE_ID_MAX):
        raise ValueError(
            f"PackageID 0x{package_id:08X} is outside recommended IHU small-ID range "
            f"0x{SMALL_PACKAGE_ID_MIN:08X}..0x{SMALL_PACKAGE_ID_MAX:08X} (pass allow_any_id=True to override)"
        )


def default_part_number_for_package_id(package_id: int) -> str:
    """为每个 `PackageID` 派生全局唯一、严格匹配 `^\\d{8}[A-Z]{2}$` 的 10 位 OTA 控制件号."""
    pid = package_id & 0xFFFFFFFF
    if pid == 0x000000C1:
        return "99535041AA"
    if pid == 0x000000C2:
        return "99535042AA"
    if pid <= 0xFFF:
        return f"99536{pid:03d}AA"
    return f"99{pid % 1000000:06d}AA"


def validate_manifest_part_number(part_number: str, package_id: int | None = None) -> str:
    """校验 `ManifestFile.ini` 的 `PartNumber` 严格匹配 `^\\d{8}[A-Z]{2}$` 且不与其他已占用槽位撞号."""
    pn = (part_number or "").strip().strip('"')
    if not PART_NUMBER_RE.fullmatch(pn):
        raise ValueError(
            f"Manifest PartNumber {part_number!r} must strictly match ^\\d{{8}}[A-Z]{{2}}$ "
            "(8 decimal digits + 2 uppercase ASCII letters, no hex A-F in prefix)"
        )
    owner_pid = KNOWN_RESERVED_PART_NUMBERS.get(pn)
    if owner_pid is not None and package_id is not None and owner_pid != package_id:
        raise ValueError(
            f"PartNumber {pn!r} is reserved by PackageID 0x{owner_pid:08X} "
            f"(cannot reuse for 0x{package_id:08X}; cross-package PartNumber collision triggers QtArbiter deletion)"
        )
    return pn


def build_manifest_ini_v4(
    package_id: int,
    app_name: str,
    exe_name: str,
    app_version: int = 100000,
    part_number: str | None = None,
    category: int = 1,
    audio_priority: int = 0,
    memory_kb: int = 16384,
    icon_name: str = "icon.png",
    icon_ota_name: str = "otaicon.png",
    icon_min_name: str = "miniicon.png",
    app_icon_name: str = "appicon.png",
    enable_maximized_tile: bool = True,
    service_processes: list[str] | None = None,
) -> bytes:
    pn = validate_manifest_part_number(
        part_number or default_part_number_for_package_id(package_id),
        package_id=package_id,
    )
    lines = [
        "[Common]",
        "",
        "FormatVersion           = 4",
        f"PackageID               = 0x{package_id:08X}",
        f'PartNumber              = "{pn}"',
        "QtVersionRequirement    = 511",
        ";; 0=NAVIGATION 1=MEDIA 2=TELEPHONY 3=OTHER",
        f"ApplicationCategory     = {category}",
        ";; 0=ENTERTAINMENT_MEDIA 1=INFOTAINMENT_OTHER 2=INFOTAINMENT_NAVI 3=INFOTAINMENT_TEL",
        f"AudioOutputPriority     = {audio_priority}",
        f"ApplicationVersion      = {app_version}",
        f"UseApplicationMemory    = {memory_kb}",
        f'IconPath                = "{icon_name}"',
        f'IconPathOTA             = "{icon_ota_name}"',
        f"EnableMaximizedTile     = {1 if enable_maximized_tile else 0}",
        f'IconPathMinimized       = "{icon_min_name}"',
        f'ViewProcessName         = "{exe_name}"',
        f'ApplicationName         = "{app_name}"',
    ]
    for idx, svc in enumerate((service_processes or [])[:4], start=1):
        lines.append(f'ServiceProcessName{idx}     = "{svc}"')
    lines.extend(
        [
            "",
            "[ApplicationNameENG_US]",
            f'ApplicationName         = "{app_name}"',
            "",
            "[Framework]",
            'AppStatus               = "Release"',
            f'AppIcon                 = "{app_icon_name}"',
            "EnableAnalytics         = false",
            f'ProjectApplicationName  = "{app_name}"',
            f'ProjectName             = "{app_name}"',
            "",
        ]
    )
    text = "\r\n".join(lines)
    return b"\xff\xfe" + text.encode("utf-16le")


def build_manifest_ini(
    package_id: int,
    app_name: str,
    exe_name: str,
    app_version: int = 100,
    part_number: str = "99999999AA",
    icon_name: str = "icon.png",
    icon_ota_name: str = "iconot.png",
    memory_kb: int = 16384,
) -> bytes:
    pn = validate_manifest_part_number(part_number, package_id=package_id)
    lines = [
        "[Common]",
        "FormatVersion=1",
        f"PackageID=0x{package_id:08X}",
        f"PartNumber={pn}",
        "QtVersionRequirement=510",
        "TileTemplate=1",
        "ApplicationCategory=3",
        "AudioOutputPriority=0",
        f"ApplicationVersion={app_version}",
        f"ApplicationName={app_name}",
        f"UseApplicationMemory={memory_kb}",
        f"IconPath={icon_name}",
        f"IconPathOTA={icon_ota_name}",
        f"ViewProcessName={exe_name}",
        "",
    ]
    text = "\r\n".join(lines)
    return b"\xff\xfe" + text.encode("utf-16le")


def build_speech_ver_file(dbver: int, swl8pn: str = "00000000AA") -> bytes:
    lines = [
        "FORMATVERSION:2.0.0",
        "MYVERSION:2.0.0",
        "",
        "SPCAPL,SPCDB,MAPDB",
        "2.0.0,2.0.0,2.0.0",
        "",
        f"SWL8PN:{swl8pn}",
        f"DBVER:{dbver}",
        "",
    ]
    return "\r\n".join(lines).encode("ascii")


def build_app_zip(
    package_id: int,
    app_name: str,
    exe_bytes: bytes,
    exe_name: str | None = None,
    app_version: int = 100,
    icon_bytes: bytes | None = None,
    manifest_bytes: bytes | None = None,
    extra_files: dict[str, bytes] | None = None,
) -> tuple[str, bytes]:
    if not (0x00000001 <= package_id <= 0xFFFFFFFF):
        raise ValueError("package_id must be a 32-bit unsigned integer")
    if exe_bytes[:2] != b"MZ":
        raise ValueError("exe_bytes is not a valid WinCE PE executable (missing 'MZ' magic)")
    final_exe_name = exe_name or f"{app_name}.exe"
    icon = icon_bytes if icon_bytes is not None else make_rgba_png_84()
    icon_stem = re.sub(r"[^a-z0-9]", "", app_name.lower())[:4] or "app"
    icon_fn = f"{icon_stem}.png"
    icon_ota_fn = f"{icon_stem}ot.png"

    if manifest_bytes is None:
        manifest = build_manifest_ini(
            package_id=package_id,
            app_name=app_name,
            exe_name=final_exe_name,
            app_version=app_version,
            icon_name=icon_fn,
            icon_ota_name=icon_ota_fn,
        )
    elif not manifest_bytes.startswith(b"\xff\xfe"):
        txt = manifest_bytes.decode("utf-8").replace("\r\n", "\n").replace("\n", "\r\n")
        manifest = b"\xff\xfe" + txt.encode("utf-16le")
    else:
        manifest = manifest_bytes

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("ManifestFile.ini", manifest)
        zf.writestr(final_exe_name, exe_bytes)
        zf.writestr(icon_fn, icon)
        zf.writestr(icon_ota_fn, icon)
        for rel_name, payload in (extra_files or {}).items():
            zf.writestr(rel_name, payload)
    return f"0x{package_id:08X}.zip", buf.getvalue()


def _format_outer_vbf_header(
    sw_part_number: str,
    sw_version: str,
    sw_part_type: str,
    data_format: int,
    ecu_address: int,
    file_checksum: int,
) -> bytes:
    lines = [
        "vbf_version = 2.5;",
        "header {",
        f'    sw_part_number = "{sw_part_number}";',
        f'    sw_version = "{sw_version}";',
        f"    sw_part_type = {sw_part_type};",
        f"    data_format_identifier = 0x{data_format:02X};",
        f"    ecu_address = 0x{ecu_address:04X};",
        f"    file_checksum = 0x{file_checksum:08X};",
        "}",
    ]
    return "\r\n".join(lines).encode("ascii")


def _format_block0_inner_header(
    sw_part_number: str,
    sw_version: str,
    sw_part_type: str,
    data_format: int,
    ecu_address: int,
    w_tag: str,
    v_tag: str,
    section_groups: list[dict],
    offsets: list[int],
) -> bytes:
    z_total = sum(g["L"] for g in section_groups)
    parts = [f"M={len(section_groups):02X},Z={z_total:08X},W={w_tag},V={v_tag}"]
    flat_chunks = []
    for g in section_groups:
        parts.append(
            f"S={g['S']:02X},N={len(g['chunks']):08X},B={g['B']},L={g['L']:08X},"
            f"A={g['A']:08X},C={g['C']:08X},P={g['P']}"
        )
        flat_chunks.extend(g["chunks"])
    for idx, (ch, off) in enumerate(zip(flat_chunks, offsets)):
        parts.append(f"F={ch['F']},a={off:08X},l={ch['plain_len']:08X},i={idx:08X}")
    flat = ",".join(parts)
    chunks = [flat[i : i + 72] for i in range(0, len(flat), 72)]

    lines = [
        "vbf_version = 2.5;",
        "header {",
        "    description = {",
        '        "SPA_APPLICATION",',
    ]
    for k, ch in enumerate(chunks):
        comma = "," if k + 1 < len(chunks) else ""
        lines.append(f'        "{ch}"{comma}')
    lines.extend(
        [
            "    };",
            f'    sw_part_number = "{sw_part_number}";',
            f'    sw_version = "{sw_version}";',
            f"    sw_part_type = {sw_part_type};",
            f"    data_format_identifier = 0x{data_format:02X};",
            f"    ecu_address = 0x{ecu_address:04X};",
            "    file_checksum = 0x00000000;",
            "}",
        ]
    )
    return "\r\n".join(lines).encode("latin1")


def assemble_spa_application_vbf(
    sub_blocks: list[dict],
    sw_part_number: str = SPEECH_PART_NUMBER,
    sw_version: str = "CI",
    sw_part_type: str = "EXE",
    ecu_address: int = IHU_ECU_ADDRESS,
    w_tag: str = DEFAULT_W_TAG,
    v_tag: str = DEFAULT_V_TAG,
) -> bytes:
    section_groups: list[dict] = []
    all_raw_blocks: list[dict] = []
    for item in sub_blocks:
        if "chunks" in item:
            grp_chunks = []
            for ch in item["chunks"]:
                if "raw_lzss" in ch:
                    c_item = {
                        "F": ch["F"],
                        "A": ch.get("A", 0),
                        "plain_len": ch["plain_len"],
                        "crc16": ch["crc16"],
                        "raw_lzss": ch["raw_lzss"],
                    }
                else:
                    p = ch["plain"]
                    c_item = {
                        "F": ch["F"],
                        "A": ch.get("A", 0),
                        "plain_len": len(p),
                        "crc16": binascii.crc_hqx(p, 0xFFFF),
                        "raw_lzss": lzss_compress_vbf(p),
                    }
                grp_chunks.append(c_item)
                all_raw_blocks.append(c_item)
            section_groups.append(
                {
                    "S": item["S"],
                    "B": item["B"],
                    "P": item["P"],
                    "A": item.get("A", 0),
                    "L": item["L"],
                    "C": item["C"],
                    "chunks": grp_chunks,
                }
            )
        else:
            if "raw_lzss" in item:
                raw_lzss = item["raw_lzss"]
                plain_len = item["plain_len"]
                crc32 = item["crc32"]
                crc16 = item["crc16"]
            else:
                plain = item["plain"]
                plain_len = len(plain)
                crc32 = zlib.crc32(plain) & 0xFFFFFFFF
                crc16 = binascii.crc_hqx(plain, 0xFFFF)
                raw_lzss = lzss_compress_vbf(plain)
            c_item = {
                "F": item["F"],
                "A": item.get("A", 0),
                "plain_len": plain_len,
                "crc16": crc16,
                "raw_lzss": raw_lzss,
            }
            all_raw_blocks.append(c_item)
            section_groups.append(
                {
                    "S": item["S"],
                    "B": item["B"],
                    "P": item["P"],
                    "A": item.get("A", 0),
                    "L": plain_len,
                    "C": crc32,
                    "chunks": [c_item],
                }
            )

    outer_placeholder = _format_outer_vbf_header(sw_part_number, sw_version, sw_part_type, 0x10, ecu_address, 0)
    b0_dummy = _format_block0_inner_header(
        sw_part_number,
        sw_version,
        sw_part_type,
        0x10,
        ecu_address,
        w_tag,
        v_tag,
        section_groups,
        [0] * len(all_raw_blocks),
    )
    offsets = []
    cur = len(outer_placeholder) + 10 + len(b0_dummy) + 8
    for c_item in all_raw_blocks:
        offsets.append(cur)
        cur += len(c_item["raw_lzss"]) + 10

    b0_plain = _format_block0_inner_header(
        sw_part_number, sw_version, sw_part_type, 0x10, ecu_address, w_tag, v_tag, section_groups, offsets
    )
    assert len(b0_plain) == len(b0_dummy), "Block 0 length must be invariant to 8-hex-digit offset values"
    b0_raw = lzss_compress_vbf(b0_plain)
    b0_crc16 = binascii.crc_hqx(b0_plain, 0xFFFF)

    body_parts = [struct.pack(">II", 0, len(b0_raw)) + b0_raw + struct.pack(">H", b0_crc16)]
    for c_item in all_raw_blocks:
        raw_blk = c_item["raw_lzss"]
        body_parts.append(struct.pack(">II", c_item["A"], len(raw_blk)) + raw_blk + struct.pack(">H", c_item["crc16"]))
    body = b"".join(body_parts)
    file_crc32 = binascii.crc32(body) & 0xFFFFFFFF
    outer_hdr = _format_outer_vbf_header(sw_part_number, sw_version, sw_part_type, 0x10, ecu_address, file_crc32)
    return outer_hdr + body


def pack_app_container_codec(
    apps: list[tuple[str, bytes]],
    dbver: int = 2029125,
    sw_version: str = "CI",
    pbr_bytes: bytes | None = None,
) -> bytes:
    if not apps:
        raise ValueError("At least one app zip is required")
    pbr = pbr_bytes if pbr_bytes is not None else make_hdd_p0_fat32_pbr()
    if len(pbr) != 512:
        raise ValueError(f"HDD_P0_PBR.img must be 512 bytes (got {len(pbr)})")

    sub_blocks: list[dict] = [
        {"S": 0x2C, "N": 1, "B": "SpeechDB_Image", "P": "", "F": "HDD_P0_PBR.img", "plain": pbr},
    ]
    for zip_fn, zip_data in apps:
        sub_blocks.append(
            {"S": 0x1B, "N": 1, "B": "HDD5_SDS", "P": "HDD7\\apl\\", "F": zip_fn, "plain": zip_data}
        )
    sub_blocks.append(
        {
            "S": 0x2D,
            "N": 1,
            "B": "CompatibleData",
            "P": "SD\\VERSION\\SPEECH\\",
            "F": "V02_spDB.ver",
            "plain": build_speech_ver_file(dbver),
        }
    )
    out = assemble_spa_application_vbf(sub_blocks, sw_version=sw_version)
    parse_spa_application(parse_vbf(out))
    return out


# --------------------------------------------------------------------------- 备选通道: DATA/CDDB (32218469, 0x00 未压缩)


def cddb_dest_for_package_id(package_id: int | str) -> str:
    if isinstance(package_id, int):
        if not (0x00000001 <= package_id <= 0xFFFFFFFF):
            raise ValueError("package_id must be a 32-bit unsigned integer")
        pkg_str = f"0x{package_id:08X}"
    else:
        pkg_str = package_id.strip()
    if not pkg_str or "\\" in pkg_str or "/" in pkg_str or ".." in pkg_str:
        raise ValueError(f"Invalid PackageID token: {package_id!r}")
    return f"HDD4\\z\\..\\..\\HDD3\\Qt\\{pkg_str}\\app\\"


def _cddb_descriptor_rows(files: list[tuple[str, bytes]], dest: str, offsets: list[int]) -> list[str]:
    total = sum(len(d) for _, d in files)
    parts = [f"M={len(files):02d},Z={total:08X},W={DEFAULT_W_TAG},V={CDDB_V_TAG}"]
    for (name, data), off in zip(files, offsets):
        c32 = zlib.crc32(data) & 0xFFFFFFFF
        parts.append(f"S=46,N=00000001,B=CDDB,L={len(data):08X},A=00000000,C={c32:08X},P={dest}")
        parts.append(f"F={name},a={off:08X},l={len(data):08X},i=00000000")
    text = ",".join(parts)
    return [f'"{CDDB_DESC_BANNER}"'] + [
        f'"{text[i : i + CDDB_ROW_WIDTH]}"' for i in range(0, len(text), CDDB_ROW_WIDTH)
    ]


def _cddb_inner_descriptor(
    part_number: str,
    sw_version: str,
    ecu_address: int,
    rows: list[str],
) -> bytes:
    base = _format_outer_vbf_header(part_number, sw_version, "DATA", 0x00, ecu_address, 0).decode("ascii")
    injected = base.replace(
        "header {\r\n",
        "header {\r\n    description = {\r\n        " + ",\r\n        ".join(rows) + "\r\n    };\r\n",
    )
    return (injected + "\r\n").encode("ascii")


def pack_cddb_data_vbf(
    files: list[tuple[str, bytes]],
    dest: str,
    sw_part_number: str = CDDB_PART_NUMBER,
    sw_version: str = "AA",
    ecu_address: int = IHU_ECU_ADDRESS,
) -> bytes:
    if not files:
        raise ValueError("At least one file is required")
    for name, _ in files:
        if ntpath.basename(name) != name or not name or "/" in name or "\\" in name:
            raise ValueError(f"File name must be a bare filename, not a path: {name!r}")
    rel_norm = ntpath.normpath(dest.lstrip("\\/"))
    if ".." in rel_norm.split("\\"):
        raise ValueError(f"Destination path does not resolve cleanly: {dest!r}")

    header_len = len(_format_outer_vbf_header(sw_part_number, sw_version, "DATA", 0x00, ecu_address, 0))
    sizing_rows = _cddb_descriptor_rows(files, dest, [0] * len(files))
    sizing_inner = _cddb_inner_descriptor(sw_part_number, sw_version, ecu_address, sizing_rows)

    offset = header_len + 10 + len(sizing_inner) + 8
    offsets: list[int] = []
    for _, data in files:
        offsets.append(offset)
        offset += len(data) + 10

    rows = _cddb_descriptor_rows(files, dest, offsets)
    inner = _cddb_inner_descriptor(sw_part_number, sw_version, ecu_address, rows)
    if len(inner) != len(sizing_inner):
        raise RuntimeError("CDDB descriptor length changed between sizing passes")

    def frame_raw(payload: bytes) -> bytes:
        c16 = binascii.crc_hqx(payload, 0xFFFF)
        return struct.pack(">II", 0, len(payload)) + payload + struct.pack(">H", c16)

    body = frame_raw(inner) + b"".join(frame_raw(data) for _, data in files)
    file_crc32 = zlib.crc32(body) & 0xFFFFFFFF
    raw = _format_outer_vbf_header(sw_part_number, sw_version, "DATA", 0x00, ecu_address, file_crc32) + body
    parse_spa_application(parse_vbf(raw), raw_vbf=raw)
    return raw


def build_cddb_app_vbf(
    package_id: int,
    app_name: str,
    exe_bytes: bytes,
    exe_name: str | None = None,
    sw_version: str = "AA",
    sw_part_number: str = CDDB_PART_NUMBER,
    ecu_address: int = IHU_ECU_ADDRESS,
    app_version: int = 100000,
    part_number: str | None = None,
    category: int = 1,
    audio_priority: int = 0,
    memory_kb: int = 16384,
    icon_bytes: bytes | None = None,
    ota_icon_bytes: bytes | None = None,
    mini_icon_bytes: bytes | None = None,
    app_icon_bytes: bytes | None = None,
    manifest_bytes: bytes | None = None,
    extra_files: list[tuple[str, bytes]] | None = None,
    service_processes: list[str] | None = None,
) -> bytes:
    if not (0x00000001 <= package_id <= 0xFFFFFFFF):
        raise ValueError("package_id must be a 32-bit unsigned integer")
    if exe_bytes[:2] != b"MZ":
        raise ValueError("exe_bytes is not a valid WinCE PE executable (missing 'MZ' magic)")
    final_exe_name = exe_name or f"{app_name}.exe"

    if manifest_bytes is None:
        manifest = build_manifest_ini_v4(
            package_id=package_id,
            app_name=app_name,
            exe_name=final_exe_name,
            app_version=app_version,
            part_number=part_number,
            category=category,
            audio_priority=audio_priority,
            memory_kb=memory_kb,
            service_processes=service_processes,
        )
    elif not manifest_bytes.startswith(b"\xff\xfe"):
        txt = manifest_bytes.decode("utf-8").replace("\r\n", "\n").replace("\n", "\r\n")
        manifest = b"\xff\xfe" + txt.encode("utf-16le")
    else:
        manifest = manifest_bytes

    icon_84 = icon_bytes if icon_bytes is not None else make_rgba_png(84, 84)
    ota_84 = ota_icon_bytes if ota_icon_bytes is not None else icon_84
    mini_80 = mini_icon_bytes if mini_icon_bytes is not None else make_rgba_png(80, 80)
    app_176 = app_icon_bytes if app_icon_bytes is not None else make_rgba_png(176, 176)

    files: list[tuple[str, bytes]] = [
        ("ManifestFile.ini", manifest),
        (final_exe_name, exe_bytes),
        ("icon.png", icon_84),
        ("otaicon.png", ota_84),
        ("miniicon.png", mini_80),
        ("appicon.png", app_176),
    ]
    if extra_files:
        files.extend(extra_files)

    dest = cddb_dest_for_package_id(package_id)
    return pack_cddb_data_vbf(
        files=files,
        dest=dest,
        sw_part_number=sw_part_number,
        sw_version=sw_version,
        ecu_address=ecu_address,
    )


# --------------------------------------------------------------------------- IHU 3.2 首选通道: 31667039 Gracenote (0x10 LZSS)


def build_spappstore_manifest_ini(
    package_id: int,
    app_name: str,
    exe_name: str,
    app_version: int = 100,
    version_name: str = "1.0.0",
    part_number: str | None = None,
    category: int = 3,
    audio_priority: int = 1,
    memory_kb: int = 16384,
    maximized_tile: int = 1,
    icon_path: str = "app_pane.png",
    icon_ota_path: str = "icon.png",
    icon_mini_path: str = "mini.png",
    tile_icon_path: str = "tile_icon.png",
    service_processes: list[str] | None = None,
    allow_any_id: bool = False,
    display_name_en: str | None = None,
    display_name_zh: str | None = None,
) -> bytes:
    """按 IHU 3.2 实车规范构造带 UTF-16LE BOM (`FF FE`) 的 `FormatVersion = 4` `ManifestFile.ini`."""
    validate_small_package_id(package_id, allow_any_id=allow_any_id)
    resolved_pn = validate_manifest_part_number(
        part_number or default_part_number_for_package_id(package_id),
        package_id=package_id,
    )
    ver_tag = version_name.lstrip("vV") or "1.0.0"
    project = Path(exe_name).stem or app_name
    en_title = (display_name_en or app_name).strip() or app_name
    zh_title = (display_name_zh or en_title).strip() or en_title

    lines = [
        "[Common]",
        "FormatVersion           = 4",
        f"PackageID               = 0x{package_id:08X}",
        f'PartNumber              = "{resolved_pn}"',
        f'ApplicationName         = "{en_title}"',
        f'ViewProcessName         = "{exe_name}"',
        "QtVersionRequirement    = 511",
        f"ApplicationCategory     = {category}",
        f"AudioOutputPriority     = {audio_priority}",
        f"ApplicationVersion      = {app_version}",
        f"UseApplicationMemory    = {memory_kb}",
        f'IconPath                = "{icon_path}"',
        f'IconPathOTA             = "{icon_ota_path}"',
        f'IconPathMinimized       = "{icon_mini_path}"',
        f"EnableMaximizedTile     = {maximized_tile}",
        f'LegacyName              = "{app_name}"',
    ]
    for idx, svc in enumerate((service_processes or [])[:4], start=1):
        lines.append(f'ServiceProcessName{idx}\t\t= "{svc}"')
    lines.append("")
    for lang in SENSUS_NAME_LANGS:
        loc_title = zh_title if lang.startswith("CHINESE") else en_title
        lines.append(f"[ApplicationName{lang}]")
        lines.append(f'ApplicationName                       = "{loc_title}"')
    lines.append("")
    for lang in SENSUS_TTS_LANGS:
        loc_tts = zh_title if lang.startswith("CHINESE") else en_title
        lines.append(f"[TTSName{lang}]")
        lines.append(f'ApplicationNameTTS     = "{loc_tts}"')
    lines.extend(
        [
            "",
            "[Framework]",
            f'BuildVersion = "v{ver_tag}"',
            'IhuGenerations = "ALL"',
            'AppStatus   = "Debug"',
            f'AppIcon     = "{tile_icon_path}"',
            f'ProjectApplicationName = "{project}"',
            f'ProjectName = "{project}"',
            "",
        ]
    )
    return b"\xff\xfe" + "\n".join(lines).encode("utf-16le")


def _validate_arm_pe_for_ihu(exe_bytes: bytes) -> None:
    if len(exe_bytes) < 64 or exe_bytes[:2] != b"MZ":
        raise ValueError("exe_bytes is not a valid PE executable (missing 'MZ' magic)")
    pe_off = int.from_bytes(exe_bytes[60:64], "little")
    if pe_off >= 0x100000 or pe_off + 6 > len(exe_bytes) or exe_bytes[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("exe_bytes has invalid PE signature offset")
    machine = int.from_bytes(exe_bytes[pe_off + 4 : pe_off + 6], "little")
    if machine not in (0x01C0, 0x01C2, 0x01C4):
        raise ValueError(f"exe_bytes PE machine=0x{machine:04X} is not ARM (expected 0x01C0/0x01C2/0x01C4)")


def build_gracenote_app_files(
    package_id: int,
    app_name: str,
    exe_bytes: bytes,
    exe_name: str | None = None,
    app_version: int = 100,
    version_name: str = "1.0.0",
    part_number: str | None = None,
    category: int = 3,
    audio_priority: int = 1,
    memory_kb: int = 16384,
    icon_84_bytes: bytes | None = None,
    icon_80_bytes: bytes | None = None,
    tile_176_bytes: bytes | None = None,
    manifest_bytes: bytes | None = None,
    extra_files: dict[str, bytes] | None = None,
    service_processes: list[str] | None = None,
    allow_any_id: bool = False,
    display_name_en: str | None = None,
    display_name_zh: str | None = None,
) -> dict[str, bytes]:
    """构造投递至 `\\HDD3\\Qt\\0x<PackageID>\\app\\` 的完整应用文件树."""
    validate_small_package_id(package_id, allow_any_id=allow_any_id)
    _validate_arm_pe_for_ihu(exe_bytes)
    final_exe_name = exe_name or f"{re.sub(r'[^A-Za-z0-9_]', '', app_name) or 'S90App'}.exe"

    png_84 = icon_84_bytes if icon_84_bytes is not None else make_rgba_png(84, 84)
    png_80 = icon_80_bytes if icon_80_bytes is not None else make_rgba_png(80, 80)
    png_176 = tile_176_bytes if tile_176_bytes is not None else make_rgba_png(176, 176)

    if manifest_bytes is None:
        manifest = build_spappstore_manifest_ini(
            package_id=package_id,
            app_name=app_name,
            exe_name=final_exe_name,
            app_version=app_version,
            version_name=version_name,
            part_number=part_number,
            category=category,
            audio_priority=audio_priority,
            memory_kb=memory_kb,
            service_processes=service_processes,
            allow_any_id=allow_any_id,
            display_name_en=display_name_en,
            display_name_zh=display_name_zh,
        )
    elif manifest_bytes.startswith(b"\xff\xfe"):
        manifest = manifest_bytes
    else:
        raise ValueError("ManifestFile.ini must start with UTF-16LE BOM (FF FE)")

    files: dict[str, bytes] = {
        "ManifestFile.ini": manifest,
        final_exe_name: exe_bytes,
        "app_pane.png": png_84,
        "icon.png": png_84,
        "mini.png": png_80,
        "tile_icon.png": png_176,
    }
    for rel_path, data in (extra_files or {}).items():
        clean_rel = rel_path.replace("\\", "/").lstrip("/")
        if not clean_rel or ".." in clean_rel.split("/"):
            raise ValueError(f"Unsafe extra file relative path: {rel_path!r}")
        files[clean_rel] = data
    return files


def pack_homebrew_zip(app_files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel_path in sorted(app_files):
            zf.writestr(rel_path.replace("\\", "/"), app_files[rel_path])
    return buf.getvalue()


def assemble_gracenote_deployment_vbf(
    modules: list[tuple[str, list[tuple[str, bytes]]]],
    sw_part_number: str = GRACENOTE_PART_NUMBER,
    sw_version: str = "KU",
    desc_b: str = GRACENOTE_BLOCK_NAME,
    desc_v: str = GRACENOTE_V_TAG,
    ecu_address: int = IHU_ECU_ADDRESS,
) -> bytes:
    """按 `31667039` Gracenote (`SPA_PPLICATION  `, `EXE`, `0x10` LZSS) 双模块结构组装部署 VBF."""
    if not re.fullmatch(r"[A-Z]{2}", sw_version):
        raise ValueError(f"Gracenote VBF sw_version must be two capital letters (e.g. 'KU'), got {sw_version!r}")
    if not modules:
        raise ValueError("At least one module is required")

    all_files = [item for _, fs in modules for item in fs]
    raw_total = sum(len(data) for _, data in all_files)
    packed_chunks = [lzss_compress_vbf(data) for _, data in all_files]

    def format_inner(offsets: list[int]) -> bytes:
        it_off = iter(offsets)
        rows = [CDDB_DESC_BANNER]
        for mod_idx, (base_dir, fs) in enumerate(modules):
            mod_data = b"".join(data for _, data in fs)
            prefix = f"M={len(modules):02d},Z={raw_total:08X},W=001,V={desc_v}" if mod_idx == 0 else ""
            mod_crc32 = zlib.crc32(mod_data) & 0xFFFFFFFF
            rows.append(
                f"{prefix},S={GRACENOTE_SECTION_CODE:02X},N={len(fs):08X},B={desc_b},"
                f"L={len(mod_data):08X},A=00000000,C={mod_crc32:08X},P={base_dir}"
            )
            for rel_name, data in fs:
                rows.append(f",F={rel_name},a={next(it_off):08X},l={len(data):08X},i=00000000")

        desc_lines = ["    description = {"]
        for r_idx, row in enumerate(rows):
            comma = "," if r_idx + 1 < len(rows) else ""
            desc_lines.append(f'        "{row}"{comma}')
        desc_lines.append("    };")

        lines = [
            "vbf_version = 2.5;",
            "header {",
            *desc_lines,
            f'    sw_part_number = "{sw_part_number}";',
            f'    sw_version = "{sw_version}";',
            "    sw_part_type = EXE;",
            "    data_format_identifier = 0x10;",
            f"    ecu_address = 0x{ecu_address:04X};",
            "    file_checksum = 0x00000000;",
            "}",
        ]
        return "\r\n".join(lines).encode("latin1")

    outer_placeholder = _format_outer_vbf_header(sw_part_number, sw_version, "EXE", 0x10, ecu_address, 0)
    b0_dummy = format_inner([0] * len(all_files))
    offsets: list[int] = []
    cur = len(outer_placeholder) + 10 + len(b0_dummy) + 8
    for comp in packed_chunks:
        offsets.append(cur)
        cur += len(comp) + 10

    b0_plain = format_inner(offsets)
    assert len(b0_plain) == len(b0_dummy), "Block 0 length must remain invariant across offset substitution"
    b0_comp = lzss_compress_vbf(b0_plain)
    b0_crc16 = binascii.crc_hqx(b0_plain, 0xFFFF)

    body_parts = [struct.pack(">II", 0, len(b0_comp)) + b0_comp + struct.pack(">H", b0_crc16)]
    it_pack = iter(packed_chunks)
    for _, fs in modules:
        mod_addr = 0
        for _, data in fs:
            comp = next(it_pack)
            crc16 = binascii.crc_hqx(data, 0xFFFF)
            body_parts.append(struct.pack(">II", mod_addr, len(comp)) + comp + struct.pack(">H", crc16))
            mod_addr += len(data)

    body = b"".join(body_parts)
    file_crc32 = binascii.crc32(body) & 0xFFFFFFFF
    outer_hdr = _format_outer_vbf_header(sw_part_number, sw_version, "EXE", 0x10, ecu_address, file_crc32)
    out = outer_hdr + body
    parse_spa_application(parse_vbf(out), raw_vbf=out)
    return out


def _validate_and_extract_manifest_meta(
    package_id: int,
    app_files: dict[str, bytes],
) -> tuple[str, str, str, str]:
    if "ManifestFile.ini" not in app_files:
        raise ValueError("app_files must include 'ManifestFile.ini'")
    ini_raw = app_files["ManifestFile.ini"]
    if not ini_raw.startswith(b"\xff\xfe"):
        raise ValueError("ManifestFile.ini must start with UTF-16LE BOM (FF FE)")
    ini_txt = ini_raw[2:].decode("utf-16le")

    def _ini_val(key: str) -> str:
        m = re.search(rf'^[ \t]*{re.escape(key)}[ \t]*=[ \t]*"?([^"\r\n;]*)"?', ini_txt, re.M)
        return m.group(1).strip() if m else ""

    pn = _ini_val("PartNumber")
    validate_manifest_part_number(pn, package_id=package_id)

    icon_app = _ini_val("IconPath") or "app_pane.png"
    icon_ota = _ini_val("IconPathOTA") or "icon.png"
    icon_mini = _ini_val("IconPathMinimized") or "mini.png"
    tile_icon = _ini_val("AppIcon") or "tile_icon.png"
    for req_icon in (icon_app, icon_ota, icon_mini, tile_icon):
        if req_icon not in app_files:
            raise ValueError(f"Required Manifest PNG icon {req_icon!r} is missing from app_files")
        if not app_files[req_icon].startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError(f"Icon {req_icon!r} is not a valid PNG file")
    return icon_app, icon_ota, icon_mini, tile_icon


def _split_gracenote_modules(
    package_id: int,
    app_files: dict[str, bytes],
) -> tuple[list[tuple[str, bytes]], list[tuple[str, bytes]]]:
    icon_app, icon_ota, _, _ = _validate_and_extract_manifest_meta(package_id, app_files)
    sorted_keys = sorted(app_files.keys(), key=lambda p: (p.count("/"), p))
    mod_app: list[tuple[str, bytes]] = []
    for rel in sorted_keys:
        win_rel = rel.replace("/", "\\")
        mod_app.append((f"..\\Qt\\0x{package_id:08X}\\app\\{win_rel}", app_files[rel]))
    placeholder = f"Keeps \\HDD3\\Qt\\0x{package_id:08X}\\data in place.".encode("ascii")
    mod_app.append((f"..\\Qt\\0x{package_id:08X}\\data\\placeholder.txt", placeholder))

    mod_icons: list[tuple[str, bytes]] = [
        (f"..\\Qt\\APPICON\\0x{package_id:08X}001.png", app_files[icon_app]),
        (f"..\\Qt\\OTAICON\\0x{package_id:08X}001.png", app_files[icon_ota]),
    ]
    return mod_app, mod_icons


def pack_gracenote_vbf(
    package_id: int,
    app_files: dict[str, bytes],
    sw_version: str = "KU",
    sw_part_number: str = GRACENOTE_PART_NUMBER,
    allow_any_id: bool = False,
) -> bytes:
    """将 `app_files` 封装为免损语音库的 `31667039` Gracenote 双模块 LZSS VBF."""
    validate_small_package_id(package_id, allow_any_id=allow_any_id)
    mod_app, mod_icons = _split_gracenote_modules(package_id, app_files)
    modules = [("HDD3\\deploytemp\\", mod_app), ("SD\\deploytemp\\", mod_icons)]
    return assemble_gracenote_deployment_vbf(modules, sw_part_number=sw_part_number, sw_version=sw_version)


def next_sw_version_letters(sw_version: str, step: int = 1) -> str:
    if not re.fullmatch(r"[A-Z]{2}", sw_version):
        raise ValueError(f"sw_version must be two capital letters (AA..ZZ), got {sw_version!r}")
    if step < 0:
        raise ValueError(f"step must be non-negative, got {step}")
    idx = (ord(sw_version[0]) - ord("A")) * 26 + (ord(sw_version[1]) - ord("A")) + step
    if idx >= 26 * 26:
        raise ValueError(f"sw_version {sw_version!r} + {step} overflows 'ZZ'")
    hi, lo = divmod(idx, 26)
    return chr(ord("A") + hi) + chr(ord("A") + lo)


def pack_gracenote_split_vbfs(
    package_id: int,
    app_files: dict[str, bytes],
    sw_version: str = "KU",
    sw_part_number: str = GRACENOTE_PART_NUMBER,
    app_label: str = "S90DimAltScreen",
    allow_any_id: bool = False,
) -> tuple[tuple[str, bytes], tuple[str, bytes]]:
    validate_small_package_id(package_id, allow_any_id=allow_any_id)
    ver_app = sw_version
    ver_icons = next_sw_version_letters(sw_version, 1)
    mod_app, mod_icons = _split_gracenote_modules(package_id, app_files)
    safe_label = re.sub(r"[^A-Za-z0-9_-]", "", app_label) or "S90App"

    vbf_app = assemble_gracenote_deployment_vbf(
        [("HDD3\\deploytemp\\", mod_app)],
        sw_part_number=sw_part_number,
        sw_version=ver_app,
    )
    vbf_icons = assemble_gracenote_deployment_vbf(
        [("SD\\deploytemp\\", mod_icons)],
        sw_part_number=sw_part_number,
        sw_version=ver_icons,
    )
    return (
        (f"1_{safe_label}_app_{ver_app}.vbf", vbf_app),
        (f"2_{safe_label}_icons_{ver_icons}.vbf", vbf_icons),
    )


def write_usb_first_flight_kit(
    out_dir: Path,
    package_id: int,
    app_files: dict[str, bytes],
    base_sw_version: str = "KU",
    app_name: str = "S90DimAltScreen",
    allow_any_id: bool = False,
) -> dict[str, Path]:
    (fn_app, raw_app), (fn_ico, raw_ico) = pack_gracenote_split_vbfs(
        package_id=package_id,
        app_files=app_files,
        sw_version=base_sw_version,
        app_label=app_name,
        allow_any_id=allow_any_id,
    )
    ver_single = next_sw_version_letters(base_sw_version, 2)
    raw_single = pack_gracenote_vbf(
        package_id=package_id,
        app_files=app_files,
        sw_version=ver_single,
        allow_any_id=allow_any_id,
    )
    raw_zip = pack_homebrew_zip(app_files)

    dir_split = out_dir / "option_A_split_proven"
    dir_single = out_dir / "option_B_single_vbf"
    dir_hot = out_dir / "hot_update_zip"
    for d in (dir_split, dir_single, dir_hot):
        d.mkdir(parents=True, exist_ok=True)

    p_app = dir_split / fn_app
    p_ico = dir_split / fn_ico
    p_single = dir_single / f"{app_name}_{ver_single}.vbf"
    hot_zip_name = f"{app_name}_update.zip"
    p_hot_usb = dir_hot / hot_zip_name
    p_hot_hb = dir_hot / f"0x{package_id:08X}.zip"

    p_app.write_bytes(raw_app)
    p_ico.write_bytes(raw_ico)
    p_single.write_bytes(raw_single)
    p_hot_usb.write_bytes(raw_zip)
    p_hot_hb.write_bytes(raw_zip)

    written_files = [p_app, p_ico, p_single, p_hot_usb, p_hot_hb]
    sha_lines = []
    for pf in written_files:
        digest = hashlib.sha256(pf.read_bytes()).hexdigest()
        rel = pf.relative_to(out_dir).as_posix()
        sha_lines.append(f"{digest}  {rel}")
    p_sha = out_dir / "SHA256SUMS.txt"
    p_sha.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    guide = (
        f"=== 2020 Volvo S90 (IHU 3.2) 免签 USB 首航与热更新套件 ===\n"
        f"应用名称: {app_name}   PackageID: 0x{package_id:08X}   零件通道: 31667039 (Gracenote 0x10 LZSS)\n"
        f"1. Option A 分包: {fn_app} + {fn_ico}\n"
        f"2. Option B 单包: {p_single.name}\n"
        f"3. VolStore / SPAppstore 热更包: 0x{package_id:08X}.zip\n"
    )
    p_readme = out_dir / "README_USB_INSTALL.txt"
    p_readme.write_text(guide, encoding="utf-8")

    return {
        "split_app": p_app,
        "split_icons": p_ico,
        "single_vbf": p_single,
        "hot_update_zip": p_hot_usb,
        "homebrew_zip": p_hot_hb,
        "sha256": p_sha,
        "readme": p_readme,
    }


# --------------------------------------------------------------------------- 流式检查与解包导出


def _resolve_device_landing_relpath(dest_path: str, filename: str) -> Path:
    if "\\" not in filename and "/" not in filename:
        return Path(filename)
    combined = f"{dest_path}\\{filename}" if dest_path else filename
    stack: list[str] = []
    for part in re.split(r"[\\/]+", combined):
        if not part or part == ".":
            continue
        if part == "..":
            if not stack:
                raise ValueError(f"Path traversal escapes device root: {combined!r}")
            stack.pop()
        else:
            stack.append(part)
    if not stack:
        raise ValueError(f"Empty resolved device path: {combined!r}")
    return Path(*stack)


def unpack_spa_vbf(vbf_path: Path, out_dir: Path, unzip_apps: bool = True) -> SpaApplicationManifest:
    """校验 CRC32/CRC16/偏移并解包 Gracenote / DATA/CDDB / SPA_APPLICATION VBF 全部子文件."""
    raw = vbf_path.read_bytes()
    vbf = parse_vbf(raw)
    manifest = parse_spa_application(vbf, raw_vbf=raw)
    data_fmt = _vbf_data_format(vbf)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_root = out_dir.resolve()
    (out_dir / "block0_inner_header.vbf.txt").write_bytes(_block_decompressed(vbf.blocks[0], data_fmt))
    (out_dir / "spa_manifest.json").write_text(
        json.dumps(asdict(manifest), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    for idx, entry in enumerate(manifest.entries):
        plain = _block_decompressed(vbf.blocks[idx + 1], data_fmt)
        rel_target = _resolve_device_landing_relpath(entry.dest_path, entry.filename)
        target = (out_dir / rel_target).resolve()
        if out_root not in target.parents and target != out_root:
            raise ValueError(f"Refusing to write outside out_dir: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(plain)
        if unzip_apps and plain[:4] == b"PK\x03\x04":
            app_dir = target.parent / f"{target.name}_extracted"
            app_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(io.BytesIO(plain)) as zf:
                for zi in zf.infolist():
                    member_name = Path(zi.filename).name
                    if member_name:
                        (app_dir / member_name).write_bytes(zf.read(zi.filename))
    return manifest


def inspect_spa_vbf_streaming(vbf_path: Path, max_inline_decompress: int = 8 * 1024 * 1024) -> int:
    chunk_buf_size = 8 * 1024 * 1024
    with vbf_path.open("rb") as fin:
        head_probe = fin.read(65536)
        h_idx = head_probe.find(b"header")
        i = head_probe.find(b"{", h_idx) if h_idx >= 0 else -1
        if i < 0:
            raise ValueError("not a VBF: no header")
        depth = 0
        while i < len(head_probe):
            c = head_probe[i : i + 1]
            if c == b"{":
                depth += 1
            elif c == b"}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if depth != 0:
            raise ValueError("VBF header not closed")
        header = head_probe[: i + 1]
        body_start = i + 1

        m_crc = re.search(rb"file_checksum\s*=\s*(0x[0-9A-Fa-f]+|\d+)", header)
        dfm = re.search(rb"data_format_identifier\s*=\s*(0x[0-9A-Fa-f]+|\d+)", header)
        dfi = int(dfm.group(1), 0) if dfm else 0x00

        fin.seek(body_start)
        crc_acc = 0
        while buf := fin.read(chunk_buf_size):
            crc_acc = binascii.crc32(buf, crc_acc)
        file_end = fin.tell()
        if m_crc and (crc_acc & 0xFFFFFFFF) != int(m_crc.group(1), 0):
            raise ValueError("VBF file_checksum mismatch")

        blocks_meta: list[tuple[int, int, int, int]] = []
        pos = body_start
        while pos + 8 <= file_end:
            fin.seek(pos)
            addr, n = struct.unpack(">II", fin.read(8))
            data_off = pos + 8
            if data_off + n + 2 > file_end:
                raise ValueError("VBF truncated block")
            fin.seek(data_off + n)
            (crc16,) = struct.unpack(">H", fin.read(2))
            blocks_meta.append((addr, n, data_off, crc16))
            pos = data_off + n + 2
        if pos != file_end or not blocks_meta:
            raise ValueError("Invalid VBF block stream")

        fin.seek(blocks_meta[0][2])
        b0_raw = fin.read(blocks_meta[0][1])
        b0_plain = lzss_decompress_vbf(b0_raw) if dfi == 0x10 else b0_raw
        if binascii.crc_hqx(b0_plain, 0xFFFF) != blocks_meta[0][3]:
            raise ValueError("Block 0 CRC16 mismatch")

        dummy_vbf = VbfFile(header, [])
        b0_text = b0_plain.decode("latin1")
        banner, _, z_total, w_tag, v_tag, sections, files = _parse_block0_descriptor_records(b0_text)

        ecu_addr = int(dummy_vbf.field("ecu_address") or "0x1201", 0)
        part_type = dummy_vbf.field("sw_part_type") or ("DATA" if banner == CDDB_DESC_BANNER else "EXE")
        print(
            f"{banner.strip()} type={part_type} part={dummy_vbf.field('sw_part_number')} "
            f"ver={dummy_vbf.field('sw_version')} ecu=0x{ecu_addr:04X} dfi=0x{dfi:02X} "
            f"Z=0x{z_total:08X} ({z_total} B) W={w_tag} V={v_tag} file_crc32=0x{crc_acc & 0xFFFFFFFF:08X} (OK)"
        )
        f_cursor = 0
        expected_virtual_pos = body_start + 10 + len(b0_plain) + 8
        for sec in sections:
            for _ in range(sec["N"]):
                fl = files[f_cursor]
                _, comp_n, data_off, crc16 = blocks_meta[f_cursor + 1]
                if banner == CDDB_DESC_BANNER and fl["a"] != expected_virtual_pos:
                    raise ValueError(
                        f"Sub-block {fl['F']} offset mismatch: a=0x{fl['a']:08X} vs expected=0x{expected_virtual_pos:08X}"
                    )
                expected_virtual_pos += comp_n + 10
                if fl["l"] <= max_inline_decompress:
                    fin.seek(data_off)
                    raw_chunk = fin.read(comp_n)
                    plain = lzss_decompress_vbf(raw_chunk) if dfi == 0x10 else raw_chunk
                    if binascii.crc_hqx(plain, 0xFFFF) != crc16:
                        raise ValueError(f"Sub-block {fl['F']} CRC16 mismatch")
                f_cursor += 1
    return 0


def _parse_hex_or_int(val: str) -> int:
    return int(val, 0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect", help="校验并查看 VBF 内部清单")
    p_ins.add_argument("vbf", type=Path)

    p_unp = sub.add_parser("unpack", help="校验并解包 Gracenote / DATA/CDDB / SPA_APPLICATION VBF")
    p_unp.add_argument("vbf", type=Path)
    p_unp.add_argument("-o", "--out-dir", type=Path, required=True)
    p_unp.add_argument("--no-unzip", action="store_true")

    p_gn = sub.add_parser("pack-gracenote", help="打包为 31667039 Gracenote 0x10 LZSS 双模块免签 VBF")
    p_gn.add_argument("-o", "--output", type=Path, required=True)
    p_gn.add_argument("--exe", type=Path, required=True)
    p_gn.add_argument("--package-id", type=_parse_hex_or_int, default=DEFAULT_SMALL_PACKAGE_ID)
    p_gn.add_argument("--part-number", default=None)
    p_gn.add_argument("--allow-any-id", action="store_true")
    p_gn.add_argument("--name", default="S90DimAltScreen")
    p_gn.add_argument("--exe-name", default="")
    p_gn.add_argument("--app-version", type=int, default=100)
    p_gn.add_argument("--version-name", default="1.0.0")
    p_gn.add_argument("--category", type=int, default=3)
    p_gn.add_argument("--audio-priority", type=int, default=1)
    p_gn.add_argument("--memory-kb", type=int, default=24576)
    p_gn.add_argument("--sw-version", default="KU")

    args = ap.parse_args(argv)
    if args.cmd == "inspect":
        return inspect_spa_vbf_streaming(args.vbf)
    if args.cmd == "unpack":
        m = unpack_spa_vbf(args.vbf, args.out_dir, unzip_apps=not args.no_unzip)
        print(f"Unpacked {len(m.entries)} entries -> {args.out_dir}")
        return 0
    if args.cmd == "pack-gracenote":
        app_files = build_gracenote_app_files(
            package_id=args.package_id,
            app_name=args.name,
            exe_bytes=args.exe.read_bytes(),
            exe_name=args.exe_name or None,
            app_version=args.app_version,
            version_name=args.version_name,
            part_number=args.part_number,
            category=args.category,
            audio_priority=args.audio_priority,
            memory_kb=args.memory_kb,
            allow_any_id=args.allow_any_id,
        )
        vbf_bytes = pack_gracenote_vbf(
            package_id=args.package_id,
            app_files=app_files,
            sw_version=args.sw_version,
            allow_any_id=args.allow_any_id,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(vbf_bytes)
        print(f"Packed Gracenote VBF {args.output} ({len(vbf_bytes)} B)")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
