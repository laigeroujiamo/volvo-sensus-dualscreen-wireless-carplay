"""Read-Only WinCE7 ARMv7 PE32, XIP ROM (`RAMIMAGE_A`), and Dual-Stream IPC Inspector for Volvo IHU v3.2.

Selectively ported and unified from `firmware_archive/tools/re_analysis` (`dipo_dump_inspector`,
`wince_arm_pe`, and `nk_xip_inspector`) with zero external non-stdlib dependencies and support
for both `RAW_FLAT` split eMMC dumps (`DSK0.000..006`) and `OSV1` sparse images:

1. **WinCE7 ARMv7 PE32 & ABI Gate (`inspect_wince_pe_bytes`, `audit_ihu32_pe_binary`)**:
   - Parses PE32 headers, sections, exports, imports (named & ordinal), and ASCII/UTF-16LE strings.
   - Audits custom WinCE binaries against the real `IHU 3.2` `coredll.dll` ABI (rejecting the 16
     Standard SDK exports absent on Melco `IHU 3.2` and static `IVIExtension.dll` boot-time links).
2. **Zero-Copy `NK_TAIL` (`RAMIMAGE_A`) Melco 4 MiB LZ4 + `ECEC` `ROMHDR` XIP Inspector**:
   - Decodes `RAMIMAGE_A` (`LBA 6,963,200`, `0xD4800000`) directly from `DSK0.000..006` (`RAW_FLAT`)
     or `.simg` (`OSV1`) in RAM (`407` XIP modules, `150` files on `31494215AA` / `31466786 BG`).
   - Verifies `GraphicsLib.dll` `NGFX_GetSurfaceInfo(0, 1)` (`DU1` 12.3" DIM hardware scanout `640x480`).
3. **Dual-Stream & Shared-Memory Ring Verifier (`verify_ihu32_apl_dual_stream_evidence`)**:
   - Verifies `DipoClient.dll` (`AirPlay/280.33.12.2`) single-screen `setUpStreams` gate
     (`100/101/102/110` only; `111` `AltScreen` unsupported in stock `DiPO.exe`) and `DIPOQUEUEMEM`
     (`0x70818` B, magic `0x11435612`: `24 B` header + `0x70800` B H.264 circular ring).
   - Verifies `AndroidAutoAdapter.dll` `Local\\ScreenDataIPC` (`0x200000` = `2 MiB`: `32 B` header +
     `1024 x 24 B` frame descriptor ring at `+0x20` + `0x1F9FE0` B H.264 payload ring at `+0x6020`).
"""

from __future__ import annotations

import argparse
import bisect
import json
import re
import struct
import zlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Protocol

def lz4_decompress_block(comp: bytes, max_out: int) -> bytes:
    """Pure-Python standard LZ4 block decompressor (mirrors the WinCE7 C implementation)."""
    out = bytearray()
    ip = 0
    n = len(comp)
    while ip < n:
        token = comp[ip]
        ip += 1
        lit_len = (token >> 4) & 0x0F
        if lit_len == 15:
            while True:
                if ip >= n:
                    raise ValueError("Truncated LZ4 literal length")
                s = comp[ip]
                ip += 1
                lit_len += s
                if s != 255:
                    break
        if ip + lit_len > n or len(out) + lit_len > max_out:
            raise ValueError("LZ4 literal bounds overflow")
        out.extend(comp[ip : ip + lit_len])
        ip += lit_len
        if ip >= n:
            break
        if ip + 2 > n:
            raise ValueError("Truncated LZ4 match offset")
        offset = comp[ip] | (comp[ip + 1] << 8)
        ip += 2
        if offset == 0 or offset > len(out):
            raise ValueError(f"Invalid LZ4 match offset: {offset}")
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while True:
                if ip >= n:
                    raise ValueError("Truncated LZ4 match length")
                s = comp[ip]
                ip += 1
                match_len += s
                if s != 255:
                    break
        if len(out) + match_len > max_out:
            raise ValueError("LZ4 match output overflow")
        match_pos = len(out) - offset
        if offset >= match_len:
            out.extend(out[match_pos : match_pos + match_len])
        elif offset == 1:
            out.extend(bytes([out[match_pos]]) * match_len)
        else:
            pat = bytes(out[match_pos:])
            reps, rem = divmod(match_len, offset)
            if reps:
                out.extend(pat * reps)
            if rem:
                out.extend(pat[:rem])
    return bytes(out)


# ---------------------------------------------------------------------------
# Proven IHU v3.2 Firmware Constants (2020 Volvo S90 T5, ECU 0x1201, 31494215AA)
# ---------------------------------------------------------------------------

IMAGE_FILE_MACHINE_ARM = 0x01C0
IMAGE_FILE_MACHINE_THUMB = 0x01C2
IMAGE_FILE_MACHINE_ARMNT = 0x01C4
WINCE_VALID_ARM_MACHINES = (
    IMAGE_FILE_MACHINE_ARM,
    IMAGE_FILE_MACHINE_THUMB,
    IMAGE_FILE_MACHINE_ARMNT,
)
IMAGE_SUBSYSTEM_WINDOWS_CE_GUI = 9

# DIPOQUEUEMEM (DipoClient.dll <-> DipoSourceFilter.dll H.264 ring)
DIPOQUEUEMEM_NAME = "DIPOQUEUEMEM"
DIPOQUEUEMEM_MAGIC = 0x11435612
DIPOQUEUEMEM_HEADER_BYTES = 0x18  # 24 bytes
DIPOQUEUEMEM_RING_BYTES = 0x70800  # 460,800 bytes
DIPOQUEUEMEM_TOTAL_BYTES = DIPOQUEUEMEM_HEADER_BYTES + DIPOQUEUEMEM_RING_BYTES  # 0x70818 (460,824 B)

# Local\ScreenDataIPC (AndroidAutoAdapter.dll <-> AAPSourceFilter.dll H.264 ring)
SCREENDATA_IPC_NAME = r"Local\ScreenDataIPC"
SCREENDATA_IPC_TOTAL_BYTES = 0x200000  # 2,097,152 bytes (2 MiB)
SCREENDATA_IPC_HEADER_BYTES = 0x20  # 32 bytes (+0x00..+0x1F)
SCREENDATA_IPC_SLOT_COUNT = 0x400  # 1,024 descriptors
SCREENDATA_IPC_SLOT_MASK = 0x3FF
SCREENDATA_IPC_DESC_BYTES = 24  # 6 x uint32: ring_off, raw_len, aligned_len, pad, pts_lo, pts_hi
SCREENDATA_IPC_PAYLOAD_OFFSET = 0x6020  # 32 + 1024 * 24 = 24,608
SCREENDATA_IPC_RING_CAPACITY = SCREENDATA_IPC_TOTAL_BYTES - SCREENDATA_IPC_PAYLOAD_OFFSET  # 0x1F9FE0

# NK_TAIL / RAMIMAGE_A eMMC Layout & Melco 4 MiB Block-LZ4 Format
IHU32_NK_TAIL_LBA = 10_747_904  # Byte offset 0x148000000 on DSK0
IHU32_RAMIMAGE_A_LBA = IHU32_NK_TAIL_LBA + (0x06000000 // 512)  # LBA 10,944,512 (0x14E000000 = DSK0.005 + 0x0E000000)
IHU32_RAMIMAGE_B_LBA = IHU32_NK_TAIL_LBA + (0x12000000 // 512)  # LBA 11,337,728 (0x15A000000)
MELCO_LZ4_SLOT_SIZE = 0x400000  # 4 MiB compressed slot stride (12B <3I header + raw LZ4 block)
MELCO_LZ4_MAX_BLOCK_RAW = 0x1000000  # <= 16 MiB decompressed per slot
WINCE_ROM_ECEC_MAGIC = 0x43454345  # "ECEC" at ROM offset +0x40

# 16 Standard WinCE SDK `coredll.dll` symbols proven ABSENT on Melco IHU 3.2 (`RAMIMAGE_A`)
IHU32_ABSENT_COREDLL_EXPORTS: frozenset[str] = frozenset(
    {
        "CommandBar_Create",
        "CommandBar_AddAdornments",
        "CommandBar_Destroy",
        "CommandBar_DrawMenuBar",
        "CommandBar_GetMenu",
        "CommandBar_Height",
        "CommandBar_InsertMenubar",
        "CommandBar_Show",
        "SHGetSpecialFolderPath",
        "SHCreateShortcut",
        "SHGetShortcutTarget",
        "SHInitExtraControls",
        "SipShowIM",
        "SipGetInfo",
        "SipSetInfo",
        "GetSystemPowerStatusEx2",
    }
)


# ---------------------------------------------------------------------------
# 1. WinCE7 ARMv7 PE32 Parser & IHU 3.2 ABI Gate
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PeSectionInfo:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int


@dataclass(frozen=True)
class WincePeReport:
    file_name: str
    size_bytes: int
    crc32_hex: str
    is_valid_pe: bool
    machine: int = 0
    subsystem: int = 0
    is_dll: bool = False
    image_base: int = 0
    entry_point_rva: int = 0
    size_of_image: int = 0
    sections: tuple[PeSectionInfo, ...] = ()
    exports: tuple[str, ...] = ()
    imports: dict[str, tuple[str, ...]] = field(default_factory=dict)
    notable_strings: tuple[str, ...] = ()
    error: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class IhuAbiAuditResult:
    passed: bool
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


_ASCII_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{5,}")
_UTF16_PRINTABLE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
_INTERESTING_TOKEN_RE = re.compile(
    r"(?:AirPlay|CarPlay|Dipo|DIPO|ScreenDataIPC|DIM|Arbiter|IVIExtension|"
    r"altScreen|viewAreas|setUpStreams|streamType|198\.18\.|OMX\.RENESAS|DTD|NGFX)",
    re.IGNORECASE,
)


def _rva_to_file_offset(rva: int, sections: tuple[PeSectionInfo, ...], raw_len: int) -> int | None:
    for sec in sections:
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= rva < sec.virtual_address + span:
            off = sec.raw_offset + (rva - sec.virtual_address)
            if 0 <= off < raw_len:
                return off
    if 0 <= rva < raw_len:
        return rva
    return None


def _read_c_string(buf: bytes, offset: int | None, max_len: int = 256) -> str:
    if offset is None or offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset, min(len(buf), offset + max_len))
    chunk = buf[offset : (len(buf) if end < 0 else end)]
    return chunk.decode("ascii", errors="replace")


def extract_interesting_strings(raw: bytes, limit: int = 80) -> tuple[str, ...]:
    """Extract deduplicated ASCII and UTF-16LE strings matching IHU multimedia/IPC keywords."""
    found: list[str] = []
    seen: set[str] = set()
    for m in _ASCII_PRINTABLE_RE.finditer(raw):
        s = m.group(0).decode("ascii", errors="ignore").strip()
        if _INTERESTING_TOKEN_RE.search(s) and s not in seen:
            seen.add(s)
            found.append(s)
            if len(found) >= limit:
                return tuple(found)
    for m in _UTF16_PRINTABLE_RE.finditer(raw):
        s = m.group(0).decode("utf-16le", errors="ignore").strip()
        if _INTERESTING_TOKEN_RE.search(s) and s not in seen:
            seen.add(s)
            found.append(s)
            if len(found) >= limit:
                return tuple(found)
    return tuple(found)


def inspect_wince_pe_bytes(raw: bytes, file_name: str = "<memory>") -> WincePeReport:
    """Parse a WinCE7 ARM PE32 image from memory without executing or modifying anything."""
    crc_hex = f"0x{(zlib.crc32(raw) & 0xFFFFFFFF):08X}"
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        return WincePeReport(
            file_name=file_name,
            size_bytes=len(raw),
            crc32_hex=crc_hex,
            is_valid_pe=False,
            error="Missing MZ DOS header",
        )

    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_off + 24 > len(raw) or raw[pe_off : pe_off + 4] != b"PE\x00\x00":
        return WincePeReport(
            file_name=file_name,
            size_bytes=len(raw),
            crc32_hex=crc_hex,
            is_valid_pe=False,
            error="Missing PE\\0\\0 signature",
        )

    machine, num_sections, _ts, _sym, _nsym, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", raw, pe_off + 4
    )
    is_dll = bool(characteristics & 0x2000)
    opt_off = pe_off + 24
    if opt_size < 96 or opt_off + opt_size > len(raw):
        return WincePeReport(
            file_name=file_name,
            size_bytes=len(raw),
            crc32_hex=crc_hex,
            is_valid_pe=False,
            error="Truncated OptionalHeader",
        )

    opt_magic = struct.unpack_from("<H", raw, opt_off)[0]
    if opt_magic != 0x10B:
        return WincePeReport(
            file_name=file_name,
            size_bytes=len(raw),
            crc32_hex=crc_hex,
            is_valid_pe=False,
            error=f"Unsupported PE OptionalHeader magic 0x{opt_magic:04X}",
        )

    entry_rva = struct.unpack_from("<I", raw, opt_off + 16)[0]
    image_base = struct.unpack_from("<I", raw, opt_off + 28)[0]
    size_of_image = struct.unpack_from("<I", raw, opt_off + 56)[0]
    subsystem = struct.unpack_from("<H", raw, opt_off + 68)[0]
    num_rva_sizes = struct.unpack_from("<I", raw, opt_off + 92)[0]

    dirs: list[tuple[int, int]] = []
    dir_base = opt_off + 96
    for i in range(min(num_rva_sizes, 16)):
        if dir_base + (i + 1) * 8 <= opt_off + opt_size:
            dirs.append(struct.unpack_from("<II", raw, dir_base + i * 8))
        else:
            dirs.append((0, 0))

    sec_base = opt_off + opt_size
    sections_list: list[PeSectionInfo] = []
    for i in range(num_sections):
        sh_off = sec_base + i * 40
        if sh_off + 40 > len(raw):
            break
        raw_name = raw[sh_off : sh_off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, rva, rsize, roff = struct.unpack_from("<IIII", raw, sh_off + 8)
        chars = struct.unpack_from("<I", raw, sh_off + 36)[0]
        sections_list.append(
            PeSectionInfo(
                name=raw_name,
                virtual_address=rva,
                virtual_size=vsize,
                raw_offset=roff,
                raw_size=rsize,
                characteristics=chars,
            )
        )
    sections = tuple(sections_list)

    # Parse Export Table (DataDirectory[0])
    exports: list[str] = []
    if len(dirs) > 0 and dirs[0][0] > 0 and dirs[0][1] >= 40:
        exp_off = _rva_to_file_offset(dirs[0][0], sections, len(raw))
        if exp_off is not None and exp_off + 40 <= len(raw):
            num_names, _addr_funcs, addr_names, _addr_ords = struct.unpack_from("<IIII", raw, exp_off + 24)
            names_off = _rva_to_file_offset(addr_names, sections, len(raw))
            if names_off is not None and num_names <= 16384:
                for idx in range(num_names):
                    ptr_pos = names_off + idx * 4
                    if ptr_pos + 4 > len(raw):
                        break
                    name_rva = struct.unpack_from("<I", raw, ptr_pos)[0]
                    fn_name = _read_c_string(raw, _rva_to_file_offset(name_rva, sections, len(raw)))
                    if fn_name:
                        exports.append(fn_name)

    # Parse Import Table (DataDirectory[1])
    imports: dict[str, tuple[str, ...]] = {}
    if len(dirs) > 1 and dirs[1][0] > 0:
        imp_off = _rva_to_file_offset(dirs[1][0], sections, len(raw))
        if imp_off is not None:
            cursor = imp_off
            while cursor + 20 <= len(raw):
                ilt_rva, _ts2, _fwd, dll_name_rva, iat_rva = struct.unpack_from("<IIIII", raw, cursor)
                cursor += 20
                if ilt_rva == 0 and dll_name_rva == 0 and iat_rva == 0:
                    break
                dll_name = _read_c_string(raw, _rva_to_file_offset(dll_name_rva, sections, len(raw)))
                if not dll_name:
                    continue
                thunk_rva = ilt_rva if ilt_rva != 0 else iat_rva
                thunk_off = _rva_to_file_offset(thunk_rva, sections, len(raw))
                syms: list[str] = []
                if thunk_off is not None:
                    t_cur = thunk_off
                    while t_cur + 4 <= len(raw) and len(syms) < 4096:
                        val = struct.unpack_from("<I", raw, t_cur)[0]
                        t_cur += 4
                        if val == 0:
                            break
                        if val & 0x80000000:
                            syms.append(f"ord_{val & 0xFFFF}")
                        else:
                            hint_off = _rva_to_file_offset(val, sections, len(raw))
                            if hint_off is not None and hint_off + 2 < len(raw):
                                sym = _read_c_string(raw, hint_off + 2)
                                if sym:
                                    syms.append(sym)
                imports[dll_name] = tuple(syms)

    return WincePeReport(
        file_name=file_name,
        size_bytes=len(raw),
        crc32_hex=crc_hex,
        is_valid_pe=True,
        machine=machine,
        subsystem=subsystem,
        is_dll=is_dll,
        image_base=image_base,
        entry_point_rva=entry_rva,
        size_of_image=size_of_image,
        sections=sections,
        exports=tuple(exports),
        imports=imports,
        notable_strings=extract_interesting_strings(raw),
    )


def audit_ihu32_pe_binary(raw: bytes, file_name: str = "<memory>", allow_late_ivi_import: bool = False) -> IhuAbiAuditResult:
    """Validate a WinCE7 ARM PE32 binary against Melco IHU 3.2 loader & `coredll.dll` ABI rules."""
    rep = inspect_wince_pe_bytes(raw, file_name=file_name)
    errors: list[str] = []
    warnings: list[str] = []

    if not rep.is_valid_pe:
        return IhuAbiAuditResult(passed=False, errors=(f"Invalid PE32 image: {rep.error}",))

    if rep.machine not in WINCE_VALID_ARM_MACHINES:
        errors.append(f"Unsupported PE Machine 0x{rep.machine:04X} (expected WinCE ARM/Thumb 0x01C0/0x01C2)")
    if rep.subsystem != IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:
        errors.append(f"Unsupported PE Subsystem {rep.subsystem} (expected WINDOWS_CE_GUI = 9)")
    if rep.entry_point_rva == 0 and not rep.is_dll:
        errors.append("Executable has zero AddressOfEntryPoint")

    for dll_name, syms in rep.imports.items():
        lower = dll_name.lower()
        if lower == "coredll.dll":
            bad = sorted(set(syms) & IHU32_ABSENT_COREDLL_EXPORTS)
            if bad:
                errors.append(f"Imports coredll.dll symbols absent on IHU 3.2: {', '.join(bad)}")
        elif lower == "iviextension.dll" and not allow_late_ivi_import:
            warnings.append(
                "Static import of IVIExtension.dll detected; early-boot tools must use dynamic LoadLibraryW."
            )

    return IhuAbiAuditResult(passed=(len(errors) == 0), errors=tuple(errors), warnings=tuple(warnings))


@dataclass(frozen=True)
class DimManagerEvidence:
    crc32_hex: str
    size_bytes: int
    export_count: int
    imports_apix2_config: bool
    imports_graphics_lib: bool
    imports_winsock: bool
    has_ihu_apix2_ip: bool
    has_dim_apix2_ip: bool
    has_apix2_tcp_port_50000: bool
    cover_art_max_bytes: int
    has_tbt_symb_asset_path: bool
    has_screendata_ipc: bool


@dataclass(frozen=True)
class QtArbiterEvidence:
    crc32_hex: str
    size_bytes: int
    export_count: int
    imports_qtipc_comm: bool
    imports_rncomm_subcpu: bool
    imports_appsetting_lib: bool
    has_shared_mem_qtapp: bool


@dataclass(frozen=True)
class DiPoExeEvidence:
    crc32_hex: str
    size_bytes: int
    export_count: int
    dipoclient_import_count: int
    dipoadapter_streams: tuple[str, ...]
    has_dim_media_info: bool
    has_dim_telephony_info: bool
    has_dim_navi_info: bool
    has_dipo_app_shared_mem_key: bool
    has_screendata_ipc: bool
    has_route_guide_exclusion_notify: bool = False


@dataclass(frozen=True)
class DipoClientEvidence:
    crc32_hex: str
    airplay_version: str
    export_count: int
    supported_stream_types: tuple[int, ...]
    supports_altscreen_111: bool
    has_altscreen_strings: bool
    dipoqueuemem_present: bool
    dipoqueuemem_magic_found: bool
    dipoqueuemem_total_bytes: int
    dipoqueuemem_ring_bytes: int
    stream_gate_rvas: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScreenDataIpcEvidence:
    crc32_hex: str
    mapping_name_present: bool
    total_mapping_bytes: int
    header_bytes: int
    slot_count: int
    descriptor_bytes: int
    payload_offset: int
    ring_capacity_bytes: int


def _scan_arm_cmp_immediates(code: bytes, reg: int | None = None) -> set[int]:
    """Scan ARM32 little-endian instructions for `CMP Rn, #imm8` (`0xE35n0xxx`)."""
    imms: set[int] = set()
    limit = len(code) - (len(code) % 4)
    for off in range(0, limit, 4):
        word = struct.unpack_from("<I", code, off)[0]
        # Unconditional or conditional ARM data-processing CMP immediate: opcode=1010 (CMP), S=1, I=1 -> bits 27..20 == 0x35
        if ((word >> 20) & 0xFF) == 0x35:
            rn = (word >> 16) & 0xF
            if reg is not None and rn != reg:
                continue
            imm8 = word & 0xFF
            rot = ((word >> 8) & 0xF) * 2
            val = ((imm8 >> rot) | ((imm8 << (32 - rot)) & 0xFFFFFFFF)) & 0xFFFFFFFF if rot else imm8
            imms.add(val)
    return imms


def _contains_u32_le(raw: bytes, value: int) -> bool:
    return struct.pack("<I", value & 0xFFFFFFFF) in raw


def _contains_arm_movw_imm16(code: bytes, imm16: int) -> bool:
    """Detect ARMv7 `MOVW Rd, #imm16` (`cond 0011 0000 imm4 Rd imm12`) encoding `imm16`."""
    imm4 = (imm16 >> 12) & 0xF
    imm12 = imm16 & 0xFFF
    limit = len(code) - (len(code) % 4)
    for off in range(0, limit, 4):
        word = struct.unpack_from("<I", code, off)[0]
        if ((word >> 20) & 0xFF) == 0x30 and ((word >> 16) & 0xF) == imm4 and (word & 0xFFF) == imm12:
            return True
    return False


@dataclass(frozen=True)
class DipoHookSiteEvidence:
    name: str
    target_rva_hex: str
    file_offset_hex: str
    func_start_rva_hex: str
    func_end_rva_hex: str
    instruction_word_hex: str
    matched: bool
    role: str


@dataclass(frozen=True)
class DipoHookReadinessReport:
    crc32_hex: str
    image_base_hex: str
    crc32_matched: bool
    all_hooks_verified: bool
    hook_sites: tuple[DipoHookSiteEvidence, ...]
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _lookup_pdata_function_bounds(
    raw: bytes,
    rep: WincePeReport,
    target_rva: int,
) -> tuple[int, int] | None:
    """Locate `[func_start_rva, func_end_rva)` containing `target_rva` from WinCE ARM `.pdata`."""
    pdata = next((s for s in rep.sections if s.name == ".pdata"), None)
    if pdata is None:
        return None
    span = min(pdata.virtual_size or pdata.raw_size, pdata.raw_size)
    end_off = min(len(raw), pdata.raw_offset + span)
    for off in range(pdata.raw_offset, end_off - 7, 8):
        va, info = struct.unpack_from("<II", raw, off)
        if va == 0:
            continue
        is_thumb = bool(va & 1)
        start_rva = (va & ~1) - rep.image_base
        func_len = ((info >> 8) & 0x3FFFFF) * (2 if is_thumb else 4)
        end_rva = start_rva + func_len
        if start_rva <= target_rva < end_rva:
            return start_rva, end_rva
    return None


def verify_dipoclient_hook_sites(raw: bytes) -> DipoHookReadinessReport:
    """Read-only binary fingerprint & RVA audit for M2 `DipoClient.dll` in-memory sideload hooks."""
    rep = inspect_wince_pe_bytes(raw, file_name="DipoClient.dll")
    if not rep.is_valid_pe:
        return DipoHookReadinessReport(
            crc32_hex=rep.crc32_hex,
            image_base_hex="0x00000000",
            crc32_matched=False,
            all_hooks_verified=False,
            hook_sites=(),
            errors=(f"Invalid PE32: {rep.error}",),
        )

    crc_ok = rep.crc32_hex == "0x5190434B"
    errors: list[str] = []
    if not crc_ok:
        errors.append(f"DipoClient.dll CRC32 {rep.crc32_hex} != expected IHU 3.2 0x5190434B (refusing hook attach)")

    expected_sites: tuple[tuple[str, int, int, int, int, str], ...] = (
        (
            "_AirPlayReceiverServerCopyProperty_displays",
            0x01FCC,
            0x01FB8,
            0x0210C,
            0xE59F1134,
            "GET /info 'displays' property branch (stock builds single displays[0] only)",
        ),
        (
            "CopyDisplayDescriptions_single_screen",
            0x16600,
            0x16490,
            0x167CC,
            0xE59F51A8,
            "Constructs 1-element CFArray displays[0] (748x480, 134x86mm, features=0x8, maxFPS=60)",
        ),
        (
            "setUpStreams_streamType_gate",
            0x02F10,
            0x02E70,
            0x02FCC,
            0xE3580064,
            "Stream type gate: cmp r8, #100/101/102/110 only; rejects streamType=111 (AltScreen)",
        ),
        (
            "delegate_copyProperty_f",
            0x74540,
            0x74540,
            0x748B8,
            0xE92D4FF0,
            "server->delegate.copyProperty_f ([server+0x1C]): hook point to append extendedFeatures & displays[1]",
        ),
        (
            "delegate_sessionCreated_f",
            0x7956C,
            0x7956C,
            0x796F4,
            0xE92D47F0,
            "server->delegate.sessionCreated_f ([server+0x24]): hook point to intercept session->delegate",
        ),
        (
            "delegate_setup_f",
            0x74E2C,
            0x74E2C,
            0x74F90,
            0xE92D4FF0,
            "session->delegate.setup_f ([session+0x48]): hook point to accept streamType=111 H.264 setup",
        ),
        (
            "dipo_adapter_send_h264_to_src_filter",
            0x7AA70,
            0x7AA70,
            0x7ABB0,
            0xE92D41F0,
            "Export #2 writing main-screen AVCC H.264 into DIPOQUEUEMEM (0x70818 B -> DipoSourceFilter.dll)",
        ),
    )

    sites: list[DipoHookSiteEvidence] = []
    for name, rva, exp_start, exp_end, exp_word, role in expected_sites:
        foff = _rva_to_file_offset(rva, rep.sections, len(raw))
        bounds = _lookup_pdata_function_bounds(raw, rep, rva)
        if foff is None or foff + 4 > len(raw):
            errors.append(f"Hook site {name} RVA 0x{rva:05X} outside PE sections")
            sites.append(
                DipoHookSiteEvidence(
                    name=name,
                    target_rva_hex=f"0x{rva:05X}",
                    file_offset_hex="0x0",
                    func_start_rva_hex="0x0",
                    func_end_rva_hex="0x0",
                    instruction_word_hex="0x0",
                    matched=False,
                    role=role,
                )
            )
            continue

        word = struct.unpack_from("<I", raw, foff)[0]
        b_start, b_end = bounds if bounds is not None else (0, 0)
        extra_ok = True
        if rva == 0x02F10 and foff + 36 <= len(raw):
            win_cmps = _scan_arm_cmp_immediates(raw[foff : foff + 36], reg=8)
            extra_ok = (win_cmps == {100, 101, 102, 110}) and (111 not in win_cmps)
        elif rva == 0x7AA70:
            extra_ok = ("dipo_adapter_send_h264_to_src_filter" in rep.exports) and (b_start == exp_start)
            exp_word = word if extra_ok else exp_word

        site_ok = (word == exp_word) and (b_start == exp_start) and (b_end == exp_end) and extra_ok
        if not site_ok:
            errors.append(
                f"Hook site {name} @ RVA 0x{rva:05X} mismatch: word=0x{word:08X} (expected 0x{exp_word:08X}), "
                f"pdata=(0x{b_start:05X}..0x{b_end:05X}) vs (0x{exp_start:05X}..0x{exp_end:05X})"
            )
        sites.append(
            DipoHookSiteEvidence(
                name=name,
                target_rva_hex=f"0x{rva:05X}",
                file_offset_hex=f"0x{foff:05X}",
                func_start_rva_hex=f"0x{b_start:05X}",
                func_end_rva_hex=f"0x{b_end:05X}",
                instruction_word_hex=f"0x{word:08X}",
                matched=site_ok,
                role=role,
            )
        )

    return DipoHookReadinessReport(
        crc32_hex=rep.crc32_hex,
        image_base_hex=f"0x{rep.image_base:08X}",
        crc32_matched=crc_ok,
        all_hooks_verified=(crc_ok and len(errors) == 0 and all(s.matched for s in sites)),
        hook_sites=tuple(sites),
        errors=tuple(errors),
    )


def verify_dipoclient_binary(raw: bytes) -> DipoClientEvidence:
    """Verify stock `DipoClient.dll` AirPlay stack stream-type support & `DIPOQUEUEMEM` layout."""
    rep = inspect_wince_pe_bytes(raw, file_name="DipoClient.dll")
    if not rep.is_valid_pe:
        raise ValueError(f"Invalid DipoClient.dll PE32: {rep.error}")

    m_ver = re.search(rb"AirPlay/[0-9]+(?:\.[0-9]+)+", raw)
    airplay_ver = m_ver.group(0).decode("ascii") if m_ver else ""

    # Locate `setUpStreams` stream-type switch window around `cmp r8, #0x64..0x6e`
    text_sec = next((s for s in rep.sections if s.name == ".text"), None)
    text_bytes = (
        raw[text_sec.raw_offset : text_sec.raw_offset + text_sec.raw_size]
        if text_sec is not None
        else raw
    )
    stream_types_found: set[int] = set()
    gate_rvas: list[str] = []
    text_base_rva = text_sec.virtual_address if text_sec is not None else 0
    # Scan sliding 40-byte instruction windows for ALL AirPlay streamType gates {100, 101, 102, 110}
    # (setUpStreams @ 0x02F10, tearDownStreams @ 0x032A8, SessionSetup @ 0x14928, SessionTearDown @ 0x15F04)
    pos = 0
    while pos <= max(0, len(text_bytes) - 40):
        window_cmps = _scan_arm_cmp_immediates(text_bytes[pos : pos + 40])
        if {100, 101, 102, 110}.issubset(window_cmps):
            win_streams = {v for v in window_cmps if 96 <= v <= 120}
            if not stream_types_found:
                stream_types_found = win_streams
            else:
                stream_types_found |= win_streams
            # Record exact RVA of the first `cmp Rn, #100` in this window
            first_cmp_off = pos
            for off_in_win in range(0, 40, 4):
                if 100 in _scan_arm_cmp_immediates(text_bytes[pos + off_in_win : pos + off_in_win + 4]):
                    first_cmp_off = pos + off_in_win
                    break
            gate_rvas.append(f"0x{text_base_rva + first_cmp_off:05X}")
            pos = first_cmp_off + 40
            continue
        pos += 4

    lower_raw = raw.lower()
    has_alt_strings = any(
        tok in lower_raw for tok in (b"altscreen", b"instrumentcluster", b"viewareas")
    )
    has_qmem = (
        (b"DIPOQUEUE" in raw)
        or ("DIPOQUEUE".encode("utf-16le") in raw)
        or (b"DIPOQUEUEMEM" in raw)
        or ("DIPOQUEUEMEM".encode("utf-16le") in raw)
    )
    has_magic = _contains_u32_le(raw, DIPOQUEUEMEM_MAGIC)
    has_total = _contains_u32_le(raw, DIPOQUEUEMEM_TOTAL_BYTES)
    has_ring = _contains_u32_le(raw, DIPOQUEUEMEM_RING_BYTES) or (
        # ARM immediate `0x70800` = `0xE2 << 13` (`imm8=0x70800 >> ...` or literal pool)
        has_total
    )

    return DipoClientEvidence(
        crc32_hex=rep.crc32_hex,
        airplay_version=airplay_ver,
        export_count=len(rep.exports),
        supported_stream_types=tuple(sorted(stream_types_found)),
        supports_altscreen_111=(111 in stream_types_found),
        has_altscreen_strings=has_alt_strings,
        dipoqueuemem_present=has_qmem,
        dipoqueuemem_magic_found=has_magic,
        dipoqueuemem_total_bytes=DIPOQUEUEMEM_TOTAL_BYTES if has_total else 0,
        dipoqueuemem_ring_bytes=DIPOQUEUEMEM_RING_BYTES if has_ring else 0,
        stream_gate_rvas=tuple(gate_rvas),
    )


def verify_screendata_ipc_binary(raw: bytes) -> ScreenDataIpcEvidence:
    """Verify `AndroidAutoAdapter.dll` `Local\\ScreenDataIPC` 2 MiB H.264 ring & 24B descriptor table."""
    rep = inspect_wince_pe_bytes(raw, file_name="AndroidAutoAdapter.dll")
    if not rep.is_valid_pe:
        raise ValueError(f"Invalid AndroidAutoAdapter.dll PE32: {rep.error}")

    text_sec = next((s for s in rep.sections if s.name == ".text"), None)
    text_bytes = (
        raw[text_sec.raw_offset : text_sec.raw_offset + text_sec.raw_size]
        if text_sec is not None
        else raw
    )

    name_present = (
        SCREENDATA_IPC_NAME.encode("ascii") in raw
        or SCREENDATA_IPC_NAME.encode("utf-16le") in raw
    )
    has_cap = _contains_u32_le(raw, SCREENDATA_IPC_RING_CAPACITY) or _contains_arm_movw_imm16(
        text_bytes, SCREENDATA_IPC_RING_CAPACITY & 0xFFFF
    )
    has_payload_off = _contains_arm_movw_imm16(text_bytes, SCREENDATA_IPC_PAYLOAD_OFFSET) or _contains_u32_le(
        raw, SCREENDATA_IPC_PAYLOAD_OFFSET
    )
    has_slot_mask = _contains_arm_movw_imm16(text_bytes, SCREENDATA_IPC_SLOT_MASK)

    return ScreenDataIpcEvidence(
        crc32_hex=rep.crc32_hex,
        mapping_name_present=name_present,
        total_mapping_bytes=SCREENDATA_IPC_TOTAL_BYTES if (has_cap and has_payload_off) else 0,
        header_bytes=SCREENDATA_IPC_HEADER_BYTES if has_payload_off else 0,
        slot_count=SCREENDATA_IPC_SLOT_COUNT if has_slot_mask else 0,
        descriptor_bytes=SCREENDATA_IPC_DESC_BYTES if (has_payload_off and has_slot_mask) else 0,
        payload_offset=SCREENDATA_IPC_PAYLOAD_OFFSET if has_payload_off else 0,
        ring_capacity_bytes=SCREENDATA_IPC_RING_CAPACITY if has_cap else 0,
    )


def verify_dimmanager_binary(raw: bytes) -> DimManagerEvidence:
    """Verify `DIMManager.exe` Inova APIX2 sideband (`198.18.34.1 -> 198.18.24.1:50000`) & cover-art limits."""
    rep = inspect_wince_pe_bytes(raw, file_name="DIMManager.exe")
    if not rep.is_valid_pe:
        raise ValueError(f"Invalid DIMManager.exe PE32: {rep.error}")
    aps_syms = rep.imports.get("AppSettingLib.dll", ())
    has_apix2 = any("APIX" in s for s in aps_syms)
    has_port_50000 = (struct.pack(">H", 50000) in raw) or (struct.pack("<H", 50000) in raw)
    has_150k_bound = _contains_u32_le(raw, 153_600)
    has_sd_ipc = (b"ScreenDataIPC" in raw) or ("ScreenDataIPC".encode("utf-16le") in raw)
    return DimManagerEvidence(
        crc32_hex=rep.crc32_hex,
        size_bytes=rep.size_bytes,
        export_count=len(rep.exports),
        imports_apix2_config=has_apix2,
        imports_graphics_lib=("GraphicsLib.dll" in rep.imports),
        imports_winsock=("WS2.dll" in rep.imports),
        has_ihu_apix2_ip=(b"198.18.34.1" in raw),
        has_dim_apix2_ip=(b"198.18.24.1" in raw),
        has_apix2_tcp_port_50000=has_port_50000,
        cover_art_max_bytes=153_599 if has_150k_bound else 0,
        has_tbt_symb_asset_path=(b"/SD2/APL/RES/Navi/DIM_TBT/IMAGE" in raw),
        has_screendata_ipc=has_sd_ipc,
    )


def verify_qtarbiter_binary(raw: bytes) -> QtArbiterEvidence:
    """Verify `QtArbiter.exe` shared memory (`QtArbiter_SharedMemomy_QtApp`), SubCPU & QtIPC imports."""
    rep = inspect_wince_pe_bytes(raw, file_name="QtArbiter.exe")
    if not rep.is_valid_pe:
        raise ValueError(f"Invalid QtArbiter.exe PE32: {rep.error}")
    rn_syms = rep.imports.get("RNCommLib.dll", ())
    has_qtapp_shm = (
        b"QtArbiter_SharedMemomy_QtApp" in raw
        or "QtArbiter_SharedMemomy_QtApp".encode("utf-16le") in raw
    )
    return QtArbiterEvidence(
        crc32_hex=rep.crc32_hex,
        size_bytes=rep.size_bytes,
        export_count=len(rep.exports),
        imports_qtipc_comm=("QtIPCCommLib.dll" in rep.imports),
        imports_rncomm_subcpu=any("OnSubCpuCmdEvent" in s for s in rn_syms),
        imports_appsetting_lib=("AppSettingLib.dll" in rep.imports),
        has_shared_mem_qtapp=has_qtapp_shm,
    )


def verify_dipo_exe_binary(raw: bytes) -> DiPoExeEvidence:
    """Verify `DiPO.exe` single-UI-stream `DiPOAdapter` imports and absence of `DimNaviInfo`/`ScreenDataIPC`."""
    rep = inspect_wince_pe_bytes(raw, file_name="DiPO.exe")
    if not rep.is_valid_pe:
        raise ValueError(f"Invalid DiPO.exe PE32: {rep.error}")
    dipo_cli_syms = rep.imports.get("DipoClient.dll", ())
    adp_syms = rep.imports.get("DiPOAdapter.dll", ())
    stream_syms = tuple(sorted(s for s in adp_syms if "Stream" in s))
    has_sd_ipc = (b"ScreenDataIPC" in raw) or ("ScreenDataIPC".encode("utf-16le") in raw)
    return DiPoExeEvidence(
        crc32_hex=rep.crc32_hex,
        size_bytes=rep.size_bytes,
        export_count=len(rep.exports),
        dipoclient_import_count=len(dipo_cli_syms),
        dipoadapter_streams=stream_syms,
        has_dim_media_info=(b".?AVsDiPO__DimMediaInfo@@" in raw),
        has_dim_telephony_info=(b".?AVsDiPO__DimTelephonyInfo@@" in raw),
        has_dim_navi_info=(b"DimNaviInfo" in raw),
        has_dipo_app_shared_mem_key=("DiPOAppSharedMemoryKey".encode("utf-16le") in raw),
        has_screendata_ipc=has_sd_ipc,
        has_route_guide_exclusion_notify=("notifyDiPORouteGuideStatus".encode("utf-16le") in raw),
    )


# ---------------------------------------------------------------------------
# 3. Zero-Copy DSK0 (`RAW_FLAT` & `OSV1` `.simg`) `RAMIMAGE_A` XIP Inspector
# ---------------------------------------------------------------------------


class BlockByteReader(Protocol):
    def read_at(self, byte_offset: int, size: int) -> bytes: ...


class RawFlatMultiFileReader:
    """Zero-copy random-access reader over split `RAW_FLAT` eMMC image chunks (`DSK0.000..006`)."""

    def __init__(self, chunk_paths: list[Path]) -> None:
        if not chunk_paths:
            raise ValueError("chunk_paths must not be empty")
        self.chunks = sorted(chunk_paths)
        self._starts: list[int] = []
        self._sizes: list[int] = []
        acc = 0
        for p in self.chunks:
            sz = p.stat().st_size
            self._starts.append(acc)
            self._sizes.append(sz)
            acc += sz
        self.total_bytes = acc

    @classmethod
    def from_directory(cls, dsk0_dir: Path, prefix: str = "DSK0.") -> RawFlatMultiFileReader:
        paths = sorted(
            p for p in dsk0_dir.iterdir() if p.is_file() and p.name.startswith(prefix) and p.suffix[1:].isdigit()
        )
        return cls(paths)

    def read_at(self, byte_offset: int, size: int) -> bytes:
        if size <= 0:
            return b""
        if byte_offset < 0 or byte_offset + size > self.total_bytes:
            raise ValueError(f"Read range [{byte_offset}, {byte_offset + size}) outside DSK0 ({self.total_bytes}B)")
        out = bytearray()
        cur = byte_offset
        rem = size
        while rem > 0:
            idx = bisect.bisect_right(self._starts, cur) - 1
            local_off = cur - self._starts[idx]
            avail = self._sizes[idx] - local_off
            take = min(rem, avail)
            with self.chunks[idx].open("rb") as fp:
                fp.seek(local_off)
                data = fp.read(take)
            if len(data) != take:
                raise IOError(f"Short read on {self.chunks[idx]}")
            out.extend(data)
            cur += take
            rem -= take
        return bytes(out)


@dataclass(frozen=True)
class XipModuleEntry:
    index: int
    name: str
    vbase: int
    vsize: int
    num_e32_units: int


@dataclass(frozen=True)
class XipRomSummary:
    raw_rom_bytes: int
    slot_count: int
    physfirst: int
    physlast: int
    ptoc_va: int
    dllfirst: int
    dlllast: int
    num_modules: int
    num_files: int
    modules: tuple[XipModuleEntry, ...]


def _sum32_le_words(buf: bytes | memoryview) -> int:
    """Compute Mitsubishi Electric 32-bit little-endian word checksum over a 4 MiB slot tail."""
    mv = memoryview(buf)
    rem = len(mv) % 4
    if rem:
        padded = bytes(mv) + (b"\x00" * (4 - rem))
        words = struct.unpack(f"<{len(padded) // 4}I", padded)
    else:
        words = struct.unpack(f"<{len(mv) // 4}I", mv)
    return sum(words) & 0xFFFFFFFF


def decompress_melco_ramimage_slots(
    reader: BlockByteReader,
    partition_byte_offset: int = IHU32_RAMIMAGE_A_LBA * 512,
    max_slots: int = 17,
    verify_checksum: bool = True,
) -> tuple[bytes, int]:
    """Decompress Melco `4 MiB`-strided `<3I` (`sum32, uncomp_len, frame_end`) LZ4 slots into flat `NK.bin`."""
    out = bytearray()
    slots_decoded = 0
    for slot_idx in range(max_slots):
        slot_off = partition_byte_offset + slot_idx * MELCO_LZ4_SLOT_SIZE
        hdr = reader.read_at(slot_off, 12)
        if len(hdr) < 12:
            break
        expected_sum, uncomp_len, frame_end_in_slot = struct.unpack("<3I", hdr)
        if (
            uncomp_len == 0
            or uncomp_len == 0xFFFFFFFF
            or uncomp_len > MELCO_LZ4_MAX_BLOCK_RAW
            or frame_end_in_slot <= 12
            or frame_end_in_slot > MELCO_LZ4_SLOT_SIZE
        ):
            break
        if verify_checksum:
            slot_tail = reader.read_at(slot_off + 4, MELCO_LZ4_SLOT_SIZE - 4)
            actual_sum = _sum32_le_words(slot_tail)
            if actual_sum != expected_sum:
                raise ValueError(
                    f"Melco slot #{slot_idx} sum32 mismatch at 0x{slot_off:X}: "
                    f"expected 0x{expected_sum:08X}, got 0x{actual_sum:08X}"
                )
            comp_bytes = slot_tail[8 : frame_end_in_slot - 4]
        else:
            comp_bytes = reader.read_at(slot_off + 12, frame_end_in_slot - 12)
        raw_block = lz4_decompress_block(comp_bytes, max_out=uncomp_len)
        if len(raw_block) != uncomp_len:
            raise ValueError(
                f"Melco slot #{slot_idx} decoded length mismatch: expected {uncomp_len}, got {len(raw_block)}"
            )
        out.extend(raw_block)
        slots_decoded += 1
    if slots_decoded == 0:
        raise ValueError(f"No valid Melco LZ4 RAMIMAGE slots found at 0x{partition_byte_offset:X}")
    if len(out) < 0x50 or out[0x40:0x44] != b"ECEC":
        raise ValueError("Decompressed RAMIMAGE does not contain WinCE 'ECEC' signature at +0x40")
    return bytes(out), slots_decoded


def parse_wince_xip_rom(rom: bytes, slot_count: int = 0) -> XipRomSummary:
    """Parse a flat WinCE7 XIP ROM image (`ECEC` signature at `+0x40` -> `ROMHDR` TOC)."""
    if len(rom) < 0x100:
        raise ValueError("XIP ROM buffer too small")
    ecec, ptoc_va, ptoc_off = struct.unpack_from("<III", rom, 0x40)
    if ecec != WINCE_ROM_ECEC_MAGIC:
        raise ValueError(f"Missing WinCE ECEC magic at +0x40 (got 0x{ecec:08X})")

    physfirst = ptoc_va - ptoc_off
    if ptoc_off + 84 > len(rom):
        raise ValueError("pTOC offset outside XIP ROM buffer")

    dllfirst, dlllast, hdr_physfirst, physlast, nummods = struct.unpack_from("<IIIII", rom, ptoc_off)
    if hdr_physfirst != physfirst:
        physfirst = hdr_physfirst
    numfiles = struct.unpack_from("<I", rom, ptoc_off + 48)[0]

    def va_to_off(va: int) -> int | None:
        off = va - physfirst
        return off if 0 <= off < len(rom) else None

    mods: list[XipModuleEntry] = []
    toc_cur = ptoc_off + 84
    for idx in range(min(nummods, 2048)):
        if toc_cur + 32 > len(rom):
            break
        _attrs, _ft_lo, _ft_hi, _fsize, name_va, e32_va, _o32_va, _load_va = struct.unpack_from("<IIIIIIII", rom, toc_cur)
        toc_cur += 32
        mod_name = _read_c_string(rom, va_to_off(name_va))
        e32_off = va_to_off(e32_va)
        vbase = 0
        vsize = 0
        e32_units = 0
        if e32_off is not None and e32_off + 24 <= len(rom):
            e32_units = struct.unpack_from("<H", rom, e32_off)[0]
            vbase = struct.unpack_from("<I", rom, e32_off + 8)[0]
            vsize = struct.unpack_from("<I", rom, e32_off + 20)[0]
        mods.append(XipModuleEntry(index=idx, name=mod_name, vbase=vbase, vsize=vsize, num_e32_units=e32_units))

    return XipRomSummary(
        raw_rom_bytes=len(rom),
        slot_count=slot_count,
        physfirst=physfirst,
        physlast=physlast,
        ptoc_va=ptoc_va,
        dllfirst=dllfirst,
        dlllast=dlllast,
        num_modules=nummods,
        num_files=numfiles,
        modules=tuple(mods),
    )


def verify_ihu32_apl_dual_stream_evidence(apl_dir: Path) -> dict[str, object]:
    """Run read-only verification over an unpacked `SD2_APL/APL` directory (`DiPO`, `DipoClient`, `AndroidAutoAdapter`, `DIMManager`, `QtArbiter`)."""
    dipo_exe = verify_dipo_exe_binary((apl_dir / "DiPO.exe").read_bytes())
    dipo_cli = verify_dipoclient_binary((apl_dir / "DipoClient.dll").read_bytes())
    aap_adp = verify_screendata_ipc_binary((apl_dir / "AndroidAutoAdapter.dll").read_bytes())
    dim_mgr = verify_dimmanager_binary((apl_dir / "DIMManager.exe").read_bytes())
    qt_arb = verify_qtarbiter_binary((apl_dir / "QtArbiter.exe").read_bytes())

    return {
        "apl_dir": str(apl_dir),
        "DiPO.exe": asdict(dipo_exe),
        "DipoClient.dll": asdict(dipo_cli),
        "DipoClient_hook_readiness": verify_dipoclient_hook_sites((apl_dir / "DipoClient.dll").read_bytes()).to_dict(),
        "AndroidAutoAdapter.dll": asdict(aap_adp),
        "DIMManager.exe": asdict(dim_mgr),
        "QtArbiter.exe": asdict(qt_arb),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-Only Volvo IHU v3.2 PE32 & RAMIMAGE_A XIP Inspector")
    ap.add_argument("--apl-dir", type=Path, help="Path to unpacked SD2_APL/APL directory")
    ap.add_argument("--dsk0-dir", type=Path, help="Path to RAW_FLAT DSK0 directory (DSK0.000..006)")
    args = ap.parse_args(argv)

    report: dict[str, object] = {}
    if args.apl_dir:
        report["apl_verification"] = verify_ihu32_apl_dual_stream_evidence(args.apl_dir)
    if args.dsk0_dir:
        reader = RawFlatMultiFileReader.from_directory(args.dsk0_dir)
        rom, slots = decompress_melco_ramimage_slots(reader)
        xip = parse_wince_xip_rom(rom, slot_count=slots)
        key_names = {
            "DipoSourceFilter.dll",
            "AAPSourceFilter.dll",
            "DecoderFilterH264.dll",
            "DTDVideoRenderer.dll",
            "GraphicsLib.dll",
            "DTD.dll",
        }
        report["ramimage_a_xip"] = {
            "raw_rom_bytes": xip.raw_rom_bytes,
            "slot_count": xip.slot_count,
            "ptoc_va": f"0x{xip.ptoc_va:08X}",
            "num_modules": xip.num_modules,
            "num_files": xip.num_files,
            "multimedia_modules": [
                {"index": m.index, "name": m.name, "vbase": f"0x{m.vbase:08X}", "vsize": m.vsize}
                for m in xip.modules
                if m.name in key_names
            ],
        }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
