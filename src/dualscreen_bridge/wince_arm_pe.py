"""Clean-Room Windows/macOS/Linux LLVM Cross-Builder for WinCE 7 ARMv7 PE32 (`machine=0x01C2`).

Why we do NOT use `-target armv7-windows-msvc` directly:
  - LLVM's `armv7-windows-msvc` targets Windows RT / Windows 10 IoT ARMNT (`machine=0x01C4`),
    which emits Thumb-2 only entry points, hard-float VFP (`d0-d7`) register ABI, NT TEB stack
    probes (`__chkstk`), and `IMAGE_REL_BASED_THUMB_MOV32` relocations.
  - Volvo Sensus IHU v3.2 runs **Windows Embedded Compact 7.00 Build 2824** (`machine=0x01C2`,
    `subsystem=9` `IMAGE_SUBSYSTEM_WINDOWS_CE_GUI`), which requires **32-bit ARMv7 entry points
    (`entry & 1 == 0`)**, **soft-float integer-register AAPCS (`r0-r3`)**, and classic
    **`IMAGE_REL_BASED_HIGHLOW (3)`** relocations.

This builder automatically probes Windows `PATH` and `C:\\Tools\\llvm-mingw-20261215-ucrt-x86_64\\bin\\{clang.exe,ld.lld.exe}`
(as well as macOS/Linux LLVM paths), compiles freestanding C with `--no-default-config -target armv7a-none-eabi
-marm -mcpu=cortex-a9 -mfloat-abi=soft -mno-movt`, links fixed sections + IAT addresses via `ld.lld --emit-relocs`,
verifies 100% `R_ARM_ABS32` relocations, emits a standards-compliant WinCE 7 PE32 executable importing only
`coredll.dll` (`LoadLibraryW`, `GetProcAddressA`), and enforces `audit_ihu_pe_binary()` (100-point static gate).
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

from dualscreen_bridge.app_container_codec import (
    DEFAULT_SMALL_PACKAGE_ID,
    build_app_zip,
    build_cddb_app_vbf,
    build_gracenote_app_files,
    build_manifest_ini,
    pack_gracenote_vbf,
    pack_app_container_codec,
    write_usb_first_flight_kit,
)

IMAGE_BASE = 0x00010000
SECT_ALIGN = 0x1000
FILE_ALIGN = 0x0200

IMAGE_FILE_MACHINE_ARM = 0x01C0
IMAGE_FILE_MACHINE_THUMB = 0x01C2  # WinCE ARMv4I/ARMv7 interworking PE machine type
IMAGE_SUBSYSTEM_WINDOWS_CE_GUI = 9
IMAGE_REL_BASED_HIGHLOW = 3

# Union of all coredll.dll symbols proven absent on real-car Melco IHU 3.2 (`RAMIMAGE_A` / `SensusProbe` QF)
# plus WinCE7 inline-only event macros (`SetEvent` / `ResetEvent` / `PulseEvent`).
ABSENT_IHU32_COREDLL_EXPORTS: frozenset[str] = frozenset(
    {
        "GlobalMemoryStatusEx",
        "GetSystemPowerStatus",
        "GetSystemPowerStatusEx2",
        "SetFilePointerEx",
        "GetFileSizeEx",
        "MoveFileExW",
        "WaitForSingleObjectEx",
        "GetVolumeInformationW",
        "SetUnhandledExceptionFilter",
        "GetUserKData",
        "GetCurrentProcessId",
        "CreateToolhelp32Snapshot",
        "CloseToolhelp32Snapshot",
        "Process32First",
        "Process32Next",
        "Module32First",
        "Module32Next",
        "SetEvent",
        "ResetEvent",
        "PulseEvent",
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
    }
)


def audit_ihu_pe_binary(
    pe_bytes: bytes,
    *,
    is_arm32: bool | None = None,
    forbid_post_a9_insns: bool = True,
) -> dict[str, object]:
    """Static gate check ensuring a WinCE PE32 binary is safe for real IHU 3.0 & 3.2 hardware.

    Verifies:
      1. `machine` in `(0x01C0, 0x01C2)` and `subsystem == 9` (`IMAGE_SUBSYSTEM_WINDOWS_CE_GUI`).
      2. ARM entry point (`AddressOfEntryPoint & 1 == 0`) — WinCE 7 rejects Thumb bit 0 in PE header.
      3. Relocations contain only `ABSOLUTE (0)` and `HIGHLOW (3)` (no `THUMB_MOV32`).
      4. No static import of `IVIExtension.dll` (must be runtime `LoadLibraryW`) or compiler `__*` helpers.
      5. No static import from `coredll.dll` of symbols proven absent on real IHU 3.2 hardware.
      6. When `forbid_post_a9_insns=True`, scans executable code sections (ARM32 or Thumb-2) to guarantee
         no hardware integer division (`sdiv`/`udiv`) or VFPv4 fused-MAC (`vfma`/`vfms`) instructions slip in.
    """
    if len(pe_bytes) < 0x100 or pe_bytes[:2] != b"MZ":
        raise ValueError("Invalid PE32: missing MZ signature")
    pe_off = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    if pe_off + 24 > len(pe_bytes) or pe_bytes[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE32: missing PE\\0\\0 signature")

    machine, nsec, _, _, _, optsz, _ = struct.unpack_from("<HHIIIHH", pe_bytes, pe_off + 4)
    if machine not in (IMAGE_FILE_MACHINE_ARM, IMAGE_FILE_MACHINE_THUMB):
        raise ValueError(f"IHU PE gate failed: unsupported PE machine 0x{machine:04X} (expected 0x01C2)")

    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", pe_bytes, opt_off)[0]
    if opt_magic != 0x010B:
        raise ValueError(f"IHU PE gate failed: unsupported OptionalHeader magic 0x{opt_magic:04X}")

    entry_rva = struct.unpack_from("<I", pe_bytes, opt_off + 16)[0]
    if entry_rva == 0:
        raise ValueError("IHU PE gate failed: zero AddressOfEntryPoint")
    if entry_rva & 1:
        raise ValueError(f"IHU PE gate failed: AddressOfEntryPoint 0x{entry_rva:X} has Thumb bit set")

    subsystem = struct.unpack_from("<H", pe_bytes, opt_off + 68)[0]
    if subsystem != IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:
        raise ValueError(f"IHU PE gate failed: subsystem {subsystem} != 9 (WINDOWS_CE_GUI)")

    secs: list[tuple[bytes, int, int, int, int, int]] = []
    for i in range(nsec):
        at = opt_off + optsz + 40 * i
        nm, vs, va, rs, ro = struct.unpack_from("<8sIIII", pe_bytes, at)
        ch = struct.unpack_from("<I", pe_bytes, at + 36)[0]
        secs.append((nm, vs, va, rs, ro, ch))

    def rva_to_off(rva: int) -> int:
        for _, vs, va, rs, ro, _ in secs:
            if va <= rva < va + max(vs, rs):
                return rva - va + ro
        raise ValueError(f"RVA 0x{rva:X} outside sections")

    def read_cstr(off: int) -> str:
        end = pe_bytes.index(b"\x00", off)
        return pe_bytes[off:end].decode("latin-1")

    imports: dict[str, list[str]] = {}
    imp_rva, imp_sz = struct.unpack_from("<II", pe_bytes, opt_off + 96 + 8)
    if imp_rva and imp_sz:
        o = rva_to_off(imp_rva)
        while o + 20 <= len(pe_bytes):
            ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", pe_bytes, o)
            o += 20
            if not name_rva:
                break
            dll_name = read_cstr(rva_to_off(name_rva))
            t = rva_to_off(ilt or iat)
            syms: list[str] = []
            while t + 4 <= len(pe_bytes):
                v = struct.unpack_from("<I", pe_bytes, t)[0]
                t += 4
                if not v:
                    break
                syms.append(f"#{v & 0xFFFF}" if (v >> 31) else read_cstr(rva_to_off(v) + 2))
            imports.setdefault(dll_name, []).extend(syms)

    reloc_types: set[int] = set()
    rel_rva, rel_sz = struct.unpack_from("<II", pe_bytes, opt_off + 96 + 8 * 5)
    if rel_rva and rel_sz:
        o = rva_to_off(rel_rva)
        end = o + rel_sz
        while o + 8 <= end:
            _, bsz = struct.unpack_from("<II", pe_bytes, o)
            if bsz < 8:
                break
            for i in range((bsz - 8) // 2):
                reloc_types.add(struct.unpack_from("<H", pe_bytes, o + 8 + 2 * i)[0] >> 12)
            o += bsz

    bad_relocs = sorted(t for t in reloc_types if t not in (0, IMAGE_REL_BASED_HIGHLOW))
    if bad_relocs:
        raise ValueError(f"IHU PE gate failed: unsupported relocation types {bad_relocs}")

    for dll_name, syms in imports.items():
        dll_low = dll_name.lower()
        if dll_low == "iviextension.dll":
            raise ValueError("IHU PE gate failed: IVIExtension.dll must be late-loaded via LoadLibraryW, not static-imported")
        helpers = [s for s in syms if s.startswith("__") and s != "__C_specific_handler"]
        if helpers:
            raise ValueError(f"IHU PE gate failed: compiler helper static imports {helpers} in {dll_name}")
        if dll_low == "coredll.dll":
            absent = [s for s in syms if s in ABSENT_IHU32_COREDLL_EXPORTS]
            if absent:
                raise ValueError(f"IHU PE gate failed: static imports absent on real IHU 3.2 coredll.dll: {absent}")

    post_a9_rvas: list[int] = []
    if forbid_post_a9_insns:
        image_base = struct.unpack_from("<I", pe_bytes, opt_off + 28)[0]
        exc_rva, exc_sz = struct.unpack_from("<II", pe_bytes, opt_off + 96 + 8 * 3)
        pdata_thumb_ranges: list[tuple[int, int, int]] = []
        has_thumb_pdata = False
        if exc_rva and exc_sz >= 8:
            try:
                eoff = rva_to_off(exc_rva)
                entries: list[tuple[int, int]] = []
                for idx in range(0, exc_sz, 8):
                    if eoff + idx + 8 > len(pe_bytes):
                        break
                    b_va, uw = struct.unpack_from("<II", pe_bytes, eoff + idx)
                    if not b_va:
                        continue
                    if b_va & 1:
                        has_thumb_pdata = True
                    f_rva = (b_va & ~1) - image_base
                    if f_rva < 0:
                        continue
                    entries.append((f_rva, uw))
                entries.sort(key=lambda x: x[0])
                for i, (f_rva, uw) in enumerate(entries):
                    flen = 0
                    if uw & 3:
                        flen = ((uw >> 2) & 0x7FF) * 2
                    elif uw:
                        try:
                            xoff = rva_to_off(uw)
                            if xoff + 4 <= len(pe_bytes):
                                xw0 = struct.unpack_from("<I", pe_bytes, xoff)[0]
                                flen = (xw0 & 0x3FFFF) * 2
                        except ValueError:
                            flen = 0
                    if i + 1 < len(entries):
                        next_gap = entries[i + 1][0] - f_rva
                        if flen <= 0 or flen > next_gap:
                            flen = max(0, next_gap)
                    if flen > 0:
                        foff = rva_to_off(f_rva)
                        pdata_thumb_ranges.append((foff, min(len(pe_bytes), foff + flen), f_rva))
            except ValueError:
                pdata_thumb_ranges = []

        def scan_thumb_range(start_off: int, end_off: int, base_rva: int) -> None:
            span = (end_off - start_off) & ~1
            if span < 4:
                return
            import array

            hw = array.array("H")
            hw.frombytes(pe_bytes[start_off : start_off + span])
            if sys.byteorder != "little":
                hw.byteswap()
            n_hw = len(hw) - 1
            idx = 0
            while idx < n_hw:
                h = hw[idx]
                if h < 0xE800:
                    idx += 1
                    continue
                if h >= 0xEE90:
                    l = hw[idx + 1]
                    if (h & 0xFFD0) == 0xFB90 and (l & 0xF0F0) == 0xF0F0:
                        if (h & 15) not in (13, 15) and ((l >> 8) & 15) not in (13, 15) and (l & 15) not in (13, 15):
                            post_a9_rvas.append(base_rva + (idx << 1))
                    elif (h & 0xFFB0) in (0xEEA0, 0xEE90) and (l & 0x0E10) == 0x0A00:
                        post_a9_rvas.append(base_rva + (idx << 1))
                idx += 2

        arm_mode = is_arm32 if is_arm32 is not None else (
            not has_thumb_pdata and (entry_rva & 3) == 0 and machine != IMAGE_FILE_MACHINE_THUMB
        )
        if not arm_mode and has_thumb_pdata and pdata_thumb_ranges:
            for f_start, f_end, f_rva in pdata_thumb_ranges:
                scan_thumb_range(f_start, f_end, f_rva)
        else:
            for _, vs, va, rs, ro, ch in secs:
                if not (ch & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
                    continue
                limit = ro + min(vs, rs)
                if arm_mode:
                    o = ro
                    while o + 4 <= limit:
                        insn = struct.unpack_from("<I", pe_bytes, o)[0]
                        cond = insn >> 28
                        if cond != 0xF:
                            if (insn & 0x0FF0F0F0) in (0x0710F010, 0x0730F010):
                                rd = (insn >> 16) & 0xF
                                rm = (insn >> 8) & 0xF
                                rn = insn & 0xF
                                if not ({rd, rm, rn} & {13, 15}):
                                    post_a9_rvas.append(va + o - ro)
                            if (insn & 0x0FB00E10) in (0x0EA00A00, 0x0EB00A00) and ((insn >> 8) & 0xE) == 0xA:
                                post_a9_rvas.append(va + o - ro)
                        o += 4
                else:
                    scan_thumb_range(ro, limit, va)
        if post_a9_rvas:
            sample = ", ".join(f"0x{a:X}" for a in post_a9_rvas[:8])
            raise ValueError(f"IHU PE gate failed: post-Cortex-A9 instructions (sdiv/udiv/vfma) at RVAs {sample}")

    return {
        "passed": True,
        "score": 100,
        "machine": machine,
        "subsystem": subsystem,
        "entry_rva": entry_rva,
        "entry_arm_mode": (entry_rva & 1) == 0,
        "reloc_types": sorted(reloc_types),
        "imports": imports,
        "post_a9_rvas": post_a9_rvas,
    }


R_ARM_ABS32 = 2
PC_REL_ARM_RELOCS = {
    0,   # R_ARM_NONE
    1,   # R_ARM_PC24
    3,   # R_ARM_REL32
    28,  # R_ARM_CALL
    29,  # R_ARM_JUMP24
    40,  # R_ARM_V4BX
    42,  # R_ARM_PREL31
    45,  # R_ARM_MOVW_PREL_NC
    46,  # R_ARM_MOVT_PREL
}


def _align(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def find_llvm_tools() -> tuple[str, str]:
    """Locate multi-target LLVM `clang` and `ld.lld` across Windows (`C:\\Tools\\llvm-mingw*`, `PATH`), macOS, and Linux."""
    win_llvm_roots: list[Path] = [Path(r"C:\Tools\llvm-mingw-20261215-ucrt-x86_64\bin")]
    c_tools = Path(r"C:\Tools")
    if c_tools.is_dir():
        for d in sorted(c_tools.glob("llvm-mingw*"), reverse=True):
            b = d / "bin"
            if b.is_dir() and b not in win_llvm_roots:
                win_llvm_roots.append(b)
    win_llvm_roots.append(Path(r"C:\Program Files\LLVM\bin"))

    clang_candidates: list[str] = [
        os.environ.get("WINCE_CLANG", ""),
        *[str(r / "clang.exe") for r in win_llvm_roots],
        shutil.which("clang") or "",
        shutil.which("clang.exe") or "",
        shutil.which("clang-23") or "",
        "/usr/local/opt/llvm/bin/clang",
        "/opt/homebrew/opt/llvm/bin/clang",
    ]
    lld_candidates: list[str] = [
        os.environ.get("WINCE_LLD", ""),
        *[str(r / "ld.lld.exe") for r in win_llvm_roots],
        shutil.which("ld.lld") or "",
        shutil.which("ld.lld.exe") or "",
        "/usr/local/bin/ld.lld",
        "/usr/local/opt/lld/bin/ld.lld",
        "/opt/homebrew/bin/ld.lld",
        "/usr/local/opt/llvm/bin/ld.lld",
    ]
    clang_bin = next((c for c in clang_candidates if c and Path(c).is_file()), "")
    lld_bin = next((c for c in lld_candidates if c and Path(c).is_file()), "")
    if not clang_bin or not lld_bin:
        raise RuntimeError(
            "未找到跨架构 LLVM `clang` 或 `ld.lld`（已检查 C:\\Tools\\llvm-mingw-20261215-ucrt-x86_64\\bin 与 PATH）。"
        )
    return clang_bin, lld_bin


def _clang_supports_no_default_config(clang_bin: str) -> bool:
    try:
        res = subprocess.run(
            [clang_bin, "--no-default-config", "--version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return res.returncode == 0
    except OSError:
        return False


def _build_coredll_idata_section(idata_rva: int) -> tuple[bytes, int, int]:
    """Build `.idata` importing `LoadLibraryW` and `GetProcAddressA` from `coredll.dll`."""
    ilt_rva = idata_rva + 0x28
    iat_rva = idata_rva + 0x34
    hn0_rva = idata_rva + 0x40
    hn1_rva = idata_rva + 0x50
    dll_rva = idata_rva + 0x64

    buf = bytearray(0x70)
    struct.pack_into("<IIIII", buf, 0x00, ilt_rva, 0, 0, dll_rva, iat_rva)
    struct.pack_into("<III", buf, 0x28, hn0_rva, hn1_rva, 0)
    struct.pack_into("<III", buf, 0x34, hn0_rva, hn1_rva, 0)
    buf[0x40 : 0x40 + 15] = b"\x00\x00LoadLibraryW\x00"
    buf[0x50 : 0x50 + 18] = b"\x00\x00GetProcAddressA\x00"
    buf[0x64 : 0x64 + 12] = b"coredll.dll\x00"
    return bytes(buf), IMAGE_BASE + iat_rva, IMAGE_BASE + iat_rva + 4


def _build_pe_reloc_section(abs32_rvas: list[int]) -> bytes:
    """Build PE `.reloc` (`IMAGE_BASE_RELOCATION`) blocks from sorted `R_ARM_ABS32` RVAs."""
    by_page: dict[int, list[int]] = defaultdict(list)
    for rva in sorted(set(abs32_rvas)):
        by_page[rva & ~0xFFF].append(rva & 0xFFF)

    out = bytearray()
    for page_rva in sorted(by_page):
        offsets = by_page[page_rva]
        entries = [(IMAGE_REL_BASED_HIGHLOW << 12) | off for off in offsets]
        if len(entries) % 2 == 1:
            entries.append(0)
        block_size = 8 + len(entries) * 2
        out.extend(struct.pack("<II", page_rva, block_size))
        for ent in entries:
            out.extend(struct.pack("<H", ent))
    return bytes(out)


def _parse_elf32_arm(elf_bytes: bytes) -> tuple[int, dict[str, tuple[int, int, bytes]], list[int]]:
    """Extract entry VA, `(vaddr, mem_size, raw_bytes)` for `.text`/`.data`/`.bss`, and `R_ARM_ABS32` RVAs."""
    if elf_bytes[:4] != b"\x7fELF" or elf_bytes[4] != 1 or elf_bytes[5] != 1:
        raise ValueError("Expected 32-bit little-endian ARM ELF")

    e_entry = struct.unpack_from("<I", elf_bytes, 24)[0]
    e_shoff = struct.unpack_from("<I", elf_bytes, 32)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf_bytes, 46)

    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        shdrs.append(struct.unpack_from("<10I", elf_bytes, off))

    shstr_off = shdrs[e_shstrndx][4]
    shstr_sz = shdrs[e_shstrndx][5]
    shstr = elf_bytes[shstr_off : shstr_off + shstr_sz]

    def sec_name(name_off: int) -> str:
        end = shstr.find(b"\x00", name_off)
        return shstr[name_off:end].decode("ascii", errors="replace")

    sections: dict[str, tuple[int, int, bytes]] = {}
    abs32_rvas: list[int] = []

    for sh in shdrs:
        sh_name, sh_type, _, sh_addr, sh_offset, sh_size, _, sh_info, _, sh_entsize = sh
        name = sec_name(sh_name)
        if name in {".text", ".data"}:
            raw = elf_bytes[sh_offset : sh_offset + sh_size] if sh_type != 8 else b""
            sections[name] = (sh_addr, sh_size, raw)
        elif name == ".bss":
            sections[".bss"] = (sh_addr, sh_size, b"")
        elif sh_type == 9:  # SHT_REL
            target_name = sec_name(shdrs[sh_info][0])
            if target_name not in {".text", ".data"}:
                continue
            count = sh_size // (sh_entsize or 8)
            for k in range(count):
                r_offset, r_info = struct.unpack_from("<II", elf_bytes, sh_offset + k * 8)
                r_type = r_info & 0xFF
                if r_type == R_ARM_ABS32:
                    if r_offset < IMAGE_BASE:
                        raise ValueError(f"Relocation VA 0x{r_offset:08X} below ImageBase")
                    abs32_rvas.append(r_offset - IMAGE_BASE)
                elif r_type not in PC_REL_ARM_RELOCS:
                    raise ValueError(
                        f"Unsupported ARM relocation type {r_type} at 0x{r_offset:08X} "
                        "(ensure `-mno-movt` is enabled for WinCE 7 PE compatibility)"
                    )

    return e_entry, sections, abs32_rvas


def compile_c_to_wince_arm_pe(
    c_source_path: Path,
    *,
    include_dirs: list[Path] | None = None,
) -> bytes:
    """Compile a freestanding C file into a WinCE 7 ARMv7 PE32 executable (`machine=0x01C2`, `subsystem=9`)."""
    clang_bin, lld_bin = find_llvm_tools()
    c_source_path = Path(c_source_path).resolve()

    clang_cmd = [clang_bin]
    if _clang_supports_no_default_config(clang_bin):
        clang_cmd.append("--no-default-config")
    clang_cmd.extend(
        [
            "-target",
            "armv7a-none-eabi",
            "-marm",
            "-mcpu=cortex-a9",
            "-mfloat-abi=soft",
            "-mno-movt",
            "-mno-unaligned-access",
            "-fshort-wchar",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-unwind-tables",
            "-fno-asynchronous-unwind-tables",
            "-O2",
            "-Wall",
            "-Wextra",
            "-I",
            str(c_source_path.parent),
        ]
    )
    for inc in include_dirs or []:
        clang_cmd.extend(["-I", str(Path(inc).resolve())])

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        obj_path = tmp / "client.o"
        subprocess.check_call([*clang_cmd, "-c", str(c_source_path), "-o", str(obj_path)])

        def run_link(imp_loadlib_va: int, imp_getproc_va: int, out_elf: Path) -> bytes:
            ld_script = f"""
ENTRY(WinMainCRTStartup)
__imp_LoadLibraryW = 0x{imp_loadlib_va:08X};
__imp_GetProcAddressA = 0x{imp_getproc_va:08X};
SECTIONS {{
    . = 0x{IMAGE_BASE + SECT_ALIGN:08X};
    .text : ALIGN(16) {{
        *(.text.r0_begin)
        *(.text.r1_body)
        *(.text.r2_end)
        *(.text*)
        *(.rodata*)
    }}
    . = ALIGN(0x{SECT_ALIGN:X});
    .data : ALIGN(16) {{
        *(.data*)
        LONG(0)
    }}
    .bss : ALIGN(16) {{
        *(.bss*)
        *(COMMON)
    }}
    /DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.attributes*) *(.comment*) }}
}}
"""
            script_path = tmp / "wince.ld"
            script_path.write_text(ld_script, encoding="ascii")
            subprocess.check_call(
                [
                    lld_bin,
                    "-T",
                    str(script_path),
                    "--emit-relocs",
                    "--no-gc-sections",
                    str(obj_path),
                    "-o",
                    str(out_elf),
                ]
            )
            return out_elf.read_bytes()

        pass1_elf = run_link(0x00090034, 0x00090038, tmp / "pass1.elf")
        _, p1_secs, _ = _parse_elf32_arm(pass1_elf)
        text_va, text_memsz, _ = p1_secs[".text"]
        data_va = p1_secs.get(".data", (_align(text_va + text_memsz, SECT_ALIGN), 0, b""))[0]
        data_raw_sz = p1_secs.get(".data", (0, 0, b""))[1]
        bss_va, bss_sz, _ = p1_secs.get(".bss", (data_va + data_raw_sz, 0, b""))
        data_total_memsz = max(data_raw_sz, (bss_va - data_va) + bss_sz, 4)

        idata_rva = (data_va - IMAGE_BASE) + _align(data_total_memsz, SECT_ALIGN)
        idata_raw, imp_loadlib_va, imp_getproc_va = _build_coredll_idata_section(idata_rva)

        final_elf = run_link(imp_loadlib_va, imp_getproc_va, tmp / "final.elf")
        entry_va, secs, abs32_rvas = _parse_elf32_arm(final_elf)

    if (entry_va & 3) != 0:
        raise ValueError(f"Entry point 0x{entry_va:08X} is not 32-bit ARM word-aligned")

    text_va, text_memsz, text_raw = secs[".text"]
    data_va, data_sz, data_raw = secs.get(".data", (IMAGE_BASE + _align(SECT_ALIGN + text_memsz, SECT_ALIGN), 0, b""))
    bss_va, bss_sz, _ = secs.get(".bss", (data_va + data_sz, 0, b""))
    data_vsize = max(data_sz, (bss_va - data_va) + bss_sz, 4)
    if not data_raw:
        data_raw = b"\x00\x00\x00\x00"

    assert (data_va - IMAGE_BASE) + _align(data_vsize, SECT_ALIGN) == idata_rva
    reloc_rva = idata_rva + _align(len(idata_raw), SECT_ALIGN)
    reloc_raw = _build_pe_reloc_section(abs32_rvas)
    size_of_image = reloc_rva + _align(max(len(reloc_raw), 16), SECT_ALIGN)

    pe_sections_spec = [
        (b".text\x00\x00\x00", len(text_raw), text_va - IMAGE_BASE, text_raw, 0x60000020),
        (b".data\x00\x00\x00", data_vsize, data_va - IMAGE_BASE, data_raw, 0xC0000040),
        (b".idata\x00\x00", len(idata_raw), idata_rva, idata_raw, 0x40000040),
        (b".reloc\x00\x00", len(reloc_raw), reloc_rva, reloc_raw, 0x42000040),
    ]

    headers_size = FILE_ALIGN * 2
    cur_foff = headers_size
    sec_headers = bytearray()
    sec_bodies = bytearray()

    for name8, vsize, rva, raw, chars in pe_sections_spec:
        raw_padded_sz = _align(max(len(raw), 1), FILE_ALIGN)
        padded = raw + b"\x00" * (raw_padded_sz - len(raw))
        sec_headers.extend(
            struct.pack(
                "<8sIIIIIIHHI",
                name8,
                vsize,
                rva,
                raw_padded_sz,
                cur_foff,
                0,
                0,
                0,
                0,
                chars,
            )
        )
        sec_bodies.extend(padded)
        cur_foff += raw_padded_sz

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    coff_hdr = struct.pack(
        "<HHIIIHH",
        IMAGE_FILE_MACHINE_THUMB,  # 0x01C2
        len(pe_sections_spec),
        0,
        0,
        0,
        0x00E0,
        0x0102,  # EXECUTABLE_IMAGE | 32BIT_MACHINE (relocs preserved)
    )

    data_dirs = [(0, 0)] * 16
    data_dirs[1] = (idata_rva, 40)
    data_dirs[5] = (reloc_rva, len(reloc_raw))
    data_dirs[12] = (idata_rva + 0x34, 12)

    opt_std = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x010B,
        14,
        0,
        _align(len(text_raw), FILE_ALIGN),
        _align(len(data_raw) + len(idata_raw) + len(reloc_raw), FILE_ALIGN),
        0,
        entry_va - IMAGE_BASE,
        text_va - IMAGE_BASE,
        data_va - IMAGE_BASE,
        IMAGE_BASE,
        SECT_ALIGN,
        FILE_ALIGN,
        6,
        0,
        1,
        0,
        6,
        0,
        0,
        size_of_image,
        headers_size,
        0,
        IMAGE_SUBSYSTEM_WINDOWS_CE_GUI,  # 9
        0x0000,
        0x00040000,
        0x00004000,
        0x00200000,
        0x00004000,
        0,
        16,
    )
    opt_dirs = b"".join(struct.pack("<II", rva, sz) for rva, sz in data_dirs)
    nt_headers = b"PE\x00\x00" + coff_hdr + opt_std + opt_dirs

    head = bytearray(headers_size)
    raw_hdr_bytes = bytes(dos) + nt_headers + bytes(sec_headers)
    if len(raw_hdr_bytes) > headers_size:
        raise ValueError(f"PE headers ({len(raw_hdr_bytes)}B) exceed {headers_size}B")
    head[: len(raw_hdr_bytes)] = raw_hdr_bytes
    pe_out = bytes(head) + bytes(sec_bodies)
    audit_ihu_pe_binary(pe_out, is_arm32=True, forbid_post_a9_insns=True)
    return pe_out


def build_s90_carplay_vbf_bundle(
    c_source: Path,
    out_exe: Path,
    out_vbf: Path | None = None,
    package_id: int = DEFAULT_SMALL_PACKAGE_ID,
    app_name: str = "S90DimAltScreen",
    dbver: int = 2029130,
    sw_version: str = "CJ",
    out_cddb_vbf: Path | None = None,
    cddb_sw_version: str = "AA",
    out_gracenote_vbf: Path | None = None,
    gracenote_package_id: int = DEFAULT_SMALL_PACKAGE_ID,
    gracenote_sw_version: str = "KU",
    part_number: str | None = None,
    out_usb_kit_dir: Path | None = None,
    app_version: int = 100,
    version_name: str = "1.0.0",
) -> tuple[bytes, bytes]:
    """Compile freestanding WinCE C source and package into Gracenote / CDDB / SpeechDB VBF bundle(s)."""
    pe_bytes = compile_c_to_wince_arm_pe(c_source)
    out_exe.parent.mkdir(parents=True, exist_ok=True)
    out_exe.write_bytes(pe_bytes)

    exe_name = f"{app_name}.exe"
    vbf_bytes = b""
    if out_vbf is not None:
        manifest = build_manifest_ini(
            package_id=package_id,
            app_name=app_name,
            exe_name=exe_name,
            app_version=app_version,
            part_number=part_number or "99536202AA",
            memory_kb=24576,
        )
        zip_fn, zip_bytes = build_app_zip(
            package_id=package_id,
            app_name=app_name,
            exe_bytes=pe_bytes,
            exe_name=exe_name,
            manifest_bytes=manifest,
        )
        vbf_bytes = pack_app_container_codec([(zip_fn, zip_bytes)], dbver=dbver, sw_version=sw_version)
        out_vbf.parent.mkdir(parents=True, exist_ok=True)
        out_vbf.write_bytes(vbf_bytes)

    if out_cddb_vbf is not None:
        cddb_bytes = build_cddb_app_vbf(
            package_id=package_id,
            app_name=app_name,
            exe_bytes=pe_bytes,
            exe_name=exe_name,
            sw_version=cddb_sw_version,
            part_number=part_number,
            app_version=app_version * 1000,
            memory_kb=24576,
        )
        out_cddb_vbf.parent.mkdir(parents=True, exist_ok=True)
        out_cddb_vbf.write_bytes(cddb_bytes)

    if out_gracenote_vbf is not None or out_usb_kit_dir is not None:
        gn_files = build_gracenote_app_files(
            package_id=gracenote_package_id,
            app_name=app_name,
            exe_bytes=pe_bytes,
            exe_name=exe_name,
            app_version=app_version,
            version_name=version_name,
            part_number=part_number,
            category=3,
            audio_priority=1,
            memory_kb=24576,
            allow_any_id=not (0x50 <= gracenote_package_id <= 0xFF),
        )
        if out_gracenote_vbf is not None:
            gn_bytes = pack_gracenote_vbf(
                package_id=gracenote_package_id,
                app_files=gn_files,
                sw_version=gracenote_sw_version,
                allow_any_id=not (0x50 <= gracenote_package_id <= 0xFF),
            )
            out_gracenote_vbf.parent.mkdir(parents=True, exist_ok=True)
            out_gracenote_vbf.write_bytes(gn_bytes)
            if not vbf_bytes:
                vbf_bytes = gn_bytes
        if out_usb_kit_dir is not None:
            write_usb_first_flight_kit(
                out_dir=out_usb_kit_dir,
                package_id=gracenote_package_id,
                app_files=gn_files,
                base_sw_version=gracenote_sw_version,
                app_name=app_name,
                allow_any_id=not (0x50 <= gracenote_package_id <= 0xFF),
            )

    return pe_bytes, vbf_bytes


def main(argv: list[str] | None = None) -> int:
    pkg_dir = Path(__file__).resolve().parent
    repo_root = pkg_dir.parents[1]
    parser = argparse.ArgumentParser(description="Build Volvo S90 WinCE 7 ARMv7 Clean-Room C EXE & Gracenote VBF")
    parser.add_argument(
        "--src",
        type=Path,
        default=pkg_dir / "wince_dim_userspace" / "dim_altscreen_daemon.c",
        help="Path to freestanding WinCE 7 C source",
    )
    parser.add_argument(
        "--out-exe",
        type=Path,
        default=repo_root / "data" / "parsed" / "dim_userspace" / "S90DimAltScreen.exe",
        help="Output WinCE 7 ARMv7 PE32 executable path",
    )
    parser.add_argument(
        "--out-gracenote-vbf",
        type=Path,
        default=repo_root / "data" / "parsed" / "dim_userspace" / "S90DimAltScreen_31667039_KU.vbf",
        help="Output 31667039 Gracenote VBF path",
    )
    parser.add_argument("--package-id", default=f"0x{DEFAULT_SMALL_PACKAGE_ID:08X}")
    parser.add_argument("--part-number", default="99536202AA")
    parser.add_argument("--sw-version", default="KU")
    args = parser.parse_args(argv)

    pkg_id = int(str(args.package_id), 0)
    pe_bytes, gn_bytes = build_s90_carplay_vbf_bundle(
        c_source=args.src,
        out_exe=args.out_exe,
        out_gracenote_vbf=args.out_gracenote_vbf,
        gracenote_package_id=pkg_id,
        gracenote_sw_version=args.sw_version,
        part_number=args.part_number,
    )
    print(f"[WinCE-PE32] {args.out_exe} ({len(pe_bytes)} B, machine=0x01C2, subsystem=9)")
    print(f"[GRACENOTE]  {args.out_gracenote_vbf} ({len(gn_bytes)} B, Pkg=0x{pkg_id:08X}, ver={args.sw_version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
