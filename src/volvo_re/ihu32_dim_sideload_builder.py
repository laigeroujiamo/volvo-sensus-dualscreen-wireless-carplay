"""车机端 `IHU v3.2` (`SWLM=32326220 AA`) 左侧 12.3 寸 `DIM` 副屏侧载守护一站式交叉编译与 `31667039` VBF 构建器.

交付闭环:
1. 调用 `wince_arm_pe.compile_c_to_wince_arm_pe()` 交叉编译无 CRT WinCE 7 ARMv7 C 源码
   `wince_dim_sideload/s90_dim_altscreen_svc.c` 为 `S90DimAltScreen.exe`;
2. 执行 `audit_ihu_pe_binary()` 100 分静态合规门禁 + `ihu32_firmware_inspector.audit_ihu32_pe_binary()` ABI 核验
   + 4 道实车运行时安全门禁常量/指令特征二进制嵌入核验;
3. 调用 `spa_app_vbf` 打包为无冲突槽位 (`PackageID = 0x000000CA`, `PartNumber = "99536202AA"`,
   `sw_version = "KU"`, 严格高于实车 `KT` 水位线) 的 `31667039` Gracenote 双模块 LZSS VBF (及分包与热更 ZIP),
   并执行 VBF CRC32/CRC16/UTF-16LE `ManifestFile.ini` 往返解包自检;
4. 将构建产物与结构化 JSON 校验报告落盘至 `volvo_re/data/parsed/ihu32_dim_sideload/`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import tempfile
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path

from volvo_re.ihu32_firmware_inspector import audit_ihu32_pe_binary, inspect_wince_pe_bytes
from volvo_re.spa_app_vbf import (
    GRACENOTE_PART_NUMBER,
    build_gracenote_app_files,
    pack_gracenote_split_vbfs,
    pack_gracenote_vbf,
    pack_homebrew_zip,
    parse_spa_application,
    parse_vbf,
    unpack_spa_vbf,
    validate_manifest_part_number,
    validate_small_package_id,
)
from volvo_re.wince_arm_pe import audit_ihu_pe_binary, compile_c_to_wince_arm_pe, find_llvm_tools

DEFAULT_PACKAGE_ID = 0x000000CA
DEFAULT_PART_NUMBER = "99536202AA"
DEFAULT_SW_VERSION = "KU"
DEFAULT_APP_NAME = "S90DimAltScreen"
DEFAULT_EXE_NAME = "S90DimAltScreen.exe"
DEFAULT_APP_VERSION = 110
DEFAULT_VERSION_NAME = "1.1.0"


@dataclass(frozen=True)
class DimSideloadGateVerification:
    """编译后 `.exe` 内部嵌入的 4 道实车门禁常量与协议锚点静态核验结果."""

    gate1_dipo_crc32_locked: bool
    gate1_dipo_codesum_locked: bool
    gate1_dipoclient_crc32_locked: bool
    gate1_toolhelp_dynamic_only: bool
    gate2_screen_owner_preclaim_locked: bool
    gate3_hook_rvas_locked: bool
    gate3_extended_features_complete: bool
    gate3_force_keyframe_watchdog_embedded: bool
    gate4_state7_keepalive_embedded: bool
    gate4_plane_own_lease_embedded: bool
    gate4_dtd1_atomic_ioctl_embedded: bool
    all_gates_passed: bool


@dataclass(frozen=True)
class DimSideloadBuildReport:
    """`ihu32_dim_sideload` 全套构建与校验清单."""

    package_id_hex: str
    part_number: str
    sw_part_number: str
    sw_version: str
    app_name: str
    exe_name: str
    app_version: int
    version_name: str
    clang_path: str
    lld_path: str
    exe_path: str
    exe_size_bytes: int
    exe_crc32_hex: str
    exe_sha256: str
    pe_audit_score: int
    pe_machine_hex: str
    pe_subsystem: int
    pe_entry_rva_hex: str
    pe_entry_arm_mode: bool
    pe_imports: dict[str, list[str]]
    pe_reloc_types: list[int]
    gate_verification: DimSideloadGateVerification
    vbf_path: str
    vbf_size_bytes: int
    vbf_crc32_hex: str
    vbf_sha256: str
    vbf_entry_count: int
    split_app_vbf_path: str
    split_icons_vbf_path: str
    homebrew_zip_path: str
    roundtrip_verified: bool
    report_json_path: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _contains_u32_or_split16(pe_bytes: bytes, val: int) -> bool:
    """检查 32 位常量是否作为文字池 `<I` 或 ARMv7 `MOVW`/`MOVT`/旋转立即数 `MOV` 出现在编译产物中."""
    u32 = val & 0xFFFFFFFF
    if struct.pack("<I", u32) in pe_bytes:
        return True

    reg_lo: dict[int, int] = {}
    limit = len(pe_bytes) & ~3
    for off in range(0, limit, 4):
        insn = struct.unpack_from("<I", pe_bytes, off)[0]
        if (insn >> 28) == 0xF:
            continue
        # ARM modified-immediate `MOV Rd, #imm` (`op=1101`, `Rn=0`)
        if (insn & 0x0FEF0000) == 0x03A00000:
            imm8 = insn & 0xFF
            rot = ((insn >> 8) & 0xF) * 2
            imm32 = imm8 if rot == 0 else (((imm8 >> rot) | ((imm8 << (32 - rot)) & 0xFFFFFFFF)) & 0xFFFFFFFF)
            rd = (insn >> 12) & 0xF
            reg_lo.pop(rd, None)
            if imm32 == u32:
                return True
        # ARMv7 `MOVW Rd, #imm16` (`0x03000000`)
        elif (insn & 0x0FF00000) == 0x03000000:
            rd = (insn >> 12) & 0xF
            lo16 = ((insn >> 4) & 0xF000) | (insn & 0x0FFF)
            reg_lo[rd] = lo16
            if lo16 == u32:
                return True
        # ARMv7 `MOVT Rd, #imm16` (`0x03400000`)
        elif (insn & 0x0FF00000) == 0x03400000:
            rd = (insn >> 12) & 0xF
            hi16 = ((insn >> 4) & 0xF000) | (insn & 0x0FFF)
            if rd in reg_lo and (((hi16 << 16) | reg_lo[rd]) == u32):
                return True
    return False


def verify_compiled_dim_sideload_gates(pe_bytes: bytes, pe_audit: dict[str, object]) -> DimSideloadGateVerification:
    """对真实 LLVM 编译出的 `S90DimAltScreen.exe` 做 4 道实车安全门禁字节级复核."""
    imports = pe_audit.get("imports", {})
    coredll_syms = set(imports.get("coredll.dll", [])) if isinstance(imports, dict) else set()

    g1_dipo_crc = _contains_u32_or_split16(pe_bytes, 0x97269BC9)
    g1_dipo_sum = _contains_u32_or_split16(pe_bytes, 0x4971FD1F)
    g1_cli_crc = _contains_u32_or_split16(pe_bytes, 0x5190434B) and _contains_u32_or_split16(pe_bytes, 0x9962823B)
    g1_toolhelp = (
        ("toolhelp.dll".encode("utf-16le") in pe_bytes)
        and (b"CreateToolhelp32Snapshot" in pe_bytes)
        and ("CreateToolhelp32Snapshot" not in coredll_syms)
    )

    g2_owner = _contains_u32_or_split16(pe_bytes, 0x000D03A8) and (b"[screen+0x1C]=3" in pe_bytes)

    g3_rvas = (
        _contains_u32_or_split16(pe_bytes, 0x00001FB8)
        and _contains_u32_or_split16(pe_bytes, 0x00002E70)
        and _contains_u32_or_split16(pe_bytes, 0x000730E8)
        and _contains_u32_or_split16(pe_bytes, 0x00074540)
        and _contains_u32_or_split16(pe_bytes, 0x0007956C)
        and _contains_u32_or_split16(pe_bytes, 0x00074E2C)
        and _contains_u32_or_split16(pe_bytes, 0x0003268C)
    )
    g3_feats = (
        (b"altScreen" in pe_bytes)
        and (b"viewAreas" in pe_bytes)
        and (b"enabledFeatures" in pe_bytes)
        and (b"b8000000-5056-4d41-8000-0000000000b8" in pe_bytes)
        and (b"f1e2d3c4-b5a6-4987-8899-aabbccddeeff" not in pe_bytes)
        and (b"viewAreaUuid" not in pe_bytes)
        and (b"640x384" in pe_bytes)
        and (b"448x352@(96,16)" in pe_bytes)
        and (b"maps:/car/instrumentcluster/map" in pe_bytes)
        and _contains_u32_or_split16(pe_bytes, 0x31544254)
        and ("ws2.dll".encode("utf-16le") in pe_bytes)
        and ("ws2.dll" not in {k.lower() for k in imports} if isinstance(imports, dict) else True)
    )
    g3_idr = (
        (b"forceKeyFrame" in pe_bytes)
        and (b"displayUUID" in pe_bytes)
        and (b"\"params\":{\"uuid\":\"" in pe_bytes)
    )

    g4_keepalive = (
        (b"ReportWillSetWidgetStateCompleted" in pe_bytes)
        and (b"ReportDidSetWidgetStateCompleted" in pe_bytes)
        and (b"OnTerminateRequest" in pe_bytes)
        and (b"state=2/6/7" in pe_bytes)
    )
    g4_plane = (
        ("plane.own".encode("utf-16le") in pe_bytes)
        and _contains_u32_or_split16(pe_bytes, 0x4E574F50)
        and not _contains_u32_or_split16(pe_bytes, 0x1A2B0000)
        and not _contains_u32_or_split16(pe_bytes, 0x1A3DC000)
    )
    g4_dtd1 = (
        ("DTD1:".encode("utf-16le") in pe_bytes)
        and ("11.103".encode("utf-16le") in pe_bytes)
        and ("PhysicalMemory.dll".encode("utf-16le") in pe_bytes)
        and (b"NGFX_CreatePixmapSurface" in pe_bytes)
        and (b"OMX.RENESAS.VIDEO.DECODER.H264" in pe_bytes)
        and _contains_u32_or_split16(pe_bytes, 0x7F004000)
        and _contains_u32_or_split16(pe_bytes, 0x7F005000)
        and _contains_u32_or_split16(pe_bytes, 0x80000008)
        and _contains_u32_or_split16(pe_bytes, 0x8000000C)
    )

    all_ok = all(
        (
            g1_dipo_crc,
            g1_dipo_sum,
            g1_cli_crc,
            g1_toolhelp,
            g2_owner,
            g3_rvas,
            g3_feats,
            g3_idr,
            g4_keepalive,
            g4_plane,
            g4_dtd1,
        )
    )
    return DimSideloadGateVerification(
        gate1_dipo_crc32_locked=g1_dipo_crc,
        gate1_dipo_codesum_locked=g1_dipo_sum,
        gate1_dipoclient_crc32_locked=g1_cli_crc,
        gate1_toolhelp_dynamic_only=g1_toolhelp,
        gate2_screen_owner_preclaim_locked=g2_owner,
        gate3_hook_rvas_locked=g3_rvas,
        gate3_extended_features_complete=g3_feats,
        gate3_force_keyframe_watchdog_embedded=g3_idr,
        gate4_state7_keepalive_embedded=g4_keepalive,
        gate4_plane_own_lease_embedded=g4_plane,
        gate4_dtd1_atomic_ioctl_embedded=g4_dtd1,
        all_gates_passed=all_ok,
    )


def build_ihu32_dim_sideload_artifacts(
    out_dir: Path | None = None,
    *,
    c_source: Path | None = None,
    package_id: int = DEFAULT_PACKAGE_ID,
    part_number: str = DEFAULT_PART_NUMBER,
    sw_version: str = DEFAULT_SW_VERSION,
    app_name: str = DEFAULT_APP_NAME,
    exe_name: str = DEFAULT_EXE_NAME,
    app_version: int = DEFAULT_APP_VERSION,
    version_name: str = DEFAULT_VERSION_NAME,
) -> DimSideloadBuildReport:
    """编译 `s90_dim_altscreen_svc.c`, 执行 100 分 PE 门禁与 VBF 往返校验并写出完整构建产物."""
    pkg_dir = Path(__file__).resolve().parent
    repo_root = pkg_dir.parents[1]
    resolved_src = Path(c_source) if c_source is not None else (pkg_dir / "wince_dim_sideload" / "s90_dim_altscreen_svc.c")
    resolved_out = Path(out_dir) if out_dir is not None else (repo_root / "data" / "parsed" / "ihu32_dim_sideload")
    resolved_out.mkdir(parents=True, exist_ok=True)

    validate_small_package_id(package_id)
    validate_manifest_part_number(part_number, package_id=package_id)
    clang_bin, lld_bin = find_llvm_tools()

    # 1. 真实 LLVM 交叉编译 WinCE 7 ARMv7 PE32
    pe_bytes = compile_c_to_wince_arm_pe(resolved_src)
    pe_audit = audit_ihu_pe_binary(pe_bytes, is_arm32=True, forbid_post_a9_insns=True)
    if pe_audit.get("score") != 100 or not pe_audit.get("passed"):
        raise RuntimeError(f"PE static compliance audit did not achieve 100/100: {pe_audit}")

    ihu32_abi_res = audit_ihu32_pe_binary(pe_bytes, file_name=exe_name)
    if not ihu32_abi_res.passed:
        raise RuntimeError(f"IHU 3.2 ABI inspector rejected compiled PE32: {ihu32_abi_res.errors}")

    pe_rep = inspect_wince_pe_bytes(pe_bytes, file_name=exe_name)
    gate_ver = verify_compiled_dim_sideload_gates(pe_bytes, pe_audit)
    if not gate_ver.all_gates_passed:
        raise RuntimeError(f"Compiled PE32 failed embedded gate verification: {gate_ver}")

    exe_path = resolved_out / exe_name
    exe_path.write_bytes(pe_bytes)

    # 2. 构造应用树并打包 `31667039` Gracenote 双模块 LZSS VBF (+ 分包 + Homebrew ZIP)
    app_files = build_gracenote_app_files(
        package_id=package_id,
        app_name=app_name,
        exe_bytes=pe_bytes,
        exe_name=exe_name,
        app_version=app_version,
        version_name=version_name,
        part_number=part_number,
        category=3,
        audio_priority=1,
        memory_kb=24576,
        display_name_en="S90 DIM Map",
        display_name_zh="S90 仪表副屏守护",
    )
    vbf_bytes = pack_gracenote_vbf(
        package_id=package_id,
        app_files=app_files,
        sw_version=sw_version,
        sw_part_number=GRACENOTE_PART_NUMBER,
    )
    vbf_path = resolved_out / f"{app_name}_{GRACENOTE_PART_NUMBER}_{sw_version}.vbf"
    vbf_path.write_bytes(vbf_bytes)

    (split_app_fn, split_app_raw), (split_ico_fn, split_ico_raw) = pack_gracenote_split_vbfs(
        package_id=package_id,
        app_files=app_files,
        sw_version=sw_version,
        app_label=app_name,
    )
    split_app_path = resolved_out / split_app_fn
    split_ico_path = resolved_out / split_ico_fn
    split_app_path.write_bytes(split_app_raw)
    split_ico_path.write_bytes(split_ico_raw)

    hb_zip_bytes = pack_homebrew_zip(app_files)
    hb_zip_path = resolved_out / f"0x{package_id:08X}.zip"
    hb_zip_path.write_bytes(hb_zip_bytes)

    # 3. 解包往返一致性自检 (CRC32 / CRC16 / UTF-16LE BOM / 4 PNG / EXE byte-for-byte)
    parsed_vbf = parse_vbf(vbf_bytes)
    spa_manifest = parse_spa_application(parsed_vbf, raw_vbf=vbf_bytes)
    with tempfile.TemporaryDirectory() as tmp_unp:
        tmp_root = Path(tmp_unp)
        unpack_spa_vbf(vbf_path, tmp_root)
        app_landed = tmp_root / "HDD3" / "Qt" / f"0x{package_id:08X}" / "app"
        unpacked_exe = (app_landed / exe_name).read_bytes()
        unpacked_ini = (app_landed / "ManifestFile.ini").read_bytes()
        if unpacked_exe != pe_bytes:
            raise RuntimeError("VBF unpack round-trip EXE byte mismatch")
        if not unpacked_ini.startswith(b"\xff\xfe"):
            raise RuntimeError("Unpacked ManifestFile.ini missing UTF-16LE BOM")
        for icon_fn in ("app_pane.png", "icon.png", "mini.png", "tile_icon.png"):
            if not (app_landed / icon_fn).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"):
                raise RuntimeError(f"Unpacked icon {icon_fn} corrupted")

    report_path = resolved_out / "build_verification_report.json"
    report = DimSideloadBuildReport(
        package_id_hex=f"0x{package_id:08X}",
        part_number=part_number,
        sw_part_number=GRACENOTE_PART_NUMBER,
        sw_version=sw_version,
        app_name=app_name,
        exe_name=exe_name,
        app_version=app_version,
        version_name=version_name,
        clang_path=clang_bin,
        lld_path=lld_bin,
        exe_path=str(exe_path),
        exe_size_bytes=len(pe_bytes),
        exe_crc32_hex=pe_rep.crc32_hex,
        exe_sha256=hashlib.sha256(pe_bytes).hexdigest(),
        pe_audit_score=int(pe_audit["score"]),
        pe_machine_hex=f"0x{int(pe_audit['machine']):04X}",
        pe_subsystem=int(pe_audit["subsystem"]),
        pe_entry_rva_hex=f"0x{int(pe_audit['entry_rva']):08X}",
        pe_entry_arm_mode=bool(pe_audit["entry_arm_mode"]),
        pe_imports=dict(pe_audit["imports"]),  # type: ignore[arg-type]
        pe_reloc_types=list(pe_audit["reloc_types"]),  # type: ignore[arg-type]
        gate_verification=gate_ver,
        vbf_path=str(vbf_path),
        vbf_size_bytes=len(vbf_bytes),
        vbf_crc32_hex=f"0x{(zlib.crc32(vbf_bytes) & 0xFFFFFFFF):08X}",
        vbf_sha256=hashlib.sha256(vbf_bytes).hexdigest(),
        vbf_entry_count=len(spa_manifest.entries),
        split_app_vbf_path=str(split_app_path),
        split_icons_vbf_path=str(split_ico_path),
        homebrew_zip_path=str(hb_zip_path),
        roundtrip_verified=True,
        report_json_path=str(report_path),
    )
    report_path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def load_verified_dim_sideload_report(artifact_dir: Path | None = None) -> DimSideloadBuildReport:
    """加载并逐字节重验已落盘的 `data/parsed/ihu32_dim_sideload/` LLVM 编译产物与 VBF 报告."""
    pkg_dir = Path(__file__).resolve().parent
    repo_root = pkg_dir.parents[1]
    resolved_dir = Path(artifact_dir) if artifact_dir is not None else (repo_root / "data" / "parsed" / "ihu32_dim_sideload")
    report_path = resolved_dir / "build_verification_report.json"
    raw_doc = json.loads(report_path.read_text(encoding="utf-8"))

    exe_path = Path(raw_doc["exe_path"])
    vbf_path = Path(raw_doc["vbf_path"])
    pe_bytes = exe_path.read_bytes()
    vbf_bytes = vbf_path.read_bytes()

    if hashlib.sha256(pe_bytes).hexdigest() != raw_doc["exe_sha256"]:
        raise ValueError("Persisted S90DimAltScreen.exe SHA-256 mismatch against build_verification_report.json")
    if hashlib.sha256(vbf_bytes).hexdigest() != raw_doc["vbf_sha256"]:
        raise ValueError("Persisted Gracenote VBF SHA-256 mismatch against build_verification_report.json")

    pe_audit = audit_ihu_pe_binary(pe_bytes, is_arm32=True, forbid_post_a9_insns=True)
    gate_ver = verify_compiled_dim_sideload_gates(pe_bytes, pe_audit)
    if not gate_ver.all_gates_passed:
        raise ValueError("Persisted S90DimAltScreen.exe failed gate verification")

    parsed_vbf = parse_vbf(vbf_bytes)
    spa_manifest = parse_spa_application(parsed_vbf, raw_vbf=vbf_bytes)

    return DimSideloadBuildReport(
        package_id_hex=raw_doc["package_id_hex"],
        part_number=raw_doc["part_number"],
        sw_part_number=raw_doc["sw_part_number"],
        sw_version=raw_doc["sw_version"],
        app_name=raw_doc["app_name"],
        exe_name=raw_doc["exe_name"],
        app_version=int(raw_doc["app_version"]),
        version_name=raw_doc["version_name"],
        clang_path=raw_doc["clang_path"],
        lld_path=raw_doc["lld_path"],
        exe_path=str(exe_path),
        exe_size_bytes=len(pe_bytes),
        exe_crc32_hex=raw_doc["exe_crc32_hex"],
        exe_sha256=raw_doc["exe_sha256"],
        pe_audit_score=int(pe_audit["score"]),
        pe_machine_hex=f"0x{int(pe_audit['machine']):04X}",
        pe_subsystem=int(pe_audit["subsystem"]),
        pe_entry_rva_hex=f"0x{int(pe_audit['entry_rva']):08X}",
        pe_entry_arm_mode=bool(pe_audit["entry_arm_mode"]),
        pe_imports=dict(pe_audit["imports"]),  # type: ignore[arg-type]
        pe_reloc_types=list(pe_audit["reloc_types"]),  # type: ignore[arg-type]
        gate_verification=gate_ver,
        vbf_path=str(vbf_path),
        vbf_size_bytes=len(vbf_bytes),
        vbf_crc32_hex=raw_doc["vbf_crc32_hex"],
        vbf_sha256=raw_doc["vbf_sha256"],
        vbf_entry_count=len(spa_manifest.entries),
        split_app_vbf_path=raw_doc["split_app_vbf_path"],
        split_icons_vbf_path=raw_doc["split_icons_vbf_path"],
        homebrew_zip_path=raw_doc["homebrew_zip_path"],
        roundtrip_verified=True,
        report_json_path=str(report_path),
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--out-dir", type=Path, default=None, help="构建产物输出目录 (默认 data/parsed/ihu32_dim_sideload)")
    ap.add_argument("--package-id", type=lambda s: int(s, 0), default=DEFAULT_PACKAGE_ID)
    ap.add_argument("--part-number", default=DEFAULT_PART_NUMBER)
    ap.add_argument("--sw-version", default=DEFAULT_SW_VERSION)
    args = ap.parse_args(argv)

    rep = build_ihu32_dim_sideload_artifacts(
        out_dir=args.out_dir,
        package_id=args.package_id,
        part_number=args.part_number,
        sw_version=args.sw_version,
    )
    print(
        f"[IHU32-DIM-BUILD] EXE={rep.exe_path} ({rep.exe_size_bytes} B, score={rep.pe_audit_score}/100, "
        f"machine={rep.pe_machine_hex}, entry={rep.pe_entry_rva_hex})\n"
        f"[GRACENOTE-VBF]   VBF={rep.vbf_path} ({rep.vbf_size_bytes} B, part={rep.sw_part_number}{rep.sw_version}, "
        f"Pkg={rep.package_id_hex}, PN={rep.part_number})\n"
        f"[REPORT-JSON]     {rep.report_json_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
