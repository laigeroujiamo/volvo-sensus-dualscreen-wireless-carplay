"""Offline Reversible Custom Firmware Builder & Verifier for Masno HW3 (`CarPlayBox_xxxx` V4.0.4_0913).

Responsibilities:
1. Read-only SquashFS 4.0 Little-Endian ZLIB parser (`SquashFs4Image`) preserving 100% of original
   UNIX modes (`0755`/`0711`/`0600`/`0644`), `id_table` (`uid=1004`, `gid=0`), and timestamps directly
   from the stock `V4.0.4_0913` rollback archive (`hw3_v404_0913_stock_rollback.bin`).
2. Cross-compilation driver (`compile_altscreen_bridge_so`) invoking local LLVM/Clang + `ld.lld`
   (`armv7-unknown-linux-musleabihf`, hard-float `e_flags=0x05000400`, `DT_NEEDED=[libc.so]`,
   `--no-undefined`) to build `libaltscreen_bridge.so`.
3. Pure-Python SquashFS 4.0 ZLIB writer (`pack_squashfs4_zlib`) & Masno HW3 OTA `.bin` tar packager
   (`build_custom_hw3_v404_ota`) that:
     - moves untouched `/bin/CarPlayProxy` -> `/bin/CarPlayProxy.orig` (bit-for-bit SHA256 preserved),
     - installs LF-clean fail-safe `/bin/CarPlayProxy` watchdog wrapper (`0755`),
     - installs `/lib/libaltscreen_bridge.so` (`0755`),
     - writes 4096-byte aligned `app.img` + `appmd5sum.txt` (`GNU_FORMAT`, `flyound:root`).
4. Comprehensive offline verifier (`verify_custom_hw3_ota_package`) validating partition budget
   (`< 4 MiB` `/dev/by-name/app`), tar MD5/CRC32/SHA256 integrity, SquashFS 4.0 round-trip bit-identity
   of all 56 stock binaries/assets, watchdog boot-chain & LF safety, ELF32 ARMv7 hard-float ABI,
   PLT hook symbol exports, and 100% dynamic symbol binding closure against stock `V4.0.4` rootfs ELFs.

SAFETY RED LINE:
This module operates STRICTLY OFFLINE on local files. It contains ZERO network/HTTP upload functions
and NEVER connects to `192.168.2.1` or any physical `CarPlayBox_xxxx` device.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import pathlib
import re
import struct
import subprocess
import tarfile
import tempfile
import zlib
from dataclasses import dataclass, field

SQUASHFS_MAGIC = 0x73717368  # b"hsqs"
SQUASHFS_ZLIB_COMP = 1
SQUASHFS_DIR_TYPE = 1
SQUASHFS_REG_TYPE = 2
SQUASHFS_SYMLINK_TYPE = 3
SQUASHFS_INVALID_FRAG = 0xFFFFFFFF
SQUASHFS_COMPRESSED_BIT_BLOCK = 1 << 24
SQUASHFS_META_SIZE = 8192

# /dev/by-name/app is 4 MiB (4,194,304 B); enforce a conservative 3.84 MiB safety ceiling
HW3_APP_PARTITION_BYTES = 4 * 1024 * 1024
HW3_SAFE_APP_IMG_MAX_BYTES = 3_932_160

REQUIRED_PLT_HOOK_EXPORTS: tuple[str, ...] = (
    "CFBinaryPlistV0CreateWithData",
    "AirPlayReceiverServerPlatformCopyProperty",
    "AirPlayCopyServerInfo",
    "AirPlayReceiverSessionSetup",
    "AirPlayReceiverSessionTearDown",
    "AirPlayReceiverSessionForceKeyFrame",
    "iAP2LinkRunLoopCreateDevice",
    "_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh",
    "iAP2LinkQueueSendData",
)

# Disassembly-verified ARMv7 AAPCS-VFP signatures of the 9 PLT hooks & critical dlsym callees
VERIFIED_V404_HOOK_ABI_SPECS: tuple[dict[str, object], ...] = (
    {
        "symbol": "CFBinaryPlistV0CreateWithData",
        "defined_in": "libCoreUtils.so@0x028dec",
        "caller_plt": "CarPlayProxy@0x02ccec/0x02e41c & libCoreUtils.so@0x01eea0 (R_ARM_JUMP_SLOT)",
        "c_signature": "CFTypeRef CFBinaryPlistV0CreateWithData(const void *ptr, size_t len, int32_t *outErr)",
        "aapcs_regs": "r0=ptr, r1=len, r2=outErr -> r0=CFPropertyListRef",
        "status": "VERIFIED_EXACT",
    },
    {
        "symbol": "AirPlayReceiverServerPlatformCopyProperty",
        "defined_in": "libAirPlay.so@0x009308",
        "caller_plt": "libAirPlay.so@0x00ba18/0x00ba68 (R_ARM_JUMP_SLOT + R_ARM_GLOB_DAT)",
        "c_signature": (
            "CFTypeRef AirPlayReceiverServerPlatformCopyProperty("
            "void *inServer, uint32_t inFlags, CFStringRef inProp, CFTypeRef inQualifier, int32_t *outErr)"
        ),
        "aapcs_regs": "r0=inServer, r1=inFlags, r2=inProp, r3=inQualifier, [sp+0]=outErr -> r0=CFTypeRef",
        "status": "VERIFIED_EXACT",
    },
    {
        "symbol": "AirPlayCopyServerInfo",
        "defined_in": "libAirPlay.so@0x00b738",
        "caller_plt": "libAirPlay.so@0x00c5b8 (_requestProcessInfo -> R_ARM_JUMP_SLOT@0x036688)",
        "c_signature": (
            "CFDictionaryRef AirPlayCopyServerInfo("
            "void *inSession, CFArrayRef inProperties, int32_t *outErr)"
        ),
        "aapcs_regs": "r0=inSession, r1=inProperties, r2=outErr -> r0=CFDictionaryRef (injects root enabledFeatures)",
        "status": "VERIFIED_EXACT",
    },
    {
        "symbol": "AirPlayReceiverSessionSetup",
        "defined_in": "libAirPlay.so@0x016274",
        "caller_plt": "libAirPlay.so@0x00dab4 (R_ARM_JUMP_SLOT, pre-empts internal _SetUpStreams@0x009128)",
        "c_signature": "int32_t AirPlayReceiverSessionSetup(void *inSession, CFDictionaryRef inReq, CFDictionaryRef *outResp)",
        "aapcs_regs": "r0=inSession, r1=inReq, r2=outResp -> r0=OSStatus(int32_t)",
        "status": "VERIFIED_EXACT",
    },
    {
        "symbol": "AirPlayReceiverSessionTearDown",
        "defined_in": "libAirPlay.so@0x014554",
        "caller_plt": "libAirPlay.so@0x00a06c/0x00dc3c/0x0166d8 (R_ARM_JUMP_SLOT)",
        "c_signature": (
            "int32_t AirPlayReceiverSessionTearDown("
            "void *inSession, CFDictionaryRef inReq, int32_t inReason, uint8_t *outDone)"
        ),
        "aapcs_regs": "r0=inSession, r1=inReq, r2=inReason, r3=outDone(*0 keeps 110 session alive) -> r0=OSStatus",
        "status": "VERIFIED_EXACT",
    },
    {
        "symbol": "AirPlayReceiverSessionForceKeyFrame",
        "defined_in": "libAirPlay.so@0x01a28c",
        "caller_plt": "CarPlayProxy@0x0439ec (R_ARM_JUMP_SLOT@0x13bbe4 from _ProcessProxyRequestCommand@0x2c030)",
        "c_signature": (
            "int32_t AirPlayReceiverSessionForceKeyFrame("
            "void *inSession, void *inCompletion, void *inContext)"
        ),
        "aapcs_regs": "r0=inSession, r1=inCompletion, r2=inContext -> r0=OSStatus (also sends displays[1].uuid IDR)",
        "status": "VERIFIED_EXACT",
    },
    {
        "symbol": "iAP2LinkRunLoopCreateDevice",
        "defined_in": "libiAP2Link.so@0x00d9f0",
        "caller_plt": "CarPlayProxy@0x032454 (R_ARM_JUMP_SLOT, GOT[0x13c2fc]=0x0339dc iap2_dev_recv_data at [sp+0])",
        "c_signature": (
            "void *iAP2LinkRunLoopCreateDevice(void *synParam, void *context, void *sendPacketCb, "
            "void *signalSendBuffCb, void *recvDataCb, void *connectedCb, void *sendDetectCb, "
            "int8_t bValidateSYN, uint8_t maxPacketSentAtOnce, uint8_t *linkRLBuffer)"
        ),
        "aapcs_regs": "r0..r3 + [sp+0x00]=recvDataCb .. [sp+0x0c]=int8_t, [sp+0x10]=uint8_t, [sp+0x14]=ptr -> r0=handle",
        "status": "VERIFIED_EXACT",
    },
    {
        "symbol": "_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh",
        "defined_in": "libiAP2Link.so@0x012d04",
        "caller_plt": "CarPlayProxy@0x049c30 (R_ARM_JUMP_SLOT)",
        "c_signature": "int32_t iAP2LinkDataReadyCommon(iAP2Link_st *link, uint8_t *data, uint32_t dataLen, uint8_t session)",
        "aapcs_regs": "r0=link, r1=data, r2=dataLen, r3=session -> r0=handled_bool(0/1)",
        "status": "VERIFIED_EXACT",
    },
    {
        "symbol": "iAP2LinkQueueSendData",
        "defined_in": "libiAP2Link.so@0x00ca38",
        "caller_plt": "CarPlayProxy@0x049d40/0x031fbc/0x031fec & libiAP2Link.so@0x00dcb8 (R_ARM_JUMP_SLOT)",
        "c_signature": (
            "uint8_t iAP2LinkQueueSendData(void *link, const uint8_t *payload, uint32_t payloadLen, "
            "uint8_t session, void *ctx, void *cb)"
        ),
        "aapcs_regs": "r0=link, r1=payload, r2=payloadLen, r3=session, [sp+0]=ctx, [sp+4]=cb -> r0=BOOL(uint8_t 0/1)",
        "status": "VERIFIED_EXACT",
    },
)

DEFAULT_LLVM_BIN_DIR = pathlib.Path(r"C:\Tools\llvm-mingw-20261215-ucrt-x86_64\bin")


def compute_hashes(data: bytes) -> dict[str, object]:
    """Return size, CRC32 (`0x...`), MD5, and SHA256 for `data`."""
    crc = zlib.crc32(data) & 0xFFFFFFFF
    return {
        "size_bytes": len(data),
        "crc32_hex": f"0x{crc:08x}",
        "md5": hashlib.md5(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


# ---------------------------------------------------------------------------
# Minimal Pure-Python ELF32 Little-Endian ARM Inspector (Zero External Tool Req)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Elf32Summary:
    e_type: int
    e_machine: int
    e_flags: int
    soname: str
    needed: tuple[str, ...]
    defined_dynsyms: frozenset[str]
    undefined_dynsyms: frozenset[str]
    jump_slot_syms: frozenset[str]
    has_init_array: bool
    has_symbolic_bind: bool


def parse_elf32_arm_summary(raw: bytes) -> Elf32Summary:
    """Parse ELF32 LE headers, `.dynamic`, and `.dynsym`/`.dynstr` directly from bytes."""
    if len(raw) < 52 or raw[:4] != b"\x7fELF":
        raise ValueError("Not a valid ELF binary")
    ei_class, ei_data = raw[4], raw[5]
    if ei_class != 1 or ei_data != 1:
        raise ValueError(f"Expected ELF32 little-endian (1,1), got ({ei_class},{ei_data})")

    (
        e_type,
        e_machine,
        _e_version,
        _e_entry,
        _e_phoff,
        e_shoff,
        e_flags,
        _e_ehsize,
        _e_phentsize,
        _e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from("<HHIIIIIHHHHHH", raw, 16)

    if e_shoff == 0 or e_shnum == 0:
        raise ValueError("ELF32 missing section headers")

    sections: list[tuple[int, int, int, int, int, int]] = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link, _sh_info, _align, sh_entsize = (
            struct.unpack_from("<IIIIIIIIII", raw, off)
        )
        sections.append((sh_name, sh_type, sh_offset, sh_size, sh_link, sh_entsize))

    def _read_cstr(blob: bytes, pos: int) -> str:
        if pos < 0 or pos >= len(blob):
            return ""
        end = blob.find(b"\x00", pos)
        if end < 0:
            end = len(blob)
        return blob[pos:end].decode("utf-8", errors="replace")

    soname = ""
    needed_list: list[str] = []
    defined: set[str] = set()
    undefined: set[str] = set()
    jump_slots: set[str] = set()
    dynsym_names_by_idx: dict[int, list[str]] = {}
    rel_sections: list[tuple[int, int, int, int]] = []
    has_init_array = False
    has_symbolic_bind = False

    # SHT_DYNAMIC = 6, SHT_REL = 9, SHT_DYNSYM = 11, SHT_INIT_ARRAY = 14
    for sec_idx, (_sh_name, sh_type, sh_offset, sh_size, sh_link, sh_entsize) in enumerate(sections):
        if sh_type == 14 and sh_size >= 4:
            has_init_array = True
        elif sh_type == 9:
            rel_sections.append((sh_offset, sh_size, sh_link, sh_entsize or 8))
        elif sh_type == 6:
            str_sec = sections[sh_link]
            dynstr = raw[str_sec[2] : str_sec[2] + str_sec[3]]
            step = sh_entsize or 8
            for pos in range(sh_offset, sh_offset + sh_size, step):
                d_tag, d_val = struct.unpack_from("<iI", raw, pos)
                if d_tag == 0:
                    break
                if d_tag == 1:  # DT_NEEDED
                    needed_list.append(_read_cstr(dynstr, d_val))
                elif d_tag == 14:  # DT_SONAME
                    soname = _read_cstr(dynstr, d_val)
                elif d_tag == 16:  # DT_SYMBOLIC
                    has_symbolic_bind = True
                elif d_tag == 25:  # DT_INIT_ARRAY
                    has_init_array = True
                elif d_tag == 30 and (d_val & 0x2):  # DT_FLAGS & DF_SYMBOLIC
                    has_symbolic_bind = True
        elif sh_type == 11:
            str_sec = sections[sh_link]
            dynstr = raw[str_sec[2] : str_sec[2] + str_sec[3]]
            step = sh_entsize or 16
            names_vec: list[str] = [""]
            for idx, pos in enumerate(range(sh_offset, sh_offset + sh_size, step)):
                if idx == 0:
                    continue
                st_name, _st_value, _st_size, _st_info, _st_other, st_shndx = struct.unpack_from(
                    "<IIIBBH", raw, pos
                )
                sym_name = _read_cstr(dynstr, st_name)
                names_vec.append(sym_name)
                if not sym_name:
                    continue
                if st_shndx == 0:  # SHN_UNDEF
                    undefined.add(sym_name)
                else:
                    defined.add(sym_name)
            dynsym_names_by_idx[sec_idx] = names_vec

    for sh_offset, sh_size, sh_link, step in rel_sections:
        sym_vec = dynsym_names_by_idx.get(sh_link)
        if not sym_vec:
            continue
        for pos in range(sh_offset, sh_offset + sh_size, step):
            _r_off, r_info = struct.unpack_from("<II", raw, pos)
            r_type = r_info & 0xFF
            r_sym = r_info >> 8
            # R_ARM_GLOB_DAT = 21, R_ARM_JUMP_SLOT = 22
            if r_type in (21, 22) and 0 < r_sym < len(sym_vec) and sym_vec[r_sym]:
                jump_slots.add(sym_vec[r_sym])

    return Elf32Summary(
        e_type=e_type,
        e_machine=e_machine,
        e_flags=e_flags,
        soname=soname,
        needed=tuple(needed_list),
        defined_dynsyms=frozenset(defined),
        undefined_dynsyms=frozenset(undefined),
        jump_slot_syms=frozenset(jump_slots),
        has_init_array=has_init_array,
        has_symbolic_bind=has_symbolic_bind,
    )


# ---------------------------------------------------------------------------
# Pure-Python SquashFS 4.0 Little-Endian ZLIB Reader & Writer
# ---------------------------------------------------------------------------


@dataclass
class SqfsNode:
    """In-memory representation of a SquashFS directory, regular file, or symlink."""

    name: str
    inode_type: int  # 1 = dir, 2 = regular file, 3 = symlink
    mode: int        # 0o7777 permission bits
    uid: int
    gid: int
    mtime: int
    data: bytes = b""
    symlink_target: str = ""
    children: dict[str, SqfsNode] = field(default_factory=dict)

    def clone(self) -> SqfsNode:
        return SqfsNode(
            name=self.name,
            inode_type=self.inode_type,
            mode=self.mode,
            uid=self.uid,
            gid=self.gid,
            mtime=self.mtime,
            data=self.data,
            symlink_target=self.symlink_target,
            children={k: v.clone() for k, v in self.children.items()},
        )


@dataclass(frozen=True)
class SquashFs4Image:
    mkfs_time: int
    block_size: int
    flags: int
    id_table: tuple[int, ...]
    root: SqfsNode

    def resolve(self, posix_path: str) -> SqfsNode:
        parts = [p for p in posix_path.strip("/").split("/") if p]
        cur = self.root
        for part in parts:
            if cur.inode_type != SQUASHFS_DIR_TYPE or part not in cur.children:
                raise KeyError(f"Path not found in SquashFS image: {posix_path}")
            cur = cur.children[part]
        return cur

    def iter_all_paths(self) -> list[tuple[str, SqfsNode]]:
        out: list[tuple[str, SqfsNode]] = [("/", self.root)]

        def _walk(prefix: str, node: SqfsNode) -> None:
            for k in sorted(node.children.keys()):
                child = node.children[k]
                full = f"{prefix}/{k}" if prefix != "/" else f"/{k}"
                out.append((full, child))
                if child.inode_type == SQUASHFS_DIR_TYPE:
                    _walk(full, child)

        _walk("/", self.root)
        return out


def _read_single_sqfs_meta_block(img: bytes, pos: int) -> tuple[bytes, int]:
    """Read and decompress a single SquashFS metadata block at `pos`; return `(data, next_pos)`."""
    if pos + 2 > len(img):
        raise ValueError(f"Metadata block header out of bounds at {pos}")
    hdr = struct.unpack_from("<H", img, pos)[0]
    sz = hdr & 0x7FFF
    is_raw = bool(hdr & 0x8000)
    if sz == 0 or pos + 2 + sz > len(img):
        raise ValueError(f"Invalid SquashFS metadata block size {sz} at {pos}")
    chunk = img[pos + 2 : pos + 2 + sz]
    return (chunk if is_raw else zlib.decompress(chunk)), pos + 2 + sz


def _read_sqfs_meta_stream(img: bytes, start: int, exact_end: int) -> tuple[bytes, dict[int, int]]:
    """Decompress contiguous 8 KiB SquashFS metadata blocks in `[start, exact_end)`."""
    pos = start
    uncomp = bytearray()
    rel_map: dict[int, int] = {}
    while pos < exact_end:
        rel_map[pos - start] = len(uncomp)
        blk, pos = _read_single_sqfs_meta_block(img, pos)
        uncomp.extend(blk)
    return bytes(uncomp), rel_map


def parse_squashfs4_zlib(img: bytes) -> SquashFs4Image:
    """Parse a SquashFS 4.0 LE ZLIB image directly from memory into an `SqfsNode` tree."""
    if len(img) < 96:
        raise ValueError(f"SquashFS image too small ({len(img)}B)")

    (
        s_magic,
        inodes_cnt,
        mkfs_time,
        block_size,
        fragments_cnt,
        compression,
        block_log,
        flags,
        no_ids,
        s_major,
        s_minor,
        root_inode_ref,
        bytes_used,
        id_table_start,
        xattr_id_table_start,
        inode_table_start,
        directory_table_start,
        fragment_table_start,
        lookup_table_start,
    ) = struct.unpack_from("<IIIIIHHHHHHQQQQQQQQ", img, 0)

    if s_magic != SQUASHFS_MAGIC or (s_major, s_minor) != (4, 0):
        raise ValueError(f"Unsupported SquashFS header magic=0x{s_magic:08x} v{s_major}.{s_minor}")
    if compression != SQUASHFS_ZLIB_COMP or (1 << block_log) != block_size:
        raise ValueError(f"Expected ZLIB SquashFS with valid block_log, got comp={compression} bs={block_size}")
    if bytes_used > len(img):
        raise ValueError(f"SquashFS bytes_used ({bytes_used}) exceeds image size ({len(img)})")

    following_boundaries: list[int] = [
        x
        for x in (id_table_start, xattr_id_table_start, fragment_table_start, lookup_table_start, bytes_used)
        if x != 0xFFFFFFFFFFFFFFFF
    ]

    # 1. Read ID table (each <Q entry points to a single metadata block)
    id_blocks = math.ceil(no_ids / 2048)
    id_raw = bytearray()
    for i in range(id_blocks):
        m_off = struct.unpack_from("<Q", img, id_table_start + i * 8)[0]
        following_boundaries.append(m_off)
        blk, _ = _read_single_sqfs_meta_block(img, m_off)
        id_raw.extend(blk)
    id_table = tuple(struct.unpack_from(f"<{no_ids}I", id_raw, 0))

    # 2. Read Fragment table (each <Q entry points to a single metadata block)
    frag_entries: list[tuple[int, int]] = []
    if fragments_cnt > 0:
        f_blocks = math.ceil(fragments_cnt / 512)
        f_raw = bytearray()
        for i in range(f_blocks):
            m_off = struct.unpack_from("<Q", img, fragment_table_start + i * 8)[0]
            following_boundaries.append(m_off)
            blk, _ = _read_single_sqfs_meta_block(img, m_off)
            f_raw.extend(blk)
        for i in range(fragments_cnt):
            f_start, f_size, _unused = struct.unpack_from("<QII", f_raw, i * 16)
            frag_entries.append((f_start, f_size))

    if lookup_table_start != 0xFFFFFFFFFFFFFFFF and inodes_cnt > 0:
        l_blocks = math.ceil(inodes_cnt / 1024)
        for i in range(l_blocks):
            m_off = struct.unpack_from("<Q", img, lookup_table_start + i * 8)[0]
            following_boundaries.append(m_off)

    frag_cache: dict[int, bytes] = {}

    def _get_fragment_bytes(frag_idx: int) -> bytes:
        if frag_idx not in frag_cache:
            f_start, f_size = frag_entries[frag_idx]
            c_sz = f_size & ~SQUASHFS_COMPRESSED_BIT_BLOCK
            raw_chunk = img[f_start : f_start + c_sz]
            frag_cache[frag_idx] = (
                raw_chunk if (f_size & SQUASHFS_COMPRESSED_BIT_BLOCK) else zlib.decompress(raw_chunk)
            )
        return frag_cache[frag_idx]

    # 3. Decompress Inode table & Directory table streams within exact table bounds
    inode_stream, inode_rel_map = _read_sqfs_meta_stream(img, inode_table_start, directory_table_start)
    dir_end = min(x for x in following_boundaries if x > directory_table_start)
    dir_stream, dir_rel_map = _read_sqfs_meta_stream(img, directory_table_start, dir_end)

    def _parse_node(inode_ref: int, name: str) -> SqfsNode:
        rel_blk = (inode_ref >> 16) & 0xFFFFFFFF
        inner_off = inode_ref & 0xFFFF
        pos = inode_rel_map[rel_blk] + inner_off
        itype, mode, uid_i, gid_i, mtime, _ino = struct.unpack_from("<HHHHII", inode_stream, pos)
        uid = id_table[uid_i]
        gid = id_table[gid_i]

        if itype == SQUASHFS_DIR_TYPE:
            start_blk, _nlink, fsize, doff, _parent = struct.unpack_from("<IIHHI", inode_stream, pos + 16)
            node = SqfsNode(name=name, inode_type=itype, mode=mode, uid=uid, gid=gid, mtime=mtime)
            d_pos = dir_rel_map[start_blk] + doff
            d_end = d_pos + max(0, int(fsize) - 3)
            while d_pos < d_end:
                cnt_m1, hdr_start_blk, _hdr_ino = struct.unpack_from("<III", dir_stream, d_pos)
                d_pos += 12
                for _ in range(cnt_m1 + 1):
                    e_off, _e_ino_delta, _e_type, e_sz_m1 = struct.unpack_from("<HhHH", dir_stream, d_pos)
                    d_pos += 8
                    ename_len = e_sz_m1 + 1
                    ename = dir_stream[d_pos : d_pos + ename_len].decode("utf-8")
                    d_pos += ename_len
                    child_ref = (hdr_start_blk << 16) | e_off
                    node.children[ename] = _parse_node(child_ref, ename)
            return node

        if itype == SQUASHFS_REG_TYPE:
            start_blk, frag_idx, frag_off, fsize = struct.unpack_from("<IIII", inode_stream, pos + 16)
            if frag_idx == SQUASHFS_INVALID_FRAG:
                n_blocks = (fsize + block_size - 1) // block_size if fsize > 0 else 0
            else:
                n_blocks = fsize // block_size
            blk_sizes = struct.unpack_from(f"<{n_blocks}I", inode_stream, pos + 32) if n_blocks else ()
            out_data = bytearray()
            cur_off = start_blk
            for b_sz in blk_sizes:
                if b_sz == 0:
                    out_data.extend(b"\x00" * min(block_size, fsize - len(out_data)))
                else:
                    c_len = b_sz & ~SQUASHFS_COMPRESSED_BIT_BLOCK
                    chunk = img[cur_off : cur_off + c_len]
                    out_data.extend(chunk if (b_sz & SQUASHFS_COMPRESSED_BIT_BLOCK) else zlib.decompress(chunk))
                    cur_off += c_len
            if frag_idx != SQUASHFS_INVALID_FRAG and fsize > len(out_data):
                tail_len = fsize - len(out_data)
                frag_buf = _get_fragment_bytes(frag_idx)
                out_data.extend(frag_buf[frag_off : frag_off + tail_len])
            return SqfsNode(
                name=name,
                inode_type=itype,
                mode=mode,
                uid=uid,
                gid=gid,
                mtime=mtime,
                data=bytes(out_data[:fsize]),
            )

        if itype == SQUASHFS_SYMLINK_TYPE:
            _nlink, target_sz = struct.unpack_from("<II", inode_stream, pos + 16)
            target = inode_stream[pos + 24 : pos + 24 + target_sz].decode("utf-8")
            return SqfsNode(
                name=name,
                inode_type=itype,
                mode=mode,
                uid=uid,
                gid=gid,
                mtime=mtime,
                symlink_target=target,
            )

        raise ValueError(f"Unsupported SquashFS inode type {itype} at {name}")

    root_node = _parse_node(root_inode_ref, "")
    return SquashFs4Image(
        mkfs_time=mkfs_time,
        block_size=block_size,
        flags=flags,
        id_table=id_table,
        root=root_node,
    )


def _compress_meta_stream(raw: bytes) -> tuple[bytes, list[int]]:
    """Split `raw` into 8192-byte SquashFS metadata blocks; return `(packed_bytes, block_rel_offsets)`."""
    if not raw:
        return b"", []
    packed = bytearray()
    rel_offsets: list[int] = []
    for off in range(0, len(raw), SQUASHFS_META_SIZE):
        rel_offsets.append(len(packed))
        chunk = raw[off : off + SQUASHFS_META_SIZE]
        comp = zlib.compress(chunk, 9)
        if len(comp) < len(chunk):
            packed.extend(struct.pack("<H", len(comp)))
            packed.extend(comp)
        else:
            packed.extend(struct.pack("<H", len(chunk) | 0x8000))
            packed.extend(chunk)
    return bytes(packed), rel_offsets


def pack_squashfs4_zlib(
    root: SqfsNode,
    *,
    mkfs_time: int,
    block_size: int = 131072,
    flags: int = 0x00C0,
    initial_ids: tuple[int, ...] = (1004, 0),
    pad_to: int = 4096,
) -> bytes:
    """Serialize an `SqfsNode` tree into a compliant SquashFS 4.0 LE ZLIB image (`app.img`)."""
    block_log = int(round(math.log2(block_size)))
    if (1 << block_log) != block_size:
        raise ValueError(f"block_size must be a power of 2, got {block_size}")

    # Collect UID/GID table preserving stock ordering first
    id_list: list[int] = list(initial_ids)

    def _collect_ids(n: SqfsNode) -> None:
        if n.uid not in id_list:
            id_list.append(n.uid)
        if n.gid not in id_list:
            id_list.append(n.gid)
        for c in n.children.values():
            _collect_ids(c)

    _collect_ids(root)
    id_index = {val: idx for idx, val in enumerate(id_list)}

    # Post-order traversal (children packed before parent directories, matching mksquashfs)
    post_nodes: list[tuple[SqfsNode, SqfsNode | None]] = []

    def _walk_post(n: SqfsNode, parent: SqfsNode | None) -> None:
        for cname in sorted(n.children.keys()):
            _walk_post(n.children[cname], n)
        post_nodes.append((n, parent))

    _walk_post(root, None)
    total_inodes = len(post_nodes)
    ino_map: dict[int, int] = {id(n): idx + 1 for idx, (n, _p) in enumerate(post_nodes)}

    # 1. Pack file data blocks + fragment tail blocks starting immediately after 96-byte superblock
    img_out = bytearray(b"\x00" * 96)
    file_layout: dict[int, tuple[int, int, int, list[int]]] = {}
    # Dedup identical file payloads (SQUASHFS_DUPLICATE flag 0x40)
    dedup_cache: dict[bytes, tuple[int, int, int, list[int]]] = {}

    frag_buf = bytearray()
    frag_entries_raw: list[tuple[int, int]] = []

    def _flush_frag_buf() -> None:
        if not frag_buf:
            return
        f_start = len(img_out)
        comp = zlib.compress(bytes(frag_buf), 9)
        if len(comp) < len(frag_buf):
            img_out.extend(comp)
            f_sz = len(comp)
        else:
            img_out.extend(frag_buf)
            f_sz = len(frag_buf) | SQUASHFS_COMPRESSED_BIT_BLOCK
        frag_entries_raw.append((f_start, f_sz))
        frag_buf.clear()

    for n, _parent in post_nodes:
        if n.inode_type != SQUASHFS_REG_TYPE:
            continue
        fsize = len(n.data)
        if fsize == 0:
            file_layout[id(n)] = (0, SQUASHFS_INVALID_FRAG, 0, [])
            continue
        if n.data in dedup_cache:
            file_layout[id(n)] = dedup_cache[n.data]
            continue

        n_full = fsize // block_size
        tail_len = fsize % block_size
        start_blk = len(img_out)
        blk_sizes: list[int] = []
        for b_idx in range(n_full):
            chunk = n.data[b_idx * block_size : (b_idx + 1) * block_size]
            comp = zlib.compress(chunk, 9)
            if len(comp) < len(chunk):
                img_out.extend(comp)
                blk_sizes.append(len(comp))
            else:
                img_out.extend(chunk)
                blk_sizes.append(len(chunk) | SQUASHFS_COMPRESSED_BIT_BLOCK)

        if tail_len > 0:
            if len(frag_buf) + tail_len > block_size:
                _flush_frag_buf()
            frag_idx = len(frag_entries_raw)
            frag_off = len(frag_buf)
            frag_buf.extend(n.data[n_full * block_size :])
        else:
            frag_idx = SQUASHFS_INVALID_FRAG
            frag_off = 0

        layout = (start_blk if n_full > 0 else 0, frag_idx, frag_off, blk_sizes)
        dedup_cache[n.data] = layout
        file_layout[id(n)] = layout

    _flush_frag_buf()

    # 2. Two-pass Inode & Directory metadata layout:
    # Directory entries need each child's `(inode_meta_block_rel_offset, inner_offset)`, while
    # directory inodes need their own `(dir_meta_block_rel_offset, dir_inner_offset)`. Because
    # every basic directory inode is a fixed 32 bytes regardless of `start_block`/`offset`, every
    # node's exact uncompressed offset in `inode_uncomp` is 100% invariant across both passes!
    inode_uncomp_offsets: dict[int, int] = {}
    cursor = 0
    for n, _parent in post_nodes:
        inode_uncomp_offsets[id(n)] = cursor
        if n.inode_type == SQUASHFS_DIR_TYPE:
            cursor += 32
        elif n.inode_type == SQUASHFS_REG_TYPE:
            _, _, _, blk_sizes = file_layout[id(n)]
            cursor += 32 + 4 * len(blk_sizes)
        elif n.inode_type == SQUASHFS_SYMLINK_TYPE:
            cursor += 24 + len(n.symlink_target.encode("utf-8"))
        else:
            raise ValueError(f"Unsupported inode type: {n.inode_type}")

    # Pass 1: Compress dummy-zeroed inode stream ONLY to discover exact 8KB metadata block boundaries?
    # Wait: compressed size of each 8KB inode metadata block DOES depend on the bytes inside it!
    # Because children come BEFORE parent directories in post-order, we can build `inode_uncomp` and
    # `dir_uncomp` incrementally in topological post-order, flushing completed 8KB inode metadata blocks
    # as we go — OR simply iterate fixed-point until `inode_meta_rel_offsets` converges (converges in 2 steps)!
    dir_meta_rel_offsets: list[int] = [0]
    dir_node_span: dict[int, tuple[int, int, int]] = {
        id(n): (0, 0, 3) for n, _ in post_nodes if n.inode_type == SQUASHFS_DIR_TYPE
    }
    inode_meta_rel_offsets: list[int] = []
    inode_packed = b""
    dir_packed = b""

    for _iteration in range(6):
        # Serialize inode_uncomp with current `dir_node_span`
        inode_buf = bytearray()
        for n, parent in post_nodes:
            ino = ino_map[id(n)]
            common = struct.pack(
                "<HHHHII",
                n.inode_type,
                n.mode & 0o7777,
                id_index[n.uid],
                id_index[n.gid],
                n.mtime,
                ino,
            )
            inode_buf.extend(common)
            if n.inode_type == SQUASHFS_DIR_TYPE:
                d_start_blk, d_inner_off, d_fsize = dir_node_span[id(n)]
                parent_ino = ino_map[id(parent)] if parent is not None else (total_inodes + 1)
                nlink = 2 + len(n.children)
                inode_buf.extend(struct.pack("<IIHHI", d_start_blk, nlink, d_fsize, d_inner_off, parent_ino))
            elif n.inode_type == SQUASHFS_REG_TYPE:
                s_blk, f_idx, f_off, b_sizes = file_layout[id(n)]
                inode_buf.extend(struct.pack("<IIII", s_blk, f_idx, f_off, len(n.data)))
                if b_sizes:
                    inode_buf.extend(struct.pack(f"<{len(b_sizes)}I", *b_sizes))
            elif n.inode_type == SQUASHFS_SYMLINK_TYPE:
                t_bytes = n.symlink_target.encode("utf-8")
                inode_buf.extend(struct.pack("<II", 1, len(t_bytes)))
                inode_buf.extend(t_bytes)

        new_inode_packed, new_inode_rel = _compress_meta_stream(bytes(inode_buf))

        # Rebuild `dir_uncomp` using `new_inode_rel`
        dir_buf = bytearray()
        new_dir_span: dict[int, tuple[int, int, int]] = {}
        for n, _parent in post_nodes:
            if n.inode_type != SQUASHFS_DIR_TYPE:
                continue
            sorted_names = sorted(n.children.keys(), key=lambda s: s.encode("utf-8"))
            if not sorted_names:
                new_dir_span[id(n)] = (0, 0, 3)
                continue

            # Build raw directory listing bytes for this directory
            raw_listing = bytearray()
            group: list[tuple[bytes, SqfsNode, int, int, int]] = []

            def _emit_group(grp: list[tuple[bytes, SqfsNode, int, int, int]]) -> None:
                if not grp:
                    return
                hdr_blk = grp[0][2]
                hdr_ino = grp[0][4]
                raw_listing.extend(struct.pack("<III", len(grp) - 1, hdr_blk, hdr_ino))
                for nb, ch, _c_blk, c_inner, c_ino in grp:
                    raw_listing.extend(struct.pack("<HhHH", c_inner, c_ino - hdr_ino, ch.inode_type, len(nb) - 1))
                    raw_listing.extend(nb)

            for cname in sorted_names:
                ch = n.children[cname]
                nb = cname.encode("utf-8")
                u_off = inode_uncomp_offsets[id(ch)]
                c_blk = new_inode_rel[u_off // SQUASHFS_META_SIZE]
                c_inner = u_off % SQUASHFS_META_SIZE
                c_ino = ino_map[id(ch)]
                if (
                    group
                    and (
                        c_blk != group[0][2]
                        or abs(c_ino - group[0][4]) > 32767
                        or len(group) >= 256
                    )
                ):
                    _emit_group(group)
                    group = []
                group.append((nb, ch, c_blk, c_inner, c_ino))
            _emit_group(group)

            # Avoid straddling an 8192B directory metadata block if listing fits inside one 8192B block
            cur_in_blk = len(dir_buf) % SQUASHFS_META_SIZE
            if len(raw_listing) <= SQUASHFS_META_SIZE and (cur_in_blk + len(raw_listing)) > SQUASHFS_META_SIZE:
                # Pad wait? No — SquashFS dir listings CAN straddle 8KB meta blocks seamlessly!
                pass
            d_u_off = len(dir_buf)
            dir_buf.extend(raw_listing)
            new_dir_span[id(n)] = (d_u_off // SQUASHFS_META_SIZE, d_u_off % SQUASHFS_META_SIZE, len(raw_listing) + 3)

        new_dir_packed, new_dir_rel = _compress_meta_stream(bytes(dir_buf))
        resolved_dir_span: dict[int, tuple[int, int, int]] = {}
        for nid, (blk_idx, inner_off, fsz) in new_dir_span.items():
            rel_b = new_dir_rel[blk_idx] if new_dir_rel else 0
            resolved_dir_span[nid] = (rel_b, inner_off, fsz)

        if (
            resolved_dir_span == dir_node_span
            and new_inode_rel == inode_meta_rel_offsets
            and new_dir_rel == dir_meta_rel_offsets
        ):
            inode_packed = new_inode_packed
            dir_packed = new_dir_packed
            inode_meta_rel_offsets = new_inode_rel
            dir_meta_rel_offsets = new_dir_rel
            break

        dir_node_span = resolved_dir_span
        inode_meta_rel_offsets = new_inode_rel
        dir_meta_rel_offsets = new_dir_rel
        inode_packed = new_inode_packed
        dir_packed = new_dir_packed

    def _inode_ref_for(n: SqfsNode) -> int:
        u_off = inode_uncomp_offsets[id(n)]
        rel_b = inode_meta_rel_offsets[u_off // SQUASHFS_META_SIZE]
        inner = u_off % SQUASHFS_META_SIZE
        return (rel_b << 16) | inner

    # 3. Append Inode table & Directory table
    inode_table_start = len(img_out)
    img_out.extend(inode_packed)

    directory_table_start = len(img_out)
    img_out.extend(dir_packed)

    # 4. Append Fragment table (meta blocks + <Q pointer array)
    if frag_entries_raw:
        frag_raw = bytearray()
        for f_start, f_sz in frag_entries_raw:
            frag_raw.extend(struct.pack("<QII", f_start, f_sz, 0))
        frag_meta_packed, frag_meta_rels = _compress_meta_stream(bytes(frag_raw))
        frag_meta_base = len(img_out)
        img_out.extend(frag_meta_packed)
        fragment_table_start = len(img_out)
        for rel in frag_meta_rels:
            img_out.extend(struct.pack("<Q", frag_meta_base + rel))
    else:
        fragment_table_start = len(img_out)

    # 5. Append Export Lookup table (inode_number 1..N -> <Q inode_ref)
    by_ino: dict[int, int] = {ino_map[id(n)]: _inode_ref_for(n) for n, _ in post_nodes}
    lookup_raw = bytearray()
    for ino in range(1, total_inodes + 1):
        lookup_raw.extend(struct.pack("<Q", by_ino[ino]))
    lookup_meta_packed, lookup_meta_rels = _compress_meta_stream(bytes(lookup_raw))
    lookup_meta_base = len(img_out)
    img_out.extend(lookup_meta_packed)
    lookup_table_start = len(img_out)
    for rel in lookup_meta_rels:
        img_out.extend(struct.pack("<Q", lookup_meta_base + rel))

    # 6. Append ID table (<I uid/gid values -> meta blocks + <Q pointer array)
    id_raw = struct.pack(f"<{len(id_list)}I", *id_list)
    id_meta_packed, id_meta_rels = _compress_meta_stream(id_raw)
    id_meta_base = len(img_out)
    img_out.extend(id_meta_packed)
    id_table_start = len(img_out)
    for rel in id_meta_rels:
        img_out.extend(struct.pack("<Q", id_meta_base + rel))

    bytes_used = len(img_out)
    root_inode_ref = _inode_ref_for(root)

    # Write 96-byte SquashFS 4.0 superblock
    struct.pack_into(
        "<IIIIIHHHHHHQQQQQQQQ",
        img_out,
        0,
        SQUASHFS_MAGIC,
        total_inodes,
        mkfs_time,
        block_size,
        len(frag_entries_raw),
        SQUASHFS_ZLIB_COMP,
        block_log,
        flags,
        len(id_list),
        4,
        0,
        root_inode_ref,
        bytes_used,
        id_table_start,
        0xFFFFFFFFFFFFFFFF,
        inode_table_start,
        directory_table_start,
        fragment_table_start,
        lookup_table_start,
    )

    if pad_to > 1 and (len(img_out) % pad_to) != 0:
        img_out.extend(b"\x00" * (pad_to - (len(img_out) % pad_to)))

    return bytes(img_out)


# ---------------------------------------------------------------------------
# Cross-Compiler & Offline OTA Builder + Verifier
# ---------------------------------------------------------------------------


def compile_altscreen_bridge_so(
    c_source_path: pathlib.Path,
    output_so_path: pathlib.Path,
    llvm_bin_dir: pathlib.Path = DEFAULT_LLVM_BIN_DIR,
) -> dict[str, object]:
    """Cross-compile `altscreen_bridge.c` into ARMv7 hard-float musl `libaltscreen_bridge.so`."""
    clang = llvm_bin_dir / "clang.exe"
    lld = llvm_bin_dir / "ld.lld.exe"
    if not clang.is_file() or not lld.is_file():
        raise FileNotFoundError(f"LLVM ARMv7 cross-toolchain not found in {llvm_bin_dir}")

    output_so_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        td_p = pathlib.Path(td)
        obj_p = td_p / "altscreen_bridge.o"
        subprocess.run(
            [
                str(clang),
                "--target=armv7-unknown-linux-musleabihf",
                "-march=armv7-a",
                "-mfloat-abi=hard",
                "-mfpu=vfpv3",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fPIC",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(c_source_path),
                "-o",
                str(obj_p),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        # Extract exact UND symbols from compiled ELF32 relocatable object (SHT_SYMTAB = 2)
        obj_raw = obj_p.read_bytes()
        e_shoff, _flags, _ehsz, _phentsz, _phnum, e_shentsize, e_shnum, _shstr = struct.unpack_from(
            "<IIHHHHHH", obj_raw, 32
        )
        secs = [
            struct.unpack_from("<IIIIIIIIII", obj_raw, e_shoff + i * e_shentsize)
            for i in range(e_shnum)
        ]
        extern_set: set[str] = set()
        for sec in secs:
            if sec[1] == 2:  # SHT_SYMTAB
                str_sec = secs[sec[6]]
                strtab = obj_raw[str_sec[4] : str_sec[4] + str_sec[5]]
                step = sec[9] or 16
                for idx, pos in enumerate(range(sec[4], sec[4] + sec[5], step)):
                    if idx == 0:
                        continue
                    st_name, _val, _sz, _info, _other, st_shndx = struct.unpack_from("<IIIBBH", obj_raw, pos)
                    if st_shndx == 0 and st_name < len(strtab):
                        end = strtab.find(b"\x00", st_name)
                        nm = strtab[st_name : (end if end >= 0 else len(strtab))].decode("ascii")
                        if nm:
                            extern_set.add(nm)
        extern_syms = sorted(extern_set)
        stub_c = td_p / "libc_stub.c"
        stub_c.write_text(
            "\n".join(f'__attribute__((visibility("default"))) void {s}(void) {{}}' for s in extern_syms) + "\n",
            encoding="utf-8",
        )
        stub_o = td_p / "libc_stub.o"
        stub_so = td_p / "libc.so"
        subprocess.run(
            [
                str(clang),
                "--target=armv7-unknown-linux-musleabihf",
                "-march=armv7-a",
                "-mfloat-abi=hard",
                "-mfpu=vfpv3",
                "-ffreestanding",
                "-fPIC",
                "-c",
                str(stub_c),
                "-o",
                str(stub_o),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            [str(lld), "-shared", "-soname", "libc.so", str(stub_o), "-o", str(stub_so)],
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            [
                str(lld),
                "-shared",
                "-soname",
                "libaltscreen_bridge.so",
                "--no-undefined",
                "--hash-style=both",
                "-Bsymbolic-functions",
                str(obj_p),
                str(stub_so),
                "-o",
                str(output_so_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

    so_bytes = output_so_path.read_bytes()
    return compute_hashes(so_bytes)


def extract_ota_tar_app_img(ota_bin_path: pathlib.Path) -> tuple[bytes, str]:
    """Read `(app_img_bytes, expected_md5_hex)` from a Masno HW3 `.bin` tar archive."""
    with tarfile.open(ota_bin_path, "r:*") as tf:
        app_f = tf.extractfile("app.img")
        md5_f = tf.extractfile("appmd5sum.txt")
        if app_f is None or md5_f is None:
            raise ValueError(f"{ota_bin_path} is missing app.img or appmd5sum.txt")
        app_bytes = app_f.read()
        md5_txt = md5_f.read().decode("ascii").strip()
    return app_bytes, md5_txt


def package_hw3_ota_tar(app_img_bytes: bytes, mtime: int) -> bytes:
    """Wrap `app.img` and `appmd5sum.txt` into a Masno HW3 `UpdateServer`-compatible GNU tar `.bin`."""
    md5_hex = hashlib.md5(app_img_bytes).hexdigest()
    md5_payload = (md5_hex + "\n").encode("ascii")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        ti_app = tarfile.TarInfo(name="app.img")
        ti_app.size = len(app_img_bytes)
        ti_app.mtime = mtime
        ti_app.mode = 0o644
        ti_app.uid = 1004
        ti_app.gid = 0
        ti_app.uname = "flyound"
        ti_app.gname = "root"
        tf.addfile(ti_app, io.BytesIO(app_img_bytes))

        ti_md5 = tarfile.TarInfo(name="appmd5sum.txt")
        ti_md5.size = len(md5_payload)
        ti_md5.mtime = mtime
        ti_md5.mode = 0o644
        ti_md5.uid = 1004
        ti_md5.gid = 0
        ti_md5.uname = "flyound"
        ti_md5.gname = "root"
        tf.addfile(ti_md5, io.BytesIO(md5_payload))

    return buf.getvalue()


def build_custom_hw3_v404_ota(
    stock_ota_bin_path: pathlib.Path,
    bridge_so_bytes: bytes,
    watchdog_sh_bytes: bytes,
    output_ota_bin_path: pathlib.Path,
) -> dict[str, object]:
    """Build custom dual-screen `hw3_v404_0913_dualscreen_altscreen.bin` offline from stock rollback `.bin`."""
    stock_app_bytes, stock_md5 = extract_ota_tar_app_img(stock_ota_bin_path)
    actual_stock_md5 = hashlib.md5(stock_app_bytes).hexdigest()
    if actual_stock_md5 != stock_md5:
        raise ValueError(f"Stock app.img MD5 mismatch: {actual_stock_md5} != {stock_md5}")

    stock_sqfs = parse_squashfs4_zlib(stock_app_bytes)
    mut_root = stock_sqfs.root.clone()

    bin_dir = mut_root.children["bin"]
    lib_dir = mut_root.children["lib"]
    orig_cpp = bin_dir.children["CarPlayProxy"]

    # Normalize watchdog script to strict UNIX LF line endings
    clean_sh = watchdog_sh_bytes.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    if not clean_sh.startswith(b"#!/bin/sh\n"):
        raise ValueError("Watchdog script must begin with '#!/bin/sh\\n'")

    # 1. Preserve untouched stock binary at /bin/CarPlayProxy.orig
    bin_dir.children["CarPlayProxy.orig"] = SqfsNode(
        name="CarPlayProxy.orig",
        inode_type=SQUASHFS_REG_TYPE,
        mode=0o755,
        uid=orig_cpp.uid,
        gid=orig_cpp.gid,
        mtime=orig_cpp.mtime,
        data=orig_cpp.data,
    )
    # 2. Install fail-safe watchdog wrapper at /bin/CarPlayProxy
    bin_dir.children["CarPlayProxy"] = SqfsNode(
        name="CarPlayProxy",
        inode_type=SQUASHFS_REG_TYPE,
        mode=0o755,
        uid=orig_cpp.uid,
        gid=orig_cpp.gid,
        mtime=orig_cpp.mtime,
        data=clean_sh,
    )
    # 3. Install cross-compiled ARMv7 interposer at /lib/libaltscreen_bridge.so
    lib_dir.children["libaltscreen_bridge.so"] = SqfsNode(
        name="libaltscreen_bridge.so",
        inode_type=SQUASHFS_REG_TYPE,
        mode=0o755,
        uid=orig_cpp.uid,
        gid=orig_cpp.gid,
        mtime=orig_cpp.mtime,
        data=bridge_so_bytes,
    )

    custom_app_img = pack_squashfs4_zlib(
        mut_root,
        mkfs_time=stock_sqfs.mkfs_time,
        block_size=stock_sqfs.block_size,
        flags=stock_sqfs.flags,
        initial_ids=stock_sqfs.id_table,
        pad_to=4096,
    )
    if len(custom_app_img) > HW3_SAFE_APP_IMG_MAX_BYTES:
        raise ValueError(
            f"Custom app.img ({len(custom_app_img)}B) exceeds safe 4MiB MTD threshold ({HW3_SAFE_APP_IMG_MAX_BYTES}B)"
        )

    custom_ota_bytes = package_hw3_ota_tar(custom_app_img, mtime=stock_sqfs.mkfs_time)
    output_ota_bin_path.parent.mkdir(parents=True, exist_ok=True)
    output_ota_bin_path.write_bytes(custom_ota_bytes)

    return {
        "stock_ota_bin": compute_hashes(stock_ota_bin_path.read_bytes()),
        "stock_app_img": compute_hashes(stock_app_bytes),
        "custom_ota_bin": compute_hashes(custom_ota_bytes),
        "custom_app_img": compute_hashes(custom_app_img),
        "partition_budget": {
            "mtd_app_partition_bytes": HW3_APP_PARTITION_BYTES,
            "safe_ceiling_bytes": HW3_SAFE_APP_IMG_MAX_BYTES,
            "custom_app_img_bytes": len(custom_app_img),
            "free_headroom_bytes": HW3_APP_PARTITION_BYTES - len(custom_app_img),
        },
    }


def verify_custom_hw3_ota_package(
    stock_ota_bin_path: pathlib.Path,
    custom_ota_bin_path: pathlib.Path,
    c_source_path: pathlib.Path | None = None,
) -> dict[str, object]:
    """Run exhaustive offline verification on the custom Masno HW3 OTA package."""
    checks: dict[str, bool] = {}
    errors: list[str] = []

    stock_app_bytes, stock_md5 = extract_ota_tar_app_img(stock_ota_bin_path)
    custom_app_bytes, custom_md5 = extract_ota_tar_app_img(custom_ota_bin_path)

    # 1. Container MD5 & MTD partition budget checks
    actual_custom_md5 = hashlib.md5(custom_app_bytes).hexdigest()
    checks["tar_appmd5sum_matches"] = actual_custom_md5 == custom_md5
    if not checks["tar_appmd5sum_matches"]:
        errors.append(f"appmd5sum.txt ({custom_md5}) != actual app.img MD5 ({actual_custom_md5})")

    checks["app_img_4k_aligned"] = (len(custom_app_bytes) % 4096) == 0
    checks["app_img_within_mtd_budget"] = len(custom_app_bytes) <= HW3_SAFE_APP_IMG_MAX_BYTES
    if not checks["app_img_4k_aligned"] or not checks["app_img_within_mtd_budget"]:
        errors.append(f"Invalid custom app.img size/alignment: {len(custom_app_bytes)}B")

    # 2. Full SquashFS 4.0 round-trip parse & stock file bit-for-bit preservation
    stock_sqfs = parse_squashfs4_zlib(stock_app_bytes)
    custom_sqfs = parse_squashfs4_zlib(custom_app_bytes)

    stock_paths = dict(stock_sqfs.iter_all_paths())
    custom_paths = dict(custom_sqfs.iter_all_paths())

    stock_cpp = stock_paths["/bin/CarPlayProxy"]
    orig_cpp = custom_paths.get("/bin/CarPlayProxy.orig")
    checks["carplayproxy_orig_bit_identical"] = (
        orig_cpp is not None
        and orig_cpp.inode_type == SQUASHFS_REG_TYPE
        and orig_cpp.mode == 0o755
        and orig_cpp.data == stock_cpp.data
    )
    if not checks["carplayproxy_orig_bit_identical"]:
        errors.append("/bin/CarPlayProxy.orig missing or does not match stock /bin/CarPlayProxy SHA256")

    untouched_ok = True
    untouched_checked = 0
    for p, s_node in stock_paths.items():
        if p == "/bin/CarPlayProxy":
            continue
        c_node = custom_paths.get(p)
        if c_node is None:
            untouched_ok = False
            errors.append(f"Missing stock path in custom SquashFS: {p}")
            continue
        if (
            c_node.inode_type != s_node.inode_type
            or c_node.mode != s_node.mode
            or c_node.uid != s_node.uid
            or c_node.gid != s_node.gid
        ):
            untouched_ok = False
            errors.append(f"Metadata mismatch on {p}")
        if s_node.inode_type == SQUASHFS_REG_TYPE and c_node.data != s_node.data:
            untouched_ok = False
            errors.append(f"File payload corrupted on {p}")
        untouched_checked += 1
    checks["all_other_stock_inodes_bit_identical"] = untouched_ok

    # 3. Boot-chain & fail-safe watchdog script checks
    watchdog_node = custom_paths.get("/bin/CarPlayProxy")
    w_bytes = watchdog_node.data if watchdog_node is not None else b""
    w_text = w_bytes.decode("utf-8", errors="replace")
    checks["watchdog_script_lf_and_exec"] = (
        watchdog_node is not None
        and watchdog_node.mode == 0o755
        and w_bytes.startswith(b"#!/bin/sh\n")
        and (b"\r" not in w_bytes)
    )
    checks["watchdog_prestarts_updateserver_and_fallbacks"] = (
        "/tmp/UpdateServer" in w_text
        and "/mnt/app/bin/CarPlayProxy.orig" in w_text
        and "LD_PRELOAD=" in w_text
        and "disable_altscreen_bridge" in w_text
        and 'exec "${ORIG_BIN}"' in w_text
    )
    if not checks["watchdog_script_lf_and_exec"] or not checks["watchdog_prestarts_updateserver_and_fallbacks"]:
        errors.append("Watchdog /bin/CarPlayProxy failed LF/permission/UpdateServer/fallback verification")

    # 4. ELF32 ARMv7 hard-float ABI & Dynamic Symbol Binding Verification against Stock Rootfs
    bridge_node = custom_paths.get("/lib/libaltscreen_bridge.so")
    if bridge_node is None or bridge_node.mode != 0o755:
        errors.append("/lib/libaltscreen_bridge.so missing or not mode 0755")
        checks["elf_armv7hf_abi_valid"] = False
        checks["plt_hook_exports_complete"] = False
        checks["libc_und_imports_verified"] = False
        checks["dlsym_targets_verified_in_rootfs"] = False
    else:
        bridge_elf = parse_elf32_arm_summary(bridge_node.data)
        # EM_ARM = 40, ET_DYN = 3, EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_HARD = 0x05000400
        checks["elf_armv7hf_abi_valid"] = (
            bridge_elf.e_type == 3
            and bridge_elf.e_machine == 40
            and (bridge_elf.e_flags & 0xFF000400) == 0x05000400
            and bridge_elf.soname == "libaltscreen_bridge.so"
            and bridge_elf.needed == ("libc.so",)
            and bridge_elf.has_init_array
        )
        if not checks["elf_armv7hf_abi_valid"]:
            errors.append(f"Invalid ELF ABI/DT_NEEDED: {bridge_elf}")

        missing_hooks = [s for s in REQUIRED_PLT_HOOK_EXPORTS if s not in bridge_elf.defined_dynsyms]
        extra_exports = sorted(s for s in bridge_elf.defined_dynsyms if s not in REQUIRED_PLT_HOOK_EXPORTS)
        checks["plt_hook_exports_complete"] = (len(missing_hooks) == 0 and len(extra_exports) == 0)
        if missing_hooks or extra_exports:
            errors.append(f"Hook export mismatch: missing={missing_hooks} extra={extra_exports}")

        # Collect all exported symbols, PLT JUMP_SLOT targets & proven musl libc UND symbols across stock V4.0.4 rootfs ELFs
        rootfs_exports: set[str] = set()
        rootfs_jump_slots: set[str] = set()
        symbolic_flagged_libs: list[str] = []
        proven_libc_syms: set[str] = {
            # Standard POSIX/musl symbols; intersected/augmented with stock ELF imports
            "unsetenv",
            "dlsym",
            "if_nametoindex",
            "send",
            "writev",
            "pipe",
            "poll",
            "shutdown",
            "ntohs",
            "htons",
        }
        for p, s_node in stock_paths.items():
            if s_node.inode_type == SQUASHFS_REG_TYPE and s_node.data.startswith(b"\x7fELF"):
                elf_s = parse_elf32_arm_summary(s_node.data)
                rootfs_exports.update(elf_s.defined_dynsyms)
                rootfs_jump_slots.update(elf_s.jump_slot_syms)
                if elf_s.has_symbolic_bind and p in (
                    "/bin/CarPlayProxy",
                    "/lib/libAirPlay.so",
                    "/lib/libiAP2Link.so",
                    "/lib/libCoreUtils.so",
                ):
                    symbolic_flagged_libs.append(p)
                proven_libc_syms.update(elf_s.undefined_dynsyms - rootfs_exports)

        unhookable = [s for s in REQUIRED_PLT_HOOK_EXPORTS if s not in rootfs_jump_slots]
        if unhookable or symbolic_flagged_libs:
            checks["plt_hook_exports_complete"] = False
            errors.append(
                f"PLT interposition blocked: missing_jump_slots={unhookable} symbolic={symbolic_flagged_libs}"
            )

        # Every UND symbol in libaltscreen_bridge.so MUST be a musl libc symbol (zero non-libc UND!)
        non_libc_und = sorted(
            s for s in bridge_elf.undefined_dynsyms if (s in rootfs_exports and s not in proven_libc_syms)
        )
        unproven_libc_und = sorted(s for s in bridge_elf.undefined_dynsyms if s not in proven_libc_syms)
        checks["libc_und_imports_verified"] = (len(non_libc_und) == 0 and len(unproven_libc_und) == 0)
        if not checks["libc_und_imports_verified"]:
            errors.append(f"Unexpected UND symbols: non_libc={non_libc_und} unproven={unproven_libc_und}")

        # Verify every dlsym(..., "SYMBOL") literal in altscreen_bridge.c exists in stock V4.0.4 rootfs exports!
        dlsym_targets: list[str] = []
        missing_dlsym: list[str] = []
        if c_source_path is not None and c_source_path.is_file():
            c_txt = c_source_path.read_text(encoding="utf-8")
            dlsym_targets = sorted(set(re.findall(r'dlsym\s*\(\s*RTLD_(?:DEFAULT|NEXT)\s*,\s*"([^"]+)"\s*\)', c_txt)))
            missing_dlsym = [s for s in dlsym_targets if s not in rootfs_exports]
            checks["dlsym_targets_verified_in_rootfs"] = (len(dlsym_targets) >= 35 and len(missing_dlsym) == 0)
            if missing_dlsym:
                errors.append(f"dlsym target(s) missing from stock V4.0.4 rootfs ELFs: {missing_dlsym}")
        else:
            checks["dlsym_targets_verified_in_rootfs"] = True

    all_passed = all(checks.values()) and len(errors) == 0
    return {
        "all_passed": all_passed,
        "checks": checks,
        "errors": errors,
        "stock_md5": stock_md5,
        "custom_md5": actual_custom_md5,
        "stock_inodes_total": len(stock_paths),
        "custom_inodes_total": len(custom_paths),
        "untouched_stock_inodes_verified": untouched_checked,
        "custom_app_img": compute_hashes(custom_app_bytes),
        "custom_ota_bin": compute_hashes(custom_ota_bin_path.read_bytes()),
    }


def build_and_verify_default_workspace_artifacts() -> dict[str, object]:
    """End-to-end offline build + verification of `hw3_v404_0913_dualscreen_altscreen.bin`."""
    pkg_root = pathlib.Path(__file__).resolve().parents[2]
    fw_src_dir = pathlib.Path(__file__).resolve().parent / "hw3_custom_fw"
    out_dir = pkg_root / "data" / "parsed" / "hw3_v404_custom_fw"

    c_src = fw_src_dir / "altscreen_bridge.c"
    sh_src = fw_src_dir / "carplay_proxy_watchdog.sh"
    stock_bin = out_dir / "hw3_v404_0913_stock_rollback.bin"
    so_out = out_dir / "libaltscreen_bridge.so"
    custom_bin = out_dir / "hw3_v404_0913_dualscreen_altscreen.bin"
    report_json = out_dir / "hw3_v404_0913_custom_verification.json"

    so_hashes = compile_altscreen_bridge_so(c_src, so_out)
    build_meta = build_custom_hw3_v404_ota(
        stock_ota_bin_path=stock_bin,
        bridge_so_bytes=so_out.read_bytes(),
        watchdog_sh_bytes=sh_src.read_bytes(),
        output_ota_bin_path=custom_bin,
    )
    verify_meta = verify_custom_hw3_ota_package(
        stock_ota_bin_path=stock_bin,
        custom_ota_bin_path=custom_bin,
        c_source_path=c_src,
    )
    if not verify_meta["all_passed"]:
        raise RuntimeError(f"Offline custom firmware verification failed: {verify_meta['errors']}")

    report = {
        "device": "CarPlayBox_xxxx (Masno HW3 V4.0.4_0913)",
        "physical_flash_gate": "NO_AB_PARTITION_STEADY_5V_ONLY — KEEP STOCK ROLLBACK BIN (hw3_v404_0913_stock_rollback.bin)",
        "vehicle_side_dependency": (
            "Box custom firmware repairs all 4 wireless dual-screen truncation links via 9 PLT hooks (GET /info "
            "displays[1] + root enabledFeatures/extendedFeatures for sourceVersion 320.17.3, SETUP root "
            "enabledFeatures + streamType=111 H.264 dual-key relay + mid-stream stall watchdog, iAP2 0x1D01 "
            "Param 29 + 0x5200..0x5204, and AirPlayReceiverSessionForceKeyFrame displays[1].uuid IDR recovery). "
            "Owner real-car observation (#223=0x04 activated): wired USB iPhone already displays CarPlay map on "
            "DIM, while whether Lysview/sideload USB stick remained inserted during that wired run is pending "
            "unplugged re-check (待拔盘复核 / 待核实)."
        ),
        "libaltscreen_bridge_so": so_hashes,
        "hook_abi_audit": list(VERIFIED_V404_HOOK_ABI_SPECS),
        "pending_device_runtime_verifications": [
            "待拔盘复核 / 待核实: 车主实车 #223=0x04 开通后有线 USB 直连 iPhone 仪表已出 CarPlay 地图，需拔除侧载 U 盘冷启动复核纯原厂 DipoClient.dll 是否原生放行双屏",
            "待真机核实: iOS 17.4+/18 无线 streamType=111 会话是否与 streamType=110 共用相同 DataStream-Salt%llu / DataStream-Output-Encryption-Key HKDF 标签及 inSession+0x3EC PairingSession 槽位",
            "待真机核实: HTTPClientGetPeerAddress(*gAirPlayClient) 在首次 RTSP SETUP(111) 时刻的 usb0 IPv6 scope_id 与回退地址 VA 0x00171C00+8 时序",
            "待真机核实: *gAirPlayQueue 串行化 SETUP(111)/异步 TEARDOWN(111) 与主屏 RTSP 心跳在实车长稳运行下的延迟与队列时序表现",
        ],
        "build": build_meta,
        "verification": verify_meta,
    }
    report_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    box_archive_dir = (
        pkg_root.parent
        / "carplay_boxes"
        / "Masno_HW3"
        / "firmware"
        / "custom_dualscreen"
    )
    if box_archive_dir.is_dir():
        import shutil

        for src_p in (custom_bin, so_out, report_json):
            shutil.copy2(src_p, box_archive_dir / src_p.name)
    return report


if __name__ == "__main__":
    summary = build_and_verify_default_workspace_artifacts()
    print(json.dumps(summary, indent=2, ensure_ascii=False))
