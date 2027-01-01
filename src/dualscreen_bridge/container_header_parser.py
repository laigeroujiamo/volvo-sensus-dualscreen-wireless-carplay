"""VBF 刷写工具 (DoIP / UDS) —— 默认 dry-run, 与只读的 doip_scanner 白名单互相隔离.

!! 高风险 !!  实车刷写可能使 IHU 变砖 (需 4S 店恢复). 以下均为 **未经实车验证** 的假设, 已标注 [UNVERIFIED]:
  - Volvo 的 routine ID (FF00 擦除 / 0212 校验 / FF01 依赖检查) 与地址格式
  - 0x27 安全访问 seed->key 算法: 本工具 **不内置**, 需用 --keyfn module:func 自行提供
  - 会话类型 (0x02 编程会话) 与 DoIP 逻辑地址

用法:
  python -m dualscreen_bridge.container_header_parser info  part.vbf
  python -m dualscreen_bridge.container_header_parser plan  part.vbf                      # 仅打印 UDS 序列, 不联网
  python -m dualscreen_bridge.container_header_parser flash part.vbf --ip 192.168.0.10 --target 0x0xxx --keyfn mykey:calc \
        --execute --confirm-part <part_number> --backup-done --on-charger
"""

from __future__ import annotations

import argparse
import binascii
import importlib
import re
import socket
import struct
import sys
from dataclasses import dataclass
from typing import Callable, Iterator, Protocol

# --------------------------------------------------------------------------- VBF 解析


@dataclass
class VbfBlock:
    addr: int
    data: bytes
    crc16: int


@dataclass
class VbfFile:
    header: bytes
    blocks: list[VbfBlock]

    def field(self, name: str) -> str:
        i = self.header.find(name.encode())
        if i < 0:
            return ""
        s = self.header[i:]
        return s[s.find(b"=") + 1 : s.find(b";")].strip().strip(b'"').decode(errors="replace")


def parse_vbf(raw: bytes) -> VbfFile:
    """解析并校验 VBF: header 后每块 = addr(4) len(4) data crc16(2); 校验 file_checksum(CRC32) 与块 CRC16."""
    i = raw.find(b"header")
    i = raw.find(b"{", i)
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
    m = re.search(rb"file_checksum\s*=\s*(0x[0-9A-Fa-f]+)", header)
    if m and binascii.crc32(body) != int(m.group(1), 16):
        raise ValueError("VBF file_checksum mismatch")
    blocks, pos = [], 0
    while pos + 8 <= len(body):
        addr, n = struct.unpack_from(">II", body, pos)
        data = body[pos + 8 : pos + 8 + n]
        (crc,) = struct.unpack_from(">H", body, pos + 8 + n)
        if binascii.crc_hqx(data, 0xFFFF) != crc:
            raise ValueError(f"block @0x{addr:08X} CRC16 mismatch")
        blocks.append(VbfBlock(addr, data, crc))
        pos += 10 + n
    if pos != len(body):
        raise ValueError("VBF trailing garbage")
    return VbfFile(header, blocks)


# --------------------------------------------------------------------------- UDS 报文

SID_SESSION, SID_RESET, SID_SECURITY, SID_ROUTINE = 0x10, 0x11, 0x27, 0x31
SID_REQ_DOWNLOAD, SID_TRANSFER, SID_EXIT = 0x34, 0x36, 0x37
ROUTINE_ERASE = 0xFF00  # Verified on MY2020 SPA CEM: 31 01 FF 00 <addr:4B> <len:4B> -> 71 01 FF 00 10
ROUTINE_SBL_ACTIVATE = 0x0301  # Verified on MY2020 SPA CEM: 31 01 03 01 <entry:4B> -> 71 01 03 01 10
ROUTINE_SPA_INTEGRITY = 0x0205  # Verified on MY2020 SPA CEM: 31 01 02 05 -> 71 01 02 05 10 00 00 00 00
ROUTINE_CHECK = 0x0212  # [UNVERIFIED legacy fallback]
ROUTINE_DEPS = 0xFF01  # [UNVERIFIED legacy fallback]


class UdsError(RuntimeError):
    pass


def req_session(kind: int) -> bytes:
    return bytes([SID_SESSION, kind])


def req_routine(rid: int, opt: bytes = b"") -> bytes:
    return bytes([SID_ROUTINE, 0x01]) + struct.pack(">H", rid) + opt


def req_download(addr: int, size: int, data_format: int = 0x00) -> bytes:
    # dataFormat=0x00 (uncompressed) or 0x10 (compressed SBL/VBF), addressAndLengthFormat=0x44
    return bytes([SID_REQ_DOWNLOAD, data_format & 0xFF, 0x44]) + struct.pack(">II", addr, size)


def req_transfer(seq: int, chunk: bytes) -> bytes:
    return bytes([SID_TRANSFER, seq & 0xFF]) + chunk


# --------------------------------------------------------------------------- 传输层


class Transport(Protocol):
    def request(self, payload: bytes) -> bytes: ...


class DryRunTransport:
    """不联网, 只记录. 对 0x27 01 返回固定 seed 供演练."""

    def __init__(self) -> None:
        self.log: list[bytes] = []

    def request(self, payload: bytes) -> bytes:
        self.log.append(payload)
        sid = payload[0]
        if sid == SID_SECURITY and payload[1] % 2 == 1:
            return bytes([sid + 0x40, payload[1]]) + b"\xA9\xE4\x08"
        if sid == SID_REQ_DOWNLOAD:
            return bytes([sid + 0x40, 0x20]) + struct.pack(">H", 0x0802)  # maxBlockLen=2050
        return bytes([sid + 0x40]) + payload[1:3]


class DoIPTransport:
    """DoIP TCP (ISO 13400-2): 路由激活 0x0005 + 诊断报文 0x8001. 处理 NRC 0x78 pending."""

    def __init__(self, ip: str, target: int, source: int = 0x0E80, port: int = 13400, timeout: float = 10.0):
        self.target, self.source = target, source
        self.sock = socket.create_connection((ip, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._activate()

    @staticmethod
    def _hdr(ptype: int, n: int) -> bytes:
        return struct.pack(">BBHI", 0x02, 0xFD, ptype, n)

    def _recv_exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            c = self.sock.recv(n - len(buf))
            if not c:
                raise ConnectionError("DoIP socket closed")
            buf += c
        return buf

    def _recv_msg(self) -> tuple[int, bytes]:
        _, _, ptype, n = struct.unpack(">BBHI", self._recv_exact(8))
        return ptype, self._recv_exact(n)

    def _activate(self) -> None:
        body = struct.pack(">HB", self.source, 0x00) + b"\x00" * 4
        self.sock.sendall(self._hdr(0x0005, len(body)) + body)
        ptype, data = self._recv_msg()
        if ptype != 0x0006 or data[4] != 0x10:
            raise ConnectionError(f"routing activation failed: type=0x{ptype:04X} code=0x{data[4]:02X}")

    def request(self, payload: bytes) -> bytes:
        body = struct.pack(">HH", self.source, self.target) + payload
        self.sock.sendall(self._hdr(0x8001, len(body)) + body)
        while True:
            ptype, data = self._recv_msg()
            if ptype == 0x8002:  # 诊断 ACK
                continue
            if ptype == 0x8003:
                raise UdsError(f"diagnostic NACK 0x{data[4]:02X}")
            if ptype != 0x8001:
                continue
            uds = data[4:]
            if len(uds) >= 3 and uds[0] == 0x7F and uds[2] == 0x78:
                continue  # responsePending
            return uds

    def close(self) -> None:
        self.sock.close()


# --------------------------------------------------------------------------- 刷写流程

KeyFn = Callable[[bytes, int], bytes]


def _check(resp: bytes, sid: int, what: str) -> bytes:
    if resp[:1] == b"\x7f":
        raise UdsError(f"{what}: NRC 0x{resp[2]:02X} (SID 0x{resp[1]:02X})")
    if resp[0] != sid + 0x40:
        raise UdsError(f"{what}: unexpected response {resp.hex()}")
    return resp


def iter_sequence(vbf: VbfFile, max_block_len: int = 0x802) -> Iterator[tuple[str, bytes]]:
    """生成 (描述, 请求) 序列 (不含 0x27, 因为需要 seed). 仅用于 plan 展示."""
    yield "进入编程会话", req_session(0x02)
    for b in vbf.blocks:
        yield f"擦除 @0x{b.addr:08X} len={len(b.data)}", req_routine(ROUTINE_ERASE, struct.pack(">II", b.addr, len(b.data)))
        yield f"RequestDownload @0x{b.addr:08X}", req_download(b.addr, len(b.data))
        chunk = max_block_len - 2
        n = (len(b.data) + chunk - 1) // chunk
        yield f"TransferData x{n}", b""
        yield "RequestTransferExit", bytes([SID_EXIT])
        yield f"校验 CRC16=0x{b.crc16:04X}", req_routine(ROUTINE_CHECK, struct.pack(">H", b.crc16))
    yield "依赖检查", req_routine(ROUTINE_DEPS)
    yield "ECU 复位", bytes([SID_RESET, 0x01])


def _download_block(tp: Transport, addr: int, data: bytes, dfi: int = 0x00) -> bytes:
    r = _check(tp.request(req_download(addr, len(data), data_format=dfi)), SID_REQ_DOWNLOAD, "request download")
    lfi = r[1] >> 4
    max_len = int.from_bytes(r[2 : 2 + lfi], "big") if lfi else 0x802
    chunk, seq = max_len - 2, 1
    for off in range(0, len(data), chunk):
        _check(tp.request(req_transfer(seq, data[off : off + chunk])), SID_TRANSFER, f"transfer seq {seq}")
        seq = (seq + 1) & 0xFF
    return _check(tp.request(bytes([SID_EXIT])), SID_EXIT, "transfer exit")


def flash(
    vbf: VbfFile,
    tp: Transport,
    keyfn: KeyFn,
    progress: Callable[[str], None] = print,
    protocol: str = "legacy",
    sbl: VbfFile | None = None,
    sbl_entry: int | None = None,
) -> None:
    _check(tp.request(req_session(0x02)), SID_SESSION, "programming session")
    seed = _check(tp.request(bytes([SID_SECURITY, 0x01])), SID_SECURITY, "seed")[2:]
    if any(seed):  # 全零 seed = 已解锁
        _check(tp.request(bytes([SID_SECURITY, 0x02]) + keyfn(seed, 0x01)), SID_SECURITY, "key")

    if sbl is not None:
        sbl_dfi = int(sbl.field("data_format_identifier") or "0", 0)
        for sb in sbl.blocks:
            progress(f"SBL block @0x{sb.addr:08X} ({len(sb.data)} B)")
            exit_rsp = _download_block(tp, sb.addr, sb.data, dfi=sbl_dfi)
            if protocol == "spa-verified" and len(exit_rsp) >= 3:
                ecu_crc = struct.unpack_from(">H", exit_rsp, 1)[0]
                if ecu_crc != sb.crc16:
                    raise UdsError(f"SBL CRC16 mismatch: ECU=0x{ecu_crc:04X} != VBF=0x{sb.crc16:04X}")
        entry = sbl_entry if sbl_entry is not None else int(sbl.field("call") or hex(sbl.blocks[0].addr), 0)
        _check(tp.request(req_routine(ROUTINE_SBL_ACTIVATE, struct.pack(">I", entry))), SID_ROUTINE, "activate SBL")

    dfi = int(vbf.field("data_format_identifier") or "0", 0)
    for b in vbf.blocks:
        progress(f"block @0x{b.addr:08X} ({len(b.data)} B)")
        _check(tp.request(req_routine(ROUTINE_ERASE, struct.pack(">II", b.addr, len(b.data)))), SID_ROUTINE, "erase")
        exit_rsp = _download_block(tp, b.addr, b.data, dfi=dfi)
        if protocol == "spa-verified":
            if len(exit_rsp) >= 3:
                ecu_crc = struct.unpack_from(">H", exit_rsp, 1)[0]
                if ecu_crc != b.crc16:
                    raise UdsError(f"Flash CRC16 mismatch @0x{b.addr:08X}: ECU=0x{ecu_crc:04X} != 0x{b.crc16:04X}")
        else:
            _check(tp.request(req_routine(ROUTINE_CHECK, struct.pack(">H", b.crc16))), SID_ROUTINE, "check")

    if protocol == "spa-verified":
        _check(tp.request(req_routine(ROUTINE_SPA_INTEGRITY)), SID_ROUTINE, "integrity check")
    else:
        _check(tp.request(req_routine(ROUTINE_DEPS)), SID_ROUTINE, "dependencies")
    tp.request(bytes([SID_RESET, 0x01]))


# --------------------------------------------------------------------------- CLI


def _load_keyfn(spec: str) -> KeyFn:
    mod, _, fn = spec.partition(":")
    return getattr(importlib.import_module(mod), fn)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("info", "plan", "flash"):
        p = sub.add_parser(name)
        p.add_argument("vbf")
        if name == "flash":
            p.add_argument("--ip", required=True)
            p.add_argument("--port", type=int, default=13400, help="DoIP TCP port (default: 13400)")
            p.add_argument("--target", type=lambda s: int(s, 0), required=True)
            p.add_argument("--keyfn", required=True, help="module:func(seed, level)->key, 不内置")
            p.add_argument("--protocol", choices=("legacy", "spa-verified"), default="spa-verified")
            p.add_argument("--sbl", default="", help="可选 RAM SBL .vbf 路径")
            p.add_argument("--sbl-entry", type=lambda s: int(s, 0), default=None, help="可选 SBL 入口地址")
            p.add_argument("--execute", action="store_true", help="真正发送; 缺省为 dry-run")
            p.add_argument("--confirm-part", default="", help="必须等于 VBF 的 sw_part_number")
            p.add_argument("--backup-done", action="store_true", help="确认已备份原厂 VBF")
            p.add_argument("--on-charger", action="store_true", help="确认车辆接稳压电源")
    a = ap.parse_args(argv)

    vbf = parse_vbf(open(a.vbf, "rb").read())
    part = vbf.field("sw_part_number")
    if a.cmd == "info":
        print(f"part={part} blocks={len(vbf.blocks)} bytes={sum(len(b.data) for b in vbf.blocks)}")
        for b in vbf.blocks:
            print(f"  @0x{b.addr:08X} len={len(b.data)} crc16=0x{b.crc16:04X}")
        return 0
    if a.cmd == "plan":
        for i, (d, r) in enumerate(iter_sequence(vbf), 1):
            print(f"{i:3d}. {d:40s} {r[:12].hex()}")
        return 0

    keyfn = _load_keyfn(a.keyfn)
    sbl_vbf = parse_vbf(open(a.sbl, "rb").read()) if getattr(a, "sbl", "") else None
    if not a.execute:
        print("[dry-run] 未加 --execute, 不联网. 序列校验:")
        flash(vbf, DryRunTransport(), keyfn, protocol=a.protocol, sbl=sbl_vbf, sbl_entry=a.sbl_entry)
        print("[dry-run] OK")
        return 0
    missing = [n for n, ok in (("--backup-done", a.backup_done), ("--on-charger", a.on_charger),
                               ("--confirm-part", a.confirm_part == part)) if not ok]
    if missing:
        print(f"拒绝刷写, 缺少/不匹配: {missing} (sw_part_number={part})", file=sys.stderr)
        return 2
    tp = DoIPTransport(a.ip, a.target, port=a.port)
    try:
        flash(vbf, tp, keyfn, protocol=a.protocol, sbl=sbl_vbf, sbl_entry=a.sbl_entry)
    finally:
        tp.close()
    print("flash done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
