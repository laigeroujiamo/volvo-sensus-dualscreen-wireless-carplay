"""容器文件头只读解析基础库 (Read-only container header parser).

仅解析并校验本地容器文件结构: header 字段、各数据块地址/长度、块 CRC16 与整体 file_checksum (CRC32)。
本模块 **不包含任何网络通信、诊断协议 (DoIP/UDS)、安全访问或刷写功能**。

用法:
  python -m dualscreen_bridge.container_header_parser info <file>
"""

from __future__ import annotations

import argparse
import binascii
import re
import struct
from dataclasses import dataclass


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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info", help="打印容器头字段与数据块摘要 (只读)").add_argument("file")
    a = ap.parse_args(argv)

    # 使用完整编解码器解析 (支持 0x00 / 0x10 LZSS 容器); 延迟导入以避免循环依赖
    from dualscreen_bridge.app_container_codec import parse_vbf as _full_parse

    with open(a.file, "rb") as fh:
        vbf = _full_parse(fh.read())
    print(f"part={vbf.field('sw_part_number')} blocks={len(vbf.blocks)} bytes={sum(len(b.data) for b in vbf.blocks)}")
    for b in vbf.blocks:
        print(f"  @0x{b.addr:08X} len={len(b.data)} crc16=0x{b.crc16:04X}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
