"""Unified Safe Atomic OTA Flasher & Rollback Tool for CarPlayBox_xxxx (Masno HW3 V4.0.4_0913).

Consolidates all hardware isolation, proxy/TUN bypass, UpdateServer stack-buffer boundary,
and atomic Wi-Fi restoration guarantees into a single verified implementation:
  1. Target hardware & neighbor hotspot isolation gates:
     - Hard-blocks neighbor/non-HW3 hotspots via `FORBIDDEN_SSIDS = frozenset({"NeighborBox_xx"})`;
     - Verifies live associated AP BSSID against Masno HW3 Aicsemi `DEFAULT_TARGET_BSSID`
       (`8c:88:2b:00:00:00`) BEFORE transmitting a single TCP/HTTP byte (unless explicitly disabled).
  2. Direct physical WLAN source-IP socket binding:
     - Uses `http.client.HTTPConnection(box_host, box_port, timeout=..., source_address=(local_wlan_ip, 0))`
       so OTA traffic binds directly to the `192.168.2.x` physical WLAN interface and never traverses
       `utun1024` (`Meta Tunnel` `198.18.0.1`) or Windows system proxies (`urllib.request` is eliminated).
  3. Exact `UpdateServer` (`VA 0x1a0d4..0x1a544`) stack buffer & Base64 alignment:
     - Enforces chunk sizes divisible by 3 (zero intermediate `=` Base64 padding) and validates that the
       complete serialized JSON chunk `< 65536` bytes (`UPDATESERVER_STACK_DECODE_MAX`);
     - Runs 100% of chunks through `simulate_updateserver_parse_and_reassemble` (ARMv7 C-parser replica)
       during offline pre-flight verification before touching Wi-Fi.
  4. Unconditional `try / finally` host Wi-Fi restoration:
     - Always deletes the temporary `<connectionMode>manual</connectionMode>` `CarPlayBox_xxxx` WLAN profile
       so Windows never auto-roams onto the box, reconnects the original internet profile (`<original_wifi_profile>`),
       probes restoration status, and writes a unified flash receipt JSON.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import datetime as dt
import http.client
import json
import math
import pathlib
import re
import socket
import subprocess
import tempfile
import time
from typing import Any, Callable, Sequence

from dualscreen_bridge.masno_hw3_firmware_builder import (
    HW3_SAFE_APP_IMG_MAX_BYTES,
    compute_hashes,
    extract_ota_tar_app_img,
    verify_custom_hw3_ota_package,
)

DEFAULT_TARGET_SSID = "CarPlayBox_xxxx"
DEFAULT_TARGET_BSSID = "8c:88:2b:00:00:00"
FORBIDDEN_SSIDS: frozenset[str] = frozenset({"NeighborBox_xx"})

DEFAULT_WIFI_PASSWORDS: tuple[str, ...] = ("88888888", "12345678", "00000000")
DEFAULT_RESTORE_PROFILE = ""
DEFAULT_BOX_HOST = "192.168.2.1"
DEFAULT_BOX_PORT = 80

# Live Wi-Fi chunk size: 30,720 B (30 KiB = 10,240 * 3) -> 40,960 B Base64 (no '=' padding) -> ~41,080 B JSON < 65,536 B
OTA_CHUNK_ITEMSIZE = 30720
# UpdateServer stack decode/recv buffer at VA 0x1a4d8 is 65,536 bytes.
# 32,766 B (10,922 * 3) is divisible by 3 (0 intermediate '=' padding), produces ~43,807 B JSON (< 65,536 B),
# and preserves exact 114-chunk backward compatibility for `upload_and_flash_over_http` callers.
UPDATESERVER_SAFE_ITEMSIZE = 32766
UPDATESERVER_STACK_DECODE_MAX = 65536

REQUIRED_UPLOAD_INT_KEYS: tuple[str, ...] = (
    "result",
    "version",
    "pos",
    "itemsize",
    "count",
    "filesize",
    "datasize",
)


class OtaSafetyGateError(RuntimeError, ValueError):
    """Raised when target SSID or associated BSSID violates Masno HW3 hardware isolation gates."""


def normalize_bssid(bssid: str) -> str:
    """Normalize a MAC/BSSID string (`8C-88-2B-00-00-00` -> `8c:88:2b:00:00:00`)."""
    m = re.search(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", bssid.strip())
    if not m:
        raise ValueError(f"Invalid BSSID format: {bssid!r}")
    return m.group(1).replace("-", ":").lower()


def validate_target_ssid(target_ssid: str) -> str:
    """Block empty or forbidden neighbor SSIDs (`NeighborBox_xx`) before touching Wi-Fi."""
    cleaned = target_ssid.strip()
    if not cleaned:
        raise ValueError("target_ssid cannot be empty")
    forbidden_lower = {item.lower() for item in FORBIDDEN_SSIDS}
    if cleaned in FORBIDDEN_SSIDS or cleaned.lower() in forbidden_lower:
        raise OtaSafetyGateError(
            f"Target SSID {cleaned!r} is in FORBIDDEN_SSIDS ({sorted(FORBIDDEN_SSIDS)}); refusing execution"
        )
    return cleaned


def build_uploadappdatas_chunk_json(
    ota_bytes: bytes,
    pos: int,
    *,
    version: int = 404,
    itemsize: int = UPDATESERVER_SAFE_ITEMSIZE,
) -> bytes:
    """Serialize chunk `pos` in the exact byte layout required by `UpdateServer@0x1a0d4..0x1a544`."""
    if itemsize <= 0 or itemsize >= UPDATESERVER_STACK_DECODE_MAX:
        raise ValueError(
            f"itemsize {itemsize} out of valid range (1..{UPDATESERVER_STACK_DECODE_MAX - 1})"
        )
    if itemsize % 3 != 0:
        raise ValueError(
            f"itemsize {itemsize} must be a multiple of 3 to avoid intermediate Base64 '=' padding"
        )
    filesize = len(ota_bytes)
    if filesize == 0:
        raise ValueError("ota_bytes cannot be empty")
    count = math.ceil(filesize / itemsize)
    if not (0 <= pos < count):
        raise ValueError(f"pos {pos} out of range [0, {count})")

    start = pos * itemsize
    chunk = ota_bytes[start : min(filesize, start + itemsize)]
    datasize = len(chunk)
    b64 = base64.b64encode(chunk).decode("ascii")
    if pos < count - 1 and "=" in b64:
        raise AssertionError(f"Unexpected Base64 '=' padding in non-final chunk pos={pos}")

    # CRITICAL (verified at VA 0x1a0d4 & 0x1a300..0x1a350):
    # - Every numeric field must match `"<key>":<int>,` (unquoted integer followed by comma ',');
    # - `"data":"<b64>"}` MUST be the very last field ending in exact `"}` with 0 trailing bytes.
    payload = (
        f'{{"result":1,"version":{int(version)},"pos":{pos},"itemsize":{itemsize},'
        f'"count":{count},"filesize":{filesize},"datasize":{datasize},"data":"{b64}"}}'
    ).encode("ascii")

    if len(payload) >= UPDATESERVER_STACK_DECODE_MAX:
        raise ValueError(
            f"Serialized JSON chunk ({len(payload)}B) exceeds UpdateServer <{UPDATESERVER_STACK_DECODE_MAX}B "
            f"stack buffer limit (itemsize={itemsize})"
        )
    if not payload.endswith(b'"}') or b"\n" in payload or b" " in payload:
        raise AssertionError("Malformed UpdateServer chunk JSON payload")
    return payload


def simulate_updateserver_parse_and_reassemble(chunks_json: list[bytes]) -> bytes:
    """Replica of `UpdateServer` ARMv7 parser (`VA 0x1a0d4..0x1a544`) for offline self-verification."""
    if not chunks_json:
        raise ValueError("No chunks supplied")
    out_buf = bytearray()
    expected_count: int | None = None
    expected_filesize: int | None = None

    for idx, raw in enumerate(chunks_json):
        if len(raw) >= UPDATESERVER_STACK_DECODE_MAX:
            raise ValueError(
                f"Chunk {idx} JSON body ({len(raw)}B) >= {UPDATESERVER_STACK_DECODE_MAX}B UpdateServer stack buffer"
            )
        text = raw.decode("ascii")
        # 1. Exact key parser replica (VA 0x1a0d4): strstr(`"<key>":`) -> comma ',' -> atoi()
        parsed_ints: dict[str, int] = {}
        for key in REQUIRED_UPLOAD_INT_KEYS:
            needle = f'"{key}":'
            kpos = text.find(needle)
            if kpos < 0:
                raise ValueError(f"decode update json failed, key:{key}")
            vstart = kpos + len(needle)
            cpos = text.find(",", vstart)
            if cpos < 0:
                raise ValueError(f"missing comma after integer key:{key}")
            token = text[vstart:cpos]
            if not re.fullmatch(r"-?\d+", token):
                raise ValueError(f"non-integer token for atoi() on key {key}: {token!r}")
            parsed_ints[key] = int(token)

        # 2. Exact end-signature & Base64 check (VA 0x1a300..0x1a524)
        dpos = text.find('"data":"')
        if dpos < 0 or not text.endswith('"}'):
            raise ValueError("recv update json decode failed, can not match json end sig")
        b64_slice = text[dpos + 8 : -2]
        if not b64_slice:
            raise ValueError("empty data slice")
        decoded = base64.b64decode(b64_slice, validate=True)
        if len(decoded) >= UPDATESERVER_STACK_DECODE_MAX:
            raise ValueError(f"decoded chunk {len(decoded)}B overflows 64KiB UpdateServer stack buffer")
        if len(decoded) != parsed_ints["datasize"]:
            raise ValueError("recv update json decode failed, decode base64 size is not same")
        if not (0 <= parsed_ints["pos"] < parsed_ints["count"]) or parsed_ints["pos"] != idx:
            raise ValueError(f"unexpected chunk pos={parsed_ints['pos']} at idx={idx}")

        if expected_count is None:
            expected_count = parsed_ints["count"]
            expected_filesize = parsed_ints["filesize"]
            out_buf = bytearray(expected_filesize)
        assert expected_count == parsed_ints["count"] and expected_filesize == parsed_ints["filesize"]

        seek_off = parsed_ints["itemsize"] * parsed_ints["pos"]
        out_buf[seek_off : seek_off + len(decoded)] = decoded

    return bytes(out_buf)


def preflight_verify_ota_image(
    mode: str,
    custom_fw_dir: pathlib.Path,
    c_source_path: pathlib.Path,
    *,
    itemsize: int = OTA_CHUNK_ITEMSIZE,
    ota_bin_override: pathlib.Path | None = None,
    stock_bin_override: pathlib.Path | None = None,
) -> tuple[pathlib.Path, bytes, dict[str, object]]:
    """Verify target `.bin` offline and run 100% of chunks through the `UpdateServer` parser replica."""
    stock_bin = stock_bin_override or (custom_fw_dir / "hw3_v404_0913_stock_rollback.bin")
    manifest_p = custom_fw_dir / "hw3_v404_0913_stock_manifest.json"
    if not stock_bin.is_file():
        raise FileNotFoundError(f"Missing stock V4.0.4_0913 rollback .bin: {stock_bin}")

    actual_stock = compute_hashes(stock_bin.read_bytes())
    manifest: dict[str, Any] | None = None
    if manifest_p.is_file() and stock_bin_override is None:
        manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
        for k in ("size_bytes", "crc32_hex", "md5", "sha256"):
            if actual_stock[k] != manifest["stock_ota_bin"][k]:
                raise RuntimeError(f"Stock rollback .bin hash mismatch on {k}")

    if mode == "custom":
        target_bin = ota_bin_override or (custom_fw_dir / "hw3_v404_0913_dualscreen_altscreen.bin")
        if not target_bin.is_file():
            raise FileNotFoundError(f"Missing custom OTA firmware .bin: {target_bin}")
        verify_res = verify_custom_hw3_ota_package(stock_bin, target_bin, c_source_path=c_source_path)
        if not verify_res["all_passed"]:
            raise RuntimeError(f"Custom firmware failed offline verification: {verify_res['errors']}")
    elif mode == "rollback":
        target_bin = stock_bin
        app_bytes, md5_txt = extract_ota_tar_app_img(stock_bin)
        if len(app_bytes) > HW3_SAFE_APP_IMG_MAX_BYTES:
            raise RuntimeError(
                f"Stock rollback app.img ({len(app_bytes)}B) exceeds safe ceiling {HW3_SAFE_APP_IMG_MAX_BYTES}B"
            )
        app_hashes = compute_hashes(app_bytes)
        if md5_txt != app_hashes["md5"]:
            raise RuntimeError("Stock rollback inner app.img MD5 mismatch against appmd5sum.txt")
        if manifest is not None and md5_txt != manifest["stock_squashfs_app_img"]["md5"]:
            raise RuntimeError("Stock rollback inner app.img MD5 mismatch against stock manifest")
        verify_res = {"all_passed": True, "mode": "rollback_stock_v404_0913", "stock_ota_bin": actual_stock}
    else:
        raise ValueError(f"Unsupported mode: {mode!r}")

    ota_bytes = target_bin.read_bytes()
    count = math.ceil(len(ota_bytes) / itemsize)
    chunks = [build_uploadappdatas_chunk_json(ota_bytes, i, version=404, itemsize=itemsize) for i in range(count)]
    reassembled = simulate_updateserver_parse_and_reassemble(chunks)
    if reassembled != ota_bytes:
        raise RuntimeError("Simulated UpdateServer chunk reassembly did not match input .bin bit-for-bit")

    return target_bin, ota_bytes, verify_res


def _decode_process_bytes(raw: bytes | str | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return raw.decode("gbk", errors="replace")


def _default_cmd_runner(args: list[str], timeout: float = 12.0) -> subprocess.CompletedProcess[str]:
    raw = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
    return subprocess.CompletedProcess(
        args=args,
        returncode=raw.returncode,
        stdout=_decode_process_bytes(raw.stdout),
        stderr=_decode_process_bytes(raw.stderr),
    )


def _run_netsh(args: list[str], timeout: float = 8.0) -> str:
    return _default_cmd_runner(args, timeout=timeout).stdout


def _is_wlan_connected(state: str) -> bool:
    st = state.strip().lower()
    if not st:
        return False
    if "disconnect" in st or "断开" in st or "未连接" in st:
        return False
    return ("connect" in st) or ("已连接" in st) or (st == "连接")


def parse_wlan_interfaces_output(output: str) -> dict[str, str]:
    """Parse `netsh wlan show interfaces` output (English or Chinese Windows) into structured fields."""
    iface = "WLAN"
    state = ""
    ssid = ""
    bssid = ""
    profile = ""
    for line in output.splitlines():
        if ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        kl = k.lower()
        ku = k.upper()
        if kl in ("name", "名称") and v:
            iface = v
        elif kl in ("state", "状态"):
            state = v.lower()
        elif ku == "SSID":
            ssid = v
        elif "BSSID" in ku and v:
            m_mac = re.search(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", v)
            if m_mac:
                bssid = m_mac.group(1).replace("-", ":").lower()
        elif kl in ("profile", "配置文件") and v:
            profile = v
    return {
        "interface": iface,
        "state": state,
        "ssid": ssid,
        "bssid": bssid,
        "profile": profile,
    }


def _get_wlan_state(
    runner: Callable[[list[str], float], subprocess.CompletedProcess[str]] = _default_cmd_runner,
) -> tuple[str, str]:
    info = parse_wlan_interfaces_output(runner(["netsh", "wlan", "show", "interfaces"], 8.0).stdout)
    return info["state"], info["ssid"]


def detect_current_wlan_state(
    default_profile: str = DEFAULT_RESTORE_PROFILE,
    *,
    runner: Callable[[list[str], float], subprocess.CompletedProcess[str]] = _default_cmd_runner,
) -> tuple[str, str]:
    """Return `(interface_name, active_restore_profile)` before switching Wi-Fi."""
    info = parse_wlan_interfaces_output(runner(["netsh", "wlan", "show", "interfaces"], 8.0).stdout)
    iface = info["interface"] or "WLAN"
    forbidden_lower = {s.lower() for s in FORBIDDEN_SSIDS} | {DEFAULT_TARGET_SSID.lower()}
    for candidate in (info["profile"], info["ssid"]):
        if candidate and candidate.lower() not in forbidden_lower:
            return iface, candidate
    return iface, default_profile


def find_local_wlan_ipv4(
    ipconfig_output: str,
    *,
    wlan_iface: str = "WLAN",
    box_host: str | None = None,
) -> str:
    """Extract physical WLAN IPv4 while ignoring `utun1024` (`198.18.x.x`), APIPA (`169.254.x.x`), and loopback."""
    box_prefix: str | None = None
    if box_host and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", box_host):
        box_prefix = ".".join(box_host.split(".")[:3]) + "."

    wlan_ips: list[str] = []
    all_ips: list[str] = []
    in_wlan = False
    iface_lower = wlan_iface.lower()

    for line in ipconfig_output.splitlines():
        s = line.strip()
        if ("adapter " in line.lower() or "适配器" in line) and ":" in line:
            hdr_lower = line.lower()
            in_wlan = (iface_lower in hdr_lower) or ("wlan" in hdr_lower) or ("wi-fi" in hdr_lower)
            continue
        if "IPv4" in s and ":" in s:
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", s.split(":", 1)[1])
            if not m:
                continue
            ip = m.group(1)
            if ip.startswith(("127.", "169.254.", "198.18.")):
                continue
            all_ips.append(ip)
            if in_wlan:
                wlan_ips.append(ip)

    if box_prefix is not None:
        for ip in wlan_ips:
            if ip.startswith(box_prefix) and ip != box_host:
                return ip
        for ip in all_ips:
            if ip.startswith(box_prefix) and ip != box_host:
                return ip
        return ""

    for ip in wlan_ips:
        if not ip.startswith("192.168.2."):
            return ip
    return ""


def _get_wlan_ipv4(
    runner: Callable[[list[str], float], subprocess.CompletedProcess[str]] = _default_cmd_runner,
) -> str:
    out = runner(["ipconfig"], 8.0).stdout
    return find_local_wlan_ipv4(out, wlan_iface="WLAN", box_host=None) or find_local_wlan_ipv4(
        out, wlan_iface="WLAN", box_host=DEFAULT_BOX_HOST
    )


def trigger_wlan_scan(wait_s: float = 2.0) -> None:
    """Trigger an active Win32 `WlanScan` so `netsh wlan` never relies on a stale BSS cache."""
    try:
        wlanapi = ctypes.windll.wlanapi
    except AttributeError:
        return
    handle = ctypes.c_void_p()
    neg_ver = ctypes.c_ulong()
    if wlanapi.WlanOpenHandle(2, None, ctypes.byref(neg_ver), ctypes.byref(handle)) != 0:
        return
    iface_list_ptr = ctypes.c_void_p()
    try:
        if wlanapi.WlanEnumInterfaces(handle, None, ctypes.byref(iface_list_ptr)) == 0 and iface_list_ptr.value:
            count = ctypes.c_ulong.from_address(iface_list_ptr.value).value
            for idx in range(min(count, 4)):
                guid_addr = iface_list_ptr.value + 8 + idx * 532
                guid_buf = (ctypes.c_byte * 16).from_address(guid_addr)
                wlanapi.WlanScan(handle, ctypes.byref(guid_buf), None, None, None)
            if wait_s > 0:
                time.sleep(wait_s)
    finally:
        if iface_list_ptr.value:
            wlanapi.WlanFreeMemory(iface_list_ptr)
        wlanapi.WlanCloseHandle(handle, None)


def verify_target_bssid_in_rf_scan(
    target_ssid: str = DEFAULT_TARGET_SSID,
    expected_bssid: str = DEFAULT_TARGET_BSSID,
    *,
    runner: Callable[[list[str], float], subprocess.CompletedProcess[str]] = _default_cmd_runner,
    scan_fn: Callable[[float], None] = trigger_wlan_scan,
) -> dict[str, object]:
    """Confirm `target_ssid` is broadcasting with `expected_bssid` in `netsh wlan show networks mode=bssid`."""
    validate_target_ssid(target_ssid)
    expected_norm = normalize_bssid(expected_bssid)
    for attempt in range(2):
        if attempt > 0:
            scan_fn(2.0)
        text = runner(["netsh", "wlan", "show", "networks", "mode=bssid"], 10.0).stdout
        blocks = re.split(r"(?m)^SSID\s+\d+\s*:", text)
        for blk in blocks[1:]:
            lines = blk.splitlines()
            ssid = lines[0].strip() if lines else ""
            if ssid == target_ssid:
                bssids = [
                    m.group(1).replace("-", ":").lower()
                    for m in re.finditer(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", blk)
                ]
                if expected_norm not in bssids:
                    raise OtaSafetyGateError(
                        f"RF scan BSSID mismatch for SSID {target_ssid!r}: seen={bssids} != expected={expected_norm!r}"
                    )
                return {"ssid": ssid, "bssids": bssids}
        if attempt == 0:
            scan_fn(2.0)
    raise RuntimeError(f"Target Wi-Fi AP {target_ssid!r} ({expected_norm}) not found in RF scan")


def build_manual_wpa2_profile_xml(ssid: str, password: str) -> str:
    """Build a `<connectionMode>manual</connectionMode>` WPA2-PSK profile XML so Windows never auto-roams."""
    validate_target_ssid(ssid)
    ssid_hex = ssid.encode("utf-8").hex().upper()
    return f"""<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>{ssid}</name>
    <SSIDConfig>
        <SSID>
            <hex>{ssid_hex}</hex>
            <name>{ssid}</name>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>manual</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>WPA2PSK</authentication>
                <encryption>AES</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
            <sharedKey>
                <keyType>passPhrase</keyType>
                <protected>false</protected>
                <keyMaterial>{password}</keyMaterial>
            </sharedKey>
        </security>
    </MSM>
</WLANProfile>"""


_make_manual_wpa2_profile_xml = build_manual_wpa2_profile_xml


def box_http_request(
    path: str,
    method: str = "GET",
    data: bytes | None = None,
    timeout_s: float = 8.0,
    *,
    box_host: str = DEFAULT_BOX_HOST,
    box_port: int = DEFAULT_BOX_PORT,
    local_wlan_ip: str | None = None,
    connection_factory: Callable[..., http.client.HTTPConnection] = http.client.HTTPConnection,
) -> bytes:
    """Execute direct HTTP/1.1 request bound to `source_address=(local_wlan_ip, 0)` (bypasses proxy & `utun1024`)."""
    source_addr: tuple[str, int] | None = (local_wlan_ip, 0) if local_wlan_ip else None
    conn = connection_factory(
        box_host,
        box_port,
        timeout=timeout_s,
        source_address=source_addr,
    )
    try:
        headers: dict[str, str] = {
            "Host": box_host if box_port == 80 else f"{box_host}:{box_port}",
            "User-Agent": "MasnoHW3SafeFlasher/2.0",
            "Connection": "close",
        }
        if data is not None:
            headers["Content-Type"] = (
                "application/json; charset=UTF-8" if len(data) > 0 else "application/x-www-form-urlencoded"
            )
            headers["Content-Length"] = str(len(data))
        uri = "/" + path.lstrip("/")
        conn.request(method, uri, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status != 200:
            raise RuntimeError(f"{method} {uri} returned HTTP {resp.status}: {raw[:200]!r}")
        return raw
    finally:
        conn.close()


def _parse_json_dict(raw: bytes, endpoint: str) -> dict[str, Any]:
    txt = raw.decode("utf-8", errors="strict").strip()
    if not txt:
        return {}
    obj = json.loads(txt)
    if not isinstance(obj, dict):
        raise RuntimeError(f"{endpoint} returned non-object JSON: {obj!r}")
    return obj


def upload_and_flash_over_http(
    ota_bytes: bytes,
    *,
    box_host: str = DEFAULT_BOX_HOST,
    box_port: int = DEFAULT_BOX_PORT,
    local_wlan_ip: str | None = None,
    version: int = 404,
    itemsize: int = UPDATESERVER_SAFE_ITEMSIZE,
    http_fn: Callable[[str, str, bytes | None, float], bytes] | None = None,
    http_opener: Callable[[str, str, bytes | None, float], bytes] | None = None,
    connection_factory: Callable[..., http.client.HTTPConnection] = http.client.HTTPConnection,
    poll_interval_s: float = 0.5,
    flash_timeout_s: float = 120.0,
    post_100_sync_wait_s: float = 4.0,
) -> dict[str, object]:
    """Execute chunked upload + `/requestupdate` + `/getupdatestatus` polling against `box_host`."""

    def _default_http(path: str, method: str, data: bytes | None, timeout_s: float) -> bytes:
        return box_http_request(
            path,
            method,
            data,
            timeout_s,
            box_host=box_host,
            box_port=box_port,
            local_wlan_ip=local_wlan_ip,
            connection_factory=connection_factory,
        )

    do_http = http_fn or http_opener or _default_http

    # 1. Verify live Masno HW3 UpdateServer identity
    raw_info = do_http("getboxinfos", "GET", None, 4.0)
    box_info = _parse_json_dict(raw_info, "/getboxinfos")
    if "appversioncode" not in box_info or "appversionstr" not in box_info:
        raise RuntimeError(f"Unexpected /getboxinfos response (not Masno HW3): {box_info!r}")
    ver_code = int(box_info.get("appversioncode", 0) or 0)
    ver_str = str(box_info.get("appversionstr", ""))
    if ver_code not in (404, 405) and "V4.0.4" not in ver_str:
        raise RuntimeError(f"Refusing to flash unexpected firmware version on /getboxinfos: {box_info!r}")

    initial_status = _parse_json_dict(do_http("getupdatestatus", "POST", b"", 4.0), "/getupdatestatus")
    if int(initial_status.get("percent", 0) or 0) >= 100:
        raise RuntimeError(
            "UpdateServer already completed an MTD flash (percent==100) in this boot cycle "
            "(VA 0x19b54 blocks re-entry until reboot); unplug and replug USB power first."
        )

    # 2. Upload all chunks sequentially
    filesize = len(ota_bytes)
    count = math.ceil(filesize / itemsize)
    t_upload_start = time.monotonic()
    for pos in range(count):
        chunk_body = build_uploadappdatas_chunk_json(ota_bytes, pos, version=version, itemsize=itemsize)
        expected_ds = min(itemsize, filesize - pos * itemsize)
        last_exc: Exception | None = None
        for _attempt in range(3):
            try:
                raw_resp = do_http("uploadappdatas", "POST", chunk_body, 10.0)
                resp = _parse_json_dict(raw_resp, "/uploadappdatas")
                if (
                    int(resp.get("result", 0)) == 1
                    and int(resp.get("pos", -1)) == pos
                    and int(resp.get("datasize", -1)) == expected_ds
                    and int(resp.get("count", -1)) == count
                ):
                    last_exc = None
                    break
                last_exc = RuntimeError(f"Chunk {pos} rejected by UpdateServer: {resp!r}")
            except Exception as exc:
                last_exc = exc
                time.sleep(min(0.25, poll_interval_s))
        if last_exc is not None:
            raise RuntimeError(f"Failed uploading chunk {pos}/{count}: {last_exc}") from last_exc

    upload_elapsed_s = round(time.monotonic() - t_upload_start, 3)

    # 3. Confirm UpdateServer recorded final chunk index (pos == count - 1) before triggering dd
    pre_req_status = _parse_json_dict(do_http("getupdatestatus", "POST", b"", 4.0), "/getupdatestatus")
    if int(pre_req_status.get("pos", -1)) != count - 1 or int(pre_req_status.get("count", -1)) != count:
        raise RuntimeError(f"Pre-flash /getupdatestatus mismatch: {pre_req_status!r}")

    # 4. Trigger `/requestupdate` & poll `/getupdatestatus` to 100%
    t_flash_start = time.monotonic()
    req_resp = _parse_json_dict(do_http("requestupdate", "POST", b"", 8.0), "/requestupdate")
    if int(req_resp.get("result", 0)) != 1:
        raise RuntimeError(f"/requestupdate rejected by UpdateServer: {req_resp!r}")

    progress_trace: list[int] = []
    max_pct = 0
    deadline = time.monotonic() + flash_timeout_s
    final_status: dict[str, object] = {}

    while time.monotonic() < deadline:
        time.sleep(poll_interval_s)
        try:
            st_raw = do_http("getupdatestatus", "POST", b"", 5.0)
            st_obj = _parse_json_dict(st_raw, "/getupdatestatus")
        except Exception:
            continue

        if st_obj == {} and max_pct > 0:
            raise RuntimeError(
                f"UpdateServer reset status to empty object before 100% (max_pct={max_pct}, trace={progress_trace})"
            )
        final_status = st_obj
        pct = int(st_obj.get("percent", -1))
        if pct >= 0 and (not progress_trace or progress_trace[-1] != pct):
            progress_trace.append(pct)
        if pct > max_pct:
            max_pct = pct

        # UpdateServer sets pos=0, percent=0 if tar (code=1), md5sum (code=2), or umount (code=3) fails
        if max_pct >= 7 and pct == 0 and int(st_obj.get("pos", -1)) == 0:
            raise RuntimeError(
                f"UpdateServer aborted before dd (tar/md5/umount check failed; /dev/by-name/app untouched): {st_obj!r}"
            )

        if pct >= 100:
            if post_100_sync_wait_s > 0:
                time.sleep(post_100_sync_wait_s)
            confirm_raw = do_http("getupdatestatus", "POST", b"", 4.0)
            final_status = _parse_json_dict(confirm_raw, "/getupdatestatus")
            break
    else:
        raise TimeoutError(f"Timed out waiting for percent==100; trace={progress_trace}, last={final_status!r}")

    flash_elapsed_s = round(time.monotonic() - t_flash_start, 3)
    return {
        "box_info_before_flash": box_info,
        "initial_update_status": initial_status,
        "chunks_uploaded": count,
        "itemsize_bytes": itemsize,
        "filesize_bytes": filesize,
        "source_bind_ip": local_wlan_ip,
        "upload_elapsed_s": upload_elapsed_s,
        "requestupdate_response": req_resp,
        "progress_trace": progress_trace,
        "final_update_status": final_status,
        "flash_elapsed_s": flash_elapsed_s,
        "completed_100_percent": int(final_status.get("percent", 0)) >= 100,
    }


def probe_external_tcp_connectivity(timeout_s: float = 4.0) -> dict[str, object]:
    """Optional external TCP reachability probe after reconnecting to the internet Wi-Fi profile."""
    per_target = max(0.5, min(2.0, timeout_s))
    last_err = ""
    for host, port in (("223.5.5.5", 443), ("1.1.1.1", 443), ("119.29.29.29", 53)):
        try:
            with socket.create_connection((host, port), timeout=per_target):
                return {"restored": True, "probe": f"{host}:{port}"}
        except OSError as exc:
            last_err = str(exc)
    return {"restored": False, "last_error": last_err}


def execute_atomic_wifi_ota_flash(
    mode: str = "custom",
    *,
    target_ssid: str = DEFAULT_TARGET_SSID,
    target_bssid: str | None = DEFAULT_TARGET_BSSID,
    enforce_bssid: bool = True,
    restore_profile: str | None = DEFAULT_RESTORE_PROFILE,
    wifi_passwords: Sequence[str] = DEFAULT_WIFI_PASSWORDS,
    box_host: str = DEFAULT_BOX_HOST,
    box_port: int = DEFAULT_BOX_PORT,
    version: int | None = None,
    itemsize: int = OTA_CHUNK_ITEMSIZE,
    dry_run: bool = False,
    probe_only: bool = False,
    verify_rf_scan_before_switch: bool = False,
    pre_switch_delay_s: float = 0.0,
    connect_timeout_s: float = 12.0,
    restore_timeout_s: float = 20.0,
    poll_step_s: float = 0.5,
    post_restore_settle_s: float = 1.5,
    poll_interval_s: float = 0.5,
    flash_timeout_s: float = 120.0,
    post_100_sync_wait_s: float = 4.0,
    custom_fw_dir: pathlib.Path | None = None,
    ota_bin_path: pathlib.Path | None = None,
    stock_bin_path: pathlib.Path | None = None,
    receipt_path: pathlib.Path | None = None,
    write_receipt: bool = True,
    http_fn: Callable[[str, str, bytes | None, float], bytes] | None = None,
    http_opener: Callable[[str, str, bytes | None, float], bytes] | None = None,
    connection_factory: Callable[..., http.client.HTTPConnection] = http.client.HTTPConnection,
    cmd_runner: Callable[[list[str], float], subprocess.CompletedProcess[str]] | None = None,
    internet_probe_fn: Callable[[float], dict[str, object]] | None = None,
) -> dict[str, object]:
    """Run offline pre-flight verification, isolate target SSID/BSSID, flash via source-bound HTTP, and restore Wi-Fi."""
    # Gate 0: Hard-block forbidden neighbor SSIDs (`NeighborBox_xx`) before touching files or Wi-Fi
    target_ssid = validate_target_ssid(target_ssid)
    expected_bssid_norm = normalize_bssid(target_bssid) if (enforce_bssid and target_bssid) else None

    pkg_root = pathlib.Path(__file__).resolve().parents[2]
    effective_fw_dir = custom_fw_dir or (pkg_root / "data" / "parsed" / "hw3_v404_custom_fw")
    c_src = pathlib.Path(__file__).resolve().parent / "hw3_custom_fw" / "altscreen_bridge.c"
    effective_version = int(version) if version is not None else 404

    if dry_run:
        target_bin, ota_bytes, _verify_res = preflight_verify_ota_image(
            mode,
            effective_fw_dir,
            c_src,
            itemsize=itemsize,
            ota_bin_override=ota_bin_path,
            stock_bin_override=stock_bin_path,
        )
        target_hashes = compute_hashes(ota_bytes)
        app_bytes, app_md5 = extract_ota_tar_app_img(target_bin)
        app_hashes = compute_hashes(app_bytes)
        return {
            "dry_run": True,
            "mode": mode,
            "target_ssid": target_ssid,
            "expected_bssid": expected_bssid_norm,
            "target_bin": str(target_bin),
            "target_ota_hashes": target_hashes,
            "target_app_img_hashes": app_hashes,
            "appmd5sum_txt": app_md5,
            "chunk_itemsize_bytes": itemsize,
            "chunks_total": math.ceil(len(ota_bytes) / itemsize),
            "preflight_verified": True,
        }

    run_cmd = cmd_runner or _default_cmd_runner
    wlan_iface, detected_profile = detect_current_wlan_state(
        restore_profile or DEFAULT_RESTORE_PROFILE,
        runner=run_cmd,
    )
    effective_restore_profile = restore_profile or detected_profile or DEFAULT_RESTORE_PROFILE

    xml_tmp = pathlib.Path(tempfile.gettempdir()) / f"wlan_{target_ssid}_manual.xml"
    wifi_restored = False
    restored_ip = ""
    restoration_detail: dict[str, object] = {}
    flash_result: dict[str, object] = {}
    used_password = ""
    verified_bssid = ""
    local_wlan_ip = ""
    target_bin_str = str(ota_bin_path or "")
    target_hashes: dict[str, object] = {}
    app_hashes: dict[str, object] = {}
    verify_res: dict[str, object] = {}
    rf_scan_info: dict[str, object] | None = None
    profile_deleted = False
    caught_exc: BaseException | None = None

    try:
        # Gate 1: Offline pre-flight verification + UpdateServer 1:1 C-parser simulation
        target_bin, ota_bytes, verify_res = preflight_verify_ota_image(
            mode,
            effective_fw_dir,
            c_src,
            itemsize=itemsize,
            ota_bin_override=ota_bin_path,
            stock_bin_override=stock_bin_path,
        )
        target_bin_str = str(target_bin)
        target_hashes = compute_hashes(ota_bytes)
        app_bytes, _app_md5 = extract_ota_tar_app_img(target_bin)
        app_hashes = compute_hashes(app_bytes)

        if verify_rf_scan_before_switch and expected_bssid_norm is not None:
            rf_scan_info = verify_target_bssid_in_rf_scan(
                target_ssid,
                expected_bssid_norm,
                runner=run_cmd,
            )

        if pre_switch_delay_s > 0:
            time.sleep(pre_switch_delay_s)

        # Gate 2: Manual-mode Wi-Fi association + mandatory BSSID hard lock BEFORE any TCP/HTTP traffic
        connected = False
        for pwd in wifi_passwords:
            xml_tmp.write_text(build_manual_wpa2_profile_xml(target_ssid, pwd), encoding="utf-8")
            run_cmd(["netsh", "wlan", "add", "profile", f"filename={xml_tmp}", f"interface={wlan_iface}"], 10.0)
            run_cmd(
                ["netsh", "wlan", "connect", f"name={target_ssid}", f"ssid={target_ssid}", f"interface={wlan_iface}"],
                10.0,
            )

            t0 = time.monotonic()
            while True:
                info = parse_wlan_interfaces_output(run_cmd(["netsh", "wlan", "show", "interfaces"], 8.0).stdout)
                if info["ssid"] == target_ssid and _is_wlan_connected(info["state"]):
                    actual_bssid = info["bssid"]
                    if expected_bssid_norm is not None and actual_bssid != expected_bssid_norm:
                        raise OtaSafetyGateError(
                            f"Associated BSSID mismatch on SSID {target_ssid!r}: "
                            f"actual={actual_bssid!r} != expected={expected_bssid_norm!r}; "
                            "aborting before sending any network bytes"
                        )
                    verified_bssid = actual_bssid
                    cand_ip = find_local_wlan_ipv4(
                        run_cmd(["ipconfig"], 8.0).stdout,
                        wlan_iface=wlan_iface,
                        box_host=box_host,
                    )
                    if cand_ip:
                        connected = True
                        local_wlan_ip = cand_ip
                        used_password = pwd
                        break

                if time.monotonic() - t0 >= connect_timeout_s:
                    break
                time.sleep(poll_step_s)

            if connected:
                break

        if not connected or not local_wlan_ip:
            raise RuntimeError(
                f"Failed to associate and obtain physical {box_host} subnet IPv4 on SSID {target_ssid!r}"
            )

        # Gate 3: Direct source-bound HTTP probe / chunked upload (`source_address=(local_wlan_ip, 0)`)
        if probe_only:
            do_probe = (
                http_fn
                or http_opener
                or (
                    lambda p, m, d, t: box_http_request(
                        p,
                        m,
                        d,
                        t,
                        box_host=box_host,
                        box_port=box_port,
                        local_wlan_ip=local_wlan_ip,
                        connection_factory=connection_factory,
                    )
                )
            )
            box_info = _parse_json_dict(do_probe("getboxinfos", "GET", None, 4.0), "/getboxinfos")
            up_status = _parse_json_dict(do_probe("getupdatestatus", "POST", b"", 4.0), "/getupdatestatus")
            diag_logs: dict[str, object] = {}
            for diag_name in ("altscreen_bridge.txt", "altscreen_watchdog.txt"):
                try:
                    raw_diag = do_probe(diag_name, "GET", None, 4.0)
                    diag_logs[diag_name] = raw_diag.decode("utf-8", errors="replace")
                except Exception as exc:
                    diag_logs[diag_name] = {"error": str(exc)}
            flash_result = {
                "probe_only": True,
                "box_info_before_flash": box_info,
                "initial_update_status": up_status,
                "diagnostic_logs": diag_logs,
                "source_bind_ip": local_wlan_ip,
                "host_wlan_ip_on_box": local_wlan_ip,
                "wifi_passphrase_matched": bool(used_password),
                "completed_100_percent": False,
            }
        else:
            flash_result = upload_and_flash_over_http(
                ota_bytes,
                box_host=box_host,
                box_port=box_port,
                local_wlan_ip=local_wlan_ip,
                version=effective_version,
                itemsize=itemsize,
                http_fn=http_fn,
                http_opener=http_opener,
                connection_factory=connection_factory,
                poll_interval_s=poll_interval_s,
                flash_timeout_s=flash_timeout_s,
                post_100_sync_wait_s=post_100_sync_wait_s,
            )
            flash_result["host_wlan_ip_on_box"] = local_wlan_ip
            flash_result["wifi_passphrase_matched"] = bool(used_password)

    except BaseException as exc:
        caught_exc = exc
        raise

    finally:
        try:
            if xml_tmp.exists():
                xml_tmp.unlink()
        except OSError:
            pass

        # Unconditionally delete temporary manual CarPlayBox WLAN profile before reconnecting internet Wi-Fi
        del_proc = run_cmd(["netsh", "wlan", "delete", "profile", f"name={target_ssid}"], 10.0)
        profile_deleted = (
            del_proc.returncode == 0
            or ("not found" in del_proc.stdout.lower())
            or ("找不到" in del_proc.stdout)
        )

        run_cmd(
            ["netsh", "wlan", "connect", f"name={effective_restore_profile}", f"interface={wlan_iface}"],
            10.0,
        )
        t_restore = time.monotonic()
        while True:
            info_r = parse_wlan_interfaces_output(run_cmd(["netsh", "wlan", "show", "interfaces"], 8.0).stdout)
            ip_r = find_local_wlan_ipv4(
                run_cmd(["ipconfig"], 8.0).stdout,
                wlan_iface=wlan_iface,
                box_host=None,
            )
            if (
                (info_r["ssid"] == effective_restore_profile or info_r["profile"] == effective_restore_profile)
                and _is_wlan_connected(info_r["state"])
                and ip_r
                and not ip_r.startswith(("192.168.2.", "169.254.", "198.18."))
            ):
                if post_restore_settle_s > 0:
                    time.sleep(post_restore_settle_s)
                restored_ip = (
                    find_local_wlan_ipv4(
                        run_cmd(["ipconfig"], 8.0).stdout,
                        wlan_iface=wlan_iface,
                        box_host=None,
                    )
                    or ip_r
                )
                if internet_probe_fn is not None:
                    probe_res = internet_probe_fn(5.0)
                    wifi_restored = bool(probe_res.get("restored", False))
                    restoration_detail = {
                        "restored": wifi_restored,
                        "profile": effective_restore_profile,
                        "ipv4": restored_ip,
                        **probe_res,
                    }
                else:
                    wifi_restored = True
                    restoration_detail = {
                        "restored": True,
                        "profile": effective_restore_profile,
                        "ipv4": restored_ip,
                    }
                break

            if time.monotonic() - t_restore >= restore_timeout_s:
                break
            time.sleep(poll_step_s)

        if not restoration_detail:
            restoration_detail = {
                "restored": False,
                "profile": effective_restore_profile,
                "ipv4": restored_ip,
            }

        succeeded = caught_exc is None and (probe_only or bool(flash_result.get("completed_100_percent", False)))
        receipt: dict[str, object] = {
            "flashed_at": dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds"),
            "success": succeeded,
            "error": str(caught_exc) if caught_exc is not None else None,
            "mode": mode,
            "probe_only": probe_only,
            "target_ssid": target_ssid,
            "expected_bssid": expected_bssid_norm,
            "verified_bssid": verified_bssid,
            "rf_scan": rf_scan_info,
            "wlan_interface": wlan_iface,
            "local_box_wlan_ip": local_wlan_ip,
            "target_bin": target_bin_str,
            "target_ota_hashes": target_hashes,
            "target_app_img_hashes": app_hashes,
            "preflight_all_passed": bool(verify_res.get("all_passed", False)),
            "chunk_itemsize_bytes": itemsize,
            "flash_execution": flash_result,
            "wifi_temporary_profile_deleted": profile_deleted,
            "wifi_restored_to": effective_restore_profile,
            "wifi_restored_cleanly": wifi_restored,
            "restored_host_ipv4": restored_ip,
            "wifi_restoration": restoration_detail,
            "next_physical_step": (
                "诊断探测已完成并恢复原 Wi-Fi。"
                if probe_only and succeeded
                else (
                    "升级进度已达 100% 并完成缓存同步；请重新插拔一次 USB 让盒子重新挂载新 /mnt/app 分区生效。"
                    if succeeded
                    else "刷写中止并已执行临时 WLAN 配置清理与原网络恢复，请检查 error 字段后重试。"
                )
            ),
        }
        if write_receipt:
            out_receipt_p = receipt_path or (effective_fw_dir / "hw3_v404_0913_flash_receipt.json")
            out_receipt_p.parent.mkdir(parents=True, exist_ok=True)
            out_receipt_p.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return receipt


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Unified Safe Atomic OTA Flasher & Rollback for CarPlayBox_xxxx (Masno HW3 V4.0.4_0913)"
    )
    parser.add_argument("--mode", choices=("custom", "rollback"), default="custom")
    parser.add_argument("--rollback-stock", action="store_true", help="Alias for --mode rollback")
    parser.add_argument("--ssid", default=DEFAULT_TARGET_SSID, help="Target Masno HW3 Wi-Fi SSID")
    parser.add_argument("--bssid", default=DEFAULT_TARGET_BSSID, help="Expected Masno HW3 Wi-Fi BSSID")
    parser.add_argument("--no-enforce-bssid", action="store_true", help="Disable strict post-connect BSSID check")
    parser.add_argument("--restore-profile", default=DEFAULT_RESTORE_PROFILE, help="Original Wi-Fi profile to restore")
    parser.add_argument("--itemsize", type=int, default=OTA_CHUNK_ITEMSIZE, help="Chunk size (divisible by 3, <64KiB JSON)")
    parser.add_argument("--version", type=int, default=None, help="Optional UpdateServer version code override")
    parser.add_argument("--ota-bin", type=pathlib.Path, default=None, help="Optional custom OTA .bin path override")
    parser.add_argument("--stock-bin", type=pathlib.Path, default=None, help="Optional stock rollback .bin path override")
    parser.add_argument("--report-json", type=pathlib.Path, default=None, help="Optional flash receipt JSON output path")
    parser.add_argument("--pre-delay", type=float, default=0.0, help="Seconds to wait before switching Wi-Fi")
    parser.add_argument("--verify-rf-scan", action="store_true", help="Verify target BSSID in RF scan before switching")
    parser.add_argument("--probe-only", action="store_true", help="Read /getboxinfos & bridge logs without flashing")
    parser.add_argument("--dry-run", action="store_true", help="Run offline 11-gate + UpdateServer parser preflight only")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_cli_parser().parse_args(argv)
    effective_mode = "rollback" if args.rollback_stock else args.mode
    res = execute_atomic_wifi_ota_flash(
        mode=effective_mode,
        target_ssid=args.ssid,
        target_bssid=args.bssid,
        enforce_bssid=not args.no_enforce_bssid,
        restore_profile=args.restore_profile,
        version=args.version,
        itemsize=args.itemsize,
        dry_run=args.dry_run,
        probe_only=args.probe_only,
        verify_rf_scan_before_switch=args.verify_rf_scan,
        pre_switch_delay_s=args.pre_delay,
        ota_bin_path=args.ota_bin,
        stock_bin_path=args.stock_bin,
        receipt_path=args.report_json,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    if args.dry_run:
        return 0 if res.get("preflight_verified") else 1
    return 0 if res.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())
