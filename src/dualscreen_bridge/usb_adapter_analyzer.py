"""Automated Read-Only CarPlay USB Dongle & Wireless Beacon Capability Analyzer.

Inspects attached CarPlay USB hardware and nearby Apple Wireless CarPlay (`00:A0:40`)
802.11 beacons using standard read-only OS APIs (Win32 `SetupAPI` USB Hub descriptors +
`wlanapi.dll` passive BSS IE inspection on Windows; `pyusb` / `ioreg` fallback on POSIX)
to determine whether a CarPlay box supports **Volvo Instrument Cluster (DIM) Map Display**:

1. **Volvo SPA Sensus (`IHU v3.0 / v3.2`, MY2016-2021)**:
   - Pre-navigation activation (`CarConfig #223=0x02`): Verified via `CarPlayBox_xxxx` `app.log`
     (`2026/08/07`) that `OTA-IHU-wec7.local:7000` advertised `displays count = 1` (`748x480@60fps`).
   - Post-navigation activation (`CarConfig #223=0x04` + `DIM DID 0xDB50=0x00`, `2026-12-29`):
     `IHU v3.2` firmware RE (`DipoClient.dll` `AirPlay/280.33.12.2` + `DiPO.exe`) proved stock unpatched
     `DipoClient.dll` has 0 hits for `altScreen`/`viewAreas` and only accepts `streamType=110` (`748x480`),
     whereas USB-sideloaded memory hooks (`Lysview-view.log`) enable `640x384` `altScreen` (`streamType=111`)
     rendered onto `DU1` `640x480` (`464x370` safe window) over Inova `APIX2` (**纯原厂无侧载有线连接 DIM 画面形态：待实车确认**).
   - Generic single-stream OEM-port wireless adapters (`0x05AC:0x12A8`, e.g. ARMv7 Linux `HW3` platform):
     Default stock single-screen firmware forwards only the primary display (`displays[0]`, `streamType=110`),
     requiring an `LD_PRELOAD` compatibility bridge (`libaltscreen_bridge.so`) for dual-screen interoperability.
   - Android-host USB slave receivers (`0x1314:0x1520/0x1521`): Designed for aftermarket Android head units
     running host software; fixed as USB Device without USB Role Switch (`bRequest=0x51`).

2. **Volvo AAOS / Google Built-in (MY2022+, Software v2.9+)**:
   - Factory USB port natively advertises 2 displays (`mainScreen` + `altScreen` cluster
     stream `type=111`) over wired CarPlay.
   - Generic single-stream wireless adapters (`0x05AC:0x12A8` legacy accessory descriptors)
     omit the 2nd display descriptor when relaying `GET /info`, so only the center display is active by default.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import json
import platform
import re
import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path

APPLE_USB_VID = 0x05AC
APPLE_IPHONE_PIDS = (0x12A8, 0x12A9, 0x12AB)
ANDROID_SLAVE_USB_VID = 0x1314
ANDROID_SLAVE_USB_PIDS = (0x1520, 0x1521)
APPLE_CARPLAY_OUI = b"\x00\xa0\x40"

KNOWN_WIFI_OUIS: dict[str, str] = {
    "00:e0:4c": "Realtek Semiconductor (RTL8821CS/8733BS/8811CU)",
    "8c:88:2b": "Aicsemi / AIC8800D SDIO 5GHz Wi-Fi+BT Combo (HW3 Linux Platform)",
    "8c:69:69": "GOCSDK Classic BT Combo",
    "f4:3c:3b": "Wireless Combo BT/Wi-Fi Module",
    "ec:3d:fd": "Wireless Combo Module (OUI EC:3D:FD)",
    "dc:a6:32": "Broadcom / Cypress Wireless",
    "b8:27:eb": "Broadcom Wireless",
    "98:fc:84": "Realtek / Fn-Link Module",
}


@dataclass(frozen=True)
class UsbInterfaceSummary:
    config_value: int
    config_name: str
    interface_number: int
    alt_setting: int
    interface_class: int
    interface_subclass: int
    interface_protocol: int
    num_endpoints: int
    interface_name: str = ""


@dataclass(frozen=True)
class RawUsbDeviceRecord:
    hub_path: str
    port_index: int
    vid: int
    pid: int
    bcd_usb: int
    bcd_device: int
    num_configurations: int
    manufacturer: str
    product: str
    serial_number: str
    interfaces: tuple[UsbInterfaceSummary, ...] = ()


@dataclass(frozen=True)
class AppleCarPlayBeaconInfo:
    ssid: str
    bssid: str
    wifi_chip_vendor: str
    apple_ie_flags: int
    accessory_category: str
    manufacturer: str
    model: str
    protocol_version: str
    bluetooth_mac: str
    device_mac: str
    raw_ie_hex: str
    rssi_dbm: int = -50
    signal_percent: int = 100


@dataclass(frozen=True)
class CarPlayBoxAssessment:
    kind: str  # "CPC200_HOST_RECEIVER" | "OEM_PORT_WIRELESS_DONGLE" | "GENUINE_APPLE_IOS"
    display_name: str
    vid: int
    pid: int
    bcd_device_hex: str
    serial_number: str
    num_configurations: int
    usb_role_behavior: str
    supports_sensus_oem_dim_map: bool
    supports_aaos_oem_dim_map: bool
    supports_diy_dual_screen_dim_map: bool
    matched_beacon: AppleCarPlayBeaconInfo | None = None
    reasons: tuple[str, ...] = field(default_factory=tuple)
    recommended_action: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def lookup_wifi_vendor(mac: str) -> str:
    prefix = mac.lower().strip()[:8]
    return KNOWN_WIFI_OUIS.get(prefix, "Unknown Wi-Fi OUI")


def decode_apple_carplay_ie(
    ie_payload: bytes,
    ssid: str = "",
    bssid: str = "",
    rssi_dbm: int = -50,
    signal_percent: int = 100,
) -> AppleCarPlayBeaconInfo | None:
    """Decode an IEEE 802.11 Vendor Specific IE (Tag 221) with Apple OUI `00:A0:40`."""
    if len(ie_payload) < 8 or ie_payload[:3] != APPLE_CARPLAY_OUI:
        return None
    subtype = ie_payload[3]
    if subtype != 0x00:
        return None

    flags = struct.unpack_from(">I", ie_payload, 4)[0]
    pos = 8
    category = ""
    manufacturer = ""
    model = ""
    proto_ver = ""
    bt_mac = ""
    dev_mac = ""

    while pos + 2 <= len(ie_payload):
        tag = ie_payload[pos]
        tlen = ie_payload[pos + 1]
        if pos + 2 + tlen > len(ie_payload):
            break
        val = ie_payload[pos + 2 : pos + 2 + tlen]
        pos += 2 + tlen

        if tag == 0x01:
            category = val.rstrip(b"\x00").decode("utf-8", errors="replace")
        elif tag == 0x02:
            manufacturer = val.rstrip(b"\x00").decode("utf-8", errors="replace")
        elif tag == 0x03:
            model = val.rstrip(b"\x00").decode("utf-8", errors="replace")
        elif tag == 0x04:
            proto_ver = ".".join(f"{b:02d}" for b in val)
        elif tag == 0x06 and len(val) == 6:
            bt_mac = ":".join(f"{b:02X}" for b in val)
        elif tag == 0x07 and len(val) == 6:
            dev_mac = ":".join(f"{b:02X}" for b in val)

    norm_bssid = bssid.upper() if bssid else dev_mac
    return AppleCarPlayBeaconInfo(
        ssid=ssid,
        bssid=norm_bssid,
        wifi_chip_vendor=lookup_wifi_vendor(norm_bssid),
        apple_ie_flags=flags,
        accessory_category=category,
        manufacturer=manufacturer,
        model=model,
        protocol_version=proto_ver,
        bluetooth_mac=bt_mac,
        device_mac=dev_mac or norm_bssid,
        raw_ie_hex=ie_payload.hex(),
        rssi_dbm=rssi_dbm,
        signal_percent=signal_percent,
    )


def is_spoofed_iphone_usb_dongle(bcd_device: int, serial_number: str) -> bool:
    """Distinguish OEM-port CarPlay boxes spoofing `05AC:12A8` from genuine modern iPhones.

    Real modern iPhones (iPhone XS and newer) use a 24-character Apple Silicon UDID
    (`00008xxx-...`) and report `bcdDevice >= 0x1100` matching modern hardware revisions.
    Linux CarPlay proxy dongles reuse hardcoded legacy iOS 9/10 gadget templates such as
    `bcdDevice = 0x0903` or `0x1001` with static 32-char or 40-char hex serial strings.
    """
    sn = serial_number.strip()
    if sn.upper().startswith("00008") and len(sn) in (24, 25):
        return False
    if bcd_device in (0x0903, 0x1001, 0x0702, 0x0800, 0x1000):
        return True
    if bcd_device <= 0x1099 and bool(re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}", sn)):
        return True
    return False


def _match_beacon_for_usb_dongle(
    dev: RawUsbDeviceRecord,
    beacon_list: list[AppleCarPlayBeaconInfo],
) -> AppleCarPlayBeaconInfo | None:
    """Safely correlate an 802.11 `00:A0:40` beacon with a USB `05AC:12A8` dongle.

    When multiple wireless CarPlay beacons coexist in RF range (e.g. a neighbor's
    `NeighborBox_xx` alongside the attached `CarPlayBox_xxxx`), never blindly bind
    `beacon_list[0]` by RSSI/manufacturer alone unless only 1 beacon is present or
    an identifier token correlates directly.
    """
    if not beacon_list:
        return None
    if len(beacon_list) == 1:
        return beacon_list[0]

    haystack = f"{dev.serial_number} {dev.product} {dev.manufacturer}".lower()
    for b in beacon_list:
        ssid_tail = b.ssid.lower().split("_")[-1] if "_" in b.ssid else ""
        bssid_compact = b.bssid.lower().replace(":", "")
        bt_compact = b.bluetooth_mac.lower().replace(":", "")
        if (ssid_tail and len(ssid_tail) >= 4 and ssid_tail in haystack) or (
            bssid_compact and bssid_compact in haystack
        ) or (bt_compact and bt_compact in haystack):
            return b
    return None


SUPPORTED_REPORT_LANGS = ("zh", "en", "zh-TW", "sv", "de")


def _is_english_family(lang: str) -> bool:
    return lang in ("en", "sv", "de")


def classify_carplay_usb_device(
    dev: RawUsbDeviceRecord,
    beacons: list[AppleCarPlayBeaconInfo] | None = None,
    *,
    lang: str = "zh",
) -> CarPlayBoxAssessment | None:
    """Classify a USB device and evaluate Volvo Sensus / AAOS / Dual-Screen DIM Map compatibility."""
    beacon_list = beacons or []
    use_en = _is_english_family(lang)

    if dev.vid == ANDROID_SLAVE_USB_VID and dev.pid in ANDROID_SLAVE_USB_PIDS:
        return CarPlayBoxAssessment(
            kind="ANDROID_HOST_SLAVE_RECEIVER",
            display_name=(
                f"Android-Host USB-Slave Receiver ({dev.product or 'USB Slave'})"
                if use_en
                else f"后装 Android 主机专用 USB 从设备接收器 ({dev.product or 'USB Slave'})"
            ),
            vid=dev.vid,
            pid=dev.pid,
            bcd_device_hex=f"0x{dev.bcd_device:04X}",
            serial_number=dev.serial_number,
            num_configurations=dev.num_configurations,
            usb_role_behavior=(
                "Fixed USB Device (designed for aftermarket Android USB Host apps; no OEM-port Role Switch)"
                if use_en
                else "固定为 USB Device（专为后装 Android USB Host 主机应用设计，无原车口 Role Switch）"
            ),
            supports_sensus_oem_dim_map=False,
            supports_aaos_oem_dim_map=False,
            supports_diy_dual_screen_dim_map=False,
            matched_beacon=beacon_list[0] if len(beacon_list) == 1 else None,
            reasons=(
                (
                    "Designed as a USB-Slave peripheral for aftermarket Android head-unit host software; target USB role differs from factory Role-Switch ports.",
                )
                if use_en
                else (
                    "属于面向后装 Android 车机宿主应用设计的 USB 从设备接收模块，与原车 Role-Switch 主机口适用场景不同。",
                )
            ),
            recommended_action=(
                "Applicable to aftermarket Android head units with matching host software, not factory WinCE Role-Switch USB ports (see docs/TECHNICAL_SOLUTION.en.md)."
                if use_en
                else "该设备适用于已安装对应宿主软件的后装 Android 主机，不适用于原车 WinCE Role-Switch USB 接口（详见 docs/TECHNICAL_SOLUTION.md）。"
            ),
        )

    if dev.vid == APPLE_USB_VID and dev.pid in APPLE_IPHONE_PIDS:
        if is_spoofed_iphone_usb_dongle(dev.bcd_device, dev.serial_number):
            matched = _match_beacon_for_usb_dongle(dev, beacon_list)
            if matched and (matched.manufacturer or matched.model):
                brand_tag = f"{matched.manufacturer} {matched.model} ({matched.ssid}, v{matched.protocol_version})"
            elif matched and matched.ssid:
                brand_tag = (
                    f"OEM-Port Linux Wireless Adapter ({matched.ssid}, {matched.wifi_chip_vendor})"
                    if use_en
                    else f"原车口 Linux 无线转换盒 ({matched.ssid}, {matched.wifi_chip_vendor})"
                )
            else:
                brand_tag = (
                    "OEM-Port Linux Wireless Adapter (05AC:12A8 Accessory Mode)"
                    if use_en
                    else "原车口 Linux 无线转换盒 (05AC:12A8 配件兼容枚举态)"
                )

            if use_en:
                rf_note = (
                    f"Detected {len(beacon_list)} nearby 00:A0:40 wireless beacons "
                    f"({', '.join(b.ssid or b.bssid for b in beacon_list)}); passive USB descriptors do not carry Wi-Fi MACs, leaving hotspot binding ambiguous."
                    if (not matched and len(beacon_list) > 1)
                    else f"Enumerates with accessory-compatible USB descriptors (VID=0x05AC, PID=0x12A8, bcdDevice=0x{dev.bcd_device:04X}, {dev.num_configurations} configurations)."
                )
            else:
                rf_note = (
                    f"环境内同时检测到 {len(beacon_list)} 个 Apple 00:A0:40 无线热点 "
                    f"({', '.join(b.ssid or b.bssid for b in beacon_list)})；因被动 USB 描述符不含 Wi-Fi MAC，未强行绑定单一热点以免误判邻近设备。"
                    if (not matched and len(beacon_list) > 1)
                    else f"USB 枚举为原车口兼容配件描述符 (VID=0x05AC, PID=0x12A8, bcdDevice=0x{dev.bcd_device:04X})，含 {dev.num_configurations} 个配置描述符。"
                )

            return CarPlayBoxAssessment(
                kind="OEM_PORT_WIRELESS_DONGLE",
                display_name=brand_tag,
                vid=dev.vid,
                pid=dev.pid,
                bcd_device_hex=f"0x{dev.bcd_device:04X}",
                serial_number=dev.serial_number,
                num_configurations=dev.num_configurations,
                usb_role_behavior=(
                    "Accessory enumeration -> switches to USB Host upon bRequest=0x51 Role Switch; stock firmware targets single-screen head units by default"
                    if use_en
                    else "原车口配件枚举 -> 响应 bRequest=0x51 Role Switch 后切换为 USB Host，公版固件默认面向单屏主机仅转发单路主屏流"
                ),
                supports_sensus_oem_dim_map=False,
                supports_aaos_oem_dim_map=False,
                supports_diy_dual_screen_dim_map=False,
                matched_beacon=matched,
                reasons=(
                    (
                        rf_note,
                        "[Single-Stream Stock Compatibility Note]: Conventional stock firmware omits secondary display paths at 4 points: "
                        "(1) GET /info extracts primary scalar dimensions without 320.x root enabledFeatures; "
                        "(2) default stream dispatch does not map streamType=111 (AltScreen); "
                        "(3) rebuilt wireless 0x1D01 omits optional Parameter 29 & 0x520x messages; "
                        "(4) forceKeyFrame refreshes only the primary screen.",
                        "[Dual-Screen Interoperability Requirement]: Requires both a head-unit dual-display receiver extension and the 9-symbol LD_PRELOAD compatibility bridge on a supported ARMv7 Linux adapter.",
                    )
                    if use_en
                    else (
                        rf_note,
                        "【公版单流转换盒协议兼容性说明】：常规固件默认面向单屏主机设计，在四个环节未包含副屏路径——"
                        "① GET /info 仅上报首屏宽高且未包含 320.x enabledFeatures；"
                        "② 流建立入口默认未映射 streamType=111 (AltScreen)；"
                        "③ 无线侧重建 0x1D01 默认未包含可选的 Parameter 29 与 0x520x 路线引导消息；"
                        "④ forceKeyFrame 转发默认仅刷新主屏。",
                        "【双屏互操作性适配条件】：需在车机端启用双屏接收扩展的同时，在兼容的 ARMv7 Linux 转换盒端挂载 9 符号 LD_PRELOAD 桥接库方可同步建立副屏画面。",
                    )
                ),
                recommended_action=(
                    "For compatible ARMv7 Linux (HW3 architecture) adapters, back up your own stock image first and consult docs/TECHNICAL_SOLUTION.en.md on a regulated 5V desktop bench."
                    if use_en
                    else "若为兼容的 ARMv7 Linux (HW3 架构) 转换盒，可在备份本人自有设备原厂镜像后，在桌面稳压台架参考 docs/TECHNICAL_SOLUTION.md 验证 LD_PRELOAD 双屏兼容桥接层。"
                ),
            )

        return CarPlayBoxAssessment(
            kind="GENUINE_APPLE_IOS",
            display_name=(
                f"Genuine Apple iPhone ({dev.serial_number})"
                if use_en
                else f"Apple iPhone 真机 ({dev.serial_number})"
            ),
            vid=dev.vid,
            pid=dev.pid,
            bcd_device_hex=f"0x{dev.bcd_device:04X}",
            serial_number=dev.serial_number,
            num_configurations=dev.num_configurations,
            usb_role_behavior=(
                "Native iOS dual-display source (supports mainScreen type=110 + altScreen type=111 & iAP2 0x52xx RouteGuidance)"
                if use_en
                else "原生 iOS CarPlay 双屏源 (支持 mainScreen type=110 + altScreen type=111 及 iAP2 0x52xx RouteGuidance)"
            ),
            supports_sensus_oem_dim_map=False,
            supports_aaos_oem_dim_map=True,
            supports_diy_dual_screen_dim_map=True,
            matched_beacon=None,
            reasons=(
                (
                    "Identified as a genuine iPhone over wired USB.",
                    "Natively supports instrument cluster secondary map stream (altScreen / type=111) on MY2022+ Volvo AAOS (v2.9+).",
                    "On Volvo SPA Sensus IHU v3.2 (#223=0x04), renders 640x384 H.264 onto 12.3-inch DIM DU1 (640x480) when paired with a user-space dual-display receiver extension.",
                )
                if use_en
                else (
                    "识别为真实 Apple Silicon iPhone 有线连接。",
                    "在 2022+ 沃尔沃 AAOS (v2.9+) 上有线直连支持原生 CarPlay 仪表盘副屏地图流 (altScreen / type=111)。",
                    "在 2020 款沃尔沃 S90 (Sensus IHU v3.2) 上：原厂 DipoClient.dll 无 altScreen (111) 支持（纯原厂无侧载有线 DIM 形态：待实车确认）；"
                    "当车机挂载侧载钩子时，实车 Lysview-view.log 已证实有线 iPhone 推送 640x384 H.264 硬解上屏 12.3 寸仪表 DU1 640x480。",
                )
            ),
            recommended_action=(
                "Ready for wired dual-display verification on AAOS or Sensus IHU v3.2 (#223=0x04 + user-space dual-display extension)."
                if use_en
                else "在 AAOS 车型可直接有线投屏仪表；在 2020 S90 (Sensus IHU v3.2, #223=0x04) 上配合车机端侧载双屏钩子即可通过扶手箱白框 USB 口有线直连输出左侧 12.3 寸 DIM 仪表地图。"
            ),
        )

    return None


# ---------------------------------------------------------------------------
# Platform Read-Only Hardware Scanners (Windows Native ctypes + Fallback)
# ---------------------------------------------------------------------------


def scan_windows_wlan_carplay_beacons(force_refresh: bool = False) -> list[AppleCarPlayBeaconInfo]:
    """Passively read cached 802.11 BSS Beacon IEs via `wlanapi.dll` without changing Wi-Fi state."""
    if platform.system() != "Windows":
        return []
    try:
        from ctypes import wintypes

        wlanapi = ctypes.WinDLL("wlanapi")

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class WLAN_INTERFACE_INFO(ctypes.Structure):
            _fields_ = [
                ("InterfaceGuid", GUID),
                ("strInterfaceDescription", ctypes.c_wchar * 256),
                ("isState", wintypes.DWORD),
            ]

        class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
            _fields_ = [
                ("dwNumberOfItems", wintypes.DWORD),
                ("dwIndex", wintypes.DWORD),
                ("InterfaceInfo", WLAN_INTERFACE_INFO * 1),
            ]

        wlanapi.WlanFreeMemory.argtypes = [ctypes.c_void_p]
        wlanapi.WlanCloseHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]

        found: list[AppleCarPlayBeaconInfo] = []
        seen_bssids: set[str] = set()
        h_client = wintypes.HANDLE()
        neg_ver = wintypes.DWORD()
        if wlanapi.WlanOpenHandle(2, None, ctypes.byref(neg_ver), ctypes.byref(h_client)) != 0:
            return []
        try:
            p_if_list = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
            if wlanapi.WlanEnumInterfaces(h_client, None, ctypes.byref(p_if_list)) != 0:
                return []
            try:
                if p_if_list.contents.dwNumberOfItems == 0:
                    return []
                guid = GUID()
                ctypes.memmove(ctypes.byref(guid), ctypes.byref(p_if_list.contents.InterfaceInfo[0].InterfaceGuid), ctypes.sizeof(GUID))
            finally:
                if p_if_list:
                    wlanapi.WlanFreeMemory(ctypes.cast(p_if_list, ctypes.c_void_p))

            def _collect_from_cache() -> None:
                pp_bss = ctypes.c_void_p()
                if wlanapi.WlanGetNetworkBssList(h_client, ctypes.byref(guid), None, 0, False, None, ctypes.byref(pp_bss)) != 0:
                    return
                try:
                    total_size, num_items = struct.unpack_from("<II", ctypes.string_at(pp_bss, 8), 0)
                    raw_bss = ctypes.string_at(pp_bss, total_size)
                    entry_size = 360
                    for i in range(num_items):
                        estart = 8 + i * entry_size
                        if estart + entry_size > total_size:
                            break
                        ssid_len = struct.unpack_from("<I", raw_bss, estart)[0]
                        if ssid_len > 32:
                            continue
                        ssid = raw_bss[estart + 4 : estart + 4 + ssid_len].decode("utf-8", errors="replace")
                        bssid = ":".join(f"{b:02X}" for b in raw_bss[estart + 40 : estart + 46])
                        rssi_dbm, link_qual = struct.unpack_from("<iI", raw_bss, estart + 56)
                        ie_off, ie_sz = struct.unpack_from("<II", raw_bss, estart + 352)
                        for base in (estart, 0):
                            if 0 <= base + ie_off and base + ie_off + ie_sz <= total_size and 4 <= ie_sz <= 2048:
                                ies = raw_bss[base + ie_off : base + ie_off + ie_sz]
                                if len(ies) >= 2 and ies[0] == 0 and ies[1] == ssid_len:
                                    p = 0
                                    while p + 2 <= len(ies):
                                        eid, elen = ies[p], ies[p + 1]
                                        edata = ies[p + 2 : p + 2 + elen]
                                        p += 2 + elen
                                        if eid == 221 and edata.startswith(APPLE_CARPLAY_OUI):
                                            parsed = decode_apple_carplay_ie(
                                                edata,
                                                ssid=ssid,
                                                bssid=bssid,
                                                rssi_dbm=rssi_dbm,
                                                signal_percent=min(100, int(link_qual)),
                                            )
                                            if parsed is not None and parsed.bssid not in seen_bssids:
                                                seen_bssids.add(parsed.bssid)
                                                found.append(parsed)
                                    break
                finally:
                    if pp_bss.value:
                        wlanapi.WlanFreeMemory(pp_bss)

            _collect_from_cache()
            if force_refresh or not found:
                import time as _time

                wlanapi.WlanScan(h_client, ctypes.byref(guid), None, None, None)
                _time.sleep(1.4)
                _collect_from_cache()
            found.sort(key=lambda b: (b.rssi_dbm, bool(b.manufacturer)), reverse=True)
        finally:
            wlanapi.WlanCloseHandle(h_client, None)
        return found
    except Exception:
        return []


def scan_windows_usb_carplay_devices() -> list[RawUsbDeviceRecord]:
    """Read raw USB Device, Configuration & String Descriptors directly from Windows USB Hubs."""
    if platform.system() != "Windows":
        return []
    try:
        from ctypes import wintypes

        setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("InterfaceClassGuid", GUID),
                ("Flags", wintypes.DWORD),
                ("Reserved", ctypes.c_void_p),
            ]

        guid_hub = GUID(0xF18A0E88, 0xC30C, 0x11D0, (ctypes.c_ubyte * 8)(0x88, 0x15, 0x00, 0xA0, 0xC9, 0x06, 0xBE, 0xD8))
        setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
        setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wintypes.LPCWSTR, wintypes.HWND, wintypes.DWORD]
        setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(GUID),
            wintypes.DWORD,
            ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
        ]
        setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        ]
        setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
        kernel32.CreateFileW.restype = ctypes.c_void_p
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        kernel32.DeviceIoControl.restype = wintypes.BOOL
        kernel32.DeviceIoControl.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        ]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

        ioctl_node_info = 0x00220408
        ioctl_conn_info_ex = 0x00220448
        ioctl_get_desc = 0x00220410

        def get_desc(h_hub: int, port: int, desc_type: int, desc_idx: int, lang: int = 0, size: int = 512) -> bytes | None:
            buf = ctypes.create_string_buffer(12 + size)
            w_val = (desc_type << 8) | desc_idx
            struct.pack_into("<IBBHHH", buf, 0, port, 0x80, 0x06, w_val, lang, size)
            ret = wintypes.DWORD()
            ok = kernel32.DeviceIoControl(h_hub, ioctl_get_desc, buf, 12 + size, buf, 12 + size, ctypes.byref(ret), None)
            if not ok or ret.value <= 12:
                return None
            return buf.raw[12 : ret.value]

        def get_str(h_hub: int, port: int, idx: int) -> str:
            if idx == 0:
                return ""
            raw = get_desc(h_hub, port, 3, idx, 0x0409, 256)
            if not raw or len(raw) < 2:
                return ""
            return raw[2 : raw[0]].decode("utf-16le", errors="replace").strip("\x00")

        devices: list[RawUsbDeviceRecord] = []
        h_dev_info = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid_hub), None, None, 0x12)
        if not h_dev_info or h_dev_info == 0xFFFFFFFFFFFFFFFF:
            return []

        try:
            idx = 0
            while True:
                did = SP_DEVICE_INTERFACE_DATA()
                did.cbSize = ctypes.sizeof(SP_DEVICE_INTERFACE_DATA)
                if not setupapi.SetupDiEnumDeviceInterfaces(h_dev_info, None, ctypes.byref(guid_hub), idx, ctypes.byref(did)):
                    break
                idx += 1
                req = wintypes.DWORD()
                setupapi.SetupDiGetDeviceInterfaceDetailW(h_dev_info, ctypes.byref(did), None, 0, ctypes.byref(req), None)
                if req.value == 0:
                    continue
                detail_buf = ctypes.create_string_buffer(req.value)
                struct.pack_into("<I", detail_buf, 0, 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6)
                if not setupapi.SetupDiGetDeviceInterfaceDetailW(h_dev_info, ctypes.byref(did), detail_buf, req.value, None, None):
                    continue
                hub_path = ctypes.wstring_at(ctypes.addressof(detail_buf) + 4)
                h_hub = kernel32.CreateFileW(hub_path, 0xC0000000, 3, None, 3, 0, None)
                if h_hub in (-1, 0xFFFFFFFFFFFFFFFF, None):
                    continue
                try:
                    node_buf = ctypes.create_string_buffer(128)
                    ret = wintypes.DWORD()
                    if not kernel32.DeviceIoControl(h_hub, ioctl_node_info, node_buf, 128, node_buf, 128, ctypes.byref(ret), None):
                        continue
                    num_ports = node_buf.raw[6]
                    for port in range(1, num_ports + 1):
                        conn_buf = ctypes.create_string_buffer(256)
                        struct.pack_into("<I", conn_buf, 0, port)
                        if not kernel32.DeviceIoControl(
                            h_hub, ioctl_conn_info_ex, conn_buf, 256, conn_buf, 256, ctypes.byref(ret), None
                        ):
                            continue
                        (
                            _bl,
                            _bt,
                            bcd_usb,
                            _bc,
                            _bs,
                            _bp,
                            _mp0,
                            vid,
                            pid,
                            bcd_dev,
                            i_mfg,
                            i_prod,
                            i_ser,
                            b_num_cfg,
                        ) = struct.unpack("<BBHBBBBHHHBBBB", conn_buf.raw[4:22])
                        if vid not in (APPLE_USB_VID, ANDROID_SLAVE_USB_VID):
                            continue
                        mfg = get_str(h_hub, port, i_mfg)
                        prod = get_str(h_hub, port, i_prod)
                        ser = get_str(h_hub, port, i_ser)
                        intfs: list[UsbInterfaceSummary] = []
                        for cfg_i in range(b_num_cfg):
                            hdr = get_desc(h_hub, port, 2, cfg_i, 0, 9)
                            if not hdr or len(hdr) < 9:
                                continue
                            total_len = struct.unpack_from("<H", hdr, 2)[0]
                            cfg = get_desc(h_hub, port, 2, cfg_i, 0, total_len)
                            if not cfg or len(cfg) < 9:
                                continue
                            _, _, _, _, cfg_val, i_cfg, _, _ = struct.unpack_from("<BBHBBBBB", cfg, 0)
                            cfg_name = get_str(h_hub, port, i_cfg)
                            pos = 0
                            while pos + 2 <= len(cfg):
                                dl = cfg[pos]
                                if dl == 0:
                                    break
                                dt_code = cfg[pos + 1]
                                if dt_code == 4 and pos + 9 <= len(cfg):
                                    _, _, inum, ialt, nep, icls, isub, iproto, i_intf = struct.unpack_from(
                                        "<BBBBBBBBB", cfg, pos
                                    )
                                    intfs.append(
                                        UsbInterfaceSummary(
                                            config_value=cfg_val,
                                            config_name=cfg_name,
                                            interface_number=inum,
                                            alt_setting=ialt,
                                            interface_class=icls,
                                            interface_subclass=isub,
                                            interface_protocol=iproto,
                                            num_endpoints=nep,
                                            interface_name=get_str(h_hub, port, i_intf),
                                        )
                                    )
                                pos += dl
                        devices.append(
                            RawUsbDeviceRecord(
                                hub_path=hub_path,
                                port_index=port,
                                vid=vid,
                                pid=pid,
                                bcd_usb=bcd_usb,
                                bcd_device=bcd_dev,
                                num_configurations=b_num_cfg,
                                manufacturer=mfg,
                                product=prod,
                                serial_number=ser,
                                interfaces=tuple(intfs),
                            )
                        )
                finally:
                    kernel32.CloseHandle(h_hub)
        finally:
            setupapi.SetupDiDestroyDeviceInfoList(h_dev_info)
        return devices
    except Exception:
        return []


def scan_carplay_boxes(force_wifi_refresh: bool = False, *, lang: str = "zh") -> dict[str, object]:
    """Perform a complete read-only USB + Wireless CarPlay Beacon scan and assessment."""
    beacons = scan_windows_wlan_carplay_beacons(force_refresh=force_wifi_refresh)
    usb_records = scan_windows_usb_carplay_devices()

    assessments: list[CarPlayBoxAssessment] = []
    for rec in usb_records:
        assessed = classify_carplay_usb_device(rec, beacons=beacons, lang=lang)
        if assessed is not None:
            assessments.append(assessed)

    return {
        "scanned_at": dt.datetime.now().isoformat(timespec="seconds"),
        "host_os": platform.system(),
        "lang": lang,
        "usb_device_count": len(assessments),
        "wireless_carplay_beacons": [asdict(b) for b in beacons],
        "assessments": [a.to_dict() for a in assessments],
    }


_REPORT_UI: dict[str, dict[str, str]] = {
    "zh": {
        "title": "# 无线转换盒硬件特征与沃尔沃仪表盘（DIM）双屏兼容性只读分析报告",
        "scanned_at": "扫描时间",
        "usb_count": "检测到相关 USB 设备数",
        "none_found": "> 当前未检测到已插入的兼容测试设备（支持检测 `0x1314:0x1520/1521` 与 `0x05AC:0x12A8`）。",
        "yes": "✅ 支持",
        "no": "❌ 默认不支持",
        "device": "设备",
        "kind": "识别架构类型",
        "usb_id": "USB 标识",
        "cfgs": "配置数",
        "serial": "USB 序列号描述符",
        "role": "USB 角色行为",
        "hotspot": "无线 5GHz 热点",
        "signal": "信号",
        "ie_decode": "Apple `00:A0:40` 信标解码",
        "mfg": "厂商",
        "model": "型号",
        "proto": "协议版本",
        "bt_mac": "蓝牙 MAC",
        "undeclared": "未声明",
        "matrix_h": "### 沃尔沃液晶仪表盘（DIM）副屏地图兼容性矩阵",
        "col_target": "目标平台与接入方式",
        "col_support": "仪表盘副屏地图",
        "row_sensus": "**沃尔沃 Sensus 原厂无扩展 USB 口**（2016–2021 SPA `IHU v3.0/v3.2`）",
        "row_aaos": "**沃尔沃 AAOS 原厂 USB 口**（2022+ Google Built-in v2.9+）",
        "row_ext": "**Sensus 双屏扩展协同模式**（`#223=0x04` + 用户态双屏接收）",
        "reasons_h": "### 协议层兼容性依据",
        "action_h": "### 参考说明",
        "beacons_h": "## 空间内捕获到的 802.11 (`00:A0:40`) 无线转换盒热点",
        "b_cols": "| SSID | BSSID | 信号强度 | 芯片 OUI | 厂商 / 型号 / 协议版本 | 蓝牙 MAC |",
    },
    "zh-TW": {
        "title": "# 無線轉換盒硬體特徵與 Volvo 液晶儀錶（DIM）雙螢幕相容性唯讀分析報告",
        "scanned_at": "掃描時間",
        "usb_count": "偵測到相關 USB 裝置數",
        "none_found": "> 目前未偵測到已插入的相容測試裝置（支援偵測 `0x1314:0x1520/1521` 與 `0x05AC:0x12A8`）。",
        "yes": "✅ 支援",
        "no": "❌ 預設不支援",
        "device": "裝置",
        "kind": "識別架構類型",
        "usb_id": "USB 標識",
        "cfgs": "組態數",
        "serial": "USB 序號描述元",
        "role": "USB 角色行為",
        "hotspot": "無線 5GHz 熱點",
        "signal": "訊號",
        "ie_decode": "Apple `00:A0:40` 信標解碼",
        "mfg": "廠商",
        "model": "型號",
        "proto": "協定版本",
        "bt_mac": "藍牙 MAC",
        "undeclared": "未聲明",
        "matrix_h": "### Volvo 液晶儀錶（DIM）副螢幕地圖相容性矩陣",
        "col_target": "目標平台與接入方式",
        "col_support": "儀錶副螢幕地圖",
        "row_sensus": "**Volvo Sensus 原廠無擴展 USB 口**（2016–2021 SPA `IHU v3.0/v3.2`）",
        "row_aaos": "**Volvo AAOS 原廠 USB 口**（2022+ Google Built-in v2.9+）",
        "row_ext": "**Sensus 雙螢幕擴展協同模式**（`#223=0x04` + 使用者空間接收擴展）",
        "reasons_h": "### 協定層相容性依據",
        "action_h": "### 參考說明",
        "beacons_h": "## 空間內擷取到的 802.11 (`00:A0:40`) 無線熱點",
        "b_cols": "| SSID | BSSID | 訊號強度 | 晶片 OUI | 廠商 / 型號 / 協定版本 | 藍牙 MAC |",
    },
    "en": {
        "title": "# Read-Only Wireless Adapter & Volvo DIM Instrument Cluster Interoperability Report",
        "scanned_at": "Scanned At",
        "usb_count": "Detected Candidate USB Devices",
        "none_found": "> No compatible USB test device currently attached (scans `0x1314:0x1520/1521` and `0x05AC:0x12A8`).",
        "yes": "✅ Supported",
        "no": "❌ Not Supported by Default",
        "device": "Device",
        "kind": "Architecture Class",
        "usb_id": "USB Descriptors",
        "cfgs": "Configurations",
        "serial": "USB Serial Descriptor",
        "role": "USB Role Behavior",
        "hotspot": "5GHz Wireless AP",
        "signal": "Signal",
        "ie_decode": "Apple `00:A0:40` Beacon IE",
        "mfg": "Vendor",
        "model": "Model",
        "proto": "Protocol",
        "bt_mac": "BT MAC",
        "undeclared": "Undeclared",
        "matrix_h": "### Volvo Digital Instrument Module (DIM) Secondary Map Compatibility Matrix",
        "col_target": "Target Vehicle Platform & Connection Mode",
        "col_support": "Cluster Secondary Map",
        "row_sensus": "**Stock Unextended Volvo Sensus USB Port** (2016–2021 SPA `IHU v3.0/v3.2`)",
        "row_aaos": "**Factory Volvo AAOS USB Port** (2022+ Google Built-in v2.9+)",
        "row_ext": "**Sensus Dual-Display Extension Mode** (`#223=0x04` + User-Space Receiver)",
        "reasons_h": "### Protocol Interoperability Findings",
        "action_h": "### Reference Notes",
        "beacons_h": "## Nearby 802.11 (`00:A0:40`) Wireless Adapter Beacons",
        "b_cols": "| SSID | BSSID | Signal | Chipset OUI | Vendor / Model / Version | Bluetooth MAC |",
    },
    "sv": {
        "title": "# Skrivskyddad Interoperabilitetsrapport för Trådlös Adapter & Volvo Förardisplay (DIM)",
        "scanned_at": "Skanningstid",
        "usb_count": "Identifierade USB-enheter",
        "none_found": "> Ingen kompatibel USB-testenhet är ansluten (`0x1314:0x1520/1521` och `0x05AC:0x12A8`).",
        "yes": "✅ Stöds",
        "no": "❌ Stöds ej som standard",
        "device": "Enhet",
        "kind": "Arkitekturklass",
        "usb_id": "USB-deskriptorer",
        "cfgs": "Konfigurationer",
        "serial": "USB-serienummer",
        "role": "USB-rollbeteende",
        "hotspot": "5 GHz Trådlös AP",
        "signal": "Signal",
        "ie_decode": "Apple `00:A0:40` Beacon IE",
        "mfg": "Tillverkare",
        "model": "Modell",
        "proto": "Protokoll",
        "bt_mac": "BT MAC",
        "undeclared": "Ej angiven",
        "matrix_h": "### Kompatibilitetsmatris för Sekundär Kartvy i Förardisplay (DIM)",
        "col_target": "Plattform & Anslutningsläge",
        "col_support": "Kartvy i Förardisplay",
        "row_sensus": "**Original Volvo Sensus USB-port utan tillägg** (2016–2021 SPA `IHU v3.0/v3.2`)",
        "row_aaos": "**Original Volvo AAOS USB-port** (2022+ Google Built-in v2.9+)",
        "row_ext": "**Sensus Dubbelskärmsläge** (`#223=0x04` + Användarutrymmestillägg)",
        "reasons_h": "### Protokollanalys",
        "action_h": "### Teknisk Referens",
        "beacons_h": "## Identifierade 802.11 (`00:A0:40`) Trådlösa Fyrar i Närheten",
        "b_cols": "| SSID | BSSID | Signal | Chipset OUI | Tillverkare / Modell / Version | Bluetooth MAC |",
    },
    "de": {
        "title": "# Schreibgeschützter Interoperabilitätsbericht: Drahtloser Adapter & Volvo Kombiinstrument (DIM)",
        "scanned_at": "Scan-Zeitpunkt",
        "usb_count": "Erkannte USB-Geräte",
        "none_found": "> Aktuell ist kein kompatibles USB-Testgerät angeschlossen (`0x1314:0x1520/1521` und `0x05AC:0x12A8`).",
        "yes": "✅ Unterstützt",
        "no": "❌ Standardmäßig nicht unterstützt",
        "device": "Gerät",
        "kind": "Architekturklasse",
        "usb_id": "USB-Deskriptoren",
        "cfgs": "Konfigurationen",
        "serial": "USB-Seriennummer",
        "role": "USB-Rollenverhalten",
        "hotspot": "5-GHz-WLAN-AP",
        "signal": "Signal",
        "ie_decode": "Apple `00:A0:40` Beacon IE",
        "mfg": "Hersteller",
        "model": "Modell",
        "proto": "Protokoll",
        "bt_mac": "BT MAC",
        "undeclared": "Nicht angegeben",
        "matrix_h": "### Kompatibilitätsmatrix für Sekundäre Kartenanzeige im Kombiinstrument (DIM)",
        "col_target": "Zielplattform & Verbindungsmodus",
        "col_support": "DIM-Kartenanzeige",
        "row_sensus": "**Unmodifizierter Volvo Sensus USB-Port** (2016–2021 SPA `IHU v3.0/v3.2`)",
        "row_aaos": "**Werkseitiger Volvo AAOS USB-Port** (2022+ Google Built-in v2.9+)",
        "row_ext": "**Sensus Dual-Screen-Erweiterungsmodus** (`#223=0x04` + User-Space-Empfänger)",
        "reasons_h": "### Protokollbefunde",
        "action_h": "### Referenzhinweise",
        "beacons_h": "## Erkannte 802.11 (`00:A0:40`) Drahtlos-Beacons in Reichweite",
        "b_cols": "| SSID | BSSID | Signal | Chipsatz-OUI | Hersteller / Modell / Version | Bluetooth MAC |",
    },
}


def format_analysis_markdown(bundle: dict[str, object], *, lang: str | None = None) -> str:
    """Format scan results as a localized diagnostic Markdown report (`zh`, `en`, `zh-TW`, `sv`, `de`)."""
    resolved_lang = str(lang or bundle.get("lang") or "zh")
    ui = _REPORT_UI.get(resolved_lang, _REPORT_UI["zh"])
    lines = [
        ui["title"],
        "",
        f"- **{ui['scanned_at']}**: `{bundle.get('scanned_at')}`",
        f"- **{ui['usb_count']}**: `{bundle.get('usb_device_count')}`",
        "",
    ]

    assessments = bundle.get("assessments", [])
    assert isinstance(assessments, list)
    if not assessments:
        lines.append(ui["none_found"])
        return "\n".join(lines)

    for idx, item in enumerate(assessments, start=1):
        assert isinstance(item, dict)
        b_sensus = ui["yes"] if item["supports_sensus_oem_dim_map"] else ui["no"]
        b_aaos = ui["yes"] if item["supports_aaos_oem_dim_map"] else ui["no"]
        b_diy = ui["yes"] if item["supports_diy_dual_screen_dim_map"] else ui["no"]

        lines.extend(
            [
                f"## {ui['device']} #{idx}: {item['display_name']}",
                "",
                f"- **{ui['kind']}**: `{item['kind']}`",
                f"- **{ui['usb_id']}**: `VID=0x{int(item['vid']):04X}`, `PID=0x{int(item['pid']):04X}`, "
                f"`bcdDevice={item['bcd_device_hex']}`, {ui['cfgs']} `{item['num_configurations']}`",
                f"- **{ui['serial']}**: `{item['serial_number']}`",
                f"- **{ui['role']}**: {item['usb_role_behavior']}",
            ]
        )
        beacon = item.get("matched_beacon")
        if isinstance(beacon, dict):
            lines.extend(
                [
                    f"- **{ui['hotspot']}**: SSID `{beacon['ssid']}` / BSSID `{beacon['bssid']}` "
                    f"({beacon['wifi_chip_vendor']}, {ui['signal']} `{beacon.get('signal_percent', '--')}%` / `{beacon.get('rssi_dbm', '--')} dBm`)",
                    f"- **{ui['ie_decode']}**: {ui['mfg']} `{beacon['manufacturer'] or ui['undeclared']}` · "
                    f"{ui['model']} `{beacon['model'] or ui['undeclared']}` · "
                    f"{ui['proto']} `{beacon['protocol_version'] or '--'}` · {ui['bt_mac']} `{beacon['bluetooth_mac'] or '--'}`",
                ]
            )

        lines.extend(
            [
                "",
                ui["matrix_h"],
                "",
                f"| {ui['col_target']} | {ui['col_support']} |",
                "| :--- | :---: |",
                f"| {ui['row_sensus']} | {b_sensus} |",
                f"| {ui['row_aaos']} | {b_aaos} |",
                f"| {ui['row_ext']} | {b_diy} |",
                "",
                ui["reasons_h"],
            ]
        )
        reasons = item.get("reasons", ())
        if isinstance(reasons, (list, tuple)):
            for r in reasons:
                lines.append(f"- {r}")

        lines.extend(
            [
                "",
                f"{ui['action_h']}\n> {item['recommended_action']}",
                "",
            ]
        )

    beacons = bundle.get("wireless_carplay_beacons", [])
    if isinstance(beacons, list) and beacons:
        lines.extend(
            [
                ui["beacons_h"],
                "",
                ui["b_cols"],
                "| :--- | :--- | :---: | :--- | :--- | :--- |",
            ]
        )
        for b in beacons:
            if isinstance(b, dict):
                mmv = f"{b.get('manufacturer') or '--'} / {b.get('model') or '--'} ({b.get('protocol_version') or '--'})"
                lines.append(
                    f"| `{b.get('ssid')}` | `{b.get('bssid')}` | `{b.get('signal_percent')}% ({b.get('rssi_dbm')} dBm)` "
                    f"| {b.get('wifi_chip_vendor')} | {mmv} | `{b.get('bluetooth_mac') or '--'}` |"
                )
        lines.append("")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    default_dir = Path(__file__).resolve().parents[2] / "data" / "parsed"
    ap = argparse.ArgumentParser(description="Read-Only Wireless Adapter & Volvo DIM Cluster Interoperability Analyzer")
    ap.add_argument(
        "--lang",
        choices=SUPPORTED_REPORT_LANGS,
        default="zh",
        help="Report output language: zh (Simplified Chinese), en (English), zh-TW (Traditional Chinese), sv (Swedish), de (German)",
    )
    ap.add_argument(
        "--json-out",
        default=str(default_dir / "latest_carplay_box_report.json"),
        help="Output JSON report path",
    )
    ap.add_argument(
        "--md-out",
        default=str(default_dir / "latest_carplay_box_report.md"),
        help="Output Markdown report path",
    )
    args = ap.parse_args(argv)

    bundle = scan_carplay_boxes(force_wifi_refresh=True, lang=args.lang)
    md = format_analysis_markdown(bundle, lang=args.lang)

    if args.json_out:
        jp = Path(args.json_out)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.md_out:
        mp = Path(args.md_out)
        mp.parent.mkdir(parents=True, exist_ok=True)
        mp.write_text(md, encoding="utf-8")

    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
