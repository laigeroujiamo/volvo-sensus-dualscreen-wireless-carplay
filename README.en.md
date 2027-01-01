# Volvo SPA (Sensus IHU 3.2) Dual-Screen Wireless Projection Interoperability Research (9" Center Display + 12.3" Instrument Cluster Viewport)

> 🌐 **Languages**: [简体中文](./README.md) | **English** | [繁體中文](./README.zh-TW.md) | [Svenska](./README.sv.md) | [Deutsch](./README.de.md)
> 📄 **Technical Whitepaper**: [English](./docs/TECHNICAL_SOLUTION.en.md) | [简体中文](./docs/TECHNICAL_SOLUTION.md) · ⚖️ **Legal & Safety**: [English](./DISCLAIMER.en.md) | [简体中文](./DISCLAIMER.md)

> [!CAUTION]
> **Experimental Research · Hardware Bricking, Warranty Void & Road Safety Warning**
> 1. **Hardware Damage & Warranty Void Risk**: Loading unofficial experimental software onto a wireless adapter or automotive head unit may **permanently brick the adapter (single SquashFS partition without A/B backup), cause head-unit crashes/reboots, or void your vehicle and accessory manufacturer warranties**. Everything is provided **"AS IS"** without warranty of any kind; you assume 100% of all risks.
> 2. **Bench / Stationary Park (`P`) Only & Chassis Bus Isolation**: All compilation, bench flashing, and verification **must be performed strictly on a regulated 5V desktop bench or in a closed area with the vehicle completely stationary in Park (`P`)**—never while driving, in traffic, or during engine cranking voltage drops. This study is physically confined to the **cabin infotainment display domain** and never touches `FlexRay`, powertrain, steering, or braking buses. Always obey traffic laws and keep your eyes on the road.

> [!IMPORTANT]
> **Non-Commercial Research · Non-Affiliation · Zero Firmware · Zero Circumvention**
> - **Strictly Personal & Non-Commercial**: Personal study notes and POSIX/Win32 interoperability bridge source code. **Commercial resale, paid flashing services, bundled hardware sales, or commercial modification services are strictly prohibited.**
> - **Unofficial Project**: Not affiliated with, authorized by, or endorsed by **Volvo Car Corporation**, **Apple Inc.**, or any wireless adapter manufacturer. Product names are referenced solely for nominative fair use to describe compatibility boundaries.
> - **Zero Firmware Distribution & Zero Security Bypass**: This repository **contains and distributes zero OEM `.vbf`/flash dumps, zero closed-source projection libraries, and zero third-party `.bin`/`app.img` firmware images** (do not request firmware in Issues). It **does not crack, bypass, or spoof** any MFi hardware authentication, HomeKit pairing signature, DRM protection, or vehicle UDS security access. Read **[`DISCLAIMER.en.md`](./DISCLAIMER.en.md)** and **[`NOTICE.en.md`](./NOTICE.en.md)** before proceeding.

---

## 1. Overview & Interoperability Approach

On Volvo SPA vehicles equipped with **Sensus `IHU v3.2`**, a 9-inch Center Stack Display (`CSD`), and a 12.3-inch Digital Instrument Module (`DIM`), once the cluster central map viewport (`CEM #223=0x04`) and an unsigned user-space dual-screen receiver extension are active, **a wired USB connection to an iPhone** renders both the center screen (`748×856`) and the secondary cluster map stream (`AltScreen`, `streamType=111`). However, connecting through a conventional off-the-shelf wireless adapter only activates the center display.

This repository documents the protocol-generation reasons behind that behavior and provides a **zero-wire-cutting, zero-OS-partition-flashing, zero-stock-binary-patching** compatibility layer:

- **Non-Invasive Vehicle Boundary**: Preserves the factory `Inova APIX2` composite video/Ethernet harness intact and never flashes modified OS/APP system partitions onto `IHU v3.2`.
- **Dual-Leg Protocol Bridge Analysis**: Conventional OEM-port wireless adapters translate between legacy `AirPlay/280.x` (`AES-128-CTR`) on the head-unit USB leg and `AirPlay/320.x` (`ChaCha20-Poly1305`) on the 5GHz Wi-Fi leg. Because stock adapters target standard single-screen cars by default, secondary display descriptors, `streamType=111` routing, optional `iAP2` route-guidance parameters, and secondary keyframe refresh UUIDs are omitted (a normal single-screen product design trade-off).
- **9-Symbol POSIX `LD_PRELOAD` Compatibility Bridge (`libaltscreen_bridge.so`)**: Interposes 9 standard dynamic symbols in a single process (leaving `/bin/CarPlayProxy.orig` and all stock libraries 100% byte-for-byte untouched) to synchronize dual-display metadata, satisfy `320.x` `enabledFeatures` checks, relay `streamType=111` frames without video transcoding, isolate 4 concurrent `iAP2` sessions, and auto-fallback on rapid crashes.
- **CLI Internationalization (`--lang en` / `--lang zh`)**: Built-in bilingual reporting in `dualscreen_bridge.usb_adapter_analyzer`.

---

## 2. End-to-End Architecture

```mermaid
flowchart LR
    subgraph PHONE["Mobile Device (iOS CarKit)"]
        IP_BT["Classic BT + RFCOMM Ch7<br/>Wi-Fi Credential Handoff"]
        IP_WIFI["5GHz Wi-Fi<br/>AirPlay 320.x + CPIAP"]
    end

    subgraph BOX["ARMv7 Embedded Linux OEM-Port Adapter (HW3 Reference Platform)"]
        direction TB
        GOC["Bluetooth Daemon<br/>RFCOMM Socket"]
        HAPD["hostapd (5GHz AP)<br/>802.11 Capability IE"]
        subgraph PROXY["Stock Binary (.orig Untouched) + LD_PRELOAD=libaltscreen_bridge.so"]
            BT_IAP["BluetoothIAP2Session<br/>0x1D01 (0x5703 Wi-Fi Handoff)"]
            CP_IAP["CarPlayIAP2Session (CPIAP)<br/>Hook #6/#7: Component & 0x520x Sync"]
            AP_SRV["AirPlay Service (320.x)<br/>Factory Auth Unmodified<br/>Hook #2/#3/#4/#8/#9: Metadata & 111 Route"]
            RELAY["AltScreen 111 Relay Thread<br/>Standard Session API Repackaging<br/>Zero Transcode + IDR Watchdog + Zoom HID"]
            PRX_CLI["Vehicle Leg Client<br/>Factory MFi Auth Unmodified<br/>Hook #1: Read Vehicle Dual-Display /info"]
            PRX_IAP["ProxyIAP2 + HIDIAPSession<br/>Hook #5: Session Callback Isolation"]
        end
        OTG["USB OTG Standard Role Switch<br/>bRequest 0x51 -> USB Host"]
    end

    subgraph IHU["Infotainment Head Unit IHU v3.2 (WinCE 7.0 · R-Car H2)"]
        direction TB
        ROLESW["USBHostFuncSw.dll<br/>Switches to USB Device (06D3:6020)"]
        ADCL["ufnipod.dll + ADCL_iAP2<br/>Onboard Hardware Auth Unmodified"]
        NCM["ufncdcncm.dll (usb0 IPv6)<br/>Local RTSP Server :7000"]
        DIPO["DiPO.exe + DipoClient.dll (280.x)<br/>+ User-Space Dual-Display Extension"]
        VCP3["OMX.RENESAS.VIDEO.DECODER.H264<br/>110 -> DIPOQUEUEMEM -> CSD DU0<br/>111 -> 640x384 NV12 -> DIM DU1 Plane 2"]
    end

    subgraph SCREENS["Cabin Physical Displays"]
        CSD["9-inch Center Display CSD (0x1241)<br/>768x1024 (Viewport 748x856)"]
        DIM["12.3-inch Digital Cluster DIM (0x1801)<br/>APIX2 Ch2: DU1 640x480 (Safe Window 464x370)<br/>Gates: Cluster Map Config + Steering Map Slot"]
    end

    IP_BT <-->|"RFCOMM"| GOC
    GOC <--> BT_IAP
    IP_WIFI <-->|"WPA2 5GHz"| HAPD
    HAPD <--> AP_SRV
    HAPD <--> CP_IAP
    AP_SRV -->|"streamType=111"| RELAY
    RELAY -->|"Serialized Queue SETUP 111<br/>+ Session Stream Relay"| NCM
    AP_SRV <-->|"streamType=110"| PRX_CLI
    CP_IAP <-->|"Session Bridge"| PRX_IAP
    PRX_IAP <--> OTG
    PRX_CLI <--> NCM
    OTG <-->|"USB Bulk + CDC-NCM"| ROLESW
    ROLESW --> ADCL
    ROLESW --> NCM
    ADCL --> DIPO
    NCM --> DIPO
    DIPO --> VCP3
    VCP3 --> CSD
    VCP3 --> DIM
```

---

## 3. Objective Comparison of Wireless Adapter USB Architectures

Different wireless adapters target different automotive host USB architectures. The table below outlines objective protocol applicability (not product quality rankings):

| Adapter Architecture Class | Interface & OS Characteristics | Physical USB Role Behavior | Dual-Screen Applicability on Sensus Role-Switch Port |
| :--- | :--- | :--- | :--- |
| **A. Embedded Linux OEM-Port Adapter + `LD_PRELOAD` Bridge**<br>*(Reference: Allwinner ARMv7 `TinaLinux` `musl-armhf` + `AIC8800` 5GHz, `HW3`)* | Standard accessory descriptors; dynamically linked `libAirPlay.so` / `libiAP2Link.so` | Responds to `bRequest=0x51` Role Switch and becomes **USB Host** | **✅ Dual-Screen Experimental Support**<br>*(Requires head-unit dual-screen receiver extension)* |
| **B. Stock Single-Stream OEM-Port Wireless Adapter**<br>*(Designed for standard single-screen factory head units)* | Standard accessory descriptors; stock single-stream forwarding logic | Responds to Role Switch and becomes **USB Host** | **⚪ Center Display Only**<br>*(Secondary display & `streamType=111` omitted by default)* |
| **C. Android-Host USB-Slave Receiver Dongle**<br>*(Designed for aftermarket Android head units running a host APK)* | Custom vendor VID/PID speaking a host-side bulk protocol | Remains fixed as **USB Device** (no Role Switch) | **➖ Different Target Interface**<br>*(Built for Android USB Hosts, not Sensus WinCE ports)* |

---

## 4. Repository Layout

- **[`DISCLAIMER.en.md`](./DISCLAIMER.en.md)** / **[`NOTICE.en.md`](./NOTICE.en.md)** — Legal, non-commercial, zero-firmware, and road-safety disclaimers (mandatory reading).
- **[`docs/TECHNICAL_SOLUTION.en.md`](./docs/TECHNICAL_SOLUTION.en.md)** — Complete English technical whitepaper (dual-leg protocol asymmetry, 9 PLT hook specs, 5-stage telemetry log, and brick-prevention architecture).
- **`src/dualscreen_bridge/linux_bridge/`** — `altscreen_bridge.c` (ARMv7-hf 9-symbol `LD_PRELOAD` bridge) and `bridge_watchdog.sh` (pre-started recovery server & `<15s × 2` crash fuse).
- **`src/dualscreen_bridge/squashfs_bridge_builder.py`** — Pure-Python SquashFS 4.0 ZLIB local repacker, LLVM cross-compile driver, and 11-gate offline integrity verifier.
- **`src/dualscreen_bridge/bench_ota_helper.py`** — Regulated-5V desktop bench update/rollback helper (BSSID lock + physical WLAN IP binding).
- **`src/dualscreen_bridge/usb_adapter_analyzer.py`** — Read-only USB descriptor & 5GHz `00:A0:40` beacon analyzer (supports `--lang en` and `--lang zh`).
- **`src/dualscreen_bridge/wince_dim_userspace/`** & builders — Head-unit WinCE 7 ARMv7 CRT-free user-space daemon skeleton (`CRC32`/prologue safety gates, `state=7` background persistence, `DU1` surface lease) and container utilities.
- **`tests/c_harness/altscreen_bridge_host_test.c`** — Native C multi-threaded unit/stress test harness.

---

## 5. Offline Bench Verification Quickstart (User-Owned Hardware Backups Only)

```bash
# 1. Editable install (Python 3.10+ stdlib only; zero third-party PyPI packages required)
pip install -e .

# 2. Read-only USB role & 5GHz beacon compatibility report in English (or --lang zh)
python -m dualscreen_bridge.usb_adapter_analyzer --lang en

# 3. Offline build & 11-gate safety verification against your own legitimate stock backup image
python -m dualscreen_bridge.squashfs_bridge_builder

# 4. Dry-run preflight verification (regulated 5V desktop bench only — NEVER inside a vehicle!)
python scripts/bench_update_helper.py --ssid CarPlayBox_xxxx --bssid 8c:88:2b:xx:xx:xx --dry-run
```

---

## 6. Open Research Topics

Contributions and technical discussions (strictly non-commercial and zero-firmware) are welcome on:
1. **Configuration-Driven Symbol Discovery** for additional dynamically linked Embedded Linux wireless adapters (`AIC8800` / `Realtek`).
2. **Open-Source WinCE 7 User-Space Secondary Display Daemon** lifecycle completion (`state=7` background decoding persistence & automatic keyframe recovery).
3. **Compact Cluster Safe-Window (`352px`) Ergonomics** across iOS versions and navigation apps (`instrumentcluster` URI options & standard HID Consumer Control zoom steps).

---

## 7. Acknowledgments, Fellow Owners' Note & Itemized Tool Credits

> **Thank you, Volvo, for bringing us together.**
> Nothing beats the joy of meeting such a wonderfully like-minded crew of fellow Volvo owners and tinkerers—kindred spirits united by genuine love for our cars, refining our Sensus cockpit together line by line so that every drive feels **more enjoyable, safer, and better**.

During our research, development, and bench verification, we used or drew technical inspiration from the following open-source tools, SDKs, and pioneering community projects. We list each project and its author(s) individually below with our sincere gratitude (in no particular order):

| Project / Tool | Author(s) / Maintainer(s) | Role, Tooling Usage & Technical Inspiration |
| :--- | :--- | :--- |
| **[OpenIHU](https://github.com/x119/OpenIHU)** | [@x119](https://github.com/x119) & OpenIHU Contributors | Built a welcoming non-commercial research home; documented Sensus WinCE 7 CRT-free build concepts and center-display physical aspect-ratio geometry |
| **Sensus SDK & Tools** | [@sasdallas](https://github.com/sasdallas) | Native Sensus system DLL export definitions (`.def`), headers, and head-unit SDK tooling reference |
| **[sensus-sdk](https://github.com/sls13n/sensus-sdk)** / **[sensus-ihu](https://github.com/sls13n/sensus-ihu)** / **[vcm-simulator](https://github.com/sls13n/vcm-simulator)** | [@sls13n](https://github.com/sls13n) | WinCE 7 / Qt cross-compilation environment research, IHU system analysis, and desktop bench VCM simulation tools |
| **[SPAppstore (Homebrew)](https://github.com/aaayd/SPAppstore)** / **[SensusRemoteLogger](https://github.com/aaayd/SensusRemoteLogger)** | [@aaayd](https://github.com/aaayd) (*Hayd*) | Unsigned USB user-space package management ecosystem and remote vehicle log collection tooling |
| **[aoihu](https://github.com/venraij/aoihu)** | [@venraij](https://github.com/venraij) (*MisterNick*) | Comprehensive IHU hardware/software architecture knowledge base, documentation, and emulation notes |
| **[sensus-ihu-architecture](https://github.com/pengee/sensus-ihu-architecture)** / **[SensusProbe](https://github.com/pengee/SensusProbe)** | [@pengee](https://github.com/pengee) | Detailed Sensus IHU technical wiki and runtime system probing utilities |
| **[ihu-emmc-dump](https://github.com/elliotnash/ihu-emmc-dump)** | [@elliotnash](https://github.com/elliotnash) | Read-only IHU 3.2 backup utility enabling safe local symbol/version verification against an owner's own unit backup |
| **[lysviewv2.0](https://github.com/Lystic317/lysviewv2.0)** | [@Lystic317](https://github.com/Lystic317) / [@Zephyre195](https://github.com/Zephyre195) | Pioneered user-space fullscreen viewport expansion and dual-display surface interaction on `IHU 3.2` |
| **[Sensus-CarPlay-Core](https://github.com/nis057489/Sensus-CarPlay-Core)** / **[Sensus_Fullscreen_Carplay](https://github.com/nis057489/Sensus_Fullscreen_Carplay)** | [@nis057489](https://github.com/nis057489) (*wew*) | Modular user-space fullscreen core architecture and high-FPS graphics pipeline enhancements |
| **[Nordlys](https://github.com/mortymortmort/Nordlys)** | [@mortymortmort](https://github.com/mortymortmort) (*mort*) | Continuous real-car refinement of Sensus fullscreen projection and instrument cluster map integration |
| **[vbf-usb-pack](https://github.com/madboydwg/vbf-usb-pack)** / **[vbfdecode](https://github.com/consp/vbfdecode)** / **[vbf_extractor](https://github.com/gorgiaxx/vbf_extractor)** | [@madboydwg](https://github.com/madboydwg) · [@consp](https://github.com/consp) · [@gorgiaxx](https://github.com/gorgiaxx) | Container header & LZSS format inspection tools that informed our clean-room Python user-space container verifier |
| **[sensus-slint](https://github.com/AYastrebov/sensus-slint)** / **[sensus-kit](https://github.com/AYastrebov/sensus-kit)** | [@AYastrebov](https://github.com/AYastrebov) | Modern cross-platform UI toolkit and desktop simulator engineering practices for Sensus |
| **[LLVM / Clang & LLD](https://llvm.org/)** · **[squashfs-tools](https://github.com/plougher/squashfs-tools)** · **[Python](https://www.python.org/)** | LLVM Project · Phillip Lougher · PSF | Core compiler/linker toolchain for ARMv7 Linux (`musl-armhf`) & WinCE 7 ARMv7 PE32 builds, plus SquashFS 4.0 format specs |

*(Note: This remains an independent, unofficial enthusiast study with no affiliation to Volvo Car Corporation; all code here is written from scratch with zero proprietary firmware or GPL code redistributed—see [`NOTICE.en.md`](./NOTICE.en.md).)*
