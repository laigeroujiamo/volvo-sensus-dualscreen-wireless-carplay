# Interoperability Architecture for Dual-Screen Wireless Projection on Volvo SPA (`Sensus IHU 3.2`) via ARMv7 Embedded Linux USB Role-Switch Adapters

> 🌐 **Languages**: [简体中文](./TECHNICAL_SOLUTION.md) | **English** | [🏠 Back to README](../README.en.md)

> [!IMPORTANT]
> **Compliance & Safety Notice**: This document is a **personal, non-commercial software interoperability research note** and has no official affiliation with Volvo Car Corporation, Apple Inc., or any wireless adapter manufacturer. This repository **contains and distributes zero OEM firmware binaries**, and **does not crack, bypass, or circumvent** any MFi hardware authentication, HomeKit pairing signature, DRM protection, or vehicle UDS security access mechanism. All experimental bench operations carry inherent hardware bricking and warranty-void risks and **must never be performed while driving or during vehicle ignition transients**. Read **[`DISCLAIMER.en.md`](../DISCLAIMER.en.md)** in full before proceeding.

---

## 1. Background & Interoperability Problem Statement

On Volvo SPA vehicles equipped with the **Sensus `IHU v3.2`** infotainment head unit, a 9-inch portrait Center Stack Display (`CSD`), and a 12.3-inch Digital Instrument Module (`DIM`), the factory USB port advertises a single center-screen viewport (`748×480`) by default.

When exploring dual-screen navigation projection (fullscreen center display + instrument cluster central map viewport `AltScreen`, `streamType=111`), developers encounter a reproducible **cross-device interoperability gap**:
1. Once the vehicle's central cluster map viewport configuration (`CEM Parameter #223 = 0x04`) is enabled alongside an unsigned user-space dual-screen receiver extension on the head unit, **connecting an iPhone directly via a USB data cable** cleanly establishes both the primary center video stream (`748×856`) and the 12.3-inch instrument cluster secondary map stream (`640×384`).
2. However, when replacing the USB cable with a conventional off-the-shelf OEM-port wireless adapter (engineered for standard single-screen head units), **the center display connects wirelessly as expected, whereas the secondary instrument cluster map stream never starts**. Moreover, naively forwarding a multi-display array over the wireless leg without aligning protocol-generation schema constraints causes the mobile client to terminate the TCP connection within `20–30 ms` and triggers a 15-second Wi-Fi AP restart loop.

Based on local interoperability analysis on user-owned hardware and five iterations of static vehicle log verification, this whitepaper documents the underlying protocol-generation asymmetry and presents a **non-invasive 9-symbol POSIX `LD_PRELOAD` compatibility bridge**.

---

## 2. Root-Cause Analysis: Protocol-Generation Asymmetry Across the Dual-Leg Bridge

### 2.1 Dual-Leg Application-Layer Protocol Translation Architecture

OEM-port wireless adapters do not operate as transparent Layer-2 or USB-over-IP packet forwarders. Instead, because the **wired head-unit leg and the wireless mobile leg run different generations of the projection protocol with distinct transport framing and stream ciphers**, the adapter terminates and bridges each session at the application layer:

| Dimension | Wired Vehicle Leg (Leg A: Adapter <-> `IHU v3.2`) | Wireless Mobile Leg (Leg B: iPhone <-> Adapter) |
| :--- | :--- | :--- |
| **Physical & Network Transport** | After standard USB Role Switch (`bRequest=0x51`), the adapter switches to **USB Host** and enumerates the head unit (`0x06D3:0x6020`), running parallel **USB Bulk `iAP2`** + **`usb0` `CDC-NCM` IPv6 link-local networking** | **Classic Bluetooth RFCOMM Ch7** (initial `0x5702/0x5703` Wi-Fi credential handoff) + **5GHz Wi-Fi (Ch149)** (`00:A0:40` capability IE; paired devices fast-connect via `_carplay-ctrl._tcp` Bonjour) |
| **AirPlay Stack Generation** | Legacy **`AirPlay/280.33.12.2`** (`DipoClient.dll`) | Newer **`AirPlay/320.17.3`** (adapter `libAirPlay.so`) |
| **Factory Hardware Auth**<br>*(100% unmodified)* | Head-unit onboard MFi hardware coprocessor via `POST /auth-setup`, deriving 16-byte `sessionAesKey` | Standard HomeKit pairing: initial `POST /pair-setup` (SRP6a + Ed25519 long-term keys in `default.keychain`); reconnect `POST /pair-verify` (Curve25519 ECDH) |
| **RTSP Control Channel** | Cleartext RTSP over `usb0` IPv6 `:7000` | ChaCha20-Poly1305 encrypted RTSP control channel |
| **H.264 Stream Protection** | **`AES-128-CTR`** derived from `sessionAesKey` | **`ChaCha20-Poly1305`** derived via `PairingSessionDeriveKey` (`DataStream-Salt%llu`, 128-byte header as AAD + 16-byte Poly1305 Tag) |
| **Multi-Display Feature Gate** | `280.x` only checks `extendedFeatures: ["altScreen", "viewAreas"]` in `/info` and permits `displays[0]` to omit `type`/`viewAreas` | `>= 320` enforces client-side `carEndpoint_checkCarPlayFeatureAcceptance`, requiring root **`enabledFeatures: ["altScreen", "viewAreas"]`** in **both** `GET /info` and every `SETUP` response dictionary |

Because the vast majority of factory vehicles only expose a single center display, stock adapter firmware implements a **single-display baseline** (a normal product engineering trade-off rather than a hardware flaw), omitting secondary display metadata and stream routing at **four application-layer points**.

### 2.2 Four Single-Display Omissions in Stock Adapter Firmware (`HW3` ARMv7 Linux Reference Platform)

1. **Point 1: `RTSP GET /info` Scalar Extraction & Missing `320.x` Root `enabledFeatures`**
   - The vehicle-side `/info` completion handler extracts only the primary display's scalar dimensions, while the wireless-side `_getScreenDisplays` callback reads an unpopulated multi-display pointer slot and falls back to `AirPlayInfoArrayAddScreenDisplay`, advertising a single 8-key primary display dictionary.
   - Furthermore, the adapter's `320.17.3` `libAirPlay.so` does not emit root `"enabledFeatures"` keys by default; under `sourceVersion >= 320`, advertising `displays[1]` without root `enabledFeatures` causes the client to close the RTSP socket within `~20–30 ms`.

2. **Point 2: `streamType = 111` (`AltScreen` Video Stream) Unmapped in Default Stream Dispatch**
   - Default stream setup dispatch tables map only `streamType` `100..110` (audio and primary screen), returning `-6727` (`kUnsupportedErr`) for `streamType = 111`, while the vehicle-side client maintains only a single `110` video context.

3. **Point 3: Four Concurrent Heterogeneous `iAP2` Sessions & Unmapped Route-Guidance Metadata**
   - Within a single process, the adapter drives **four distinct `iAP2` link instances**: ① pre-Role-Switch `HIDIAPSession` (`/dev/hidg0`); ② vehicle-USB `ProxyIAP2`; ③ Bluetooth RFCOMM `BluetoothIAP2Session` (`0x5703` Wi-Fi handoff only); and ④ Wi-Fi TCP `CarPlayIAP2Session (CPIAP)`.
   - Stock logic terminates the vehicle's `0x1D01` locally and constructs a fixed 16-parameter wireless `0x1D01` without optional `Parameter 29` (`RouteGuidanceDisplayComponent`) or `0x5200..0x5204` message forwarding.

4. **Point 4: Vehicle `POST /command` (`forceKeyFrame`) Forwards Without Secondary Display `uuid`**
   - When the head unit's secondary H.264 hardware decoder requests an IDR refresh due to wireless packet jitter, the stock command handler invokes a parameterless primary-screen keyframe request, dropping `displays[1].uuid`.

---

## 3. Non-Invasive Dual-End Interoperability Design

Our architecture follows a strict **zero-wire-cutting, zero-OS-partition-flashing, zero-stock-binary-patching** principle:

### 3.1 Head-Unit Side (`IHU v3.2`): `Inova APIX2` Dual-Channel Link & Dual Gating

1. **Physical `Inova APIX2` Topology**:
   - `IHU (0x1201)` communicates with the 12.3-inch `DIM (0x1801)` over a single 4-pin HSD **Inova `APIX2`** link carrying two logical channels simultaneously:
     - **Channel 1 (Ethernet sideband `198.18.34.1 -> 198.18.24.1:50000`)**: Album art (`<= 153,599 B`) and UTF-8 track metadata (`<= 63 B`);
     - **Channel 2 (Pixel scanout `DU1` Plane 2 / `Primary Surface 1`)**: `640×480 @ 32bpp BGRA8888` (`row_stride = 2560 B`, `order = 0x20`), with an unobstructed central safe window between the shrunk gauges of **`464×370 @ (88, 34)`** (negotiated `streamType=111` H.264 stream: **`640×384`**).
2. **Dual Preconditions for Cluster Viewport Activation**:
   - **Configuration Gate**: Cluster map viewport enabled (`CEM Parameter #223 = 0x04` and `DIM DID 0xDB50 = 0x00`);
   - **Driver Menu Gate**: Driver selects the central map slot via the steering-wheel menu (`DIM` safety MCU reports status upward via `0xDC01`; mandatory safety telltales and speed indicators are never overridden).
3. **Unsigned User-Space Extension Role**: Exposes `displays[0..1]` (`748×856` + `640×384` `type=111`) in memory, accepts `streamType=111`, decodes via Renesas R-Car H2 `OMX.RENESAS.VIDEO.DECODER.H264` (`bReorder=0`), and blits to `DU1`.

### 3.2 Wireless Adapter Side: 9-Symbol `LD_PRELOAD` Compatibility Bridge (`libaltscreen_bridge.so`)

Leveraging standard Linux ELF dynamic linking (no `DT_SYMBOLIC` lock-in), `libaltscreen_bridge.so` (`~68 KiB`, `DT_NEEDED: [libc.so]` only) interposes **9 standard PLT symbols** while leaving `/bin/CarPlayProxy.orig` and all vendor shared libraries 100% untouched:

| Hook # | Exported PLT Symbol | Module Context | Interoperability Responsibility |
| :---: | :--- | :--- | :--- |
| **#1** | `CFBinaryPlistV0CreateWithData` | `libCoreUtils.so` | Captures `displays[0..1]`, `displays[1].uuid`, and `extendedFeatures` from the head unit's `GET /info` response; **activates dual-screen bridging only when the connected head unit itself advertises `>= 2` displays** (zero impact on single-screen cars). |
| **#2** | `AirPlayReceiverServerPlatformCopyProperty` | `libAirPlay.so` | Formats wireless `displays[0..1]` to `320.x` multi-display schema rules: preserves primary `748×856`, normalizes `displays[1]` (`"type": 111`, `"initialViewArea": 0`, 4-key rectangular `"safeArea"`, omits `"primaryInputDevice"` on non-touch cluster, caps wireless `maxFPS <= 30`), and applies compact viewport `initialURL`. |
| **#9** | `AirPlayCopyServerInfo` | `libAirPlay.so` | Injects root **`"enabledFeatures": ["altScreen", "viewAreas"]`** in `Tier 0` dual-screen mode, registers an optional secondary-display USB Consumer Control zoom HID descriptor (`0x022D AC Zoom In` / `0x022E AC Zoom Out`), and implements **`Tier 0 -> Tier 1 (+1.7s)` two-tier same-session single-screen fallback**. |
| **#3** | `AirPlayReceiverSessionSetup` | `libAirPlay.so` | ① Appends root `"enabledFeatures"` to successful `SETUP` responses in `Tier 0`;<br>② Intercepts `streamType == 111` (standalone or combined `110+111`) and derives session keys via stock `PairingSessionDeriveKey`;<br>③ Serializes vehicle `SETUP(type=111)` onto **`*gAirPlayQueue`** (strictly monotonic RTSP `CSeq`), connects to the head unit's `usb0` IPv6 secondary data port, and spawns `altscreen_relay_thread_main`. |
| **#4** | `AirPlayReceiverSessionTearDown` | `libAirPlay.so` | On standalone navigation exit (`TEARDOWN` for `type=111`), cleanly joins the secondary relay thread, asynchronously tears down `111` on the head unit, and writes `*outDone = 0` so primary `110` video and audio continue uninterrupted. |
| **#5** | `iAP2LinkRunLoopCreateDevice` | `libiAP2Link.so` | Matches `[sp+0] == iap2_dev_recv_data` to wrap **only** `ProxyIAP2` (**leaving `HIDIAPSession` untouched**), reassembles fragmented `iAP2` packets under mutex protection, records vehicle capabilities, and buffers early vehicle `0x5200` requests. |
| **#6** | `_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh` | `libiAP2Link.so` | Forwards `0x520x` route-guidance messages exclusively from the locked Wi-Fi `CPIAP` session and replays buffered `0x5200` immediately upon receiving mobile `0x1D02` (`IdentificationAccepted`), closing the `3–7 s` dual-leg startup race. |
| **#7** | `iAP2LinkQueueSendData` | `libiAP2Link.so` | Inspects `0x1D01` `Parameter 6` message IDs to **strictly separate Bluetooth RFCOMM Wi-Fi-handoff `0x1D01` (`0x5703` only) from Wi-Fi TCP `CPIAP` `0x1D01` (`0x4154/0x5000`)**, leaving Bluetooth handoff packets 100% untouched while mirroring `Parameter 29` and `0x5200..0x5204` on Wi-Fi when supported. |
| **#8** | `AirPlayReceiverSessionForceKeyFrame` | `libAirPlay.so` | Dispatches an additional keyframe request carrying `displays[1].uuid` whenever `streamType=111` is active so secondary-stream packet loss recovers immediately. |

### 3.3 Zero-Transcode Stream Relay & Proactive IDR Self-Healing

The adapter's ARMv7 SoC performs **no H.264 decoding or re-encoding**. Inside `altscreen_relay_thread_main`:
- **`opcode == 1` (cleartext `avcC` SPS/PPS configuration record, `High@L3.0`)**: Forwarded byte-for-byte unmodified;
- **`opcode == 4` (keep-alive no-op frame)**: Absorbed locally so legacy `280.x` head-unit receivers are unaffected;
- **`opcode == 0` (H.264 access unit)**: Verified and re-packaged in-place using the adapter's existing `libCoreUtils.so` `chacha20_poly1305` and `AES_CTR` routines, transmitted via a single zero-copy `send(..., MSG_NOSIGNAL)` call with socket QoS prioritization (`CS4`) and `256–512 KiB` buffers to prevent starvation during `60fps` primary-screen bursts.
- **IDR Watchdog**: Requests a secondary keyframe if the stream starts with 12 consecutive non-IDR frames or idles for `2.5s`, and cleanly tears down `111` on `7.5s` dead-stream timeout.

---

## 4. Five-Stage Bench & Static Vehicle Verification Log

| Stage | Observed Interoperability Behavior | Root Cause Identified via Telemetry | Engineering Resolution |
| :---: | :--- | :--- | :--- |
| **Stage 1**<br>Session Isolation | Vehicle `iAP2` stall after USB Role Switch or Bluetooth Wi-Fi handoff failure | Later-initialized `HIDIAPSession` overwrote `ProxyIAP2` receive callback; shared `iAP2LinkQueueSendData` altered Bluetooth `0x1D01` (`0x5703`) | Exact callback pointer matching in Hook #5; Bluetooth vs. Wi-Fi `0x1D01` discriminator in Hook #7 |
| **Stage 2–3**<br>Multi-Display Schema | Mobile client closed RTSP socket `19–22 ms` after `GET /info`, triggering 15s AP restart loop | Missing mandatory `"type": 111` / `"initialViewArea": 0` in `displays[1]` under `320.x` and no single-screen fallback on retry | Full `320.x` schema normalization + **`Tier 0 -> Tier 1 (+1.7s)` two-tier same-session single-screen fallback** |
| **Stage 4**<br>Feature Acceptance Gate | `Tier 1` fallback proved instant fullscreen wireless stability; isolated `30 ms` `Tier 0` disconnect | `AirPlay/320.17.3` triggers `carEndpoint_checkCarPlayFeatureAcceptance`, requiring root `"enabledFeatures"` in **both** `/info` and every `SETUP` response | Added Hook #9 `AirPlayCopyServerInfo` + root `"enabledFeatures"` injection across all Hook #3 `SETUP` responses |
| **Stage 5**<br>Dual-Screen Render | **Both `748×856` center display and 12.3-inch `DIM` cluster map rendered smoothly over wireless** | `352px` vertical cluster safe window had `~42%` height occupied by top turn card + duplicate bottom ETA bar, with distant default zoom | Initiated Stage 6 compact viewport & zoom HID refinement |
| **Stage 6**<br>Viewport & Zoom Road Verification | **Confirmed on vehicle with Apple Maps**: `showETA=no` removed the duplicate bottom ETA bar (3D roads extending cleanly to the bottom edge) and virtual `AC Zoom In` zoomed in to `50–100m` intersection scale | Further observed that third-party map apps ignore `maps:/...` query parameters and mid-session app switching does not re-trigger `SETUP(111)`, so one-shot startup zoom did not re-fire on newly switched apps | Initiated Stage 7 (`v1.1.0`) Dynamic Breathing Zoom & Micro-HUD lane overlay |
| **Stage 7 (`v1.1.0`)**<br>Dynamic Breathing Zoom & `S90TBT1` Lane Overlay | Passed 11/11 adapter offline gates, 100/100 WinCE PE gates, and multi-threaded C harness stress tests | 1) **Proactive `iAP2` `Parameter 0x001E (30)` Route/Lane Subscription + Same-Link `0x1D03` Two-Tier Fallback Shield**: Absorbs `0x5201/0x5202/0x5204` live maneuver distance & lane guidance locally inside the adapter (zero leakage to stock `ADCL_iAP2`), driving **Distance-Based Dynamic Breathing Zoom (`AC Zoom In/Out`)** (`<=280m` or multi-lane split -> `+3` closeup, `>=1800m` highway -> `+1`, `380..1300m` -> `+2`, with automatic zoom re-anchoring on navigation app switch);<br>2) **Head-Unit `S90DimAltScreen v1.1.0`**: Implements `OMX.RENESAS.VIDEO.DECODER.H264` (`NV12=0x15`, `bReorder=0`) -> R-Car H2 physical DDR3 off-screen surfaces -> `DTD1:` `0x1B6/0x1B7` `DU1` double-buffered flipping, plus non-blocking `usb0` UDP `:55204` (`168B` `S90TBT1`) 75% frosted-glass Micro-HUD lane guidance top-bar (`448×38@(96,44)`) with maneuver icon, live meters, per-lane emerald highlight capsules (`0x5204`), and 3px countdown bar | Backward-compatible with older user-space receivers (retains `?showETA=no...` when `v1.1.0` is absent) |

---

## 5. Single-Partition Brick Prevention & Bench Safety Architecture

Because lightweight Linux adapters typically expose a **`4 MiB` read-only SquashFS `/dev/by-name/app` partition without A/B redundancy**, four independent safety layers are enforced:

1. **11-Gate Offline Package Verifier (`masno_hw3_firmware_builder.py`)**: Verifies outer tar `appmd5sum.txt`, `4 KiB` SquashFS alignment, `< 3.84 MiB` partition ceiling (`> 450 KiB` free headroom), 100% SHA-256 bit-identity of `CarPlayProxy.orig` and all 66 stock files, pure-`LF` executable scripts, ARMv7 hard-float ABI, `[libc.so]`-only `DT_NEEDED`, and 100% `dlsym` symbol closure against stock libraries.
2. **Pre-Started Recovery Server & Zero `/mnt/app` Mount Pinning (`carplay_proxy_watchdog.sh`)**: Immediately `cd /tmp` and pre-starts `/tmp/UpdateServer` from RAM before launching the main binary so Web recovery (`http://192.168.2.1`) and clean `umount /mnt/app` remain available at all times.
3. **Single-Process `unsetenv("LD_PRELOAD")` + `<15s × 2` Crash Fuse**: Immediately clears `LD_PRELOAD` inside `altscreen_bridge_ctor` so child processes (`hostapd`, Bluetooth daemon, network helpers) never inherit the library; automatically latches `/tmp/disable_altscreen_bridge` and execs untouched `CarPlayProxy.orig` if 2 rapid exits (`<15s`) occur.
4. **Regulated 5V Desktop Bench Rule**: Always back up the stock rollback image first and perform updates **exclusively on a regulated 5V desktop USB power supply**—never inside a vehicle during ignition or cranking voltage drops.

---

## 6. Open Research Topics for Community Collaboration

1. **Cross-Platform Dynamic Symbol Abstraction**: Configuration-driven symbol discovery for additional Embedded Linux wireless adapters using standard dynamic linking (`AIC8800` / `Realtek` platforms).
2. **Open-Source Head-Unit User-Space Daemon Completion**: Completing clean background decoding lifecycle management (`state=7` window-hidden persistence), automatic keyframe recovery, and `DU1` surface lease restoration in `wince_dim_sideload/`.
3. **Compact Cluster Viewport (`352px`) Ergonomics**: Testing `instrumentcluster` URI query parameters and standard HID Consumer Control zoom step counts across iOS versions and navigation apps.
