# Legal Compliance, Road Safety Warning & Risk Disclaimer

> 🌐 **Languages**: [简体中文](./DISCLAIMER.md) | **English**

Please read all terms in this document carefully before viewing, copying, compiling, or referencing any technical documentation or source code in this repository (`volvo-sensus-dualscreen-wireless-carplay`). **If you do not agree to every term below, do not use any material from this repository.**

---

## 1. Personal, Non-Commercial & Educational Interoperability Research Only

1. This repository is strictly a **personal, non-commercial embedded-systems study note and software interoperability research archive**, documenting multi-display capability negotiation between heterogeneous automotive display units and generic ARMv7 Embedded Linux USB role-switch adapters.
2. **Commercial Use Strictly Prohibited**: No individual, shop, tuner, or organization may use the documentation, source code, scripts, or build outputs of this repository for **paid flashing services, bundled hardware sales, commercial vehicle modification services, e-commerce resale, or any other for-profit activity**. Any third party charging money under the name of this project has no connection whatsoever with the authors or contributors.

---

## 2. Hardware Damage, Bricking & Vehicle Warranty Void Disclaimer ("AS IS")

1. **No Warranty**: All documentation and source code are provided **"AS IS"** under the MIT License as experimental research notes, without warranty of any kind, express or implied, including but not limited to merchantability, fitness for a particular purpose, stability, or non-infringement.
2. **All Operational Risks Assumed Solely by the User**:
   - Generic lightweight Embedded Linux wireless adapters typically contain only a single read-only SquashFS application partition (`/dev/by-name/app`) **without A/B redundant backup partitions**. Unstable power, flash bad blocks, firmware version mismatches, or operational errors can **permanently brick the adapter beyond software recovery**.
   - Loading unofficial user-space software onto an automotive infotainment head unit may cause **black screens, process crashes, unexpected reboots, 12V battery drain, or void the manufacturer warranty of your vehicle and/or accessories (Warranty Void)**.
   - In no event shall the authors or contributors be liable for any direct, indirect, incidental, special, or consequential property damage, hardware failure, or data loss arising out of the use of or inability to use this repository.

---

## 3. Road Traffic & Driving Safety Warning

1. **Never Operate While Driving or on Public Roads**: All compilation, bench flashing, USB drive insertion/removal, parameter testing, and log collection **must be conducted exclusively on an isolated bench with regulated 5V DC power or in a closed, safe off-road area with the vehicle completely stationary in Park (`P`)**. Never flash, plug, or debug any device while driving, in active traffic, or during engine cranking / voltage transients.
2. **Strict Physical Isolation from Safety-Critical Vehicle Buses**: This research is strictly confined to the **cabin infotainment display domain**. It **never connects to, transmits on, or modifies** any chassis, powertrain, steering, braking, or active-safety control network (such as `FlexRay` or safety CAN buses), nor does it overlay mandatory instrument cluster safety indicators (speedometer, tachometer, telltales, or fault warnings).
3. **Driver's Primary Legal Duty**: Auxiliary projected navigation graphics are for reference only and may lag, freeze, or disconnect due to wireless interference or mobile application behavior. Drivers must comply with all applicable road traffic laws at all times, prioritize real-world road conditions and official traffic signage, and **never allow secondary display testing to cause driver distraction**.

---

## 4. Copyright Compliance & Zero Firmware Distribution Policy

1. **Zero Proprietary Binary Inclusion or Distribution**:
   - This repository contains **only** original technical analysis documents, POSIX / Win32 compatibility bridge source code written from scratch, and pure-Python container/archive verification scripts.
   - This repository **does NOT contain, host, or distribute** any automotive OEM firmware (`.vbf` files, eMMC dumps, system PE32 modules), any closed-source mobile projection stack (`libAirPlay` / `iAP2` binaries), or any third-party wireless adapter firmware images (`.bin` / `app.img`).
   - **Do NOT request, post, or link copyrighted OEM firmware or pre-patched binary images in GitHub Issues, Discussions, or private messages.** Any such posts will be closed and removed immediately.
2. **User-Owned Legitimate Hardware Scope**: Offline build and verification utilities are intended solely for users who lawfully own their physical hardware to perform local compatibility experiments against **legitimate backups extracted from their own devices**.

---

## 5. Software Interoperability Scope & Zero-Circumvention Statement

This research is conducted strictly within recognized **software interoperability exceptions** (including principles reflected in 17 U.S.C. § 1201(f), EU Directive 2009/24/EC Article 6, and applicable copyright interoperability provisions):
1. **Zero Cracking, Spoofing, or Authentication Circumvention**: The compatibility layer relies 100% on the unmodified, factory-licensed authentication hardware and standard pairing flows already present in the user's own vehicle and adapter. It contains **no key extraction, certificate forgery, signature bypass, UDS `0x27` Seed-Key cracking, or Digital Rights Management (DRM / FairPlay) circumvention code**.
2. **Standard Dynamic Linker Adaptation Only**: On the adapter side, `libaltscreen_bridge.so` uses standard Linux `LD_PRELOAD` dynamic symbol interposition solely to synchronize dual-display resolution metadata and standard session stream buffers while leaving all stock executables 100% byte-for-byte unmodified. On the head-unit side, only unsigned user-space application interfaces are discussed, without modifying the OS kernel or flashing modified system partitions.

---

## 6. Trademarks, Objective Hardware Classification & Good-Faith Contact

1. **Non-Affiliation & Trademarks**: `Volvo` and `Sensus` are trademarks or registered trademarks of Volvo Car Corporation. `Apple`, `CarPlay`, `iPhone`, and `AirPlay` are trademarks or registered trademarks of Apple Inc. Other chip or platform designations belong to their respective owners. All product names appear solely for **nominative fair use** to describe system environments and protocol interoperability boundaries. This project is **not affiliated with, authorized by, sponsored by, or endorsed by** any of the aforementioned companies.
2. **Objective, Vendor-Neutral Hardware Descriptions**: Comparisons between different wireless adapter architectures (e.g., OEM-port USB Role-Switch Embedded Linux adapters vs. Android-host USB-Slave receivers) merely describe **objective differences in target host USB roles and protocol applicability**. Default single-stream forwarding on generic OEM-port adapters is a normal product engineering trade-off for single-screen head units—not a product defect—and nothing herein constitutes disparagement or purchasing advice regarding any commercial brand.
3. **Good-Faith Rightsholder Contact**: We respect intellectual property rights. If any rightsholder believes a specific technical description, symbol reference, or code snippet in this repository raises concerns, please open a GitHub Issue with details, and the maintainer will review and revise or remove the material promptly in good faith.
