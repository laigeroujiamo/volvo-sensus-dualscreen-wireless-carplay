# Open-Source Notice & Third-Party Acknowledgments

> 🌐 **Languages**: [简体中文](./NOTICE.md) | **English**

`volvo-sensus-dualscreen-wireless-carplay` | Personal, Non-Commercial Experimental Interoperability Project
**Unofficial Project**: Not affiliated with Volvo Car Corporation, Apple Inc., or any automotive wireless adapter manufacturer.

---

## 1. Zero Proprietary Software Included

- **No vehicle software, VBF firmware files, OS images, Qt libraries, Apple CarPlay protocol implementations, or third-party wireless adapter firmware images are included in this repository, nor will they be provided.**
- All C, POSIX Shell, and Python source files in this repository are original works written for interoperability bridging and offline container/symbol verification, released under the [MIT License](./LICENSE) without warranty of any kind.

---

## 2. Owner's Note & Itemized Open-Source Tool / Project Credits

> **Thank you, Volvo, for bringing us together.** It is a genuine pleasure to meet so many like-minded fellow Volvo owner-developers—kindred spirits working side by side out of pure passion to refine our Sensus infotainment system and make every drive more enjoyable, safer, and better.

We individually acknowledge the following open-source tools, SDKs, and community projects used or referenced during our research and bench verification (Note: all source code in this repository is independently written from scratch and neither copies nor redistributes GPL code or binaries from third-party projects):

1. **[OpenIHU](https://github.com/x119/OpenIHU)** — **[@x119](https://github.com/x119)** & contributors: Open research community, Sensus WinCE 7 CRT-free user-space build concepts, and center-display fullscreen aspect-ratio geometry.
2. **sasdallas/Sensus** *(repo no longer public)* — **[@sasdallas](https://github.com/sasdallas)**: Native Sensus DLL export definitions (`.def`), headers, and head-unit SDK tools.
3. **[sensus-sdk](https://github.com/sls13n/sensus-sdk)** / **[sensus-ihu](https://github.com/sls13n/sensus-ihu)** / **[vcm-simulator](https://github.com/sls13n/vcm-simulator)** — **[@sls13n](https://github.com/sls13n)**: WinCE 7 cross-build exploration, IHU analysis, and desktop VCM simulation tools.
4. **[SPAppstore (Homebrew)](https://github.com/aaayd/SPAppstore)** / **[SensusRemoteLogger](https://github.com/aaayd/SensusRemoteLogger)** — **[@aaayd](https://github.com/aaayd)** (*Hayd*): Unsigned USB user-space app ecosystem and remote vehicle log collection tooling.
5. **[aoihu](https://github.com/venraij/aoihu)** — **[@venraij](https://github.com/venraij)** (*MisterNick*): IHU hardware/software architecture knowledge base and emulation documentation.
6. **[sensus-ihu-architecture](https://github.com/pengee/sensus-ihu-architecture)** / **[SensusProbe](https://github.com/pengee/SensusProbe)** — **[@pengee](https://github.com/pengee)**: Sensus IHU technical architecture wiki and runtime probing tools.
7. **[ihu-emmc-dump](https://github.com/elliotnash/ihu-emmc-dump)** — **[@elliotnash](https://github.com/elliotnash)**: Read-only IHU 3.2 backup tool supporting local symbol consistency checks on an owner's own backup.
8. **[lysviewv2.0](https://github.com/Lystic317/lysviewv2.0)** — **[@Lystic317](https://github.com/Lystic317)** / **[@Zephyre195](https://github.com/Zephyre195)**: Pioneering user-space fullscreen viewport expansion and dual-display interaction on `IHU 3.2`.
9. **[Sensus-CarPlay-Core](https://github.com/nis057489/Sensus-CarPlay-Core)** / **[Sensus_Fullscreen_Carplay](https://github.com/nis057489/Sensus_Fullscreen_Carplay)** — **[@nis057489](https://github.com/nis057489)** (*wew*): Modular user-space fullscreen core architecture and graphics pipeline optimizations.
10. **[Nordlys](https://github.com/mortymortmort/Nordlys)** — **[@mortymortmort](https://github.com/mortymortmort)** (*mort*): Real-car fullscreen projection and instrument cluster map integration refinements.
11. **[vbf-usb-pack](https://github.com/madboydwg/vbf-usb-pack)** (**[@madboydwg](https://github.com/madboydwg)**), **[vbfdecode](https://github.com/consp/vbfdecode)** (**[@consp](https://github.com/consp)**), **[vbf_extractor](https://github.com/gorgiaxx/vbf_extractor)** (**[@gorgiaxx](https://github.com/gorgiaxx)**): Container header and LZSS format inspection tools.
12. **[sensus-slint](https://github.com/AYastrebov/sensus-slint)** / **[sensus-kit](https://github.com/AYastrebov/sensus-kit)** — **[@AYastrebov](https://github.com/AYastrebov)**: Cross-platform UI toolkit and desktop simulator tooling for Sensus.
13. **[LLVM / Clang & LLD](https://llvm.org/)**, **[squashfs-tools](https://github.com/plougher/squashfs-tools)** (Phillip Lougher), and **[Python Standard Library](https://www.python.org/)**: Cross-compilation linker toolchain and SquashFS 4.0 format specifications.
