# Open-Source Notice & Third-Party Acknowledgments

> 🌐 **Languages**: [简体中文](./NOTICE.md) | **English**

`volvo-sensus-dualscreen-wireless-carplay` | Personal, Non-Commercial Experimental Interoperability Project
**Unofficial Project**: Not affiliated with Volvo Car Corporation, Apple Inc., or any automotive wireless adapter manufacturer.

---

## 1. Zero Proprietary Software Included

- **No vehicle software, VBF firmware files, OS images, Qt libraries, Apple CarPlay protocol implementations, or third-party wireless adapter firmware images are included in this repository, nor will they be provided.**
- All C, POSIX Shell, and Python source files in this repository are original works written for interoperability bridging and offline container/symbol verification, released under the [MIT License](./LICENSE) without warranty of any kind.

---

## 2. Community Research Credits & Owner's Note

> **Thank you, Volvo, for bringing us together.** It is a genuine pleasure to meet so many like-minded fellow Volvo owner-developers—kindred spirits working side by side out of pure passion to refine our Sensus infotainment system and make every drive more enjoyable, safer, and better.

During our exploration of user-space application packaging and display surface topology on Volvo SPA Sensus (`Windows CE 7` / `ARMv7`), we benefited greatly from the welcoming environment and public prior art of the following community projects:

- **OpenIHU Contributors (`X119` et al., MIT License)**: Built an inspiring non-commercial research community and documented CRT-free user-space build concepts for Sensus Windows CE 7 alongside center-display fullscreen geometry findings.
- **Lysview / Nordlys / SPAppstore / Sensus Community Developers (`Lystic / Zephyre195`, `mort`, `wew / nis057489`, `Hayd / aaayd`, `sasdallas`, `MisterNick / venraij`, `sls13n`, `AYastrebov`, et al.)**: Demonstrated the viability of unsigned user-space expansion packages, homebrew app ecosystems, and secondary display surface interaction on `IHU 3.2` (Note: all source code in this repository is independently written from scratch and neither copies nor redistributes GPL code or binaries from those projects).
