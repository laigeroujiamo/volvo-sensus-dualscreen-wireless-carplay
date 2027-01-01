# 开源致谢与第三方声明（Notice & Acknowledgments）

> 🌐 **Languages / 语言切换**: **简体中文** | [English](./NOTICE.en.md)

`volvo-sensus-dualscreen-wireless-carplay` | 个人非商业实验性互操作性研究项目（Personal, Non-Commercial Experimental Interoperability Project）
**非官方项目**：与 Volvo Car Corporation、Apple Inc. 及任何车载转换盒硬件厂商无任何关联。

---

## 1. 零专有软件包含声明（Zero Proprietary Software Included）

- **本仓库不包含、亦不会提供**任何汽车原厂 VBF 固件文件、操作系统镜像、Qt 库、Apple CarPlay 协议栈实现或任何第三方无线转换盒固件镜像（No vehicle software, VBF firmware, CarPlay implementation, Qt libraries, or third-party adapter firmware images are included or will be provided）。
- 本仓库内的 C、Shell 与 Python 源代码均为针对软件互操作性兼容层与本地格式校验编写的原创代码，按 [MIT License](./LICENSE) 授权发布（不附带任何担保）。

---

## 2. 社区开源研究致谢与车主初心（Community Credits & Owner's Note）

> **感谢沃尔沃让我们因车结缘、相遇于此。** 很高兴能遇到这么多“臭味相投”、志同道合的车主开发者，大家纯粹出于热爱聚在一起，携手完善我们的 Sensus 车机系统，让每一次驾驶更有乐趣、更安全、更美好。

本研究在探索 Volvo SPA Sensus（Windows CE 7 / ARMv7）用户态应用构建机制与显示表面拓扑的过程中，受益于以下公开社区项目的先驱研究与开放氛围，特此致谢：

- **OpenIHU 社区及贡献者（`X119` 等，MIT License）**：搭建了纯粹、友善的非商业技术社区，并公开了 Sensus WinCE 7 免 CRT 用户态应用构建工具链思路与中控全屏物理尺寸参数研究，给予了本项目最直接的开发动力。
- **Lysview / Nordlys / SPAppstore / Sensus 社区开发者（`Lystic / Zephyre195`、`mort`、`wew / nis057489`、`Hayd / aaayd`、`sasdallas`、`MisterNick / venraij`、`sls13n`、`AYastrebov` 等）**：公开展示了基于免签用户态应用包在 `IHU 3.2` 上拓展全屏显示、应用生态与仪表图层交互的可行性（注：本仓库完全独立编写，未复制或分发任何第三方 GPL 项目的源代码或二进制包）。
