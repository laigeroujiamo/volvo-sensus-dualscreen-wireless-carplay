# 开源致谢与第三方声明（Notice & Acknowledgments）

> 🌐 **Languages / 语言切换**: **简体中文** | [English](./NOTICE.en.md)

`volvo-sensus-dualscreen-wireless-carplay` | 个人非商业实验性互操作性研究项目（Personal, Non-Commercial Experimental Interoperability Project）
**非官方项目**：与 Volvo Car Corporation、Apple Inc. 及任何车载转换盒硬件厂商无任何关联。

---

## 1. 零专有软件包含声明（Zero Proprietary Software Included）

- **本仓库不包含、亦不会提供**任何汽车原厂 VBF 固件文件、操作系统镜像、Qt 库、Apple CarPlay 协议栈实现或任何第三方无线转换盒固件镜像（No vehicle software, VBF firmware, CarPlay implementation, Qt libraries, or third-party adapter firmware images are included or will be provided）。
- 本仓库内的 C、Shell 与 Python 源代码均为针对软件互操作性兼容层与本地格式校验编写的原创代码，按 [MIT License](./LICENSE) 授权发布（不附带任何担保）。

---

## 2. 车主初心与开源工具/项目单独致谢（Itemized Tool & Project Credits）

> **感谢沃尔沃让我们因车结缘、相遇于此。** 很高兴能遇到这么多“臭味相投”、志同道合的车主开发者，大家纯粹出于热爱聚在一起，携手完善我们的 Sensus 车机系统，让每一次驾驶更有乐趣、更安全、更美好。

本研究在开发与验证过程中实际使用或参考了以下开源工具与社区项目，谨逐项单独致谢（注：本仓库所有源码均独立编写，未复制或分发任何第三方 GPL 代码或二进制包）：

1. **[OpenIHU](https://github.com/x119/OpenIHU)**（作者：**[@x119](https://github.com/x119)** 及社区贡献者）—— 开放研究社区环境、Sensus WinCE 7 免 CRT 用户态构建思路与中控屏幕物理比例研究。
2. **sasdallas/Sensus** *(repo no longer public)*（作者：**[@sasdallas](https://github.com/sasdallas)**）—— Sensus 原生 DLL 导出符号表（`.def`）、头文件与车机 SDK 工具链参考。
3. **[sensus-sdk](https://github.com/sls13n/sensus-sdk)** / **[sensus-ihu](https://github.com/sls13n/sensus-ihu)** / **[vcm-simulator](https://github.com/sls13n/vcm-simulator)**（作者：**[@sls13n](https://github.com/sls13n)**）—— WinCE 7 交叉编译探索、IHU 系统分析与桌面台架仿真工具。
4. **[SPAppstore (Homebrew)](https://github.com/aaayd/SPAppstore)** / **[SensusRemoteLogger](https://github.com/aaayd/SensusRemoteLogger)**（作者：**[@aaayd](https://github.com/aaayd)** / *Hayd*）—— 免签 USB 用户态应用安装管理生态与远程日志采集工具。
5. **[aoihu](https://github.com/venraij/aoihu)**（作者：**[@venraij](https://github.com/venraij)** / *MisterNick*）—— IHU 硬件/软件架构与开发模拟知识库。
6. **[sensus-ihu-architecture](https://github.com/pengee/sensus-ihu-architecture)** / **[SensusProbe](https://github.com/pengee/SensusProbe)**（作者：**[@pengee](https://github.com/pengee)**）—— Sensus IHU 架构 Wiki 与运行态探测分析工具。
7. **[ihu-emmc-dump](https://github.com/elliotnash/ihu-emmc-dump)**（作者：**[@elliotnash](https://github.com/elliotnash)**）—— IHU 3.2 只读备份工具，支持车主对自有设备备份开展本地只读核验。
8. **[lysviewv2.0](https://github.com/Lystic317/lysviewv2.0)**（作者：**[@Lystic317](https://github.com/Lystic317)** / **[@Zephyre195](https://github.com/Zephyre195)**）—— `IHU 3.2` 用户态全屏视口扩展与双屏图层交互先驱探索。
9. **[Sensus-CarPlay-Core](https://github.com/nis057489/Sensus-CarPlay-Core)** / **[Sensus_Fullscreen_Carplay](https://github.com/nis057489/Sensus_Fullscreen_Carplay)**（作者：**[@nis057489](https://github.com/nis057489)** / *wew*）—— 模块化用户态全屏核心架构与图形渲染优化参考。
10. **[Nordlys](https://github.com/mortymortmort/Nordlys)**（作者：**[@mortymortmort](https://github.com/mortymortmort)** / *mort*）—— Sensus 全屏显示与液晶仪表地图联动体验探索。
11. **[vbf-usb-pack](https://github.com/madboydwg/vbf-usb-pack)**（**[@madboydwg](https://github.com/madboydwg)**）、**[vbfdecode](https://github.com/consp/vbfdecode)**（**[@consp](https://github.com/consp)**）、**[vbf_extractor](https://github.com/gorgiaxx/vbf_extractor)**（**[@gorgiaxx](https://github.com/gorgiaxx)**）—— 容器文件头与 LZSS 格式结构解析工具参考。
12. **[sensus-slint](https://github.com/AYastrebov/sensus-slint)** / **[sensus-kit](https://github.com/AYastrebov/sensus-kit)**（作者：**[@AYastrebov](https://github.com/AYastrebov)**）—— 跨平台 UI 工具包与桌面模拟器工程实践。
13. **[LLVM / Clang & LLD](https://llvm.org/)**、**[squashfs-tools](https://github.com/plougher/squashfs-tools)**（Phillip Lougher）、**[Python Standard Library](https://www.python.org/)** —— 交叉编译链接与 SquashFS 4.0 格式规范基础工具链。
