# Volvo SPA (Sensus IHU 3.2) 车载双屏无线投屏互操作性技术研究（中控全屏 + 12.3" 液晶仪表副屏适配）

> 🌐 **Languages / 多语言切换**: **简体中文** | [English](./README.en.md) | [繁體中文](./README.zh-TW.md) | [Svenska](./README.sv.md) | [Deutsch](./README.de.md)
> 📄 **Technical Whitepaper / 技术白皮书**: [简体中文](./docs/TECHNICAL_SOLUTION.md) | [English](./docs/TECHNICAL_SOLUTION.en.md) · ⚖️ **Legal / 免责声明**: [简体中文](./DISCLAIMER.md) | [English](./DISCLAIMER.en.md)

> [!CAUTION]
> **高风险实验项目 · 硬件损坏、质保丧失与行车安全严正警示**
> 1. **刷机变砖与质保风险自担**：向无线转换盒或车载信息娱乐主机加载非官方实验程序，可能导致**无线盒永久损坏变砖（单分区无 A/B 备份）、车机异常重启或功能失效，并可能导致车辆/配件丧失原厂保修资格（Warranty Void）**。本项目按 **“现状（AS IS）”** 提供，无任何担保，一切风险与后果由操作者本人独立承担。
> 2. **严禁行车途中操作与控车安全红线**：一切编译、刷写与测试**仅限在桌面稳压台架或封闭场地驻车（`P` 挡）静态环境下进行**，严禁在公共道路行驶或发动机点火电压跌落期间操作。本研究严格物理隔离于**座舱娱乐显示域**，绝不触碰底盘 `FlexRay`/动力/转向/制动总线；驾驶员行驶时须严格遵守交通法规，以实际路况为准，切勿分心调试。

> [!IMPORTANT]
> **非商业研究属性 · 商标无关联 · 零固件分发 · 零安全破解声明**
> - **仅限个人非商业学术交流**：本仓库系个人业余针对异构车载多屏协议互操作性（Interoperability）的技术笔记与兼容层代码，**严禁用于任何商业售卖、付费代刷、改装牟利或捆绑硬件销售**。
> - **非官方属性**：本项目与 **Volvo Car Corporation**、**Apple Inc.** 及任何无线转换盒硬件/方案厂商**无任何隶属、授权、合作或背书关系**；文中提及相关商标或硬件架构仅属客观说明兼容性环境的指示性合理使用。
> - **零固件分发与零破解边界**：本仓库**不包含、亦绝不提供**任何车机原厂 `.vbf`/闪存镜像、Apple 闭源协议栈或第三方转换盒 `.bin`/`app.img` 固件（请勿在 Issue 中索要）；本方案**不破解、不绕过、不伪造**任何 MFi 硬件鉴权证书、HomeKit 签名、DRM 版权保护或整车 ECU 安全访问校验。完整条款请阅读 **[`DISCLAIMER.md`](./DISCLAIMER.md)** 与 **[`NOTICE.md`](./NOTICE.md)**。

---

## 一、研究背景与核心技术思路

在搭载 **Sensus `IHU v3.2`** 主机、9 寸中控竖屏（`CSD`）与 12.3 寸全液晶仪表（`DIM`）的 SPA 平台车型上，当车机侧已启用仪表中央导航视口配置并配合用户态双屏扩展后，**有线 USB 直连手机**可同时渲染中控主屏与仪表副屏地图（`AltScreen`, `streamType=111`）；但接入市售常规单流原车口无线转换盒时，仪表副屏画面默认不会建立。

本研究从**跨代际协议互操作性与嵌入式 Linux 标准动态链接适配**角度梳理了该现象的技术成因，并给出了一种**不拆车、不破线、不刷写车机操作系统分区、不改动转换盒原厂主程序二进制**的实验性双屏兼容桥接方案：

- **非侵入式车机与线束边界**：保持原车 `Inova APIX2` 视频/以太网复合线束完整无损，不向 `IHU v3.2` 刷写修改版系统 OS/APP 分区包，仅基于免签用户态应用层接口探讨副屏硬解渲染配合。
- **双侧异构协议转换桥（Dual-Leg Protocol Bridge）机理分析**：市售原车口无线转换盒需在车机有线侧（旧版 `AirPlay/280.x` `AES-128-CTR`）与手机无线侧（新版 `AirPlay/320.x` `ChaCha20-Poly1305`）之间完成跨代际协议桥接；由于公版产品默认面向主流单屏车机设计，在屏幕拓扑声明、副屏流类型路由、`iAP2` 组件转发及副屏关键帧请求 4 个环节仅保留了单屏主路径（属常规单流产品设计取舍）。
- **POSIX `LD_PRELOAD` 9 符号兼容桥接层（`libaltscreen_bridge.so`）**：在不修改盒内原厂可执行文件任何一字节的前提下，通过单进程预加载桥接库同步原车双屏显示描述、对齐 `320.x` `enabledFeatures` 协商字段、建立副屏会话流标准密码学重封装通道及多会话 `iAP2` 隔离转发，并配备崩溃自动熔断回退守护。
- **台架与静态实车兼容性验证**：已完成多轮协议握手日志核验与双屏同步渲染测试，并验证了面向紧凑型仪表安全视口的 `initialURL` 布局参数与标准 Consumer Control 虚拟缩放 HID 交互。

---

## 二、跨端互操作性总体架构图

```mermaid
flowchart LR
    subgraph PHONE["移动终端 (iOS CarKit)"]
        IP_BT["Classic BT + RFCOMM Ch7<br/>无线配网引导"]
        IP_WIFI["5GHz Wi-Fi<br/>AirPlay 320.x + CPIAP"]
    end

    subgraph BOX["ARMv7 Embedded Linux 原车口无线转换盒 (HW3 参考平台)"]
        direction TB
        GOC["蓝牙服务守护<br/>RFCOMM Socket"]
        HAPD["hostapd (5GHz AP)<br/>802.11 Vendor IE"]
        subgraph PROXY["原厂主进程 (.orig 零修改) + LD_PRELOAD=libaltscreen_bridge.so"]
            BT_IAP["BluetoothIAP2Session<br/>0x1D01(0x5703 Wi-Fi 参数交接)"]
            CP_IAP["CarPlayIAP2Session (CPIAP)<br/>Hook #6/#7: 组件与 0x520x 同步"]
            AP_SRV["AirPlay 服务层 (320.x)<br/>原有配对鉴权保持不变<br/>Hook #2/#3/#4/#8/#9: 双屏元数据与 111 路由"]
            RELAY["AltScreen 111 独立转发线程<br/>标准会话 API 解封装/重封装<br/>零视频重编码 + IDR 自愈 + 缩放 HID"]
            PRX_CLI["车机侧客户端<br/>原有 MFi 鉴权保持不变<br/>Hook #1: 读取原车双屏 /info"]
            PRX_IAP["ProxyIAP2 + HIDIAPSession<br/>Hook #5: 会话回调隔离"]
        end
        OTG["USB OTG 标准角色切换<br/>Accessory Role Switch (0x51) -> USB Host"]
    end

    subgraph IHU["车载信息娱乐主机 IHU v3.2 (WinCE 7.0 · R-Car H2)"]
        direction TB
        ROLESW["USBHostFuncSw.dll<br/>切换为 USB Device (06D3:6020)"]
        ADCL["ufnipod.dll + ADCL_iAP2<br/>原车板载硬件鉴权保持不变"]
        NCM["ufncdcncm.dll (usb0 IPv6)<br/>本地 RTSP 服务端 :7000"]
        DIPO["DiPO.exe + DipoClient.dll (280.x)<br/>+ 免签用户态双屏扩展接口"]
        VCP3["OMX.RENESAS.VIDEO.DECODER.H264<br/>110 -> DIPOQUEUEMEM -> 中控 DU0<br/>111 -> 640x384 NV12 -> 仪表 DU1 Plane 2"]
    end

    subgraph SCREENS["座舱物理双显示单元"]
        CSD["9寸中控屏 CSD (0x1241)<br/>768x1024 (可视区 748x856)"]
        DIM["12.3寸液晶仪表 DIM (0x1801)<br/>APIX2 Ch2: DU1 640x480 (中央视口 464x370)<br/>前置条件: 仪表地图视口配置 + 方向盘地图槽选中"]
    end

    IP_BT <-->|"RFCOMM"| GOC
    GOC <--> BT_IAP
    IP_WIFI <-->|"WPA2 5GHz"| HAPD
    HAPD <--> AP_SRV
    HAPD <--> CP_IAP
    AP_SRV -->|"streamType=111"| RELAY
    RELAY -->|"串行化队列 SETUP 111<br/>+ 会话流转发"| NCM
    AP_SRV <-->|"streamType=110"| PRX_CLI
    CP_IAP <-->|"会话桥接"| PRX_IAP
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

## 三、不同硬件架构适用场景客观对比

市售车载无线转换硬件因目标主机平台不同，采用完全不同的底层 USB 角色架构。下表仅作**接口协议适用场景的客观技术区分**（不代表任何硬件优劣评价）：

| 硬件架构类别 | 典型接口与系统特征 | USB 物理角色行为 | 在原车 Role-Switch 主机口下的双屏适配性 |
| :--- | :--- | :--- | :--- |
| **A. 挂载双屏兼容桥接层的嵌入式 Linux 原车口转换盒**<br>*(参考平台：全志 ARMv7 `TinaLinux` `musl-armhf` + `AIC8800` 5GHz, `HW3` 架构)* | 原车口标准配件枚举（动态链接 `libAirPlay.so` / `libiAP2Link.so`） | 支持响应车机 `bRequest=0x51` Role Switch 切换为 **USB Host** | **✅ 支持双屏实验适配**<br>*(需与车机端双屏接收扩展同时启用)* |
| **B. 默认单流固件态的原车口无线转换盒**<br>*(面向常规单屏原厂车机设计的通用无线盒)* | 原车口标准配件枚举（公版默认单流转发逻辑） | 支持响应车机 Role Switch 切换为 **USB Host** | **⚪ 仅中控单屏工作**<br>*(默认设计未转发副屏拓扑与 `streamType=111`)* |
| **C. 面向后装 Android 车机的 USB 从设备接收器**<br>*(需配合 Android 车机端宿主 App 运行的专用接收棒)* | 自定义厂商 VID/PID（面向 Android USB Host 私有协议） | 全程固定为 **USB Device**（设计目标非原车口，无 Role Switch） | **➖ 接口场景不匹配**<br>*(专为后装 Android 主机设计，不适用于原车 WinCE 口)* |

---

## 四、仓库目录与原创源码说明

```text
volvo-sensus-dualscreen-wireless-carplay/
├── DISCLAIMER.md                                # ★ 法律合规、非商业声明、行车安全与变砖免责条款（必读）
├── NOTICE.md                                    # ★ 零专有固件声明与社区开源研究致谢
├── LICENSE                                      # MIT 开源许可证
├── docs/
│   └── TECHNICAL_SOLUTION.md                    # ★ 双屏无线桥接互操作性技术方案白皮书
├── src/dualscreen_bridge/
│   ├── linux_bridge/
│   │   ├── altscreen_bridge.c                   # 盒端 ARMv7-hf 9 符号 LD_PRELOAD 兼容桥接层源码
│   │   └── bridge_watchdog.sh            # 防变砖守护脚本（预启动恢复服务 + 连续异常自动熔断回退原厂）
│   ├── squashfs_bridge_builder.py            # 纯 Python SquashFS 4.0 ZLIB 本地重打包器与 11 项离线安全校验门禁
│   ├── bench_ota_helper.py                 # 桌面稳压台架本地更新/回滚辅助脚本（BSSID 校验 + 网卡绑定）
│   ├── usb_adapter_analyzer.py                  # 只读 USB 描述符与 5GHz 802.11 信标协议兼容性分析工具
│   ├── wince_dim_userspace/
│   │   ├── dim_userspace_abi.h             # 车机侧接口数据结构与共享环缓 ABI 参考头文件
│   │   ├── omx_du1_renderer.h               # OMX VCP3 硬解与 DU1 图层渲染接口定义参考
│   │   └── dim_altscreen_daemon.c              # 车机侧免签用户态守护宿主框架（含版本校验门禁与后台保活状态机）
│   ├── dim_userspace_builder.py            # WinCE 7 ARMv7 免 CRT 交叉编译与免签应用容器打包辅助工具
│   ├── pe_binary_inspector.py              # 本地备份二进制版本一致性只读核验器（防版本失配异常）
│   ├── userspace_log_analyzer.py                  # 用户态侧载运行日志只读诊断脚本
│   ├── wince_arm_pe.py                          # LLVM -> WinCE 7 ARMv7 PE32 链接与导入表静态审计脚本
│   ├── app_container_codec.py                           # 免签用户态应用包容器格式（LZSS）纯 Python 编解码辅助模块
│   └── container_header_parser.py                           # 容器文件头结构只读解析基础库
├── scripts/
│   └── bench_update_helper.py                       # 桌面台架本地校验/更新命令行入口（默认支持 --dry-run 离线预检）
├── tests/c_harness/
│   └── altscreen_bridge_host_test.c             # 桥接层原生 C 多线程离线单元测试桩（验证会话启停、降级保底与 0 FD 泄漏）
└── pyproject.toml                               # Python 3.10+ 零第三方依赖项目配置
```

---

## 五、本地离线校验与测试说明（仅限自有设备备份台架研究）

> **前置安全要求**：任何构建与校验均在本地离线完成；若对本人合法持有的实验硬件进行台架验证，**必须先行完整备份原厂只读回滚镜像，并全程在桌面稳压 5V 电源供电下操作（严禁在车内操作）**。

```bash
# 1. 本地开发模式安装（仅依赖 Python 3.10+ 标准库；交叉编译需本地安装 LLVM/Clang）
pip install -e .

# 2. 只读分析已插入电脑的 USB 无线盒接口角色与 5GHz 信标兼容性特征
python -m dualscreen_bridge.usb_adapter_analyzer

# 3. 基于用户本人自有硬件合法提取的原厂备份包，在本地离线构建兼容层并执行 11 项安全门禁校验（纯离线）
python -m dualscreen_bridge.squashfs_bridge_builder

# 4. 执行离线刷前安全门禁预检（--dry-run 不发起任何网络写入）
python scripts/bench_update_helper.py --ssid CarPlayBox_xxxx --bssid 8c:88:2b:xx:xx:xx --dry-run
```

完整协议差异分析、动态链接钩子设计及多轮台架/静态实车调试记录请参阅：**[`docs/TECHNICAL_SOLUTION.md`](./docs/TECHNICAL_SOLUTION.md)**。

---

## 六、开放技术探讨方向（Open Research Topics）

欢迎在遵守 **[`DISCLAIMER.md`](./DISCLAIMER.md)** 非商业与零固件分发准则的前提下，交流探讨以下技术课题：

1. **跨嵌入式 Linux 平台的通用动态链接兼容层抽象**：探索不同无线芯片平台（如 `AIC8800` / `Realtek` 等）标准动态链接架构下的符号自动探测与配置化适配。
2. **车机侧开源免签用户态副屏守护的稳定性完善**：围绕中控窗口退入后台（`state=7`）时的解码线程生命周期管理、重连关键帧自愈及 `DU1` 显存租约安全恢复机制开展架构优化。
3. **紧凑型仪表安全视口（`352px` 纵向高度）的人机交互优化**：探讨标准 `instrumentcluster` 初始化 URI 参数与标准 USB HID Consumer Control 缩放报告在不同地图应用下的最佳可视比例尺。
4. **更严格的离线防误刷校验工具**：完善分区余量静态审计、电源稳定性提示与只读诊断日志自动脱敏工具。

---

## 七、车主初心与开源工具/项目单独致谢（Acknowledgments & Referenced Tools）

> **感谢沃尔沃让我们因车结缘、相遇于此。**
> 很高兴能在这片纯粹的开源天地里，遇到这么多“臭味相投”、志同道合的车主与极客开发者——大家纯粹出于对爱车的热爱聚在一起，用一行行代码共同打磨和完善我们的 Sensus 车机系统，让每一次日常驾驶都变得**更有乐趣、更从容安全、更美好**。

本研究在探索、开发与台架验证过程中，实际使用或参考了以下优秀的开源工具、SDK 与社区先驱项目。谨在此将各个项目及其作者**单独罗列**，致以最诚挚的感谢（排名不分先后）：

| 开源项目 / 工具 | 作者 / 维护者 | 在本研究中的用途、参考与启发 |
| :--- | :--- | :--- |
| **[OpenIHU](https://github.com/x119/OpenIHU)** | [@x119](https://github.com/x119) 及社区贡献者 | 搭建了纯粹友善的非商业技术社区，公开了 Sensus WinCE 7 免 CRT 用户态构建思路与中控全屏物理比例研究 |
| **Sensus SDK & Tools** | [@sasdallas](https://github.com/sasdallas) | 提供了 Sensus 原生系统 DLL 导出符号定义（`.def`）、头文件与车机侧基础 SDK 工具参考 |
| **[sensus-sdk](https://github.com/sls13n/sensus-sdk)** / **[sensus-ihu](https://github.com/sls13n/sensus-ihu)** / **[vcm-simulator](https://github.com/sls13n/vcm-simulator)** | [@sls13n](https://github.com/sls13n) | 提供了 WinCE 7 / Qt 交叉构建环境探索、IHU 系统组件分析与桌面台架通信仿真工具 |
| **[SPAppstore (Homebrew)](https://github.com/aaayd/SPAppstore)** / **[SensusRemoteLogger](https://github.com/aaayd/SensusRemoteLogger)** | [@aaayd](https://github.com/aaayd) (*Hayd*) | 构建了免签 USB 侧载应用安装管理生态与车机远程日志采集调试工具 |
| **[aoihu](https://github.com/venraij/aoihu)** | [@venraij](https://github.com/venraij) (*MisterNick*) | 整理了系统的 IHU 硬件架构、软件服务拓扑与开发模拟知识库文档 |
| **[sensus-ihu-architecture](https://github.com/pengee/sensus-ihu-architecture)** / **[SensusProbe](https://github.com/pengee/SensusProbe)** | [@pengee](https://github.com/pengee) | 汇总了详实的 Sensus IHU 软硬件架构 Wiki 与运行态探测分析参考 |
| **[ihu-emmc-dump](https://github.com/elliotnash/ihu-emmc-dump)** | [@elliotnash](https://github.com/elliotnash) | 提供了 IHU 3.2 只读备份工具，使车主可在本地对自有车机备份文件安全开展只读符号与版本一致性核验 |
| **[lysviewv2.0](https://github.com/Lystic317/lysviewv2.0)** | [@Lystic317](https://github.com/Lystic317) / [@Zephyre195](https://github.com/Zephyre195) | 先驱性地验证了 `IHU 3.2` 用户态全屏视口扩展与双屏图层交互在实车上的可行性 |
| **[Sensus-CarPlay-Core](https://github.com/nis057489/Sensus-CarPlay-Core)** / **[Sensus_Fullscreen_Carplay](https://github.com/nis057489/Sensus_Fullscreen_Carplay)** | [@nis057489](https://github.com/nis057489) (*wew*) | 提供了模块化的用户态全屏渲染核心架构与高帧率图形管线优化思路 |
| **[Nordlys](https://github.com/mortymortmort/Nordlys)** | [@mortymortmort](https://github.com/mortymortmort) (*mort*) | 持续推动了 Sensus 全屏显示与液晶仪表地图联动的实车体验打磨与多版本验证 |
| **[vbf-usb-pack](https://github.com/madboydwg/vbf-usb-pack)** / **[vbfdecode](https://github.com/consp/vbfdecode)** / **[vbf_extractor](https://github.com/gorgiaxx/vbf_extractor)** | [@madboydwg](https://github.com/madboydwg) · [@consp](https://github.com/consp) · [@gorgiaxx](https://github.com/gorgiaxx) | 提供了容器文件头与 LZSS 格式解析工具参考，启发了本仓库纯 Python 免签用户态容器离线校验器的编写 |
| **[sensus-slint](https://github.com/AYastrebov/sensus-slint)** / **[sensus-kit](https://github.com/AYastrebov/sensus-kit)** | [@AYastrebov](https://github.com/AYastrebov) | 提供了现代跨平台 UI 工具链与 PC 端模拟调试的优秀工程实践 |
| **[LLVM / Clang & LLD](https://llvm.org/)** · **[squashfs-tools](https://github.com/plougher/squashfs-tools)** · **[Python](https://www.python.org/)** | LLVM Project · Phillip Lougher · PSF | 支撑了 ARMv7 Linux (`musl-armhf`) 动态桥接库交叉编译、WinCE 7 ARMv7 PE32 构建及 SquashFS 4.0 离线完整性校验 |

*(注：本项目系车主个人非商业互操作性技术研究，与 Volvo 官方无任何隶属或授权关联；仓库内源码均独立编写，未复制或分发任何第三方 GPL 代码或原厂固件，详见 [`NOTICE.md`](./NOTICE.md)。)*
