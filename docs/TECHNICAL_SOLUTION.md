# 原车口嵌入式 Linux 无线转换盒与 Volvo SPA (Sensus IHU 3.2) 双屏无线投屏互操作性技术方案

> 🌐 **Languages / 语言切换**: **简体中文** | [English](./TECHNICAL_SOLUTION.en.md) | [🏠 返回首页](../README.md)

> [!IMPORTANT]
> **合规与安全前置声明**：本文档系**个人非商业软件互操作性（Interoperability）研究记录**，与 Volvo Car Corporation、Apple Inc. 及任何第三方转换盒硬件厂商无任何官方关联。本研究**不包含、不分发**任何原厂固件二进制，**不破解、不绕过**任何 MFi 硬件鉴权、HomeKit 配对签名、DRM 保护或整车安全访问机制。一切实验操作存在硬件变砖与丧失原厂质保风险，且**严禁在车辆行驶或点火瞬态期间进行**。操作前请务必完整阅读根目录 **[`DISCLAIMER.md`](../DISCLAIMER.md)**。

---

## 1. 研究背景与互操作性问题定义

在搭载 **Sensus `IHU v3.2`** 信息娱乐主机、9 寸中控竖屏（`CSD`）与 12.3 寸全液晶仪表（`DIM`）的 SPA 平台车型上，原车 USB 接口默认仅声明单块中控屏幕（`748×480`）。

在技术爱好者探索双屏导航投屏（中控全屏 + 液晶仪表中央地图视口 `AltScreen`, `streamType=111`）的过程中，存在一个典型的**跨设备互操作性现象**：
1. 当车机端已开启仪表中央地图视口配置（`CEM Parameter #223 = 0x04`）并运行免签用户态双屏接收扩展时，**通过 USB 数据线直连 iPhone** 可正常建立中控主屏（`748×856`）与左侧 12.3 寸仪表副屏（`640×384`）双路视频流；
2. 但当改用市售常规原车口无线转换盒（默认面向主流单屏车机设计）连接时，**中控主屏虽可正常无线投屏，仪表副屏画面却无法建立**；若简单向无线侧转发多屏数组而未对齐新版协议规范，还会触发手机端在毫秒级主动断开连接并导致无线热点周期性重启。

本文基于自有合法硬件在本地开展的跨端协议兼容性分析与五轮静态实车日志核验，系统阐述双侧协议代际差异的底层原因，并记录基于标准 POSIX `LD_PRELOAD` 的 **9 符号非侵入式兼容桥接方案**。

---

## 2. 协议代际差异分析：为什么常规单流无线盒无法直通双屏？

### 2.1 架构本质：跨协议代际的“双侧应用层协议转换桥（Dual-Leg Protocol Bridge）”

原车口无线转换盒并非在 USB 物理层或 TCP/IP 网络层做数据包透明转发（USB-over-IP），而是因为**车机有线侧与手机无线侧运行着代际不同、传输承载与会话加密算法均不相同的两套标准协议栈**，转换盒必须在应用层分别完成两侧的独立会话建立与媒体帧桥接：

| 对比维度 | 车机有线侧（Leg A：转换盒 <-> 车机 `IHU v3.2`） | 手机无线侧（Leg B：iPhone <-> 转换盒） |
| :--- | :--- | :--- |
| **物理与网络承载** | 经标准 USB Role Switch（`bRequest=0x51`）后转换盒切换为 **USB Host** 连接车机（`0x06D3:0x6020`），并行承载 **USB Bulk `iAP2`** 与 **`usb0` `CDC-NCM` IPv6 链路本地网络** | **经典蓝牙 RFCOMM Ch7**（首次连接交接 `0x5702/0x5703` Wi-Fi 参数）+ **5GHz Wi-Fi (Ch149)**（广播 `00:A0:40` 无线能力信标，已配对终端走 `_carplay-ctrl._tcp` Bonjour 快连） |
| **AirPlay 协议栈代际** | 早期版本 **`AirPlay/280.33.12.2`**（车机 `DipoClient.dll`） | 较新版本 **`AirPlay/320.17.3`**（转换盒 `libAirPlay.so`） |
| **原厂硬件鉴权流程**<br>*(本研究保持 100% 原样不改动)* | 车机板载官方硬件协处理器鉴权：`POST /auth-setup` 协商生成会话主密钥 `sessionAesKey` | 标准 HomeKit 配对鉴权：首次 `POST /pair-setup`（SRP6a + Ed25519 长期公钥落盘 `default.keychain`）；重连 `POST /pair-verify`（Curve25519 ECDH） |
| **RTSP 控制通道封装** | `usb0` IPv6 `:7000` 明文 RTSP 会话 | 基于配对会话密钥保护的 ChaCha20-Poly1305 加密 RTSP 会话 |
| **H.264 视频流会话保护** | 由 `sessionAesKey` 标准派生的 **`AES-128-CTR`** 会话流 | 由 `PairingSessionDeriveKey` (`DataStream-Salt%llu`) 标准派生的 **`ChaCha20-Poly1305`** 会话流（128B 帧头作 AAD + 16B Tag） |
| **多屏特性协商校验规则** | `280.x` 仅需 `/info` 包含 `extendedFeatures: ["altScreen", "viewAreas"]`，允许主屏省略 `type`/`viewAreas` | `>= 320` 启用客户端特性一致性核验（`carEndpoint_checkCarPlayFeatureAcceptance`），要求 `/info` 根字典与**每次 `SETUP` 响应根字典**同步声明 **`enabledFeatures: ["altScreen", "viewAreas"]`** |

由于市面绝大多数原厂车机仅有一块中控屏幕，常规无线转换盒的桥接主程序默认按**单屏幕最小功能集**实现（这属于合理的产品形态取舍，并非硬件故障），因此在以下 **4 个应用层转发环节**未包含第二屏幕的元数据与流路由。

### 2.2 常规单流转换盒（ARMv7 Linux `HW3` 参考平台）的 4 处单屏裁剪点

1. **环节一：`RTSP GET /info` 屏幕列表仅提取首屏标量且未声明 `320.x` 根级 `enabledFeatures`**
   - 车机侧解析回调仅提取了首块屏幕的宽高与物理尺寸标量，无线侧属性查询函数 `_getScreenDisplays` 读取多屏缓存槽位为空后恒回退至 `AirPlayInfoArrayAddScreenDisplay`，仅向手机构造 1 块 8 键主屏字典。
   - 同时，盒内 `320.17.3` 版本的 `libAirPlay.so` 默认未内置 `"enabledFeatures"` 字段输出逻辑；在 `sourceVersion >= 320` 下若仅追加 `displays[1]` 而未在根字典确认 `enabledFeatures`，手机端会在收到 `/info` 后约 `20~30 ms` 内主动终止连接。

2. **环节二：`streamType = 111`（`AltScreen` 副屏视频流）不在默认流类型跳转表内**
   - 盒内 `libAirPlay.so` 的流建立入口默认仅映射 `streamType` `100..110`（音频与主屏视频），收到 `streamType = 111` 时返回不支持错误码（`-6727`），且车机侧客户端默认仅维护单路 `110` 视频转发状态机。

3. **环节三：单进程内 4 套异构 `iAP2` 会话独立终结，默认未映射导航引导组件参数**
   - 桥接主进程在运行期内按序管理 **4 套不同角色的 `iAP2` 实例**：① Role Switch 前的 `HIDIAPSession`（`/dev/hidg0`）；② 连接车机 USB 的 `ProxyIAP2`；③ 经典蓝牙 RFCOMM 上的 `BluetoothIAP2Session`（仅负责 `0x5703` Wi-Fi 参数交接）；④ Wi-Fi TCP 上的 `CarPlayIAP2Session (CPIAP)`。
   - 默认逻辑在本地完成车机 `0x1D01` 握手后，在无线 `CPIAP` 侧按固定 16 项基础参数构造身份声明，未包含可选的 `Parameter 29`（`RouteGuidanceDisplayComponent`）及 `0x5200..0x5204` 路线引导消息转发规则。

4. **环节四：车机端 `POST /command` (`forceKeyFrame`) 关键帧恢复指令未携带副屏 `uuid`**
   - 当车机副屏硬件解码器因无线信道抖动请求刷新副屏 IDR 关键帧时，桥接程序在转发 `forceKeyFrame` 命令时默认调用了无参主屏刷新接口，丢弃了请求字典中的副屏 `displays[1].uuid`，导致副屏丢包后无法及时获发新关键帧。

---

## 3. 非侵入式双端协同架构设计

本方案坚持 **「零破线、不改车机系统分区、不改转换盒原厂二进制」** 的最小干预原则，由车机端用户态接收扩展与转换盒端动态链接预加载库协同工作：

### 3.1 车机侧（`IHU v3.2`）原车显示链路与双门控前置条件

1. **原车 `Inova APIX2` 双通道物理拓扑**：
   - `IHU (0x1201)` 与 12.3 寸 `DIM (0x1801)` 通过单根 4-pin HSD **Inova `APIX2`** 线束同时承载两路独立业务：
     - **通道 1（以太网旁路 `198.18.34.1 -> 198.18.24.1:50000`）**：传输媒体封面与曲目元数据；
     - **通道 2（像素扫描流 `DU1` Plane 2 / `Primary Surface 1`）**：分辨率 `640×480 @ 32bpp BGRA8888`（`row_stride=2560 B`, `order=0x20`），双圆盘收缩后的中央无遮挡安全视口为 **`464×370 @ (88, 34)`**（副屏 H.264 协商流为 **`640×384`**）。
2. **仪表视口激活的双重前置门控**：
   - **配置门控**：车辆已具备导航地图视口配置（`CEM Parameter #223 = 0x04` 及 `DIM DID 0xDB50 = 0x00`）；
   - **驾驶员交互门控**：驾驶员通过方向盘右侧菜单主动将仪表中央区域切换至地图槽位（`DIM` 本地安全 MCU 经 `0xDC01` 上报状态，绝不强行覆盖仪表原厂法定安全指示区）。
3. **车机免签用户态侧载配合**：通过免签用户态应用接口（`31667039` 容器格式）在内存中向 USB 口声明双屏描述，接收 `streamType=111` H.264 流并交由瑞萨 R-Car H2 `OMX.RENESAS.VIDEO.DECODER.H264`（`bReorder=0`）硬件解码后写入 `DU1` 表面。

### 3.2 无线转换盒侧 9 符号 `LD_PRELOAD` 兼容桥接层（`libaltscreen_bridge.so`）

利用盒内 Linux 用户态标准 ELF 动态链接特性（无 `DT_SYMBOLIC` 锁死），构建仅依赖系统 `libc.so` 的轻量级共享库 `libaltscreen_bridge.so`，通过以下 **9 个标准 PLT 导出符号**补齐双屏兼容路径（原厂 `/bin/CarPlayProxy.orig` 与各 `.so` 库保持 100% 原始字节不变）：

| 钩子序号 | 标准动态符号名 | 所属模块上下文 | 兼容性适配职责说明 |
| :---: | :--- | :--- | :--- |
| **#1** | `CFBinaryPlistV0CreateWithData` | `libCoreUtils.so` | 读取车机 `GET /info` 返回的原始屏幕配置字典，深拷贝 `displays[0..1]`、`displays[1].uuid` 与 `extendedFeatures`；**仅当检测到车机端本身已声明双屏（或开启台架测试标志）时才激活双屏桥接**，对普通单屏车机保持零干预。 |
| **#2** | `AirPlayReceiverServerPlatformCopyProperty` | `libAirPlay.so` | 按 `320.x` 多屏规范格式化无线侧 `displays` 数组：保持主屏 `displays[0]` 原车参数（`748×856`），规范化副屏 `displays[1]`（显式包含 `"type": 111`、`"initialViewArea": 0`、4 键矩形 `"safeArea"`、无触控副屏省略 `"primaryInputDevice"`、无线帧率上限收敛 `maxFPS <= 30`）及紧凑视口 `initialURL`。 |
| **#9** | `AirPlayCopyServerInfo` | `libAirPlay.so` | 在 `Tier 0` 双屏协商模式下向根 `/info` 响应字典补充 **`"enabledFeatures": ["altScreen", "viewAreas"]`**，并按需在 `"hidDevices"` 中注册绑定至副屏 `uuid` 的标准 USB Consumer Control 缩放报告描述符（`0x022D AC Zoom In` / `0x022E AC Zoom Out`）；同时提供 **`Tier 0 -> Tier 1 (+1.7s)` 两级同会话单屏自动回退保底**。 |
| **#3** | `AirPlayReceiverSessionSetup` | `libAirPlay.so` | ① 在 `Tier 0` 模式下为成功 `SETUP` 响应根字典同步补齐 `"enabledFeatures"`；<br>② 识别 `streamType == 111` 请求（兼容单独建立与 `110+111` 合并建立），调用盒内原生 `PairingSessionDeriveKey` 标准接口获取无线侧会话流密钥；<br>③ 经原厂 **`*gAirPlayQueue` 串行队列**向车机发送 `SETUP(type=111)`（确保 RTSP `CSeq` 严格顺序递增），调用原厂流密钥派生接口建立车机 `usb0` IPv6 副屏连接并启动独立转发线程。 |
| **#4** | `AirPlayReceiverSessionTearDown` | `libAirPlay.so` | 当手机端单独结束导航并发出 `TEARDOWN(type=111)` 时，干净停止副屏转发线程、异步通知车机释放 `111` 流，并置 `*outDone = 0`，确保中控主屏 `110` 与音频会话持续稳定运行。 |
| **#5** | `iAP2LinkRunLoopCreateDevice` | `libiAP2Link.so` | 校验接收回调指针精确匹配车机侧 `iap2_dev_recv_data`，**严格隔离 `HIDIAPSession`**；线程安全重组分片 `iAP2` 报文，识别车机实收组件能力，并在无线 `CPIAP` 就绪前暂存车机提前发出的 `0x5200` 订阅请求。 |
| **#6** | `_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh` | `libiAP2Link.so` | 仅在已锁定的 Wi-Fi `CPIAP` 会话上桥接 `0x520x` 路线引导消息，并在收到手机 `0x1D02`（`IdentificationAccepted`）确认瞬间重放暂存的 `0x5200` 请求，消除双侧建链约 `3~7 秒` 的异步时间窗。 |
| **#7** | `iAP2LinkQueueSendData` | `libiAP2Link.so` | 检查 `0x1D01` 消息表特征，**严格区分蓝牙 RFCOMM 配网身份包（仅含 `0x5703`）与 Wi-Fi TCP 业务身份包（含 `0x4154/0x5000`）**：对蓝牙配网包 100% 原样放行，仅在 Wi-Fi 业务身份包上按车机实收能力镜像同步 `Parameter 29` 与 `0x5200..0x5204`。 |
| **#8** | `AirPlayReceiverSessionForceKeyFrame` | `libAirPlay.so` | 车机端请求关键帧时，在保留主屏关键帧刷新的同时，若副屏 `111` 处于活跃状态则同步补发携带 `displays[1].uuid` 的副屏关键帧请求。 |

### 3.3 副屏视频流零重编码桥接与关键帧自愈机制

转换盒主控无需执行任何 H.264 视频软解码或重编码，副屏 `640×384@30fps` 视频帧在独立线程内仅通过盒内原有密码学库 API 完成会话流格式衔接：
- **`opcode == 1`（明文 `avcC` SPS/PPS 参数头，`High@L3.0`）**：保持原始字节无损直通车机；
- **`opcode == 4`（空闲保活空帧）**：在桥接层本地吸收，避免干扰车机旧版 `280.x` 接收栈；
- **`opcode == 0`（H.264 视频访问单元）**：使用盒内 `libCoreUtils.so` 原有 `chacha20_poly1305` 与 `AES_CTR` 接口在固定缓冲区内就地完成会话包验证与重封装，通过单次 `send(..., MSG_NOSIGNAL)` 零拷贝发出，并配置套接字缓冲与 QoS 优先级防止主屏 `60fps` 突发流量造成副屏排队饥饿。
- **关键帧（IDR）自愈与超时回收看门狗**：建流初期若连续收到非 IDR 预测帧，或运行期超过 `2.5s` 无新帧更新时，主动请求一次副屏关键帧以防车机硬件解码器因缺少参考帧不输出画面；若超过 `7.5s` 确认流已静默终止，则自动异步通知车机释放副屏通道。

---

## 4. 五轮台架与静态实车验证演进记录

下表汇总了开发过程中通过日志分析解决的五类典型跨代际协议互操作性问题，供研究同类嵌入式显示桥接的开发者参考：

| 验证阶段 | 观察到的兼容性现象 | 协议层根本原因定位 | 工程改进措施 |
| :---: | :--- | :--- | :--- |
| **阶段 1**<br>多会话隔离 | USB Role Switch 后车机 `iAP2` 链路偶发停滞或蓝牙 Wi-Fi 参数交接失败 | 同一进程内后初始化的 `HIDIAPSession` 覆盖了 `ProxyIAP2` 回调槽位；蓝牙与 Wi-Fi `iAP2` 共用底层发送函数，修改蓝牙 `0x1D01` 影响了 `0x5703` 配网交互 | 钩子 #5 增加回调函数指针精确匹配门禁；钩子 #7 增加蓝牙/Wi-Fi `0x1D01` 报文特征鉴别，确保蓝牙配网链路零改动 |
| **阶段 2 ~ 3**<br>多屏字典校验 | 手机连入 Wi-Fi 获取 `GET /info` 后约 `19~22 ms` 主动断开连接，随后触发 15s 超时循环 | 副屏字典清洗时遗漏了 `320.x` 必选键 `"type": 111` 与 `"initialViewArea": 0`，且连续重试仍返回同一多屏结构 | 严格对齐多屏字段规范，并设计 **`Tier 0 -> Tier 1 (+1.7s)` 两级同会话自动保底**（若首次多屏协商未进入建流即断开，`+1.7s` 第二次查询立即自动退回 100% 原厂单屏配置） |
| **阶段 4**<br>协议代际门禁 | `Tier 1` 保底验证中控全屏无线秒连稳定；同时定位 `Tier 0` 在 `30 ms` 断开的剩余协议差异 | 车机 `280.x` 仅需 `extendedFeatures`，而盒端 `320.17.3` 下客户端强制核验 `/info` 根字典与每次 `SETUP` 响应根字典中的 `"enabledFeatures"` 确认列表 | 新增钩子 #9 `AirPlayCopyServerInfo` 并在钩子 #3 全成功分支同步补充根级 `"enabledFeatures": ["altScreen", "viewAreas"]` |
| **阶段 5**<br>双屏同步点亮 | **静态实车验证中控 `748×856` 全屏与左侧 12.3 寸仪表副屏地图同步稳定渲染** | 仪表中央视口纵向有效高度为 `352px`，默认顶/底双浮层（转向卡 + 重复的底部 ETA 横幅）占用约 `42%` 纵向空间，且原车缺少绑定至副屏的比例尺缩放输入设备 | 启动针对紧凑视口的参数优化 |
| **阶段 6**<br>视口与比例尺优化 | 通过全部 11 项离线完整性校验与原生 C 多线程压测 | 1) 默认将副屏 `initialURL` 设为 `maps:/car/instrumentcluster?showETA=no&showSpeedLimit=no&showCompass=no`（隐藏与中控重复的底部横幅，释放 `25%~30%` 地图视野，支持外部标志文件免重刷切换）；<br>2) 在 `Tier 0` 注册副屏标准 Consumer Control 缩放 HID，在首帧 IDR 锁定后发送 2 级标准 `AC Zoom In` 报告适度拉近路口比例尺 | 全部配置均保留外部开关文件，可随时关闭或恢复原值 |

---

## 5. 其他常见技术路线的工程可行性与风险评估

在确定上述“原车口 Linux 无线盒动态链接桥接 + 车机免签用户态配合”路线前，我们也评估了社区曾讨论的其他思路，客观对比如下：

1. **路线对比 A：使用面向后装 Android 车机设计的 USB 从设备接收器**
   - **技术评估**：该类接收器专为已安装 Android 宿主应用的后装车机设计（主机固定为 USB Host，接收器固定为 USB Device）。而沃尔沃原车 `IHU` 白框口要求接入设备支持标准 USB Role Switch 并在握手后反转为 USB Host，两者物理角色设计目标不同，因此无法在原车 WinCE 主机口上直接互通（属接口适用场景差异，而非硬件质量问题）。
2. **路线对比 B：外加独立视频处理板并截断仪表 4-pin HSD 线束进行物理切屏**
   - **技术评估**：原车 `IHU <-> DIM` 的 `Inova APIX2` 单根线束同时复用 `198.18.24.1:50000` 以太网数据通道与 `DU1` 视频流（部分配置还级联抬头显示 `HUD`）。物理破线截断不仅破坏原车线束完整性，还会中断仪表以太网通信并触发整车故障诊断码（DTC），工程风险过高，不建议采用。
3. **路线对比 C：重打包并刷写车机操作系统/应用系统分区（OS/APP VBF）**
   - **技术评估**：直接刷写修改版车机系统分区存在极高的主机变砖风险，且难以安全回滚。坚持采用免签用户态应用层方案，可在移除后无损恢复原厂状态。
4. **路线对比 D：借助原车车载热点（VCM `192.168.55.0/28`）在车机内部运行独立无线接收服务**
   - **技术评估**：`IHU v3.2` 内部通信管理防火墙默认隔离了 VCM 车载热点至主机本地服务的回程路由，且在车机有限内存内额外部署独立无线协议栈易与原厂 `DiPO.exe` 产生资源及音频焦点冲突。

---

## 6. 单分区嵌入式设备防变砖设计与台架安全准则

由于轻量级 Linux 无线盒通常仅有 **`4 MiB` 单一只读 SquashFS 应用分区（无 A/B 备份分区）**，任何实验操作必须将**防变砖与可无损回滚**置于首位：

1. **离线 11 项自动化校验门禁（`masno_hw3_firmware_builder.py`）**：
   - 在纯离线阶段强制校验：外层归档 `appmd5sum.txt` 一致性、SquashFS `4 KiB` 对齐、分区容量安全上限（预留 `>450 KiB` 余量）、原厂 `CarPlayProxy.orig` 与其余 66 个系统文件 100% 字节零改动、Shell 脚本纯 `LF` 换行与可执行权限、ARMv7 硬浮点 ABI、`DT_NEEDED` 仅依赖 `libc.so`，以及所有动态解析符号均在目标运行库中确实存在。
2. **恢复后台前置独立拉起与 `/mnt/app` 零挂载占用（`carplay_proxy_watchdog.sh`）**：
   - 启动守护脚本第一条逻辑即执行 `cd /tmp` 释放 `/mnt/app` 目录句柄，并将升级恢复服务 `UpdateServer` 拷贝至 `/tmp` 独立拉起，确保即便主业务进程退出，Web 恢复页面与分区卸载回滚通道始终可用。
3. **单进程作用域严格隔离 + `<15s × 2` 崩溃自动熔断 + 外部物理旁路开关**：
   - `libaltscreen_bridge.so` 在构造函数入口立即执行 `unsetenv("LD_PRELOAD")`，确保后续通过 `system()` 拉起的 `hostapd`、蓝牙守护与网络工具绝不继承预加载库；
   - 若主程序在 `<15s` 内连续异常退出 2 次，守护脚本自动记录并置位 `/tmp/disable_altscreen_bridge` 熔断预加载，立即以纯原厂 `CarPlayProxy.orig` 运行；同时支持在外部存储放置 `disable_altscreen_bridge` 文件手动旁路。
4. **台架操作安全铁律**：
   - 必须在操作前完整备份并妥善保存本人自有设备的原厂回滚镜像；
   - **仅限在桌面稳压 5V USB 电源供电下执行更新或回滚**（严禁在车辆上电/点火期间操作），操作期间建议暂时关闭附近已配对手机蓝牙，避免手机自动回连触发设备重启 Wi-Fi 热点中断传输。

---

## 7. 当前研究边界与开放协作课题

本研究目前仍处于实验性持续完善阶段，以下课题欢迎感兴趣的开发者共同交流探索：

1. **有线直连冷启动基线的多样本交叉复核**：在彻底移除一切外部 U 盘用户态扩展并冷启动休眠后，不同软件版本 `IHU v3.2` 在仅开启 `#223=0x04` 时的原厂有线投屏行为边界统计。
2. **车机侧完全开源免签用户态守护的闭环完善**：本仓 `wince_dim_sideload/` 目前提供了包含二进制 CRC32/指令序言安全校验门禁、焦点防抢占与 `state=7` 后台保活状态机的宿主框架参考，进程内委托对接与 `OMX VCP3 -> NV12 -> DU1` 渲染管线仍有待进一步独立闭环，以更好解决前台窗口隐藏时的后台持续渲染问题。
3. **多平台嵌入式 Linux 无线盒的通用兼容层适配**：将符号探测与配置读取进一步解耦，探索对更多采用标准动态链接架构无线盒的非侵入式兼容支持。
4. **跨 iOS 版本与不同导航应用的视口交互体验收集**：收集不同系统版本与地图应用在仪表副屏安全视口下的帧率稳定性与比例尺适配反馈。
