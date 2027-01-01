# Volvo SPA (Sensus IHU 3.2) 車載雙螢幕無線投射互操作性技術研究（中控全螢幕 + 12.3" 液晶儀錶副螢幕適配）

> 🌐 **Languages / 多語言切換**: [简体中文](./README.md) | [English](./README.en.md) | **繁體中文** | [Svenska](./README.sv.md) | [Deutsch](./README.de.md)
> 📄 **技術白皮書**: [简体中文](./docs/TECHNICAL_SOLUTION.md) | [English](./docs/TECHNICAL_SOLUTION.en.md) · ⚖️ **法律與免責聲明**: [简体中文](./DISCLAIMER.md) | [English](./DISCLAIMER.en.md)

> [!CAUTION]
> **高風險實驗項目 · 硬體損壞、保固喪失與行車安全嚴正警示**
> 1. **刷機變磚與喪失原廠保固風險自負**：向無線轉換盒或車載資訊娛樂主機載入非官方實驗程式，可能導致**無線盒永久損壞變磚（單一分割區無 A/B 備份）、車機異常重啟或功能失效，並可能導致車輛或配件喪失原廠保固資格（Warranty Void）**。本專案按 **「現狀（AS IS）」** 提供，無任何擔保，一切風險與後果由操作者本人獨立承擔。
> 2. **嚴禁行車途中操作與控車安全紅線**：所有編譯、刷寫與測試**僅限在桌面穩壓台架或封閉場地駐停（`P` 檔）靜態環境下進行**，嚴禁在公共道路行駛或引擎發動電壓瞬降期間操作。本研究嚴格物理隔離於**座艙娛樂顯示域**，絕不觸碰底盤 `FlexRay`/動力/轉向/煞車匯流排；駕駛人行駛時須嚴格遵守交通法規，以實際路況為準，切勿分心調試。

> [!IMPORTANT]
> **非商業研究屬性 · 商標無關聯 · 零韌體分發 · 零安全破解聲明**
> - **僅限個人非商業學術交流**：本儲存庫為個人業餘針對異構車載多螢幕協定互操作性（Interoperability）的技術筆記與相容層程式碼，**嚴禁用於任何商業販售、付費代刷、改裝牟利或捆綁硬體銷售**。
> - **非官方專案**：本專案與 **Volvo Car Corporation**、**Apple Inc.** 及任何無線轉換盒硬體廠商**無任何隸屬、授權、合作或背書關係**；文中提及相關商標僅屬客觀說明相容性環境的指示性合理使用。
> - **零韌體分發與零破解邊界**：本儲存庫**不包含、亦絕不提供**任何車機原廠 `.vbf`/快閃記憶體映像、Apple 閉源協定堆疊或第三方轉換盒 `.bin`/`app.img` 韌體（請勿在 Issue 中索取）；本方案**不破解、不繞過、不偽造**任何 MFi 硬體鑑權憑證、HomeKit 簽章、DRM 版權保護或整車 ECU 安全存取校驗。操作前請詳閱 **[`DISCLAIMER.md`](./DISCLAIMER.md)** 與 **[`NOTICE.md`](./NOTICE.md)**。

---

## 一、研究背景與核心技術思路

在搭載 **Sensus `IHU v3.2`** 主機、9 吋直立中控螢幕（`CSD`）與 12.3 吋全數位液晶儀錶（`DIM`）的 SPA 平台車款上，當車機側已啟用儀錶中央導航視窗配置並配合使用者空間雙螢幕擴展後，**有線 USB 直連 iPhone** 可同時渲染中控主螢幕與儀錶副螢幕地圖（`AltScreen`, `streamType=111`）；但接入市售常規單流原廠口無線轉換盒時，預設僅有中控單螢幕建立畫面。

本研究從**跨世代協定互操作性與嵌入式 Linux 標準動態連結適配**角度梳理了成因，並提供**不拆車、不剪線、不刷寫車機作業系統分割區、不改動轉換盒原廠主程式二進位檔**的實驗性相容橋接方案：

- **非侵入式車機與線束邊界**：完整保留原車 `Inova APIX2` 視訊/乙太網路複合線束，不向 `IHU v3.2` 刷寫修改版 OS/APP 系統分割區。
- **雙側異構協定轉換橋（Dual-Leg Protocol Bridge）分析**：原廠口無線轉換盒需在車機有線側（舊版 `AirPlay/280.x` `AES-128-CTR`）與手機無線側（新版 `AirPlay/320.x` `ChaCha20-Poly1305`）之間完成跨世代橋接；常規韌體預設面向主流單螢幕車機設計，在螢幕拓撲聲明、副螢幕串流路由、`iAP2` 組件同步與副螢幕關鍵影格請求 4 個環節僅保留了單螢幕主路徑（屬常規單流產品設計取捨）。
- **POSIX `LD_PRELOAD` 9 符號相容橋接層（`libaltscreen_bridge.so`）**：在零修改原廠執行檔的前提下，透過單行程預載入橋接庫同步原車雙螢幕描述、對齊 `320.x` `enabledFeatures` 協商欄位、建立副螢幕工作階段串流重封裝通道及多工作階段 `iAP2` 隔離轉發，並內建連續異常自動熔斷回退原版守護。

---

## 二、不同硬體架構適用場景客觀對比

| 硬體架構類別 | 典型介面與系統特徵 | USB 物理角色行為 | 在原車 Role-Switch 主機口下的雙螢幕適配性 |
| :--- | :--- | :--- | :--- |
| **A. 掛載雙螢幕相容橋接層的嵌入式 Linux 原車口轉換盒**<br>*(參考平台：全志 ARMv7 `TinaLinux` `musl-armhf` + `AIC8800` 5GHz, `HW3` 架構)* | 原車口標準配件枚舉（動態連結 `libAirPlay.so` / `libiAP2Link.so`） | 支援回應車機 `bRequest=0x51` Role Switch 切換為 **USB Host** | **✅ 支援雙螢幕實驗適配**<br>*(需與車機端雙螢幕接收擴展同時啟用)* |
| **B. 預設單流韌體態的原車口無線轉換盒**<br>*(面向常規單螢幕原廠車機設計的通用無線盒)* | 原車口標準配件枚舉（公版預設單流轉發邏輯） | 支援回應車機 Role Switch 切換為 **USB Host** | **⚪ 僅中控單螢幕運作**<br>*(預設未轉發副螢幕拓撲與 `streamType=111`)* |
| **C. 面向後裝 Android 車機的 USB 從設備接收器**<br>*(需配合 Android 車機端宿主 App 運作的專用接收棒)* | 自訂廠商 VID/PID（面向 Android USB Host 協定） | 全程固定為 **USB Device**（無 Role Switch） | **➖ 介面場景不匹配**<br>*(專為後裝 Android 主機設計，不適用於原車 WinCE 口)* |

---

## 三、本地離線校驗與快速開始（僅限自有設備備份台架研究）

```bash
# 1. 本地開發模式安裝（僅依賴 Python 3.10+ 標準函式庫，零第三方套件依賴）
pip install -e .

# 2. 唯讀分析已插入電腦的 USB 無線盒角色與 5GHz 信標相容性（支援 --lang zh 或 --lang en）
python -m dualscreen_bridge.usb_adapter_analyzer --lang zh

# 3. 基於本人自有硬體合法提取的原廠備份包，在本地離線建置相容層並執行 11 項安全門禁校驗
python -m dualscreen_bridge.squashfs_bridge_builder

# 4. 執行離線刷前安全門禁預檢（--dry-run 不發起任何網路寫入；台架操作嚴禁在車內進行）
python scripts/bench_update_helper.py --ssid CarPlayBox_xxxx --bssid 8c:88:2b:xx:xx:xx --dry-run
```

完整技術細節請參閱 **[中文技術白皮書](./docs/TECHNICAL_SOLUTION.md)** 或 **[English Technical Whitepaper](./docs/TECHNICAL_SOLUTION.en.md)**。

---

## 四、車主初心與開源社群致謝

> **感謝 Volvo 讓我們因車結緣、相遇於此。** 很高興能在這片純粹的開源天地裡，遇到這麼多志同道合、「臭味相投」的車主與極客開發者，攜手打磨並完善我們的 Sensus 車機系統，讓每一次駕駛都變得**更有樂趣、更安全、更美好**。

誠摯感謝 **OpenIHU 社群（`X119` 等）** 以及 **`Lystic (Zephyre195)`、`mort`、`wew (nis057489)`、`Hayd (aaayd)`、`sasdallas`、`MisterNick (venraij)`、`sls13n`、`AYastrebov`** 等所有無私分享的開發者與實測車友（詳見 [`NOTICE.md`](./NOTICE.md)）。
