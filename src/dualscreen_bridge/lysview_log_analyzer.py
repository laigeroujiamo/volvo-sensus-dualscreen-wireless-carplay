"""Lysview & IHU v3.2 实车 U 盘日志收集与左侧 12.3" DIM 副屏专项根因分析器 (Windows / macOS / Linux 全平台兼容).

功能与增强点:
1. **原生跨平台可移动 U 盘发现 (`discover_usb_log_roots`)**:
   - 移除旧版仅支持 macOS `/Volumes/*` 的硬编码;
   - Windows 下自动通过 Win32 `GetLogicalDrives` + `GetDriveTypeW` 枚举已挂载可移动盘符 (`DRIVE_REMOVABLE`)
     以及含 `Lysview-svc.log` / `Lysview-view.log` / `Lysview_logs` 的任意盘符;
   - Linux/macOS 下自动扫描 `/Volumes`, `/media`, `/mnt`, `/run/media`; 同时支持显式 `--volumes <DIR>` 与任意本地日志目录。
2. **左侧 12.3" DIM 副屏 (`streamType=111` / `DU1` `640x480`) 两大实车缺陷结构化自动诊断**:
   - **根因 A (`ROOT_CAUSE_A_STATE7_HIDDEN_EXIT`, 后台隐藏态陪葬退出)**:
     检出如 `view-0017.log` 中中控切换至 `state=7` (`window hidden`) 时直接触发进程 `exit 0`,
     导致正在运行或已就绪的 `OMX VCP3 -> DU1` 仪表副屏后台渲染线程陪葬中断。
   - **根因 B (`ROOT_CAUSE_B_MISSING_IDR_KEYFRAME`, 重挂既有 `111` 会话缺少副屏 IDR 关键帧饥饿)**:
     检出如 `Lysview-view.log` (`view-0018.log`, run 18) 中 `it is in DiPO.exe already` 后连续多个统计周期
     `came > 0` 但 `0 ready, 0 drawn` (VCP3 仅收到缓存 SPS/PPS 与后续 P 帧, 因缺少带 `displays[1].uuid` 的
     `forceKeyFrame` 请求而持续 ~25s 丢帧 `0 drawn`)。
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import shutil
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

SVC_NAME = "Lysview-svc.log"
VIEW_NAME = "Lysview-view.log"
VIEW_DIR = "Lysview_logs"

ROOT_CAUSE_A_CODE = "ROOT_CAUSE_A_STATE7_HIDDEN_EXIT"
ROOT_CAUSE_B_CODE = "ROOT_CAUSE_B_MISSING_IDR_KEYFRAME"
ALTSCREEN_CRASH_SENTINEL_CODE = "ALTSCREEN_DISABLED_BY_CRASH_SENTINEL"

_SVC_LINE = re.compile(r"^\[(\d+)\.(\d{3})\]\s+(.*)$")
_VIEW_LINE = re.compile(r"^\s*(\d+)\.(\d{3})\s+(.*)$")
_RUN_HEADER = re.compile(r"\[log\]\s+run\s+(\d+)\b")
_TRY = re.compile(r"RequestActivateQtApplication\(0x[0-9A-Fa-f]+\)\s+try\s+(\d+)\s+->\s+rc=(\d+)")
_HMI = re.compile(r"\[hmi\]\s+status\s+(\d+)\s+->\s+(\d+)")
_MAP_REATTACH = re.compile(r"\[map\]\s+it is in DiPO\.exe already,\s+at\s+([0-9A-Fa-f]+)")
_MAP_INJECT = re.compile(r"\[map\]\s+going into DiPO\.exe:.*at\s+([0-9A-Fa-f]+)")
_MAP_SENDS = re.compile(r"\[map\]\s+the iPhone sends\s+(\d+x\d+),\s+profile\s+(\d+),\s+level\s+(\d+)")
_MAP_STATS = re.compile(r"\[map\]\s+a second:\s+(\d+)\s+came,\s+(\d+)\s+ready,\s+(\d+)\s+drawn")
_MAP_TWICE_DOWN = re.compile(r"\[map\]\s+twice the unit went down while the iPhone connected")
_SCREEN_OUT1 = re.compile(r"\[screen\]\s+output 1:\s+(\d+)\s*x\s*(\d+),\s*control\s+([0-9A-Fa-f]+),\s*order\s+([0-9A-Fa-f]+)")
_SCREEN_PLANE2 = re.compile(r"\[screen\]\s+plane 2:\s+640\s*x\s*480\b.*?(can be drawn)?\s*$")
_SCREEN_OVER = re.compile(r"\[screen\]\s+over:\s+drawn\s+(\d+)\s+times\s+in\s+(\d+)\s+ms,\s+the car's own picture changed\s+\d+\s+times\s+in\s+(\d+)\s+ms")
_VIEW_LAYOUT_STATE = re.compile(r"\[view\]\s+layout\b.*\bstate=(\d+)\b")
_VIEW_EXIT = re.compile(r"\[view\]\s+exit\s+(-?\d+)\b")

_HMI_NAME = {0: "倒车影像", 1: "来电", 2: "媒体", 3: "CarPlay", 4: "关屏", 5: "弹窗/雷达提示", 6: "其它"}
_HMI_INTERRUPT = {0, 1, 4, 5}
_POPUP_LINGER_S = 30.0
_RECOVER_WARN_S = 6.0
_STORM_WINDOW_S = 10.0
_STORM_LIMIT = 4


@dataclass
class Boot:
    index: int
    events: list[tuple[float, str]] = field(default_factory=list)

    def first(self, needle: str) -> float | None:
        for t, m in self.events:
            if needle in m:
                return t
        return None

    def count(self, needle: str) -> int:
        return sum(1 for _, m in self.events if needle in m)


@dataclass
class DimAltScreenIssue:
    """左侧 12.3 寸 DIM 副屏 (`altScreen` / `DU1`) 结构化缺陷诊断项."""

    code: str
    severity: str
    log_file: str
    run_number: int | None
    timestamp_s: float
    summary_zh: str
    remediation_zh: str
    evidence: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class ViewRunAnalysis:
    """单次 `Lysview-view.log` / `view-NNNN.log` 运行实例的全链路解析结果."""

    log_file: str
    alias_files: list[str] = field(default_factory=list)
    run_number: int | None = None
    altscreen_injected: bool = False
    reattached_in_dipo: bool = False
    hook_addr_hex: str = ""
    altscreen_negotiated: bool = False
    altscreen_resolution: str = ""
    du1_ready: bool = False
    du1_order_hex: str = ""
    map_frames_came: int = 0
    map_frames_ready: int = 0
    map_frames_drawn: int = 0
    zero_ready_intervals: int = 0
    screen_session_ms: int = 0
    state7_entered: bool = False
    state7_timestamp_s: float | None = None
    window_hidden: bool = False
    window_hidden_timestamp_s: float | None = None
    exit_code: int | None = None
    exit_timestamp_s: float | None = None
    exited_after_state7: bool = False
    state7_to_exit_delay_s: float | None = None
    dim_issues: list[DimAltScreenIssue] = field(default_factory=list)
    generic_issues: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class LysviewDiagnosticReport:
    """日志目录/文件的完整结构化诊断报告."""

    svc_files: list[str]
    view_files: list[str]
    boot_count: int
    boot_issues: list[str]
    view_runs: list[ViewRunAnalysis]
    dim_issues: list[DimAltScreenIssue]
    has_root_cause_a_state7_exit: bool
    has_root_cause_b_missing_idr: bool
    total_issues: int

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _read(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8", errors="replace").replace("\r", "").split("\n")


def _has_lysview_logs(candidate: Path) -> bool:
    try:
        return (
            (candidate / SVC_NAME).is_file()
            or (candidate / VIEW_NAME).is_file()
            or (candidate / VIEW_DIR).is_dir()
        )
    except OSError:
        return False


def discover_usb_log_roots(volumes: Path | None = None) -> list[Path]:
    """跨平台探测包含 Lysview 日志的挂载 U 盘根目录列表 (兼容 Windows 盘符、macOS `/Volumes` 与 Linux 挂载点)."""
    found: list[Path] = []
    seen: set[str] = set()

    def _consider(p: Path) -> None:
        try:
            key = str(p.resolve()).lower() if os.name == "nt" else str(p.resolve())
        except OSError:
            return
        if key not in seen and _has_lysview_logs(p):
            seen.add(key)
            found.append(p)

    if volumes is not None:
        if volumes.is_dir():
            if _has_lysview_logs(volumes):
                _consider(volumes)
            else:
                try:
                    for child in sorted(volumes.iterdir()):
                        if child.is_dir():
                            _consider(child)
                except OSError:
                    pass
        return found

    if os.name == "nt":
        # Windows: 枚举所有逻辑盘符 (优先 DRIVE_REMOVABLE=2, 同时兼容任意含 Lysview 日志的外置 USB 移动硬盘)
        bitmask = 0
        get_drive_type = None
        try:
            kernel32 = ctypes.windll.kernel32
            bitmask = int(kernel32.GetLogicalDrives())
            get_drive_type = kernel32.GetDriveTypeW
            get_drive_type.argtypes = [ctypes.c_wchar_p]
            get_drive_type.restype = ctypes.c_uint
        except Exception:
            bitmask = 0

        removable_candidates: list[Path] = []
        other_candidates: list[Path] = []
        for idx in range(26):
            letter = chr(ord("A") + idx)
            if bitmask and not (bitmask & (1 << idx)):
                continue
            drive_root = Path(f"{letter}:\\")
            if letter == "C":
                continue
            dtype = int(get_drive_type(str(drive_root))) if get_drive_type is not None else 0
            if dtype == 2:  # DRIVE_REMOVABLE
                removable_candidates.append(drive_root)
            elif dtype in (0, 3):  # Unknown or USB fixed disk enclosure
                other_candidates.append(drive_root)

        for cand in [*removable_candidates, *other_candidates]:
            _consider(cand)
        return found

    # macOS / Linux 标准挂载父目录集合
    unix_mount_parents = [
        Path("/Volumes"),
        Path("/media"),
        Path("/mnt"),
        Path("/run/media"),
    ]
    for parent in unix_mount_parents:
        if not parent.is_dir():
            continue
        try:
            for child in sorted(parent.iterdir()):
                if child.is_dir():
                    _consider(child)
                    # Linux /media/<user>/<LABEL> 或 /run/media/<user>/<LABEL> 二级挂载目录
                    try:
                        for sub in sorted(child.iterdir()):
                            if sub.is_dir():
                                _consider(sub)
                    except OSError:
                        pass
        except OSError:
            pass
    return found


def split_boots(lines: list[str]) -> list[Boot]:
    """车机日志时间戳是开机后秒数; 时间回退 > 2 s 视为新的一次开机."""
    boots: list[Boot] = []
    last = None
    for ln in lines:
        m = _SVC_LINE.match(ln.strip())
        if not m:
            continue
        t = int(m.group(1)) + int(m.group(2)) / 1000
        if last is None or t < last - 2:
            boots.append(Boot(len(boots) + 1))
        boots[-1].events.append((t, m.group(3)))
        last = t
    return boots


def analyze_hmi(b: Boot) -> tuple[list[str], list[str]]:
    facts: list[str] = []
    issues: list[str] = []
    changes = [(t, int(m.group(1)), int(m.group(2))) for t, msg in b.events if (m := _HMI.search(msg))]
    acts = [t for t, msg in b.events if _TRY.search(msg) or "restoring suspended fullscreen" in msg]
    start: tuple[float, int] | None = None
    for t, _old, new in changes:
        if new in _HMI_INTERRUPT and start is None:
            start = (t, new)
        elif new in _HMI_INTERRUPT and start is not None and start[1] != new:
            start = (t, new)
        elif new not in _HMI_INTERRUPT and start is not None:
            t0, kind = start
            start = None
            dur = t - t0
            name = _HMI_NAME.get(kind, str(kind))
            nxt = next((a for a in acts if a >= t), None)
            rec = (
                f", {nxt - t:.1f}s 后服务重新拉起 Lysview"
                if nxt is not None and nxt - t < 15
                else ", 服务未重新拉起(界面日志核对)"
            )
            facts.append(f"HMI 打断「{name}」{t0:.1f}s→{t:.1f}s, 持续 {dur:.1f}s{rec}")
            if dur > _POPUP_LINGER_S and kind == 5:
                issues.append(f"弹窗状态(5)持续 {dur:.0f}s({t0:.1f}s 起), 可能是状态没有随弹窗关闭而复位")
            if nxt is not None and _RECOVER_WARN_S < nxt - t < 15:
                issues.append(f"「{name}」结束后 {nxt - t:.1f}s 才恢复全屏, 偏慢")
    if start is not None:
        t0, kind = start
        facts.append(f"HMI 打断「{_HMI_NAME.get(kind, kind)}」自 {t0:.1f}s 起日志结束时仍未结束")
    return facts, issues


def analyze_boot(b: Boot) -> tuple[list[str], list[str]]:
    facts: list[str] = []
    issues: list[str] = []
    t0 = b.events[0][0]
    facts.append(f"服务首条日志 {t0:.1f}s")
    if b.first("svc-try sentinel found") is not None:
        issues.append("上次开机 60 s 内未正常结算(崩溃或过早熄火), 本次开机服务空闲, 未自启")
    if b.first("full-try sentinel found") is not None:
        issues.append("Lysview.exe 上次全屏崩溃, 本次已抑制自动弹出")
    if b.first("unknown DiPO.exe checksum") is not None:
        issues.append("DiPO.exe 校验和未知(固件变化?), 服务未改写, 不会自启")
    att = b.first("attached to DiPO.exe") or b.first("attached DIPOQUEUEMEM")
    if att is not None:
        facts.append(f"附着 DiPO/共享环 @ {att:.1f}s")
    elif b.first("svc-try sentinel found") is None:
        issues.append("日志中没有附着 DiPO.exe 记录")
    plug = b.first("iPhone CarPlay plug-in detected") or b.first("iPhone plug-in")
    tries = [
        (t, int(m_try.group(1)), int(m_try.group(2)))
        for t, m in b.events
        if (m_try := _TRY.search(m))
    ]
    if plug is not None and tries:
        first_act = tries[0][0]
        facts.append(f"插入手机 {plug:.1f}s → 首次激活 {first_act:.1f}s (延迟 {first_act - plug:.1f}s)")
    elif plug is not None:
        issues.append(f"检测到插入手机 @ {plug:.1f}s, 但没有任何激活请求")
    bad = [x for x in tries if x[2] != 0]
    if bad:
        issues.append(f"{len(bad)} 次 QtArbiter 激活返回非 0: " + ", ".join(f"{t:.1f}s rc={rc}" for t, _, rc in bad))
    retries = b.count("retrying activation")
    if retries:
        issues.append(f"激活失败后触发 {retries} 次自动重试")
    times = [t for t, _, _ in tries]
    for i, t in enumerate(times):
        n = sum(1 for x in times[i:] if x - t <= _STORM_WINDOW_S)
        if n > _STORM_LIMIT:
            issues.append(f"疑似激活风暴: {t:.1f}s 起 {_STORM_WINDOW_S:.0f}s 内 {n} 次请求")
            break
    if b.first("60s boot watchdog settled cleanly") is not None:
        facts.append("60 s 开机看门狗正常结算")
    elif t0 < 120 and b.events[-1][0] < 60:
        issues.append(f"日志在 {b.events[-1][0]:.0f}s 结束, 未到 60 s 结算点")
    if b.count("DiPO.exe exited"):
        issues.append(f"DiPO.exe 退出/重启 {b.count('DiPO.exe exited')} 次")
    if b.first("rival CarPlay app active") is not None:
        facts.append("检测到其它 CarPlay 应用, 服务已让出 DiPO")
    if b.count("restoring suspended fullscreen"):
        facts.append(f"倒车/弹窗后恢复全屏 {b.count('restoring suspended fullscreen')} 次")
    if b.count("redirecting to Lysview"):
        facts.append(f"拦截原车 CarPlay 页并重定向 {b.count('redirecting to Lysview')} 次")
    hmi_facts, hmi_issues = analyze_hmi(b)
    facts += hmi_facts
    issues += hmi_issues
    for needle, text in (
        ("timed out", "QtArbiter IPI 请求超时"),
        ("failed loading IPILib", "IPILib 加载失败"),
        ("missing QtArbiter IPI symbol", "QtArbiter 符号缺失"),
    ):
        if b.first(needle) is not None:
            issues.append(text)
    return facts, issues


def analyze_view_run(lines: list[str], log_name: str = "<view>") -> ViewRunAnalysis:
    """对单次 `view-NNNN.log` / `Lysview-view.log` 进行 `[map]` / `[screen]` / `state=7` 全链路诊断."""
    analysis = ViewRunAnalysis(log_file=log_name)
    errs: list[str] = []
    map_stat_samples: list[tuple[float, int, int, int]] = []
    twice_down_ts: float | None = None

    for raw_ln in lines:
        stripped = raw_ln.strip()
        if not stripped:
            continue
        mv = _VIEW_LINE.match(raw_ln)
        ts = (int(mv.group(1)) + int(mv.group(2)) / 1000.0) if mv else 0.0
        body = mv.group(3) if mv else stripped

        if m_run := _RUN_HEADER.search(body):
            analysis.run_number = int(m_run.group(1))

        if m_inj := _MAP_INJECT.search(body):
            analysis.altscreen_injected = True
            analysis.hook_addr_hex = f"0x{int(m_inj.group(1), 16):08X}"

        if m_re := _MAP_REATTACH.search(body):
            analysis.reattached_in_dipo = True
            analysis.hook_addr_hex = f"0x{int(m_re.group(1), 16):08X}"

        if m_sends := _MAP_SENDS.search(body):
            analysis.altscreen_negotiated = True
            analysis.altscreen_resolution = m_sends.group(1)

        if m_st := _MAP_STATS.search(body):
            came, ready, drawn = int(m_st.group(1)), int(m_st.group(2)), int(m_st.group(3))
            analysis.map_frames_came += came
            analysis.map_frames_ready += ready
            analysis.map_frames_drawn += drawn
            if came > 0 and ready == 0:
                analysis.zero_ready_intervals += 1
            map_stat_samples.append((ts, came, ready, drawn))

        if _MAP_TWICE_DOWN.search(body):
            twice_down_ts = ts

        if m_o1 := _SCREEN_OUT1.search(body):
            w, h, _ctrl, order_hex = int(m_o1.group(1)), int(m_o1.group(2)), m_o1.group(3), m_o1.group(4)
            analysis.du1_order_hex = f"0x{int(order_hex, 16):02X}"
            if w == 640 and h == 480 and (int(order_hex, 16) & 0xF0) == 0x20:
                analysis.du1_ready = True

        if m_p2 := _SCREEN_PLANE2.search(body):
            if m_p2.group(1) == "can be drawn":
                analysis.du1_ready = True

        if m_over := _SCREEN_OVER.search(body):
            analysis.screen_session_ms = int(m_over.group(3))

        if m_lay := _VIEW_LAYOUT_STATE.search(body):
            st = int(m_lay.group(1))
            if st == 7:
                analysis.state7_entered = True
                if analysis.state7_timestamp_s is None:
                    analysis.state7_timestamp_s = ts

        if "[view] window hidden" in body:
            analysis.window_hidden = True
            if analysis.window_hidden_timestamp_s is None:
                analysis.window_hidden_timestamp_s = ts

        if m_ex := _VIEW_EXIT.search(body):
            analysis.exit_code = int(m_ex.group(1))
            analysis.exit_timestamp_s = ts

        if re.search(r"\bERROR\b", stripped) or re.search(r"\b(crash|crashed|exception)\b", stripped, re.I):
            errs.append(stripped)

    if errs:
        analysis.generic_issues.append(f"{log_name} 含 {len(errs)} 条 ERROR/crash/exception, 前 5 条:")
        analysis.generic_issues.extend(f"    {e[:160]}" for e in errs[:5])

    lost = [ln for ln in lines if "lost" in ln and "log" in ln.lower()]
    if lost:
        analysis.generic_issues.append(f"日志缓冲溢出丢行: {lost[0].strip()[:120]}")

    if twice_down_ts is not None:
        analysis.dim_issues.append(
            DimAltScreenIssue(
                code=ALTSCREEN_CRASH_SENTINEL_CODE,
                severity="warning",
                log_file=log_name,
                run_number=analysis.run_number,
                timestamp_s=twice_down_ts,
                summary_zh="副屏钩子因累计 2 次握手期非正常下电哨兵触发而被静态熔断关闭 (`twice the unit went down`)",
                remediation_zh="采用 15s 存活自动清零哨兵并在正常退出/隐藏态保活时及时复位连接计数。",
                evidence={"run_number": analysis.run_number},
            )
        )

    # 根因 B: 重挂既有 streamType=111 会话或持续收到 P 帧但 0 ready / 0 drawn (缺少副屏 IDR 关键帧饥饿)
    if analysis.map_frames_came > 0 and analysis.map_frames_ready == 0 and analysis.map_frames_drawn == 0:
        first_starve_ts = map_stat_samples[0][0] if map_stat_samples else 0.0
        analysis.dim_issues.append(
            DimAltScreenIssue(
                code=ROOT_CAUSE_B_CODE,
                severity="critical",
                log_file=log_name,
                run_number=analysis.run_number,
                timestamp_s=first_starve_ts,
                summary_zh=(
                    f"根因 B（副屏 IDR 关键帧饥饿）: "
                    f"{'重挂 DiPO.exe 既有 111 钩子 (' + analysis.hook_addr_hex + ') 后' if analysis.reattached_in_dipo else '副屏流建立后'}"
                    f"累计收到 {analysis.map_frames_came} 帧 H.264 P 帧 ({analysis.zero_ready_intervals} 个统计周期), "
                    f"但 VCP3 解码输出 0 ready / 0 drawn"
                ),
                remediation_zh=(
                    "首次/重挂既有 streamType=111 会话或连续 >=15 个 P 帧而 VCP3 ready==0 时, "
                    "主动向 AirPlay 控制通道发送带 displays[1].uuid 的 forceKeyFrame 请求。"
                ),
                evidence={
                    "reattached_in_dipo": analysis.reattached_in_dipo,
                    "hook_addr_hex": analysis.hook_addr_hex,
                    "altscreen_resolution": analysis.altscreen_resolution,
                    "frames_came": analysis.map_frames_came,
                    "frames_ready": analysis.map_frames_ready,
                    "frames_drawn": analysis.map_frames_drawn,
                    "zero_ready_intervals": analysis.zero_ready_intervals,
                    "screen_session_ms": analysis.screen_session_ms,
                    "du1_ready": analysis.du1_ready,
                    "du1_order_hex": analysis.du1_order_hex,
                },
            )
        )

    # 根因 A: 中控进入 state=7 (window hidden) 导致整个进程 exit 0, 副屏后台渲染陪葬中断
    if (
        (analysis.state7_entered or analysis.window_hidden)
        and analysis.exit_code is not None
        and analysis.exit_timestamp_s is not None
    ):
        ref_ts = (
            analysis.state7_timestamp_s
            if analysis.state7_timestamp_s is not None
            else (analysis.window_hidden_timestamp_s or analysis.exit_timestamp_s)
        )
        if analysis.exit_timestamp_s >= ref_ts:
            delay_s = round(analysis.exit_timestamp_s - ref_ts, 3)
            analysis.exited_after_state7 = True
            analysis.state7_to_exit_delay_s = delay_s
            had_altscreen = (
                analysis.altscreen_negotiated
                or analysis.altscreen_injected
                or analysis.reattached_in_dipo
                or analysis.du1_ready
            )
            analysis.dim_issues.append(
                DimAltScreenIssue(
                    code=ROOT_CAUSE_A_CODE,
                    severity="critical" if had_altscreen else "warning",
                    log_file=log_name,
                    run_number=analysis.run_number,
                    timestamp_s=analysis.exit_timestamp_s,
                    summary_zh=(
                        f"根因 A（后台隐藏态陪葬退出）: 中控进入 state=7 (`window hidden` @ {ref_ts:.3f}s) 后 "
                        f"{delay_s:.3f}s 触发进程 `exit {analysis.exit_code}`"
                        f"{'，直接切断已激活的 640x384 -> DU1 640x480 仪表副屏渲染管线' if had_altscreen else ''}"
                    ),
                    remediation_zh=(
                        "收到 QtVictoriaIF state=2/6/7 隐藏态时仅应答 ReportWillSetWidgetStateCompleted(1) + "
                        "ReportDidSetWidgetStateCompleted(1 /* NoDraw */) 让出中控屏, 绝不调用 exit 终止 OMX VCP3 -> DU1 后台副屏线程。"
                    ),
                    evidence={
                        "state7_timestamp_s": analysis.state7_timestamp_s,
                        "window_hidden_timestamp_s": analysis.window_hidden_timestamp_s,
                        "exit_timestamp_s": analysis.exit_timestamp_s,
                        "exit_code": analysis.exit_code,
                        "delay_s": delay_s,
                        "had_active_altscreen": had_altscreen,
                        "altscreen_resolution": analysis.altscreen_resolution,
                        "du1_ready": analysis.du1_ready,
                    },
                )
            )

    return analysis


def analyze_view(lines: list[str], log_name: str = "<view>") -> list[str]:
    """兼容旧版文本列表接口, 同时输出副屏根因 A / 根因 B 诊断结论."""
    run_res = analyze_view_run(lines, log_name=log_name)
    out = list(run_res.generic_issues)
    for issue in run_res.dim_issues:
        out.append(f"[{issue.code}] {issue.summary_zh}")
    return out


def find_logs(root: Path) -> tuple[list[Path], list[Path]]:
    svc: list[Path] = []
    view: list[Path] = []
    paths = [root] if root.is_file() else sorted(root.rglob("*.log"))
    for p in paths:
        if p.name == SVC_NAME or p.name.endswith("-svc.log"):
            svc.append(p)
        elif p.name == VIEW_NAME or re.fullmatch(r"view-\d{4}\.log", p.name):
            if p.stat().st_size > 0:
                view.append(p)
    return svc, view


def analyze_log_directory(inputs: list[Path] | Path) -> LysviewDiagnosticReport:
    """对一个或多个日志目录/文件执行完整结构化诊断 (去重同内容 `Lysview-view.log` 与最新 `view-NNNN.log`)."""
    roots = [inputs] if isinstance(inputs, Path) else list(inputs)
    svc_all: list[Path] = []
    view_all: list[Path] = []
    for r in roots:
        s, v = find_logs(r)
        svc_all.extend(s)
        view_all.extend(v)

    boot_count = 0
    boot_issues: list[str] = []
    for p in svc_all:
        boots = split_boots(_read(p))
        boot_count += len(boots)
        for b in boots:
            _, issues = analyze_boot(b)
            boot_issues.extend(issues)

    # 按内容哈希归并 (例如 Lysview-view.log 与 Lysview_logs/view-0018.log 内容完全一致)
    grouped_views: dict[str, list[Path]] = {}
    for p in view_all:
        digest = hashlib.md5(p.read_bytes()).hexdigest()
        grouped_views.setdefault(digest, []).append(p)

    view_runs: list[ViewRunAnalysis] = []
    all_dim_issues: list[DimAltScreenIssue] = []
    for paths in grouped_views.values():
        # 优先选取带明确编号的 view-NNNN.log 或主文件名作为主标识, 其余记入 alias_files
        primary = sorted(paths, key=lambda x: (0 if x.name == VIEW_NAME else 1, x.name))[0]
        aliases = [x.name for x in paths if x != primary]
        label = primary.name if not aliases else f"{primary.name} ({', '.join(aliases)})"
        run_res = analyze_view_run(_read(primary), log_name=label)
        run_res.alias_files = aliases
        view_runs.append(run_res)
        all_dim_issues.extend(run_res.dim_issues)

    view_runs.sort(key=lambda r: (r.run_number if r.run_number is not None else 999999, r.log_file))
    has_a = any(i.code == ROOT_CAUSE_A_CODE for i in all_dim_issues)
    has_b = any(i.code == ROOT_CAUSE_B_CODE for i in all_dim_issues)
    generic_cnt = sum(1 for r in view_runs if r.generic_issues)
    total_issues = len(boot_issues) + len(all_dim_issues) + generic_cnt

    return LysviewDiagnosticReport(
        svc_files=[str(p) for p in svc_all],
        view_files=[str(p) for p in view_all],
        boot_count=boot_count,
        boot_issues=boot_issues,
        view_runs=view_runs,
        dim_issues=all_dim_issues,
        has_root_cause_a_state7_exit=has_a,
        has_root_cause_b_missing_idr=has_b,
        total_issues=total_issues,
    )


def build_report(inputs: list[Path]) -> str:
    diag = analyze_log_directory(inputs)
    lines = [f"# Lysview & DIM 副屏实车日志分析 ({time.strftime('%Y-%m-%d %H:%M:%S')})", ""]
    if not diag.svc_files and not diag.view_files:
        return "\n".join(lines + ["没有找到 Lysview-svc.log / Lysview-view.log / view-NNNN.log。"])

    summary_note = (
        f"**发现 {diag.total_issues} 项需要关注"
        f"（根因A `state=7` 隐藏退出={'检出' if diag.has_root_cause_a_state7_exit else '无'}, "
        f"根因B 副屏缺 IDR 饥饿={'检出' if diag.has_root_cause_b_missing_idr else '无'}）。**"
        if diag.total_issues
        else "**未发现需要关注的问题。**"
    )
    lines.append(summary_note)
    lines.append("")

    for svc_str in diag.svc_files:
        p = Path(svc_str)
        boots = split_boots(_read(p))
        lines += [f"## 服务日志 `{p.name}`: {len(boots)} 次开机", ""]
        for b in boots:
            facts, issues = analyze_boot(b)
            lines.append(f"### 开机 #{b.index}")
            lines += [f"- {f}" for f in facts]
            lines += [f"- [WARN] {i}" for i in issues] or ["- [OK] 未发现问题"]
            lines.append("")

    for run_res in diag.view_runs:
        if not run_res.dim_issues and not run_res.generic_issues:
            continue
        hdr = f"## 界面与副屏日志 `{run_res.log_file}`"
        if run_res.run_number is not None:
            hdr += f" (run {run_res.run_number})"
        lines.append(hdr)
        if run_res.altscreen_negotiated or run_res.du1_ready:
            lines.append(
                f"- 副屏状态: negotiated={run_res.altscreen_negotiated} ({run_res.altscreen_resolution or '-'}), "
                f"DU1_ready={run_res.du1_ready} (order={run_res.du1_order_hex or '-'}), "
                f"came={run_res.map_frames_came}, ready={run_res.map_frames_ready}, drawn={run_res.map_frames_drawn}"
            )
        for issue in run_res.dim_issues:
            lines.append(f"- [{issue.code}] {issue.summary_zh}")
            lines.append(f"  - 修复策略: {issue.remediation_zh}")
        for msg in run_res.generic_issues:
            lines.append(f"- {msg}" if not msg.startswith("    ") else msg)
        lines.append("")

    return "\n".join(lines)


def collect_from_sticks(volumes: Path | None, dest_root: Path, clean: bool) -> Path | None:
    """把所有已挂载 U 盘上的 Lysview 日志复制到 `dest_root/lysview_<时间>/`."""
    sources = discover_usb_log_roots(volumes)
    if not sources:
        return None
    dest = dest_root / f"lysview_{time.strftime('%Y%m%d_%H%M%S')}"
    dest.mkdir(parents=True, exist_ok=True)
    for idx, v in enumerate(sources):
        tag = v.name or v.drive.rstrip(":\\") or f"usb{idx}"
        for name in (SVC_NAME, VIEW_NAME):
            f = v / name
            if f.exists():
                shutil.copy2(f, dest / name if len(sources) == 1 else dest / f"{tag}_{name}")
        if (v / VIEW_DIR).is_dir():
            target_vdir = dest / VIEW_DIR if len(sources) == 1 else dest / f"{tag}_{VIEW_DIR}"
            shutil.copytree(v / VIEW_DIR, target_vdir, dirs_exist_ok=True)
    if clean:
        for idx, v in enumerate(sources):
            tag = v.name or v.drive.rstrip(":\\") or f"usb{idx}"
            for name in (SVC_NAME, VIEW_NAME):
                f = v / name
                c = dest / name if len(sources) == 1 else dest / f"{tag}_{name}"
                if f.exists() and c.exists() and c.stat().st_size == f.stat().st_size:
                    f.unlink()
            vd = v / VIEW_DIR
            target_vdir = dest / VIEW_DIR if len(sources) == 1 else dest / f"{tag}_{VIEW_DIR}"
            if vd.is_dir():
                for f in vd.glob("view-*.log"):
                    c = target_vdir / f.name
                    if c.exists() and c.stat().st_size == f.stat().st_size:
                        f.unlink()
    return dest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", type=Path)
    ap.add_argument("--auto", action="store_true", help="自动扫描已挂载 U 盘并收集日志 (支持 Windows/macOS/Linux)")
    ap.add_argument("--volumes", type=Path, default=None, help="可选挂载根目录覆盖 (缺省自动按操作系统探测 U 盘盘符)")
    ap.add_argument("--dest", type=Path, default=Path(__file__).resolve().parents[2] / "data" / "raw")
    ap.add_argument("--clean-stick", action="store_true", help="收集并校验大小一致后删除 U 盘上的日志")
    ap.add_argument("--json", action="store_true", help="输出结构化 JSON 诊断报告")
    ap.add_argument("-o", "--output", type=Path, help="报告输出路径")
    a = ap.parse_args(argv)

    inputs = list(a.paths)
    dest: Path | None = None
    if a.auto:
        dest = collect_from_sticks(a.volumes, a.dest, a.clean_stick)
        if dest is None:
            loc = str(a.volumes) if a.volumes is not None else "当前系统已挂载可移动盘符"
            print(f"{loc} 下没有发现 Lysview 日志", file=sys.stderr)
            return 1
        print(f"已收集到 {dest}" + (" (已清空 U 盘上已校验的日志)" if a.clean_stick else ""))
        inputs.append(dest)
    if not inputs:
        ap.error("需要指定日志路径或 --auto")

    if a.json:
        diag = analyze_log_directory(inputs)
        rendered = json.dumps(diag.to_dict(), indent=2, ensure_ascii=False)
    else:
        rendered = build_report(inputs)

    out = a.output or (dest / ("report.json" if a.json else "report.md") if dest else None)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
        print(f"报告: {out}")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
