# -*- coding: utf-8 -*-
u"""
匿名者 · 上网助手（v9.2 双引擎 · 原版骷髅面板）

界面照 6.9 那一版做的：黑底日志区 + 彩色按钮 + 顶部状态/账号。
区别是它自己就能把两家引擎跑起来：
  · 深澜  -> 用 --headless 起，日志直接回显到这个窗口，不开第二个窗
  · 石斧  -> 用 --autostart 起，后台托盘，不开第二个窗

启动：双击 启动.cmd（走 pythonw，没有黑框）
"""

import os
import sys
import time
import threading
import subprocess

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import AnonymousAuth as A  # noqa: E402

try:
    import AnonymousTraffic as TR  # noqa: E402
except Exception:                      # 缺模块不能让整个面板起不来
    TR = None
try:
    import ui_themes as THEMES  # noqa: E402
except Exception:
    THEMES = None

# ---------------- 配色（照 6.9 那版） ----------------
BG = "#161a1d"
BG2 = "#1e2428"
LOG_BG = "#050708"
FG = "#d7dede"
DIM = "#8b9a9a"
GREEN = "#39d98a"
AMBER = "#e2b33c"
RED = "#e05c50"
BLUE = "#3b7ddd"
PURPLE = "#6b4fbb"
GRAY = "#333b40"

# v9.25：主题扩展语义色（原黑护眼默认值与 v9.24 完全一致；新主题由 _apply_palette 切换）
ACTIVE_THEME = "original"
UP_COLOR = RED
DOWN_COLOR = GREEN
BORDER_COLOR = "#2a3236"
LOG_INFO_COLOR = "#c9d3d3"
LOG_TIME_COLOR = "#5f6d6d"
TIP_BG = "#0f1a19"
CHART_BG = "#0f1514"
CHART_CTRL = "#1e2a29"
CHART_SELECTED = "#3b7ddd"
HEAT_LOW = "#1a2322"
HEAT_HIGH = "#39d98a"
CPU_COLOR = "#5f8f7a"
DISABLED_COLOR = "#7f8a8a"
INPUT_BG = "#050708"
INPUT_INSERT = "#d7dede"
TRACK_COLOR = "#2a3538"
TRACK_OUTLINE = "#3a4a4a"
GLOW_COLOR = "#3b7ddd"
ACCENT_COLOR = "#3b7ddd"
ACCENT2_COLOR = "#e05c50"
CHART_TEXT = "#d7dede"
THEME_SUBTITLE = ""


def _apply_palette(key):
    u"""把主题调色板写入模块级语义色，供新绘制代码和旧方法共用。"""
    global ACTIVE_THEME, BG, BG2, LOG_BG, FG, DIM, GREEN, AMBER, RED, BLUE, PURPLE, GRAY
    global UP_COLOR, DOWN_COLOR, BORDER_COLOR, LOG_INFO_COLOR, LOG_TIME_COLOR, TIP_BG
    global CHART_BG, CHART_CTRL, CHART_SELECTED, HEAT_LOW, HEAT_HIGH, CPU_COLOR
    global DISABLED_COLOR, INPUT_BG, INPUT_INSERT, TRACK_COLOR, TRACK_OUTLINE
    global GLOW_COLOR, ACCENT_COLOR, ACCENT2_COLOR, CHART_TEXT, THEME_SUBTITLE
    if THEMES is None:
        key = "original"
        p = {
            "bg": "#161a1d", "bg2": "#1e2428", "log_bg": "#050708", "fg": "#d7dede",
            "dim": "#8b9a9a", "green": "#39d98a", "amber": "#e2b33c", "red": "#e05c50",
            "blue": "#3b7ddd", "purple": "#6b4fbb", "gray": "#333b40",
            "up": "#e05c50", "down": "#39d98a", "border": "#2a3236",
            "log_info": "#c9d3d3", "log_time": "#5f6d6d", "tooltip_bg": "#0f1a19",
            "chart_bg": "#0f1514", "chart_ctrl": "#1e2a29", "chart_selected": "#3b7ddd",
            "heat_low": "#1a2322", "heat_high": "#39d98a", "cpu": "#5f8f7a",
            "disabled": "#7f8a8a", "input_bg": "#050708", "input_insert": "#d7dede",
            "track": "#2a3538", "track_outline": "#3a4a4a", "glow": "#3b7ddd",
            "accent": "#3b7ddd", "accent2": "#e05c50", "chart_text": "#d7dede",
        }
        info = {"key": "original", "tagline": ""}
    else:
        info = THEMES.theme_info(key)
        key = info["key"]
        p = info["palette"]
    ACTIVE_THEME = key
    BG, BG2, LOG_BG = p["bg"], p["bg2"], p["log_bg"]
    FG, DIM = p["fg"], p["dim"]
    GREEN, AMBER, RED = p["green"], p["amber"], p["red"]
    BLUE, PURPLE, GRAY = p["blue"], p["purple"], p["gray"]
    UP_COLOR, DOWN_COLOR = p["up"], p["down"]
    BORDER_COLOR, LOG_INFO_COLOR, LOG_TIME_COLOR = p["border"], p["log_info"], p["log_time"]
    TIP_BG, CHART_BG, CHART_CTRL, CHART_SELECTED = (p["tooltip_bg"], p["chart_bg"],
                                                   p["chart_ctrl"], p["chart_selected"])
    HEAT_LOW, HEAT_HIGH, CPU_COLOR = p["heat_low"], p["heat_high"], p["cpu"]
    DISABLED_COLOR, INPUT_BG, INPUT_INSERT = p["disabled"], p["input_bg"], p["input_insert"]
    TRACK_COLOR, TRACK_OUTLINE = p["track"], p["track_outline"]
    GLOW_COLOR, ACCENT_COLOR, ACCENT2_COLOR = p["glow"], p["accent"], p["accent2"]
    CHART_TEXT = p.get("chart_text", FG)
    THEME_SUBTITLE = info.get("tagline", "")
    return info



# ============================================================
# 自绘圆角按钮：tk.Button 在 Windows 上永远是方块直角，
# 深色主题里尤其难看。用 Canvas 画圆角矩形 + 文字，
# 三态（常态 / 悬停 / 按下 / 禁用）各自换色，质感立起来。
# 组合而非继承，避免模块级 import tkinter（pythonw 下更稳）。
# ============================================================
def _hex_shift(color, delta):
    u"""把 #rrggbb 整体提亮/压暗 delta（-255~255）。"""
    try:
        c = color.lstrip("#")
        r, g, b = int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16)
        r = max(0, min(255, r + delta))
        g = max(0, min(255, g + delta))
        b = max(0, min(255, b + delta))
        return "#%02x%02x%02x" % (r, g, b)
    except Exception:
        return color


class FlatButton(object):
    u"""圆角、可悬停、可禁用。用法与 Button 基本一致：btn.widget.pack(...)。"""

    def __init__(self, tkmod, parent, text, color, command,
                 width=122, height=34, font=None, bg=None, text_color="#ffffff"):
        self.tk = tkmod
        self.color = color
        self.text = text
        self.command = command
        self.w = width
        self.h = height
        self._min_w = width
        self.fg = text_color
        self.enabled = True
        self.hover = False
        self.pressed = False
        self.font = font
        # 【修】以前宽度按 len(text)*15 估，中文 10pt 约 13~14px/字还能糊过去，
        # 但 Windows 125%/150% 缩放下字体会被放大到 19~21px/字，
        # "立即识别并登录"这种 7 字按钮就会把文字顶出圆角框。
        # 现在直接用 tk 的字体度量，拿多少给多少，量不出来才退回估算。
        measured = None
        try:
            import tkinter.font as _tkfont
            f = _tkfont.Font(root=parent, font=font or ("Microsoft YaHei", 10))
            measured = int(f.measure(text)) + 34
        except Exception:
            measured = None
        if measured:
            width = max(width, measured)
        self.w = width          # 圆角矩形按这个宽度画，必须和 Canvas 一致
        self.cv = tkmod.Canvas(parent, width=width, height=height,
                               bg=bg or parent.cget("bg"),
                               highlightthickness=0, bd=0, cursor="hand2")
        self._shape = None
        self._label = None
        self._draw()
        self.cv.bind("<Enter>", self._on_enter)
        self.cv.bind("<Leave>", self._on_leave)
        self.cv.bind("<ButtonPress-1>", self._on_press)
        self.cv.bind("<ButtonRelease-1>", self._on_release)

    # ---- 绘制 ----
    def _rounded(self, x1, y1, x2, y2, r, **kw):
        pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r,
               x2, y2 - r, x2, y2, x2 - r, y2, x1 + r, y2,
               x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
        return self.cv.create_polygon(pts, smooth=True, **kw)

    def _fill_now(self):
        if not self.enabled:
            if ACTIVE_THEME == "event_horizon":
                return "#141d3a"
            if ACTIVE_THEME == "aurora_obsidian":
                return "#21262d"
            return _hex_shift(self.color, -70)
        if self.pressed:
            return _hex_shift(self.color, -38)
        if self.hover:
            return _hex_shift(self.color, 26)
        return self.color

    def _draw(self):
        try:
            self.cv.delete("all")
            fill = self._fill_now()
            if ACTIVE_THEME == "event_horizon":
                # 液态玻璃胶囊：全圆角 + 霓虹描边 + 内侧高光边 + 顶部流动高光
                rad = max(8, self.h // 2)
                self._rounded(1, 1, self.w - 1, self.h - 1, rad, fill=fill,
                              outline=GLOW_COLOR, width=1)
                self._rounded(4, 4, self.w - 4, self.h - 4, max(5, rad - 3),
                              fill="", outline=_hex_shift(fill, 68), width=1)
                self.cv.create_line(rad + 4, 3, self.w - rad - 4, 3,
                                    fill="#ffffff", width=1)
                # 左侧一粒吸积盘色小光点，像玻璃内封入的星尘
                if self.enabled:
                    self.cv.create_oval(10, self.h / 2.0 - 2, 14, self.h / 2.0 + 2,
                                        fill=ACCENT2_COLOR, outline="")
            elif ACTIVE_THEME == "aurora_obsidian":
                # 极光·曜石：GitHub 风格克制圆角按钮——细边框、低阴影、清晰主操作
                self._rounded(1, 1, self.w - 1, self.h - 1, 9, fill=fill,
                              outline=BORDER_COLOR, width=1)
                if self.enabled:
                    self.cv.create_line(13, self.h - 5, self.w - 13, self.h - 5,
                                        fill=_hex_shift(fill, 36), width=1)
            else:
                self._rounded(1, 1, self.w - 1, self.h - 1, 7, fill=fill, outline="")
                # 顶部一道 1px 高光，模拟微微凸起的玻璃感
                self.cv.create_line(8, 2, self.w - 8, 2,
                                    fill=_hex_shift(fill, 40), width=1)
            fg = self.fg if self.enabled else DISABLED_COLOR
            self._label = self.cv.create_text(self.w / 2.0, self.h / 2.0,
                                              text=self.text, fill=fg,
                                              font=self.font or ("Microsoft YaHei", 10))
        except Exception:
            pass

    # ---- 状态 ----
    def set_enabled(self, on):
        self.enabled = bool(on)
        try:
            self.cv.configure(cursor="hand2" if on else "arrow")
        except Exception:
            pass
        self._draw()

    def _measure_w(self, text):
        u"""按当前字体量文字宽度，量不出来就用字节数粗估。"""
        try:
            import tkinter.font as _tkfont
            f = _tkfont.Font(root=self.cv, font=self.font or ("Microsoft YaHei", 10))
            return max(self._min_w, int(f.measure(text)) + 34)
        except Exception:
            return max(self._min_w, len(text) * 15 + 34)

    def set_text(self, text):
        self.text = text
        w = self._measure_w(text)
        if w != self.w:
            self.w = w
            try:
                self.cv.configure(width=w)
            except Exception:
                pass
        self._draw()

    def config_text(self, text=None, **kw):
        if text is not None:
            self.text = text
        self._draw()

    def _on_enter(self, _=None):
        if not self.enabled:
            return
        self.hover = True
        self._draw()

    def _on_leave(self, _=None):
        self.hover = False
        self.pressed = False
        self._draw()

    def _on_press(self, _=None):
        if not self.enabled:
            return
        self.pressed = True
        self._draw()

    def _on_release(self, _=None):
        was = self.pressed
        self.pressed = False
        self._draw()
        if was and self.enabled and callable(self.command):
            try:
                self.command()
            except Exception:
                pass

    # ---- 兼容 Button 的少量接口 ----
    def pack(self, **kw):
        return self.cv.pack(**kw)

    def grid(self, **kw):
        return self.cv.grid(**kw)

    def place(self, **kw):
        return self.cv.place(**kw)

    def configure(self, **kw):
        if "state" in kw:
            self.set_enabled(kw["state"] != "disabled")
        if "text" in kw:
            self.set_text(kw["text"])
        if "bg" in kw:
            try:
                self.cv.configure(bg=kw["bg"])
            except Exception:
                pass


class Marquee(object):
    u"""跑马灯：一条 12 格的亮块循环右移，配一句"正在做什么"。

    存在的唯一理由：识别时界面要动。只要它在动，用户就知道程序活着，
    不会再把"正在跑 25 秒预算"当成"死了"。
    """

    FRAMES = (u"\u2588", u"\u2593", u"\u2592", u"\u2591")   # █ ▓ ▒ ░
    CELLS = 14

    def __init__(self, tkmod, parent, bg):
        self.tk = tkmod
        self.cv = tkmod.Canvas(parent, height=18, bg=bg,
                               highlightthickness=0, bd=0)
        self.pos = 0
        self.running = False
        self.job = None
        self.base = 0.0
        self.unit = u"s"
        self.text = u""

    def pack(self, **kw):
        return self.cv.pack(**kw)

    def start(self, text=u"工作中"):
        self.text = text
        self.base = time.time()
        self.pos = 0
        self.running = True
        self._tick()

    def stop(self):
        self.running = False
        if self.job:
            try:
                self.cv.after_cancel(self.job)
            except Exception:
                pass
            self.job = None
        try:
            self.cv.delete("all")
        except Exception:
            pass

    def set_text(self, text):
        self.text = text

    def _tick(self):
        if not self.running:
            return
        try:
            w = self.cv.winfo_width()
            if not w or w < 60:
                w = 560
            self.cv.delete("all")
            cell = 9
            gap = 3
            total = self.CELLS * (cell + gap)
            x0 = 4
            for i in range(self.CELLS):
                # 亮度随"离光标越近越亮"
                d = abs(i - self.pos)
                if d == 0:
                    ch = self.FRAMES[0]
                elif d == 1:
                    ch = self.FRAMES[1]
                elif d == 2:
                    ch = self.FRAMES[2]
                else:
                    ch = self.FRAMES[3]
                color = "#3fd98a" if d == 0 else ("#2c9c66" if d == 1 else "#1f5c42")
                self.cv.create_text(x0 + i * (cell + gap), 9, text=ch,
                                    fill=color, font=("Consolas", 9))
            elapsed = time.time() - self.base
            self.cv.create_text(x0 + total + 8, 9,
                                text=u"%s · %.1fs" % (self.text, elapsed),
                                fill="#9fb0b0", anchor="w",
                                font=("Microsoft YaHei", 9))
            self.pos = (self.pos + 1) % self.CELLS
            self.job = self.cv.after(110, self._tick)
        except Exception:
            self.running = False


class App(object):
    def __init__(self, root):
        import tkinter as tk
        from tkinter import ttk
        self.tk = tk
        self.root = root
        self.cfg = A.load_cfg()
        # v9.25：先选择主题调色板，再建控件。旧配置没有 [ui] 时默认「原黑护眼」。
        raw_theme = (self.cfg.get("ui") or {}).get("theme", "original")
        self._theme_info = _apply_palette(raw_theme)
        self.theme_key = self._theme_info["key"]
        self._hero = None
        if "--safe" in sys.argv:
            # 安全模式：不探内网/品牌，源少、时间短，用来判断"是不是探测层拖的"
            self.cfg["advanced"]["no_intranet"] = "1"
            self.cfg["advanced"]["ssdp"] = "0"
            self.cfg["advanced"]["snmp"] = "0"
            self.cfg["advanced"]["scan"] = "0"
            self.cfg["detect"]["limit"] = "3"
            self.cfg["detect"]["budget"] = "8"
        self.busy = False
        self.proc = None          # 深澜后台进程句柄
        self.tray = None
        self.engine_kind = None   # 已拉起的引擎 srun/shifu
        self.panel_proc = None    # 引擎自带面板句柄
        # 最近一次失败取证（给「导出诊断.txt」用）。不落盘，只在内存里留一份。
        self._last_fail = None
        self._diag_auto_done = False   # 同一次引擎运行只自动生成一份，别刷屏
        self._keep = None              # 保活线程
        self._recon_n = 0              # 重连退避档位
        self._last_recon = 0.0
        self._magnet_busy = False
        self._wifi_busy = False         # v9.26：自动 Wi-Fi 按钮防重入
        self._wifi_module = None
        self._shifu_module = None
        # v9.16：深澜内嵌模式的句柄与停止信号
        self._srun = None
        self._srun_stop = None
        # v9.17：流量计量 / 归属地 / 待机阶段 / 统计窗句柄
        self._meter = None
        self._traffic_stop = None
        self._last_snap = None
        self._traffic_ready = False       # v9.19：幂等开关，属地回调与兜底共用
        self._today_up = 0
        self._today_down = 0
        self._keep_phase = ""
        self._keep_seen = 0.0
        self._keep_next = 0.0
        self._keep_n = 0
        self._twin = None
        self._twin_scope = "today"
        self._tip = None
        # v9.18：日志原文缓冲。屏幕上是脱敏后的，缓冲区里永远是原文，
        # 这样隐私开关来回切也不会把历史记录毁掉。
        self._log_buf = []
        # v9.25：按级别累计本次会话日志数量（用于新主题状态栏的报错/告警统计）
        self._log_counts = {"OK": 0, "WARN": 0, "ERR": 0}
        # v9.23：弹窗延迟 / 当前账号（真正生效在石斧引擎，面板只负责写与显示）
        self._shifu_delay = 25
        self._shifu_cur = ""
        self._shifu_items = []
        self._delay_btns = {}

        root.title(A.T(u"\U0001F576 匿名者 · 上网助手"))
        if self.theme_key == "event_horizon":
            root.geometry("1000x880")
            root.minsize(940, 760)
        else:
            root.geometry("960x800")
            root.minsize(900, 700)
        root.configure(bg=BG)
        self._icon()

        self._build()
        # v9.29：点窗口 X = 隐藏到系统托盘继续后台保活，而不是把进程杀死。
        # 只有托盘菜单「退出」/「退出程序」才走 on_quit 并优雅停止引擎。
        try:
            self.root.protocol("WM_DELETE_WINDOW", self.on_hide)
        except Exception:
            pass
        # v9.19：流量监控改成"属地识别成功之后"启动（在 _geo_done 里）。
        # 但属地接口全挂时不能让功能跟着消失 —— 15 秒兜底强启。
        self.root.after(300, self._geo_worker)
        self.root.after(15000, self._traffic_fallback)
        self.root.after(1000, self._tick_status)
        # 引擎设置要在后台问（它要起一次 Python 去解加密账号库），
        # 放主线程这里就是"一开窗先卡半秒"。
        self.root.after(700, self._refresh_shifu_state)
        if "--safe" in sys.argv:
            self._log(u"WARN", u"安全模式：不探内网/品牌，只 3 个源、8 秒上限")
        self._log(u"INFO", u"=" * 54)
        self._log(u"INFO", u"  \U0001F576 匿名者 · 上网助手  %s" % A.VERSION)
        self._log(u"INFO", u"  PRESS  WIFI  BROM !")
        self._log(u"INFO", u"  账号 %s" % (A.mask_text(self.cfg["account"]["username"]) or u"(未填)"))
        self._log(u"INFO", u"=" * 54)
        miss = A.missing_deps()
        if miss:
            self._log(u"WARN", u"缺组件：%s —— 双击 启动.cmd" % u", ".join(miss))
        # ---------- 新用户第一件事：先把账号问了 ----------
        # 【v9.10 修】以前没账号时只在日志里写一行"账号 (未填)"，
        # 然后把 识别 -> 拉起引擎 全跑一遍，最后报"融合层还没填账号"。
        # 用户看到的是"让你去设置里填"，可他根本不知道设置在哪 ——
        # 老版本一键运行会直接弹输入框，这个体验在重构时丢了。现在补回来：
        # 没账号就先弹模态框，填完自动接着跑；点"稍后"就不自动跑（没账号跑也白跑）。
        if not (self.cfg["account"].get("username") or "").strip():
            self._log(u"WARN", u"还没有账号。在弹出的窗口里填一下，填完自动开始。")
            self.root.after(200, lambda: self._ask_account(True))
            return

        # v9.3：启动即用。默认（或 --startup）启动后直接跑完整链路：
        # 识别 -> 判断体系 -> 拉起引擎保活，不需要再点任何按钮。
        startup = ("--startup" in sys.argv) or ("--silent-start" in sys.argv)
        if startup or self.cfg["detect"].get("auto_launch", "1") == "1":
            self._log(u"INFO", u"启动即用：1 秒后自动识别并进入保活")
            if "--silent-start" in sys.argv:
                self.root.after(300, self.on_hide)
            # v9.28：启动一键全部前先识别上行。有线直接忽略 Wi-Fi；Wi-Fi 首次运行先让用户选校园网 SSID。
            self.root.after(1000, self._auto_start_entry)

    # ---------------- 外观 ----------------
    def _icon(self):
        # 统一走 A.apply_icon：多尺寸 iconphoto + ASCII 路径的 ico，
        # 中文目录和不同缩放比例下都不会退回 tk 的羽毛。
        try:
            self._icon_ok = A.apply_icon(self.root, self.tk)
        except Exception as e:
            self._log(u"WARN", u"窗口图标没设上（不影响使用）：%s" % e)

    # ---------------- v9.25：主题选择 / 即时切换 ----------------
    def _choose_theme(self):
        u"""主题选择窗：原黑护眼（保留旧观感） / 液态玻璃 · 黑洞粒子（新）。"""
        if THEMES is None:
            self._log("WARN", u"主题模块 ui_themes.py 不可用，继续使用原黑护眼配色")
            return
        tk = self.tk
        try:
            win = tk.Toplevel(self.root)
            win.title(u"外观主题 · 匿名者")
            win.configure(bg=BG)
            win.geometry("560x410")
            win.transient(self.root)
            win.grab_set()
        except Exception:
            return
        tk.Label(win, text=u"选择外观主题", bg=BG, fg=FG,
                 font=("Microsoft YaHei", 15, "bold")).pack(anchor="w", padx=20, pady=(16, 2))
        tk.Label(win, text=u"只改变界面观感；认证逻辑、账号加密、网络策略不变。切换立即生效并写入 config.ini。",
                 bg=BG, fg=DIM, font=("Microsoft YaHei", 8)).pack(anchor="w", padx=20, pady=(0, 8))
        var = tk.StringVar(value=self.theme_key)
        for key, short, full, tagline in THEMES.choices():
            p = THEMES.palette(key)
            active = (key == self.theme_key)
            card = tk.Frame(win, bg=p["bg2"], highlightthickness=2,
                            highlightbackground=(GLOW_COLOR if active else p["border"]))
            card.pack(fill="x", padx=20, pady=6)
            cv = tk.Canvas(card, width=104, height=62, bg=p["bg"], highlightthickness=0, bd=0)
            cv.pack(side="left", padx=10, pady=10)
            header_bg = p["hero_top"] if key == "event_horizon" else p["bg"]
            cv.create_rectangle(0, 0, 104, 62, fill=header_bg, outline="")
            if p["bg2"] != p["bg"]:
                cv.create_rectangle(4, 6, 100, 56, fill=p["bg2"], outline=p["glow"])
            cv.create_text(10, 16, text=u"匿名者", fill=p["fg"], anchor="w",
                           font=("Microsoft YaHei", 9, "bold"))
            cv.create_oval(10, 30, 28, 48, fill=p["blue"], outline="")
            cv.create_oval(34, 30, 52, 48, fill=p["up"], outline="")
            cv.create_oval(58, 30, 76, 48, fill=p["down"], outline="")
            cv.create_oval(84, 26, 98, 50, fill=p["amber"], outline="")
            rb = tk.Radiobutton(
                card, text=u"%s\n%s" % (full, tagline), variable=var, value=key,
                bg=p["bg2"], fg=p["fg"], selectcolor=p["bg"], activebackground=p["bg2"],
                activeforeground=p["glow"], font=("Microsoft YaHei", 10, "bold"),
                justify="left", anchor="w", bd=0, highlightthickness=0, cursor="hand2")
            rb.pack(side="left", fill="x", expand=True, padx=(2, 8), pady=8)
        btns = tk.Frame(win, bg=BG)
        btns.pack(fill="x", padx=20, pady=(10, 14))

        def apply_choice():
            chosen = var.get()
            try:
                win.destroy()
            except Exception:
                pass
            self._apply_theme(chosen)

        tk.Button(btns, text=u"应用主题", command=apply_choice, bg=BLUE, fg="#ffffff",
                  bd=0, relief="flat", font=("Microsoft YaHei", 10, "bold"),
                  padx=18, pady=6, cursor="hand2").pack(side="right")
        tk.Button(btns, text=u"取消", command=win.destroy, bg=GRAY, fg=FG, bd=0,
                  relief="flat", font=("Microsoft YaHei", 9), padx=16, pady=6,
                  cursor="hand2").pack(side="right", padx=8)
        win.protocol("WM_DELETE_WINDOW", win.destroy)

    def _apply_theme(self, key):
        if THEMES is None:
            return
        info = THEMES.theme_info(key)
        if info["key"] == self.theme_key:
            return
        self._theme_info = _apply_palette(info["key"])
        self.theme_key = info["key"]
        try:
            self.cfg.setdefault("ui", {})["theme"] = self.theme_key
            A.save_cfg(self.cfg)
        except Exception as e:
            A.boot(u"[theme] 保存主题偏好失败：%s" % e)
        self._rebuild_ui()
        self._log("OK", u"主题已切换：%s（已保存到 config.ini [ui] theme）"
                  % info.get("full_name", info.get("name", self.theme_key)))
        if self.theme_key == "event_horizon":
            self._log("INFO", u"液态玻璃 · 黑洞粒子：胶囊描边按钮 / 事件视界环 / 实时速率面板已启用")
        else:
            self._log("INFO", u"已恢复原黑护眼主题（经典实心扇形统计图）")

    def _rebuild_ui(self):
        u"""主题切换后就地重建 Tk 控件；日志缓冲、线程、配置和统计对象保持不动。"""
        self._tip_hide()
        try:
            self._close_traffic_win()
        except Exception:
            pass
        hero = getattr(self, "_hero", None)
        if hero is not None:
            try:
                hero.stop()
            except Exception:
                pass
        self._hero = None
        try:
            for w in list(self.root.winfo_children()):
                try:
                    w.destroy()
                except Exception:
                    pass
        except Exception:
            return
        self._delay_btns = {}
        try:
            if self.theme_key == "event_horizon":
                self.root.geometry("1000x880")
                self.root.minsize(940, 760)
            else:
                self.root.geometry("960x800")
                self.root.minsize(900, 700)
            self.root.configure(bg=BG)
        except Exception:
            pass
        self._build()
        self._log_render()
        self._paint_dot()
        self._paint_log_stats()
        try:
            self._paint_delay()
        except Exception:
            pass
        # 若流量线程已在跑，立刻把最近一帧填进新标签，不等下一拍。
        try:
            s = getattr(self, "_last_snap", None)
            if s and getattr(self, "_meter", None):
                if s.get("ok"):
                    self.lb_up.configure(text=u"\u2191 " + TR.rate(s.get("rate_up", 0)))
                    self.lb_dn.configure(text=u"\u2193 " + TR.rate(s.get("rate_down", 0)))
                else:
                    self.lb_up.configure(text=u"\u2191 --")
                    self.lb_dn.configure(text=u"\u2193 --")
        except Exception:
            pass

    def _build_aurora(self):
        u"""第三主题「极光 · 曜石」：完全重构坐标/方向——左侧垂直导航 + 右侧仪表盘工作区。

        参考高星 GitHub 深色项目（GitHub Dark / Tokyo Night）的克制层级：
        曜石底、1px 边框卡片、蓝色主操作、无霓虹动画。所有既有回调、变量、标签
        名称与其它主题保持同一套 App 状态，所以认证/统计/账号逻辑零改动。
        """
        tk = self.tk
        # ---------- 外壳：左右两栏 ----------
        shell = tk.Frame(self.root, bg=BG)
        shell.pack(fill="both", expand=True)
        sidebar = tk.Frame(shell, bg=BG2, width=218, highlightthickness=0)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        tk.Frame(sidebar, bg=ACCENT_COLOR, height=3).pack(fill="x")

        brand = tk.Frame(sidebar, bg=BG2)
        brand.pack(fill="x", padx=18, pady=(18, 10))
        tk.Label(brand, text=u"◆ 匿名者", bg=BG2, fg=FG,
                 font=("Microsoft YaHei", 18, "bold")).pack(anchor="w")
        tk.Label(brand, text=u"ANONYMOUS · 上网助手", bg=BG2, fg=DIM,
                 font=("Consolas", 8)).pack(anchor="w", pady=(2, 0))
        tk.Label(brand, text=u"v%s   ·   AURORA OBSIDIAN" % A.VERSION.lstrip("v"), bg=BG2,
                 fg=GLOW_COLOR, font=("Consolas", 8)).pack(anchor="w", pady=(4, 0))
        tk.Frame(sidebar, bg=BORDER_COLOR, height=1).pack(fill="x", padx=18, pady=(4, 10))

        def map_color(color):
            if color == DIM:
                color = GRAY
            return {GREEN: "#238636", BLUE: "#1f6feb", PURPLE: "#8957e5",
                    AMBER: "#9e6a03", RED: "#da3633", GRAY: "#21262d",
                    "#2f8f8f": "#1b7c83", "#8a6d3b": "#9e6a03",
                    "#6b7f8a": "#30363d", "#3f7a86": "#1b7c83",
                    "#b8423a": "#b62324"}.get(color, color)

        def nav_btn(parent, text, color, cmd, width=182, height=34, primary=False):
            b = FlatButton(tk, parent, text, map_color(color), cmd,
                           width=width, height=height,
                           font=("Microsoft YaHei", 10, "bold" if primary else "normal"),
                           bg=BG2)
            b.pack(fill="x", padx=18, pady=3)
            return b

        tk.Label(sidebar, text=u"主操作", bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 8, "bold")).pack(anchor="w", padx=20, pady=(2, 2))
        self.btn_go = FlatButton(tk, sidebar, A.T(u"立即识别并登录"), "#1f6feb", self.on_go,
                                 width=182, height=42, font=("Microsoft YaHei", 10, "bold"),
                                 bg=BG2)
        self.btn_go.pack(fill="x", padx=18, pady=(2, 4))
        tk.Label(sidebar, text=u"连接与工具", bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 8, "bold")).pack(anchor="w", padx=20, pady=(10, 2))
        self.btn_wifi = nav_btn(sidebar, A.T(u"自动Wifi连接"), "#1b7c83", self.on_wifi_auto, primary=True)
        self.btn_panel = None
        nav_btn(sidebar, A.T(u"认证引擎"), "#7a5fa8", self.on_choose_engine)
        nav_btn(sidebar, A.T(u"网络诊断"), GREEN, self.on_diag)
        nav_btn(sidebar, A.T(u"内网扫描"), PURPLE, self.on_scan)
        nav_btn(sidebar, A.T(u"磁力通路"), "#6b7f8a", self.on_magnet)
        nav_btn(sidebar, A.T(u"自助查询"), "#3f7a86", self.on_self_query)
        nav_btn(sidebar, A.T(u"生成诊断包"), "#2f8f8f", self.on_diag_bundle)
        self.btn_diag_txt = None
        tk.Label(sidebar, text=u"运行控制", bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 8, "bold")).pack(anchor="w", padx=20, pady=(10, 2))
        self.btn_stop = None
        for txt, col, cmd in ((A.T(u"停止引擎"), AMBER, self.on_stop_engine),
                              (A.T(u"导出诊断.txt"), "#8a6d3b", self.on_diag_txt),
                              (A.T(u"打开日志"), GRAY, self.on_open_log),
                              (A.T(u"隐藏到托盘"), GRAY, self.on_hide)):
            b = FlatButton(tk, sidebar, txt, map_color(col), cmd, width=182, height=32,
                           font=("Microsoft YaHei", 9), bg=BG2)
            b.pack(fill="x", padx=18, pady=2)
            if txt == A.T(u"停止引擎"):
                self.btn_stop = b
            elif txt == A.T(u"导出诊断.txt"):
                self.btn_diag_txt = b
        tk.Frame(sidebar, bg=BORDER_COLOR, height=1).pack(fill="x", padx=18, pady=(10, 8))
        b_exit = FlatButton(tk, sidebar, A.T(u"退出程序"), "#b62324", self.on_quit,
                            width=182, height=34, font=("Microsoft YaHei", 9), bg=BG2)
        self._aurora_exit_btn = b_exit
        b_exit.pack(fill="x", padx=18, pady=2)
        tk.Label(sidebar, text=u"稳定 · 克制 · 开源", bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 8)).pack(side="bottom", anchor="w", padx=20, pady=14)

        # ---------- 右侧工作区 ----------
        main = tk.Frame(shell, bg=BG)
        main.pack(side="left", fill="both", expand=True)
        top = tk.Frame(main, bg=BG)
        top.pack(fill="x", padx=22, pady=(16, 8))
        tbox = tk.Frame(top, bg=BG)
        tbox.pack(side="left")
        tk.Label(tbox, text=u"工作台", bg=BG, fg=FG,
                 font=("Microsoft YaHei", 18, "bold")).pack(anchor="w")
        tk.Label(tbox, text=u"CONNECTION OVERVIEW  /  REAL-TIME LOGS  /  WI-FI GUARD",
                 bg=BG, fg=DIM, font=("Consolas", 8)).pack(anchor="w", pady=(2, 0))
        self.btn_acct = tk.Button(top, text=A.T(u"账号与密码"), command=self._edit_account,
                                  bg=BLUE, fg="#ffffff", bd=0, relief="flat",
                                  font=("Microsoft YaHei", 9, "bold"), padx=14, pady=6,
                                  activebackground=_hex_shift(BLUE, 18), activeforeground="#ffffff",
                                  cursor="hand2")
        self.btn_acct.pack(side="right", padx=(8, 0))
        self.btn_theme = tk.Button(
            top, text=u"主题 · %s" % self._theme_info.get("name", u"极光 · 曜石"),
            command=self._choose_theme, bg=BG2, fg=GLOW_COLOR, bd=0, relief="flat",
            highlightthickness=1, highlightbackground=BORDER_COLOR,
            activebackground="#21262d", activeforeground=FG,
            font=("Microsoft YaHei", 9), padx=12, pady=6, cursor="hand2")
        self.btn_theme.pack(side="right")

        # 三张状态卡：状态 / 实时速率 / 健康统计
        cards = tk.Frame(main, bg=BG)
        cards.pack(fill="x", padx=22, pady=(2, 10))
        def card(col):
            f = tk.Frame(cards, bg=BG2, highlightthickness=1, highlightbackground=BORDER_COLOR)
            f.pack(side="left", fill="both", expand=True, padx=(0, col))
            return f
        c1 = card(10); c2 = card(10); c3 = card(0)
        tk.Label(c1, text=u"当前状态", bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 8, "bold")).pack(anchor="w", padx=14, pady=(10, 2))
        self.lb_state = tk.Label(c1, text=u"● " + A.T(u"待机"), bg=BG2, fg=AMBER,
                                 font=("Microsoft YaHei", 13, "bold"))
        self.lb_state.pack(anchor="w", padx=14)
        self.lb_acct = tk.Label(c1, text=A.T(u"账号 %s")
                                % (A.mask_text(self.cfg["account"]["username"]) or u"(未填)"),
                                bg=BG2, fg=FG, font=("Consolas", 9))
        self.lb_acct.pack(anchor="w", padx=14, pady=(6, 0))
        self.lb_where = tk.Label(c1, text=A.T(u"属地 -"), bg=BG2, fg=DIM,
                                 font=("Consolas", 9))
        self.lb_where.pack(anchor="w", padx=14, pady=(1, 10))

        tk.Label(c2, text=u"实时速率", bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 8, "bold")).pack(anchor="w", padx=14, pady=(10, 0))
        g = tk.Frame(c2, bg=BG2); g.pack(fill="x", padx=14, pady=(2, 0))
        self.cv_flow = tk.Canvas(g, width=26, height=26, bg=BG2, highlightthickness=0, bd=0,
                                 cursor="hand2")
        self.cv_flow.pack(side="right", padx=(6, 0))
        self.cv_flow.bind("<Button-1>", lambda e: self._open_traffic_win())
        self.cv_flow.bind("<Enter>", lambda e: self._tip_show(
            A.T(u"今日已用：上行 %s，下行 %s\n点击查看统计图")
            % (TR.fmt(self._today_up) if TR else u"-",
               TR.fmt(self._today_down) if TR else u"-")))
        self.cv_flow.bind("<Leave>", lambda e: self._tip_hide())
        nums = tk.Frame(g, bg=BG2); nums.pack(side="left", fill="x", expand=True)
        self.lb_up = tk.Label(nums, text=u"\u2191 --", bg=BG2, fg=UP_COLOR,
                              font=("Consolas", 13, "bold"), anchor="w")
        self.lb_up.pack(anchor="w")
        self.lb_dn = tk.Label(nums, text=u"\u2193 --", bg=BG2, fg=DOWN_COLOR,
                              font=("Consolas", 13, "bold"), anchor="w")
        self.lb_dn.pack(anchor="w")
        self.lb_cpu = tk.Label(c2, text=u"CPU %s" % A.CPU_LABEL, bg=BG2, fg=CPU_COLOR,
                               font=("Consolas", 8))
        self.lb_cpu.pack(anchor="w", padx=14, pady=(2, 10))

        tk.Label(c3, text=u"运行健康", bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 8, "bold")).pack(anchor="w", padx=14, pady=(10, 6))
        self.lb_errstat = tk.Label(c3, text=u"WARN 0 · ERR 0", bg=BG2, fg=GREEN,
                                   font=("Consolas", 12, "bold"))
        self.lb_errstat.pack(anchor="w", padx=14)
        tk.Label(c3, text=u"日志分级统计 · 深色高对比", bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 8)).pack(anchor="w", padx=14, pady=(4, 0))
        tk.Label(c3, text=A.VERSION + u"   ·   Aurora Obsidian", bg=BG2, fg=GLOW_COLOR,
                 font=("Consolas", 8)).pack(anchor="w", padx=14, pady=(2, 10))

        # 日志工作区
        wrap = tk.Frame(main, bg=BG2, highlightthickness=1, highlightbackground=BORDER_COLOR)
        wrap.pack(fill="both", expand=True, padx=22, pady=(0, 8))
        lh = tk.Frame(wrap, bg=BG2); lh.pack(fill="x", padx=14, pady=(8, 6))
        tk.Label(lh, text=u"运行日志", bg=BG2, fg=FG,
                 font=("Microsoft YaHei", 10, "bold")).pack(side="left")
        tk.Label(lh, text=u"LOG STREAM  ·  INFO / OK / WARN / ERR", bg=BG2, fg=DIM,
                 font=("Consolas", 8)).pack(side="right")
        self.txt = tk.Text(wrap, bg=LOG_BG, fg=LOG_INFO_COLOR, bd=0,
                           insertbackground=INPUT_INSERT, font=("Consolas", 10),
                           wrap="none", padx=12, pady=8, state="disabled",
                           highlightthickness=0)
        sb = tk.Scrollbar(wrap, command=self.txt.yview, bg=BG2, troughcolor=LOG_BG,
                          bd=0, width=12, relief="flat")
        self.txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y", padx=(0, 1), pady=(0, 1))
        self.txt.pack(side="left", fill="both", expand=True, padx=(1, 0), pady=(0, 1))
        self.txt.tag_configure("INFO", foreground=LOG_INFO_COLOR)
        self.txt.tag_configure("OK", foreground=GREEN)
        self.txt.tag_configure("WARN", foreground=AMBER)
        self.txt.tag_configure("ERR", foreground=RED, font=("Consolas", 10, "bold"))
        self.txt.tag_configure("TIME", foreground=LOG_TIME_COLOR)
        self.mq = Marquee(tk, self.root, LOG_BG)
        self.mq.pack(fill="x", padx=22, pady=(0, 4))

        # 底部偏好面板（变量名与旧主题一致）
        pref = tk.Frame(main, bg=BG2, highlightthickness=1, highlightbackground=BORDER_COLOR)
        pref.pack(fill="x", padx=22, pady=(0, 12))
        cfgf = tk.Frame(pref, bg=BG2); cfgf.pack(fill="x", padx=6, pady=(6, 0))
        def lab(parent, text, **kw):
            return tk.Label(parent, text=A.T(text), bg=BG2, fg=DIM,
                            font=("Microsoft YaHei", 8), **kw)
        lab(cfgf, u"识别源").pack(side="left", padx=(8, 4))
        self.var_limit = tk.StringVar(value=self.cfg["detect"].get("limit", "7"))
        tk.Entry(cfgf, textvariable=self.var_limit, width=4, bg=INPUT_BG, fg=FG, bd=0,
                 insertbackground=INPUT_INSERT, highlightthickness=1,
                 highlightbackground=BORDER_COLOR).pack(side="left", ipady=2)
        lab(cfgf, u"总时限(秒)").pack(side="left", padx=(14, 4))
        self.var_budget = tk.StringVar(value=self.cfg["detect"].get("budget", "25"))
        tk.Entry(cfgf, textvariable=self.var_budget, width=4, bg=INPUT_BG, fg=FG, bd=0,
                 insertbackground=INPUT_INSERT, highlightthickness=1,
                 highlightbackground=BORDER_COLOR).pack(side="left", ipady=2)
        chk_kw = dict(bg=BG2, fg=FG, selectcolor=INPUT_BG, activebackground=BG2,
                      activeforeground=GLOW_COLOR, font=("Microsoft YaHei", 8), bd=0,
                      highlightthickness=0)
        self.var_auto = tk.BooleanVar(value=self.cfg["detect"].get("auto_launch", "0") == "1")
        tk.Checkbutton(cfgf, text=A.T(u"启动时自动识别并登录"), variable=self.var_auto,
                       **chk_kw).pack(side="left", padx=14)
        self.var_en = tk.BooleanVar(value=(self.cfg["detect"].get("lang", "auto") == "en"))
        tk.Checkbutton(cfgf, text=u"English", variable=self.var_en, command=self._toggle_lang,
                       **chk_kw).pack(side="left", padx=(0, 8))
        tk.Button(cfgf, text=A.T(u"保存"), command=self._save_cfg, bg=GRAY, fg=GLOW_COLOR,
                  bd=0, relief="flat", font=("Microsoft YaHei", 8, "bold"), padx=12,
                  pady=3, cursor="hand2",
                  highlightthickness=1, highlightbackground=BORDER_COLOR).pack(side="right", padx=8)

        cfgf2 = tk.Frame(pref, bg=BG2); cfgf2.pack(fill="x", padx=6, pady=(2, 0))
        self.var_priv = tk.BooleanVar(value=A.privacy_on())
        _kw = dict(chk_kw); _kw["fg"] = (PURPLE if A.privacy_on() else FG)
        self.chk_priv = tk.Checkbutton(
            cfgf2, text=A.T(u"隐私模式（主播）"), variable=self.var_priv,
            command=self._toggle_privacy, **_kw)
        self.chk_priv.pack(side="left", padx=(8, 14), pady=4)
        self.var_keep = tk.BooleanVar(value=self.cfg["detect"].get("keepalive", "1") == "1")
        tk.Checkbutton(cfgf2, text=A.T(u"保活"), variable=self.var_keep, command=self._save_cfg,
                       **chk_kw).pack(side="left", padx=(0, 14))
        self.var_ro = tk.BooleanVar(value=A.readonly(self.cfg))
        _kw = dict(chk_kw); _kw["fg"] = (AMBER if A.readonly(self.cfg) else FG)
        self.chk_ro = tk.Checkbutton(
            cfgf2, text=A.T(u"不发认证包（只读）"), variable=self.var_ro,
            command=self._toggle_readonly, **_kw)
        self.chk_ro.pack(side="left", padx=(0, 14))
        self.var_boot = tk.BooleanVar(value=A.autostart_enabled())
        tk.Checkbutton(cfgf2, text=A.T(u"开机自启"), variable=self.var_boot,
                       command=self._toggle_autostart, **chk_kw).pack(side="left", padx=(0, 8))
        self.lb_priv_hint = tk.Label(cfgf2, text=A.T(u"开启后账号 / IP / 学校域名 / 流量数值全部打码"),
                                     bg=BG2, fg=DIM, font=("Microsoft YaHei", 7))
        self.lb_priv_hint.pack(side="right", padx=(8, 8))

        cfgf3 = tk.Frame(pref, bg=BG2); cfgf3.pack(fill="x", padx=6, pady=(2, 6))
        lab(cfgf3, u"被挤下线后").pack(side="left", padx=(8, 6))
        for sec, labtxt in ((0, A.T(u"无感")), (5, u"5 秒"), (15, u"15 秒"),
                            (25, u"25 秒"), (60, A.T(u"1 分钟"))):
            b = tk.Button(cfgf3, text=labtxt, bd=0, relief="flat", bg=GRAY, fg=FG,
                          font=("Microsoft YaHei", 8, "bold"), padx=8, pady=2,
                          cursor="hand2", command=lambda n=sec: self._pick_delay(n),
                          activebackground=BLUE, activeforeground="#ffffff")
            b.pack(side="left", padx=(0, 4), pady=4)
            self._delay_btns[sec] = b
        lab(cfgf3, u"后自动登录").pack(side="left", padx=(2, 12))
        self.lb_acc_cur = tk.Label(cfgf3, text=A.T(u"当前账号 -"), bg=BG2, fg=GLOW_COLOR,
                                   font=("Consolas", 9, "bold"))
        self.lb_acc_cur.pack(side="left")
        tk.Button(cfgf3, text=A.T(u"多账号 / 切换"), command=self.on_switch_account,
                  bg=GRAY, fg=FG, bd=0, relief="flat", font=("Microsoft YaHei", 8),
                  padx=10, pady=2, cursor="hand2", highlightthickness=1,
                  highlightbackground=BORDER_COLOR).pack(side="left", padx=8)
        self._sync_hint()

    def _build(self):
        if self.theme_key == "aurora_obsidian":
            return self._build_aurora()
        tk = self.tk

        head = tk.Frame(self.root, bg=BG)
        head.pack(fill="x", padx=14, pady=(12, 6))
        tk.Label(head, text=A.T(u"\U0001F576 匿名者 · 上网助手"), bg=BG, fg=FG,
                 font=("Microsoft YaHei", 16, "bold")).pack(side="left")
        tk.Label(head, text=A.VERSION, bg=BG, fg=DIM,
                 font=("Consolas", 10)).pack(side="left", padx=(8, 0))
        self.btn_acct = tk.Button(head, text=A.T(u"改账号/密码"), command=self._edit_account,
                  bg=BLUE, fg="white", bd=0, relief="flat",
                  font=("Microsoft YaHei", 9), padx=12, pady=5,
                  activebackground=BLUE, cursor="hand2").pack(side="right")
        # v9.25：主题选择器。旧主题保持原样，只多一个可点入口；新主题套用霓虹玻璃样式。
        self.btn_theme = tk.Button(
            head, text=u"主题 · %s" % self._theme_info.get("name", u"原黑护眼"),
            command=self._choose_theme, bg=(GRAY if self.theme_key == "event_horizon" else "#26333a"),
            fg=(GLOW_COLOR if self.theme_key == "event_horizon" else FG), bd=0, relief="flat",
            activebackground=(ACCENT_COLOR if self.theme_key == "event_horizon" else "#33454f"),
            activeforeground=("#ffffff" if self.theme_key == "event_horizon" else FG),
            font=("Microsoft YaHei", 9, "bold" if self.theme_key == "event_horizon" else "normal"),
            padx=12, pady=5, cursor="hand2")
        self.btn_theme.pack(side="right", padx=(0, 8))

        # v9.25：液态玻璃 · 黑洞粒子 —— 仅在选中的新主题下挂载 Canvas 粒子头部。
        if self.theme_key == "event_horizon" and THEMES is not None:
            try:
                from ui_effects import EventHorizonHero
                self._hero = EventHorizonHero(
                    tk, self.root, THEMES.palette(self.theme_key),
                    title=u"匿名者 · 上网助手",
                    subtitle=u"EVENT HORIZON  ·  LIQUID GLASS UI  ·  %s" % A.VERSION)
                self._hero.pack(fill="x", padx=14, pady=(0, 8))
            except Exception as e:
                self._hero = None
                A.boot(u"[theme] 黑洞粒子头部未启用（已降级为新配色）：%s" % e)
        else:
            self._hero = None

        # 状态行
        # 【v9.18 布局修正】左边是"会变长"的文字（状态 / 账号 / 属地），
        # 右边是"宽度基本固定"的仪表（流速 / 圆环 / 核数）。
        # 以前全部 side="left" 顺序摆：DPI 放大 125% 后状态文字一长，
        # 打包器会把后面的流速和圆环直接裁到窗口外 —— 界面上什么都不剩，
        # 用户只能得出"这功能没做"的结论。现在右侧先占位，左边再长也挤不掉。
        st = tk.Frame(self.root, bg=BG2)
        st.pack(fill="x", padx=14, pady=(0, 8))

        gauge = tk.Frame(st, bg=BG2)
        gauge.pack(side="right", padx=(6, 12), pady=5)

        self.lb_cpu = tk.Label(gauge, text=u"CPU %s" % A.CPU_LABEL,
                               bg=BG2, fg=CPU_COLOR, font=("Consolas", 9))
        self.lb_cpu.pack(side="right", padx=(10, 0))

        # 实心圆：今天上行 / 下行的占比，悬停出提示，点开弹扇形统计窗
        self.cv_flow = tk.Canvas(gauge, width=26, height=26, bg=BG2,
                                 highlightthickness=0, bd=0, cursor="hand2")
        self.cv_flow.pack(side="right", padx=(8, 0))
        self.cv_flow.bind("<Button-1>", lambda e: self._open_traffic_win())
        self.cv_flow.bind("<Enter>", lambda e: self._tip_show(
            A.T(u"今日已用：上行 %s，下行 %s\n点击查看统计图")
            % (TR.fmt(self._today_up) if TR else u"-",
               TR.fmt(self._today_down) if TR else u"-")))
        self.cv_flow.bind("<Leave>", lambda e: self._tip_hide())

        self.lb_dn = tk.Label(gauge, text=u"\u2193 --", bg=BG2, fg=DOWN_COLOR,
                              font=("Consolas", 10), width=11, anchor="e")
        self.lb_dn.pack(side="right", padx=(4, 2))
        self.lb_up = tk.Label(gauge, text=u"\u2191 --", bg=BG2, fg=UP_COLOR,
                              font=("Consolas", 10), width=11, anchor="e")
        self.lb_up.pack(side="right", padx=(0, 2))

        self.lb_state = tk.Label(st, text=u"● " + A.T(u"待机"), bg=BG2, fg=AMBER,
                                 font=("Microsoft YaHei", 12, "bold"))
        self.lb_state.pack(side="left", padx=(12, 14), pady=8)
        self.lb_acct = tk.Label(st, text=A.T(u"账号 %s")
                                % (A.mask_text(self.cfg["account"]["username"]) or u"(未填)"),
                                bg=BG2, fg=FG, font=("Consolas", 10))
        self.lb_acct.pack(side="left")
        # 属地：启动时只放一个占位，后台线程去查真实公网出口再回填。
        # 【v9.17 修复】以前这里读的是 config 的 province，而它出厂就是"重庆" ——
        # 用户换到哪儿都显示重庆，那不是精度问题，是一行字符串常量冒充实时数据。
        self.lb_where = tk.Label(st, text=A.T(u"属地 -"),
                                 bg=BG2, fg=DIM, font=("Consolas", 10))
        self.lb_where.pack(side="left", padx=(12, 6))
        if self.theme_key == "event_horizon":
            self.lb_errstat = tk.Label(st, text=u"WARN 0 · ERR 0", bg=BG2, fg=DIM,
                                       font=("Consolas", 9))
            self.lb_errstat.pack(side="left", padx=(8, 0))
        else:
            self.lb_errstat = None

        # 按钮排：分两行。
        # 第一行是"要干活"的（识别登录 / 诊断 / 扫描 / 诊断包），
        # 第二行是"外围"的（引擎面板 / 停止 / 日志 / 托盘 / 退出）。
        # 单行塞 8 个在 960px 下已经顶到边，125% 缩放会溢出。
        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill="x", padx=14)
        self.btn_go = self._btn(bar, A.T(u"立即识别并登录"), BLUE, self.on_go, width=176)
        self._btn(bar, A.T(u"网络诊断"), GREEN, self.on_diag)
        self._btn(bar, A.T(u"内网扫描"), PURPLE, self.on_scan)
        self._btn(bar, A.T(u"生成诊断包"), "#2f8f8f", self.on_diag_bundle)
        self.btn_diag_txt = self._btn(bar, A.T(u"导出诊断.txt"), "#8a6d3b",
                                      self.on_diag_txt)

        bar2 = tk.Frame(self.root, bg=BG)
        bar2.pack(fill="x", padx=14, pady=(5, 0))
        # v9.26：按需求把“引擎完整面板”入口改为一键「自动Wifi连接」。
        # 旧 on_engine_panel 方法保留可调用，但界面不再占位置。
        self.btn_wifi = self._btn(bar2, A.T(u"自动Wifi连接"), "#2f8f8f", self.on_wifi_auto, width=150)
        self.btn_panel = None
        self._btn(bar2, A.T(u"认证引擎"), "#7a5fa8", self.on_choose_engine)
        self.btn_stop = self._btn(bar2, A.T(u"停止引擎"), AMBER, self.on_stop_engine)
        self._btn(bar2, A.T(u"打开日志"), GRAY, self.on_open_log)
        self._btn(bar2, A.T(u"隐藏到托盘"), GRAY, self.on_hide)
        self._btn(bar2, A.T(u"磁力通路"), "#6b7f8a", self.on_magnet)
        # v9.20：石斧自助管理查询（只读）。判型 + 在线设备 + 用量端点探测，
        # 结果直接按"对号入座"给结论，不用人去对表。
        self._btn(bar2, A.T(u"自助查询"), "#3f7a86", self.on_self_query)
        self.btn_exit = self._btn(bar2, A.T(u"退出程序"), "#b8423a", self.on_quit)

        # 日志区
        wrap = tk.Frame(self.root, bg=LOG_BG, highlightthickness=1,
                        highlightbackground=BORDER_COLOR)
        wrap.pack(fill="both", expand=True, padx=14, pady=10)
        self.txt = tk.Text(wrap, bg=LOG_BG, fg=FG, bd=0, insertbackground=FG,
                           font=("Consolas", 10), wrap="none", padx=10, pady=8,
                           state="disabled")
        sb = tk.Scrollbar(wrap, command=self.txt.yview, bg=BG2, troughcolor=LOG_BG,
                          bd=0, width=12)
        self.txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.txt.pack(side="left", fill="both", expand=True)
        self.txt.tag_configure("INFO", foreground=LOG_INFO_COLOR)
        self.txt.tag_configure("OK", foreground=GREEN)
        self.txt.tag_configure("WARN", foreground=AMBER)
        self.txt.tag_configure("ERR", foreground=RED)
        self.txt.tag_configure("TIME", foreground=LOG_TIME_COLOR)
        if ACTIVE_THEME == "event_horizon":
            # 新主题：错误/警告加粗，深空背景上更醒目；不改变日志文本与脱敏
            self.txt.tag_configure("ERR", foreground=RED, font=("Consolas", 10, "bold"))
            self.txt.tag_configure("WARN", foreground=AMBER, font=("Consolas", 10, "bold"))
            self.txt.tag_configure("OK", foreground=GREEN, font=("Consolas", 10, "bold"))

        # 跑马灯：识别/扫描期间一直在动，用户一眼能判断"活着"
        self.mq = Marquee(tk, self.root, LOG_BG)
        self.mq.pack(fill="x", padx=14, pady=(0, 2))

        # 设置
        # 【v9.18 布局修正】以前 7 个控件挤在一条 fill="x" 的行里，
        # 960px 下 125% 缩放时后半截（隐私模式 / 开机自启）会被打包器
        # 直接裁到窗口外 —— 控件还在，只是用户看不见，于是报"主播模式没有显示"。
        # 现在拆两行：上排是识别参数，下排是开关，隐私模式放在下排第一位。
        cfgf = tk.Frame(self.root, bg=BG2)
        cfgf.pack(fill="x", padx=14, pady=(0, 2))
        tk.Label(cfgf, text=A.T(u"识别源"), bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 9)).pack(side="left", padx=(12, 4), pady=7)
        self.var_limit = tk.StringVar(value=self.cfg["detect"].get("limit", "7"))
        tk.Entry(cfgf, textvariable=self.var_limit, width=4, bg=LOG_BG, fg=FG,
                 bd=0, insertbackground=FG).pack(side="left")
        tk.Label(cfgf, text=A.T(u"总时限(秒)"), bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 9)).pack(side="left", padx=(16, 4))
        self.var_budget = tk.StringVar(value=self.cfg["detect"].get("budget", "25"))
        tk.Entry(cfgf, textvariable=self.var_budget, width=4, bg=LOG_BG, fg=FG,
                 bd=0, insertbackground=FG).pack(side="left")
        self.var_auto = tk.BooleanVar(value=self.cfg["detect"].get("auto_launch", "0") == "1")
        tk.Checkbutton(cfgf, text=A.T(u"启动时自动识别并登录"), variable=self.var_auto,
                       bg=BG2, fg=FG, selectcolor=LOG_BG, activebackground=BG2,
                       activeforeground=FG, font=("Microsoft YaHei", 9),
                       bd=0).pack(side="left", padx=18)
        # 语言手动覆盖：系统是英文但想用中文（或反过来）时的唯一出口。
        # 勾了只写配置，下次启动生效 —— 运行中换语言要重建所有控件，
        # 那等于重开一次窗口，不如让用户重启来得干脆。
        self.var_en = tk.BooleanVar(value=(self.cfg["detect"].get("lang", "auto") == "en"))
        tk.Checkbutton(cfgf, text=u"English", variable=self.var_en,
                       command=self._toggle_lang,
                       bg=BG2, fg=FG, selectcolor=LOG_BG, activebackground=BG2,
                       activeforeground=FG, font=("Microsoft YaHei", 9),
                       bd=0).pack(side="left", padx=(0, 8))
        tk.Button(cfgf, text=A.T(u"保存"), command=self._save_cfg, bg=GRAY, fg=FG,
                  bd=0, relief="flat", font=("Microsoft YaHei", 9), padx=12,
                  pady=3, cursor="hand2").pack(side="right", padx=12)

        cfgf2 = tk.Frame(self.root, bg=BG2)
        cfgf2.pack(fill="x", padx=14, pady=(0, 10))
        # v9.18 隐私模式（主播模式）：下排第一位，勾上立刻生效并写回 config.ini。
        # 开启时整块标签变紫 + 文字带 ●，扫一眼就知道现在开着。
        self.var_priv = tk.BooleanVar(value=A.privacy_on())
        self.chk_priv = tk.Checkbutton(
            cfgf2, text=A.T(u"隐私模式（主播）"), variable=self.var_priv,
            command=self._toggle_privacy, bg=BG2,
            fg=(PURPLE if A.privacy_on() else FG), selectcolor=LOG_BG,
            activebackground=BG2, activeforeground=PURPLE,
            font=("Microsoft YaHei", 9, "bold"), bd=0)
        self.chk_priv.pack(side="left", padx=(12, 16), pady=6)
        self.var_keep = tk.BooleanVar(
            value=self.cfg["detect"].get("keepalive", "1") == "1")
        tk.Checkbutton(cfgf2, text=A.T(u"保活"), variable=self.var_keep,
                       command=self._save_cfg, bg=BG2, fg=FG,
                       selectcolor=LOG_BG, activebackground=BG2,
                       activeforeground=FG, font=("Microsoft YaHei", 9),
                       bd=0).pack(side="left", padx=(0, 16))
        # v9.20 只读模式：勾上后一包认证报文都不发。
        # 存在的理由很具体：每次覆盖新版本，auto_launch 会让程序一启动就重跑
        # 一遍认证 —— 等于每次升级都被迫"重新登录"一次。打开它，升级后启动
        # 只做 204 探测，会话还在网关上就一直在，不会被打断。
        self.var_ro = tk.BooleanVar(value=A.readonly(self.cfg))
        self.chk_ro = tk.Checkbutton(
            cfgf2, text=A.T(u"不发认证包（只读）"), variable=self.var_ro,
            command=self._toggle_readonly, bg=BG2,
            fg=(AMBER if A.readonly(self.cfg) else FG), selectcolor=LOG_BG,
            activebackground=BG2, activeforeground=AMBER,
            font=("Microsoft YaHei", 9), bd=0)
        self.chk_ro.pack(side="left", padx=(0, 16))
        self.var_boot = tk.BooleanVar(value=A.autostart_enabled())
        tk.Checkbutton(cfgf2, text=A.T(u"开机自启"), variable=self.var_boot,
                       command=self._toggle_autostart, bg=BG2, fg=FG,
                       selectcolor=LOG_BG, activebackground=BG2,
                       activeforeground=FG, font=("Microsoft YaHei", 9),
                       bd=0).pack(side="left", padx=(0, 8))
        self.lb_priv_hint = tk.Label(
            cfgf2, text=A.T(u"开启后账号 / IP / 学校域名 / 流量数值全部打码"),
            bg=BG2, fg=DIM, font=("Microsoft YaHei", 8))
        self.lb_priv_hint.pack(side="right", padx=(8, 12))

        # ---------- v9.23 弹窗延迟 + 当前账号 ----------
        # 被挤下线后弹不弹认证页、等几秒再登、用哪个账号登，是同一件事的三个环节，
        # 所以并排放一行：左边选等多久，右边显示/切换用谁。
        # 写盘一律丢后台线程 —— 引擎要起一次 Python 读加密账号库，
        # 放主线程点一下卡半秒，用户会以为按钮坏了。
        cfgf3 = tk.Frame(self.root, bg=BG2)
        cfgf3.pack(fill="x", padx=14, pady=(0, 10))
        tk.Label(cfgf3, text=A.T(u"被挤下线后"), bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 9)).pack(side="left", padx=(12, 6), pady=6)
        for sec, lab in ((0, A.T(u"无感")), (5, u"5 秒"), (15, u"15 秒"),
                         (25, u"25 秒"), (60, A.T(u"1 分钟"))):
            b = tk.Button(cfgf3, text=lab, bd=0, relief="flat",
                          font=("Microsoft YaHei", 8, "bold"), padx=8, pady=2,
                          cursor="hand2",
                          command=lambda n=sec: self._pick_delay(n))
            b.pack(side="left", padx=(0, 4), pady=6)
            self._delay_btns[sec] = b
        tk.Label(cfgf3, text=A.T(u"后自动登录"), bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 8)).pack(side="left", padx=(2, 14))
        self.lb_acc_cur = tk.Label(cfgf3, text=A.T(u"当前账号 -"), bg=BG2, fg=FG,
                                   font=("Consolas", 9))
        self.lb_acc_cur.pack(side="left")
        tk.Button(cfgf3, text=A.T(u"切换账号"), command=self.on_switch_account,
                  bg=GRAY, fg=FG, bd=0, relief="flat",
                  font=("Microsoft YaHei", 8), padx=10, pady=2,
                  cursor="hand2").pack(side="left", padx=8)
        # v9.20：初始文案交给 _sync_hint 统一决定 ——
        # 只读开着的时候这一格必须显示"不发认证包"，而不是隐私说明。
        self._sync_hint()

    def _btn(self, parent, text, color, cmd, width=None):
        # 自绘圆角按钮：比 tk.Button 的直角方块耐看，且有悬停/按下反馈
        if ACTIVE_THEME == "event_horizon":
            # 新主题把旧版几个固定色映射到同一套星云霓虹色，避免暗红暗青突兀
            if color == DIM:
                color = GRAY
            color = {"#2f8f8f": "#0e7490", "#8a6d3b": "#b45309",
                     "#6b7f8a": "#334155", "#3f7a86": "#0e7490",
                     "#b8423a": "#be185d"}.get(color, color)
        elif ACTIVE_THEME == "aurora_obsidian":
            if color == DIM:
                color = "#21262d"
            color = {GREEN: "#238636", BLUE: "#1f6feb", PURPLE: "#8957e5",
                     AMBER: "#9e6a03", RED: "#da3633", GRAY: "#21262d",
                     "#2f8f8f": "#1b7c83", "#8a6d3b": "#9e6a03",
                     "#6b7f8a": "#30363d", "#3f7a86": "#1b7c83",
                     "#b8423a": "#b62324"}.get(color, color)
        n = len(text)
        w = width or max(104, min(168, n * 15 + 34))
        b = FlatButton(self.tk, parent, text, color, cmd,
                       width=w, height=34,
                       font=("Microsoft YaHei", 10), bg=BG)
        b.pack(side="left", padx=(0, 8), pady=2)
        return b

    # ---------------- 日志 ----------------
    def _log_line(self, ts, level, raw, tail=True):
        u"""把一行写进 Text 控件。raw 是**原文**，脱敏在写入这一瞬间做。

        为什么不在采集时脱敏：脱敏不可逆。开了隐私写进去的是 **，
        关掉之后原文就找不回来了，日志等于被销毁。所以缓冲区永远存原文，
        只在"画到屏幕上"这一步过 privacy_filter。
        """
        msg = A.privacy_filter(raw)
        try:
            self.txt.configure(state="normal")
            self.txt.insert("end", ts + " ", "TIME")
            self.txt.insert("end", "[%s] " % level, level)
            self.txt.insert("end", msg + "\n", level)
            if tail:
                self.txt.see("end")
            self.txt.configure(state="disabled")
        except Exception:
            pass

    def _log(self, level, msg):
        ts = time.strftime("%H:%M:%S")
        raw = u"%s" % msg
        try:
            lv = str(level).upper()
            lv = {"ERROR": "ERR", "WARNING": "WARN"}.get(lv, lv)
            if lv in self._log_counts:
                self._log_counts[lv] += 1
        except Exception:
            pass
        try:
            buf = self._log_buf
            buf.append((ts, level, raw))
            if len(buf) > 2000:                 # 只留最近 2000 行，别把内存吃穿
                del buf[:len(buf) - 2000]
        except Exception:
            pass
        self._log_line(ts, level, raw)

    def _paint_log_stats(self):
        u"""新主题状态栏的报错/告警计数。旧主题保持原样，不新增控件。"""
        lb = getattr(self, "lb_errstat", None)
        if lb is None:
            return
        try:
            c = self._log_counts
            err, warn = int(c.get("ERR", 0)), int(c.get("WARN", 0))
            color = RED if err else (AMBER if warn else DIM)
            lb.configure(text=u"WARN %d · ERR %d" % (warn, err), fg=color)
        except Exception:
            pass

    def _log_render(self):
        u"""整屏重放。隐私开关一变就必须调一次。

        已经贴在屏幕上的明文，不会因为"以后都过滤"而自己变成星号。
        用户勾了开关却看见满屏学号和 IP，只会得出"这开关是假的"这个结论 ——
        他报的"只用一次就没隐私了"，一半是这个原因。
        """
        buf = list(getattr(self, "_log_buf", []))
        try:
            self.txt.configure(state="normal")
            self.txt.delete("1.0", "end")
            self.txt.configure(state="disabled")
        except Exception:
            return
        for ts, level, raw in buf:
            self._log_line(ts, level, raw, tail=False)
        try:
            self.txt.see("end")
        except Exception:
            pass

    def log(self, msg, level="INFO"):
        self.root.after(0, lambda: self._log(level, msg))

    def _state(self, text, color):
        try:
            self.lb_state.configure(text=u"● " + A.T(text), fg=color)
        except Exception:
            pass
    # ============ v9.19：实时流量监控（三层节拍，属地成功后启动）============
    def _traffic_fallback(self):
        u"""属地查询的兜底：15 秒还没回来也把流量模块拉起来。

        为什么需要它：_start_traffic 挂在 _geo_done 里，而 ip_geo 万一
        三个接口全挂 + DNS 卡住，_geo_done 可能要很久才来。用户不该因为
        "归属地查不到"就永远看不到网速。
        """
        if getattr(self, "_traffic_ready", False):
            return
        self._log("WARN", u"归属地还没回来，先按当前网络环境启动流量计量")
        self._start_traffic()

    def _start_traffic(self):
        u"""起流量采样线程。**幂等** —— 属地回调和 15 秒兜底都会调它。

        线程模型（严格照规格）：
          采样线程：每 1 秒 sample() 一次，写 _last_snap
          主线程  ：每 1 秒 after() 读 _last_snap 刷 UI
          5 秒 / 30 秒的累计与落盘在 sample() 内部按节拍自己判断，
          和 UI 刷新解耦 —— UI 快不代表落盘快。
        """
        if getattr(self, "_traffic_ready", False):
            return
        self._traffic_ready = True
        try:
            if (self.cfg.get("traffic") or {}).get("show", "1") != "1":
                self._log("INFO", u"流量显示已在 config.ini 里关掉（[traffic] show=0）")
                return
        except Exception:
            pass
        try:
            iv = TR.clamp_interval((self.cfg.get("traffic") or {}).get("interval", 1))
            path = os.path.join(A.BASE_DIR, "traffic.json")
            self._meter = TR.TrafficMeter(path, ui_interval=iv)
        except Exception as e:
            self._log("WARN", u"流量模块没起来：%s" % e)
            return
        if not self._meter.available:
            self._log("WARN", u"没装 psutil，实时上下行不可用 —— 双击 启动.cmd 会自动装")
        else:
            self._log("INFO", u"流量计量已挂载：1s 刷新 / 5s 累计 / 30s 落盘"
                             u"（点状态栏圆点看扇形统计）")
        self._last_snap = self._meter.snapshot()
        self._traffic_stop = threading.Event()
        th = threading.Thread(target=self._traffic_loop, daemon=True)
        th.start()
        self._traffic_paint()          # 首帧立刻画，别等 1 秒

    def _traffic_loop(self):
        u"""后台采样线程。固定 1 秒一拍，绝不跟 UI 的刷新率绑在一起。"""
        m = self._meter
        if not m:
            return
        st = self._traffic_stop
        while st and not st.is_set():
            try:
                self._last_snap = m.sample()
            except Exception:
                pass
            st.wait(TR.UI_TICK)

    def _stop_traffic(self):
        st = getattr(self, "_traffic_stop", None)
        if st:
            try:
                st.set()
            except Exception:
                pass
        if getattr(self, "_meter", None):
            try:
                self._meter.flush()        # 结算未落盘的余量，别让最后 5 秒蒸发
            except Exception:
                pass

    def _traffic_paint(self):
        u"""主线程：把最近一次快照画到状态栏。固定 1 秒一刷。"""
        try:
            s = getattr(self, "_last_snap", None) or (
                self._meter.snapshot() if self._meter else None)
            if s:
                self._today_up = s.get("today_up", 0)
                self._today_down = s.get("today_down", 0)
                if s.get("ok"):
                    self.lb_up.configure(text=u"\u2191 " + TR.rate(s.get("rate_up", 0)))
                    self.lb_dn.configure(text=u"\u2193 " + TR.rate(s.get("rate_down", 0)))
                else:
                    self.lb_up.configure(text=u"\u2191 --")
                    self.lb_dn.configure(text=u"\u2193 --")
                self._paint_dot()
        except Exception:
            pass
        try:
            self.root.after(int(TR.UI_TICK * 1000), self._traffic_paint)
        except Exception:
            pass

    def _paint_dot(self):
        u"""26x26 实心圆：绿底 = 下行，红色扇形 = 上行占比。

        为什么要实心不要环：用户要的是"一个实心圆形控件代表当前网络状态"。
        环在高 DPI 缩放 + 26px 画布上只剩两三个像素，远看就是个点，认不出是圆。
        实心饼还有个好处：没数据时是一个灰圆，一眼能看出"控件活着，只是没数字"，
        而不是"这里什么都没有"。
        """
        c = getattr(self, "cv_flow", None)
        if not c:
            return
        try:
            c.delete("all")
        except Exception:
            return
        up, dn = int(self._today_up), int(self._today_down)
        tot = up + dn
        try:
            if ACTIVE_THEME == "event_horizon":
                # 黑洞粒子主题：状态栏小仪表改为「事件视界环」——外圈上下行弧 + 发光奇点
                c.create_oval(2, 2, 24, 24, outline=TRACK_COLOR, width=3)
                if tot <= 0:
                    c.create_oval(10, 10, 16, 16, fill="#020617", outline=GLOW_COLOR, width=1)
                    return
                frac = float(up) / tot
                if frac >= 0.999:
                    c.create_oval(3, 3, 23, 23, outline=UP_COLOR, width=3)
                elif frac <= 0.001:
                    c.create_oval(3, 3, 23, 23, outline=DOWN_COLOR, width=3)
                else:
                    c.create_arc(3, 3, 23, 23, start=90, extent=-359.9 * frac,
                                 style="arc", outline=UP_COLOR, width=3)
                    c.create_arc(3, 3, 23, 23, start=90 - 360.0 * frac,
                                 extent=-359.9 * (1.0 - frac),
                                 style="arc", outline=DOWN_COLOR, width=3)
                c.create_oval(9, 9, 17, 17, fill="#020617", outline=GLOW_COLOR, width=1)
                return
            if tot <= 0:
                c.create_oval(2, 2, 24, 24, fill=TRACK_COLOR, outline=TRACK_OUTLINE)
                return
            # 原黑护眼：整圆先铺下行色，再叠上行扇形
            c.create_oval(2, 2, 24, 24, fill=DOWN_COLOR, outline="")
            frac = float(up) / tot
            # 上行用红色扇形盖上去。整圆时 extent 取 -359.9 会退化成不画，
            # 所以 >=99.9% 单独走整圆分支。
            if frac >= 0.999:
                c.create_oval(2, 2, 24, 24, fill=UP_COLOR, outline="")
            elif frac > 0.001:
                c.create_arc(2, 2, 24, 24, start=90, extent=-359.9 * frac,
                             style="pieslice", fill=UP_COLOR, outline=UP_COLOR)
        except Exception:
            pass

    # ---------------- 悬浮提示 ----------------
    def _tip_show(self, text):
        self._tip_hide()
        try:
            t = self.tk.Toplevel(self.root)
            t.overrideredirect(True)
            try:
                t.attributes("-topmost", True)
            except Exception:
                pass
            tk = self.tk
            tk.Label(t, text=text, bg=TIP_BG, fg=FG, justify="left",
                     highlightthickness=(1 if ACTIVE_THEME == "event_horizon" else 0),
                     highlightbackground=(GLOW_COLOR if ACTIVE_THEME == "event_horizon" else TIP_BG),
                     font=("Microsoft YaHei", 9), padx=9, pady=6,
                     bd=0).pack()
            x = self.root.winfo_pointerx() + 14
            y = self.root.winfo_pointery() + 18
            t.geometry("+%d+%d" % (x, y))
            self._tip = t
        except Exception:
            self._tip = None

    def _tip_hide(self):
        t = getattr(self, "_tip", None)
        if t:
            try:
                t.destroy()
            except Exception:
                pass
        self._tip = None

    # ---------------- 统计窗 ----------------
    @staticmethod
    def _heat(ratio):
        u"""用量 -> 色阶。原黑护眼：深灰→品牌绿；新主题：深空蓝→电弧青。"""
        try:
            r = max(0.0, min(1.0, float(ratio)))
        except Exception:
            r = 0.0
        def _rgb(h):
            h = h.lstrip("#")
            return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
        a = _rgb(HEAT_LOW)
        b = _rgb(HEAT_HIGH)
        c = [int(a[i] + (b[i] - a[i]) * r) for i in range(3)]
        return "#%02x%02x%02x" % (c[0], c[1], c[2])

    def _open_traffic_win(self):
        u"""点实心圆弹出的统计窗：上扇形饼图 + 下月历格子。

        版式照用户给的运动统计截图：上面一个圆形占比图，下面一格一格的
        月历，颜色深浅代表当天用量。差别是这里只有上行/下行两种颜色，
        所以饼图两段就够，配一行图例即说明上下行各占多少。
        """
        self._tip_hide()
        if not getattr(self, "_meter", None):
            self._log("WARN", u"流量模块没起来（缺 psutil？双击 启动.cmd）")
            return
        if getattr(self, "_twin", None):
            try:
                if self._twin.winfo_exists():
                    self._twin.lift()
                    self._twin.focus_force()
                    self._draw_traffic_win()
                    return
            except Exception:
                pass
        tk = self.tk
        try:
            w = tk.Toplevel(self.root)
        except Exception:
            return
        self._twin = w
        self._twin_scope = "today"
        self._tw_aurora = (ACTIVE_THEME == "aurora_obsidian")
        self._tw_new = ACTIVE_THEME in ("event_horizon", "aurora_obsidian")
        try:
            w.title(A.T(u"流量统计") + (u" · 事件视界" if ACTIVE_THEME == "event_horizon"
                                        else (u" · 极光概览" if self._tw_aurora else u"")))
            w.configure(bg=CHART_BG)
            w.geometry("480x770" if self._tw_new else "440x700")
            w.resizable(False, False)
        except Exception:
            pass
        try:
            A.apply_icon(w, tk)
        except Exception:
            pass

        head = tk.Frame(w, bg=CHART_BG)
        head.pack(fill="x", padx=18, pady=(14, 4))
        tk.Label(head, text=A.T(u"流量统计") + (u"  ◆  EVENT HORIZON" if ACTIVE_THEME == "event_horizon"
                                               else (u"  ◆  AURORA OVERVIEW" if self._tw_aurora else u"")),
                 bg=CHART_BG, fg=CHART_TEXT,
                 font=("Microsoft YaHei", 14, "bold")).pack(side="left")
        self.lb_tw = tk.Label(head, text=u"", bg=CHART_BG, fg=(GLOW_COLOR if self._tw_new else DIM),
                              font=("Consolas", 9))
        self.lb_tw.pack(side="right")

        seg = tk.Frame(w, bg=CHART_BG)
        seg.pack(fill="x", padx=18, pady=(0, 6))
        for txt, sc in ((u"今日", "today"), (u"本月", "month")):
            b = tk.Label(seg, text=A.T(txt), bg=CHART_CTRL, fg=FG, padx=14, pady=4,
                         font=("Microsoft YaHei", 9, "bold" if self._tw_new else "normal"),
                         cursor="hand2")
            b.pack(side="left", padx=(0, 8))
            b.bind("<Button-1>", lambda e, s=sc: self._tw_scope(s))
            setattr(self, "_tw_btn_" + sc, b)

        ring_w, ring_h = ((444, 266) if self._tw_new else (404, 232))
        self.cv_ring = tk.Canvas(w, width=ring_w, height=ring_h, bg=CHART_BG,
                                 highlightthickness=0, bd=0)
        self.cv_ring.pack(padx=18)
        self.cv_cal = tk.Canvas(w, width=ring_w, height=248, bg=CHART_BG,
                                highlightthickness=0, bd=0)
        self.cv_cal.pack(padx=18, pady=(4, 0))

        leg = tk.Frame(w, bg=CHART_BG)
        leg.pack(fill="x", padx=22, pady=(8, 10))
        tk.Label(leg, text=u"\u25cf 下行", bg=CHART_BG, fg=DOWN_COLOR,
                 font=("Microsoft YaHei", 9)).pack(side="left")
        tk.Label(leg, text=u"\u25cf 上行", bg=CHART_BG, fg=UP_COLOR,
                 font=("Microsoft YaHei", 9)).pack(side="left", padx=(14, 0))
        tk.Label(leg, text=A.T(u"颜色越亮 = 当天用得越多"), bg=CHART_BG, fg=DIM,
                 font=("Microsoft YaHei", 8)).pack(side="right")
        try:
            w.protocol("WM_DELETE_WINDOW", self._close_traffic_win)
        except Exception:
            pass
        self._draw_traffic_win()

    def _tw_scope(self, scope):
        self._twin_scope = scope
        for sc in ("today", "month"):
            b = getattr(self, "_tw_btn_" + sc, None)
            if not b:
                continue
            try:
                b.configure(bg=(CHART_SELECTED if sc == scope else CHART_CTRL),
                            fg=("#ffffff" if sc == scope else FG))
            except Exception:
                pass
        self._draw_traffic_win()

    def _close_traffic_win(self):
        try:
            if self._twin:
                self._twin.destroy()
        except Exception:
            pass
        self._twin = None

    def _draw_traffic_win(self):
        m = getattr(self, "_meter", None)
        if not m:
            return
        tk = self.tk
        scope = getattr(self, "_twin_scope", "today")
        try:
            if scope == "today":
                up = self._today_up
                dn = self._today_down
                cap = A.T(u"今日 %s") % time.strftime("%m-%d")
            else:
                up, dn = m.month_total()
                cap = A.T(u"本月 %s") % time.strftime("%Y-%m")
        except Exception:
            up = dn = 0
            cap = u""
        try:
            self.lb_tw.configure(text=cap)
        except Exception:
            pass

        # ---- 上下行统计图 ----
        # 原黑护眼：保留 v9.19 的实心扇形饼图（只是颜色改为语义色 UP/DOWN）。
        # 液态玻璃·黑洞粒子：改为「事件视界轨道环」+ 右侧数据面板 + 实时速率。
        c = getattr(self, "cv_ring", None)
        if c:
            try:
                c.delete("all")
                tot = int(up or 0) + int(dn or 0)
                if getattr(self, "_tw_aurora", False):
                    # ---------- 极光 · 曜石：GitHub 风横向数据卡片（无圆形饼图） ----------
                    tx = 18
                    c.create_text(tx, 24, text=u"总流量  /  TOTAL", fill=DIM, anchor="w",
                                  font=("Consolas", 8, "bold"))
                    c.create_text(tx, 54, text=TR.fmt(tot) if tot > 0 else "--",
                                  fill=CHART_TEXT, anchor="w",
                                  font=("Microsoft YaHei", 20, "bold"))
                    if tot > 0:
                        upf = float(up) / tot
                        dnf = 1.0 - upf
                        upp = int(round(upf * 100)); dnp = 100 - upp
                        # 两张并排数据卡
                        c.create_rectangle(16, 82, 218, 158, fill=BG2, outline=BORDER_COLOR)
                        c.create_rectangle(226, 82, 428, 158, fill=BG2, outline=BORDER_COLOR)
                        c.create_line(16, 82, 16, 158, fill=UP_COLOR, width=3)
                        c.create_line(226, 82, 226, 158, fill=DOWN_COLOR, width=3)
                        c.create_text(30, 99, text=u"↑ 上行", fill=UP_COLOR, anchor="w",
                                      font=("Microsoft YaHei", 9, "bold"))
                        c.create_text(30, 126, text=TR.fmt(up), fill=CHART_TEXT, anchor="w",
                                      font=("Microsoft YaHei", 13, "bold"))
                        c.create_text(207, 126, text="%d%%" % upp, fill=UP_COLOR, anchor="e",
                                      font=("Consolas", 10, "bold"))
                        c.create_text(240, 99, text=u"↓ 下行", fill=DOWN_COLOR, anchor="w",
                                      font=("Microsoft YaHei", 9, "bold"))
                        c.create_text(240, 126, text=TR.fmt(dn), fill=CHART_TEXT, anchor="w",
                                      font=("Microsoft YaHei", 13, "bold"))
                        c.create_text(417, 126, text="%d%%" % dnp, fill=DOWN_COLOR, anchor="e",
                                      font=("Consolas", 10, "bold"))
                        # 横向堆叠比例条
                        c.create_text(18, 176, text=u"上下行占比", fill=DIM, anchor="w",
                                      font=("Microsoft YaHei", 8))
                        bx1, bx2, by = 18, 428, 190
                        c.create_rectangle(bx1, by, bx2, by + 10, fill=TRACK_COLOR, outline="")
                        wpx = bx2 - bx1
                        if upf > 0.001:
                            c.create_rectangle(bx1, by, bx1 + max(2, wpx * upf), by + 10,
                                               fill=UP_COLOR, outline="")
                        if dnf > 0.001:
                            c.create_rectangle(bx1 + wpx * upf, by, bx2, by + 10,
                                               fill=DOWN_COLOR, outline="")
                        c.create_text(18, 220, text=u"● 上行 %d%%" % upp, fill=UP_COLOR, anchor="w",
                                      font=("Consolas", 8))
                        c.create_text(428, 220, text=u"下行 %d%% ●" % dnp, fill=DOWN_COLOR, anchor="e",
                                      font=("Consolas", 8))
                        try:
                            sn = m.snapshot()
                            if sn.get("ok"):
                                c.create_text(223, 244,
                                              text=u"实时  ↑ %s    ↓ %s"
                                                   % (TR.rate(sn.get("rate_up", 0)),
                                                      TR.rate(sn.get("rate_down", 0))),
                                              fill=GLOW_COLOR, font=("Consolas", 9, "bold"))
                        except Exception:
                            pass
                    else:
                        c.create_rectangle(16, 82, 428, 158, fill=BG2, outline=BORDER_COLOR)
                        c.create_text(222, 112, text=A.T(u"暂无数据"), fill=DIM,
                                      font=("Microsoft YaHei", 12, "bold"))
                        c.create_text(222, 136, text=A.T(u"有流量后这里会显示横向占比条"), fill=DIM,
                                      font=("Microsoft YaHei", 8))
                elif getattr(self, "_tw_new", False):
                    # ---------- 液态玻璃 · 黑洞粒子：事件视界轨道环 ----------
                    import math
                    cx, cy, rad = 130, 133, 88
                    # 外围轨道星尘（静态伪随机分布，不引入额外依赖）
                    for i in range(26):
                        ang = i * 2.399963 + 0.35
                        rr = rad + 20 + (i % 4) * 6
                        x = cx + rr * math.cos(ang)
                        y = cy + rr * math.sin(ang) * 0.72
                        col = (ACCENT2_COLOR if i % 5 == 0 else
                               (GLOW_COLOR if i % 2 else ACCENT_COLOR))
                        sz = 1.0 + (i % 3) * 0.45
                        c.create_oval(x - sz, y - sz, x + sz, y + sz, fill=col, outline="")
                    # 外圈细线 + 主环轨道底色
                    c.create_oval(cx - rad - 15, cy - rad - 15, cx + rad + 15, cy + rad + 15,
                                  outline=BORDER_COLOR, width=1)
                    c.create_oval(cx - rad, cy - rad, cx + rad, cy + rad,
                                  outline=TRACK_COLOR, width=11)
                    if tot > 0:
                        upf = float(up) / tot
                        dnf = 1.0 - upf
                        upp = int(round(upf * 100))
                        dnp = 100 - upp
                        if upf >= 0.999:
                            c.create_oval(cx - rad, cy - rad, cx + rad, cy + rad,
                                          outline=UP_COLOR, width=11)
                        elif upf <= 0.001:
                            c.create_oval(cx - rad, cy - rad, cx + rad, cy + rad,
                                          outline=DOWN_COLOR, width=11)
                        else:
                            c.create_arc(cx - rad, cy - rad, cx + rad, cy + rad,
                                         start=90, extent=-359.9 * upf, style="arc",
                                         outline=UP_COLOR, width=11)
                            c.create_arc(cx - rad, cy - rad, cx + rad, cy + rad,
                                         start=90 - 360.0 * upf, extent=-359.9 * dnf,
                                         style="arc", outline=DOWN_COLOR, width=11)
                        # 高光细弧：让环有液态玻璃的折射感
                        c.create_oval(cx - rad + 3, cy - rad + 3, cx + rad - 3, cy + rad - 3,
                                      outline="#ffffff", width=1, stipple="gray50")
                    # 中心奇点：多层光子环 + 纯黑事件视界
                    c.create_oval(cx - 49, cy - 49, cx + 49, cy + 49,
                                  outline=ACCENT_COLOR, width=1)
                    c.create_oval(cx - 42, cy - 42, cx + 42, cy + 42,
                                  outline=GLOW_COLOR, width=1)
                    c.create_oval(cx - 35, cy - 35, cx + 35, cy + 35,
                                  fill="#010208", outline=ACCENT2_COLOR, width=2)
                    if tot > 0:
                        c.create_text(cx, cy - 8, text="TOTAL", fill=DIM,
                                      font=("Consolas", 7), tags="center_total")
                        c.create_text(cx, cy + 9, text=TR.fmt(tot), fill=CHART_TEXT,
                                      font=("Consolas", 11, "bold"), tags="center_total")
                    else:
                        c.create_text(cx, cy, text="--", fill=GLOW_COLOR,
                                      font=("Consolas", 16, "bold"), tags="center_total")
                    # 右侧玻璃数据面板
                    tx = 268
                    c.create_text(tx, 30, text=u"总流量 / TOTAL", fill=DIM, anchor="w",
                                  font=("Microsoft YaHei", 8, "bold"))
                    c.create_text(tx, 60, text=TR.fmt(tot) if tot > 0 else "--",
                                  fill=CHART_TEXT, anchor="w",
                                  font=("Microsoft YaHei", 19, "bold"))
                    if tot > 0:
                        c.create_text(tx, 100, text=u"↑ 上行 / UPLOAD", fill=UP_COLOR, anchor="w",
                                      font=("Consolas", 9, "bold"))
                        c.create_text(tx, 123, text=u"%s   %d%%" % (TR.fmt(up), upp),
                                      fill=UP_COLOR, anchor="w", font=("Consolas", 11, "bold"))
                        c.create_line(tx, 141, tx + 160, 141, fill=TRACK_COLOR, width=5)
                        if upf > 0.001:
                            c.create_line(tx, 141, tx + max(2, 160 * upf), 141,
                                          fill=UP_COLOR, width=5)
                        c.create_text(tx, 170, text=u"↓ 下行 / DOWNLOAD", fill=DOWN_COLOR,
                                      anchor="w", font=("Consolas", 9, "bold"))
                        c.create_text(tx, 193, text=u"%s   %d%%" % (TR.fmt(dn), dnp),
                                      fill=DOWN_COLOR, anchor="w", font=("Consolas", 11, "bold"))
                        c.create_line(tx, 211, tx + 160, 211, fill=TRACK_COLOR, width=5)
                        if dnf > 0.001:
                            c.create_line(tx, 211, tx + max(2, 160 * dnf), 211,
                                          fill=DOWN_COLOR, width=5)
                        try:
                            sn = m.snapshot()
                            if sn.get("ok"):
                                c.create_text(tx, 240,
                                              text=u"此刻  ↑ %s   ↓ %s"
                                                   % (TR.rate(sn.get("rate_up", 0)),
                                                      TR.rate(sn.get("rate_down", 0))),
                                              fill=GLOW_COLOR, anchor="w",
                                              font=("Consolas", 8))
                        except Exception:
                            pass
                    else:
                        why = A.T(u"有流量后这里会点亮事件视界")
                        try:
                            sn = m.snapshot()
                            if not sn.get("has_psutil"):
                                why = A.T(u"缺 psutil，装完重开")
                            elif sn.get("err"):
                                why = sn.get("err")
                        except Exception:
                            pass
                        c.create_text(tx, 112, text=A.T(u"暂无数据"), fill=DIM,
                                      anchor="w", font=("Microsoft YaHei", 12, "bold"))
                        c.create_text(tx, 140, text=why, fill=DIM,
                                      anchor="nw", font=("Microsoft YaHei", 8), width=170)
                else:
                    # ---------- 原黑护眼：经典实心扇形饼图（保留旧版观感） ----------
                    cx, cy, rad = 112, 112, 86
                    box = (cx - rad, cy - rad, cx + rad, cy + rad)
                    c.create_oval(cx - rad - 2, cy - rad - 2,
                                  cx + rad + 2, cy + rad + 2,
                                  outline=BORDER_COLOR, width=1)
                    tx = 220
                    if tot > 0:
                        upf = float(up) / tot
                        upp = int(round(upf * 100))
                        dnp = 100 - upp
                        c.create_oval(*box, fill=DOWN_COLOR, outline="")
                        if upf >= 0.999:
                            c.create_oval(*box, fill=UP_COLOR, outline="")
                        elif upf > 0.001:
                            c.create_arc(*box, start=90, extent=-359.9 * upf,
                                         style="pieslice", fill=UP_COLOR, outline=UP_COLOR)
                            import math
                            th = math.radians(90 - 360.0 * upf)
                            c.create_line(cx, cy,
                                          cx + rad * math.cos(th),
                                          cy - rad * math.sin(th),
                                          fill=CHART_BG, width=2)
                        c.create_text(tx, 54, text=A.T(u"合计"), fill=DIM, anchor="w",
                                      font=("Microsoft YaHei", 9))
                        c.create_text(tx, 82, text=TR.fmt(tot), fill=FG, anchor="w",
                                      font=("Microsoft YaHei", 18, "bold"))
                        c.create_text(tx, 124, anchor="w", fill=UP_COLOR,
                                      font=("Consolas", 9),
                                      text=u"\u2191 %s   %d%%" % (TR.fmt(up), upp))
                        c.create_text(tx, 150, anchor="w", fill=DOWN_COLOR,
                                      font=("Consolas", 9),
                                      text=u"\u2193 %s   %d%%" % (TR.fmt(dn), dnp))
                    else:
                        c.create_oval(*box, fill=HEAT_LOW, outline=TRACK_OUTLINE)
                        why = A.T(u"有流量后这里会出扇形")
                        try:
                            sn = m.snapshot()
                            if not sn.get("has_psutil"):
                                why = A.T(u"缺 psutil，装完重开")
                            elif sn.get("err"):
                                why = sn.get("err")
                            else:
                                why = A.T(u"还没采到 —— 有流量后这里会出扇形")
                        except Exception:
                            pass
                        c.create_text(tx, 72, text=A.T(u"暂无数据"), fill=DIM,
                                      anchor="w", font=("Microsoft YaHei", 12, "bold"))
                        c.create_text(tx, 98, text=why, fill=DIM,
                                      anchor="nw", font=("Microsoft YaHei", 8),
                                      width=168)
            except Exception:
                pass

        # ---- 月历格子 ----
        c2 = getattr(self, "cv_cal", None)
        if not c2:
            return
        try:
            c2.delete("all")
            days = m.monthly()
            mx = 0
            for _d, u, d in days:
                mx = max(mx, (u or 0) + (d or 0))
            import calendar
            now = time.localtime()
            wd0 = calendar.monthrange(now.tm_year, now.tm_mon)[0]   # 0=周一
            cw, ch, gap, y0 = 48, 30, 6, 26
            x0 = 36 if getattr(self, "_tw_new", False) else 14
            for i, lab in enumerate(u"一二三四五六日"):
                c2.create_text(x0 + i * (cw + gap) + cw / 2, 12, text=lab,
                               fill=DIM, font=("Microsoft YaHei", 8))
            for idx, (d, u, dn) in enumerate(days):
                cell = wd0 + idx
                r, cc = divmod(cell, 7)
                x = x0 + cc * (cw + gap)
                y = y0 + r * (ch + gap)
                tot = (u or 0) + (dn or 0)
                ratio = (float(tot) / mx) if mx else 0.0
                c2.create_rectangle(x, y, x + cw, y + ch,
                                    fill=self._heat(ratio), outline="")
                dark = ratio > 0.55
                c2.create_text(x + cw / 2, y + ch / 2 - 2, text=str(d),
                               fill=(CHART_BG if dark else FG),
                               font=("Consolas", 8))
                if tot:
                    c2.create_text(x + cw / 2, y + ch - 7,
                                   text=TR.fmt(tot),
                                   fill=(CHART_BG if dark else DIM),
                                   font=("Consolas", 6))
        except Exception:
            pass

    # ---------------- v9.20：石斧自助管理查询（只读） ----------------
    def _self_log(self, s):
        try:
            self.txt_self.insert("end", s + "\n")
            self.txt_self.see("end")
        except Exception:
            pass

    def on_self_query(self):
        u"""弹「自助查询」窗口：判型 → 登录 → 在线设备 → 探测用量端点。

        为什么单独开一窗而不是塞进日志区：这三步的输出是要**对照表格**看的
        （判型是什么、撞没撞到端点、结论落到哪一条），混在滚动的运行日志里
        根本对不上号。
        """
        tk = self.tk
        try:
            if getattr(self, "_selfw", None) and self._selfw.winfo_exists():
                self._selfw.deiconify()
                self._selfw.lift()
                self._selfw.focus_force()
                try:
                    self._selfw.attributes("-topmost", True)
                    self._selfw.after(250, lambda: self._selfw.attributes("-topmost", False))
                except Exception:
                    pass
                return
        except Exception:
            pass
        w = tk.Toplevel(self.root)
        self._selfw = w
        try:
            w.lift()
            w.focus_force()
            w.attributes("-topmost", True)
            w.after(250, lambda: w.attributes("-topmost", False))
        except Exception:
            pass
        try:
            w.title(A.T(u"自助查询（只读）"))
            w.configure(bg=BG)
            w.geometry("880x720")
            w.minsize(800, 620)
        except Exception:
            pass
        try:
            A.apply_icon(w, tk)
        except Exception:
            pass

        # ---- v9.28 新界面：标题区 / 地址卡片 / 结果卡片 ----
        tk.Frame(w, bg=ACCENT_COLOR, height=3).pack(fill="x")
        hero = tk.Frame(w, bg=BG)
        hero.pack(fill="x", padx=18, pady=(12, 4))
        tk.Label(hero, text=u"自助查询助手", bg=BG, fg=FG,
                 font=("Microsoft YaHei", 18, "bold")).pack(side="left")
        tk.Label(hero, text=u"  石斧校园网自助页 · 只读数据套壳到匿名者", bg=BG, fg=GLOW_COLOR,
                 font=("Microsoft YaHei", 9)).pack(side="left", pady=(7, 0))
        tk.Button(hero, text=u"匿名别名…", command=self._edit_privacy_alias, bg=BG2, fg=GLOW_COLOR,
                  bd=0, relief="flat", font=("Microsoft YaHei", 8), padx=10, pady=3,
                  cursor="hand2").pack(side="right", padx=(0, 10), pady=(4, 0))
        tk.Label(hero, text=u"READ ONLY  ·  BOSS / ZAX SELF-SERVICE", bg=BG, fg=DIM,
                 font=("Consolas", 8)).pack(side="right", pady=(8, 0))

        card1 = tk.Frame(w, bg=BG2, highlightthickness=1, highlightbackground=BORDER_COLOR)
        card1.pack(fill="x", padx=18, pady=(6, 4))
        hd = tk.Frame(card1, bg=BG2)
        hd.pack(fill="x", padx=4, pady=(8, 2))
        tk.Label(hd, text=A.T(u"自助页地址"), bg=BG2, fg=GLOW_COLOR,
                 font=("Microsoft YaHei", 9, "bold")).pack(side="left", padx=(10, 6))
        # v9.31：开窗必须瞬时完成，不在 UI 线程做任何网络探活。
        # 先无网显示上次会话/真实门户 hint；地址验活与自动纠正在后台线程完成再回填。
        self._self_found_url = u""
        hint_self = A.self_url_hint(self.cfg) or A.self_url(self.cfg)
        self._self_hint_url = hint_self
        self.var_selfurl = tk.StringVar(value=hint_self)
        tk.Entry(hd, textvariable=self.var_selfurl, width=34, bg=LOG_BG, fg=FG,
                 bd=0, insertbackground=FG).pack(side="left", ipady=3)
        self.btn_selfq = tk.Button(
            hd, text=A.T(u"开始查询"), command=self._do_self_query,
            bg=BLUE, fg="#0f1514", bd=0, relief="flat",
            font=("Microsoft YaHei", 9, "bold"), padx=14, pady=4,
            cursor="hand2")
        self.btn_selfq.pack(side="right", padx=10)

        # ---- v9.21 第二排：认证地址（跟自助地址不是同一个东西） ----
        # 用户实测：认证是 1.1.1.1 裸地址不带端口；自助管理在域名根下。
        # 把 /webauth.do 当自助页填会回「未知网关，请检查接入设备是否配置正确」，
        # 所以这两个地址必须分开填、分开用。
        hd2 = tk.Frame(card1, bg=BG2)
        hd2.pack(fill="x", padx=4, pady=(0, 8))
        tk.Label(hd2, text=A.T(u"认证地址"), bg=BG2, fg=DIM,
                 font=("Microsoft YaHei", 9)).pack(side="left", padx=(10, 6))
        self.var_authip = tk.StringVar(
            value=(self.cfg.get("advanced") or {}).get("auth_ip") or u"")
        tk.Entry(hd2, textvariable=self.var_authip, width=22, bg=LOG_BG, fg=FG,
                 bd=0, insertbackground=FG).pack(side="left", ipady=3)
        tk.Button(hd2, text=A.T(u"打开认证页"), command=self._open_auth_portal,
                  bg=BG, fg=BLUE, bd=0, relief="flat",
                  font=("Microsoft YaHei", 9), padx=8, pady=3,
                  cursor="hand2").pack(side="left", padx=(8, 0))
        tk.Button(hd2, text=A.T(u"清掉已存会话"), command=self._drop_self_session,
                  bg=BG, fg=DIM, bd=0, relief="flat",
                  font=("Microsoft YaHei", 9), padx=8, pady=3,
                  cursor="hand2").pack(side="right", padx=10)

        tk.Label(w, text=A.T(u"自助地址填域名根或 IP 本身；带 /webauth.do、"
                             u"/self/index.html 会被自动截掉，"
                             u"若仍报「未知网关」说明填成了认证入口"),
                 bg=BG, fg=DIM, anchor="w", justify="left",
                 font=("Microsoft YaHei", 8)).pack(fill="x", padx=24)

        self.lb_selfv = tk.Label(w, text=A.T(u"未查询"), bg=BG, fg=DIM, anchor="w",
                                 justify="left", font=("Microsoft YaHei", 10, "bold"))
        self.lb_selfv.pack(fill="x", padx=22, pady=(6, 2))
        self.lb_selfdo = tk.Label(w, text=u"", bg=BG, fg=FG, anchor="w",
                                  justify="left", wraplength=670,
                                  font=("Microsoft YaHei", 9))
        self.lb_selfdo.pack(fill="x", padx=22, pady=(0, 8))

        body = tk.Frame(w, bg=BG)
        body.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.txt_self = tk.Text(body, bg=LOG_BG, fg=FG, bd=0,
                                font=("Consolas", 9), wrap="word",
                                insertbackground=FG)
        sb = tk.Scrollbar(body, command=self.txt_self.yview)
        self.txt_self.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.txt_self.pack(side="left", fill="both", expand=True)

        self._self_log(u"点「开始查询」：判型 → 人工验证码登录 → 在线设备 → 流量/时长 → 上网清单。")
        cur_base = self.var_selfurl.get() or u"(空)"
        src_now = u"即时缓存地址，正在后台验活…"
        self._self_log(u"当前自助基址：%s  [%s]" % (cur_base, src_now))
        self._self_log(u"显示内容：今日/本月/累计流量时长 · 本周期明细 · 在线设备数/IP/MAC · 已绑定 MAC · 上网清单")
        self._self_log(u"全程只读：不会执行强制下线、清 MAC、改密等写操作；账号与 Portal 认证同一套。")
        if A.readonly(self.cfg):
            self._self_log(u"（当前是只读模式，这跟本窗口无关 —— 本窗口本来就不发包）")
        self._self_log(u"会话复用已开启：登录一次后，之后查询只要会话没过期就不需要验证码。")

        # 首次使用问一次认证地址：不问的话用户永远不知道该往哪填，
        # 只能靠"随便试一个然后看报错"，那个报错恰好又是「未知网关」。
        adv = self.cfg.get("advanced") or {}
        if not (adv.get("auth_ip") or u"").strip() and adv.get("auth_ip_asked") != "1":
            try:
                self.root.after(400, self._ask_auth_ip)
            except Exception:
                pass
        # 窗口先显示；地址发现/验活在后台进行，完成后回填。绝不卡 UI。
        try:
            self.root.after(40, lambda w=w: self._self_discover_async(w))
        except Exception:
            pass

    def _self_discover_async(self, win):
        u"""后台发现自助基址，UI 线程只负责回填文本与配置。"""
        def run():
            found = u""
            try:
                found = A.discover_self_url(self.cfg, timeout=2.2)
            except Exception:
                found = u""
            try:
                self.root.after(0, lambda: self._self_discover_done(win, found))
            except Exception:
                pass
        threading.Thread(target=run, name="self-url-discover", daemon=True).start()

    def _self_discover_done(self, win, found):
        try:
            if not win.winfo_exists():
                return
        except Exception:
            return
        if not found:
            try:
                self._self_log(u"后台地址发现未命中可用门户；保留当前输入，可直接点「开始查询」重试验活。")
            except Exception:
                pass
            return
        self._self_found_url = found
        stored = A._norm_base(((self.cfg.get("detect") or {}).get("self_url") or u""))
        try:
            cur = (self.var_selfurl.get() or u"").strip()
            # 用户已手动改成别的地址时不覆盖；否则回填后台验活结果。
            if (not cur) or cur == self._self_hint_url or cur == stored:
                self.var_selfurl.set(found)
        except Exception:
            pass
        if found != stored:
            try:
                self.cfg.setdefault("detect", {})["self_url"] = found
                A.save_cfg(self.cfg)
                A.boot(u"[self] 自助地址自动纠正：%s -> %s" % (stored or u"(空)", found))
            except Exception:
                pass
        try:
            self._self_log(u"后台验活完成：自助基址 %s 可用，已写回配置（开窗无需等待网络）。" % found)
        except Exception:
            pass

    def _do_self_query_legacy(self):
        raw = (self.var_selfurl.get() or u"").strip()
        # v9.21：地址先过归一层。用户从地址栏复制来的东西什么样都有 ——
        # 带 #/Login 的、带 ?wlanacname 的、带中文引号的。
        # 不归一的话拼出来是 .../index.html#/Login/self/tologin.do，必挂。
        base = A._norm_base(raw)
        if raw and base and base != raw:
            self._self_log(u"地址已归一：%s  →  %s" % (raw, base))
            try:
                self.var_selfurl.set(base)
            except Exception:
                pass
        # v9.27：空地址、或地址仍等于配置里那个不可用的旧值时，自动发现并纠正。
        stored_self = A._norm_base(((self.cfg.get("detect") or {}).get("self_url") or u""))
        if (not base) or (base == stored_self and not A.validate_self_base(base, timeout=2.5)):
            auto_base = A.discover_self_url(self.cfg, timeout=3.0)
            if auto_base and auto_base != base:
                self._self_log(u"自助地址不可用，已从真实认证门户/会话自动发现：%s" % auto_base)
                base = auto_base
                try:
                    self.var_selfurl.set(base)
                except Exception:
                    pass
        if u"webauth" in (raw or u"").lower():
            self._self_log(u"注意：/webauth.do 是认证下发入口，不是自助页 —— "
                           u"直接访问会回「未知网关，请检查接入设备是否配置正确」。")
            self._self_log(u"已自动截成根地址 %s；如果它仍然报未知网关，"
                           u"说明自助管理在另一个地址（通常是域名根），改一下再查。" % base)
        acc = self.cfg.get("account") or {}
        user = (acc.get("username") or u"").strip()
        pwd = (acc.get("password") or u"").strip()
        src_txt = u"根配置"
        # v9.27：自助查询必须使用当前选中账号对（多账号 manual/ordered/random 的首选），
        # 不能用根配置里可能已经过期的旧用户名/旧密码。
        try:
            wg, sa = self._load_wifi_runtime()
            store = sa.AccountsStore()
            client = sa.PortalClient(sa.load_config() or {}, username=user, password=pwd)
            client.accounts_store = store
            client.attach_settings(sa.Settings())
            pairs = client._account_candidates()
            if pairs:
                user, pwd = pairs[0]
                src_txt = u"石斧加密账号库（当前策略首选）"
        except Exception:
            pass
        if not base:
            self._self_log(u"先填自助页地址，例如 1.1.1.1 或 portal.xxx.edu.cn（协议可省）")
            return
        if not user or not pwd:
            self._self_log(u"没账号密码 —— 自助登录用的是同一套，先点「改账号/密码」。")
            return
        self._self_log(u"本次自助登录账号：%s（来源：%s）" % (A.mask_text(user), src_txt))
        try:
            self.btn_selfq.configure(state="disabled", text=A.T(u"查询中") + u"…")
        except Exception:
            pass
        try:
            self.lb_selfv.configure(text=A.T(u"查询中…"), fg=AMBER)
            self.lb_selfdo.configure(text=u"")
        except Exception:
            pass
        # 记住地址，下次开窗不用重填（写盘失败不影响本次查询）
        try:
            self.cfg.setdefault("detect", {})["self_url"] = base
            A.save_cfg(self.cfg)
        except Exception:
            pass
        threading.Thread(target=self._self_worker, args=(base, user, pwd),
                         daemon=True).start()

    def _do_self_query(self):
        u"""v9.31：点「开始查询」立即返回；地址验活/账号解密/网络请求全部在后台线程。"""
        raw = (self.var_selfurl.get() or u"").strip()
        if not raw:
            self._self_log(u"先填自助页地址，例如 https://auth.xxx.edu.cn（协议可省）")
            return
        try:
            self.btn_selfq.configure(state="disabled", text=A.T(u"准备中") + u"…")
            self.lb_selfv.configure(text=A.T(u"准备查询…"), fg=AMBER)
            self.lb_selfdo.configure(text=u"")
        except Exception:
            pass
        threading.Thread(target=self._self_prepare_worker, args=(raw,),
                         name="self-query-prep", daemon=True).start()

    def _self_prepare_worker(self, raw):
        def alog(s):
            try:
                self.root.after(0, lambda s=s: self._self_log(s))
            except Exception:
                pass

        def restore(status=u"未开始", color=DIM):
            def _do():
                try:
                    self.btn_selfq.configure(state="normal", text=A.T(u"开始查询"))
                    self.lb_selfv.configure(text=A.T(status), fg=color)
                except Exception:
                    pass
            try:
                self.root.after(0, _do)
            except Exception:
                pass
        try:
            base = A._norm_base(raw)
            if raw and base and base != raw:
                alog(u"地址已归一：%s  →  %s" % (raw, base))
                self.root.after(0, lambda b=base: self.var_selfurl.set(b))
            if u"webauth" in (raw or u"").lower():
                alog(u"注意：/webauth.do 是认证下发入口，不是自助页；已自动截成根地址 %s。" % base)
            if not base:
                alog(u"先填自助页地址，例如 https://auth.xxx.edu.cn（协议可省）")
                restore()
                return
            stored_self = A._norm_base(((self.cfg.get("detect") or {}).get("self_url") or u""))
            if base == stored_self and not A.validate_self_base(base, timeout=2.5):
                auto_base = A.discover_self_url(self.cfg, timeout=3.0)
                if auto_base and auto_base != base:
                    alog(u"自助地址不可用，已从真实认证门户/会话自动发现：%s" % auto_base)
                    base = auto_base
                    self.root.after(0, lambda b=base: self.var_selfurl.set(b))

            acc = self.cfg.get("account") or {}
            user = (acc.get("username") or u"").strip()
            pwd = (acc.get("password") or u"").strip()
            src_txt = u"根配置"
            try:
                wg, sa = self._load_wifi_runtime()
                store = sa.AccountsStore()
                client = sa.PortalClient(sa.load_config() or {}, username=user, password=pwd)
                client.accounts_store = store
                client.attach_settings(sa.Settings())
                pairs = client._account_candidates()
                if pairs:
                    user, pwd = pairs[0]
                    src_txt = u"石斧加密账号库（当前策略首选）"
            except Exception:
                pass
            if not user or not pwd:
                alog(u"没账号密码 —— 自助登录用的是同一套，先点「改账号/密码」。")
                restore()
                return
            alog(u"本次自助登录账号：%s（来源：%s）" % (A.mask_text(user), src_txt))
            try:
                self.root.after(0, lambda: self.btn_selfq.configure(text=A.T(u"查询中") + u"…"))
                self.root.after(0, lambda: self.lb_selfv.configure(text=A.T(u"查询中…"), fg=AMBER))
            except Exception:
                pass
            try:
                self.cfg.setdefault("detect", {})["self_url"] = base
                A.save_cfg(self.cfg)
            except Exception:
                pass
            self._self_worker(base, user, pwd)
        except Exception as e:
            alog(u"查询准备异常：%s" % e)
            restore(u"准备失败", RED)

    def _self_worker(self, base, user, pwd):
        try:
            import AnonymousSelf as SELF
        except Exception as e:
            rep = {"ok": False, "base": base, "err": u"%s" % e,
                   "verdict": (u"", u"自助模块缺失", u"",
                               u"确认 AnonymousSelf.py 和主程序在同一个目录")}
            self.root.after(0, lambda: self._self_done(rep))
            return
        try:
            # 会话文件放在程序目录下，跟 config.ini 同级。
            # 登录成功会被写进去，下次查询直接复用 —— 这一步是"不用再输验证码"
            # 的关键：验证码只在 login.do 出现，而 login.do 只在没有会话时才调用。
            sf = os.path.join(A.BASE_DIR, u"self_session.json")
            rep = SELF.run(base, user, pwd,
                           captcha_cb=self._captcha_cb,
                           save_dir=A.BASE_DIR,
                           session_file=sf,
                           log=lambda s: self.root.after(0, lambda s=s: self._self_log(s)))
        except Exception as e:
            rep = {"ok": False, "base": base, "err": u"%s" % e,
                   "verdict": (u"", u"查询炸了", u"%s" % e,
                               u"把上面的报错贴回来")}
        self.root.after(0, lambda: self._self_done(rep))

    def _privacy_alias(self):
        u"""展示层匿名别名（只影响匿名者窗口里显示的文字，不改真实网卡/系统主机名）。"""
        p = self.cfg.get("privacy") or {}
        mac = (p.get("alias_mac") or u"").strip()
        host = (p.get("alias_hostname") or u"").strip()
        if not mac and not host:
            return {}
        return {"mac": mac, "hostname": host, "replace_all": True}

    def _edit_privacy_alias(self):
        u"""自定义展示用伪 MAC / 匿名主机名；支持一键随机生成。"""
        tk = self.tk
        w = tk.Toplevel(self.root)
        try:
            w.title(u"匿名别名（仅展示层）")
            w.configure(bg=BG)
            w.geometry("560x300")
            w.transient(self.root)
            w.grab_set()
        except Exception:
            return
        tk.Label(w, text=u"匿名别名 · 仅改变匿名者里的显示", bg=BG, fg=FG,
                 font=("Microsoft YaHei", 14, "bold")).pack(anchor="w", padx=20, pady=(16, 4))
        tk.Label(w, text=u"不会修改真实网卡 MAC 或 Windows 主机名；学校网关看到的上行身份不变。"
                           u"用于替换石斧返回的全零 MAC 占位与主机名展示。",
                 bg=BG, fg=DIM, justify="left", wraplength=510,
                 font=("Microsoft YaHei", 8)).pack(anchor="w", padx=20, pady=(0, 10))
        p = self.cfg.setdefault("privacy", {})
        v_mac = tk.StringVar(value=p.get("alias_mac") or u"")
        v_host = tk.StringVar(value=p.get("alias_hostname") or u"")
        for label, var, tip in ((u"伪 MAC 地址", v_mac, u"形如 02:11:22:33:44:55；留空=不替换"),
                                (u"匿名主机名", v_host, u"例如 ANON-DESKTOP；留空=不替换")):
            tk.Label(w, text=label, bg=BG, fg=GLOW_COLOR, font=("Microsoft YaHei", 9, "bold")).pack(anchor="w", padx=20, pady=(4, 0))
            tk.Entry(w, textvariable=var, bg=INPUT_BG, fg=FG, bd=0, insertbackground=INPUT_INSERT,
                     font=("Consolas", 11)).pack(fill="x", padx=20, pady=(2, 0), ipady=5)
            tk.Label(w, text=tip, bg=BG, fg=DIM, font=("Microsoft YaHei", 8)).pack(anchor="w", padx=20)
        msg = tk.Label(w, text=u"", bg=BG, fg=AMBER, font=("Microsoft YaHei", 8))
        msg.pack(anchor="w", padx=20, pady=(6, 0))
        btns = tk.Frame(w, bg=BG)
        btns.pack(fill="x", padx=20, pady=(10, 14))

        def randomize():
            seed = u"%s|%s" % (p.get("alias_seed") or os.urandom(8).hex(), os.urandom(8).hex())
            p["alias_seed"] = seed
            try:
                import AnonymousSelf as _S
                v_mac.set(_S.make_alias_mac(seed))
                v_host.set(_S.make_alias_hostname(seed))
            except Exception:
                pass
            msg.configure(text=u"已生成一组新的展示别名，点保存后生效", fg=GLOW_COLOR)

        def save_alias():
            mac = (v_mac.get() or u"").strip().lower().replace("-", ":")
            if mac:
                parts = mac.split(":")
                if len(parts) != 6 or any((len(x) != 2 or any(c not in "0123456789abcdef" for c in x)) for x in parts):
                    msg.configure(text=u"MAC 格式应为 6 组两位十六进制，例如 02:11:22:33:44:55", fg=RED)
                    return
            host = (v_host.get() or u"").strip()
            if host and (len(host) > 32 or any(ord(c) < 33 for c in host)):
                msg.configure(text=u"主机名建议不超过32个可见字符，不能含空格/控制字符", fg=RED)
                return
            p["alias_mac"] = mac
            p["alias_hostname"] = host
            try:
                A.save_cfg(self.cfg)
            except Exception:
                pass
            self._log("OK", u"匿名展示别名已保存：MAC=%s / 主机名=%s（仅影响匿名者窗口显示）"
                      % (mac or u"不替换", host or u"不替换"))
            try:
                w.destroy()
            except Exception:
                pass

        tk.Button(btns, text=u"随机生成", command=randomize, bg=BG2, fg=GLOW_COLOR,
                  bd=0, relief="flat", padx=14, pady=5, cursor="hand2").pack(side="left")
        tk.Button(btns, text=u"保存别名", command=save_alias, bg=BLUE, fg="#ffffff",
                  bd=0, relief="flat", font=("Microsoft YaHei", 9, "bold"),
                  padx=18, pady=5, cursor="hand2").pack(side="right")
        tk.Button(btns, text=u"取消", command=w.destroy, bg=GRAY, fg=FG,
                  bd=0, relief="flat", padx=14, pady=5, cursor="hand2").pack(side="right", padx=8)

    def _self_done(self, rep):
        try:
            self.btn_selfq.configure(state="normal", text=A.T(u"开始查询"))
        except Exception:
            pass
        v = rep.get("verdict") or (u"", u"", u"", u"")
        color = GREEN if rep.get("ok") else AMBER
        if v and v[0] in ("new_portal", "http_fail", "not_self"):
            color = RED
        try:
            self.lb_selfv.configure(text=(v[1] or A.T(u"没拿到结论")), fg=color)
            self.lb_selfdo.configure(text=(v[3] or u""))
        except Exception:
            pass
        sess = rep.get("session") or u""
        if sess == "reuse":
            self._self_log(u"会话：复用上次登录，本次没有走登录链路，所以没有验证码。")
        elif sess == "new":
            self._self_log(u"会话：本次重新登录并已保存，下次查询不会再要验证码"
                           u"（除非会话过期或你点了「清掉已存会话」）。")
        self._self_log(u"")
        self._self_log(u"=== 结论：%s" % (v[1] or u"-"))
        self._self_log(u"    含义：%s" % (v[2] or u"-"))
        self._self_log(u"    下一步：%s" % (v[3] or u"-"))
        if rep.get("online_sec") is not None:
            try:
                import AnonymousSelf as _SELF
                dur = _SELF.human_duration(rep.get("online_sec"))
            except Exception:
                dur = u"%d 秒" % int(rep.get("online_sec") or 0)
            self._self_log(u"    本次在线：%s（自 %s）" % (dur, rep.get("online_since") or u"-"))
        # v9.27：展示真实自助接口返回的流量/时长、在线设备 IP/MAC、上网清单。
        try:
            import AnonymousSelf as _SELF
            lines = _SELF.format_report(rep, alias=self._privacy_alias())
            if lines:
                self._self_log(u"")
                for line in lines:
                    self._self_log(line)
        except Exception as e:
            self._self_log(u"明细整理失败：%s" % e)
        self._log(u"自助查询：%s" % (v[1] or u"-"), "OK" if rep.get("ok") else "WARN")

    def _captcha_cb(self, png, save_dir):
        u"""验证码回调。**它是在查询线程里被调的**，所以必须把弹框甩回主线程，
        再阻塞等用户填完 —— 直接在这里建 Toplevel 会跟 tkinter 抢主线程。"""
        box = {"v": u""}
        ev = threading.Event()

        def ask():
            try:
                p = os.path.join(save_dir or A.BASE_DIR, u"captcha.png")
                try:
                    with open(p, "wb") as f:
                        f.write(png)
                    shown = p
                except Exception:
                    shown = u"(图片没存下来，凭截图看吧)"
                box["v"] = self._prompt_captcha(shown)
            finally:
                ev.set()

        try:
            self.root.after(0, ask)
        except Exception:
            return u""
        if not ev.wait(180):                 # 3 分钟没人填就当放弃
            try:
                self.root.after(0, lambda: self._self_log(
                    u"验证码等了 3 分钟没人填，本次登录放弃"))
            except Exception:
                pass
        return box["v"]

    def _prompt_captcha(self, path):
        tk = self.tk
        win = tk.Toplevel(self.root)
        try:
            win.title(A.T(u"输入验证码"))
            win.configure(bg=BG)
            win.geometry("420x320")
            win.transient(self.root)
            win.grab_set()
        except Exception:
            pass
        tk.Label(win, text=A.T(u"学校要验证码。图片存在："), bg=BG, fg=DIM,
                 font=("Microsoft YaHei", 9)).pack(anchor="w", padx=16, pady=(14, 0))
        tk.Label(win, text=path, bg=BG, fg=FG, wraplength=360, justify="left",
                 font=("Consolas", 8)).pack(anchor="w", padx=16)
        # v9.27：直接把服务器返回的验证码 PNG 内嵌显示，人工看图输入，无需另开文件。
        try:
            img = tk.PhotoImage(file=path)
            win._captcha_img = img
            tk.Label(win, image=img, bg=BG).pack(pady=(8, 0))
        except Exception:
            pass
        var = tk.StringVar()
        e = tk.Entry(win, textvariable=var, bg=LOG_BG, fg=FG, bd=0,
                     insertbackground=FG, font=("Consolas", 15), justify="center")
        e.pack(padx=40, pady=12, ipady=4, fill="x")
        try:
            e.focus_set()
        except Exception:
            pass
        box = {"v": u""}

        def ok():
            box["v"] = (var.get() or u"").strip()
            try:
                win.destroy()
            except Exception:
                pass

        tk.Button(win, text=A.T(u"确定"), command=ok, bg=BLUE, fg="#0f1514",
                  bd=0, relief="flat", font=("Microsoft YaHei", 10, "bold"),
                  padx=20, pady=4, cursor="hand2").pack(pady=(2, 14))
        try:
            win.bind("<Return>", lambda ev: ok())
        except Exception:
            pass
        try:
            win.wait_window()
        except Exception:
            pass
        return box["v"]

    # ---------------- v9.21 认证地址（首次询问 / 快捷跳转 / 清会话） ----------------
    def _ask_auth_ip(self, first=False):
        u"""问一次认证入口地址。

        【为什么要问】用户明确说过：我校认证是 1.1.1.1，不带端口号；
        而自助管理在域名根下。这两个地址没有通用的推导办法，
        `域名/webauth.do?` 只会回「未知网关」。所以只能问，问一次存一次。
        """
        tk = self.tk
        win = tk.Toplevel(self.root)
        try:
            win.title(A.T(u"设置认证地址"))
            win.configure(bg=BG)
            win.geometry("470x260")
            win.transient(self.root)
            win.grab_set()
        except Exception:
            pass
        tk.Label(win, text=A.T(u"你学校认证入口的地址是？"), bg=BG, fg=FG,
                 font=("Microsoft YaHei", 10, "bold")).pack(anchor="w", padx=18, pady=(16, 2))
        tk.Label(win,
                 text=A.T(u"填 IP 或域名本身，例如  1.1.1.1  —— 不要带端口号，\n"
                          u"也不要带 /webauth.do（那是认证下发入口，回的是「未知网关」）。\n"
                          u"留空 = 用默认网关。"),
                 bg=BG, fg=DIM, anchor="w", justify="left",
                 font=("Microsoft YaHei", 9)).pack(fill="x", padx=18)
        var = tk.StringVar(value=(self.cfg.get("advanced") or {}).get("auth_ip") or u"")
        e = tk.Entry(win, textvariable=var, bg=LOG_BG, fg=FG, bd=0,
                     insertbackground=FG, font=("Consolas", 12))
        e.pack(padx=18, pady=10, ipady=5, fill="x")
        try:
            e.focus_set()
        except Exception:
            pass

        def _save(skip=False):
            adv = self.cfg.setdefault("advanced", {})
            if not skip:
                raw = (var.get() or u"").strip()
                # 归一层统一收口：中文引号、webauth 尾巴、页面路径全在这里切掉
                norm = A._norm_base(raw)
                try:
                    if norm:
                        norm = norm.split("://", 1)[-1]   # auth_ip 只存 host[:port]
                except Exception:
                    pass
                adv["auth_ip"] = norm
            adv["auth_ip_asked"] = "1"
            try:
                A.save_cfg(self.cfg)
            except Exception:
                pass
            try:
                self.var_authip.set(adv.get("auth_ip") or u"")
            except Exception:
                pass
            try:
                win.destroy()
            except Exception:
                pass
            if first:
                try:
                    self._self_log(u"认证地址记为：%s" % (adv.get("auth_ip") or u"(默认网关)"))
                except Exception:
                    pass

        tk.Button(win, text=A.T(u"保存"), command=_save, bg=BLUE, fg="#0f1514",
                  bd=0, relief="flat", font=("Microsoft YaHei", 9, "bold"),
                  padx=16, pady=4, cursor="hand2").pack(side="right", padx=(0, 18))
        tk.Button(win, text=A.T(u"以后再说"), command=lambda: _save(True), bg=BG2,
                  fg=DIM, bd=0, relief="flat", font=("Microsoft YaHei", 9),
                  padx=16, pady=4, cursor="hand2").pack(side="right", padx=8)

    def _open_auth_portal(self):
        u"""快捷跳到认证页。

        用 webbrowser 打浏览器，而不是程序内部去请求 —— 认证页要靠浏览器
        自己的 Cookie 和 JS，程序代打反而会得到一张白页。
        """
        raw = (self.var_authip.get() or u"").strip()
        adv = self.cfg.setdefault("advanced", {})
        if raw:
            norm = A._norm_base(raw)
            try:
                adv["auth_ip"] = norm.split("://", 1)[-1]
            except Exception:
                adv["auth_ip"] = norm
            try:
                A.save_cfg(self.cfg)
            except Exception:
                pass
        base = A.auth_portal(self.cfg)
        if not base:
            self._self_log(u"没有可用的认证地址，也没取到默认网关 —— 先手动填一个。")
            self._ask_auth_ip()
            return
        # 刻意只带根路径：认证页的入口参数由网关自己 302 下发，
        # 手拼 /webauth.do? 会回「未知网关，请检查接入设备是否配置正确」。
        url = base + "/"
        self._self_log(u"打开认证页：%s" % url)
        try:
            import webbrowser
            webbrowser.open(url)
        except Exception as e:
            self._self_log(u"打不开浏览器：%s（请手动访问 %s）" % (e, url))

    def _drop_self_session(self):
        u"""删掉已存的会话 Cookie。改成别的账号、或者会话怎么都不对时用。"""
        p = os.path.join(A.BASE_DIR, u"self_session.json")
        try:
            if os.path.isfile(p):
                os.remove(p)
                self._self_log(u"已删掉 %s —— 下次查询会重新登录（这次要验证码）" % p)
            else:
                self._self_log(u"没有已存的会话，本来就会走完整登录。")
        except Exception as e:
            self._self_log(u"删不掉：%s" % e)

    # ---------------- 归属地（真查，不读配置） ----------------
    def _geo_worker(self):
        def run():
            try:
                g = A.ip_geo(timeout=4.0)
            except Exception as e:
                g = {"ok": False, "err": u"%s" % e}
            try:
                self.root.after(0, lambda gg=g: self._geo_done(gg))
            except Exception:
                pass
        threading.Thread(target=run, daemon=True).start()

    def _geo_done(self, g):
        try:
            self.lb_where.configure(text=A.geo_line(g))
        except Exception:
            pass
        try:
            if not g.get("ok"):
                self._log("WARN", u"归属地查不到：%s" % (g.get("err") or u"-"))
            else:
                self._log("INFO", u"归属地 %s（来源 %s）"
                          % (A.geo_line(g), g.get("src") or u"-"))
        except Exception:
            pass
        # 【v9.19】流量监控只在这里启动 —— 属地认出来了，说明"这条线通了"，
        # 这时候的上下行才是有意义的。查失败也启动（运营商留空），
        # 否则接口全挂时流量功能会连带消失，那是更糟的失败模式。
        self._start_traffic()

    # ---------------- 待机状态细分 ----------------
    def _set_phase(self, phase, seen=None):
        self._keep_phase = phase
        if seen is not None:
            self._keep_seen = seen

    def _tick_status(self):
        u"""每秒刷一次状态栏里"还剩几秒"，让用户看得出程序在数秒还是在发呆。

        只在保活阶段接管状态文字；识别 / 扫描 / 诊断期间
        _keep_phase 被清空，这里立刻让位，不去抢别人的文案。
        """
        try:
            ph = getattr(self, "_keep_phase", "")
            if ph == "online":
                nxt = getattr(self, "_keep_next", 0.0)
                now = time.monotonic()
                left = int(max(0, nxt - now)) if nxt else 0
                eng = {u"shifu": u"石斧", u"srun": u"深澜"}.get(self.engine_kind or u"", u"")
                txt = u"联网待机"
                color = GREEN
                if eng:
                    txt += u" · " + eng
                # 0 秒不再写成"0s 后校验" —— 那是病句，也是"看起来卡死"的源头。
                if left > 0:
                    txt += u" · %ds 后校验" % left
                elif nxt and (now - nxt) > 120:
                    # 超过两分钟没等到下一轮回调，那是真的卡了（不是显示问题）。
                    # 这时候必须说清楚，别让用户以为只是"刚好数到 0"。
                    txt += u" · 保活线程无响应"
                    color = RED
                else:
                    txt += u" · 校验中"
                self._state(txt, color)
            elif ph == "offline":
                ready = getattr(self, "_recon_ready_at", 0.0)
                left = int(max(0, ready - time.monotonic())) if ready else 0
                self._state(u"断线待机 · %ds 后第 %d 次重连"
                            % (left, self._recon_n + 1), AMBER)
            elif ph == "recon":
                self._state(u"重连中", AMBER)
        except Exception:
            pass
        self._paint_log_stats()
        try:
            self.root.after(1000, self._tick_status)
        except Exception:
            pass

    # ---------------- 隐私模式 ----------------
    def _toggle_privacy(self):
        on = bool(self.var_priv.get())
        A.set_privacy(on)
        try:
            self.cfg.setdefault("privacy", {})["mode"] = "1" if on else "0"
            ok = A.save_cfg(self.cfg)
            if not ok:
                self._log("ERR", u"隐私模式已切到内存，但写 config.ini 失败 —— 重开后会丢")
        except Exception as e:
            # 以前这里是 except: pass。写盘失败静默吞掉，
            # 用户下次启动发现"隐私没了"，却查不到任何原因。
            self._log("ERR", u"隐私模式写盘失败：%s" % e)
        try:
            self.chk_priv.configure(
                text=(u"\u25cf " if on else u"") + A.T(u"隐私模式（主播）"),
                fg=(PURPLE if on else FG))
            self._sync_hint()
        except Exception:
            pass
        try:
            self.lb_acct.configure(
                text=A.T(u"账号 %s") % A.mask_text(self.cfg["account"]["username"]))
        except Exception:
            pass
        # 关键：整屏重放一遍。开关只影响"以后"的话，屏幕上已有的明文会一直挂着，
        # 用户看到的就是"勾了也没用"。
        try:
            self._log_render()
        except Exception:
            pass
        if on:
            self._log("WARN", u"隐私模式已开：账号 / IP / 学校域名 / 日志里的数值全部打码")
        else:
            self._log("INFO", u"隐私模式已关")

    def _toggle_readonly(self):
        u"""v9.20 只读开关：勾完立刻写盘，不等「保存」。

        理由很实在：这个开关的用途就是"关掉程序、覆盖新包、再打开"。
        如果它要等用户去点另一个按钮才生效，那覆盖完就白勾了 ——
        新进程读到的还是旧的 0，照样发认证包。
        """
        on = bool(self.var_ro.get())
        try:
            self.cfg.setdefault("advanced", {})["no_auth"] = "1" if on else "0"
            if not A.save_cfg(self.cfg):
                self._log("ERR", u"只读开关写 config.ini 失败 —— 覆盖新包后可能不生效")
        except Exception as e:
            self._log("ERR", u"只读开关写盘失败：%s" % e)
        try:
            self.chk_ro.configure(
                text=(u"\u25cf " if on else u"") + A.T(u"不发认证包（只读）"),
                fg=(AMBER if on else FG))
        except Exception:
            pass
        self._sync_hint()
        if on:
            self._state(u"只读待机", DIM)
            self._log("WARN", u"只读模式已开：不再发送任何认证报文。"
                             u"升级覆盖后启动不会重登，掉线也不会自动重连 —— "
                             u"要恢复自动认证，取消这个勾选再点「立即识别并登录」。")
        else:
            self._log("INFO", u"只读模式已关：恢复自动认证（下次识别即生效）")

    # ---------------- v9.23：弹窗延迟 / 多账号 ----------------
    def _paint_delay(self):
        for sec, b in getattr(self, "_delay_btns", {}).items():
            try:
                if sec == self._shifu_delay:
                    b.configure(bg=BLUE, fg="white")
                else:
                    b.configure(bg=GRAY, fg=FG)
            except Exception:
                pass

    def _pick_delay(self, sec):
        u"""选完立刻写盘，引擎下一轮检测就按新值走（热更新，不用重启）。"""
        self._shifu_delay = sec
        self._paint_delay()
        label = A.T(u"无感立即") if sec == 0 else u"%d 秒" % sec
        self._log(u"INFO", u"弹窗延迟已设为 %s，正在写入引擎设置..." % label)

        def run():
            rep = A.shifu_admin(["--set-delay", str(sec)])
            if rep.get("ok"):
                self.log(u"弹窗延迟已生效：%s（下次检测到弹窗就按这个等，不用重启）"
                         % label, "OK")
            else:
                self.log(u"弹窗延迟没写进去：%s"
                         % (rep.get("error") or u"未知原因"), "ERR")

        threading.Thread(target=run, daemon=True).start()

    def _refresh_shifu_state(self):
        u"""后台问引擎：现在用的哪个账号、延迟几秒。"""
        def run():
            rep = A.shifu_admin(["--accounts-json"])
            self.root.after(0, lambda: self._apply_shifu_state(rep))
        threading.Thread(target=run, daemon=True).start()

    def _apply_shifu_state(self, rep):
        if not rep.get("ok"):
            return
        try:
            self._shifu_delay = int(rep.get("portal_delay_seconds") or 25)
        except Exception:
            self._shifu_delay = 25
        self._shifu_cur = rep.get("current_masked") or ""
        self._shifu_items = rep.get("items") or []
        self._paint_delay()
        try:
            self.lb_acc_cur.configure(
                text=A.T(u"当前账号 ") + (self._shifu_cur or A.T(u"(未选)")))
        except Exception:
            pass

    def on_switch_account(self):
        u"""切换当前账号：单选，选完立即写盘，下一次认证就用它。"""
        def run():
            rep = A.shifu_admin(["--accounts-json"])
            self.root.after(0, lambda: self._account_dialog(rep))
        threading.Thread(target=run, daemon=True).start()

    def _account_dialog(self, rep):
        if not rep.get("ok"):
            self._log(u"ERR", u"读不到账号库：%s" % (rep.get("error") or u"未知"))
            return
        items = rep.get("items") or []
        if not items:
            self._log(u"WARN", u"账号库里还没有账号，先用右上角「改账号/密码」加一个")
            return
        tk = self.tk
        w = tk.Toplevel(self.root)
        w.title(A.T(u"切换当前账号"))
        w.configure(bg=BG)
        w.geometry("440x420")
        w.transient(self.root)
        tk.Label(w, text=A.T(u"切换当前账号"), bg=BG, fg=FG,
                 font=("Microsoft YaHei", 13, "bold")).pack(anchor="w",
                                                            padx=18, pady=(14, 2))
        tk.Label(w, text=A.T(u"选谁就用谁登录，不会同时登两个。选完下一轮认证立即生效。"),
                 bg=BG, fg=DIM, font=("Microsoft YaHei", 8), wraplength=390,
                 justify="left").pack(anchor="w", padx=18)
        var = tk.StringVar(value=rep.get("current_account_id") or "")
        box = tk.Frame(w, bg=LOG_BG)
        box.pack(fill="both", expand=True, padx=18, pady=10)
        for it in items:
            tk.Radiobutton(
                box, text=u"%s    %s" % (it.get("masked") or it.get("user"),
                                         it.get("saved_at") or ""),
                variable=var, value=it.get("user"), bg=LOG_BG, fg=FG,
                selectcolor=BG2, activebackground=LOG_BG, activeforeground=FG,
                anchor="w", font=("Consolas", 9)).pack(fill="x", padx=8, pady=3)
        msg = tk.Label(w, text=u"", bg=BG, fg=DIM, font=("Microsoft YaHei", 8))
        msg.pack(fill="x", padx=18)

        def do_ok():
            name = (var.get() or "").strip()
            if not name:
                msg.configure(text=A.T(u"先选一个账号"), fg=AMBER)
                return
            msg.configure(text=A.T(u"正在写入..."), fg=DIM)

            def work():
                r2 = A.shifu_admin(["--set-account", name])

                def done():
                    if r2.get("ok"):
                        self._log(u"OK", u"当前账号已切换为 %s（下一次认证生效）"
                                  % (r2.get("current_masked") or A.mask_text(name)))
                        self._refresh_shifu_state()
                        try:
                            w.destroy()
                        except Exception:
                            pass
                    else:
                        msg.configure(text=A.T(u"没写进去：%s")
                                      % (r2.get("error") or u"未知"), fg=RED)

                self.root.after(0, done)

            threading.Thread(target=work, daemon=True).start()

        tk.Button(w, text=A.T(u"就 用 这 个"), command=do_ok, bg=BLUE, fg="white",
                  bd=0, relief="flat", font=("Microsoft YaHei", 10, "bold"),
                  pady=6, cursor="hand2").pack(fill="x", padx=18, pady=(4, 14))

    def _sync_hint(self):
        u"""设置行右侧那格常驻说明。隐私和只读都抢这一格，按影响排序。

        只读优先 —— 它决定的是"会不会断网"，比脱敏严重一个量级。
        """
        try:
            if A.readonly(self.cfg):
                self.lb_priv_hint.configure(
                    text=A.T(u"只读：不发认证包，掉线不自动重连"), fg=AMBER)
            elif A.privacy_on():
                self.lb_priv_hint.configure(
                    text=A.T(u"已开启：显示与日志全部打码"), fg=PURPLE)
            else:
                self.lb_priv_hint.configure(
                    text=A.T(u"开启后账号 / IP / 学校域名 / 流量数值全部打码"),
                    fg=DIM)
        except Exception:
            pass

    # ---------------- 保活 / 掉线重连 ----------------
    # 为什么要有这层：认证引擎只管"登进去"，之后一个字节都不发。
    # 锐捷的 Idle Timeout 缺省 15 分钟，挂机不动就被当空闲会话踢掉。
    # 引擎自己的 check_interval 是 900 秒 —— 等它发现，人已经断网 15 分钟了。
    # 所以融合层自己探、自己发心跳、自己拉起重登。
    _RECON_BACKOFF = (10, 20, 40, 60)

    def _start_keep(self):
        self._stop_keep()
        try:
            if not self.var_keep.get():
                return
        except Exception:
            pass
        self._recon_n = 0
        self._last_recon = 0.0
        self._recon_ready_at = 0.0
        self._keep_n = 0
        self._keep_phase = ""
        self._wake_seen = A.AWAKEN.wake_count
        self._keep = A.KeepAlive(
            on_state=lambda st, src, hij: self.root.after(
                0, lambda: self._keep_state(st, src, hij)),
            on_offline=lambda hij: self.root.after(
                0, lambda: self._keep_offline(hij)),
            on_tick=lambda ok, src, at: self.root.after(
                0, lambda: self._keep_tick(ok, src, at)),
            on_heartbeat=lambda ok, ms: self.log(
                u"心跳 %s（%d ms）" % (u"正常" if ok else u"失败", ms),
                "INFO" if ok else "WARN"),
            probe_interval=60, hb_interval=180, timeout=4.0)
        self._keep.start()
        self.log(u"保活已开启：每 60 秒校验一次在线状态，每 3 分钟发一次心跳", "OK")

    def _stop_keep(self):
        k = getattr(self, "_keep", None)
        if k:
            try:
                k.stop()
            except Exception:
                pass
        self._keep = None

    def _keep_tick(self, ok, src, at):
        u"""保活每轮都会回调一次，不管状态变没变（v9.18）。

        这是"0 秒后校验卡死"的正解：KeepAlive 原来只在 ONLINE↔OFFLINE
        翻转时发 on_state，于是 _keep_seen 永远停在第一次探通那一刻，
        倒计时减到 0 之后再没有任何东西来刷新它。界面上就那么死死写着
        "0s 后校验"，看起来像线程挂了，其实是没有人再报时。
        """
        if ok:
            self._keep_phase = "online"
            self._keep_seen = time.monotonic()
            self._keep_n = max(getattr(self, "_keep_n", 0), 1)
        self._keep_next = at

    def _keep_state(self, st, src, hij):
        if st == "ONLINE":
            self._recon_n = 0
            self._last_recon = 0.0
            self._recon_ready_at = 0.0
            # v9.17：把"在线"拆成可数的事实 —— 第几次校验、上次几点。
            # 状态栏靠这两个值算倒计时，用户才分得清"在数秒"和"卡死了"。
            self._keep_n += 1
            self._set_phase("online", time.monotonic())
            self._keep_next = time.monotonic() + 60.0
            self.log(u"在线校验通过（%s 204）" % src, "OK")
        elif st == "OFFLINE":
            why = (u"，被劫持到 %s" % hij) if hij else u""
            self._set_phase("offline")
            # 兜底：掉线那一刻必须有个"下次几秒后重连"的时刻，
            # 否则倒计时读到 0.0 会显示"0s 后第 1 次重连"，又是一个假死的字。
            if not getattr(self, "_recon_ready_at", 0.0):
                self._recon_ready_at = time.monotonic() + 5.0
            self.log(u"在线校验失败（连续 2 次）%s" % why, "WARN")

    def _keep_offline(self, hij):
        u"""确认掉线。按退避节奏重启引擎，别把网关当靶子打。

        v9.14 改了两处：
        1) 冷却从墙钟（time.time）换成单调钟。墙钟在休眠后跳过一小时，
           冷却期直接被绕过 —— 唤醒瞬间就重连，这正是"雪崩"的一半来源。
        2) 唤醒后第一轮动作直接作废，只登记一个 3~8 秒的抖动窗口。
           不这样，保活线程刚判离线、引擎进程自己也正好从祖先的 sleep
           里醒过来，两路同时去敲网关。
        """
        now = time.monotonic()
        # 【v9.20】只读模式：掉线了也不重连。但必须说出来，
        # 否则用户会以为"程序活着、网络没问题"，然后去别处找原因。
        if A.readonly(self.cfg):
            if not getattr(self, "_ro_offline_logged", False):
                self._ro_offline_logged = True
                self._state(u"只读 · 已掉线", RED)
                self.log(u"只读模式：检测到掉线，按设置不会自动重连。"
                         u"要恢复上网，取消勾选「不发认证包」后点「立即识别并登录」。", "ERR")
            return
        self._ro_offline_logged = False
        if getattr(self, "_wake_seen", -1) != A.AWAKEN.wake_count:
            self._wake_seen = A.AWAKEN.wake_count
            j = A.AWAKEN.jitter_now() or 5.0
            self.log(u"检测到休眠唤醒，本次重连作废，%.1f 秒后再判" % j, "WARN")
            self._recon_ready_at = now + j
            return
        if now < getattr(self, "_recon_ready_at", 0.0):
            return                                  # 还在冷却/抖动期，不动作
        n = min(self._recon_n, len(self._RECON_BACKOFF) - 1)
        wait = self._RECON_BACKOFF[n] if self._recon_n < len(self._RECON_BACKOFF) else 300
        self._recon_ready_at = now + wait
        self._last_recon = now
        self._recon_n += 1
        kind = self.engine_kind or "shifu"
        self.log(u"判定掉线，按退避重登（第 %d 次，间隔 %d 秒）"
                 % (self._recon_n, wait), "WARN")
        self._set_phase("recon")
        self._state(u"重连中", AMBER)
        try:
            self._start_engine(kind)                # 内部会先收掉旧实例
        except Exception as e:
            self.log(u"重连失败：%s" % e, "ERR")

    # ---------------- 磁力通路 ----------------
    def on_magnet(self):
        u"""分层探测 BT 通路：普通 TCP -> UDP Tracker -> DHT。"""
        if getattr(self, "_magnet_busy", False):
            return
        self._magnet_busy = True
        self._state(u"探测中", AMBER)
        threading.Thread(target=self._magnet_worker, daemon=True).start()

    def _magnet_worker(self):
        try:
            self.log(u"=" * 54)
            self.log(u"磁力通路探测：不做端口假设，直接按协议特征验")
            res = A.magnet_probe(4.0)
            for line in A.magnet_report(res).splitlines():
                lv = "OK" if res.get("verdict") == "OPEN" else "WARN"
                self.log(line, lv)
            self.log(u"结论码：%s" % res.get("verdict", "-"),
                     "OK" if res.get("verdict") == "OPEN" else "WARN")
        except Exception as e:
            self.log(u"磁力探测异常：%s" % e, "ERR")
        finally:
            self._magnet_busy = False
            self.root.after(0, lambda: self._state(u"待机", AMBER))

    # ---------------- 开机自启 ----------------
    def _toggle_autostart(self):
        on = bool(self.var_boot.get())
        ok, msg = A.set_autostart(on, silent=True)
        if ok:
            self.log(msg, "OK")
        else:
            self.log(u"开机自启设置失败：%s" % msg, "ERR")
            # 写失败就把勾去掉，别让界面骗人
            try:
                self.var_boot.set(A.autostart_enabled())
            except Exception:
                pass

    # ---------------- 配置 ----------------
    def _toggle_lang(self):
        u"""勾/取消 English：写入 config.ini 的 lang，下次启动生效。"""
        v = "en" if self.var_en.get() else "auto"
        self.cfg["detect"]["lang"] = v
        try:
            A.save_cfg(self.cfg)
        except Exception:
            pass
        A.set_lang(v)
        if v == "en":
            self.log(u"Language set to English. Restart to apply.", "WARN")
        else:
            self.log(u"界面语言改为跟随系统，重启后生效。", "WARN")

    def _save_cfg(self):
        try:
            self.cfg["detect"]["limit"] = self.var_limit.get().strip() or "7"
            self.cfg["detect"]["budget"] = self.var_budget.get().strip() or "25"
            self.cfg["detect"]["auto_launch"] = "1" if self.var_auto.get() else "0"
            try:
                # v9.20：只读开关也归"保存"管一份，避免用户手动改了复选框
                # 却没触发 command 时，配置和界面说法不一致。
                self.cfg["advanced"]["no_auth"] = "1" if self.var_ro.get() else "0"
            except Exception:
                pass
            try:
                self.cfg["detect"]["keepalive"] = "1" if self.var_keep.get() else "0"
            except Exception:
                pass
            A.save_cfg(self.cfg)
            self._log("OK", u"设置已写入 config.ini")
        except Exception as e:
            self._log("ERR", u"保存失败：%s" % e)

    def _push_account_to_shifu(self, user, pwd):
        u"""把面板里填的账号写进石斧加密账号库，并设为当前账号。"""
        if not user:
            return

        def run():
            rep = A.shifu_upsert_account(user, pwd)
            if rep.get("ok"):
                self.log(u"账号已写入石斧账号库并设为当前：%s（下一次认证生效）"
                         % (rep.get("current_masked") or A.mask_text(user)), "OK")
                self.root.after(0, self._refresh_shifu_state)
            else:
                self.log(u"没写进石斧账号库：%s（不会再回退保存明文密码）"
                         % (rep.get("error") or u"未知"), "WARN")

        threading.Thread(target=run, daemon=True).start()

    def _ask_account(self, first=False):
        u"""账号输入框。

        first=True 是"第一次用"：标题和文案都按首次引导写，填完直接开跑。
        first=False 走右上角「改账号/密码」那一套（含深澜参数），这里不掺和。
        """
        tk = self.tk
        win = tk.Toplevel(self.root)
        win.title(u"匿名者 · 第一次使用" if first else u"匿名者 · 填账号")
        win.configure(bg=BG)
        win.geometry("460x340")
        win.transient(self.root)
        try:
            win.grab_set()        # 模态：没填完别去后面乱点
        except Exception:
            pass

        tk.Label(win, text=u"先把账号填上", bg=BG, fg=FG,
                 font=("Microsoft YaHei", 15, "bold")).pack(anchor="w",
                                                            padx=20, pady=(18, 4))
        tk.Label(win,
                 text=(u"填完自动识别并登录，以后不用再填。\n"
                       u"账号只存在本机，密码加密保存，不会上传到任何服务器。"),
                 bg=BG, fg=DIM, font=("Microsoft YaHei", 9),
                 justify="left").pack(anchor="w", padx=20)

        tk.Label(win, text=u"账号（学号 / 手机号 / 工号）", bg=BG, fg=DIM,
                 font=("Microsoft YaHei", 9)).pack(anchor="w", padx=20, pady=(16, 3))
        v_user = tk.StringVar(value=self.cfg["account"].get("username", ""))
        e_user = tk.Entry(win, textvariable=v_user, bg=LOG_BG, fg=FG, bd=0,
                          insertbackground=FG, font=("Consolas", 12))
        e_user.pack(fill="x", padx=20, ipady=6)

        tk.Label(win, text=u"密码", bg=BG, fg=DIM,
                 font=("Microsoft YaHei", 9)).pack(anchor="w", padx=20, pady=(12, 3))
        v_pass = tk.StringVar(value=self.cfg["account"].get("password", ""))
        e_pass = tk.Entry(win, textvariable=v_pass, show=u"\u25cf", bg=LOG_BG,
                          fg=FG, bd=0, insertbackground=FG,
                          font=("Consolas", 12))
        e_pass.pack(fill="x", padx=20, ipady=6)

        hint = tk.Label(win, text=u"", bg=BG, fg=RED,
                        font=("Microsoft YaHei", 9))
        hint.pack(anchor="w", padx=20, pady=(8, 0))

        def do_save():
            u_ = v_user.get().strip()
            p_ = v_pass.get()
            if not u_:
                hint.configure(text=u"账号不能为空")
                e_user.focus_set()
                return
            if not p_:
                hint.configure(text=u"密码不能为空")
                e_pass.focus_set()
                return
            self.cfg["account"]["username"] = u_
            self.cfg["account"]["password"] = p_
            try:
                if not A.save_cfg(self.cfg):
                    hint.configure(text=u"写 config.ini 失败（权限？文件只读？）")
                    return
            except Exception as e:
                hint.configure(text=u"写配置失败：%s" % e)
                return
            # 内存里也别留着明文字符串，能清就清
            try:
                p_ = None
            except Exception:
                pass
            try:
                self.lb_acct.configure(
                    text=u"账号 %s" % (A.mask_text(u_) or u"(未填)"))
            except Exception:
                pass
            self.log(u"账号已保存：%s" % A.mask_text(u_), "OK")
            synced = []
            for k in ("srun", "shifu"):
                try:
                    ok, name = A.sync_account(k, self.cfg)
                    if ok:
                        synced.append(name)
                except Exception:
                    pass
            if synced:
                self.log(u"已同步到：%s" % u"、".join(synced), "OK")
            win.destroy()
            if first:
                self.root.after(300, self.on_go)

        def do_later():
            win.destroy()
            self._log("WARN", u"没填账号。想填的时候点右上角「改账号/密码」，"
                              u"或者点「立即识别并登录」也会提醒你。")
            if first:
                self.root.after(600, self._ask_account_later_note)

        tk.Button(win, text=u"保存并开始" if first else u"保存",
                  command=do_save, bg=BLUE, fg="white", bd=0,
                  font=("Microsoft YaHei", 10), padx=20, pady=7,
                  activebackground=BLUE, cursor="hand2").pack(side="left",
                                                              padx=20, pady=18)
        tk.Button(win, text=u"稍后再说", command=do_later, bg=GRAY, fg=FG, bd=0,
                  font=("Microsoft YaHei", 10), padx=16, pady=7,
                  activebackground=GRAY, cursor="hand2").pack(side="left", pady=18)

        e_user.focus_set()
        try:
            win.bind("<Return>", lambda e: do_save())
        except Exception:
            pass

    def _ask_account_later_note(self):
        self._log("WARN", u"没有账号时识别能跑，但拉不起认证引擎。")

    # ---------------- v9.26：多账号管理器（加密库 accounts.dat） ----------------
    def _edit_account(self):
        u"""账号与密码：多账号增删改、✓ 勾选池、顺序回退（B→A）、随机选择。

        密码只在“新增/更新账号”时经 stdin 送进石斧加密库，从不写 config.ini / 日志；
        列表只显示脱敏账号。策略只保存账号名、顺序和模式。
        """
        tk = self.tk
        rep = A.shifu_admin(["--accounts-json"], timeout=15)
        if not rep.get("ok"):
            self._log("ERR", u"读取加密账号库失败：%s" % (rep.get("error") or u"未知原因"))
            return
        st = {"items": [], "enabled": set(), "order": [], "mode": "manual", "current": ""}

        def ingest(r):
            st["items"] = [{"user": it.get("user", ""), "masked": it.get("masked") or A.mask_text(it.get("user", ""))}
                           for it in (r.get("items") or []) if it.get("user")]
            users = [it["user"] for it in st["items"]]
            en = [u for u in (r.get("enabled_accounts") or []) if u in users]
            st["enabled"] = set(en) if en else set(users)
            order = [u for u in (r.get("account_order") or []) if u in users]
            st["order"] = order + [u for u in users if u not in order]
            st["mode"] = (r.get("account_selection_mode") or "manual").strip().lower()
            if st["mode"] not in ("manual", "ordered", "random"):
                st["mode"] = "manual"
            st["current"] = r.get("current_account_id") or (st["order"][0] if st["order"] else "")
        ingest(rep)

        try:
            win = tk.Toplevel(self.root)
            win.title(u"账号与密码 · 多账号")
            win.configure(bg=BG)
            win.geometry("640x700")
            win.minsize(600, 620)
            win.transient(self.root)
            win.grab_set()
        except Exception:
            return
        tk.Label(win, text=u"账号与密码", bg=BG, fg=FG,
                 font=("Microsoft YaHei", 16, "bold")).pack(anchor="w", padx=22, pady=(16, 0))
        tk.Label(win, text=u"所有密码只写入石斧 ANV4 加密账号库 accounts.dat；列表仅显示脱敏账号。\n"
                           u"可勾选参与组合的账号、调整优先级：前面的失败会自动换下一个；也可每轮随机。",
                 bg=BG, fg=DIM, justify="left", font=("Microsoft YaHei", 8)).pack(anchor="w", padx=22, pady=(2, 8))
        listwrap = tk.Frame(win, bg=BG2, highlightthickness=1, highlightbackground=BORDER_COLOR)
        listwrap.pack(fill="x", padx=22, pady=(0, 8))
        rows = tk.Frame(listwrap, bg=BG2); rows.pack(fill="x", padx=10, pady=8)
        hint = tk.Label(listwrap, text=u"", bg=BG2, fg=AMBER, font=("Microsoft YaHei", 8))
        hint.pack(anchor="w", padx=10, pady=(0, 6))
        if not st["items"]:
            tk.Label(rows, text=u"加密库里还没有账号。请在下方添加第一个校园网账号。",
                     bg=BG2, fg=DIM, font=("Microsoft YaHei", 9)).pack(anchor="w", pady=6)

        mode_var = tk.StringVar(value=st["mode"])

        def redraw_rows():
            for w in list(rows.winfo_children()):
                try:
                    w.destroy()
                except Exception:
                    pass
            by = {it["user"]: it["masked"] for it in st["items"]}
            for idx, u in enumerate(st["order"]):
                row = tk.Frame(rows, bg=BG2)
                row.pack(fill="x", pady=2)
                var = tk.BooleanVar(value=(u in st["enabled"]))

                def toggle(user=u, v=var):
                    if v.get():
                        st["enabled"].add(user)
                    else:
                        st["enabled"].discard(user)

                tk.Checkbutton(row, text=u"✓", variable=var, command=toggle, bg=BG2,
                               fg=GREEN, selectcolor=INPUT_BG, activebackground=BG2,
                               activeforeground=GREEN, bd=0, highlightthickness=0,
                               font=("Microsoft YaHei", 11, "bold"), cursor="hand2").pack(side="left")
                mark = u"  ★ 当前首选" if u == st["current"] else u""
                tk.Label(row, text=u"%d.  %s%s" % (idx + 1, by.get(u, A.mask_text(u)), mark),
                         bg=BG2, fg=(GLOW_COLOR if u == st["current"] else FG),
                         font=("Consolas", 10, "bold" if u == st["current"] else "normal"),
                         width=34, anchor="w").pack(side="left", padx=(4, 4))

                def move(user=u, delta=-1):
                    o = st["order"]
                    if user not in o:
                        return
                    i = o.index(user); j = i + delta
                    if 0 <= j < len(o):
                        o[i], o[j] = o[j], o[i]
                    redraw_rows()

                tk.Button(row, text=u"↑", command=lambda u=u: move(u, -1), bg=GRAY, fg=FG,
                          bd=0, width=2, cursor="hand2", font=("Consolas", 9)).pack(side="left", padx=2)
                tk.Button(row, text=u"↓", command=lambda u=u: move(u, 1), bg=GRAY, fg=FG,
                          bd=0, width=2, cursor="hand2", font=("Consolas", 9)).pack(side="left", padx=2)

                def remove(user=u):
                    rr = A.shifu_admin(["--remove-account", user], timeout=15)
                    if rr.get("ok"):
                        st["items"] = [it for it in st["items"] if it["user"] != user]
                        st["enabled"].discard(user); st["order"] = [x for x in st["order"] if x != user]
                        if st["current"] == user:
                            st["current"] = st["order"][0] if st["order"] else ""
                        self._log("OK", u"已从加密库删除账号 %s" % A.mask_text(user))
                        redraw_rows()
                    else:
                        self._log("ERR", u"删除账号失败：%s" % (rr.get("error") or u"未知"))

                tk.Button(row, text=u"删除", command=remove, bg=GRAY, fg=RED, bd=0,
                          font=("Microsoft YaHei", 8), padx=8, cursor="hand2").pack(side="right")

        redraw_rows()
        tk.Label(win, text=u"选择策略（只对 ✓ 勾选的账号生效）", bg=BG, fg=DIM,
                 font=("Microsoft YaHei", 9, "bold")).pack(anchor="w", padx=22, pady=(4, 2))
        for text, val in (
            (u"手动：只使用★首选账号（当前选中）", "manual"),
            (u"顺序回退：按列表从上到下依次尝试（例如 B 失败 → 自动用 A）", "ordered"),
            (u"随机选择：在 ✓ 勾选账号中随机洗牌，每个账号每轮最多试一次", "random"),
        ):
            tk.Radiobutton(win, text=text, variable=mode_var, value=val, bg=BG, fg=FG,
                           selectcolor=BG2, activebackground=BG, activeforeground=GLOW_COLOR,
                           font=("Microsoft YaHei", 9), anchor="w", bd=0,
                           highlightthickness=0, cursor="hand2").pack(fill="x", padx=24, pady=1)

        addbox = tk.Frame(win, bg=BG2, highlightthickness=1, highlightbackground=BORDER_COLOR)
        addbox.pack(fill="x", padx=22, pady=(10, 4))
        tk.Label(addbox, text=u"添加 / 更新账号（写入加密库）", bg=BG2, fg=GLOW_COLOR,
                 font=("Microsoft YaHei", 9, "bold")).pack(anchor="w", padx=12, pady=(8, 4))
        ar = tk.Frame(addbox, bg=BG2); ar.pack(fill="x", padx=12, pady=(0, 10))
        tk.Label(ar, text=u"账号", bg=BG2, fg=DIM, font=("Microsoft YaHei", 8)).pack(side="left")
        v_u = tk.StringVar(); e_u = tk.Entry(ar, textvariable=v_u, bg=INPUT_BG, fg=FG, bd=0,
                                             insertbackground=INPUT_INSERT, width=18,
                                             highlightthickness=1, highlightbackground=BORDER_COLOR)
        e_u.pack(side="left", padx=(4, 10), ipady=4)
        tk.Label(ar, text=u"密码", bg=BG2, fg=DIM, font=("Microsoft YaHei", 8)).pack(side="left")
        v_p = tk.StringVar(); e_p = tk.Entry(ar, textvariable=v_p, show=u"●", bg=INPUT_BG, fg=FG,
                                             bd=0, insertbackground=INPUT_INSERT, width=18,
                                             highlightthickness=1, highlightbackground=BORDER_COLOR)
        e_p.pack(side="left", padx=(4, 10), ipady=4)

        def refresh_after_change():
            rr = A.shifu_admin(["--accounts-json"], timeout=15)
            if rr.get("ok"):
                old_enabled = set(st["enabled"])
                ingest(rr)
                if old_enabled:
                    st["enabled"] = old_enabled | set(st["enabled"])
                mode_var.set(st["mode"])
                redraw_rows()

        def add_account():
            u = v_u.get().strip(); p = v_p.get()
            if not u or not p:
                hint.configure(text=u"账号和密码都不能为空")
                return
            hint.configure(text=u"正在写入加密账号库…", fg=AMBER)
            btn_add.configure(state="disabled")

            def work():
                rr = A.shifu_upsert_account(u, p, timeout=20)
                def done():
                    try: btn_add.configure(state="normal")
                    except Exception: pass
                    if rr.get("ok"):
                        v_u.set(""); v_p.set("")
                        # 新账号默认加入 ✓ 勾选池；若为第一个则自动成为首选
                        if u not in st["order"]:
                            st["order"].append(u); st["enabled"].add(u)
                        if not st["current"]:
                            st["current"] = u
                        refresh_after_change()
                        hint.configure(text=u"已加密保存：%s（记得点“保存策略”生效）" % A.mask_text(u), fg=GREEN)
                        self._log("OK", u"账号 %s 已写入加密库" % A.mask_text(u))
                    else:
                        hint.configure(text=u"写入失败：%s" % (rr.get("error") or u"未知"), fg=RED)
                try: self.root.after(0, done)
                except Exception: pass
            threading.Thread(target=work, daemon=True).start()

        btn_add = tk.Button(ar, text=u"添加 / 更新", command=add_account, bg=BLUE, fg="#ffffff",
                            bd=0, relief="flat", font=("Microsoft YaHei", 9, "bold"),
                            padx=12, pady=4, cursor="hand2")
        btn_add.pack(side="left")
        foot = tk.Frame(win, bg=BG); foot.pack(fill="x", padx=22, pady=(10, 14))
        tk.Button(foot, text=u"关闭", command=win.destroy, bg=GRAY, fg=FG, bd=0,
                  font=("Microsoft YaHei", 9), padx=16, pady=5, cursor="hand2").pack(side="right", padx=(8, 0))

        def save_policy():
            order = [u for u in st["order"] if u in st["enabled"]]
            if not order:
                hint.configure(text=u"至少勾选一个账号（✓）", fg=RED)
                return
            mode = mode_var.get()
            policy = {"mode": mode, "enabled_accounts": order, "account_order": order,
                      "current_account_id": order[0]}
            rr = A.shifu_set_account_policy(policy, timeout=15)
            if rr.get("ok"):
                self._log("OK", u"多账号策略已保存：%s；勾选 %s；顺序 %s"
                          % ({"manual": u"手动", "ordered": u"顺序回退", "random": u"随机选择"}.get(mode, mode),
                             u"、".join(A.mask_text(x) for x in order),
                             u" → ".join(A.mask_text(x) for x in order)))
                try:
                    self.lb_acct.configure(text=A.T(u"账号 %s") % A.mask_text(order[0]))
                    # 根配置的单账号是另一套（Srun/单账号回退）；这里绝不能只改用户名
                    # 不改密码，否则会出现 233 用户名 + 255 密码的错配。
                except Exception:
                    pass
                self.root.after(300, self._refresh_shifu_state)
                try: win.destroy()
                except Exception: pass
            else:
                hint.configure(text=u"保存失败：%s" % (rr.get("error") or u"未知"), fg=RED)

        tk.Button(foot, text=u"保存策略", command=save_policy, bg=GREEN, fg="#06210f",
                  bd=0, relief="flat", font=("Microsoft YaHei", 9, "bold"),
                  padx=18, pady=5, cursor="hand2").pack(side="right")
        try:
            win.protocol("WM_DELETE_WINDOW", win.destroy)
            e_u.focus_set()
        except Exception:
            pass

    def _edit_account_legacy(self):
        tk = self.tk
        win = tk.Toplevel(self.root)
        win.title(u"改账号/密码")
        win.configure(bg=BG)
        win.geometry("400x430")
        win.transient(self.root)
        eng = self.cfg.setdefault("engines", {})

        tk.Label(win, text=u"账号", bg=BG, fg=DIM).pack(anchor="w", padx=16, pady=(14, 2))
        v1 = tk.StringVar(value=self.cfg["account"].get("username", ""))
        tk.Entry(win, textvariable=v1, bg=LOG_BG, fg=FG, bd=0,
                 insertbackground=FG).pack(fill="x", padx=16, ipady=5)
        tk.Label(win, text=u"密码", bg=BG, fg=DIM).pack(anchor="w", padx=16, pady=(12, 2))
        v2 = tk.StringVar(value=self.cfg["account"].get("password", ""))
        tk.Entry(win, textvariable=v2, show="*", bg=LOG_BG, fg=FG, bd=0,
                 insertbackground=FG).pack(fill="x", padx=16, ipady=5)

        tk.Label(win, text=u"深澜参数（留空=自动自适应）", bg=BG, fg=DIM,
                 font=("Microsoft YaHei", 9)).pack(anchor="w", padx=16, pady=(14, 2))
        v_suf = tk.StringVar(value=eng.get("srun_suffix", ""))
        tk.Entry(win, textvariable=v_suf, bg=LOG_BG, fg=FG, bd=0,
                 insertbackground=FG).pack(fill="x", padx=16, ipady=4)
        tk.Label(win, text=u"后缀 @cmcc/@unicom/@telecom", bg=BG, fg=DIM,
                 font=("Microsoft YaHei", 8)).pack(anchor="w", padx=16)
        v_acid = tk.StringVar(value=eng.get("srun_ac_id", ""))
        tk.Entry(win, textvariable=v_acid, bg=LOG_BG, fg=FG, bd=0,
                 insertbackground=FG).pack(fill="x", padx=16, pady=(8, 0), ipady=4)
        tk.Label(win, text=u"子网标识 ac_id", bg=BG, fg=DIM,
                 font=("Microsoft YaHei", 8)).pack(anchor="w", padx=16)
        v_ip = tk.StringVar(value=eng.get("srun_local_ip", ""))
        tk.Entry(win, textvariable=v_ip, bg=LOG_BG, fg=FG, bd=0,
                 insertbackground=FG).pack(fill="x", padx=16, pady=(8, 0), ipady=4)
        tk.Label(win, text=u"多网卡绑定本机 IP", bg=BG, fg=DIM,
                 font=("Microsoft YaHei", 8)).pack(anchor="w", padx=16)
        v_v6 = tk.BooleanVar(value=eng.get("srun_double_stack", "0") == "1")
        v_otp = tk.BooleanVar(value=eng.get("srun_otp", "0") == "1")
        tk.Checkbutton(win, text=u"IPv6 双栈", variable=v_v6, bg=BG, fg=FG,
                       selectcolor=LOG_BG, activebackground=BG, activeforeground=FG,
                       font=("Microsoft YaHei", 9), bd=0).pack(anchor="w", padx=16, pady=(8, 0))
        tk.Checkbutton(win, text=u"密码含 OTP 动态口令（前缀 {OTP}）", variable=v_otp,
                       bg=BG, fg=FG, selectcolor=LOG_BG, activebackground=BG,
                       activeforeground=FG, font=("Microsoft YaHei", 9),
                       bd=0).pack(anchor="w", padx=16)

        def ok():
            self.cfg["account"]["username"] = v1.get().strip()
            self.cfg["account"]["password"] = v2.get()
            eng["srun_suffix"] = v_suf.get().strip()
            eng["srun_ac_id"] = v_acid.get().strip()
            eng["srun_local_ip"] = v_ip.get().strip()
            eng["srun_double_stack"] = "1" if v_v6.get() else "0"
            eng["srun_otp"] = "1" if v_otp.get() else "0"
            try:
                A.save_cfg(self.cfg)
                synced, failed = [], []
                for k in ("srun", "shifu"):
                    ok_sync, msg_sync = A.sync_account(k, self.cfg)
                    (synced if ok_sync else failed).append(msg_sync)
                self.lb_acct.configure(
                    text=u"账号 %s" % (A.mask_text(v1.get().strip()) or u"(未填)"))
                # v9.24：石斧分支由 A.sync_account 直接调用引擎的
                # --upsert-account，把密码写进加密账号库 accounts.dat；
                # 不再把明文写进 config.ini，也不再重复推送一次。
                if synced:
                    self._log("OK", u"账号已加密保存并同步：%s（日志只显示打码账号）"
                              % u"、".join(synced))
                if failed:
                    self._log("WARN", u"部分引擎未同步：%s" % u"；".join(failed))
            except Exception as e:
                self._log("ERR", u"保存失败：%s" % e)
            win.destroy()

        tk.Button(win, text=u"保存", command=ok, bg=BLUE, fg="white", bd=0,
                  font=("Microsoft YaHei", 10), padx=16, pady=5).pack(pady=14)

    # ---------------- 识别 ----------------
    def _ask_engine_choice(self, detected=u"", reason=u"", after=None):
        u"""人工选择认证体系：石斧/中兴 ZX 或 深澜 Srun。选择写入 preferred_engine，自动流程优先采用。"""
        tk = self.tk
        try:
            w = tk.Toplevel(self.root)
            w.title(u"选择认证引擎 · 匿名者")
            w.configure(bg=BG)
            w.geometry("580x430")
            w.transient(self.root)
            w.grab_set()
            w.lift(); w.focus_force()
        except Exception:
            return
        tk.Label(w, text=u"请选择校园网认证引擎", bg=BG, fg=FG,
                 font=("Microsoft YaHei", 15, "bold")).pack(anchor="w", padx=20, pady=(16, 2))
        tk.Label(w, text=u"选定后写入首选引擎；以后启动/识别即使遇到低置信、证据冲突或已在线认不出体系，也按这个选择自动认证并保活。",
                 bg=BG, fg=DIM, justify="left", wraplength=530,
                 font=("Microsoft YaHei", 8)).pack(anchor="w", padx=20, pady=(0, 6))
        if detected:
            tk.Label(w, text=u"本次自动探测：%s" % (u"石斧 / 中兴 ZX" if detected == "shifu" else
                                                   (u"深澜 Srun" if detected == "srun" else detected))
                               + (u"  ·  %s" % reason if reason else u""),
                     bg=BG, fg=AMBER, justify="left", wraplength=530,
                     font=("Microsoft YaHei", 8)).pack(anchor="w", padx=20, pady=(0, 6))
        cur = str(((self.cfg.get("detect") or {}).get("preferred_engine") or u"")).lower()

        def choose(kind):
            det = self.cfg.setdefault("detect", {})
            det["preferred_engine"] = kind
            det["last_engine"] = kind
            try:
                A.save_cfg(self.cfg)
            except Exception:
                pass
            self._pref_engine = kind
            self.log(u"认证引擎已固定为首选：%s。弱/冲突的自动识别不会再乱切协议。"
                     % (u"石斧 / 中兴 ZX" if kind == "shifu" else u"深澜 Srun"), "OK")
            try:
                w.destroy()
            except Exception:
                pass
            if callable(after):
                after(kind)

        for kind, title, desc, col in (
                ("shifu", u"石斧 / 中兴 ZX（本校已实测）",
                 u"特征：Portal 跳转 auth.*.edu.cn/webauth.do；中兴/石斧网页协议。\n"
                 u"若你的学校门户是 webauth.do、账号来自石斧，选这个。", "#2f8f8f"),
                ("srun", u"深澜 Srun",
                 u"特征：srun_bx1、srun_portal、challenge 接口；深澜认证页。\n"
                 u"仅当学校明确是深澜或已验证 Srun 可用时选这个。", "#5b6fa8")):
            card = tk.Frame(w, bg=BG2, highlightthickness=1, highlightbackground=col)
            card.pack(fill="x", padx=20, pady=6)
            mark = u"   ★ 当前首选" if cur == kind else u""
            tk.Button(card, text=u"%s%s\n%s" % (title, mark, desc), command=lambda k=kind: choose(k),
                      bg=BG2, fg=FG, activebackground=col, activeforeground="#ffffff",
                      bd=0, relief="flat", justify="left", anchor="w", padx=14, pady=10,
                      font=("Microsoft YaHei", 9), cursor="hand2").pack(fill="x")
        tk.Button(w, text=u"暂不选择（不会自动发送任何认证包）", command=w.destroy,
                  bg=GRAY, fg=FG, bd=0, relief="flat", font=("Microsoft YaHei", 8),
                  padx=12, pady=5, cursor="hand2").pack(anchor="w", padx=20, pady=(6, 12))

    def on_choose_engine(self):
        u"""手动切换首选认证引擎；若跑着另一家，先停旧引擎再按新首选重新识别。"""
        def applied(kind):
            if self.busy:
                return
            old = self.engine_kind
            if old and old != kind:
                self.log(u"正在停止原先的首选 %s 引擎，改用 %s…"
                         % (u"深澜" if old == "srun" else u"石斧",
                            u"石斧" if kind == "shifu" else u"深澜"), "WARN")
                try:
                    self.on_stop_engine()
                except Exception:
                    pass
                self.root.after(900, self.on_go)
            else:
                self.log(u"首选已切换为 %s；点「立即识别并登录」即按新首选启动。"
                         % (u"石斧 / 中兴 ZX" if kind == "shifu" else u"深澜 Srun"))
        self._ask_engine_choice(u"", u"", after=applied)

    def on_go(self):
        if self.busy:
            return
        self.busy = True
        self.btn_go.configure(state="disabled", text=A.T(u"识别中") + u"…")
        self._state(u"识别中", AMBER)
        # 跑马灯一开，界面从这一帧开始就是"活的"
        try:
            self.mq.start(u"正在识别")
        except Exception:
            pass
        # 兜底看门狗：worker 以任何方式挂掉，都要把按钮放回来。
        # 【修】以前写死 60 秒，可 budget 允许填到 180 秒 ——
        # 用户填 120 秒时，60 秒就把 busy 复位了，界面提示"超时已恢复"，
        # 可 detect 其实还在跑；他再点一次就变成两路 detect 抢同一个状态。
        # 现在看门狗跟着 budget 走：budget + 20 秒。
        try:
            b = float(self.var_budget.get() or 25)
        except Exception:
            b = 25.0
        b = max(3.0, min(b, 180.0))
        self.root.after(int((b + 20) * 1000), self._watchdog)
        threading.Thread(target=self._detect_worker, daemon=True).start()

    def _watchdog(self):
        if self.busy:
            self.busy = False
            try:
                self.btn_go.configure(state="normal", text=A.T(u"立即识别并登录"))
            except Exception:
                pass
            self._log("WARN", u"识别超时未返回，已恢复按钮（看 startup.log）")

    def _self_domains(self):
        u"""把四处域名线索合成一份交给识别内核。

        【v9.17 修复】以前面板调 detect 时**根本没传 self_domains**，
        所以 config.ini 里那行"自建域名"在 GUI 下从来没生效过 ——
        只有命令行 --selftest 走得到。用户在界面里填了域名、结果一无所获，
        根子在这儿。
        含 * 的占位（***.edu.cn）直接跳过，不能拿它去解析。
        """
        d = self.cfg.get("detect") or {}
        e = self.cfg.get("engines") or {}
        raw = u",".join([d.get("self_domains") or u"",
                         d.get("portal_host") or u"",
                         e.get("srun_portal") or u"",
                         e.get("srun_entry_urls") or u""])
        out = []
        for x in raw.split(","):
            x = (x or u"").strip()
            if not x or "*" in x:
                continue
            if x.lower() not in [y.lower() for y in out]:
                out.append(x)
        return out

    def _detect_worker(self):
        try:
            d = self.cfg["detect"]
            # 输入框是纯文本，用户填了非数字不能把线程炸掉
            try:
                limit = int(float(self.var_limit.get() or d.get("limit", "7") or 7))
            except Exception:
                limit = int(d.get("limit", "7") or 7)
            try:
                budget = float(self.var_budget.get() or d.get("budget", "25") or 25)
            except Exception:
                budget = float(d.get("budget", "25") or 25)
            limit = max(1, min(limit, 30))
            budget = max(3.0, min(budget, 180.0))
            self._keep_phase = ""       # 状态栏交给识别流程，别让 tick 抢文案
            self.log(u"=" * 54)
            self.log(u"开始识别：源 %d 个，总时限 %.0f 秒" % (limit, budget))
            self.log(u"属地 %s   账号 %s" % (d.get("province", u"-"),
                                            A.mask_text(self.cfg["account"]["username"]) or u"(未填)"))

            def prog(i, n, tag):
                self.log(u"[%d/%d] %s" % (i + 1, n, tag))
                # 【线程安全】detect 跑在工作线程里，tkinter 只能在主线程碰。
                # 以前这里直接 mq.set_text(...) -> Canvas delete/create，
                # Windows 上会偶发 "[xcb]"/"Tcl_AsyncDelete" 式静默崩溃。
                txt = u"%d/%d %s" % (i + 1, n, tag)
                try:
                    self.root.after(0, lambda t=txt: self.mq.set_text(t))
                except Exception:
                    pass

            r = A.detect(province=d.get("province", ""),
                         timeout=float(d.get("timeout", "5") or 5),
                         source_ip=self.cfg["advanced"].get("source_ip", ""),
                         limit=limit,
                         gateway=self.cfg["advanced"].get("gateway", ""),
                         do_intranet=self.cfg["advanced"].get("no_intranet", "0") != "1",
                         do_scan=self.cfg["advanced"].get("scan", "0") == "1",
                         no_ssdp=self.cfg["advanced"].get("ssdp", "1") != "1",
                         no_snmp=self.cfg["advanced"].get("snmp", "1") != "1",
                         budget=budget,
                         online_oui=self.cfg["advanced"].get("online_oui", "0") == "1",
                         self_domains=self._self_domains(),
                         progress=prog)
        except Exception as e:
            import traceback
            A.boot(u"识别线程异常：\n" + traceback.format_exc())
            self.log(u"识别异常：%s" % e, "ERR")
            self.root.after(0, self._done, None)
            return
        self.root.after(0, self._done, r)

    def _done(self, r):
        self.busy = False
        try:
            self.mq.stop()
        except Exception:
            pass
        self.btn_go.configure(state="normal", text=A.T(u"立即识别并登录"))
        if not r:
            self._state(u"异常", RED)
            return
        it = r.get("intranet") or {}
        self.log(u"-" * 54)
        self.log(u"结论：%s  置信度 %.0f%%" % (r["label"], r["confidence"] * 100),
                 "OK" if r["system"] in ("srun", "shifu", "online") else "WARN")
        self.log(u"依据：%s" % r["reason"])
        if r.get("already_online"):
            self.log(u"状态：当前已在线（靠认证接口取证判出体系）", "OK")
        for _h in (r.get("local_hints") or [])[:8]:
            self.log(u"线索：%s（%s）" % (_h.get("url") or u"-",
                                         _h.get("why") or u"-"), "INFO")
        if r.get("portal"):
            self.log(u"门户：%s" % r["portal"])
        if it.get("gateway"):
            v = it.get("vendor") or u"-"
            self.log(u"网关：%s   %s   %s" % (it["gateway"], it.get("gateway_mac") or u"-", v))
            rtr = it.get("router") or {}
            if rtr.get("brand"):
                self.log(u"品牌：%s（%s）— 仅作线索，不定案"
                         % (rtr["brand"], rtr.get("source") or u"-"))
            elif rtr.get("cut"):
                self.log(u"品牌：超时放弃（只作线索）", "WARN")
        deep = it.get("scan_deep") or {}
        if deep:
            self.log(u"内网主机 %d 台（按存活证据打分）" % len(deep))
            for ip, rec in sorted(deep.items(), key=lambda x: -x[1]["score"])[:8]:
                ev = u"/".join(u"%s%d" % (k, v) for k, v in rec["evidence"].items())
                self.log(u"  %-15s 分%-3d 口%s  证据 %s%s"
                         % (ip, rec["score"],
                            u",".join(str(p) for p in rec["ports"]) or u"-",
                            ev, (u"  " + rec["name"]) if rec["name"] else ""))
        for iss in r.get("issues") or []:
            self.log(u"诊断：%s" % (A.ISSUE_TEXT.get(iss["code"], iss["code"])), "WARN")
            if iss.get("detail"):
                self.log(u"      " + iss["detail"], "WARN")
        self.log(u"耗时 %.2fs" % r.get("elapsed", 0))

        sysname = r["system"]
        already = bool(r.get("already_online"))
        # ---------------- v9.32：认证体系必须“可验证、可手动选择”，弱/冲突识别不得乱套协议 ----------------
        detected_sys = sysname
        try:
            detected_conf = float(r.get("confidence") or 0)
        except Exception:
            detected_conf = 0.0
        det_reason = u"%s" % (r.get("reason") or u"")
        det = self.cfg.setdefault("detect", {})
        pref = str(det.get("preferred_engine") or u"").strip().lower()
        # 兼容旧版：没有 preferred_engine 时，把已经实际用过的 last_engine 接入为首选。
        if pref not in ("shifu", "srun"):
            pref = str(det.get("last_engine") or u"").strip().lower()
            if pref in ("shifu", "srun"):
                det["preferred_engine"] = pref
                try:
                    A.save_cfg(self.cfg)
                except Exception:
                    pass
        setattr(self, "_pref_engine", pref)
        if pref in ("shifu", "srun"):
            if detected_sys != pref:
                self.log(u"体系判定提醒：本次探测倾向 %s（置信度 %.0f%%，%s），"
                         u"但已验证的首选引擎是 %s；低置信/冲突结果不覆盖人工选择，自动认证按 %s。"
                         % (r.get("label") or detected_sys or u"未知", detected_conf * 100,
                            det_reason, u"石斧" if pref == "shifu" else u"深澜",
                            u"石斧" if pref == "shifu" else u"深澜"), "WARN")
            sysname = pref
        else:
            confident = (detected_sys in ("shifu", "srun") and detected_conf >= 0.85
                         and u"冲突" not in det_reason)
            if confident:
                det["preferred_engine"] = detected_sys
                det["last_engine"] = detected_sys
                try:
                    A.save_cfg(self.cfg)
                except Exception:
                    pass
                self.log(u"首次高置信度识别为 %s（%.0f%%），已记为 preferred_engine，后续不再被弱/冲突结果乱切。"
                         % (u"石斧" if detected_sys == "shifu" else u"深澜", detected_conf * 100), "OK")
                pref = detected_sys
                setattr(self, "_pref_engine", pref)
                sysname = pref
            elif detected_sys in ("shifu", "srun", "unknown", "online"):
                # 没有人工首选、识别又低置信/证据冲突/只知在线：不自动套任何固定协议。
                self.log(u"体系未定案：本次探测 %s（置信度 %.0f%%，%s）。"
                         u"在没有已验证引擎的情况下不自动套用固定协议，请选择石斧或深澜。"
                         % (r.get("label") or detected_sys or u"未知", detected_conf * 100, det_reason), "WARN")
                self._ask_engine_choice(detected_sys, det_reason,
                                        after=lambda kind: self._start_engine(kind))
                return
        if sysname == "online":
            # 认不出是哪家，但确实能上网：不启动引擎，但必须把"查过什么"说清楚。
            # 【v9.17】以前这里只有一句"可能是家用路由"，等于把在线状态当成了
            # "没有认证体系"。现在把取证过的目标数抖出来 —— 是"没查"还是
            # "查了但没中"，用户有权知道。
            _tg = len(r.get("proof_targets") or [])
            _hints = r.get("local_hints") or []
            if _tg > 1 or _hints:
                self._state(u"已能上网 · 未定案（已探 %d 处）" % _tg, GREEN)
                self.log(u"已放通，且已在 %d 处做过主动取证（DNS / 网关 / 后缀推导），"
                         u"仍未命中认证特征。" % _tg, "WARN")
                self.log(u"这通常意味着认证在三层（AC / 网关）完成，网页侧看不到。", "WARN")
                self.log(u"下一步：把学校门户域名填进 config.ini 的 self_domains，"
                         u"再点一次「立即识别并登录」。", "WARN")
            else:
                self._state(u"已能上网（未识别出认证系统）", GREEN)
                self.log(u"当前已放通，但认证接口无响应：可能是家用路由/光猫上游认证。",
                         "WARN")
            # v9.29：已经登录但未主动下线时，网关放通后可能不再吐认证页，单靠网页识别
            # 常常只能得到 online。此时不能就此放弃保活：优先用上次成功的引擎/现有
            # 加密账号库判断真实体系，照常拉起后台引擎；掉线后它会自动重新认证。
            fb = ""
            try:
                fb = str((self.cfg.get("detect") or {}).get("last_engine") or "").strip().lower()
            except Exception:
                fb = ""
            if fb not in ("shifu", "srun"):
                fb = ""
            if not fb:
                try:
                    if os.path.isfile(os.path.join(A.BASE_DIR, "engines", "shifu", "accounts.dat")):
                        fb = "shifu"
                    elif (self.cfg.get("account", {}).get("password_enc") or "").strip():
                        fb = "srun"
                except Exception:
                    fb = ""
            if fb:
                self._state(u"已在线 · %s后台保活中" % (u"深澜" if fb == "srun" else u"石斧"), GREEN)
                self.log(u"当前已在线（常见于上次登录后未主动下线，网页不吐认证页）；"
                         u"按上次/已配置体系 %s 直接拉起后台保活，掉线会自动重连。"
                         % (u"深澜" if fb == "srun" else u"石斧"), "OK")
                self._start_engine(fb)
            else:
                self.log(u"当前已在线，且没有历史引擎/加密账号可判断体系；保持在线，掉线后重新识别。", "WARN")
            return
        if sysname == "ruijie":
            # 能认出来，但没有锐捷引擎 —— 必须说清楚，不能让它看起来"在跑"
            self._state(u"锐捷·缺引擎", AMBER)
            self.log(u"识别到锐捷 ePortal，但本版只内置深澜 / 石斧两个引擎。", "WARN")
            self.log(u"锐捷各校的接口和加密方式不一样（RSA / AES / CAS SSO 都有），"
                     u"没抓到你们网关的实际请求，硬写一套只会全是坑。", "WARN")
            self.log(u"门户：%s —— 把浏览器 F12 里点登录那一下的请求发我，才能对症下药"
                     % (r.get("portal") or u"未定位"), "WARN")
            self._last_fail = {
                "kind": "", "type": "UNKNOWN_PAGE",
                "raw": u"识别为锐捷 ePortal，缺少对应引擎",
                "timeline": [self._tl()],
                "gateway": (it.get("gateway") or ""),
            }
            return
        if sysname in ("srun", "shifu"):
            # 【v9.20】只读模式：体系认出来了，但一包认证报文都不发。
            # 这一分支的存在就是为了"覆盖新版本后启动不被迫重登"：
            # 不拉深澜引擎、不拉石斧子进程，只挂 204 巡检。
            if A.readonly(self.cfg):
                self.engine_kind = sysname
                self._state(u"只读待机（%s）" % (u"深澜" if sysname == "srun" else u"石斧"),
                            DIM)
                self.log(u"只读模式：已认出 %s，但不发认证包。"
                         u"当前%s。" % (u"深澜" if sysname == "srun" else u"石斧",
                                       u"在线，保持现状" if already else
                                       u"不在线 —— 要认证请先在设置里取消勾选「不发认证包」"),
                         "WARN" if not already else "OK")
                self._start_keep()
                return
            # 【v9.3】已在线也要拉起引擎：保活的意义就是"掉线能自动重连"，
            # 不启动的话一旦掉线就没人管了。
            if already:
                self.log(u"当前已在线，仍按 %s 启动保活（掉线会自动重连）…"
                         % (u"深澜" if sysname == "srun" else u"石斧"))
            else:
                self.log(u"按识别结果拉起 %s 引擎…" % (u"深澜" if sysname == "srun" else u"石斧"))
            self._start_engine(sysname)
        else:
            self._state(u"未识别", RED)
            self._last_fail = {
                "kind": "", "type": "UNKNOWN_PAGE",
                "raw": u"识别结论：%s / 依据：%s" % (r.get("label", u"-"),
                                                  r.get("reason", u"-")),
                "timeline": [self._tl()],
                "gateway": (it.get("gateway") or ""),
            }
            self.log(u"点「导出诊断.txt」可以生成一份带结论/建议的报告", "WARN")

    # ---------------- 引擎 ----------------
    def _start_engine(self, kind):
        self._diag_auto_done = False
        # v9.29：记住上次真正启动的认证体系。已在线时网页常常识别不出是哪家，
        # 下次启动据此仍可自动拉起正确的保活引擎。
        try:
            if kind in ("shifu", "srun"):
                self.cfg.setdefault("detect", {})["last_engine"] = kind
                A.save_cfg(self.cfg)
        except Exception:
            pass
        # 【v9.6】起新引擎之前，先把同名的旧实例收掉。
        # 石斧有 Windows 命名互斥体单实例锁：旧托盘版还活着的话，
        # 新的 headless 实例会抢不到锁 —— 以前那套逻辑会去"唤醒"旧实例，
        # 于是又弹出一个它的面板，白白多一个窗口。
        # 这里先清场，保证场上永远只有一个我们管理的 headless 实例。
        try:
            old = A.kill_engine_processes(kind)
            if old:
                self.log(u"先收掉了 %d 个残留的 %s 实例（避免单实例锁冲突）"
                         % (len(old), u"石斧" if kind == "shifu" else u"深澜"), "WARN")
                # taskkill /f 是同步的，返回即已死；不额外 sleep，
                # 免得主线程卡在这里让跑马灯顿一下。
        except Exception:
            pass

        # 先把账号同步到引擎。同步失败（没填账号）绝不能继续拉引擎：
        # 石斧此时没有可见控制台，会弹一个 Windows 消息框
        # "还没有可用的上网账号"，看起来就像"点一下弹出两个窗口"。
        ok, msg = (False, u"")
        try:
            if kind == "srun":
                # v9.16：深澜内嵌，账号直接从 cfg 读进 SrunEngine，
                # 不再往 engines/srun/config.ini 里写任何凭据。
                ok, msg = True, u"内嵌模式（不落盘凭据）"
            else:
                # v9.26：若加密账号库已有账号（可能启用了多账号/随机/顺序回退），
                # 绝不能用根配置里的单个旧账号把它覆盖回去。
                rep_acc = A.shifu_admin(["--accounts-json"], timeout=15)
                if rep_acc.get("ok") and rep_acc.get("items"):
                    ok, msg = True, u"石斧加密账号库（%d 个账号）" % len(rep_acc["items"])
                else:
                    ok, msg = A.sync_account(kind, self.cfg)
        except Exception as e:
            ok, msg = False, u"%s" % e
        if not ok:
            self.log(u"没启动引擎：%s。先点「改账号/密码」把账号填上。" % msg, "ERR")
            self._state(u"待填账号", AMBER)
            return

        if kind == "shifu":
            try:
                # 【v9.6】改用 --headless：石斧不再建自己的窗口、也不建托盘，
                # 认证循环的日志走 stdout 直接回显到这个面板。
                # 以前用 --autostart，没装 pystray 时它会 panel.show()，
                # 于是"点一下弹出两个窗口"。
                cmd, work = A.engine_cmd("shifu", ["--headless", "--no-detach"])
                if not cmd:
                    self.log(u"找不到石斧引擎（ShifuAuth.py / ShifuAuth.exe 都没有）", "ERR")
                    self._state(u"引擎缺失", RED)
                    return
                # 【v9.22 乱码修复】两头都做：
                #   1) env 里塞 PYTHONIOENCODING/PYTHONUTF8，让子进程吐 UTF-8
                #   2) 读的时候**读字节**，由 _pump 自己判编码
                # 只做 1 不行：老版本 Python / PyInstaller 打的 exe 未必认；
                # 只做 2 也行，但先让子进程吐对的编码更省事。
                # 绝对不能像以前那样 encoding="utf-8", errors="replace" ——
                # 那等于把"可能是 GBK"这件事判死，拿到手就是一片 ▯。
                env = os.environ.copy()
                env["PYTHONIOENCODING"] = "utf-8"
                env["PYTHONUTF8"] = "1"
                env["PYTHONUNBUFFERED"] = "1"
                self.proc = subprocess.Popen(
                    cmd,
                    cwd=work, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, bufsize=-1, env=env)
                self.engine_kind = "shifu"
                self._state(u"石斧运行中", GREEN)
                self._start_keep()
                self.log(u"石斧已启动（--headless），认证日志回显在本窗口，"
                         u"不会再弹第二个窗。", "OK")
                self._refresh_stop_btn()
                threading.Thread(target=self._pump, daemon=True).start()
                threading.Thread(target=self._watch_engine, args=("shifu",),
                                 daemon=True).start()
            except Exception as e:
                self.log(u"石斧启动失败：%s" % e, "ERR")
            return

        self._start_srun()

    # ---------------- v9.16：深澜内嵌（不拉子进程） ----------------

    def _load_srun_core(self):
        u"""把 engines/srun/SrunCore.py 导进来。

        不放在文件顶部 import：SrunCore 依赖 ssl/urllib 这些重模块，
        用户只用石斧时没必要加载；而且找不到文件时要能给出人话提示，
        不是一句 ImportError 了事。
        """
        import importlib
        d = os.path.join(A.BASE_DIR, "engines", "srun")
        if d not in sys.path:
            sys.path.insert(0, d)
        if "SrunCore" in sys.modules:
            return importlib.reload(sys.modules["SrunCore"])
        return importlib.import_module("SrunCore")

    def _start_srun(self):
        u"""v9.16：深澜改成在融合层进程里跑。

        原来 srun 是独立子进程 + 独立面板 + 独立托盘 + 独立配置文件，
        等于同一套外壳写了两遍。现在只保留协议核，外层统一走这里：
        单实例、托盘、加密、配置界面都只有一份。
        """
        acc = self.cfg.get("account", {}) or {}
        user = (acc.get("username") or "").strip()
        pwd = (acc.get("password") or "").strip()
        if not user or not pwd:
            self.log(u"没启动：深澜需要账号和密码。先点「改账号/密码」。", "ERR")
            self._state(u"待填账号", AMBER)
            return
        try:
            core = self._load_srun_core()
        except Exception as e:
            self.log(u"加载 SRUN 引擎核失败（engines/srun/SrunCore.py）：%s" % e, "ERR")
            self._state(u"引擎缺失", RED)
            return

        eng = self.cfg.get("engines", {}) or {}
        det = self.cfg.get("detect", {}) or {}
        opts = {
            "portal": eng.get("srun_portal", ""),
            "ac_id": eng.get("srun_ac_id", ""),
            "suffix": eng.get("srun_suffix", ""),
            "double_stack": eng.get("srun_double_stack", "0"),
            "local_ip": eng.get("srun_local_ip", ""),
            "otp": eng.get("srun_otp", "0"),
            "entry_urls": eng.get("srun_entry_urls", ""),
            "timeout": det.get("timeout", "5") or "5",
            "tls_verify": eng.get("srun_tls_verify", "1"),
        }
        self._stop_srun()
        self._srun_stop = threading.Event()
        try:
            self._srun = core.SrunEngine(
                user, pwd, opts,
                on_log=lambda lv, m: self.root.after(
                    0, lambda m=m: self.log(u"[深澜] " + m)),
                on_state=lambda st, d: self.root.after(
                    0, lambda st=st, d=d: self._srun_state(st, d)))
        except Exception as e:
            self.log(u"SRUN 引擎初始化失败：%s" % e, "ERR")
            self._state(u"引擎异常", RED)
            return

        self.engine_kind = "srun"
        self._state(u"深澜运行中", GREEN)
        self._refresh_stop_btn()
        self.log(u"深澜已切换为内嵌模式（v9.16）：协议核在本进程里跑，"
                 u"单实例/托盘/加密/配置全部复用融合层。", "OK")
        threading.Thread(target=self._srun_loop, name="srun-main",
                         daemon=True).start()
        threading.Thread(target=self._srun_hb, name="srun-hb",
                         daemon=True).start()

    def _srun_state(self, st, detail=""):
        if st == "ONLINE":
            self._recon_n = 0
            self._recon_ready_at = 0.0
            self._state(u"深澜在线", GREEN)
            if detail:
                self.log(u"[深澜] 已上线 %s" % detail, "OK")
        elif st == "FAIL":
            self._state(u"深澜认证失败", RED)
            self.log(u"[深澜] 认证失败：%s" % detail, "ERR")

    def _srun_loop(self):
        u"""主循环：204 探测判定通不通，不通才让引擎去认证。

        为什么不是"每轮都重新登录"：登录是有代价的，撞上风控就是锁号。
        只有 204 三重校验判定确实不通，才动手。
        """
        stop = self._srun_stop
        eng = self._srun
        first = True
        while not stop.is_set():
            try:
                ok, src, hij = A.is_online(4.0)
            except Exception:
                ok, src, hij = False, "", ""
            if stop.is_set():
                break
            if ok:
                if first:
                    self.root.after(0, lambda s=src: self.log(
                        u"[深澜] 在线校验通过（%s 204）" % s, "OK"))
                first = False
            else:
                first = False
                why = hij or u"探测不通"
                self.root.after(0, lambda w=why: self.log(
                    u"[深澜] 判定离线（%s），开始认证" % w, "WARN"))
                self.root.after(0, lambda: self._state(u"深澜认证中", AMBER))
                try:
                    r = eng.ensure_online()
                    if not r.get("ok"):
                        self.root.after(0, lambda r=r: self.log(
                            u"[深澜] 认证未成功 [%s] %s"
                            % (r.get("action", "-"), r.get("reason", "")), "ERR"))
                except Exception as e:
                    self.root.after(0, lambda e=e: self.log(
                        u"[深澜] 认证线程异常：%s" % e, "ERR"))
            # v9.14 的唤醒守卫继续生效：合盖唤醒后本轮作废，不雪崩
            if A.AWAKEN.sleep(60):
                continue

    def _srun_hb(self):
        u"""后台心跳线程：防止网关按"长时间无流量"把人踢掉。

        只发外网 GET，不碰认证接口 —— 心跳把认证接口敲热了同样会触发风控。
        """
        stop = self._srun_stop
        while not stop.is_set():
            if A.AWAKEN.sleep(180):
                continue
            if stop.is_set():
                break
            try:
                hb_ok, ms = A.heartbeat(5.0)
                self.root.after(0, lambda ok=hb_ok, ms=ms: self.log(
                    u"[深澜] 心跳 %s（%s ms）"
                    % (u"通" if ok else u"失败", ms), "" if hb_ok else "WARN"))
            except Exception:
                pass

    def _stop_srun(self):
        ev = getattr(self, "_srun_stop", None)
        if ev is not None:
            try:
                ev.set()
            except Exception:
                pass
        self._srun = None

    def _srun_alive(self):
        ev = getattr(self, "_srun_stop", None)
        return ev is not None and not ev.is_set()


    def _watch_engine(self, kind):
        u"""引擎起来 2 秒后回看一眼：秒退的要说清楚原因，别让人以为跑着呢。"""
        pr = self.proc
        if not pr:
            return
        for _ in range(20):
            if pr.poll() is not None:
                break
            time.sleep(0.1)
        if pr.poll() is None:
            return
        rc = pr.returncode
        self.log(u"%s 引擎起来后立刻退出（返回码 %s）。常见原因：已经有实例在跑、"
                 u"互斥体被占、或缺 requests。先看引擎目录下的 auth.log。"
                 % (u"石斧" if kind == "shifu" else u"深澜", rc), "WARN")
        if self.proc is pr:
            self.proc = None
            self.engine_kind = None
        self.root.after(0, self._refresh_stop_btn)
        self.root.after(0, lambda: self._state(u"引擎已退出", AMBER))

    def _refresh_stop_btn(self):
        try:
            alive = bool(self.proc) or self._srun_alive()
            self.btn_stop.configure(state="normal" if alive else "disabled")
        except Exception:
            pass

    # ---------------- v9.26：一键「自动Wifi连接」 ----------------
    def _load_wifi_runtime(self):
        u"""懒加载 wifi_guard 与本进程内嵌的 ShifuAuth 适配器（后台线程调用）。"""
        if self._wifi_module is None:
            import wifi_guard as _wg
            self._wifi_module = _wg
        if self._shifu_module is None:
            import importlib.util
            path = os.path.join(A.BASE_DIR, "engines", "shifu", "ShifuAuth.py")
            name = "anon_shifu_wifi_runtime"
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[name] = mod
            spec.loader.exec_module(mod)
            self._shifu_module = mod
        return self._wifi_module, self._shifu_module

    # ---------------- v9.28：首次运行选 SSID / 有线自动忽略 ----------------
    def _wifi_guard_config_path(self):
        return os.path.join(A.BASE_DIR, "engines", "shifu", "wifi_guard.json")

    def _wifi_guard_targets_configured(self):
        try:
            import wifi_guard as _wg
            opts = _wg.load_config(self._wifi_guard_config_path())
            return bool([x for x in (opts.get("target_ssids") or []) if str(x).strip()])
        except Exception:
            return False

    def _detect_uplink_medium(self):
        try:
            import wifi_guard as _wg
            return _wg.detect_connection_medium()
        except Exception as e:
            return {"kind": "none", "interface": "", "ssid": "", "bssid": "",
                    "reason": u"检测上行失败：%s" % e}

    def _auto_start_entry(self):
        u"""启动一键入口：有线忽略自动 Wi-Fi；无线首次必须选目标 SSID；已配置直接全自动。"""
        med = self._detect_uplink_medium()
        kind = med.get("kind")
        if kind == "wired":
            self._log("INFO", u"检测到有线/其它上行（%s），忽略自动 Wi-Fi 连接，直接进入认证流程"
                      % (med.get("reason") or u"非无线"))
            self.on_go()
            return
        wireless = (kind == "wifi") or (kind == "none" and med.get("interface"))
        if not wireless:
            self._log("WARN", u"未检测到无线网卡或可用上行（%s），跳过自动 Wi-Fi 选择，直接检测 Portal"
                      % (med.get("reason") or u"未知"))
            self.on_go()
            return
        if self._wifi_guard_targets_configured():
            self.on_go()
            return
        self._log("WARN", u"检测到 Wi-Fi 上行，但还没有选择目标校园网 SSID。请先选择一次；之后启动会自动连接认证。")
        self._open_ssid_chooser(on_saved=self.on_go)

    def _open_ssid_chooser(self, on_saved=None):
        u"""首次运行/未配置时的校园网 SSID 选择器（扫描真实周边 Wi-Fi，可多选）。"""
        try:
            import wifi_guard as _wg
            aps = _wg.scan_aps()
        except Exception as e:
            self._log("ERR", u"扫描 Wi-Fi 失败：%s" % e)
            return
        best = {}
        for ap in aps:
            ssid = (ap.get("ssid") or u"").strip()
            if not ssid:
                continue
            key = _wg.normalize_ssid(ssid)
            old = best.get(key)
            if old is None or (ap.get("rssi") or 0) > (old.get("rssi") or 0):
                best[key] = {"ssid": ssid, "rssi": ap.get("rssi") or 0,
                             "band": ap.get("band") or "2.4"}
        items = sorted(best.values(), key=lambda x: x["rssi"], reverse=True)
        tk = self.tk
        win = tk.Toplevel(self.root)
        win.title(u"首次设置 · 选择要自动连接的校园网 Wi-Fi")
        win.configure(bg=BG)
        win.geometry("520x560")
        win.transient(self.root)
        try:
            win.grab_set()
        except Exception:
            pass
        tk.Label(win, text=u"选择校园网 Wi-Fi（可多选）", bg=BG, fg=FG,
                 font=("Microsoft YaHei", 15, "bold")).pack(anchor="w", padx=20, pady=(16, 2))
        tk.Label(win, text=u"首次运行需要你指定目标校园网 SSID。之后点「自动Wifi连接」或启动程序，会优先连接所选校园网；"
                           u"若当前是网线/其它上行，则忽略自动 Wi-Fi。",
                 bg=BG, fg=DIM, justify="left", wraplength=480,
                 font=("Microsoft YaHei", 8)).pack(anchor="w", padx=20, pady=(0, 8))
        box = tk.Frame(win, bg=BG2, highlightthickness=1, highlightbackground=BORDER_COLOR)
        box.pack(fill="both", expand=True, padx=20, pady=(0, 8))
        if not items:
            tk.Label(box, text=u"未扫描到可用 Wi-Fi。请确认无线网卡已开启后重试。", bg=BG2, fg=AMBER,
                     font=("Microsoft YaHei", 9)).pack(anchor="w", padx=12, pady=14)
        lb = tk.Listbox(box, selectmode="extended", bg=INPUT_BG, fg=FG, bd=0,
                        highlightthickness=0, selectbackground=BLUE, selectforeground="#ffffff",
                        font=("Consolas", 11), activestyle="none")
        lb.pack(fill="both", expand=True, padx=8, pady=8)
        current_ssid = u""
        try:
            med = self._detect_uplink_medium()
            if med.get("kind") == "wifi":
                current_ssid = med.get("ssid") or u""
        except Exception:
            pass
        for i, it in enumerate(items):
            mark = u"  ★当前已连接" if current_ssid and _wg.normalize_ssid(current_ssid) == _wg.normalize_ssid(it["ssid"]) else u""
            lb.insert("end", u"  %-30s   信号 %3d%%   %s%s" % (it["ssid"], int(it["rssi"]), it["band"], mark))
            if mark:
                lb.selection_set(i)
        pwrow = tk.Frame(win, bg=BG)
        pwrow.pack(fill="x", padx=20, pady=(0, 4))
        tk.Label(pwrow, text=u"Wi-Fi 密码（可选）", bg=BG, fg=DIM,
                 font=("Microsoft YaHei", 8)).pack(side="left")
        v_pw = tk.StringVar()
        tk.Entry(pwrow, textvariable=v_pw, show=u"●", bg=INPUT_BG, fg=FG, bd=0,
                 insertbackground=INPUT_INSERT, width=26,
                 highlightthickness=1, highlightbackground=BORDER_COLOR).pack(side="left", padx=8, ipady=3)
        tk.Label(pwrow, text=u"留空=用 Windows 已保存配置", bg=BG, fg=DIM,
                 font=("Microsoft YaHei", 8)).pack(side="left")
        hint = tk.Label(win, text=u"", bg=BG, fg=AMBER, font=("Microsoft YaHei", 8))
        hint.pack(anchor="w", padx=22)
        btns = tk.Frame(win, bg=BG)
        btns.pack(fill="x", padx=20, pady=(6, 14))

        def save_choice():
            sel = list(lb.curselection())
            ssids = [items[i]["ssid"] for i in sel if 0 <= i < len(items)]
            if not ssids:
                hint.configure(text=u"请至少选择一个校园网 Wi-Fi（可按住 Ctrl 多选）", fg=RED)
                return
            try:
                cfgp = self._wifi_guard_config_path()
                opts = _wg.load_config(cfgp)
                opts["target_ssids"] = ssids
                opts["prefer_campus_when_online"] = True
                pw = v_pw.get()
                if pw:
                    opts["wifi_password"] = pw
                if not _wg.save_config(cfgp, opts):
                    raise RuntimeError(u"写入 wifi_guard.json 失败")
            except Exception as e:
                hint.configure(text=u"保存失败：%s" % e, fg=RED)
                return
            self._log("OK", u"已保存目标校园网 SSID：%s（下次启动/点自动Wifi连接直接生效）"
                      % u"、".join(ssids))
            try:
                win.destroy()
            except Exception:
                pass
            if callable(on_saved):
                on_saved()

        tk.Button(btns, text=u"保存并自动连接", command=save_choice, bg=BLUE, fg="#ffffff",
                  bd=0, relief="flat", font=("Microsoft YaHei", 10, "bold"),
                  padx=18, pady=6, cursor="hand2").pack(side="right")
        tk.Button(btns, text=u"稍后再说", command=win.destroy, bg=GRAY, fg=FG, bd=0,
                  relief="flat", font=("Microsoft YaHei", 9), padx=16, pady=6,
                  cursor="hand2").pack(side="right", padx=8)
        try:
            win.protocol("WM_DELETE_WINDOW", win.destroy)
        except Exception:
            pass

    def on_wifi_auto(self):
        u"""按钮：自动扫描/优选/切换校园网 → Portal 认证 → 204 复验。

        使用系统已保存的 Wi-Fi profile（wifi_guard.json 的 wifi_password 留空），
        不要求管理员；只有用户在 wifi_guard.json 填了 Wi-Fi 密码才会走临时 profile。
        即使 Windows 已连上手机热点并在线，也会优先切回扫描到的校园网 SSID。
        """
        if self._wifi_busy:
            self._log("WARN", u"[Wi-Fi Guard] 自动连接正在进行，请稍候…")
            return
        med = self._detect_uplink_medium()
        if med.get("kind") == "wired":
            self._log("INFO", u"[Wi-Fi Guard] 检测到有线/其它上行（%s），无需自动 Wi-Fi，忽略本次点击。"
                      % (med.get("reason") or u"非无线"))
            return
        wireless = (med.get("kind") == "wifi") or (med.get("kind") == "none" and med.get("interface"))
        if not wireless:
            self._log("WARN", u"[Wi-Fi Guard] 未检测到无线网卡或可用上行：%s" % (med.get("reason") or u"未知"))
            return
        if not self._wifi_guard_targets_configured():
            self._log("INFO", u"[Wi-Fi Guard] 还没有选择校园网 SSID，请先在弹出列表里选择目标 Wi-Fi（可多选）。")
            self._open_ssid_chooser(on_saved=self.on_wifi_auto)
            return
        user = (self.cfg.get("account", {}).get("username") or "").strip()
        pwd = self.cfg.get("account", {}).get("password") or ""
        if not user or not pwd:
            has_store = False
            try:
                rr = A.shifu_admin(["--accounts-json"], timeout=12)
                has_store = bool(rr.get("ok") and rr.get("items"))
            except Exception:
                has_store = False
            if not has_store:
                self._log("WARN", u"[Wi-Fi Guard] 先填写校园网账号密码，再点「自动Wifi连接」。")
                try:
                    self._ask_account(False)
                except Exception:
                    pass
                return
        self._wifi_busy = True
        self._log("INFO", u"[Wi-Fi Guard] 一键自动连接开始：在线判定 → 目标校园网优选 → 连接/锁定 → 认证 → 204 复验")
        try:
            self._state(u"Wi-Fi 自动连接中", BLUE)
        except Exception:
            pass

        def run():
            rep = None
            try:
                wg, sa = self._load_wifi_runtime()
                conf_path = os.path.join(A.BASE_DIR, "engines", "shifu", "wifi_guard.json")
                opts = wg.load_config(conf_path)
                # 按钮模式强制启用“优先校园网”：即使当前在线来自个人热点，
                # 只要扫描到目标校园网也会切回；没有目标则保留现有网络。
                opts["prefer_campus_when_online"] = True
                opts["account"] = user
                opts["password"] = pwd
                eng_cfg = sa.load_config() or {}
                client = sa.PortalClient(eng_cfg, username=user, password=pwd)
                try:
                    # v9.27：接上石斧加密账号库与多账号策略，按钮认证使用“当前选中的账号对”，
                    # 不再使用根配置里可能过期的旧用户名/旧密码。
                    client.accounts_store = sa.AccountsStore()
                    client.attach_settings(sa.Settings())
                    pairs = client._account_candidates()
                    if pairs:
                        client.username, client.password = pairs[0]
                        opts["account"], opts["password"] = pairs[0]
                except Exception:
                    pass

                def cb(**ctx):
                    if A.readonly(self.cfg):
                        return {"ok": False, "engine": "shifu",
                                "message": u"只读模式已开启，不发送认证包", "code": "READONLY"}
                    return client._wifi_guard_login_cb(**ctx)

                rep = wg.run_once(opts, log_func=lambda m: self.log(m, "INFO"),
                                  login_callback=cb)
                if rep.verified_online:
                    self.log(u"[Wi-Fi Guard] %s" % rep.message, "OK")
                    self.root.after(0, lambda: self._state(u"在线 · 自动连接成功", GREEN))
                else:
                    self.log(u"[Wi-Fi Guard] 未完成：%s" % (rep.message or u"未知原因"), "WARN")
                    self.root.after(0, lambda: self._state(u"Wi-Fi 未连接成功", AMBER))
            except Exception as e:
                self.log(u"[Wi-Fi Guard] 自动连接异常：%s" % e, "ERR")
                self.root.after(0, lambda: self._state(u"Wi-Fi 自动连接异常", RED))
            finally:
                self._wifi_busy = False

        threading.Thread(target=run, name="wifi-auto-once", daemon=True).start()

    def on_engine_panel(self):
        # 没拉起过引擎时，先问开哪一家；识别过后直接开对应的那家
        target = self.engine_kind
        if not target:
            try:
                from tkinter import messagebox
                if messagebox.askyesno(u"引擎完整面板",
                                       u"还没识别出引擎。\n点「是」= 石斧 / 中兴 ZX\n点「否」= 深澜 Srun"):
                    target = "shifu"
                else:
                    target = "srun"
            except Exception:
                target = "srun"
        ok, msg, pr = A.launch_engine_panel(target, self.cfg, sync=True)
        if ok:
            self.panel_proc = pr
            self.log(u"已打开 %s 完整面板（多账号/导出 CSV/设置/统计）。" % msg, "OK")
        else:
            self.log(u"面板打开失败：%s" % msg, "ERR")

    def on_stop_engine(self):
        self._stop_keep()
        if self.engine_kind == "srun" and self._srun_alive():
            self._stop_srun()
            self._finish_stop(["srun"], u"内嵌 SRUN 线程已停（协议核无残留进程）")
            return
        u"""停止引擎：先礼后兵。

        以前是直接 terminate → kill，"停止"看着快，但引擎那边的会话没注销、
        单实例锁没删、session_report 没落盘，下次连上还得等服务器超时。
        现在走 quit.flag 协议：
          0~6 秒  只等，让引擎自己收尾（落报告、删锁、注销会话）
          6 秒    升级 terminate（句柄还在就按句柄，句柄没了就跳过）
          9 秒    才 taskkill 兜底
        """
        kinds = [self.engine_kind] if self.engine_kind else ["srun", "shifu"]
        sent = []
        for k in kinds:
            try:
                if A.request_engine_quit(k, u"用户在面板点了停止引擎"):
                    sent.append(k)
            except Exception as e:
                self.log(u"发送停止请求失败（%s）：%s" % (k, e), "WARN")
        if sent:
            self.log(u"已发送停止请求（quit.flag），等引擎自己收尾…", "WARN")
        else:
            self.log(u"没找到在跑的引擎，直接清理残留。", "WARN")
        self._state(u"停止中", AMBER)
        self.root.after(400, lambda: self._stop_poll(kinds, 0))

    def _stop_poll(self, kinds, ticks):
        u"""停止引擎的轮询器。每 0.5 秒一档，先等后杀。"""
        alive = []
        for k in kinds:
            try:
                alive += A.engine_pids_alive(k)
            except Exception:
                pass
        if not alive:
            self._finish_stop(kinds, u"引擎已自己退出（干净收尾）")
            return
        if ticks == 12:
            self.log(u"引擎 6 秒还没退，升级为 terminate", "WARN")
            try:
                if self.proc and self.proc.poll() is None:
                    self.proc.terminate()
            except Exception:
                pass
        if ticks >= 18:
            killed = []
            for k in kinds:
                try:
                    killed += A.kill_engine_processes(k)
                except Exception as e:
                    self.log(u"兜底清理失败（%s）：%s" % (k, e), "WARN")
            self._finish_stop(
                kinds,
                (u"强制清理 %d 个残留进程" % len(killed)) if killed
                else u"进程已不在，标记已清理")
            return
        self.root.after(500, lambda: self._stop_poll(kinds, ticks + 1))

    def _finish_stop(self, kinds, note):
        for k in kinds:
            try:
                A.clear_engine_quit(k)
            except Exception:
                pass
        self._stop_srun()
        self.proc = None
        self.engine_kind = None
        self._refresh_stop_btn()
        self._state(u"待机", AMBER)
        self.log(u"已停止：%s" % note, "WARN")

    def _pump(self):
        u"""把一个引擎的 stdout 逐行回显到日志区。

        深澜和石斧现在都走 --headless，两家共用这一条泵，
        前缀按 engine_kind 切换 —— 一个窗口里能看到两家的实时日志。
        """
        pr = self.proc
        if not pr or not pr.stdout:
            return
        tag = u"[石斧]" if self.engine_kind == "shifu" else u"[深澜]"
        try:
            for raw in pr.stdout:
                # 容错解码：UTF-8 -> GB18030 -> UTF-16 -> 按汉字比例挑
                # Win7 上子进程默认 cp936，硬按 UTF-8 解就是满屏 ▯
                line = A.smart_decode(raw or b"").rstrip()
                if line:
                    # v9.23：引擎倒计时走"原地刷新"协议。
                    # 带 @@MARQ@@ 前缀的行只改底部跑马灯，不进日志区 ——
                    # 否则 25 秒倒计时就是 25 行，把真正的报错全顶出屏幕。
                    if line.startswith(u"@@MARQ@@"):
                        txt = line[len(u"@@MARQ@@"):].strip()
                        self.root.after(0, lambda t=txt, g=tag:
                                        self._marquee_engine(t, g))
                        continue
                    self.log(tag + u" " + line)
                    self._sniff_failure(line)
        except Exception:
            pass
        try:
            rc = pr.wait(timeout=1)
        except Exception:
            rc = 0
        self.log(tag + u" 进程结束，返回码 %s" % rc, "WARN")

    def _marquee_engine(self, txt, tag):
        u"""引擎传来的倒计时贴到底部跑马灯：原地改，不占日志行、不卡界面。"""
        try:
            if not txt:
                self.mq.stop()
                return
            full = u"%s %s" % (tag, txt)
            if not self.mq.running:
                self.mq.start(full)
            else:
                self.mq.set_text(full)
        except Exception:
            pass

    # ---------------- 诊断 / 扫描 ----------------
    def on_diag(self):
        if self.busy:
            return
        self.busy = True
        self._state(u"诊断中", AMBER)
        try:
            self.mq.start(u"网络诊断")
        except Exception:
            pass
        self.root.after(120000, self._watchdog)
        threading.Thread(target=self._diag_worker, daemon=True).start()

    def _diag_worker(self):
        try:
            self.log(u"=" * 54)
            self.log(u"网络诊断")
            miss = A.missing_deps()
            self.log(u"依赖：%s" % (u"缺 " + u", ".join(miss) if miss else u"全齐"),
                     "WARN" if miss else "OK")
            gw = self.cfg["advanced"].get("gateway", "") or A.default_gateway()
            self.log(u"默认网关：%s" % (gw or u"没读到"), "INFO" if gw else "WARN")
            if gw:
                info = A.probe_intranet_gateway(gw, timeout=3.0)
                self.log(u"网关 HTTP：%s" % (info.get("base") or u"不响应"),
                         "OK" if info.get("base") else "WARN")
                if info.get("title"):
                    self.log(u"网关标题：%s" % info["title"])
                mac = A.arp_table().get(gw, "")
                self.log(u"网关 MAC：%s" % (mac or u"ARP 里没有"))
                if mac:
                    self.log(u"MAC 厂商：%s" % (A.oui_vendor(mac) or u"库里没有"))
            for name, url in ((u"政府门户", "http://www.gov.cn/"),
                              (u"百度", "http://www.baidu.com/")):
                t0 = time.time()
                r = A.http_probe(url, timeout=4.0)
                ms = (time.time() - t0) * 1000
                if r.get("err"):
                    self.log(u"%s：不通（%s）" % (name, r["err"]), "WARN")
                else:
                    self.log(u"%s：HTTP %s，%.0fms" % (name, r.get("status"), ms),
                             "OK")
            c = A.oui_table_size()
            self.log(u"厂商库：24位 %d / 28位 %d / 36位 %d" % (c[6], c[7], c[9]))
        except Exception as e:
            import traceback
            A.boot(u"诊断线程异常：\n" + traceback.format_exc())
            self.log(u"诊断异常：%s" % e, "ERR")
        finally:
            self.busy = False
            try:
                self.root.after(0, self.mq.stop)
            except Exception:
                pass
            self.root.after(0, lambda: self._state(u"待机", AMBER))

    # ---------------- 失败取证 / 诊断.txt ----------------
    # 引擎在 --headless 下把认证过程打到 stdout，这里顺手嗅一遍。
    # 只记"网关明确拒绝"这一类；超时/结果未知不记，免得误报。
    _FAIL_KEYS = (u"密码", u"认证失败", u"登录失败", u"拒绝", u"欠费", u"锁定",
                  u"已在线", u"认证被拒", "password", "auth fail", "login fail",
                  "denied", "invalid", "error code", "errcode")

    def _sniff_failure(self, line):
        low = (line or u"").lower()
        if not low:
            return
        if not any(k in low for k in self._FAIL_KEYS):
            return
        et = A.classify_failure(line, None, "")
        if et in ("UNKNOWN", "ONLINE_ALREADY"):
            return
        gw = ""
        try:
            gw = (self.cfg["advanced"].get("gateway") or u"").strip()
        except Exception:
            pass
        self._last_fail = {
            "kind": self.engine_kind or "",
            "type": et,
            "raw": line,
            "timeline": [self._tl()],
            "gateway": gw,
        }
        # 自动落一份：用户根本不知道该点哪个按钮，等他来点就晚了
        if not self._diag_auto_done:
            self._diag_auto_done = True
            self._emit_diag(u"检测到认证被拒，已自动生成诊断文件")

    def _tl(self):
        u"""把当前状态压成一行时间线，供诊断文件用。"""
        try:
            st = self.lb_state.cget("text").replace(u"● ", u"")
        except Exception:
            st = u"-"
        return (u"当前状态", st, None)

    def _emit_diag(self, why=u""):
        f = self._last_fail or {
            "kind": self.engine_kind or "", "type": "UNKNOWN",
            "raw": u"没有捕获到失败响应，这是手动导出的快照",
            "timeline": [self._tl()], "gateway": "",
        }
        try:
            acct = self.cfg["account"].get("username", "")
        except Exception:
            acct = ""
        path = A.write_diag_report(
            kind=f.get("kind", ""), error_type=f.get("type", "UNKNOWN"),
            error_raw=f.get("raw", ""), timeline=f.get("timeline") or [],
            gateway=f.get("gateway", ""), account=acct,
            extra=u"版本 %s / 语言 %s / 引擎 %s" % (A.VERSION, A.lang(),
                                                  self.engine_kind or u"-"))
        if not path:
            self.log(u"诊断文件写入失败（目录只读？换成放到桌面再试）", "ERR")
            return None
        if why:
            self.log(why, "WARN")
        self.log(u"诊断文件：%s" % path, "OK")
        self.log(u"第一段是结论、第二段是建议；第三段可直接整段发给作者，密码已脱敏")
        return path

    def on_diag_txt(self):
        u"""手动导出诊断.txt。没有失败记录也允许点 —— 导的是当前状态快照。"""
        path = self._emit_diag()
        if not path:
            return
        try:
            d = os.path.dirname(path)
            if os.name == "nt":
                os.startfile(d)
            else:
                subprocess.Popen(["xdg-open", d], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        except Exception:
            pass

    def on_diag_bundle(self):
        u"""一键生成诊断包。

        用户报"认证失败"时，以前只能让他进文件夹翻 auth.log，
        十次有九次翻不到。现在点一下就生成一个能直接发微信的 txt，
        环境/依赖/网关/探测链路/引擎日志尾部全在里面，密码是脱敏的。
        """
        if self.busy:
            return
        self.busy = True
        self._state(u"打包诊断", AMBER)
        try:
            self.mq.start(u"生成诊断包")
        except Exception:
            pass
        self.root.after(120000, self._watchdog)
        threading.Thread(target=self._diag_bundle_worker, daemon=True).start()

    def _diag_bundle_worker(self):
        try:
            self.log(u"=" * 54)
            self.log(u"正在生成诊断包…（会重跑一次轻量识别，约 15 秒）")
            path, text = A.build_diag_bundle()
            if not path:
                self.log(u"生成失败：%s" % text, "ERR")
                return
            kb = len(text.encode("utf-8")) / 1024.0
            self.log(u"已生成：%s（%.1f KB）" % (os.path.basename(path), kb), "OK")
            self.log(u"内容不含明文密码，整份发出去即可")
            # 顺手把所在目录打开，用户不用自己去翻
            try:
                if os.name == "nt":
                    os.startfile(os.path.dirname(path))
                else:
                    subprocess.Popen(["xdg-open", os.path.dirname(path)],
                                     stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
            except Exception:
                pass
        except Exception as e:
            import traceback
            A.boot(u"诊断包线程异常：\n" + traceback.format_exc())
            self.log(u"诊断包异常：%s" % e, "ERR")
        finally:
            self.busy = False
            try:
                self.root.after(0, self.mq.stop)
            except Exception:
                pass
            self.root.after(0, lambda: self._state(u"待机", AMBER))

    def on_scan(self):
        if self.busy:
            return
        self.busy = True
        self._state(u"扫描中", AMBER)
        try:
            self.mq.start(u"内网扫描")
        except Exception:
            pass
        self.root.after(180000, self._watchdog)
        threading.Thread(target=self._scan_worker, daemon=True).start()

    def _scan_worker(self):
        try:
            gw = self.cfg["advanced"].get("gateway", "") or A.default_gateway()
            if not gw or gw.count(".") != 3:
                self.log(u"没拿到网关，扫不了。", "WARN")
                return
            if gw.startswith("169.254."):
                self.log(u"网关是 169.254 自动地址，说明本机根本没拿到 IP，先连网。", "WARN")
                return
            base = gw.rsplit(".", 1)[0] + "."
            self.log(u"扫描 %s0/24（端口并行 %d 路 · CPU %s · 多端口 + ARP/SMB/ICMP 取证）…"
                     % (base, A.SCAN_WORKERS, A.CPU_LABEL))
            t0 = time.time()
            _seen = {"n": 0, "last": 0.0}

            def _scan_prog(ip, rec):
                # 扫描回调会被上千个 worker 线程同时打进来，
                # 除了不能直接碰 Canvas，还得节流：200ms 最多刷一次，
                # 否则光是 after 排队就能把主线程拖死。
                _seen["n"] += 1
                now = time.time()
                if now - _seen["last"] < 0.2:
                    return
                _seen["last"] = now
                cnt = _seen["n"]
                try:
                    self.root.after(0, lambda c=cnt: self.mq.set_text(
                        u"扫描中 已发现 %d 台" % c))
                except Exception:
                    pass

            deep = A.scan_hosts_deep(base, timeout=0.35, workers=A.SCAN_WORKERS,
                                     with_arp=True, with_smb=True, with_icmp=True,
                                     progress=_scan_prog)
            suspect = deep.pop("__suspect__", "")
            arp = A.arp_table()
            self.log(u"存活 %d 台，用时 %.1fs" % (len(deep), time.time() - t0),
                     "OK" if deep else "WARN")
            if suspect:
                self.log(u"注意：%s —— 结果不可信，请核对真实网络。" % suspect, "ERR")
            rows = sorted(deep.items(), key=lambda x: -x[1]["score"])
            for ip, rec in rows[:64]:
                mac = arp.get(ip, "")
                vendor = A.oui_vendor(mac) if mac else u""
                ev = u"/".join(u"%s%d" % (k, v) for k, v in rec["evidence"].items())
                self.log(u"  %-15s 分%-3d 口%-16s %-18s %-14s %s%s"
                         % (ip, rec["score"],
                            u",".join(str(p) for p in rec["ports"]) or u"-",
                            mac or u"-", vendor or u"-", ev,
                            (u"  " + rec["name"]) if rec.get("name") else u""))
            if len(rows) > 64:
                self.log(u"  ……另有 %d 台未列出（输出上限 64 行）" % (len(rows) - 64))
        except Exception as e:
            import traceback
            A.boot(u"扫描线程异常：\n" + traceback.format_exc())
            self.log(u"扫描异常：%s" % e, "ERR")
        finally:
            self.busy = False
            try:
                self.root.after(0, self.mq.stop)
            except Exception:
                pass
            self.root.after(0, lambda: self._state(u"待机", AMBER))

    # ---------------- 杂项 ----------------
    def on_open_log(self):
        p = os.path.join(BASE_DIR, "startup.log")
        if not os.path.exists(p):
            self.log(u"还没有 startup.log", "WARN")
            return
        try:
            if os.name == "nt":
                os.startfile(p)
            else:
                subprocess.Popen(["xdg-open", p])
        except Exception as e:
            self.log(u"打不开：%s" % e, "WARN")

    def on_hide(self):
        # 重复点 X / 隐藏时不要叠多个托盘图标和线程。
        try:
            if self.tray is not None:
                self.tray.stop()
        except Exception:
            pass
        self.tray = None
        try:
            import pystray
            from PIL import Image
            img = Image.open(os.path.join(BASE_DIR, "skull.ico"))
        except Exception as e:
            self.log(u"托盘组件缺失（%s），改成最小化。" % e, "WARN")
            self.root.iconify()
            return

        def show(icon, item):
            icon.stop()
            self.tray = None

            def _restore():
                try:
                    self.root.deiconify()
                    self.root.lift()
                    self.root.focus_force()
                except Exception:
                    pass
            self.root.after(0, _restore)

        def quit_(icon, item):
            icon.stop()
            self.root.after(0, self.on_quit)

        self.root.withdraw()
        self.tray = pystray.Icon("anonymous", img, u"匿名者 · 上网助手",
                                 menu=pystray.Menu(
                                     pystray.MenuItem(u"显示面板", show),
                                     pystray.MenuItem(u"退出", quit_)))
        # 默认双击托盘图标 = 显示面板
        try:
            self.tray.default = show
        except Exception:
            pass
        threading.Thread(target=self.tray.run, daemon=True).start()

    def on_quit(self):
        u"""退出：先请引擎自己退，2 秒后再关窗口。

        直接 terminate 会让引擎留下"会话没注销"的脏状态，
        下次连上要等服务器超时。走 flag 协议，2 秒足够它落完报告。
        """
        kinds = [self.engine_kind] if self.engine_kind else ["srun", "shifu"]
        pending = False
        for k in kinds:
            try:
                if A.engine_pids_alive(k):
                    A.request_engine_quit(k, u"面板退出")
                    pending = True
            except Exception:
                pass
        if pending:
            self._log("WARN", u"已通知引擎退出，2 秒后关闭窗口…")
            self.root.after(2000, self._really_quit)
        else:
            self._really_quit()

    def _really_quit(self):
        self._stop_traffic()
        self._stop_keep()
        self._stop_srun()
        for k in (self.engine_kind or "srun", self.engine_kind or "shifu"):
            try:
                A.clear_engine_quit(k)
            except Exception:
                pass
        try:
            if self.proc and self.proc.poll() is None:
                self.proc.terminate()
        except Exception:
            pass
        try:
            if self.panel_proc and self.panel_proc.poll() is None:
                self.panel_proc.terminate()
        except Exception:
            pass
        try:
            if self.tray:
                self.tray.stop()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass


def env_report():
    u"""v9.22：首次启动的环境体检 —— 只记录、只建议，永远不拦。

    用户的机器是 Win7 / Win10 Pro / Win11 Pro 三套并存的机房环境，
    所以这里把"系统版本 / Python 版本 / 输出编码"一次写清楚：
    出问题时能一眼看出是系统不认、编码不对，还是版本太低。
    任何分支都不 return 错误、不 sys.exit —— 检测归检测，路照样让走。
    """
    E = {"os": u"-", "win": u"", "py": u"-", "enc": u"-", "bits": u"?",
         "win7": False, "win11": False, "advice": u""}
    try:
        E["py"] = u"%d.%d.%d" % tuple(sys.version_info[:3])
    except Exception:
        pass
    # 解释器位数：32 位 Python 跑在 64 位系统上完全合法，但 pip 只能装同位数
    # 的 wheel，出问题时不显示这一项根本没法排查。
    try:
        E["bits"] = 64 if sys.maxsize > 2 ** 32 else 32
    except Exception:
        pass
    try:
        E["enc"] = u"%s / %s" % (
            (getattr(sys.stdout, "encoding", None) or u"?"),
            (sys.getfilesystemencoding() or u"?"))
    except Exception:
        pass
    try:
        import platform
        E["os"] = platform.platform()
        E["win"] = platform.release() or u""
    except Exception:
        pass
    try:
        if os.name == "nt":
            v = sys.getwindowsversion()
            E["win"] = u"%d.%d.%d" % (v.major, v.minor, v.build)
            E["win7"] = (v.major == 6 and v.minor == 1)
            # Win10 与 Win11 的 major.minor 都是 10.0，只能靠 build 分：
            # 22000 起是 Win11。
            E["win11"] = (v.major == 10 and v.build >= 22000)
    except Exception:
        pass

    A.boot(u"[env] 系统 %s ｜ Python %s（%s位）｜ 编码 %s"
           % (E["os"], E["py"], E["bits"], E["enc"]))
    if E["win7"]:
        # Win7 的坑不在我们代码里，在 Python 发行版：3.9 起官方就不支持 Win7 了。
        # 所以这里说的是"你现在这个就能用"，不是"你得去升级"。
        E["advice"] = (u"Win7 最高只能装 Python 3.8.10；"
                       u"当前 %s 在 3.5~3.8.10 区间内，可以正常跑。" % E["py"])
        A.boot(u"[env] " + E["advice"])
    elif E["win"].startswith(u"10"):
        E["advice"] = u"%s，Python %s（%s位）正常。" % (
            u"Win11" if E["win11"] else u"Win10", E["py"], E["bits"])
        A.boot(u"[env] " + E["advice"])
    else:
        A.boot(u"[env] 系统没认出来，按通用路径继续，不影响使用。")
    return E


def _gui_fallback(reason):
    u"""v9.22：图形界面起不来时换壳继续，而不是直接退出。

    以前这里是 return 1 —— 用户看到的就是"双击没反应"，
    等于因为视图层坏了就把整套认证全废掉。
    实际上认证、流量、诊断这些逻辑一行没少，控制台版全都有，
    所以这里把控制台版拉起来：没有控制台就开一个新的黑窗。
    """
    A.boot(u"[fallback] 图形界面不可用（%s）→ 转控制台版继续" % reason)
    exe = sys.executable or u""
    try:
        low = exe.lower()
        if low.endswith(u"pythonw.exe"):
            cand = exe[:-len(u"pythonw.exe")] + u"python.exe"
            if os.path.exists(cand):
                exe = cand            # pythonw 起控制台版会看不见，换成 python
    except Exception:
        pass
    tui = os.path.join(BASE_DIR, u"AnonymousTUI.py")
    try:
        if os.name == "nt" and exe and os.path.exists(tui):
            subprocess.Popen([u"cmd", u"/c", u"start", u"",
                              u'"%s"' % exe, u'"%s"' % tui])
            return 0
    except Exception:
        pass
    try:
        import AnonymousTUI
        return AnonymousTUI.main()
    except Exception:
        A.boot(u"[fallback] 控制台版也起不来")
        return 1


def _write_pid():
    u"""把本进程 PID 落到 panel.pid。

    启动.cmd 靠它判断"窗口到底起来了没有"：
    pythonw 没有控制台，import 一崩就是静默死亡，
    用户在那边只看到"双击了，什么也没发生"。
    """
    try:
        with open(os.path.join(BASE_DIR, "panel.pid"), "w") as f:
            f.write(str(os.getpid()))
    except Exception:
        pass


def _clear_pid():
    try:
        fp = os.path.join(BASE_DIR, "panel.pid")
        if os.path.exists(fp):
            os.remove(fp)
    except Exception:
        pass


def main():
    A.safe_stdio()
    A.boot(u"==== 面板启动 %s ====" % A.VERSION)
    # 先把图标尺寸验出来写日志：用户说"看不到骷髅"时，
    # 这三行日志能直接区分"图标本身不全"和"被系统折叠了"。
    A.log_icon_sizes()
    try:
        env_report()
    except Exception as e:
        A.boot(u"[env] 体检本身出错（不影响启动）：%s" % e)

    # v9.14：单实例。双击两次 = 两个面板 + 两套引擎，会互抢引擎锁、
    # 互相"唤醒"，用户表现为关不干净、越开越多。
    ok, why = A.single_instance()
    if not ok:
        A.boot(u"检测到已有实例，本进程退出：%s" % why)
        try:
            import tkinter as tk
            from tkinter import messagebox
            r = tk.Tk()
            r.withdraw()
            messagebox.showwarning(
                u"匿名者 · 上网助手",
                u"已经有一个在跑了。\n\n%s\n\n"
                u"到任务栏骷髅图标那里把它调出来，"
                u"或者先退出它再启动。" % why)
            r.destroy()
        except Exception:
            A.boot(u"提示框弹不出来（无 GUI 或 tk 缺失），静默退出")
        return 0
    A.boot(u"单实例锁：%s" % why)

    # tkinter 缺了的话，下一句 import 会抛得很难看（黑框一闪就没）。
    # 在这里拦住，给人话 + 落盘 startup_error.txt。
    try:
        import tkinter as tk
    except Exception as e:
        A.dump_startup_error(
            u"导入 tkinter 失败：%s" % e,
            u"这是装 Python 时没勾 tcl/tk 组件导致的。\n"
            u"解决：控制面板 → 程序和功能 → 找到 Python → 右键「更改」→ Modify\n"
            u"      → 勾上「tcl/tk and IDLE」→ Next → Install。\n"
            u"或者直接重装 Python，安装界面第一页勾 tcl/tk。\n\n"
            u"现在先自动改用控制台版，功能都在，不用重装也能用。")
        return _gui_fallback(u"导入 tkinter 失败：%s" % e)

    try:
        root = tk.Tk()
    except Exception as e:
        A.dump_startup_error(
            u"创建窗口失败：%s" % e,
            u"通常是显示驱动/远程桌面/多显示器缩放导致。\n"
            u"试着把显示缩放改回 100%%，或换成本机屏幕直接跑。\n\n"
            u"现在先自动改用控制台版，认证功能照常可用。")
        return _gui_fallback(u"创建窗口失败：%s" % e)

    try:
        App(root)
    except Exception:
        import traceback
        tb = traceback.format_exc()
        A.boot(tb)
        A.dump_startup_error(
            tb,
            u"面板构建失败。看第一行错误类型：\n"
            u"  ModuleNotFoundError → 缺依赖，先跑安装依赖\n"
            u"  TclError → 图标/字体/缩放问题，改 100%% 缩放再试\n"
            u"  其它 → 把这份 startup_error.txt 原样发给我")
        try:
            from tkinter import messagebox
            messagebox.showerror(u"匿名者 · 启动失败", tb[-1500:])
        except Exception:
            pass
        return 1

    # 走到这里说明窗口已经建出来了，才对外宣布"我起来了"
    _write_pid()
    try:
        root.mainloop()
    finally:
        _clear_pid()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main() or 0)
    except KeyboardInterrupt:
        sys.exit(0)
    except SystemExit:
        raise
    except Exception:
        import traceback
        tb = traceback.format_exc()
        A.boot(u"面板顶层异常：\n" + tb)
        A.dump_startup_error(tb, u"顶层异常，把这份文件发给我即可。")
        _clear_pid()
        sys.exit(1)
