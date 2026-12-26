# -*- coding: utf-8 -*-
u"""匿名者 · 上网助手主题注册表（v9.25）。

原来的深色配色完整保留，命名为「原黑护眼」；新增一套「液态玻璃 · 黑洞粒子」。
主题只改外观（颜色/按钮质感/面板动效/统计图呈现），不改认证、账号存储和网络策略。
"""
from collections import OrderedDict

ORIGINAL = "original"
EVENT_HORIZON = "event_horizon"
AURORA = "aurora_obsidian"
DEFAULT_THEME = ORIGINAL

PALETTE_ORIGINAL = {
    "bg": "#161a1d", "bg2": "#1e2428", "log_bg": "#050708",
    "fg": "#d7dede", "dim": "#8b9a9a",
    "green": "#39d98a", "amber": "#e2b33c", "red": "#e05c50",
    "blue": "#3b7ddd", "purple": "#6b4fbb", "gray": "#333b40",
    "up": "#e05c50", "down": "#39d98a",
    "border": "#2a3236", "log_info": "#c9d3d3", "log_time": "#5f6d6d",
    "tooltip_bg": "#0f1a19", "chart_bg": "#0f1514",
    "chart_ctrl": "#1e2a29", "chart_selected": "#3b7ddd",
    "heat_low": "#1a2322", "heat_high": "#39d98a", "cpu": "#5f8f7a",
    "disabled": "#7f8a8a", "input_bg": "#050708", "input_insert": "#d7dede",
    "track": "#2a3538", "track_outline": "#3a4a4a",
    "hero_top": "#161a1d", "hero_bottom": "#161a1d",
    "glow": "#3b7ddd", "accent": "#3b7ddd", "accent2": "#e05c50",
    "star": "#d7dede", "disk_warm": "#e05c50", "disk_cool": "#39d98a",
    "disk_mid": "#e2b33c", "legend": "#8b9a9a", "chart_text": "#d7dede",
}

PALETTE_EVENT_HORIZON = {
    "bg": "#050816", "bg2": "#0c1733", "log_bg": "#040814",
    "fg": "#edf4ff", "dim": "#89a3cf",
    "green": "#4ee6a8", "amber": "#ffcf5c", "red": "#ff6b8a",
    "blue": "#6c63ff", "purple": "#b388ff", "gray": "#1c2a52",
    "up": "#ff7bb8", "down": "#3de8ff",
    "border": "#2d427d", "log_info": "#dbe9ff", "log_time": "#607bb3",
    "tooltip_bg": "#0b1738", "chart_bg": "#050b1d",
    "chart_ctrl": "#13234d", "chart_selected": "#6c63ff",
    "heat_low": "#111c44", "heat_high": "#3de8ff", "cpu": "#7dd3fc",
    "disabled": "#5a6b92", "input_bg": "#071128", "input_insert": "#9bd8ff",
    "track": "#14234a", "track_outline": "#3b5a9a",
    "hero_top": "#07112e", "hero_bottom": "#160a33",
    "glow": "#7de3ff", "accent": "#8b5cf6", "accent2": "#ff7bb8",
    "star": "#bfe6ff", "disk_warm": "#ff7bb8", "disk_cool": "#7de3ff",
    "disk_mid": "#ffb86b", "legend": "#9bb6e6", "chart_text": "#edf4ff",
}

# 第三主题：参考 GitHub Dark / Tokyo Night 一类高星深色主题的克制配色：
# 低饱和曜石底、清晰层级、蓝色主操作、少霓虹、无动画，排版完全重构为侧栏仪表盘。
PALETTE_AURORA = {
    "bg": "#0d1117", "bg2": "#161b22", "log_bg": "#0b0f14",
    "fg": "#e6edf3", "dim": "#8b949e",
    "green": "#3fb950", "amber": "#d29922", "red": "#f85149",
    "blue": "#1f6feb", "purple": "#8957e5", "gray": "#21262d",
    "up": "#f778ba", "down": "#39c5cf",
    "border": "#30363d", "log_info": "#c9d1d9", "log_time": "#6e7681",
    "tooltip_bg": "#1c2128", "chart_bg": "#0d1117",
    "chart_ctrl": "#21262d", "chart_selected": "#1f6feb",
    "heat_low": "#161b22", "heat_high": "#39c5cf", "cpu": "#79c0ff",
    "disabled": "#484f58", "input_bg": "#0d1117", "input_insert": "#58a6ff",
    "track": "#21262d", "track_outline": "#30363d",
    "hero_top": "#0d1117", "hero_bottom": "#161b22",
    "glow": "#58a6ff", "accent": "#8957e5", "accent2": "#f778ba",
    "star": "#c9d1d9", "disk_warm": "#f778ba", "disk_cool": "#39c5cf",
    "disk_mid": "#d29922", "legend": "#8b949e", "chart_text": "#e6edf3",
}

THEMES = OrderedDict([
    (ORIGINAL, {
        "key": ORIGINAL,
        "name": u"原黑护眼",
        "full_name": u"原黑护眼主题",
        "tagline": u"经典 · 低刺激 · 6.9 原版观感",
        "description": u"保留原来的黑底护眼配色与圆角按钮；旧用户无需重新适应。",
        "palette": PALETTE_ORIGINAL,
        "animated": False,
    }),
    (EVENT_HORIZON, {
        "key": EVENT_HORIZON,
        "name": u"液态玻璃 · 黑洞粒子",
        "full_name": u"液态玻璃 · 黑洞粒子主题",
        "tagline": u"深空视觉 · 霓虹胶囊按钮 · 事件视界流量图",
        "description": u"深空渐变头部、环绕黑洞的吸积粒子、液态玻璃描边按钮，以及环形轨道上下行统计。",
        "palette": PALETTE_EVENT_HORIZON,
        "animated": True,
    }),
    (AURORA, {
        "key": AURORA,
        "name": u"极光 · 曜石",
        "full_name": u"极光 · 曜石主题（侧栏仪表盘）",
        "tagline": u"GitHub Dark 风 · 极简侧栏 · 清晰卡片层级",
        "description": u"参考高星开源项目的克制深色设计：曜石黑底、蓝色主操作、左侧垂直导航、右侧仪表盘与日志工作区。",
        "palette": PALETTE_AURORA,
        "animated": False,
    }),
])


def normalize_key(key):
    k = (key or "").strip().lower()
    aliases = {
        "": DEFAULT_THEME, "default": DEFAULT_THEME, "classic": ORIGINAL,
        "original": ORIGINAL, "old": ORIGINAL, "原黑": ORIGINAL,
        "原黑护眼": ORIGINAL, "原黑护眼主题": ORIGINAL,
        "event_horizon": EVENT_HORIZON, "event-horizon": EVENT_HORIZON,
        "horizon": EVENT_HORIZON, "liquid_glass": EVENT_HORIZON,
        "glass": EVENT_HORIZON, "黑洞": EVENT_HORIZON, "液态玻璃": EVENT_HORIZON,
        "液态玻璃 · 黑洞粒子": EVENT_HORIZON,
        "aurora_obsidian": AURORA, "aurora-obsidian": AURORA, "aurora": AURORA,
        "极光": AURORA, "极光 · 曜石": AURORA, "极光·曜石": AURORA,
    }
    return aliases.get(k, DEFAULT_THEME)


def theme_info(key):
    return THEMES[normalize_key(key)]


def palette(key):
    return dict(theme_info(key)["palette"])


def choices():
    return [(k, v["name"], v["full_name"], v["tagline"]) for k, v in THEMES.items()]


def display_name(key):
    return theme_info(key)["full_name"]
