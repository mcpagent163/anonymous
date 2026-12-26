# -*- coding: utf-8 -*-
"""v9.25 主题/统计窗 Tkinter 冒烟测试（真实创建 Tk 控件，但窗口 withdraw、不联网、不读写真实配置）。

运行：python tests/test_theme_gui.py
需要本机有可用桌面会话与 tkinter；无 GUI 环境会明确 skip。
"""
import copy
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import AnonymousAuth as A  # noqa: E402
import AnonymousPanel as P  # noqa: E402
import ui_themes as T  # noqa: E402


class FakeMeter(object):
    available = True

    def snapshot(self):
        return {"ok": True, "has_psutil": True, "rate_up": 123456, "rate_down": 987654,
                "today_up": 10 * 1024 * 1024, "today_down": 30 * 1024 * 1024}

    def month_total(self):
        return (10 * 1024 * 1024, 30 * 1024 * 1024)

    def monthly(self):
        import time
        return [(d, 1024 * d, 2048 * d) for d in range(1, min(time.localtime().tm_mday, 5) + 1)]


def main():
    try:
        import tkinter as tk
    except Exception as e:
        print("SKIP no tkinter:", e)
        return 0
    try:
        root = tk.Tk()
    except Exception as e:
        print("SKIP no display:", e)
        return 0
    root.withdraw()
    orig_load, orig_save, orig_icon = A.load_cfg, A.save_cfg, A.apply_icon
    orig_after = root.after
    # 测试期间禁止 App.__init__ 里的延迟网络/弹窗任务
    root.after = lambda ms, *a, **k: "suppressed"
    cfg = copy.deepcopy(A.DEFAULT_CFG)
    cfg["account"]["username"] = "u-test"
    cfg["account"]["password"] = ""
    cfg["detect"]["auto_launch"] = "0"
    cfg["traffic"]["show"] = "0"
    cfg["ui"]["theme"] = "original"
    A.load_cfg = lambda: cfg
    A.save_cfg = lambda c: True
    A.apply_icon = lambda *a, **k: True
    failed = []
    try:
        app = P.App(root)
        root.update_idletasks()
        assert app.theme_key == "original"
        assert P.ACTIVE_THEME == "original"
        assert app._hero is None
        assert app.lb_errstat is None
        assert P.BG == "#161a1d" and P.UP_COLOR == "#e05c50" and P.DOWN_COLOR == "#39d98a"
        assert u"原黑护眼" in app.btn_theme.cget("text")
        assert root.protocol("WM_DELETE_WINDOW"), "关闭窗口必须绑定到托盘隐藏而不是直接销毁"
        print("PASS original theme builds (classic palette, no new widgets)")

        # v9.32 回归：已记住首选石斧时，60% Srun 且与石斧冲突的误判绝不能启动深澜
        started = []
        orig_start = app._start_engine
        app._start_engine = lambda kind: started.append(kind)
        cfg["detect"]["preferred_engine"] = "shifu"
        app._done({"label": "深澜 Srun", "confidence": 0.6,
                   "reason": "累计权重 60，但与 石斧 / 中兴 ZX 证据冲突（60 分）",
                   "system": "srun", "already_online": False, "intranet": {},
                   "scores": {"srun": 60, "shifu": 60}, "hits": [], "issues": [],
                   "elapsed": 0.1, "local_hints": [], "proof_targets": []})
        assert started == ["shifu"], started
        assert cfg["detect"]["preferred_engine"] == "shifu"
        app._start_engine = orig_start
        app._log_counts = {"OK": 0, "WARN": 0, "ERR": 0}
        print("PASS preferred_engine overrides low-confidence conflicting Srun result")

        app._apply_theme("event_horizon")
        root.update_idletasks()
        assert app.theme_key == "event_horizon"
        assert P.ACTIVE_THEME == "event_horizon"
        assert app._hero is not None
        assert app.lb_errstat is not None
        assert P.BG == T.PALETTE_EVENT_HORIZON["bg"]
        assert P.UP_COLOR == T.PALETTE_EVENT_HORIZON["up"]
        assert P.DOWN_COLOR == T.PALETTE_EVENT_HORIZON["down"]
        assert cfg["ui"]["theme"] == "event_horizon"
        assert root.cget("bg") == T.PALETTE_EVENT_HORIZON["bg"]
        assert u"液态玻璃" in app.btn_theme.cget("text")
        # 触发 hero 绘制一次，确认 Canvas 有前景项而不是空壳
        app._hero._draw()
        assert len(app._hero.cv.find_withtag("fx")) > 100
        print("PASS event_horizon live switch + hero Canvas draws", len(app._hero.cv.find_withtag("fx")), "fx items")

        # 日志统计徽标
        app._log("ERR", u"测试错误：仅用于界面统计")
        app._log("WARN", u"测试警告")
        app._paint_log_stats()
        txt = app.lb_errstat.cget("text")
        assert "ERR 1" in txt and "WARN 1" in txt, txt
        print("PASS error/warn log counter badge:", txt)

        # 流量统计窗：新主题应使用事件视界环 + 实时速率面板
        app._meter = FakeMeter()
        app._last_snap = app._meter.snapshot()
        app._today_up = app._last_snap["today_up"]
        app._today_down = app._last_snap["today_down"]
        app._open_traffic_win()
        root.update_idletasks()
        assert app._twin is not None and app._tw_new is True
        assert len(app.cv_ring.find_all()) > 20
        ring_text = " ".join(str(app.cv_ring.itemcget(i, "text")) for i in app.cv_ring.find_all()
                             if app.cv_ring.type(i) == "text")
        assert u"总流量" in ring_text and u"上行" in ring_text and u"此刻" in ring_text, ring_text
        assert app.cv_ring.cget("bg") == T.PALETTE_EVENT_HORIZON["chart_bg"]
        print("PASS event_horizon traffic window: orbital ring + speed panel")
        app._close_traffic_win()

        # 新主题胶囊按钮应有描边/高光（对比 FlatButton 画布对象数）
        btn_items = len(app.btn_go.cv.find_all())
        assert btn_items >= 4, btn_items
        print("PASS glass capsule button canvas items:", btn_items)

        # 第三主题：极光·曜石，完全不同的侧栏仪表盘布局
        app._apply_theme("aurora_obsidian")
        root.update_idletasks()
        assert app.theme_key == "aurora_obsidian" and P.ACTIVE_THEME == "aurora_obsidian"
        assert app._hero is None
        assert app.lb_errstat is not None and app.btn_wifi is not None
        assert P.BG == T.PALETTE_AURORA["bg"]
        assert cfg["ui"]["theme"] == "aurora_obsidian"
        assert u"极光" in app.btn_theme.cget("text")
        app._meter = FakeMeter(); app._last_snap = app._meter.snapshot()
        app._today_up = app._last_snap["today_up"]; app._today_down = app._last_snap["today_down"]
        app._open_traffic_win(); root.update_idletasks()
        assert app._tw_aurora is True
        ring_text_a = " ".join(str(app.cv_ring.itemcget(i, "text")) for i in app.cv_ring.find_all()
                               if app.cv_ring.type(i) == "text")
        assert u"总流量" in ring_text_a and u"上下行占比" in ring_text_a and u"实时" in ring_text_a, ring_text_a
        print("PASS aurora_obsidian sidebar dashboard + horizontal usage cards")
        app._close_traffic_win()

        # 切回原黑护眼：旧配色与旧控件状态恢复
        app._apply_theme("original")
        root.update_idletasks()
        assert app.theme_key == "original"
        assert P.ACTIVE_THEME == "original"
        assert app._hero is None
        assert app.lb_errstat is None
        assert P.BG == "#161a1d" and P.UP_COLOR == "#e05c50" and P.DOWN_COLOR == "#39d98a"
        assert u"原黑护眼" in app.btn_theme.cget("text")
        assert cfg["ui"]["theme"] == "original"
        app._open_traffic_win()
        root.update_idletasks()
        assert app._tw_new is False
        ring_text2 = " ".join(str(app.cv_ring.itemcget(i, "text")) for i in app.cv_ring.find_all()
                              if app.cv_ring.type(i) == "text")
        assert u"合计" in ring_text2 and u"上行" not in ring_text2, ring_text2
        print("PASS switch back to original restores classic pie chart")
        app._close_traffic_win()
    except Exception:
        traceback.print_exc()
        failed.append(True)
    finally:
        A.load_cfg, A.save_cfg, A.apply_icon = orig_load, orig_save, orig_icon
        try:
            root.destroy()
        except Exception:
            pass
    if failed:
        print("GUI THEME SMOKE FAILED")
        return 1
    print("ALL THEME GUI SMOKE PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
