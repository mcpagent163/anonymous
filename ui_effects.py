# -*- coding: utf-8 -*-
u"""液态玻璃 / 黑洞粒子主题的 Tkinter Canvas 动效（纯标准库，无第三方 UI 依赖）。

刻意只做“锦上添花”：没有 Pillow/GPU 也能跑；如果 Tk 不支持某项绘制则降级为静态渐变。
"""
import math
import random


def _mix(c1, c2, t):
    try:
        a = c1.lstrip("#")
        b = c2.lstrip("#")
        ar, ag, ab = int(a[0:2], 16), int(a[2:4], 16), int(a[4:6], 16)
        br, bg, bb = int(b[0:2], 16), int(b[2:4], 16), int(b[4:6], 16)
        t = max(0.0, min(1.0, float(t)))
        return "#%02x%02x%02x" % (int(ar + (br - ar) * t), int(ag + (bg - ag) * t),
                                  int(ab + (bb - ab) * t))
    except Exception:
        return c1


class EventHorizonHero(object):
    u"""主面板头部的黑洞粒子动画。用法：hero = EventHorizonHero(tk, parent, palette)；hero.pack(...)"""

    def __init__(self, tkmod, parent, palette, height=104, title=u"匿名者 · 上网助手",
                 subtitle=u"EVENT HORIZON   ·   LIQUID GLASS UI"):
        self.tk = tkmod
        self.p = dict(palette)
        self.w = 932
        self.h = int(height)
        self.title = title
        self.subtitle = subtitle
        self._alive = True
        self._after = None
        self._t = 0.0
        self.rng = random.Random(20251219)
        self.stars = [(self.rng.random(), self.rng.random(), self.rng.uniform(0.6, 1.8),
                       self.rng.random() * math.tau, self.rng.uniform(0.7, 1.9))
                      for _ in range(72)]
        self.particles = []
        for i in range(46):
            orbit = self.rng.uniform(0.42, 1.0)
            self.particles.append({
                "phase": self.rng.random() * math.tau,
                "orbit": orbit,
                "speed": self.rng.uniform(0.38, 1.15) / (0.55 + orbit),
                "size": self.rng.choice([1, 1, 1, 2, 2, 3]),
                "color": self.rng.choice([self.p["disk_warm"], self.p["disk_mid"],
                                          self.p["disk_cool"], "#ffffff"]),
                "tilt": self.rng.uniform(-0.18, 0.18),
            })
        self.cv = tkmod.Canvas(parent, height=self.h, bg=self.p["hero_top"],
                               highlightthickness=0, bd=0)
        self.cv.bind("<Configure>", self._on_config)
        self.cv.bind("<Destroy>", self._on_destroy)
        self._draw()
        self._after = self.cv.after(60, self._tick)

    def pack(self, **kw):
        return self.cv.pack(**kw)

    def _on_config(self, ev):
        try:
            self.w = max(200, int(ev.width))
            self._draw()
        except Exception:
            pass

    def _on_destroy(self, _ev=None):
        self.stop()

    def stop(self):
        self._alive = False
        if self._after is not None:
            try:
                self.cv.after_cancel(self._after)
            except Exception:
                pass
            self._after = None

    def _draw(self):
        c = self.cv
        p = self.p
        try:
            c.delete("fx")
            w = max(200, int(c.winfo_width()) if c.winfo_width() > 1 else self.w)
            h = self.h
            # ---- 深空渐变底（横向 64 条，避免逐像素太慢）----
            bands = 64
            for i in range(bands):
                y1 = int(h * i / bands)
                y2 = int(h * (i + 1) / bands) + 1
                col = _mix(p["hero_top"], p["hero_bottom"], i / float(bands - 1))
                c.create_rectangle(0, y1, w, y2, fill=col, outline="", tags="fx")
            # ---- 冷色左上光晕 / 紫粉右下光晕（点状透明模拟液态玻璃）----
            try:
                c.create_oval(-140, -90, 360, 170, fill="#173b7a", outline="",
                              stipple="gray25", tags="fx")
                c.create_oval(w - 250, -70, w + 150, h + 80, fill="#6d28d9", outline="",
                              stipple="gray25", tags="fx")
                c.create_oval(int(w * 0.35), -110, int(w * 0.72), 90, fill="#0e7490",
                              outline="", stipple="gray12", tags="fx")
            except Exception:
                pass
            # ---- 星点闪烁 ----
            for (nx, ny, r, ph, sp) in self.stars:
                tw = 0.55 + 0.45 * math.sin(self._t * sp + ph)
                col = _mix("#24345f", p["star"], tw)
                x, y = nx * w, ny * h
                if x > w - 210 and abs(y - h * 0.52) < 40:
                    continue
                c.create_oval(x - r / 2.0, y - r / 2.0, x + r / 2.0, y + r / 2.0,
                              fill=col, outline="", tags="fx")
            # ---- 黑洞 / 吸积盘 ----
            cx, cy = w - 118, h * 0.52
            t = self._t
            try:
                c.create_oval(cx - 112, cy - 54, cx + 112, cy + 54,
                              fill="#3b1d8f", outline="", stipple="gray12", tags="fx")
                c.create_oval(cx - 78, cy - 38, cx + 78, cy + 38,
                              fill=p["accent2"], outline="", stipple="gray12", tags="fx")
            except Exception:
                pass
            # 外圈轨道弧线
            disks = [
                (128, 42, 7, p["disk_cool"], 1.0, 78, 205),
                (104, 33, 6, p["disk_warm"], -1.35, 18, 166),
                (86, 26, 5, p["disk_mid"], 1.9, 205, 330),
                (63, 20, 3, "#ffffff", -2.2, 30, 150),
            ]
            for rx, ry, width, col, speed, start, extent in disks:
                ang = math.degrees((t * speed * 0.32) % math.tau)
                c.create_arc(cx - rx, cy - ry, cx + rx, cy + ry, start=start + ang,
                             extent=extent, style="arc", outline=col, width=width, tags="fx")
            # 环绕粒子
            for pt in self.particles:
                a = pt["phase"] + t * pt["speed"]
                rx = 58 + pt["orbit"] * 86
                ry = 13 + pt["orbit"] * 27
                x = cx + rx * math.cos(a)
                y = cy + ry * math.sin(a) + pt["tilt"] * rx * math.cos(a) * 0.35
                depth = (math.sin(a) + 1) / 2.0
                size = pt["size"] * (0.65 + depth * 0.75)
                col = pt["color"] if depth > 0.28 else _mix(pt["color"], "#131b3d", 0.55)
                c.create_oval(x - size, y - size, x + size, y + size,
                              fill=col, outline="", tags="fx")
            # 事件视界：纯黑圆盘 + 光子环
            c.create_oval(cx - 26, cy - 26, cx + 26, cy + 26,
                          fill="#01030a", outline="#020617", width=2, tags="fx")
            c.create_arc(cx - 27, cy - 27, cx + 27, cy + 27, start=196 + t * 13,
                         extent=150, style="arc", outline=p["disk_warm"], width=2, tags="fx")
            c.create_arc(cx - 27, cy - 27, cx + 27, cy + 27, start=20 - t * 11,
                         extent=98, style="arc", outline=p["glow"], width=2, tags="fx")
            # 吸积盘前缘高光
            for i in range(11):
                a = t * 0.6 + i * 0.57
                x = cx + 118 * math.cos(a)
                y = cy + 36 * math.sin(a)
                if math.sin(a) >= -0.15:
                    c.create_oval(x - 1.3, y - 1.3, x + 1.3, y + 1.3,
                                  fill=_mix(p["disk_warm"], "#ffffff", 0.4), outline="", tags="fx")
            # ---- 左侧玻璃标题 ----
            try:
                c.create_rectangle(18, 18, min(560, w * 0.55), h - 18, fill="#0b1638",
                                   outline="", stipple="gray25", tags="fx")
            except Exception:
                pass
            c.create_text(28, 35, text=self.title, anchor="w", fill=p["fg"],
                          font=("Microsoft YaHei", 17, "bold"), tags="fx")
            # 标题下方霓虹细线（随相位流动的光点）
            line_y = 57
            c.create_line(29, line_y, 340, line_y, fill="#263c72", width=1, tags="fx")
            swing = 70 + 120 * (0.5 + 0.5 * math.sin(t * 0.9))
            c.create_line(29 + swing - 55, line_y, 29 + swing + 35, line_y,
                          fill=p["glow"], width=2, tags="fx")
            c.create_text(29, 73, text=self.subtitle, anchor="w", fill=p["glow"],
                          font=("Consolas", 9), tags="fx")
            c.create_text(29, 88, text=u"深空液态玻璃  /  吸积盘粒子  /  安全连接守护",
                          anchor="w", fill=p["dim"], font=("Microsoft YaHei", 8), tags="fx")
        except Exception:
            pass

    def _tick(self):
        if not self._alive:
            return
        try:
            if not self.cv.winfo_exists():
                return
            self._t += 0.12
            self._draw()
            self._after = self.cv.after(60, self._tick)
        except Exception:
            self._alive = False
