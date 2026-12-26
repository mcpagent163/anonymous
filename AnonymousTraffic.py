# -*- coding: utf-8 -*-
u"""
匿名者 · 上网助手 —— 实时流量监控与统计（v9.19）

本地系统级实现，取 psutil.net_io_counters()，**不碰任何网络请求**。
不抓网页、不用 requests / BeautifulSoup —— 这件事和"上网"没有关系，
读的是内核给每个网卡的累计计数器。

==============================================================================
三层阈值（这是本模块的核心，别改成一层）
==============================================================================
  UI_TICK   1 秒   算瞬时速率 → 主线程刷 ↑ ↓ 箭头
  ACC_TICK  5 秒   把这段时间的增量结算进"今日已用" → 写内存桶
  SAVE_TICK 30 秒  把内存桶原子落盘 traffic.json → 跨天不清零靠它

为什么要分三层，而不是"采一次就全干完"：
  · 每秒落盘 = 每分钟 60 次 fsync，机械盘和 SSD 都受不了，笔记本还会听见硬盘响
  · 每秒累计 = 桶的写入频率跟 UI 一样高，跨天边界上容易把最后一秒算进第二天
  · 每 30 秒才刷 UI = 用户看到的数字像卡住
  三者频率天然不同，所以拆开，各自按自己的节拍走。

==============================================================================
两个反直觉但必须这样写的点
==============================================================================
1) 累计**无条件**加，速率才看 dt。
   休眠/卡顿导致 dt 很大时，那一窗的"速率"没有意义（1 小时的流量除 1 小时
   得到的是平均值），必须丢弃；但那一窗的"增量"是真实发生过的字节，
   丢了就是漏计。旧版本两个一起丢，典型症状是"睡一觉回来今日流量少了一截"。

2) 统计今天用了多少，必须逐网卡相加并**跳过回环**。
   本机 127.0.0.1 的内部通信（浏览器连本地调试端口、引擎和面板传消息）
   会被算进系统总量，一天能把"今日用量"撑到几十 GB —— 用户一看
   就以为程序在偷跑流量。

==============================================================================
对外接口
==============================================================================
  meter = TrafficMeter(path, ui_interval=1)
  meter.sample()        -> 采一次，返回快照 dict（线程里每秒调）
  meter.snapshot()      -> 不采样，只读当前值（主线程渲染用）
  meter.pct()           -> (up_frac, down_frac)；无数据返回 None
  meter.hourly()        -> 今日 24 桶 [(hour, up, down)]
  meter.monthly()       -> 本月每日 [(day, up, down)]
  meter.month_total()   -> (up, down)
  meter.save()          -> 立刻落盘
  meter.flush()         -> 收尾：结算余量 + 落盘
"""

import json
import os
import threading
import time

try:
    import psutil
except Exception:                                    # 没装就整块降级
    psutil = None


# ---------------------------------------------------------------------------
# 三层节拍（秒）。改这里之前先读文件头那三条理由。
# ---------------------------------------------------------------------------
UI_TICK = 1.0          # 界面刷新：算速率
ACC_TICK = 5.0         # 累计：结算今日用量
SAVE_TICK = 30.0       # 落盘：写 traffic.json

# 速率平滑窗口（采样点数）。8 个点 = 8 秒，既不抖也不至于像指数平滑那样滞后
WIN = 8

# dt 超过这个值就认为"中间被挂起过"，本窗速率作废
DT_MAX = 30.0

# UI 刷新间隔允许的档位（配置里填别的会向上取档，别让用户填个 0.2 把 CPU 打满）
INTERVALS = (1, 5, 30)
DEFAULT_INTERVAL = 1


def clamp_interval(v, default=DEFAULT_INTERVAL):
    try:
        v = int(v)
    except Exception:
        return default
    if v in INTERVALS:
        return v
    for x in INTERVALS:
        if x >= v:
            return x
    return INTERVALS[-1]


def today_str(ts=None):
    return time.strftime("%Y-%m-%d",
                         time.localtime(ts if ts is not None else time.time()))


# ---------------------------------------------------------------------------
# 单位换算：B → KB → MB → GB → TB
# 二进制单位（1024），和 Windows 资源管理器、任务管理器口径一致。
# 用十进制（1000）的话，用户会拿资源管理器里的数字来对账，永远差 7%。
# ---------------------------------------------------------------------------
def fmt_bytes(n):
    try:
        n = float(n)
    except Exception:
        return u"--"
    if n < 0:
        return u"--"
    if n < 1024:
        return u"%d B" % int(n)
    for unit in ("KB", "MB", "GB", "TB"):
        n /= 1024.0
        if n < 1024 or unit == "TB":
            return (u"%.0f %s" % (n, unit)) if n >= 100 else (u"%.1f %s" % (n, unit))
    return u"--"


def fmt_rate(bps):
    u"""速率：单位带 /s。负数或异常给 "--"，绝不显示 -1 B/s 这种东西。"""
    s = fmt_bytes(bps)
    return s if s == u"--" else s + u"/s"


# 面板那一侧统一按 TR.fmt / TR.rate 调（v9.17 起的既有约定），
# 这里给模块级别名，别让面板去记 TrafficMeter.fmt 这种带类名的写法。
fmt = fmt_bytes
rate = fmt_rate


class TrafficMeter(object):
    u"""按天累计的流量计量器。线程安全：采样线程写，UI 线程读。"""

    def __init__(self, path=None, ui_interval=DEFAULT_INTERVAL):
        self.path = path
        self.interval = clamp_interval(ui_interval)

        self.available = psutil is not None
        self.read_ok = False              # 这一次到底读到没有（和"装没装"是两件事）
        self.err = u"" if self.available else u"缺 psutil"

        self._lock = threading.RLock()

        # 采样基准：(单调时刻, 累计上行, 累计下行)
        self._last = None
        # 速率平滑窗口：[(up_bps, down_bps)]
        self._win = []
        self.rate_up = 0.0
        self.rate_down = 0.0

        # 未结算增量。5 秒结算一次，结算前也参与 UI 显示，数字才不跳。
        self._pend_up = 0
        self._pend_down = 0
        self._last_acc = 0.0
        self._last_save = 0.0

        self.day = today_str()
        self.days = {}                    # {"2026-12-14": {"up":int,"down":int}}
        self.hours = {}                   # {"14": {"up":int,"down":int}}

        self.load()

    # ---------------------------------------------------------------- 读数
    def _counters(self):
        u"""返回 (up, down) 累计字节。失败返回 None。

        pernic=True 逐卡相加并跳过回环。有些精简版 Windows 把回环卡名写成
        "Loopback Pseudo-Interface 1"，所以按前缀匹配而不是精确等号。
        """
        if not self.available:
            self.read_ok = False
            return None
        try:
            nic = psutil.net_io_counters(pernic=True)
        except Exception as e:
            self.read_ok = False
            self.err = u"读网卡计数失败：%s" % e
            return None
        if not nic:
            self.read_ok = False
            return None
        up = down = 0
        hit = 0
        for name, c in nic.items():
            low = (name or "").lower()
            if low in ("lo", "lo0") or low.startswith("loopback"):
                continue
            up += getattr(c, "bytes_sent", 0)
            down += getattr(c, "bytes_recv", 0)
            hit += 1
        self.read_ok = True
        self.err = u""
        if hit == 0:                      # 只有回环（离线/驱动没装）
            return 0, 0
        return up, down

    # ---------------------------------------------------------------- 采样
    def sample(self):
        u"""采一次。内部按 1s / 5s / 30s 三层节拍处理，调用方每秒调就行。"""
        with self._lock:
            now = time.monotonic()
            self._roll_day(now)           # 跨天先把旧日的余量结算掉
            c = self._counters()
            if c is None:
                return self.snapshot_locked()
            up, down = c

            if self._last is None:        # 第一次只立基准，不算增量
                self._last = (now, up, down)
                return self.snapshot_locked()

            lt, lu, ld = self._last
            dt = now - lt
            du = up - lu if up >= lu else 0     # 网卡热插拔归零时不能算成负数
            dd = down - ld if down >= ld else 0
            self._last = (now, up, down)

            # ---- 第一层：速率（1 秒节拍，但按 dt 判断能不能信）----
            if 0.2 <= dt <= DT_MAX:
                self._win.append((du / dt, dd / dt))
                if len(self._win) > WIN:
                    self._win = self._win[-WIN:]
                self.rate_up = self._median([w[0] for w in self._win])
                self.rate_down = self._median([w[1] for w in self._win])
            elif dt > DT_MAX:
                # 被挂起过：这段"速率"是平均值，没有意义，丢弃本窗。
                # 注意只丢速率，下面的累计照加 —— 那部分字节是真发生过的。
                self._win = []
                self.rate_up = self.rate_down = 0.0

            # ---- 累计：无条件进待结算缓冲 ----
            self._pend_up += du
            self._pend_down += dd

            # ---- 第二层：5 秒结算 ----
            if now - self._last_acc >= ACC_TICK:
                self._settle_locked(now)

            # ---- 第三层：30 秒落盘 ----
            if now - self._last_save >= SAVE_TICK:
                self._save_locked()

            return self.snapshot_locked()

    @staticmethod
    def _median(vals):
        if not vals:
            return 0.0
        s = sorted(vals)
        m = len(s) // 2
        return float(s[m]) if len(s) % 2 else (s[m - 1] + s[m]) / 2.0

    # ---------------------------------------------------------------- 结算
    def _settle_locked(self, now):
        u"""把待结算增量并进内存桶。只改内存，不落盘。"""
        pu, pd = self._pend_up, self._pend_down
        if pu or pd:
            self._accrue(pu, pd)
        self._pend_up = self._pend_down = 0
        self._last_acc = now

    def _accrue(self, du, dd):
        u"""直接写桶。结算和自检都走这里。"""
        b = self.days.setdefault(self.day, {"up": 0, "down": 0})
        b["up"] = int(b.get("up", 0)) + int(du)
        b["down"] = int(b.get("down", 0)) + int(dd)
        h = str(time.localtime().tm_hour)
        hb = self.hours.setdefault(h, {"up": 0, "down": 0})
        hb["up"] = int(hb.get("up", 0)) + int(du)
        hb["down"] = int(hb.get("down", 0)) + int(dd)

    def _roll_day(self, now):
        d = today_str()
        if d == self.day:
            return
        # 跨天了：先把昨天的余量结算到昨天的桶，再切换日期。
        # 顺序反了就会把 23:59:5x 的流量算进今天，月历上多一格脏数据。
        self._settle_locked(now)
        self.day = d
        self.hours = {}
        self._save_locked()               # 跨天立刻落一次，避免断电丢前一天

    # ---------------------------------------------------------------- 快照
    def snapshot_locked(self):
        b = self.days.get(self.day) or {"up": 0, "down": 0}
        ok = bool(self.available and self.read_ok)
        # 含未结算余量：UI 上"今日已用"是连续的，而持久化是 5 秒粒度。
        tu = int(b.get("up", 0)) + int(self._pend_up)
        td = int(b.get("down", 0)) + int(self._pend_down)
        return {
            "ok": ok,
            "has_psutil": bool(self.available),
            "err": self.err or (u"" if ok else u"还没读到网卡计数"),
            "interval": self.interval,
            "rate_up": self.rate_up if ok else 0.0,
            "rate_down": self.rate_down if ok else 0.0,
            "today_up": tu,
            "today_down": td,
            "today_total": tu + td,
        }

    def snapshot(self):
        with self._lock:
            return self.snapshot_locked()

    def pct(self):
        u"""今日上下行占比 (up_frac, down_frac)，没数据返回 None。

        UI 画扇形前必须先问这个：分母为 0 直接除会抛 ZeroDivisionError，
        而那个异常在 tkinter 回调里会被静默吞掉，表现就是"什么都没画"。
        """
        s = self.snapshot()
        tot = int(s["today_up"]) + int(s["today_down"])
        if tot <= 0:
            return None
        return (float(s["today_up"]) / tot, float(s["today_down"]) / tot)

    def set_interval(self, v):
        with self._lock:
            self.interval = clamp_interval(v)
            return self.interval

    # ---------------------------------------------------------------- 统计桶
    def hourly(self):
        u"""今日 24 桶。没有数据的小时给 0，不跳过 —— 跳过会让柱状图 x 轴错位。"""
        with self._lock:
            out = []
            for h in range(24):
                b = self.hours.get(str(h)) or {"up": 0, "down": 0}
                out.append((h, int(b.get("up", 0)), int(b.get("down", 0))))
            return out

    def monthly(self):
        u"""本月每日合计 [(day, up, down)]，给月历格子用。"""
        with self._lock:
            try:
                y, m = time.localtime().tm_year, time.localtime().tm_mon
            except Exception:
                y, m = 1970, 1
            if m == 12:
                ny, nm = y + 1, 1
            else:
                ny, nm = y, m + 1
            ndays = (time.mktime((ny, nm, 1, 0, 0, 0, 0, 0, -1)) -
                     time.mktime((y, m, 1, 0, 0, 0, 0, 0, -1))) / 86400.0 + 0.5
            ndays = max(28, min(31, int(ndays)))
            out = []
            for d in range(1, ndays + 1):
                key = "%04d-%02d-%02d" % (y, m, d)
                b = self.days.get(key) or {"up": 0, "down": 0}
                out.append((d, int(b.get("up", 0)), int(b.get("down", 0))))
            return out

    def month_total(self):
        ups = downs = 0
        for _d, u, dn in self.monthly():
            ups += u
            downs += dn
        return ups, downs

    # ---------------------------------------------------------------- 落盘
    def load(self):
        if not self.path or not os.path.exists(self.path):
            return False
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                days = d.get("days") or {}
                if isinstance(days, dict):
                    clean = {}
                    for k, v in days.items():
                        if not isinstance(v, dict):
                            continue
                        try:
                            clean[str(k)] = {"up": int(v.get("up", 0)),
                                             "down": int(v.get("down", 0))}
                        except Exception:
                            continue
                    if len(clean) > 400:          # 只留最近 400 天
                        for k in sorted(clean.keys())[:-400]:
                            clean.pop(k, None)
                    self.days = clean
                hrs = d.get("hours") or {}
                if isinstance(hrs, dict) and d.get("day") == self.day:
                    self.hours = hrs
                else:
                    self.hours = {}
            self.day = today_str()
            return True
        except Exception as e:
            self.err = u"读流量历史失败：%s" % e
            return False

    def save(self, path=None):
        with self._lock:
            return self._save_locked(path)

    def _save_locked(self, path=None):
        p = path or self.path
        if not p:
            return False
        self._last_save = time.monotonic()
        try:
            d = {"v": 2, "day": self.day, "hours": self.hours, "days": self.days}
            tmp = p + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(d, f, ensure_ascii=False)
            os.replace(tmp, p)               # 原子替换，断电不会留半个 JSON
            return True
        except Exception as e:
            self.err = u"写流量历史失败：%s" % e
            return False

    def maybe_save(self, force=False):
        now = time.monotonic()
        if not force and now - self._last_save < SAVE_TICK:
            return False
        return self.save()

    def flush(self):
        u"""收尾：把待结算余量并进桶再落盘。退出程序时必须调一次。

        不调的话，最后 0~5 秒的流量只活在内存里，下次启动对不上账。
        """
        with self._lock:
            self._settle_locked(time.monotonic())
            return self._save_locked()

    def reset_month(self):
        with self._lock:
            try:
                y, m = time.localtime().tm_year, time.localtime().tm_mon
                pre = "%04d-%02d-" % (y, m)
                for k in list(self.days.keys()):
                    if k.startswith(pre):
                        self.days.pop(k, None)
                self.hours = {}
                self._save_locked()
                return True
            except Exception:
                return False

    # ---------------------------------------------------------------- 格式化
    @staticmethod
    def fmt(n):
        return fmt_bytes(n)

    @staticmethod
    def rate(n):
        return fmt_rate(n)


# ---------------------------------------------------------------------------
# 自检
# ---------------------------------------------------------------------------
def selftest():
    import tempfile

    ok = fail = 0

    def chk(name, cond, extra=""):
        nonlocal ok, fail
        if cond:
            ok += 1
            print(u"  [PASS] %s" % name)
        else:
            fail += 1
            print(u"  [FAIL] %s %s" % (name, extra))

    print(u"== AnonymousTraffic 自检 ==")

    chk(u"clamp 3->5", clamp_interval(3) == 5)
    chk(u"clamp 20->30", clamp_interval(20) == 30)
    chk(u"clamp 1 保留", clamp_interval(1) == 1)
    chk(u"clamp 非法给默认", clamp_interval("x") == DEFAULT_INTERVAL)

    chk(u"fmt 0", fmt_bytes(0) == u"0 B")
    chk(u"fmt 1024", fmt_bytes(1024) == u"1.0 KB", fmt_bytes(1024))
    chk(u"fmt 1.5MB", fmt_bytes(int(1.5 * 1024 * 1024)) == u"1.5 MB",
        fmt_bytes(int(1.5 * 1024 * 1024)))
    chk(u"fmt 2.5GB", fmt_bytes(int(2.5 * 1024 ** 3)) == u"2.5 GB",
        fmt_bytes(int(2.5 * 1024 ** 3)))
    chk(u"rate 带 /s", fmt_rate(2048) == u"2.0 KB/s", fmt_rate(2048))

    tmp = os.path.join(tempfile.gettempdir(), "anon_traffic_test.json")
    try:
        os.remove(tmp)
    except Exception:
        pass

    m = TrafficMeter(tmp, ui_interval=1)
    chk(u"可读网卡计数", m._counters() is not None or not m.available, m.err)
    snap = m.sample()
    chk(u"快照字段齐全",
        all(k in snap for k in ("rate_up", "rate_down", "today_up",
                                "today_down", "today_total", "has_psutil")))

    m._accrue(1024, 4096)
    chk(u"累计上行", m.days[m.day]["up"] >= 1024)
    chk(u"累计下行", m.days[m.day]["down"] >= 4096)
    hb = m.hourly()
    chk(u"hourly 24 桶", len(hb) == 24)
    chk(u"hourly 累计正确", sum(x[1] for x in hb) == m.days[m.day]["up"])
    mb = m.monthly()
    chk(u"monthly 天数 28~31", 28 <= len(mb) <= 31, len(mb))

    chk(u"强制落盘", m.save())
    m2 = TrafficMeter(tmp, ui_interval=1)
    chk(u"回读天数一致", m2.days.get(m.day, {}).get("down") == m.days[m.day]["down"])
    chk(u"回读今日总量", m2.snapshot()["today_total"] >= 5120)

    # ---- 三层阈值 ----
    m7 = TrafficMeter(None, ui_interval=1)
    before = m7.days.get(m7.day, {}).get("up", 0)
    m7._pend_up = 777
    m7._settle_locked(time.monotonic())
    chk(u"5 秒结算把余量并进桶",
        m7.days.get(m7.day, {}).get("up", 0) >= before + 777)
    chk(u"结算后余量清零", m7._pend_up == 0)

    m8 = TrafficMeter(None, ui_interval=1)
    m8._pend_up = 12345
    chk(u"未结算余量也计入今日", m8.snapshot()["today_up"] >= 12345)
    m8.flush()
    chk(u"flush 后余量进桶", m8.days.get(m8.day, {}).get("up", 0) >= 12345)

    # ---- 读失败不能被当成 0 速率 ----
    m5 = TrafficMeter(None, ui_interval=1)
    m5.available = False
    chk(u"缺 psutil 时 ok=False", m5.sample()["ok"] is False)
    chk(u"缺 psutil 时 has_psutil=False", m5.snapshot().get("has_psutil") is False)
    chk(u"无数据时 pct 返回 None", m5.pct() is None)

    m6 = TrafficMeter(None, ui_interval=1)
    m6._accrue(1024, 3072)
    r = m6.pct()
    chk(u"pct 两段和为 1", r is not None and abs(sum(r) - 1.0) < 1e-6, r)
    chk(u"pct 上行 25%", r is not None and abs(r[0] - 0.25) < 1e-6, r)

    # ---- 跨天 / 休眠 ----
    m3 = TrafficMeter(None, ui_interval=1)
    m3.day = "2000-01-01"
    m3.hours = {"3": {"up": 1, "down": 1}}
    m3._roll_day(time.monotonic())
    chk(u"跨天重置小时桶", m3.hours == {})
    chk(u"跨天换日期", m3.day == today_str())

    m4 = TrafficMeter(None, ui_interval=1)
    m4.available = True
    m4._last = (time.monotonic() - 9999, 0, 0)
    m4._win = [(9e9, 9e9)]
    m4.rate_up = 9e9
    m4._counters = lambda: (100, 100)
    m4.sample()
    chk(u"休眠后丢弃异常速率", m4.rate_up < 1e8, m4.rate_up)
    chk(u"休眠期间增量照加", m4.snapshot()["today_up"] >= 100,
        m4.snapshot()["today_up"])

    try:
        os.remove(tmp)
    except Exception:
        pass

    print(u"== %d PASS / %d FAIL ==" % (ok, fail))
    return fail == 0


if __name__ == "__main__":
    import sys
    if "--selftest" in sys.argv:
        sys.exit(0 if selftest() else 1)
    _p = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "traffic.json")
    _m = TrafficMeter(_p, ui_interval=1)
    print(u"psutil: %s" % (u"OK" if _m.available else u"缺失"))
    try:
        while True:
            _s = _m.sample()
            print(u"\r  \u2191 %s   \u2193 %s   今日 %s / %s      "
                  % (fmt_rate(_s["rate_up"]), fmt_rate(_s["rate_down"]),
                     fmt_bytes(_s["today_up"]), fmt_bytes(_s["today_down"])),
                  end="")
            time.sleep(UI_TICK)
    except KeyboardInterrupt:
        _m.flush()
        print(u"\n已保存。")
