# -*- coding: utf-8 -*-
u"""
匿名者 · 上网助手  v9.2
=========================================================
一个入口，自动认出你现在连的是哪家的校园网，然后调度对应的认证引擎。

支持识别：
  * 深澜 Srun      （srun_portal / get_challenge / SRBX1）
  * 中兴 石斧/ZX  （webauth.do / wlanacip / wlanuserip / pageid / 1.1.1.1）
  * 锐捷 ePortal   （/eportal/portal/login?callback=dr1003）
  * 未知 / 已放通  （给出为什么不认识、卡在哪一跳）

设计原则：
  1. 只用标准库。不依赖 requests，谁都能跑。
  2. 识别不发送任何凭据。只做无账号的 GET 探测。
  3. 账号永远打码显示；明文只在写配置那一瞬间出现，且不落日志。
  4. 识别失败必须能说清楚原因（超时 / DNS / 跳转环 / 被校园网拦域名）。

命令行：
  python AnonymousAuth.py                 打开面板
  python AnonymousAuth.py --detect        只识别，打印报告
  python AnonymousAuth.py --detect --json 机器可读
  python AnonymousAuth.py --auto          识别后直接拉起对应引擎
  python AnonymousAuth.py --run srun      强制用深澜引擎
  python AnonymousAuth.py --selftest      本地假门户自检（验证识别逻辑）
  python AnonymousAuth.py --sync srun     把融合层账号写进引擎配置
"""

import os
import re
import sys
import ssl
import json
import time
import socket
import struct
import random
import base64
import hashlib
import hmac
import html as _html
import argparse
import subprocess
import threading
import multiprocessing
import http.client
import urllib.parse
import urllib.error
import collections

# 32x32 骷髅 PNG（base64），内置着，不依赖 Pillow 也不依赖外部文件
ICON_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAGHUlEQVR4nMVXQW8b1xH+Zt9b7ooil6RsCz2nQHNoKp8sF5Xj1qKtGFHiBol7iw/pH2hQH+oCvaRo2lORHm0D8cEpICNFXFmqbcV27MaB1Cq++UIbKWC4diGLpEmKu8t9u9zd6WFFRhQpS2jc9gOIt+DOm5k3M9+bHUICASACoGezuV8R4RBALwOIAWj4ZljXwV8w45Ztr/0GQLtjkzoPuVzuMEAnATrKDAA8UBsRgYigaf1+RVEEAGAetJdABAC8APDv19bWbgAQBACZTGFC0/gLIiJm7njXY0EIgSiKEEURlFKIonafiXQ6AyKCYRiIomizIzGAiIh0ZuY4ppcdp75IuVwuz4xZIu2HzBwASG02zMxYW2tgeDiDdHoI+/aNY2LiB2i1WtA0DUSEIAgwM3MBnudhdfUJ0ulhmKY5yJGAiFLM8edEeIMyGeuUEOJ36yfXN0pKKdFsNkEEFItFvPvuzzA2NoahoSHk8/me0zMzVlZWoJSP8+fP48MPz+Hx43/CsvIgos1OtIlIj6Lol2RZuUWAvr/+oht2KSXq9RomJydx8uTPcfDgQRARfN9PNLTboCSpXaRSKcRxjEwmg0ePHuGjj/6IDz74A8KwDV1P3m1IBwD+O+VyBd5cNEJINBo1TE9P48KFGZim2S083/dh2zaklD2nYmYQEQqFAuI4RhRF0HUds7OzePvtExBCgEjr2UNEIMvKRxtPLoSA6zo4cOAA5ufnEMcxbNvGuXPnYNvJ/0ePvoJGowEhRNe4lBK+7+Ps2bOwbQcTExMoFidhmiY++eQiTpw4gaGh9MYoJJGwrDxv/OXzIyylzleuXOUgCNhxHH7rreOMhJdsmkN8/foNDoKAK5UK12o1rlarrJQaIHedPc9jpRRPTR1lISQXCrt67PU4UCjsYl1P8bFjb7Druux5Hs/OzrKUOu/atYdHR7/FUko+cmSKm80mP336lCuVCiultpB7hRuNBiul+OrVBc5kspzLFXoc6OE6EaHdDjA+vg+GYcAwDNy69VeEYcJ5pRSGh7NYXv4SlUoFuq4jDMNnyC2jWq0iiiKMjX0P+XwBYRj2FO+W1yyRBs/zcOjQjyBlwk7TNOG6NvbvH8eePXsQhiHS6TSUUlvKjY6OIgiCPsZ0sVUKPM/jcrnMvu/zm2/210AYhvzw4UNeWvobO47DnucNrBXP89h1XV5YGJwCsqx8Dwc1TYPj2Jibm8Phw0XYto04jnHmzJkuC6amjoCZMTc3j9Onz+DKlb/A8zy02+0uCzpsqVar2L17N6anX8dnn92AZeW6PaMvAp0opFIGT04W2XVdrtdrXC6XuQOlFK+urrLv+/zqq9MMgD/99BorpbharXblPM/jx4//xczMH3/8JzYMk/P5Ed5sr8+BxIndTKTxa6+9zq7rchAEXC6XuVwu88rKCrfbbb506RJLqbOUOheLh7nVanG1WuUnT57w6uoq12o1Zma+ePHPPDycYcvK9YW/jwUdRFGIQmEEly9fxrFjP8bNmzchpYQQApZlQSmFmZkLsCwLL7zwbdy9exeLi0vIZrMYHk6aUL3ewHvv/RrvvPPT9dSKgW26rwY2QkoJx3EQBArvv/9bnDr1C1y7dh0vvfRdLC9/ib1796JUKuHFF7+DUuke9u8fx1df/QMjIwUcP/4T3LtX2qoZfV1zWxkHgDAMkcvlAAC2bUPTNNy+fRvtdhsPHjyAlAKlUgmGYeD+/fuwbRt37txBpVKFUgqWlYemaVsa39YB4OuvHF1POJ7NZiGlRCqVgqZp3UZlmiYMI4VMJgPDSEEIgTAMn2l8Rw4AyQ2plIJt22i1Wmg2mwPXtbUmXNftUndHup9VAx0wc/dq9n2/ewVLKQeuQgh4nrft6XfsAADEcYw4jrs57RTWVmunVW8HuSMpJDdk5/twO+PPqvo+veh+Hm2PjtKdrjtArBHRNx08/mMQkaYxx0tIorDjSDwHxABi5nhJi2OeX49CtN2u54iIiLQ45nlNCDqdDAmkAwj+B8aDZDqKPxeCTu94NHsOGDiaaQCE49QXiXgK4IUkEv+NwiQt0c0LRDzlOPVFdIZT/B/H838D0Wb+JkUMEpsAAAAASUVORK5CYII="
)

APP_NAME = u"\U0001F576 匿名者 · 上网助手"
VERSION = u"v9.33"

# ---------------------------------------------------------------------------
# 隐私模式（主播模式）
#
#   【为什么需要一个全局开关，而不是只改日志】
#   用户开直播 / 共享屏幕时，出事的地方从来不是"他盯着看的那个标签"，
#   而是：状态栏的账号、日志里的 IP、诊断包里的域名、弹窗里的门户地址。
#   只要有一处漏掉，前面打码就全白做。所以这里设一个进程级开关，
#   所有对外文本统一走 privacy_filter()，一个入口收口。
#
#   【默认关】
#   开着的话，用户自己排查问题时看不到任何有用信息（IP 是 **，
#   域名是 **），会误以为程序坏了。所以默认关，面板上一个勾选框切。
# ---------------------------------------------------------------------------
PRIVACY_ON = False

_IPV4_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
_MAC_RE = re.compile(r"\b([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\b")
_EDU_RE = re.compile(r"\b((?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+edu\.cn)\b",
                     re.I)
_FLOW_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(TB|GB|MB|KB|B)\b")
_LONGNUM_RE = re.compile(r"\b\d{8,}\b")


# 需要精确替换的机密串（账号 / 密码 / 学号）。
#   为什么不靠正则猜：学号和身份证一样没有固定长度，猜短了漏、
#   猜长了把端口和时间戳一起打掉。注册进来按原文替换，一个不漏一个不错。
_PRIV_SECRETS = []


def privacy_register(*vals):
    u"""把已知机密登记到隐私过滤器。配置加载后、改密码后都要调一次。"""
    global _PRIV_SECRETS
    out = []
    for v in vals:
        v = (u"%s" % (v or u"")).strip()
        if len(v) >= 4 and v not in out:
            out.append(v)
    # 长的先替，避免短串先吃掉长串的一部分（X2026 先替，X20261110 就残了）
    out.sort(key=len, reverse=True)
    _PRIV_SECRETS = out
    return len(out)


def set_privacy(on):
    u"""切换隐私模式，返回当前状态。"""
    global PRIVACY_ON
    PRIVACY_ON = bool(on)
    return PRIVACY_ON


def privacy_on():
    return bool(PRIVACY_ON)


def privacy_filter(text):
    u"""对外文本的最后一层。隐私模式关着就原样返回。

    脱敏范围（按误伤风险从低到高排）：
      IP      10.37.7.223   -> 10.37.*.*      （保留网段，能判断"是不是内网"）
      MAC     aa:bb:cc:..   -> aa:bb:**:**:**:**  （保留厂商前 3 字节，判断设备用）
      edu.cn  auth.xx.edu.cn-> ***.edu.cn     （学校身份不暴露）
      流量    86.56 GB      -> ** GB          （今日用量也算隐私）
    刻意不动的：端口、状态码、耗时、置信度 —— 这些是排障必需，
    脱敏掉只会让用户看不懂自己的日志。
    """
    if not text or not PRIVACY_ON:
        return text
    s = u"%s" % text
    # 1) 注册过的机密整串替换（账号 / 密码）
    for sec in _PRIV_SECRETS:
        if sec and sec in s:
            s = s.replace(sec, u"**")
    # 2) 兜底：8 位以上连续数字（学号 / 手机号 / 时间戳）
    #    时间戳被打码是故意的 —— 隐私模式下"记录中返回的数值"也算隐私。
    s = _LONGNUM_RE.sub(u"**", s)
    s = _IPV4_RE.sub(lambda m: u"%s.%s.*.*" % (m.group(1), m.group(2)), s)
    s = _MAC_RE.sub(lambda m: u":".join(m.group(1).split(":")[:2] + ["**"] * 4)
                    if ":" in m.group(1) else
                    u":".join(m.group(1).split("-")[:2] + ["**"] * 4), s)
    s = _EDU_RE.sub(u"***.edu.cn", s)
    s = _FLOW_RE.sub(lambda m: u"** %s" % m.group(2), s)
    return s


def mask_isp(isp):
    u"""运营商归一成行业通称：中国电信集团公司 -> 电信。

    原始字符串五花八门："中国电信集团公司"、"CHINANET"、"CMCC"、
    "中国移动通信集团重庆有限公司"。直接显示没法看，砍前两个字又会
    出现"中国"、"CHIN"这种废话。

    做法：按已知关键词匹配，命中就输出通称；都不中就去掉
    "中国/集团/公司"这类无信息量的词再截断。

    v9.19：不再输出"中国**"。那个形式既难认（星号不提供信息），
    又容易让人误以为是自家宽带 —— 而"电信/联通"已经足够说明
    "这条出口是哪一类"，同时不足以定位到具体账户或具体分公司。
    """
    s = (isp or u"").strip()
    if not s:
        return u""
    low = s.lower()
    table = (
        (u"电信", u"电信"), (u"chinanet", u"电信"), (u"chinatelecom", u"电信"),
        (u"联通", u"联通"), (u"unicom", u"联通"), (u"cucc", u"联通"),
        (u"移动", u"移动"), (u"cmcc", u"移动"), (u"china mobile", u"移动"),
        (u"教育", u"教育网"), (u"cernet", u"教育网"),
        (u"铁通", u"铁通"), (u"tietong", u"铁通"),
        (u"广电", u"广电"), (u"cbn", u"广电"),
        (u"鹏博士", u"鹏博士"), (u"dr.peng", u"鹏博士"),
        (u"长城", u"长城宽带"),
        (u"亚马逊", u"亚马逊"), (u"aws", u"亚马逊"),
        (u"阿里", u"阿里云"), (u"alibaba", u"阿里云"), (u"aliyun", u"阿里云"),
        (u"腾讯", u"腾讯云"), (u"tencent", u"腾讯云"),
        (u"华为", u"华为云"), (u"huawei", u"华为云"),
    )
    for k, v in table:
        if k in s or k in low:
            return v
    for junk in (u"中国", u"集团", u"公司", u"有限", u"CHINA", u"China"):
        s = s.replace(junk, u"")
    s = s.strip()
    return s[:4] if s else u"未识别"

# ---------------------------------------------------------------------------
# 并行度：按本机 CPU 线程数自适应
#   以前扫描线程数写死 64，4 核笔记本上等于把 GIL 和网卡排队排满，
#   16 核服务器上又只用了皮毛。现在按 os.cpu_count() 推：
#     主动探测（HTTP，IO 密集）  -> CPU*3，封顶 24
#     内网扫描（TCP connect）    -> CPU*6，封顶 192，至少 32
#   数值在面板状态栏显示，用户能一眼看到"这台机器跑的是几路"。
# ---------------------------------------------------------------------------
def _cpu_threads():
    """本机逻辑线程数。拿不到就按 4 算，绝不返回 0。"""
    try:
        n = os.cpu_count()
        if n and n > 0:
            return int(n)
    except Exception:
        pass
    try:
        n = multiprocessing.cpu_count()
        if n and n > 0:
            return int(n)
    except Exception:
        pass
    return 4


CPU_THREADS = _cpu_threads()
PROBE_WORKERS = max(4, min(24, CPU_THREADS * 3))
SCAN_WORKERS = max(32, min(192, CPU_THREADS * 6))
CPU_LABEL = u"%d 线程" % CPU_THREADS


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "config.ini")
REPORT_FILE = os.path.join(BASE_DIR, "detect_report.txt")
LOG_FILE = os.path.join(BASE_DIR, "anonymous.log")

ENGINES = {
    "srun": {
        "name": u"深澜 Srun 引擎",
        "dir": os.path.join(BASE_DIR, "engines", "srun"),
        "file": "SrunAuth.py",
        "config": "config.ini",
    },
    "shifu": {
        "name": u"石斧 / 中兴 ZX 引擎",
        "dir": os.path.join(BASE_DIR, "engines", "shifu"),
        "file": "ShifuAuth.py",
        "config": "config.ini",
    },
}

SYSTEM_LABEL = {
    "srun": u"深澜 Srun",
    "shifu": u"石斧 / 中兴 ZX",
    "ruijie": u"锐捷 ePortal",
    "vendor": u"网卡厂商线索",
    "unknown": u"未识别",
    "online": u"已放通（无需认证）",
}

SKULL = [
    u"           ______                ",
    u"        .-\"      \"-.             ",
    u"       /            \\            ",
    u"      |              |           ",
    u"      |,  .-.  .-.  ,|           ",
    u"      | )(_o/  \\o_)( |           ",
    u"      |/     /\\     \\|           ",
    u"      (_     ^^     _)           ",
    u"       \\__|IIIIII|__/            ",
    u"        | \\IIIIII/ |             ",
    u"        \\          /             ",
    u"         `--------`              ",
]

BANNER = (
    u"\n" + u"\n".join(SKULL) + u"\n"
    u"\n        PRESS  WIFI  BROM !\n"
    u"\n==========================================================\n"
    u"   \U0001F576  匿名者 · 上网助手   %s\n"
    u"   Portal Auto-Auth Client    (深澜 Srun / 石斧 ZX 双引擎)\n"
    u"   %s\n"
    u"==========================================================\n"
    % (VERSION, time.strftime("%Y-%m-%d %H:%M:%S"))
)


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------

def mask_text(text, keep_head=2, keep_tail=3):
    u"""账号/密码打码。任何对外输出都必须先过这里。

    隐私模式下不再保留头尾 —— 保留头尾的 X2****110 仍然能被人
    对着学号规则猜出来（年级 + 序号），等于没打。
    """
    s = (text or u"").strip()
    if not s:
        return u"(未填)"
    if PRIVACY_ON:
        return u"**"
    n = len(s)
    if n >= keep_head + keep_tail + 2:
        return s[:keep_head] + u"*" * (n - keep_head - keep_tail) + s[-keep_tail:]
    if n >= 5:
        return s[:2] + u"*" * (n - 4) + s[-2:]
    if n >= 2:
        return s[:1] + u"*" * (n - 2) + s[-1:]
    return u"*"


def log(msg, level="INFO"):
    # 落盘前过一遍隐私过滤：日志文件是最容易被"不小心发出去"的东西，
    # 用户把 auth.log 贴到群里求助的时候，里面不该有他的 IP 和学校域名。
    line = u"[%s] [%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), level,
                              privacy_filter(msg))
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + u"\n")
    except Exception:
        pass


def _ssl_context(strict=False):
    u"""建 TLS 上下文。

    strict=False（默认）：不验证书、不验主机名。
      为什么默认是这个：校园网关大量用自签证书，而且很多把 443 劫持到
      内网 IP —— 主机名必然对不上。这里要是严格验证，探测直接全灭。
    strict=True：正常验证。
      外网心跳、204 探测、OTA 这类请求必须走这条 —— 那些站点有正规证书，
      关掉验证等于放弃中间人防护。
    """
    ctx = ssl.create_default_context()
    if strict:
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


# ---------------------------------------------------------------------------
# HTTP 探测层（不跟随重定向，逐跳自己走，才能看清整条跳转链）
# ---------------------------------------------------------------------------

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

REDIRECT_CODES = (301, 302, 303, 307, 308)


def http_probe(url, timeout=5.0, source_ip="", max_body=6000, ua=None,
               verify="auto"):
    u"""单次 GET，HTTPS 分级验证。返回 dict。

    verify:
      "auto"  先严格验证；只有证书失败才降级重试一次，并标 insecure=True
              （外网站点走严格那条，自签网关自动落到降级，不用调用方关心）
      "strict" 只严格，失败就报 ssl
      "loose"  直接不验证（已知是自签网关时用，省一次握手）
    """
    if verify == "loose":
        return _http_probe1(url, timeout, source_ip, max_body, ua, False)
    r = _http_probe1(url, timeout, source_ip, max_body, ua, True)
    if r.get("err") == "ssl" and verify == "auto":
        r2 = _http_probe1(url, timeout, source_ip, max_body, ua, False)
        if not r2.get("err"):
            r2["insecure"] = True
            r2["ssl_note"] = u"证书校验失败，已降级（自签或劫持）"
            return r2
    return r


def _http_probe1(url, timeout=5.0, source_ip="", max_body=6000, ua=None,
                 strict=False):
    u"""单次 GET。返回 dict：status / headers / body / ms / err / url。"""
    t0 = time.time()
    out = {"url": url, "status": -1, "headers": {}, "body": "",
           "ms": 0, "err": "", "final_url": url}
    conn = None
    try:
        p = urllib.parse.urlparse(url)
        if not p.hostname:
            raise ValueError(u"URL 缺少主机名")
        scheme = (p.scheme or "http").lower()
        port = p.port or (443 if scheme == "https" else 80)
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        src = (source_ip, 0) if source_ip else None
        if scheme == "https":
            conn = http.client.HTTPSConnection(p.hostname, port, timeout=timeout,
                                               source_address=src,
                                               context=_ssl_context(strict))
        else:
            conn = http.client.HTTPConnection(p.hostname, port, timeout=timeout,
                                              source_address=src)
        conn.request("GET", path, headers={
            "User-Agent": ua or DEFAULT_UA,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.6",
            "Cache-Control": "no-cache",
            "Connection": "close",
        })
        resp = conn.getresponse()
        out["status"] = resp.status
        out["headers"] = {k.lower(): v for k, v in resp.getheaders()}
        raw = resp.read(max_body)
        # 认证页经常 GBK，先 utf-8 再回退
        for enc in ("utf-8", "gbk", "latin-1"):
            try:
                out["body"] = raw.decode(enc, "strict")
                break
            except (UnicodeDecodeError, LookupError):
                continue
        if not out["body"]:
            out["body"] = raw.decode("utf-8", "replace")
    except socket.timeout:
        out["err"] = "timeout"
    except socket.gaierror:
        out["err"] = "dns"
    except ssl.SSLError:
        out["err"] = "ssl"
    except ConnectionRefusedError:
        out["err"] = "refused"
    except ConnectionResetError:
        out["err"] = "reset"
    except OSError as e:
        out["err"] = "os:%s" % e.__class__.__name__
    except Exception as e:
        out["err"] = "other:%s" % e.__class__.__name__
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        out["ms"] = int((time.time() - t0) * 1000)
    return out


ERR_TEXT = {
    "timeout": u"超时（被拦 / 不可达）",
    "dns": u"DNS 解析失败",
    "ssl": u"TLS 握手失败（自签证书或中间人）",
    "refused": u"端口拒绝",
    "reset": u"连接被重置",
}


def follow_chain(url, timeout=5.0, source_ip="", max_hops=6):
    u"""逐跳跟随，最多 max_hops 跳。返回 hop 列表。"""
    chain = []
    seen = set()
    cur = url
    for _ in range(max_hops):
        hop = http_probe(cur, timeout=timeout, source_ip=source_ip)
        chain.append(hop)
        loc = (hop["headers"].get("location") or "").strip()
        if hop["status"] in REDIRECT_CODES and loc:
            nxt = urllib.parse.urljoin(cur, loc)
            if nxt in seen or nxt == cur:
                chain.append({"url": nxt, "status": -2, "headers": {}, "body": "",
                              "ms": 0, "err": "loop", "final_url": nxt})
                break
            seen.add(nxt)
            cur = nxt
            continue
        break
    return chain


PRIVATE_RE = re.compile(
    r"^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)"
)


def is_private_host(host):
    if not host:
        return False
    host = host.strip("[]").lower()
    if host in ("localhost", "1.1.1.1", "1.0.0.1"):
        return True
    return bool(PRIVATE_RE.match(host))


# 正常放通时会被跳到的公共域名 —— 出现它们说明"已经能上网了"
OK_DOMAINS = (
    "microsoft.com", "msftconnecttest.com", "msftncsi.com", "msncsi.com.cn",
    "apple.com", "gstatic.com", "google.com", "google.cn", "miui.com",
    "vivo.com.cn", "hicloud.com", "connectivitycheck", "firefox.com",
    "baidu.com", "qq.com", "bing.com", "msn.com", "sogou.com", "360.cn",
    "gov.cn", "edu.cn",
)


def is_ok_domain(host):
    h = (host or "").lower()
    return any(h == d or h.endswith("." + d) for d in OK_DOMAINS)


PORTAL_HINTS = (
    "srun_portal", "webauth.do", "ebauth.do", "eportal", "/portal/login",
    "ac_id=", "wlanacip", "wlanuserip", "wlanacname", "pageid=",
)


def has_portal_hint(text):
    t = (text or "").lower()
    return any(k in t for k in PORTAL_HINTS)


# ---------------------------------------------------------------------------
# 识别码表（想加新设备，只改这里）
#   (系统, 权重, 字段, 正则, 说明)
#   字段：url=地址/跳转目标  body=页面正文  header=响应头
#   权重 >=8 视为"一锤定音"证据
# ---------------------------------------------------------------------------

SIGNATURES = [
    # ---- 深澜 Srun ----
    ("srun", 10, "url", r"/cgi-bin/get_challenge", u"深澜质询接口 get_challenge"),
    ("srun", 10, "url", r"/cgi-bin/srun_portal", u"深澜登录接口 srun_portal"),
    ("srun", 8, "url", r"/srun_portal_pc(\.php)?", u"深澜 PC 认证页 srun_portal_pc"),
    ("srun", 6, "url", r"/srun_portal(?!_pc)", u"深澜认证路径 srun_portal"),
    ("srun", 6, "url", r"[?&]ac_id=\d+", u"ac_id 参数"),
    ("srun", 6, "url", r"[?&]theme=[\w\-]+", u"theme 主题参数"),
    ("srun", 10, "body", r"\{SRBX1\}", u"加密前缀 {SRBX1}"),
    ("srun", 8, "body", r"srun_bx1", u"加密标识 srun_bx1"),
    ("srun", 6, "body", r"srun_portal", u"页面内 srun_portal 字样"),
    ("srun", 5, "body", r"/site/srun_portal\.js", u"深澜前端脚本"),
    ("srun", 4, "body", r"ac_id\s*[:=]\s*\d+", u"JS 内 ac_id 赋值"),
    ("srun", 5, "header", r"SRun", u"响应头含 SRun"),

    # ---- 石斧 / 中兴 ZX ----
    ("shifu", 10, "url", r"webauth\.do", u"中兴认证入口 webauth.do"),
    ("shifu", 10, "url", r"ebauth\.do", u"中兴认证入口 ebash.do"),
    ("shifu", 8, "url", r"[?&]wlanacip=", u"wlanacip 参数"),
    ("shifu", 8, "url", r"[?&]wlanuserip=", u"wlanuserip 参数"),
    ("shifu", 6, "url", r"[?&]wlanacname=", u"wlanacname 参数"),
    ("shifu", 5, "url", r"[?&]pageid=\d+", u"pageid 参数"),
    ("shifu", 8, "body", r"wlanacip", u"页面内 wlanacip 字段"),
    ("shifu", 8, "body", r"wlanuserip", u"页面内 wlanuserip 字段"),
    ("shifu", 6, "body", r"wlanacname", u"页面内 wlanacname 字段"),
    ("shifu", 6, "body", r"name\s*=\s*[\"']?pageid", u"表单隐藏页 pageid"),
    ("shifu", 6, "body", r"pcauth\.js", u"石斧 pcauth.js"),
    ("shifu", 4, "body", r"LOGINSUCC", u"成功标志 LOGINSUCC"),
    # 【v9.11】ZX BOSS 自助门户：认证服务器自己的那张 Vue 单页
    #   深澜的自助服务是另一套（8800 端口 / SelfService，标题也不一样），不会撞车
    ("shifu", 10, "url", r"/self/index\.html", u"自助门户 /self/index.html"),
    ("shifu", 10, "body", r"<title>\s*用户自助管理\s*</title>", u"自助门户标题「用户自助管理」"),
    ("shifu", 6, "body", r"/self/static/js/app\.[0-9a-f]{8,}", u"自助门户 app.js 构建产物"),

    # ---- 锐捷 ePortal（第三类，认出来就别用错引擎）----
    ("ruijie", 10, "url", r"/eportal/portal/login", u"锐捷 ePortal 登录接口"),
    ("ruijie", 8, "body", r"dr1003", u"锐捷 callback dr1003"),
    ("ruijie", 6, "body", r"/eportal/", u"页面引用 /eportal/"),
]


def score_hops(hops, tag=""):
    u"""对一段跳转链打分，返回 (scores, hits)。"""
    scores = collections.Counter()
    hits = []
    for hop in hops:
        for system, weight, field, pat, label in SIGNATURES:
            if field == "url":
                text = hop.get("url", "")
            elif field == "body":
                text = hop.get("body", "")
            else:
                text = " ".join("%s:%s" % (k, v) for k, v in (hop.get("headers") or {}).items())
            if not text:
                continue
            try:
                matched = re.search(pat, text, re.I | re.M)
            except re.error:
                continue
            if matched:
                scores[system] += weight
                hits.append({
                    "system": system, "weight": weight, "label": label,
                    "field": field, "tag": tag, "url": hop.get("url", ""),
                    "sample": (matched.group(0) or "")[:60],
                })
    return scores, hits


# ---------------------------------------------------------------------------
# 认证页地址提取 + 主动探测（不带任何账号）
# ---------------------------------------------------------------------------

BODY_URL_RE = re.compile(
    r"""(?:location(?:\.href)?\s*=\s*|location\.replace\(\s*|window\.open\(\s*|"""
    r"""<meta[^>]+url=)["']?(https?://[^"'\s>]+)""", re.I)
FORM_ACTION_RE = re.compile(r"""<form[^>]+action\s*=\s*["']([^"']+)["']""", re.I)
IP_URL_RE = re.compile(r"https?://(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?")


def candidates_from_chain(chain):
    u"""从整条跳转链里挑出可能的门户地址，带理由和分数。"""
    cands = collections.defaultdict(lambda: {"score": 0, "why": []})

    def add(base, pts, why):
        if not base:
            return
        c = cands[base]
        c["score"] += pts
        if why not in c["why"]:
            c["why"].append(why)

    for i, hop in enumerate(chain):
        url = hop.get("url", "")
        nxt = chain[i + 1]["url"] if i + 1 < len(chain) else ""
        # 只有"跳转目标"才算门户候选；探测源自身域名不能当门户
        if hop.get("status") in REDIRECT_CODES and nxt:
            p = urllib.parse.urlparse(nxt)
            if p.hostname:
                base = "%s://%s" % (p.scheme or "http", p.netloc)
                if not is_ok_domain(p.hostname):
                    add(base, 3, u"非公网正常跳转")
                if is_private_host(p.hostname):
                    add(base, 6, u"跳转到内网地址")
                if has_portal_hint(nxt):
                    add(base, 8, u"跳转目标含认证特征")
        # 页面里再挖一层（网关原地劫持时只能靠这个）
        if hop.get("body"):
            for m in BODY_URL_RE.finditer(hop["body"]):
                u2 = m.group(1)
                p2 = urllib.parse.urlparse(u2)
                if p2.hostname and (is_private_host(p2.hostname) or has_portal_hint(u2)):
                    add("%s://%s" % (p2.scheme or "http", p2.netloc), 6, u"页面脚本跳转")
            for m in FORM_ACTION_RE.finditer(hop["body"]):
                act = urllib.parse.urljoin(hop.get("url", ""), m.group(1))
                p3 = urllib.parse.urlparse(act)
                if p3.hostname:
                    add("%s://%s" % (p3.scheme or "http", p3.netloc), 4, u"表单提交目标")
            for m in IP_URL_RE.finditer(hop["body"]):
                ip = m.group(1)
                if is_private_host(ip):
                    add("http://%s%s" % (ip, (":" + m.group(2)) if m.group(2) else ""),
                        4, u"页面内嵌内网地址")

    out = [{"base": k, "score": v["score"], "why": v["why"]}
           for k, v in cands.items() if v["score"] >= 4]
    return sorted(out, key=lambda x: -x["score"])


_SELF_PAT = "\x00self-portal\x00"   # 哨兵值：不是正则，交给 self_portal_verdict 判

_SELF_TITLES = (u"用户自助管理", u"用户自助服务", u"自助管理平台")
_SELF_ASSET_RE = re.compile(r"/self/static/(?:js|css)/app\.[0-9a-f]{8,}", re.I)
_SELF_ROUTE_RE = re.compile(r"/self/(?:index\.html)?#/Login", re.I)
_SELF_BOSS_RE = re.compile(r"JSESSIONID-BOSS", re.I)


def self_portal_verdict(r):
    u"""独立判据：<域名>/self/index.html 是不是 ZX BOSS 自助门户。

    为什么单列一条：这是认证服务器**自己的**自助页，不依赖浏览器被劫持，
    也不依赖跳转链有没有门户。只要域名对，直接打这个路径就能定案 ——
    已放通、HTTPS 劫持、只做 DNS 污染这几种"链上什么都没有"的场景全靠它。

    证据分级（200 有正文）：
      <title>用户自助管理</title>   12 分  厂商文案，最强
      /self/static/js/app.<hash>.js  6 分  Vue SPA 构建产物命名
      /self/index.html#/Login        6 分  SPA 登录路由
      Set-Cookie: JSESSIONID-BOSS-2  4 分  BOSS 是中兴的运营支撑系统
    304 条件命中                     4 分  文件确实在，但没正文，只能算弱证据

    为什么不会和深澜撞：深澜自助服务在 8800 端口、路径 /SelfService、
    标题「深澜自助服务系统」，和这套 Vue 单页没有任何重合。
    """
    status = r.get("status")
    body = r.get("body") or ""
    hdr = r.get("headers") or {}
    url = r.get("url", "")

    if status == 304:
        return {"weight": 4, "sample": "304",
                "label": u"自助管理页存在（304 条件请求命中）"}
    if status != 200:
        return None

    pts, why = 0, []
    for tok in _SELF_TITLES:
        if tok in body:
            pts += 12
            why.append(u"标题「%s」" % tok)
            break
    if _SELF_ASSET_RE.search(body):
        pts += 6
        why.append(u"app.js 构建产物")
    elif _SELF_ROUTE_RE.search(body):
        pts += 6
        why.append(u"路由 #/Login")
    if _SELF_BOSS_RE.search(hdr.get("set-cookie", "") or ""):
        pts += 4
        why.append(u"Cookie JSESSIONID-BOSS")
    if not pts:
        return None
    return {"weight": pts, "sample": why[0][:60],
            "label": u"用户自助管理页（%s）" % u" + ".join(why)}


def base_variants(u):
    u"""把一个"域名或 URL"展开成 https/http 两个探测基址。

    为什么要两个都试：http_probe 是单次 GET，**不跟随跳转**。
    认证服务器常常 http→https 301，只试 http 会拿到一个空正文的 302，
    这条判据就白瞎了。两个并发打，谁通用谁。
    """
    u = (u or "").strip()
    if not u:
        return []
    if u.lower().startswith(("http://", "https://")):
        p = urllib.parse.urlparse(u)
        host = p.netloc or p.path
    else:
        host = u.split("/")[0]
    host = host.strip().rstrip("/")
    if not host:
        return []
    out = []
    for scheme in ("https://", "http://"):
        b = scheme + host
        if b not in out:
            out.append(b)
    return out


ACTIVE_PATHS = [
    # (路径, 期望特征正则, 系统, 权重, 说明)
    #
    # 【v9.3 关键修复】以下三类接口在"已经登录成功"后依然会响应：
    #   rad_user_info  -> 深澜在线查询，已登录返回 error=ok + 余额/流量
    #   get_challenge  -> 深澜质询，任何时候都能吐 challenge
    #   webauth.do     -> 石斧认证入口，已登录也回页面
    # 以前只靠"浏览器被劫持"这一步，登录后就再也认不出来（URL 变成正常内容）。
    ("/cgi-bin/rad_user_info?callback=json&_=%d",
     r"[\"'](?:error|online_ip|wallet_balance|remain_flux|sysver)[\"']", "srun", 14,
     u"主动探测：rad_user_info 在线查询有响应（已登录也认得出）"),
    ("/cgi-bin/get_challenge?callback=json&username=anonymous_probe&_=%d",
     r"[\"']challenge[\"']", "srun", 12, u"主动探测：质询接口有响应"),
    ("/srun_portal_pc?ac_id=1", r"srun|ac_id|SRBX1", "srun", 8, u"主动探测：认证页存在"),
    ("/srun_portal?ac_id=1", r"srun|ac_id", "srun", 6, u"主动探测：srun_portal 存在"),
    ("/site/srun_portal.js", r"srun_portal|SRBX1|ac_id", "srun", 8,
     u"主动探测：srun_portal.js 存在"),
    ("/webauth.do", r"wlanacip|wlanuserip|webauth|pageid", "shifu", 12,
     u"主动探测：webauth.do 有响应"),
    ("/ebauth.do", r"wlanacip|wlanuserip|webauth", "shifu", 10, u"主动探测：ebauth.do 有响应"),
    ("/pcauth.js", r"pcauth|wlanacip|webauth", "shifu", 8,
     u"主动探测：pcauth.js 存在（石斧特征）"),
    # 【v9.11】独立判据：ZX BOSS 自助门户。200/304 都算"页面在"，
    #   具体权重由 self_portal_verdict 按标题/产物/路由/Cookie 分级给。
    ("/self/index.html", _SELF_PAT, "shifu", 12,
     u"主动探测：用户自助管理页 /self/index.html（ZX BOSS 自助门户）"),
    ("/eportal/portal/login?callback=dr1003", r"dr1003|eportal|portal", "ruijie", 12,
     u"主动探测：ePortal 有响应"),
    # 【v9.17】补三条"在线也能验"的路径。
    #   为什么加：用户反馈"明明已经登录了，程序却说未识别"。
    #   根因是登录后门户首页会被放通成 200 正常页，只有**认证接口本身**
    #   还在吐特征。eportal 根、ac_portal、rad_portal 这三个都属于
    #   "AC 设备自己的控制面"，登录后照样应答，是唯一稳的判据。
    ("/eportal/", r"eportal|portal|login", "ruijie", 6,
     u"主动探测：ePortal 根路径（登录后仍应答）"),
    ("/ac_portal/", r"ac_portal|portal|wlanac", "ruijie", 5,
     u"主动探测：ac_portal 控制面"),
    ("/cgi-bin/rad_portal", r"rad_portal|srun|portal", "srun", 8,
     u"主动探测：深澜 rad_portal 控制面"),
    # 根路径只给 3 分：家用路由器/打印机管理页也会命中关键词，
    # 权重高了会把"没认证体系"误判成"某家认证"。3 分永远不够定案（要 6 分）。
    ("/", r"(?i)(eportal|srun|webauth|wlanacip|wlanuserip|\u8ba4\u8bc1|\u767b\u5f55\u6210\u529f)",
     "vendor", 3, u"主动探测：根路径是认证门户（低权重，仅作线索）"),
]


# 在线态专用精简路径集：只保留"登录成功后照样应答"的控制面接口。
#   为什么必须精简：在线取证要打 6 个目标，全量 13 条路径就是 78 个请求，
#   目标被防火墙静默丢包时要等满 4 轮 timeout —— 自检里实测 9 秒，
#   用户看着面板就是"卡住了"。
ONLINE_PATHS = [p for p in ACTIVE_PATHS if p[0] in (
    "/cgi-bin/rad_user_info?callback=json&_=%d",
    "/cgi-bin/get_challenge?callback=json&username=anonymous_probe&_=%d",
    "/webauth.do",
    "/self/index.html",
    "/eportal/portal/login?callback=dr1003",
    "/cgi-bin/rad_portal",
)]


def active_probe(base, timeout=5.0, source_ip="", deadline=None, paths=None):
    u"""对门户地址做无凭据主动探测。

    【v9.6 提速】以前是 for 循环一条一条来：6 条 ACTIVE_PATHS × timeout 5s，
    一个死地址最坏要等 30 秒，两个候选就是 60 秒，四个目标 120 秒 ——
    界面这边什么都看不到，用户只能以为程序死了。这就是"疑似假死"的根因。

    现在 6 条路径并发打出去，最坏只等 1 个 timeout；再叠一个 deadline
    做整段封顶，到点直接收工返回已拿到的证据。
    """
    # 在线取证只打关键 6 条，不用全量 13 条：多目标 × 全路径会把耗时顶到
    # 十几秒，而在线态真正有用的就那几条"登录后仍应答"的控制面接口。
    paths = list(paths) if paths is not None else list(ACTIVE_PATHS)
    if not paths:
        return [], collections.Counter(), []
    if deadline is not None and time.time() >= deadline:
        return [], collections.Counter(), []

    ts = int(time.time() * 1000)
    jobs = []
    for path, pat, system, weight, label in paths:
        url = base.rstrip("/") + (path % ts if "%d" in path else path)
        jobs.append((url, pat, system, weight, label))

    results = [None] * len(jobs)
    lock = threading.Lock()

    def one(idx, job):
        if deadline is not None:
            left = deadline - time.time()
            if left <= 0:
                return
            to = max(0.4, min(timeout, left))
        else:
            to = timeout
        url, pat, system, weight, label = job
        try:
            r = http_probe(url, timeout=to, source_ip=source_ip, max_body=4000)
        except Exception as e:
            r = {"url": url, "status": -1, "headers": {}, "body": "",
                 "ms": 0, "err": "probe:%s" % e.__class__.__name__,
                 "final_url": url}
        r["tag"] = "active"
        with lock:
            results[idx] = r

    n = max(1, min(PROBE_WORKERS, len(jobs)))
    ths = []
    for k in range(n):
        th = threading.Thread(target=_probe_ring, args=(jobs, results, one, k, n),
                              daemon=True)
        ths.append(th)
        th.start()
    for th in ths:
        th.join()

    hops, hits = [], []
    scores = collections.Counter()
    for idx, job in enumerate(jobs):
        r = results[idx]
        if r is None:
            continue
        url, pat, system, weight, label = job
        hops.append(r)
        if r["err"]:
            continue
        # 304 = 条件请求命中：文件确实在，只是没正文。以前被 <=400 的门槛放过去
        # 但正则匹配空正文必然失败，等于白打一次。现在单独判。
        if r["status"] != 304 and (r["status"] < 200 or r["status"] >= 400):
            continue
        if pat == _SELF_PAT:
            v = self_portal_verdict(r)
            if v:
                scores[system] += v["weight"]
                hits.append({
                    "system": system, "weight": v["weight"], "label": v["label"],
                    "field": "active", "tag": "active", "url": url,
                    "sample": v.get("sample", ""),
                })
            continue
        if re.search(pat, r["body"] or "", re.I):
            scores[system] += weight
            hits.append({
                "system": system, "weight": weight, "label": label,
                "field": "active", "tag": "active", "url": url,
                "sample": (r["body"] or "")[:60].replace("\n", " "),
            })
    return hops, scores, hits


def active_probe_many(bases, timeout=5.0, source_ip="", deadline=None,
                      stop_on_hit=True, paths=None):
    u"""多个候选门户并发取证，合并证据。

    原来是 for base in bases[:4]: active_probe(...) 串行，
    4 个死地址最坏 4×30 秒；现在几路一起打，整体只花"最慢那一路"的时间。
    stop_on_hit 保留"先命中先收"的语义：某一路已经拿到高分证据，
    其余几路就不必等满了。
    """
    bases = [b for b in (bases or []) if b]
    if not bases:
        return [], collections.Counter(), []

    hops_all = []
    scores_all = collections.Counter()
    hits_all = []
    lock = threading.Lock()
    hit_flag = {"v": False}
    results = {}

    def one(idx, base):
        if stop_on_hit and hit_flag["v"]:
            return
        try:
            hops, sc, hs = active_probe(base, timeout=timeout,
                                        source_ip=source_ip, deadline=deadline,
                                        paths=paths)
        except Exception:
            return
        with lock:
            results[idx] = (hops, sc, hs)
            if sum(sc.values()) > 0:
                hit_flag["v"] = True

    n = max(1, min(len(bases), 4))
    ths = [threading.Thread(target=_probe_ring, args=(bases, results, one, k, n),
                            daemon=True) for k in range(n)]
    for th in ths:
        th.start()
    for th in ths:
        th.join()

    for idx in sorted(results.keys()):
        hops, sc, hs = results[idx]
        hops_all.extend(hops)
        scores_all.update(sc)
        hits_all.extend(hs)
    return hops_all, scores_all, hits_all


def _probe_ring(jobs, results, one, k, n):
    u"""环形取任务：第 k 号线程负责 k, k+n, k+2n ... 个路径。"""
    i = k
    while i < len(jobs):
        try:
            one(i, jobs[i])
        except Exception:
            pass
        i += n


# ---------------------------------------------------------------------------
# 内网层：默认网关 / ARP / MAC 厂商 / 端口
#   作用：浏览器没被劫持（已放通、HTTPS 劫持、只做 DNS 污染）时，
#         正扫和"后台识别"仍然能认出设备，而不是干等 302。
# ---------------------------------------------------------------------------

# 内置 OUI 表故意只放极少数确定性高的前缀。MAC 前缀只当线索，绝不当判据。
# 想补自己的设备：在同目录建 oui.txt，一行一条 "aa:bb:cc=厂商名"。
#   键 = 纯十六进制 nibble 串，长度 6（MA-L/24 位）、7（MA-M/28 位）、9（MA-S/36 位）。
#   查表时按 9 -> 7 -> 6 的顺序试，长前缀优先（越具体越准）。
BUILTIN_OUI = {
    "002389": u"H3C 华三",
    "00e0fc": u"华为",
    "0019c6": u"中兴 ZTE",
    "00749c": u"锐捷 Ruijie",
    "00000c": u"Cisco",
    "50642b": u"TP-Link",
}

# 页面/响应头里的厂商字样（比 MAC 可靠得多）
VENDOR_HINTS = [
    ("srun", 8, r"深澜|srun|SRun"),
    ("shifu", 8, r"webauth|wlanacip|中兴|ZTE"),
    ("ruijie", 8, r"锐捷|Ruijie|eportal|RG-\w+"),
    ("h3c", 5, r"H3C|华三"),
    ("huawei", 5, r"Huawei|华为"),
    ("drcom", 6, r"Dr\.?COM|城市热点|哆点"),
    ("sangfor", 6, r"Sangfor|深信服"),
    ("srun", 4, r"认证计费|校园网认证"),
]


def _decode(raw):
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace")


def default_gateway():
    u"""默认网关。Linux 走 /proc/net/route，Windows 走 route print。"""
    if os.name == "nt":
        try:
            out = _decode(subprocess.check_output(["route", "print", "0.0.0.0"],
                                                  stderr=subprocess.DEVNULL))
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", parts[2]):
                        return parts[2]
        except Exception:
            pass
        return ""
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                cols = line.split()
                if len(cols) > 2 and cols[1] == "00000000":
                    h = cols[2]
                    return "%d.%d.%d.%d" % (int(h[6:8], 16), int(h[4:6], 16),
                                            int(h[2:4], 16), int(h[0:2], 16))
    except Exception:
        pass
    return ""


def arp_table():
    u"""IP -> MAC。Linux 读 /proc/net/arp，Windows 解析 arp -a。"""
    t = {}
    if os.name == "nt":
        try:
            out = _decode(subprocess.check_output(["arp", "-a"],
                                                  stderr=subprocess.DEVNULL))
            for line in out.splitlines():
                m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s+"
                              r"([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})", line)
                if m:
                    t[m.group(1)] = m.group(2).replace("-", ":").lower()
        except Exception:
            pass
        return t
    try:
        with open("/proc/net/arp") as f:
            for line in f.readlines()[1:]:
                cols = line.split()
                if len(cols) >= 4 and cols[3] != "00:00:00:00:00:00":
                    t[cols[0]] = cols[3].lower()
    except Exception:
        pass
    return t


def _oui_norm(text):
    u"""把各种写法的前缀化成纯 hex nibble 串：00:23:89 / 00-23-89 / 002389A / 002389A0B。"""
    h = re.sub(r"[^0-9A-Fa-f]", "", text or "").lower()
    return h if len(h) in (6, 7, 9) else ""


def load_oui():
    u"""厂商库合并，优先级：oui.txt（自己写的）> oui.csv > mam.csv > oui36.csv > manuf > 内置。

        oui.txt      一行一条  00:23:89=H3C 华三（也吃 002389A=xxx 这种 28 位）
        oui.csv      IEEE MA-L  Registry,Assignment(6),Organization Name,...
        mam.csv      IEEE MA-M  MA-M,0055DA0(7),Org
        oui36.csv    IEEE MA-S  MA-S,001BC5000(9),Org
        manuf        Wireshark 每日构建，MA-L+M+S 合并，前缀可带 /28 /36

        全部离线解析；文件不存在就跳过，不联网。
    """
    t = dict(BUILTIN_OUI)
    stats = {"kv": 0, "csv": 0, "manuf": 0}

    for name, kind in (("manuf", "manuf"), ("manuf.txt", "manuf"),
                       ("oui.csv", "csv"), ("mam.csv", "csv"),
                       ("oui36.csv", "csv"), ("oui.txt", "kv")):
        path = os.path.join(BASE_DIR, name)
        if not os.path.exists(path):
            continue
        try:
            f = open(path, "r", encoding="utf-8-sig", errors="replace")
        except Exception:
            continue
        with f:
            for line in f:
                line = line.rstrip("\r\n")
                if not line.strip() or line.lstrip().startswith(("#", ";")):
                    continue
                if kind == "csv":
                    # IEEE 导出：Registry,Assignment,Organization Name,...
                    cols = [c.strip().strip('"') for c in line.split(",")]
                    if len(cols) >= 3:
                        k = _oui_norm(cols[1])
                        if k:
                            t[k] = cols[2].strip().strip('"')
                            stats["csv"] += 1
                elif kind == "manuf":
                    # Wireshark：前缀[\t]+短名[\t]长名，MA-M/MA-S 带 /28 /36
                    parts = line.split("\t")
                    if len(parts) < 2:
                        parts = line.split()
                    if len(parts) < 2:
                        continue
                    pref = parts[0].strip()
                    mask = None
                    if "/" in pref:
                        pref, _, m = pref.partition("/")
                        try:
                            mask = int(m)
                        except ValueError:
                            mask = None
                    # 先按掩码截断，再校验长度：MA-M 写成 4 字节、MA-S 写成 5 字节，
                    # 尾部那个 0 是填充位，不是有效位
                    raw = re.sub(r"[^0-9A-Fa-f]", "", pref or "").lower()
                    if mask in (28, 36):
                        raw = raw[:mask // 4]
                    if len(raw) not in (6, 7, 9):
                        continue
                    k = raw
                    name_ = ""
                    tail = [x.strip() for x in parts[1:] if x.strip()]
                    # 长名（第 3 列）更适合品牌匹配，短名是截断过的
                    if len(tail) >= 2:
                        name_ = tail[1]
                    elif tail:
                        name_ = tail[0]
                    if not name_:
                        continue
                    t[k] = name_
                    stats["manuf"] += 1
                else:
                    # IEEE 官方 oui.txt / mam.txt 长这样：
                    #   28-6F-B9   (hex)        Nokia Shanghai Bell Co., Ltd.
                    #   286FB9     (base 16)     Nokia Shanghai Bell Co., Ltd.
                    if "=" in line and u"(" not in line:
                        k, v = line.split("=", 1)
                        k = _oui_norm(k)
                        if k and v.strip():
                            t[k] = v.strip()
                            stats["kv"] += 1
                        continue
                    if "(hex)" not in line and "(base 16)" not in line:
                        continue
                    left, _, rest = line.partition(")")
                    head = left.split()
                    if not head:
                        continue
                    k = _oui_norm(head[0])
                    v = rest.strip().strip("\t").strip()
                    if k and v:
                        t[k] = v
                        stats["kv"] += 1
    _OUI_CACHE["stats"] = stats
    return t


_OUI_CACHE = {"t": None}


def oui_vendor(mac):
    u"""按 36 位 -> 28 位 -> 24 位 顺序查，命中即返回（越具体越优先）。"""
    h = re.sub(r"[^0-9A-Fa-f]", "", mac or "").lower()
    if len(h) < 12:
        return u""
    if _OUI_CACHE["t"] is None:
        _OUI_CACHE["t"] = load_oui()
    t = _OUI_CACHE["t"]
    for n in (9, 7, 6):
        v = t.get(h[:n])
        if v:
            return v
    return u""


# ---------------------------------------------------------------------------
# 在线 OUI 查询（手动查询默认允许；自动探测默认关闭，要开改 config.ini）
#   主：api.maclookup.app  返回公司/国家/块起止/块类型/是否随机 MAC
#   备：api.macvendors.com 纯文本，无 key，限速约 1 次/秒
# 只发 MAC 的前 3 字节（OUI），绝不发完整 MAC，也不发任何账号信息。
# ---------------------------------------------------------------------------
OUI_CACHE_FILE = os.path.join(BASE_DIR, "oui-online.txt")
_OUI_NET = {"last": 0.0}


def _oui_cache_read():
    t = {}
    try:
        with open(OUI_CACHE_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith(("#", ";")) or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = _oui_norm(k)
                if k:
                    t[k] = v.strip()
    except Exception:
        pass
    return t


def _oui_cache_write(k, v):
    try:
        with open(OUI_CACHE_FILE, "a", encoding="utf-8") as f:
            f.write("%s=%s\n" % (k, v))
    except Exception:
        pass


def oui_online(mac, timeout=4.0):
    u"""在线查厂商。返回 dict：{ok, vendor, country, block, type, rand, src, err}

        限速 1 次/秒；先看本地缓存，避免重复打接口。
    """
    import json as _json
    import time as _t
    import urllib.request
    h = re.sub(r"[^0-9A-Fa-f]", "", mac or "").lower()
    if len(h) < 6:
        return {"ok": False, "err": u"MAC 太短"}
    key = h[:6]
    cache = _oui_cache_read()
    if key in cache:
        raw = cache[key]
        parts = [x.strip() for x in raw.split("|")]
        return {"ok": True, "vendor": parts[0], "src": u"本地缓存",
                "country": (parts[1] if len(parts) > 1 else ""),
                "type": (parts[2] if len(parts) > 2 else ""),
                "block": (parts[3] if len(parts) > 3 else ""), "rand": False}

    wait = 1.05 - (_t.time() - _OUI_NET["last"])
    if wait > 0:
        _t.sleep(wait)
    _OUI_NET["last"] = _t.time()

    ua = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")
    errors = []

    # 1) maclookup.app：信息最全
    try:
        req = urllib.request.Request(
            "https://api.maclookup.app/v2/macs/%s" % key, headers={"User-Agent": ua})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = _json.loads(r.read().decode("utf-8", "replace"))
        if d.get("found"):
            v = d.get("company") or ""
            country = d.get("country") or ""
            btype = d.get("blockType") or ""
            block = ""
            if d.get("blockStart") and d.get("blockEnd"):
                block = "%s-%s" % (d["blockStart"], d["blockEnd"])
            if v:
                _oui_cache_write(key, "|".join([v, country, btype, block]))
                return {"ok": True, "vendor": v, "country": country, "type": btype,
                        "block": block, "rand": bool(d.get("isRand")),
                        "src": u"maclookup.app"}
        elif d.get("isRand") or d.get("isPrivate"):
            return {"ok": False, "rand": True, "src": u"maclookup.app",
                    "err": u"本地管理地址（随机 MAC），任何 OUI 库都查不到"}
    except Exception as e:
        errors.append(u"maclookup: %s" % e)

    # 2) macvendors.com：纯文本兜底
    wait = 1.05 - (_t.time() - _OUI_NET["last"])
    if wait > 0:
        _t.sleep(wait)
    _OUI_NET["last"] = _t.time()
    try:
        req = urllib.request.Request("https://api.macvendors.com/%s" % key,
                                     headers={"User-Agent": ua})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace").strip()
        if body and "<" not in body and len(body) < 120:
            _oui_cache_write(key, "|".join([body, "", "", ""]))
            return {"ok": True, "vendor": body, "src": u"macvendors.com",
                    "country": "", "type": "", "block": "", "rand": False}
    except Exception as e:
        code = getattr(e, "code", "")
        errors.append(u"macvendors: %s" % (u"HTTP %s" % code if code else e))

    return {"ok": False, "err": u"; ".join(errors) or u"两个接口都没查到"}


def oui_lookup(mac, online=False):
    u"""先离线库，再（可选）在线。返回 (厂商, 来源)。"""
    v = oui_vendor(mac)
    if v:
        return v, u"本地库"
    if online:
        r = oui_online(mac)
        if r.get("ok"):
            return r["vendor"], r["src"]
        if r.get("rand"):
            return u"", u"随机 MAC"
    return u"", u""


def oui_table_size():
    u"""厂商库规模（分 24/28/36 位统计），给 --brand / --oui-update 显示用。"""
    if _OUI_CACHE["t"] is None:
        _OUI_CACHE["t"] = load_oui()
    t = _OUI_CACHE["t"]
    c = {6: 0, 7: 0, 9: 0}
    for k in t:
        if len(k) in c:
            c[len(k)] += 1
    return c


# 厂商库下载源。manuf 是 Wireshark 每日自动构建的合并库（MA-L+M+S），秒下、最省事；
# IEEE 官方三个 CSV 只做补充。oui.txt 又大又慢，默认不拉，要拉加 --oui-slow。
OUI_SOURCES = [
    ("manuf", "https://wireshark.org/download/automated/data/manuf", 25,
     u"Wireshark 合并库（MA-L + MA-M + MA-S）"),
    ("oui.csv", "https://standards-oui.ieee.org/oui/oui.csv", 15,
     u"IEEE MA-L（24 位）"),
    ("mam.csv", "https://standards-oui.ieee.org/mam/mam.csv", 15,
     u"IEEE MA-M（28 位）"),
    ("oui36.csv", "https://standards-oui.ieee.org/oui36/oui36.csv", 15,
     u"IEEE MA-S（36 位）"),
]
OUI_SLOW_SOURCE = ("oui.txt", "https://standards-oui.ieee.org/oui/oui.txt", 90,
                   u"IEEE 全量文本库（4~5MB，慢，国内常拉不完）")


def oui_download(name, url, timeout, quiet=False):
    u"""下载一个库到 BASE_DIR。返回 (ok, 说明)。校验行数，防止把 503 页面当库写进去。"""
    import time as _t
    import urllib.request
    dst = os.path.join(BASE_DIR, name)
    tmp = dst + ".part"
    req = urllib.request.Request(url, headers={
        "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")})
    t0 = _t.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r, open(tmp, "wb") as f:
            code = getattr(r, "status", 200)
            n = 0
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                f.write(chunk)
                n += len(chunk)
                if _t.time() - t0 > timeout + 5:
                    raise IOError(u"超时")
    except Exception as e:
        try:
            os.remove(tmp)
        except Exception:
            pass
        code = getattr(e, "code", "")
        msg = u"HTTP %s" % code if code else (u"%s" % e.__class__.__name__)
        # 503 / 连接超时：IEEE 那边限制了出口，说清楚，不装作成功
        return False, u"%s，耗时 %.1fs" % (msg, _t.time() - t0)

    took = _t.time() - t0
    # 校验：至少 500 行有效数据，否则判定被拦（503 页面只有一行报错）
    lines = 0
    try:
        with open(tmp, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip() and not line.lstrip().startswith(("#", ";")):
                    lines += 1
                    if lines >= 500:
                        break
    except Exception:
        lines = 0
    if lines < 500:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return False, u"内容不像库（有效行 <%d），已丢弃，耗时 %.1fs" % (500, took)

    try:
        if os.path.exists(dst):
            bak = dst + ".bak"
            if os.path.exists(bak):
                os.remove(bak)
            os.rename(dst, bak)
        os.rename(tmp, dst)
    except Exception as e:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return False, u"落盘失败：%s" % e
    return True, u"%.1fs，%.0f KB，%.0f KB/s" % (took, n / 1024.0, n / 1024.0 / max(took, .01))


def oui_update(slow=False):
    u"""拉库。失败不抛异常，逐条报真实原因。"""
    print(u"  厂商库更新 —— 目标目录 %s" % BASE_DIR)
    print(u"  " + u"-" * 56)
    srcs = list(OUI_SOURCES)
    if slow:
        srcs.append(OUI_SLOW_SOURCE)
    ok_n = 0
    for name, url, to, desc in srcs:
        print(u"  %-12s %s" % (name, desc))
        ok, info = oui_download(name, url, to)
        print(u"      %s  %s" % (u"OK  " if ok else u"FAIL", info))
        ok_n += 1 if ok else 0
    # 重新载库
    _OUI_CACHE["t"] = None
    c = oui_table_size()
    print(u"  " + u"-" * 56)
    print(u"  成功 %d/%d 个源" % (ok_n, len(srcs)))
    print(u"  当前库：24 位 %d 条 / 28 位 %d 条 / 36 位 %d 条（共 %d）"
          % (c[6], c[7], c[9], c[6] + c[7] + c[9]))
    return 0 if ok_n else 1


def ping_host(ip, wait_ms=800):
    u"""先 ping 一下，把网关的 ARP 表项打出来（很多系统不 ping 就没有条目）。"""
    if not ip or ":" in ip:
        return False
    try:
        if os.name == "nt":
            cmd = ["ping", "-n", "1", "-w", str(wait_ms), ip]
        else:
            cmd = ["ping", "-c", "1", "-W", str(max(1, wait_ms // 1000)), ip]
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=max(1.5, wait_ms / 1000.0 + 1))
        return True
    except Exception:
        return False


def arp_scapy(ip):
    u"""ARP 表里没有时，用 scapy 直接发 ARP 请求（可选依赖）。"""
    try:
        from scapy.all import ARP, Ether, srp
        ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip), timeout=2, verbose=False)
        for _, rcv in ans:
            return (rcv.hwsrc or "").lower()
    except Exception:
        pass
    return ""


# ---------------------------------------------------------------------------
# 品牌识别：MAC OUI / UPnP-SSDP / HTTP 指纹 / SNMP
# ---------------------------------------------------------------------------

ROUTER_BRANDS = [
    (r"TP-?Link|普联|\bTL-[A-Z]", u"TP-Link 普联"),
    (r"Xiaomi|小米|MiWiFi|miwifi|Redmi", u"小米"),
    (r"Huawei|华为|EchoLife|HG\d{3,}", u"华为"),
    (r"H3C|华三|Comware", u"H3C 华三"),
    (r"ZTE|中兴|ZXHN|ZXV10", u"中兴 ZTE"),
    (r"Ruijie|锐捷|\bRG-", u"锐捷 Ruijie"),
    (r"Tenda|腾达", u"腾达 Tenda"),
    (r"MERCURY|水星", u"水星 Mercury"),
    (r"ASUS|华硕|\bRT-[A-Z]{1,2}\d", u"华硕 ASUS"),
    (r"NETGEAR|网件", u"网件 NETGEAR"),
    (r"iKuai|爱快", u"爱快 iKuai"),
    (r"HiWiFi|极路由", u"极路由"),
    (r"Hikvision|海康", u"海康 Hikvision"),
    (r"Sangfor|深信服", u"深信服 Sangfor"),
    (r"Aruba", u"Aruba"),
    (r"Cisco|IOS-XE", u"Cisco"),
    (r"Ubiquiti|UniFi", u"Ubiquiti"),
    (r"Microtik|MikroTik|RouterOS", u"MikroTik"),
    (r"OpenWrt|LEDE", u"OpenWrt"),
    (r"Linux", u"Linux 自制网关"),
]


def brand_from_text(text):
    u"""从任意文本里认品牌名，返回规范名或空。"""
    t = text or u""
    for pat, name in ROUTER_BRANDS:
        if re.search(pat, t, re.I):
            return name
    return u""


def brand_from_mac(mac, online=False):
    u"""MAC -> 品牌。先本地库；本地没有且允许联网时查在线接口（只发前 3 字节）。"""
    v = oui_vendor(mac)
    if not v and online:
        v = oui_lookup(mac, online=True)[0]
    if not v:
        return u""
    return brand_from_text(v) or v


SSDP_MCAST = ("239.255.255.250", 1900)
SSDP_MSG = ("M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            'MAN: "ssdp:discover"\r\n'
            "MX: 2\r\n"
            "ST: ssdp:all\r\n\r\n")


def ssdp_search(timeout=2.4, bind_ip="", target=None, retries=3):
    u"""发 SSDP M-SEARCH，收回 Location。target 仅供自检注入。"""
    found = {}
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if bind_ip:
            sk.bind((bind_ip, 0))
        sk.settimeout(0.5)
        dst = target or SSDP_MCAST
        for _ in range(retries):
            try:
                sk.sendto(SSDP_MSG.encode(), dst)
            except Exception:
                break
            deadline = time.time() + max(0.6, timeout / retries)
            while time.time() < deadline:
                try:
                    data, _addr = sk.recvfrom(4096)
                except socket.timeout:
                    break
                except Exception:
                    break
                text = data.decode("utf-8", "replace")
                if " 200 " not in text.split("\r\n")[0] + " ":
                    continue
                hdr = {}
                for line in text.split("\r\n")[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdr[k.strip().lower()] = v.strip()
                loc = hdr.get("location", "")
                if loc and loc not in found:
                    found[loc] = {"location": loc, "st": hdr.get("st", ""),
                                  "usn": hdr.get("usn", ""), "server": hdr.get("server", "")}
    finally:
        try:
            sk.close()
        except Exception:
            pass
    return list(found.values())


def _xml_field(body, name):
    m = re.search(r"<%s[^>]*>(.*?)</%s>" % (name, name), body or "", re.I | re.S)
    return _html.unescape(m.group(1).strip()) if m else u""


def ssdp_identify(timeout=2.4, bind_ip="", target=None):
    u"""SSDP 设备自述里的 manufacturer —— 比 MAC 更直接，因为设备自己报名。"""
    out = {"devices": [], "brand": "", "evidence": ""}
    for hit in ssdp_search(timeout=timeout, bind_ip=bind_ip, target=target):
        info = dict(hit)
        if hit.get("location"):
            r = http_probe(hit["location"], timeout=2.0, source_ip=bind_ip, max_body=20000)
            for field in ("manufacturer", "modelName", "modelNumber",
                          "friendlyName", "modelDescription"):
                v = _xml_field(r["body"], field)
                if v:
                    info[field] = v[:60]
        out["devices"].append(info)
        text = u" ".join(str(info.get(k, u"")) for k in
                         ("manufacturer", "modelName", "modelDescription",
                          "friendlyName", "server"))
        b = brand_from_text(text)
        if b and not out["brand"]:
            out["brand"] = b
            out["evidence"] = info.get("manufacturer") or info.get("modelName") or b
    return out


# ---- 极简 SNMP v2c（纯标准库，只做 GET sysDescr）----

SNMP_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SNMP_SYS_NAME = "1.3.6.1.2.1.1.5.0"


def _ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, payload):
    return bytes([tag]) + _ber_len(len(payload)) + payload


def _ber_int(v):
    if v == 0:
        return _tlv(0x02, b"\x00")
    b = v.to_bytes((v.bit_length() + 8) // 8, "big", signed=True)
    return _tlv(0x02, b)


def _ber_oid(oid):
    parts = [int(x) for x in oid.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        if p < 0x80:
            body.append(p)
        else:
            chunk = []
            while p:
                chunk.insert(0, p & 0x7f)
                p >>= 7
            for i, c in enumerate(chunk):
                body.append(c | (0x80 if i < len(chunk) - 1 else 0))
    return _tlv(0x06, bytes(body))


def _tlv_iter(data):
    i = 0
    n = len(data)
    while i < n:
        tag = data[i]
        i += 1
        if i >= n:
            return
        ln = data[i]
        i += 1
        if ln & 0x80:
            cnt = ln & 0x7f
            ln = int.from_bytes(data[i:i + cnt], "big")
            i += cnt
        if i + ln > n:
            ln = n - i
        yield tag, data[i:i + ln]
        i += ln


def snmp_get(host, oid=SNMP_SYS_DESCR, community="public", timeout=1.5, port=161):
    u"""SNMPv2c GET。拿不到就返回空串，不抛异常。"""
    pkt = _tlv(0x30, _ber_int(1) +
               _tlv(0x04, community.encode()) +
               _tlv(0xA0, _ber_int(0x5A5A) + _ber_int(0) + _ber_int(0) +
                    _tlv(0x30, _tlv(0x30, _ber_oid(oid) + _tlv(0x05, b"")))))
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sk.settimeout(timeout)
        sk.sendto(pkt, (host, port))
        data, _ = sk.recvfrom(4096)
    except Exception:
        return u""
    finally:
        try:
            sk.close()
        except Exception:
            pass
    try:
        top = list(_tlv_iter(data))
        if not top or top[0][0] != 0x30:
            return u""
        inner = list(_tlv_iter(top[0][1]))
        pdu = [x for x in inner if x[0] in (0xA0, 0xA1, 0xA2)]
        if not pdu:
            return u""
        pdu_inner = list(_tlv_iter(pdu[0][1]))
        vbl = [x for x in pdu_inner if x[0] == 0x30]
        if not vbl:
            return u""
        vbs = list(_tlv_iter(vbl[-1][1]))
        if not vbs:
            return u""
        vb = list(_tlv_iter(vbs[0][1]))
        if len(vb) < 2:
            return u""
        tag, val = vb[1]
        if tag == 0x04:
            return val.decode("utf-8", "replace").strip()
    except Exception:
        pass
    return u""


def snmp_identify(host, timeout=1.5, communities=("public", "private"), port=161):
    out = {"sys_descr": "", "sys_name": "", "brand": "", "community": ""}
    for c in communities:
        descr = snmp_get(host, SNMP_SYS_DESCR, c, timeout, port)
        if descr:
            out["sys_descr"] = descr[:120]
            out["community"] = c
            out["sys_name"] = snmp_get(host, SNMP_SYS_NAME, c, timeout, port)[:60]
            out["brand"] = brand_from_text(descr + " " + out["sys_name"])
            break
    return out


# 家用路由器 / 光猫常见品牌字样。命中说明"这是家里那台，不是校园认证网关"。
# 只放"纯家用"品牌。H3C/华为/中兴 这些既做企业网关又做家用，
# 放进来会把校园 H3C 直接误判成"家用路由"，所以一个都不写。
HOME_BRAND_HINTS = (
    "TP-LINK", "TPLINK", "普联", "小米路由", "XIAOMI ROUTER", "REDMI ROUTER",
    "TENDA", "腾达", "MERCURY", "水星", "FAST", "迅捷",
    "NETGEAR", "网件", "TOTOLINK", "PHICOMM", "斐讯", "极路由", "HIWIFI",
    "360 ROUTER", "360安全路由", "磊科", "NETCORE", "WAVLINK",
)

# 管理页里出现这些词，说明是家用路由/光猫的后台，而不是校园认证页
HOME_ADMIN_HINTS = (
    "路由器", "无线设置", "wifi设置", "WLAN设置", "宽带拨号", "PPPoE",
    "登录路由器", "管理密码", "光猫", "WPS", "访客网络", "家长控制",
    "router", "admin login", "wireless settings",
)


def looks_home_router(text):
    t = (text or u"").upper()
    return any(k.upper() in t for k in HOME_BRAND_HINTS)


def looks_home_admin(text):
    t = (text or u"").upper()
    return any(k.upper() in t for k in HOME_ADMIN_HINTS)


def router_identity_capped(gw, cap=5.0, **kw):
    u"""给品牌层一个硬上限：超时就走人，绝不把界面/控制台吊死。

    品牌只是"线索"，为它多等 30 秒不值当。被砍掉时返回 cut=True，
    上层据此提示"品牌层超时，结论只基于协议指纹"。
    """
    box = {}

    def _run():
        try:
            box["r"] = router_identity(gw, **kw)
        except Exception as e:
            box["e"] = e

    th = threading.Thread(target=_run, name="brand", daemon=True)
    th.start()
    th.join(cap)
    if th.is_alive():
        boot(u"品牌层超时（>%.1fs），放弃，只保留协议指纹" % cap)
        return {"gateway": gw, "mac": "", "oui_brand": "", "http_brand": "",
                "ssdp_brand": "", "ssdp_evidence": "", "snmp_descr": "",
                "http_title": "", "brand": "", "source": "", "cut": True,
                "tried": ["timeout"]}
    if box.get("r"):
        box["r"]["cut"] = False
        return box["r"]
    return {"gateway": gw, "mac": "", "oui_brand": "", "http_brand": "",
            "ssdp_brand": "", "ssdp_evidence": "", "snmp_descr": "",
            "http_title": "", "brand": "", "source": "", "cut": False,
            "tried": ["error"]}


def router_identity(gw, timeout=2.5, source_ip="", use_ssdp=True,
                    use_snmp=True, ssdp_target=None, online_oui=False):
    u"""四条线一起上：MAC OUI / SSDP / HTTP 指纹 / SNMP。

        品牌判定优先级：SSDP 自述 ≈ SNMP sysDescr > OUI > HTTP 标题。
        因为前两个是设备自己报的名字，OUI 只说明网卡是谁家的。
    """
    ident = {"gateway": gw, "mac": "", "oui_brand": "", "http_brand": "",
             "ssdp_brand": "", "ssdp_evidence": "", "snmp_brand": "",
             "snmp_descr": "", "brand": "", "source": "", "tried": []}
    if not gw:
        return ident
    host = gw.split(":")[0]

    # 1. MAC：先 ping 再读 ARP，读不到再用 scapy
    ping_host(host)
    mac = arp_table().get(host, "")
    if not mac:
        mac = arp_scapy(host)
    ident["mac"] = mac
    ident["oui_brand"] = brand_from_mac(mac, online=online_oui)
    if not ident["oui_brand"] and mac and online_oui:
        r_ = oui_online(mac)
        if r_.get("rand"):
            ident["brand_note"] = u"网关 MAC 是随机地址，查不到厂商"
    ident["tried"].append("oui")

    # 2. HTTP 指纹（管理页）
    r = http_probe("http://%s/" % gw, timeout=max(1.5, min(timeout, 3.0)),
                   source_ip=source_ip, max_body=30000)
    if not r["err"]:
        m = re.search(r"<title[^>]*>(.*?)</title>", r["body"] or "", re.I | re.S)
        title = _html.unescape(m.group(1).strip()) if m else u""
        ident["http_title"] = title[:60]
        ident["http_brand"] = brand_from_text(
            title + u" " + (r["headers"].get("server") or u"") + u" " +
            (r["body"] or u"")[:3000])
    ident["tried"].append("http")

    # 3. SSDP
    if use_ssdp:
        try:
            ss = ssdp_identify(timeout=min(2.4, max(1.2, timeout)),
                              bind_ip=source_ip, target=ssdp_target)
            ident["ssdp_brand"] = ss["brand"]
            ident["ssdp_evidence"] = ss["evidence"]
            ident["ssdp_devices"] = ss["devices"][:3]
        except Exception:
            pass
        ident["tried"].append("ssdp")

    # 4. SNMP
    if use_snmp:
        try:
            sn = snmp_identify(host, timeout=min(1.5, max(1.0, timeout)))
            ident["snmp_brand"] = sn["brand"]
            ident["snmp_descr"] = sn["sys_descr"]
        except Exception:
            pass
        ident["tried"].append("snmp")

    for key, src in (("ssdp_brand", u"SSDP 自述"),
                     ("snmp_brand", u"SNMP sysDescr"),
                     ("oui_brand", u"MAC OUI"),
                     ("http_brand", u"HTTP 指纹")):
        if ident.get(key):
            ident["brand"] = ident[key]
            ident["source"] = src
            break
    return ident


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("223.5.5.5", 53))
        return s.getsockname()[0]
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass


def subnet_base(ip):
    parts = (ip or "").split(".")
    if len(parts) != 4:
        return ""
    return ".".join(parts[:3]) + "."


# ---------------------------------------------------------------------------
# 内网扫描（对齐 ui_v3.5.cpp 的存活证据分层）
#
# v9.2 及以前只探 80/8080 两个明文端口，443/8443 这类 TLS 端口一律漏掉，
# 而很多认证设备只开 HTTPS，结果"扫了等于没扫"。
# 这里按 C++ 版的做法补齐：
#   · 存活证据分层打分：ARP 95 / SMB 90 / TCP 开放 80 / ICMP 75 / TCP RST 65
#   · 端口清单 135/3389/22/80/443/9100/8080/8443
#   · 明文 HTTP 只打 80/8080；443/8443 发 TLS ClientHello，不再发明文 HEAD
#   · NetBIOS 137 + SMB 445 补一路证据
# ---------------------------------------------------------------------------

SCAN_PORTS = (135, 3389, 22, 80, 443, 9100, 8080, 8443)
SCAN_PLAIN_PORTS = (80, 8080)
SCAN_TLS_PORTS = (443, 8443)
EVIDENCE = {"arp": 95, "smb": 90, "tcp": 80, "icmp": 75, "rst": 65}


def tls_hello(ip, port=443, timeout=0.8, sni=None):
    u"""向 TLS 端口发一个最小 ClientHello，能收到任何字节就算活着。

    对 443/8443 发明文 HEAD 是拿不到回应的（服务端在等 ClientHello），
    这就是老版本 HTTPS 主机数长期为 0 的原因。

    报文长度必须自洽：长度字段写大了，服务端会认为"包还没收完"继续等，
    直接把这台主机漏掉。这里按实际字节数算：
      body = ver(2) + random(32) + sid_len(1) + cipher(4) + comp(2) = 41
      handshake 头 4 + 41 = 45（记录层长度），握手体长度 = 41
    """
    hello = (b"\x16\x03\x01\x00\x2d"      # 记录头：handshake, TLS1.0, len=45
             b"\x01\x00\x00\x29"          # 握手头：ClientHello, len=41
             b"\x03\x03"                  # client_version = TLS1.2
             + os.urandom(32) +             # random
             b"\x00"                       # session_id 长度 = 0
             b"\x00\x02" b"\x00\x2f"      # 1 个套件 TLS_RSA_WITH_AES_128_CBC_SHA
             b"\x01\x00")                 # 1 种压缩 null
    try:
        sk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sk.settimeout(timeout)
        try:
            if sk.connect_ex((ip, port)) != 0:
                return False
            sk.sendall(hello)
            data = sk.recv(16)
            # 0x15 = TLS alert（说明是 TLS 服务，只是握手参数不合规，也算活着）
            return bool(data) and (data[0] in (0x15, 0x16, 0x17))
        finally:
            sk.close()
    except Exception:
        return False


def icmp_alive(ip, timeout=0.8):
    u"""有权限就发真 ICMP；没权限/命令不存在时返回 None（不写证据）。

    以前只看 returncode==0，把"没权限/被防火墙拦"也当成"主机不在线"，
    会把真实主机误判成死的。这里区分三种情况：
      True  = 明确回包
      False = 明确超时无回包
      None  = 环境不支持（没权限、没 ping 命令），只当不可用
    """
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip]
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout + 1)
    except FileNotFoundError:
        return None          # 没有 ping 命令
    except Exception:
        return None
    out = (r.stdout or b"").decode("latin-1", "replace").lower()
    err = (r.stderr or b"").decode("latin-1", "replace").lower()
    if r.returncode == 0:
        return True
    # 权限/环境问题：不能当作"主机死了"
    for kw in ("not permitted", "operation not permitted", "permission denied",
               "socket:", "unrecognized option", "invalid option", "must be root",
               "requires root", "access is denied"):
        if kw in err or kw in out:
            return None
    return False


def netbios_name(ip, timeout=0.8):
    u"""NetBIOS 137 查主机名，给 WINDOWS 机器补一路证据。"""
    try:
        pkt = (b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20\x43\x4b"
               b"\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41"
               b"\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x00\x00\x21\x00\x01")
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sk.settimeout(timeout)
        try:
            sk.sendto(pkt, (ip, 137))
            data, _ = sk.recvfrom(512)
            if len(data) > 56:
                raw = data[56:56 + 15].decode("latin-1", "replace").strip()
                return raw.strip("\x00 ")
        finally:
            sk.close()
    except Exception:
        pass
    return ""


def scan_hosts_deep(base, ports=SCAN_PORTS, timeout=0.5, workers=None,
                    with_arp=True, with_smb=True, with_icmp=True, progress=None):
    u"""扫 /24：多端口 + 存活证据分层。返回 {ip: {...}}。

    【v9.6 提速】原来是"一个 host 一个线程，内部 8 个端口串行"：
      254 台 ÷ 64 线程 ≈ 4 批，每批最坏 8×0.5=4 秒 → 一轮 16 秒起。
    现在把 (host, port) 全部摊平成任务，线程数按 CPU 自适应（SCAN_WORKERS），
    2032 个探测点一口气铺开，一轮压到 2~4 秒。progress 语义不变：
    某台机器的所有端口探完，才回调一次。
    """
    if not base:
        return {}
    hosts = [base + str(i) for i in range(1, 255)]
    ports = list(ports or [])
    if not ports:
        return {}
    n_workers = int(workers or SCAN_WORKERS)
    n_workers = max(8, min(512, n_workers))
    n_workers = min(n_workers, len(hosts) * len(ports))

    arp = arp_table() if with_arp else {}

    tasks = [(ip, pt) for ip in hosts for pt in ports]
    total = len(tasks)
    cursor = {"i": 0}
    lock = threading.Lock()
    acc = {ip: {"open": [], "rst": False} for ip in hosts}
    done = {ip: 0 for ip in hosts}
    result = {}

    def close_host(ip):
        u"""某台机器端口全探完：算证据分、必要时补 ICMP / NetBIOS。"""
        rec0 = acc.get(ip) or {"open": [], "rst": False}
        open_ports = rec0["open"]
        rst = rec0["rst"]
        ev = {}
        if arp.get(ip):
            ev["arp"] = EVIDENCE["arp"]
        if with_smb and (445 in open_ports or 139 in open_ports):
            ev["smb"] = EVIDENCE["smb"]
        if open_ports:
            ev["tcp"] = EVIDENCE["tcp"]
        if rst and not open_ports:
            ev["rst"] = EVIDENCE["rst"]
        if with_icmp and not ev:
            ia = icmp_alive(ip, timeout)
            if ia:
                ev["icmp"] = EVIDENCE["icmp"]
        score = sum(ev.values())
        if score <= 0:
            return
        tls_ok = [p for p in open_ports if p in SCAN_TLS_PORTS and tls_hello(ip, p, timeout)]
        name = netbios_name(ip, timeout) if with_smb and ev.get("smb") else ""
        rec = {"ports": open_ports, "tls": tls_ok, "evidence": ev,
               "score": score, "name": name}
        with lock:
            result[ip] = rec
        if progress:
            try:
                progress(ip, rec)
            except Exception:
                pass

    def worker():
        while True:
            with lock:
                if cursor["i"] >= total:
                    return
                idx = cursor["i"]
                cursor["i"] += 1
            ip, pt = tasks[idx]
            rc = -1
            sk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sk.settimeout(timeout)
            try:
                rc = sk.connect_ex((ip, pt))
            except Exception:
                rc = -1
            finally:
                try:
                    sk.close()
                except Exception:
                    pass
            finished = False
            with lock:
                if rc == 0:
                    acc[ip]["open"].append(pt)
                elif rc in (10061, 111):   # ECONNREFUSED：主机活着只是没开
                    acc[ip]["rst"] = True
                done[ip] += 1
                if done[ip] >= len(ports):
                    finished = True
            if finished:
                try:
                    close_host(ip)
                except Exception:
                    pass

    ths = [threading.Thread(target=worker, daemon=True) for _ in range(n_workers)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()

    # 异常防护：某些环境（沙箱、透明代理、Windows LSP 劫持）会对任意 IP 的任意端口
    # 都返回"连接成功"，导致整个 /24 全被判存活。这里识别这种失真并标记，
    # 避免把一堆假主机当成认证设备。
    if len(result) > 200:
        for rec in result.values():
            rec["suspect"] = True
        result["__suspect__"] = {"ports": [], "tls": [], "evidence": {},
                                 "score": 0, "name": "",
                                 "reason": u"网段内 %d 台全存活，疑似透明代理/沙箱劫持，结果不可信"
                                           % (len(result) - 1)}
    return result


def scan_hosts(base, ports=SCAN_PLAIN_PORTS, timeout=0.5, workers=48):
    u"""兼容旧接口：只回 {ip: [端口...]} 的浅扫（默认 80/8080）。"""
    deep = scan_hosts_deep(base, ports=ports, timeout=timeout, workers=workers,
                           with_arp=False, with_smb=False, with_icmp=False)
    deep.pop("__suspect__", None)   # 这一项是字符串说明，不是主机记录
    return {ip: r.get("ports", []) for ip, r in deep.items()}


def guess_vendor_by_text(text):
    u"""从页面正文/响应头猜厂商，返回 [(key, weight, label)]。"""
    out = []
    for key, weight, pat in VENDOR_HINTS:
        m = re.search(pat, text or "", re.I)
        if m:
            out.append((key, weight, m.group(0)[:24]))
    return out


def probe_intranet_gateway(gw, timeout=5.0, source_ip="", extra_ports=(8080,)):
    u"""直接打网关的认证端点，不依赖浏览器被劫持。

        顺序：http:80 -> http:8080 -> https:443，谁先回页面就用谁，
        然后只对这一个 base 跑认证端点探测，避免把后台识别拖成几十秒。
    """
    info = {"gateway": gw, "base": "", "title": "", "server": "", "vendor": "",
            "scores": collections.Counter(), "hits": [], "tried": []}
    if not gw:
        return info
    lan_timeout = max(1.0, min(float(timeout or 5), 2.5))
    if ":" in gw:                      # 显式带端口，只打这一个
        bases = ["http://%s" % gw]
    else:
        bases = ["http://%s" % gw] + ["http://%s:%d" % (gw, pt) for pt in extra_ports] + \
                ["https://%s" % gw]
    alive_base, alive_resp = "", None
    for base in bases:
        info["tried"].append(base)
        r = http_probe(base + "/", timeout=lan_timeout, source_ip=source_ip, max_body=8000)
        if not r["err"] and 200 <= r["status"] < 500:
            alive_base, alive_resp = base, r
            break
    if not alive_base:
        return info

    server_hdr = (alive_resp["headers"].get("server") or "").lower()
    if "cloudflare" in server_hdr:      # 这是公网 CDN，不是校园网关
        info["skipped"] = u"网关地址回的是 Cloudflare，判为公网节点"
        return info

    info["base"] = alive_base
    m = re.search(r"<title[^>]*>(.*?)</title>", alive_resp["body"] or "", re.I | re.S)
    info["title"] = m.group(1).strip()[:40] if m else u""
    info["server"] = alive_resp["headers"].get("server", "")

    # 首页原地就是认证页的情况
    body_sc, body_hits = score_hops([{"url": alive_base + "/", "body": alive_resp["body"],
                                      "headers": alive_resp["headers"],
                                      "status": alive_resp["status"]}], tag=u"网关首页")
    for k, v in body_sc.items():
        info["scores"][k] += v // 2
    info["hits"].extend(body_hits)

    # 厂商字样（比 MAC 可靠）
    for key, weight, sample in guess_vendor_by_text(
            (alive_resp["body"] or u"") + u" " + (info["server"] or u"")):
        info["scores"][key] += weight
        info["hits"].append({"system": key, "weight": weight,
                             "label": u"网关页面厂商字样：%s" % sample,
                             "field": "body", "tag": u"网关首页",
                             "url": alive_base + "/", "sample": sample})

    # 认证端点（6 条 GET，局域网内很快）
    hops, sc, hs = active_probe(alive_base, timeout=lan_timeout, source_ip=source_ip)
    for k, v in sc.items():
        info["scores"][k] += v
    info["hits"].extend(hs)
    return info


# ---------------------------------------------------------------------------
# 探测源池
# ---------------------------------------------------------------------------

NCSI_SOURCES = [
    ("http://www.msftconnecttest.com/redirect", u"Windows NCSI 跳转"),
    ("http://www.msftconnecttest.com/connecttest.txt", u"Windows NCSI 文本"),
    ("http://www.msncsi.com.cn/connecttest.txt", u"微软中国 NCSI"),
    ("http://connect.rom.miui.com/generate_204", u"小米 204"),
    ("http://connectivitycheck.platform.hicloud.com/generate_204", u"华为 204"),
    ("http://wifi.vivo.com.cn/generate_204", u"vivo 204"),
    ("http://connectivitycheck.gstatic.com/generate_204", u"Android/GMS 204"),
    ("http://www.apple.com/library/test/success.html", u"Apple 成功页"),
    ("http://captive.apple.com/hotspot-detect.html", u"Apple 热点探测"),
    ("http://detectportal.firefox.com/success.txt", u"Firefox 探测"),
]

DOMESTIC_SOURCES = [
    ("http://www.baidu.com/", u"百度"),
    ("http://www.qq.com/", u"腾讯"),
    ("http://www.163.com/", u"网易"),
    ("http://www.aliyun.com/", u"阿里云"),
    ("http://www.zhihu.com/", u"知乎"),
    ("http://www.bilibili.com/", u"哔哩哔哩"),
]

GOV_SOURCES = {
    u"重庆": "http://www.cq.gov.cn/",
    u"北京": "http://www.beijing.gov.cn/",
    u"上海": "http://www.shanghai.gov.cn/",
    u"天津": "http://www.tj.gov.cn/",
    u"河北": "http://www.hebei.gov.cn/",
    u"山西": "http://www.shanxi.gov.cn/",
    u"辽宁": "http://www.ln.gov.cn/",
    u"吉林": "http://www.jl.gov.cn/",
    u"黑龙江": "http://www.hlj.gov.cn/",
    u"江苏": "http://www.jiangsu.gov.cn/",
    u"浙江": "http://www.zj.gov.cn/",
    u"安徽": "http://www.ah.gov.cn/",
    u"福建": "http://www.fujian.gov.cn/",
    u"江西": "http://www.jiangxi.gov.cn/",
    u"山东": "http://www.shandong.gov.cn/",
    u"河南": "http://www.henan.gov.cn/",
    u"湖北": "http://www.hubei.gov.cn/",
    u"湖南": "http://www.hunan.gov.cn/",
    u"广东": "http://www.gd.gov.cn/",
    u"广西": "http://www.gxzf.gov.cn/",
    u"海南": "http://www.hainan.gov.cn/",
    u"四川": "http://www.sc.gov.cn/",
    u"贵州": "http://www.guizhou.gov.cn/",
    u"云南": "http://www.yn.gov.cn/",
    u"西藏": "http://www.xizang.gov.cn/",
    u"陕西": "http://www.shaanxi.gov.cn/",
    u"甘肃": "http://www.gansu.gov.cn/",
    u"青海": "http://www.qinghai.gov.cn/",
    u"宁夏": "http://www.nx.gov.cn/",
    u"新疆": "http://www.xinjiang.gov.cn/",
    u"内蒙古": "http://www.nmg.gov.cn/",
}
GOV_FALLBACK = "http://www.gov.cn/"


def guess_province():
    u"""没配就按真实公网出口猜一个，猜不到给全国站。

    v9.17：以前这里只会拿 LANG 判 zh_CN，然后返回空串 —— 等于"永远猜不到"。
    现在先查归属地（有 6 小时缓存，命中不联网），失败再退回空串。
    """
    try:
        g = ip_geo(use_cache=True)
        if g.get("ok"):
            p = _prov_short(g.get("province") or u"")
            if p in GOV_SOURCES:
                return p
    except Exception:
        pass
    return u""


# ---------------------------------------------------------------------------
# 公网出口归属地 / 运营商（v9.17）
#
#   【为什么必须真查，不能读配置】
#   老版本状态栏那行"属地"直接读 config.ini 的 province，
#   而这个值出厂就是"重庆"。用户把笔记本搬到北京、开热点走联通，
#   界面照样显示重庆 —— 因为那根本不是"属地"，是一行字符串常量。
#   用户把它当成 bug 是对的：这是死代码，不是精度问题。
#
#   【为什么不只用一家接口】
#   校园网出口经常只放通一部分域名。ip-api 被墙过、pconline 偶尔回 GBK、
#   ipip 有频次限制。三家排队试，谁先回就用谁，全失败就老实说"未识别"，
#   绝不拿配置里的旧值顶上去 —— 那才是真正的欺骗。
# ---------------------------------------------------------------------------
GEO_CACHE = os.path.join(BASE_DIR, "geo_cache.json")
GEO_CACHE_TTL = 6 * 3600          # 6 小时。IP 归属不会每十分钟变一次。
_GEO = {"ts": 0, "data": None}

_PROV_SHORT = (
    (u"内蒙古自治区", u"内蒙古"), (u"广西壮族自治区", u"广西"),
    (u"西藏自治区", u"西藏"), (u"宁夏回族自治区", u"宁夏"),
    (u"新疆维吾尔自治区", u"新疆"), (u"香港特别行政区", u"香港"),
    (u"澳门特别行政区", u"澳门"),
)


def _prov_short(p):
    u"""把"重庆市"归一成"重庆"，好和 GOV_SOURCES 的键对齐。"""
    s = (p or u"").strip()
    if not s:
        return u""
    for long_, short_ in _PROV_SHORT:
        if s.startswith(long_):
            return short_
    for suf in (u"省", u"市", u"自治区", u"特别行政区"):
        if s.endswith(suf) and len(s) > len(suf):
            return s[:-len(suf)]
    return s


def _geo_json(url, timeout):
    u"""取 JSON。兼容 JSONP 包裹和 pconline 的 GBK 回包。"""
    r = http_probe(url, timeout=timeout, max_body=8192, ua=DEFAULT_UA)
    body = (r.get("body") or "").strip()
    if r.get("err") or not body:
        return None
    m = re.match(r"^[\w$.]+\s*\(\s*(\{.*\})\s*\)\s*;?$", body, re.S)
    if m:
        body = m.group(1)
    try:
        return json.loads(body)
    except Exception:
        pass
    # 乱码兜底：http_probe 按 utf-8 解出来是乱码时，按 gbk 再来一次
    try:
        return json.loads(body.encode("latin-1", "ignore").decode("gbk", "ignore"))
    except Exception:
        return None


def _geo_ipapi(timeout):
    d = _geo_json("http://ip-api.com/json/?lang=zh-CN&fields=status,"
                  "country,regionName,city,isp,as,query", timeout)
    if not d or d.get("status") != "success":
        return None
    return {"ip": d.get("query") or "", "country": d.get("country") or "",
            "province": d.get("regionName") or "", "city": d.get("city") or "",
            "isp": d.get("isp") or "", "asn": (d.get("as") or "").split(" ")[0]}


def _geo_ipip(timeout):
    d = _geo_json("https://myip.ipip.net/json", timeout)
    if not d or d.get("ret") != "ok":
        return None
    data = d.get("data") or {}
    loc = data.get("location") or []
    if len(loc) < 3:
        return None
    return {"ip": data.get("ip") or "", "country": loc[0] or "",
            "province": loc[1] or "", "city": loc[2] or "",
            "isp": loc[4] if len(loc) > 4 else "", "asn": ""}


def _geo_pconline(timeout):
    d = _geo_json("https://whois.pconline.com.cn/ipJson.jsp?json=true", timeout)
    if not d or d.get("err"):
        return None
    addr = d.get("addr") or ""
    isp = ""
    for k in (u"电信", u"联通", u"移动", u"广电", u"教育网", u"铁通"):
        if k in addr:
            isp = k
            break
    return {"ip": d.get("ip") or "", "country": u"中国",
            "province": d.get("pro") or "", "city": d.get("city") or "",
            "isp": isp, "asn": ""}


def _geo_load(path):
    global _GEO
    if not path or not os.path.exists(path):
        return False
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("data"), dict):
            _GEO = {"ts": float(d.get("ts") or 0), "data": d["data"]}
            return True
    except Exception:
        pass
    return False


def _geo_save(path, obj):
    if not path:
        return False
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False)
        os.replace(tmp, path)
        return True
    except Exception:
        return False


def ip_geo(timeout=4.0, use_cache=True, force=False, cache_file=None,
           deadline=None):
    u"""查本机公网出口的归属地/运营商。

    返回 dict：ok / ip / country / province / city / isp / asn / src / err
    查不到就 ok=False —— 绝不用配置文件里的值冒充。
    """
    global _GEO
    now = time.time()
    cf = cache_file if cache_file is not None else GEO_CACHE
    if use_cache and not force:
        if not _GEO.get("ts"):
            _geo_load(cf)
        if _GEO.get("ts") and _GEO.get("data") and now - _GEO["ts"] < GEO_CACHE_TTL:
            return dict(_GEO["data"])

    data = None
    errs = []
    # 三家顺序试，总耗时封顶。为什么要封顶：DNS 解析不受 socket timeout
    # 约束，网关把 UDP 53 吞了的时候，一次 getaddrinfo 能挂 20 秒以上。
    # 不封顶的话，状态栏那行"属地"能让后台线程卡到用户以为程序死了。
    t0 = time.time()
    limit = deadline if deadline else max(8.0, timeout * 2.5)
    for name, fn in (("ip-api", _geo_ipapi), ("ipip", _geo_ipip),
                     ("pconline", _geo_pconline)):
        if time.time() - t0 > limit:
            errs.append(u"超出总时限")
            break
        try:
            d = fn(timeout)
        except Exception as e:
            errs.append(u"%s:%s" % (name, e.__class__.__name__))
            continue
        if d and (d.get("ip") or d.get("province")):
            d["src"] = name
            d["ok"] = True
            d["err"] = u""
            data = d
            break
        errs.append(u"%s:空" % name)
    if not data:
        data = {"ok": False, "ip": "", "country": "", "province": "",
                "city": "", "isp": "", "asn": "", "src": "",
                "err": u"三家归属接口都没回（离线 / 被网关拦）"}
    _GEO = {"ts": now, "data": data}
    _geo_save(cf, _GEO)
    return dict(data)


def geo_line(geo):
    u"""状态栏那一行。省份不脱敏（用户自己要看），运营商脱敏。"""
    if not geo or not geo.get("ok"):
        return u"属地 未识别"
    prov = _prov_short(geo.get("province") or u"")
    city = geo.get("city") or u""
    isp = mask_isp(geo.get("isp") or u"")
    bits = []
    if prov:
        bits.append(prov)
    elif city:
        bits.append(city)
    if isp:
        bits.append(isp)
    return u"属地 " + (u" · ".join(bits) if bits else u"未知")


# ---------------------------------------------------------------------------
# 本地网络线索：DNS 服务器 / DNS 后缀 / PTR
#
#   【为什么"已能上网"还要继续查】
#   校园网最常见的形态是：认证发生在三层（网关/AC），用户浏览器里
#   什么劫持都看不到 —— 探测源直接 200，链上一片空白。
#   这时候唯一还能挖的，是"本机被谁支配"：
#     · DNS 服务器通常就是认证服务器或它的邻居
#     · DNS 后缀（xxx.edu.cn）能直接推出 auth.xxx.edu.cn
#     · 本机 PTR 能反查出自己在哪个域里
#   这三条都不依赖"门户劫持"，所以在线状态下依然有效。
# ---------------------------------------------------------------------------
_DNS_SRV_RE = re.compile(
    r"(?:DNS\s*Servers?|DNS\s*服务器)[^\d]{0,16}((?:\d{1,3}\.){3}\d{1,3})", re.I)
_DNS_SFX_RE = re.compile(
    r"(?:Connection-specific\s+DNS\s+Suffix|连接特定的\s*DNS\s*后缀|"
    r"DNS\s*Suffix\s*Search\s*List|DNS\s*后缀搜索列表)\s*[:：.]*\s*([A-Za-z0-9.\-]+)",
    re.I)


_IPCONFIG_CACHE = {"ts": 0.0, "txt": u""}


def _ipconfig_all():
    u"""ipconfig /all 的全文，加 2 分钟缓存。

    为什么加缓存：dns_servers() 和 dns_suffixes() 各要读一次，
    没缓存就是两次 subprocess（Windows 上 ipconfig 冷启动能到 1 秒）。
    识别流程本来就卡在预算上，不能在这白耗两秒。
    """
    if os.name != "nt":
        return u""
    now = time.time()
    if _IPCONFIG_CACHE["txt"] and now - _IPCONFIG_CACHE["ts"] < 120:
        return _IPCONFIG_CACHE["txt"]
    try:
        txt = _decode(subprocess.check_output(["ipconfig", "/all"],
                                              stderr=subprocess.DEVNULL,
                                              timeout=6))
    except Exception:
        txt = u""
    if txt:
        _IPCONFIG_CACHE["txt"] = txt
        _IPCONFIG_CACHE["ts"] = now
    return txt


def dns_servers():
    u"""本机 DNS 服务器。跳过回环（127.0.0.1 是本地 dnsmasq/代理，没意义）。"""
    out = []
    if os.name == "nt":
        txt = _ipconfig_all()
        for m in _DNS_SRV_RE.finditer(txt or u""):
            ip = m.group(1)
            if ip and not ip.startswith("127.") and ip not in out:
                out.append(ip)
    else:
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2 and not parts[1].startswith("127.") \
                                and parts[1] not in out:
                            out.append(parts[1])
        except Exception:
            pass
    return out


def dns_suffixes():
    u"""DNS 后缀 / 搜索域。用来推 portal.xxx.edu.cn 这类域名。"""
    out = []
    if os.name == "nt":
        txt = _ipconfig_all()
        for m in _DNS_SFX_RE.finditer(txt or u""):
            sfx = (m.group(1) or "").strip(" .")
            if sfx and "." in sfx and sfx.lower() not in [x.lower() for x in out]:
                out.append(sfx)
    else:
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("search") or line.startswith("domain"):
                        for sfx in line.split()[1:]:
                            if "." in sfx and sfx.lower() not in [x.lower() for x in out]:
                                out.append(sfx)
        except Exception:
            pass
    return out


def ptr_lookup(ip, timeout=2.0):
    u"""反向解析。拿不到就返回空，且**硬性**不超过 timeout 秒。

    为什么不能只靠 socket.setdefaulttimeout：
    gethostbyaddr 走的是 glibc 的解析器，是阻塞的 C 调用，
    根本不看 Python 的 socket 默认超时。网关把 UDP 53 吞掉的时候，
    一次调用能挂十几秒 —— 实测把这行加到识别流程里，自检从 60 秒涨到 120 秒。
    所以这里丢进守护线程，主线程 join(timeout) 到点就走，线程自己烂在那儿也无所谓
    （本来就只在线状态调一次，不会累积）。
    """
    if not ip or ip.startswith(("127.", "169.254.", "0.")):
        return u""
    box = {"v": u""}

    def _run():
        try:
            box["v"] = socket.gethostbyaddr(ip)[0].rstrip(".")
        except Exception:
            pass

    th = threading.Thread(target=_run)
    th.daemon = True
    th.start()
    th.join(max(0.3, float(timeout)))
    return box["v"]


def subnet_candidates(ip=None, ports=(80, 8080)):
    u"""本机 /24 里最可能是认证设备的地址（.1 / .254）。

    只给基址，不保证活着 —— 交给 active_probe 去验。
    跳过 169.254（没拿到 DHCP）和 127（回环），拿它们去探纯属浪费预算。
    """
    ip = ip or local_ip()
    if not ip or ip.startswith(("169.254.", "127.", "0.")):
        return []
    parts = ip.split(".")
    if len(parts) != 4:
        return []
    base = ".".join(parts[:3])
    # 本机自己是 .1 时，别再把自己当网关
    cands = []
    for host in ("1", "254"):
        cand = "%s.%s" % (base, host)
        if cand != ip:
            cands.append("http://" + cand)
    return cands


def resolve_portal_hosts(hosts, timeout=3.0):
    u"""把用户填的认证域名解析成 IP。

    为什么需要：很多学校的门户挂在一台独立的 AC 上，那台机器
    根本不等于默认网关 —— 只按网关去探，永远探不到认证页。
    用户在 config.ini 填了 portal_host（如 portal.xxx.edu.cn），
    这里 DNS 拿到真 IP，直接按 IP 探，绕开"网关不一定开 80"这个坑。
    顺带把域名本身也留着：有些门户按 Host 头区分，纯 IP 会 404。
    """
    out = []
    for h in (hosts or []):
        h = (h or u"").strip()
        if not h:
            continue
        # 容错：用户可能填了 http:// 或带路径
        h = h.split(u"://")[-1].split(u"/")[0].split(u":")[0].strip()
        if not h:
            continue
        try:
            socket.setdefaulttimeout(timeout)
            for info in socket.getaddrinfo(h, None):
                ip = info[4][0]
                if ip and ip not in out:
                    out.append(ip)
        except Exception:
            continue
    return out


def build_sources(province="", limit=7, extra=None):
    u"""按属地拼探测源：政府门户优先，再 NCSI，再国内大站。"""
    src = []
    prov = (province or "").strip()
    gov = GOV_SOURCES.get(prov) or GOV_FALLBACK
    src.append({"url": gov, "tag": u"政府门户（%s）" % (prov or u"全国"), "kind": "gov"})

    # NCSI 随机取 4 个，避免每次都被同一个域名策略挡住
    pick = NCSI_SOURCES[:]
    try:
        import random
        random.shuffle(pick)
    except Exception:
        pass
    for url, tag in pick[:4]:
        src.append({"url": url, "tag": tag, "kind": "ncsi"})

    for url, tag in DOMESTIC_SOURCES[:2]:
        src.append({"url": url, "tag": tag, "kind": "domestic"})

    if extra:
        for u in extra:
            if u and u not in [s["url"] for s in src]:
                src.append({"url": u, "tag": u"自定义探测源", "kind": "custom"})

    return src[:max(1, limit)]


# ---------------------------------------------------------------------------
# 诊断：跳转 / URL 到底出了什么问题
# ---------------------------------------------------------------------------

ISSUE_TEXT = {
    "probe_timeout": u"探测源超时：该域名在你的校园网里被拦或不可达（换源即可，不代表没网）",
    "probe_dns": u"探测源 DNS 失败：校内 DNS 没解析这个域名",
    "probe_reset": u"探测源连接被重置：出口设备主动切断（常见于域名黑名单）",
    "probe_refused": u"探测源端口拒绝：目标没开服务 / 网关直接 RST（也可能是被拦）",
    "redirect_loop": u"跳转成环：A 跳 B、B 跳回 A，认证网关配置有问题",
    "no_portal": u"没抓到认证页：可能已放通，或网关用非 HTTP 方式劫持（HTTPS/DNS 劫持）",
    "portal_unreachable": u"定位到门户地址但连不上：门户 IP 不通 / 端口被挡 / 需要先连对 VLAN",
    "self_domain_blocked": u"自建域名在该校园网被阻断（同域名在流量下正常）",
    "no_gateway": u"没拿到默认网关：不在校园网里，或路由表被 VPN/虚拟网卡接管",
    "gateway_dead": u"网关不响应 HTTP：只跑了 802.1X / 纯 NAT，认证在别的设备上",
    "https_only": u"门户只认 HTTPS 或证书异常，HTTP 探测拿不到页面",
    "online": u"已放通：探测请求没有被劫持，直接返回正常内容",
    "home_lan": u"家用路由/光猫内网：认证在上游设备，本机看不到校园门户",
    "scan_suspect": u"内网扫描结果不可信：几乎整段全通，疑似透明代理/防火墙做了假回应",
}


def build_issues(probes, cands, active_ok, online, self_checks, intranet=None):
    issues = []

    dead = [p for p in probes if p["first"].get("err")]
    for p in dead:
        code = p["first"]["err"]
        if code == "timeout":
            issues.append({"code": "probe_timeout", "src": p["src"]["url"],
                           "tag": p["src"]["tag"], "detail": ERR_TEXT["timeout"]})
        elif code == "dns":
            issues.append({"code": "probe_dns", "src": p["src"]["url"],
                           "tag": p["src"]["tag"], "detail": ERR_TEXT["dns"]})
        elif code == "reset":
            issues.append({"code": "probe_reset", "src": p["src"]["url"],
                           "tag": p["src"]["tag"], "detail": ERR_TEXT["reset"]})
        elif code in ("refused", "os:ConnectionRefusedError"):
            issues.append({"code": "probe_refused", "src": p["src"]["url"],
                           "tag": p["src"]["tag"], "detail": ERR_TEXT["refused"]})
        elif code.startswith(("os:", "other:")):
            issues.append({"code": "probe_timeout", "src": p["src"]["url"],
                           "tag": p["src"]["tag"], "detail": code})

    for p in probes:
        if p.get("loop"):
            issues.append({"code": "redirect_loop", "src": p["src"]["url"],
                           "tag": p["src"]["tag"], "detail": u"链中出现回环"})
        # 跳转后才断的，多半是门户只认 HTTPS 或证书异常
        for i, hop in enumerate(p["chain"]):
            if i == 0 or not hop.get("err"):
                continue
            if (hop.get("url") or "").lower().startswith("https://") and \
                    hop["err"] in ("timeout", "ssl", "reset"):
                issues.append({"code": "https_only", "src": hop.get("url", ""),
                               "tag": p["src"]["tag"],
                               "detail": u"HTTP 跳 HTTPS 之后断了，可能是自签证书或只开 443"})
                break

    if online:
        issues.append({"code": "online", "src": "", "tag": "", "detail": u"无需认证即可上网"})
    elif not cands:
        issues.append({"code": "no_portal", "src": "", "tag": "",
                       "detail": u"所有存活探测源都没跳到门户"})
        # 没门户 + 网关是家用路由/光猫 -> 大概率根本不在校园认证网里
        it = intranet or {}
        rtr = it.get("router") or {}
        blend = u" ".join([it.get("vendor") or u"", it.get("title") or u"",
                           rtr.get("brand") or u"", rtr.get("ssdp_evidence") or u"",
                           rtr.get("http_title") or u""])
        admin_like = looks_home_admin(blend) or not (it.get("title") or u"").strip()
        if looks_home_router(blend) and admin_like:
            issues.append({"code": "home_lan", "src": it.get("gateway") or "", "tag": u"组网",
                           "detail": u"网关像家用路由/光猫（%s）：这台机器多半接在"
                                     u"「光猫拨号 + 自己路由」的内网里，认证发生在上游设备，"
                                     u"本机不会收到任何校园门户跳转"
                                     % (it.get("vendor") or rtr.get("brand") or u"未知名")})
    elif not active_ok:
        issues.append({"code": "portal_unreachable", "src": cands[0]["base"], "tag": "",
                       "detail": u"候选门户 %d 个，主动探测全部失败" % len(cands)})

    it_chk = intranet or {}
    if it_chk.get("scan_suspect"):
        issues.append({"code": "scan_suspect", "src": it_chk.get("base") or "",
                       "tag": u"内网", "detail": it_chk["scan_suspect"]})

    for s in self_checks:
        if s.get("blocked"):
            issues.append({"code": "self_domain_blocked", "src": s["url"], "tag": u"自建域名",
                           "detail": u"%s 超时，疑似被该校出口策略阻断" % s["url"]})
    return issues


# ---------------------------------------------------------------------------
# 主识别流程
# ---------------------------------------------------------------------------

def detect(province="", timeout=5.0, source_ip="", sources=None,
           self_domains=None, limit=7, probe_active=True, progress=None,
           gateway="", do_intranet=True, do_scan=False,
           do_brand=False, no_ssdp=False, no_snmp=False, ssdp_target=None,
           budget=0.0, online_oui=False):
    u"""完整识别。返回结果 dict。"""
    t0 = time.time()
    # 占位域名（***.edu.cn）直接丢掉：base_variants 会拼出 http://***.edu.cn，
    # DNS 必然失败，还白占一个探测名额。用户填真域名时才真正参与。
    self_domains = [x for x in (self_domains or []) if x and "*" not in x]
    sources = sources or build_sources(province, limit=limit)
    probes = []
    all_hits = []
    scores = collections.Counter()
    # 只统计"探测源链路"的分数：判"是否放通"必须用它，
    # 不能用全局 scores —— 内网层无论登录与否都会命中，会把判据污染掉。
    src_scores = collections.Counter()
    online_votes = 0
    alive = 0

    budget_hit = False
    for idx, src in enumerate(sources):
        # 总时限：到点就收工，别让界面/控制台一直空等
        if budget and (time.time() - t0) > budget:
            budget_hit = True
            break
        if progress:
            try:
                progress(idx, len(sources), src["tag"])
            except Exception:
                pass
        boot(u"探测 %d/%d %s" % (idx + 1, len(sources), src["tag"]))
        chain = follow_chain(src["url"], timeout=timeout, source_ip=source_ip)
        first = chain[0] if chain else {"err": "empty", "status": -1}
        loop = any(h.get("err") == "loop" for h in chain)
        probes.append({"src": src, "chain": chain, "first": first, "loop": loop})

        if first.get("err"):
            continue
        alive += 1

        s, h = score_hops(chain, tag=src["tag"])
        scores.update(s)
        src_scores.update(s)
        all_hits.extend(h)

    # ---- 内网层：直接打网关，不依赖浏览器劫持 ----
    intranet = {"enabled": bool(do_intranet), "gateway": "", "gateway_mac": "",
                "vendor": "", "title": "", "server": "", "base": "",
                "ports": {}, "scanned": {}, "scores": {}}
    if do_intranet and not (budget and (time.time() - t0) > budget):
        explicit_gw = bool(gateway and gateway.strip())
        real_gw = gateway.strip() if explicit_gw else default_gateway()
        # 自动取到的 169.254.x / 127.x 是链路本地或回环，肯定不是校园网关，别浪费 2.5 秒；
        # 用户手填的网关一律照打（调试和虚拟环境要用）。
        if real_gw and not explicit_gw and re.match(r"^(169\.254\.|127\.)", real_gw):
            intranet["skip"] = u"链路本地/回环网关，不探"
            intranet["gateway"] = real_gw
            real_gw = ""
        # 只在有真实网关时才探；盲探 1.1.1.1 会把 Cloudflare 当成认证页
        gw_list = [real_gw] if real_gw else []
        chosen, chosen_score = {}, -1
        for g in gw_list:
            info = probe_intranet_gateway(g, timeout=timeout, source_ip=source_ip)
            sc = sum(info["scores"].values())
            if sc > chosen_score:
                chosen, chosen_score = info, sc
            if sc >= 12:
                break
        if chosen:
            intranet["gateway"] = chosen["gateway"]
            intranet["base"] = chosen["base"]
            intranet["title"] = chosen["title"]
            intranet["server"] = chosen["server"]
            intranet["scores"] = dict(chosen["scores"])
            scores.update(chosen["scores"])
            all_hits.extend(chosen["hits"])
            mac = arp_table().get(chosen["gateway"], "")
            intranet["gateway_mac"] = mac
            intranet["vendor"] = oui_vendor(mac)
            if intranet["vendor"]:
                all_hits.append({"system": "vendor", "weight": 2,
                                 "label": u"网关 MAC 前缀属 %s（只作线索）" % intranet["vendor"],
                                 "field": "arp", "tag": u"内网", "url": mac, "sample": mac})

        # 协议层认不出（或用户强制）时，再上品牌层：SSDP / SNMP / OUI / HTTP
        if (intranet.get("gateway") and not intranet.get("skip") and
                (do_brand or sum((intranet.get("scores") or {}).values()) == 0)):
            boot(u"品牌层开始：%s" % intranet["gateway"])
            try:
                ident = router_identity_capped(
                    intranet["gateway"], cap=5.0, timeout=min(2.0, timeout),
                    source_ip=source_ip,
                    use_ssdp=not no_ssdp, use_snmp=not no_snmp,
                    ssdp_target=ssdp_target,
                    online_oui=online_oui)
            except Exception:
                ident = {}
            boot(u"品牌层结束：brand=%s cut=%s"
                 % (ident.get("brand") or u"-", ident.get("cut")))
            if ident:
                intranet["router"] = ident
                if ident.get("mac") and not intranet.get("gateway_mac"):
                    intranet["gateway_mac"] = ident["mac"]
                if ident.get("brand"):
                    intranet["vendor"] = ident["brand"]
                    all_hits.append({"system": "vendor", "weight": 2,
                                     "label": u"路由器品牌 %s（%s）"
                                              % (ident["brand"], ident.get("source") or u"-"),
                                     "field": "brand", "tag": u"品牌层",
                                     "url": intranet["gateway"],
                                     "sample": (ident.get("ssdp_evidence") or
                                                ident.get("snmp_descr") or u"")[:40]})
                    # 锐捷的自有 ePortal 极难被别家冒用，给个弱加分
                    if u"锐捷" in ident["brand"]:
                        scores["ruijie"] += 2

        if do_scan:
            base24 = subnet_base(local_ip())
            # v9.3：多端口 + TLS + 存活证据分层，对齐 ui_v3.5.cpp
            deep = scan_hosts_deep(base24, timeout=0.35, workers=96)
            suspect = deep.pop("__suspect__", None)
            if suspect:
                intranet["scan_suspect"] = suspect.get("reason", u"")
                boot(u"内网扫描结果不可信：%s" % intranet["scan_suspect"])
            intranet["ports"] = {ip: r["ports"] for ip, r in deep.items()}
            intranet["scan_deep"] = {ip: {"ports": r["ports"], "tls": r["tls"],
                                          "score": r["score"], "name": r["name"],
                                          "evidence": r["evidence"]}
                                     for ip, r in deep.items()}
            bases_found = []
            # 按存活分数从高到低取，先看最像认证设备的那几台
            for ip, rec in sorted(deep.items(), key=lambda x: -x[1]["score"])[:24]:
                cand_ports = list(rec["ports"])
                for port in cand_ports[:4]:
                    scheme = "https" if port in SCAN_TLS_PORTS else "http"
                    b = "%s://%s:%d" % (scheme, ip, port)
                    r = http_probe(b + "/", timeout=timeout, source_ip=source_ip,
                                   max_body=6000)
                    if r["err"] or r["status"] >= 500:
                        continue
                    bases_found.append(b)
                    vs = guess_vendor_by_text((r["body"] or "") + " " +
                                              (r["headers"].get("server") or ""))
                    if not vs:
                        continue
                    intranet["scanned"][b] = u"、".join(
                        u"%s(%d)" % (k, w) for k, w, _ in vs)
                    for key, weight, sample in vs:
                        if key in ("srun", "shifu", "ruijie"):
                            scores[key] += weight
                            all_hits.append({"system": key, "weight": weight,
                                             "label": u"内网主机 %s 命中 %s" % (ip, sample),
                                             "field": "scan", "tag": u"内网扫描",
                                             "url": b, "sample": sample})
            intranet["scanned_bases"] = bases_found

    # 提取候选门户（先算这个，才判得了"是不是已放通"）
    merged = []
    for p in probes:
        merged.extend(p["chain"])
    cands = candidates_from_chain(merged)

    # 已放通判定：所有存活探测源都是"一跳 200/204、无跳转、无认证特征、无得分"
    clean = [p for p in probes if not p["first"].get("err")]
    # 判"是否放通"只看探测源链路的分数（src_scores），不看内网层的 scores
    online = bool(alive > 0 and not cands and sum(src_scores.values()) == 0)
    if online:
        for p in clean:
            last = p["chain"][-1]
            last_host = urllib.parse.urlparse(last.get("url", "")).hostname or ""
            ok_last = last.get("status") in (200, 204) and (
                is_ok_domain(last_host) or len(p["chain"]) == 1)
            hinted = any(has_portal_hint((h.get("body") or "")[:1500]) for h in p["chain"])
            if not ok_last or hinted:
                online = False
                break

    # 一个候选都没抓到，但网关自己露了认证特征 —— 直接拿网关当门户
    if not cands and intranet.get("base") and sum((intranet.get("scores") or {}).values()) > 0:
        cands = [{"base": intranet["base"],
                  "score": sum((intranet.get("scores") or {}).values()),
                  "why": [u"内网网关直连探测命中"], "probed_ok": True}]

    # ------------------------------------------------------------------
    # 【v9.3 关键修复】已登录时也要判出是哪一家
    #
    # 老逻辑：console 全都 200、没跳转 → 直接定案 online 然后 return，
    #         从此不再判 srun/shifu。用户登录成功后一"重新识别"就失败，
    #         因为此时访问探测源拿到的是正常的固定内容，链上没有门户。
    #
    # 新逻辑：online 不是终点，而是"换个姿势取证"的起点。
    #         直接打认证接口本身（rad_user_info / get_challenge / webauth.do），
    #         这些接口登录后依然响应，是唯一可靠的判据。
    # ------------------------------------------------------------------
    prov_hops, prov_scores, prov_hits, prov_targets = [], collections.Counter(), [], []
    already_online = False
    local_hints_all = []

    if online:
        already_online = True
        # 取证目标优先级：网关 -> 候选门户 -> 内网扫描发现的主机
        seen_t = set()
        local_hints = []

        def _add_target(t, why=u""):
            u"""去重后追加取证目标，同时记下"它凭什么值得探"。"""
            t = (t or u"").strip().rstrip("/")
            if not t or t in seen_t:
                return
            seen_t.add(t)
            prov_targets.append(t)
            if why:
                local_hints.append({"url": t, "why": why})

        for t in ([intranet.get("base")] +
                  [c.get("base") for c in cands] +
                  [b for b in (intranet.get("scanned_bases") or [])]):
            _add_target(t)
        # 【v9.11】已放通时更要靠自建域名取证：链上什么都没了，
        #   但 /self/index.html 这种"服务器自己的页面"照样能认出石斧。
        for _u in (self_domains or []):
            for _b in base_variants(_u):
                _add_target(_b, u"配置的自建域名")

        # ------------------------------------------------------------------
        # 【v9.17 关键修复】在线状态下的"第二类取证"
        #
        # 用户反馈：显示"已能上网（未识别出认证系统）"，可学校明明有认证。
        # 根因不是探测源不够，而是**取证目标全来自劫持链** —— 在线时链是空的，
        # 目标集合直接空转，于是什么都判不出来。
        #
        # 换个思路：劫持链没了，但"本机被谁支配"这三件事还在，
        # 而且都不依赖门户是否劫持：
        #   1) DNS 服务器地址 —— 校园网 DNS 基本就是认证服务器或同网段设备
        #   2) 本网段 .1 / .254 —— 网关 / AC 经常挂在这两个地址
        #   3) DNS 后缀 + 本机 PTR —— 能直接拼出 auth.xxx.edu.cn
        # 这三条把"在线就放弃"变成"在线才刚开始"。
        # ------------------------------------------------------------------
        for _dns in dns_servers():
            _add_target(u"http://" + _dns, u"DNS 服务器")
        for _sc in subnet_candidates():
            _add_target(_sc, u"本网段 .1/.254")

        _suffixes = list(dns_suffixes())
        _myip = local_ip()
        _ptr = ptr_lookup(_myip, 2.0) if _myip else u""
        if _ptr:
            local_hints.append({"url": _ptr, "why": u"本机 PTR 反查"})
            _p = [x for x in _ptr.split(".") if x]
            # xxx.campus.edu.cn 这种，取最后三段当域根
            if len(_p) >= 3:
                _root = u".".join(_p[-3:])
                if _root.lower() not in [x.lower() for x in _suffixes]:
                    _suffixes.append(_root)
        for _sfx in _suffixes[:3]:
            _sfx = (_sfx or u"").strip(" .")
            if not _sfx:
                continue
            for _pre in ("auth", "portal", "eportal", "srun", "wlan", "ac"):
                _add_target(u"http://" + _pre + u"." + _sfx, u"DNS 后缀推导")

        if local_hints:
            boot(u"在线取证：本地线索 %d 条（DNS / 网段 / PTR）" % len(local_hints))

        # 网关没探到 base 时，直接按 http/https 试网关裸地址。
        # 但这台机器可能是 169.254（没拿到 IP）或 127（回环），
        # 拿它们去跑主动探测只会白等好几秒，直接跳过。
        g0 = (intranet.get("gateway") or "").strip()
        if not prov_targets and g0 and not re.match(r"^(169\.254\.|127\.|0\.)", g0):
            prov_targets = ["http://" + g0]
            if ":" not in g0:
                prov_targets.append("https://" + g0)

        boot(u"已放通，转为主动取证：%d 个目标（并发）" % len(prov_targets))
        _dl = (t0 + budget) if budget else None
        # 目标从 4 个提到 6 个：多出来的基本是 DNS 服务器和网关，命中率最高。
        # active_probe_many 本身是并发的，只多花一轮 timeout。
        hops_p, sc_p, hs_p = active_probe_many(prov_targets[:6],
                                              timeout=min(timeout, 2.5),
                                              source_ip=source_ip, deadline=_dl,
                                              paths=ONLINE_PATHS)
        prov_hops.extend(hops_p)
        prov_scores.update(sc_p)
        prov_hits.extend(hs_p)
        scores.update(prov_scores)
        all_hits.extend(prov_hits)
        local_hints_all = list(local_hints)

    # 主动探测前两个候选
    active_hops, active_ok, active_scores, active_hits = [], False, collections.Counter(), []
    # 【v9.11】自建域名也进主动探测，不只做健康检查。
    #   场景：认证服务器自己的域名（如 auth.xxx.edu.cn）常常不出现在跳转链里
    #   —— 已放通时链是空的，HTTPS 劫持时你看不到它的地址。
    #   但域名是固定已知的，直接打 /self/index.html 就能定案。
    #   所以这里不再要求"必须有候选门户"，只要有基址就打。
    _bases = [c["base"] for c in cands[:2]]
    for _u in (self_domains or []):
        for _b in base_variants(_u):
            if _b not in _bases:
                _bases.append(_b)
    if probe_active and _bases and not already_online:
        _dl2 = (t0 + budget) if budget else None
        hops, sc, hs = active_probe_many(_bases[:6], timeout=timeout,
                                         source_ip=source_ip, deadline=_dl2)
        active_hops.extend(hops)
        active_scores.update(sc)
        active_hits.extend(hs)
        _hit_bases = set()
        for h in hs:
            for b in _bases:
                if (b or "").rstrip("/") and h.get("url", "").startswith((b or "").rstrip("/")):
                    _hit_bases.add(b)
        active_ok = sum(sc.values()) > 0
        for c in cands[:2]:
            c["probed_ok"] = c["base"] in _hit_bases
    scores.update(active_scores)
    all_hits.extend(active_hits)

    # 自建域名单独体检（用户的 1120.tech 场景）
    self_checks = []
    for u in (self_domains or []):
        u = (u or "").strip()
        if not u:
            continue
        if not u.lower().startswith(("http://", "https://")):
            u = "http://" + u
        r = http_probe(u, timeout=timeout, source_ip=source_ip)
        self_checks.append({"url": u, "status": r["status"], "err": r["err"],
                            "ms": r["ms"], "blocked": bool(r["err"])})

    # 定案
    system, confidence, reason = "unknown", 0.0, u"没有任何识别码命中"
    strong = [h for h in all_hits if h["weight"] >= 10]
    total = {k: v for k, v in scores.items() if k in SYSTEM_LABEL}

    if already_online:
        # 已登录：先看取证结果，取证认出来了就按哪家报，同时标记"已在线"
        total_oa = {k: v for k, v in total.items() if k in ("srun", "shifu", "ruijie")}
        if total_oa:
            ranked_oa = sorted(total_oa.items(), key=lambda x: -x[1])
            top_oa, top_sc = ranked_oa[0]
            strong_oa = [h for h in strong if h["system"] == top_oa]
            if strong_oa:
                system, confidence = top_oa, 0.95
                reason = u"已在线取证命中：%s" % strong_oa[0]["label"]
            elif top_sc >= 6:
                system, confidence = top_oa, 0.8
                reason = u"已在线取证累计权重 %d" % top_sc
            else:
                system, confidence = top_oa, 0.6
                reason = u"已在线取证权重偏低（%d），按最高分给出" % top_sc
        else:
            # 已放通但认证接口一点没响应：说清楚是"通了"，但不敢瞎猜体系
            system, confidence = "online", 0.75
            reason = u"探测源全部直接放通"
            reason += u"；但认证接口无响应，可能是家用路由/光猫上游认证"
    elif online:
        system, confidence, reason = "online", 0.95, u"探测源全部直接放通"
    else:
        if total:
            ranked = sorted(total.items(), key=lambda x: -x[1])
            top, top_score = ranked[0]
            second = ranked[1][1] if len(ranked) > 1 else 0
            strong_top = [h for h in strong if h["system"] == top]
            if strong_top:
                system, confidence = top, 0.95
                reason = u"命中一锤定音证据：%s" % strong_top[0]["label"]
            elif top_score >= 6 and top_score - second >= 3:
                system, confidence = top, 0.8
                reason = u"累计权重 %d，领先第二名 %d 分" % (top_score, top_score - second)
            elif top_score >= 6:
                system, confidence = top, 0.6
                reason = u"累计权重 %d，但与 %s 证据冲突（%d 分）" % (
                    top_score, SYSTEM_LABEL.get(ranked[1][0], ranked[1][0]), second)
            else:
                system, confidence = "unknown", 0.3
                reason = u"最高分只有 %d，不足以定案" % top_score
        elif alive == 0:
            reason = u"所有探测源都不通，无法识别"

    issues = build_issues(probes, cands, active_ok, online, self_checks, intranet)
    if do_intranet:
        if not intranet.get("gateway"):
            issues.append({"code": "no_gateway", "src": "", "tag": u"内网",
                           "detail": u"没拿到默认网关"})
        elif not intranet.get("title"):
            issues.append({"code": "gateway_dead", "src": intranet["gateway"], "tag": u"内网",
                           "detail": u"网关 %s 的 80/8080/8443 都没吐页面" % intranet["gateway"]})

    result = {
        "app": APP_NAME,
        "version": VERSION,
        "system": system,
        "label": SYSTEM_LABEL.get(system, system),
        "confidence": round(confidence, 2),
        "reason": reason,
        "scores": dict(scores),
        "hits": all_hits,
        "portal": cands[0]["base"] if cands else "",
        "portal_candidates": cands,
        "online": online,
        "already_online": already_online,
        "proof_targets": prov_targets,
        "proof_scores": dict(prov_scores),
        "proof_hits": prov_hits,
        "local_hints": local_hints_all,
        "issues": issues,
        "self_checks": self_checks,
        "intranet": intranet,
        "probes": [{
            "src": p["src"]["url"], "tag": p["src"]["tag"],
            "status": p["first"].get("status"),
            "err": p["first"].get("err", ""),
            "ms": p["first"].get("ms", 0),
            "hops": len(p["chain"]),
            "chain": [{"url": h.get("url"), "status": h.get("status"),
                       "err": h.get("err", ""), "ms": h.get("ms", 0)} for h in p["chain"]],
        } for p in probes],
        "active_hops": [{"url": h.get("url"), "status": h.get("status"),
                         "err": h.get("err", "")} for h in active_hops],
        "elapsed": round(time.time() - t0, 2),
        "budget_hit": budget_hit,
    }
    log(u"识别完成：%s (%.2f) %s" % (result["label"], confidence, reason))
    return result


# ---------------------------------------------------------------------------
# 报告
# ---------------------------------------------------------------------------

def render_text(r):
    L = []
    L.append(u"=" * 66)
    L.append(u"  \U0001F576 匿名者 · 上网助手  %s   识别报告" % VERSION)
    L.append(u"=" * 66)
    L.append(u"")
    L.append(u"结论        : %s   置信度 %.0f%%" % (r["label"], r["confidence"] * 100))
    L.append(u"依据        : %s" % r["reason"])
    if r["portal"]:
        L.append(u"门户地址    : %s" % r["portal"])
    L.append(u"耗时        : %.2fs   探测源 %d 个" % (r["elapsed"], len(r["probes"])))
    L.append(u"")

    if r["scores"]:
        L.append(u"--- 各系统得分 ---")
        for k, v in sorted(r["scores"].items(), key=lambda x: -x[1]):
            L.append(u"  %-10s %3d" % (SYSTEM_LABEL.get(k, k), v))
        L.append(u"")

    if r["hits"]:
        L.append(u"--- 命中识别码 ---")
        seen = set()
        for h in r["hits"]:
            key = (h["system"], h["label"])
            if key in seen:
                continue
            seen.add(key)
            L.append(u"  [+%2d] %-14s %s" % (h["weight"], SYSTEM_LABEL.get(h["system"], h["system"]),
                                             h["label"]))
        L.append(u"")

    it = r.get("intranet") or {}
    if it.get("enabled"):
        L.append(u"--- 内网指纹 ---")
        L.append(u"  默认网关 : %-15s %s" % (it.get("gateway") or u"(没取到)",
                                              it.get("skip") or u""))
        L.append(u"  网关 MAC : %s%s" % (it.get("gateway_mac") or u"(ARP 里没有)",
                                            (u"   厂商线索 " + it["vendor"]) if it.get("vendor") else u""))
        if it.get("title") or it.get("server"):
            L.append(u"  网关页面 : %s   Server: %s" % (it.get("title") or u"-",
                                                   it.get("server") or u"-"))
        rt = it.get("router") or {}
        if rt.get("brand"):
            L.append(u"  路由器   : %s   （依据 %s：%s）"
                     % (rt["brand"], rt.get("source") or u"-",
                        (rt.get("ssdp_evidence") or rt.get("snmp_descr")
                         or rt.get("http_title") or rt.get("mac") or u"-")[:46]))
        elif rt:
            L.append(u"  路由器   : 品牌没认出来（SSDP/SNMP/OUI/HTTP 都没给答案）")
        if it.get("ports"):
            hosts = list(it["ports"].items())[:6]
            L.append(u"  扫描结果 : %d 台开 web 口" % len(it["ports"]))
            for ip, pts in hosts:
                L.append(u"      %s -> %s" % (ip, u",".join(str(x) for x in pts)))
        if it.get("scanned"):
            for b, vs in list(it["scanned"].items())[:6]:
                L.append(u"      指纹 %s : %s" % (b, vs))
        L.append(u"")

    if r["portal_candidates"]:
        L.append(u"--- 候选门户 ---")
        for c in r["portal_candidates"][:5]:
            mark = u"OK " if c.get("probed_ok") else (u"-- " if c.get("probed_ok") is False else u"   ")
            L.append(u"  %s%s  (%d)  %s" % (mark, c["base"], c["score"], u" / ".join(c["why"])))
        L.append(u"")

    L.append(u"--- 跳转链 ---")
    for p in r["probes"]:
        head = u"  [%s] %s" % (p["tag"], p["src"])
        if p["err"]:
            L.append(head + u"   -> %s (%dms)" % (ERR_TEXT.get(p["err"], p["err"]), p["ms"]))
            continue
        L.append(head + u"   %d 跳" % p["hops"])
        for i, h in enumerate(p["chain"]):
            arrow = u"     " if i == 0 else u"  -> "
            st = h["status"] if h["status"] > 0 else u"ERR"
            L.append(u"%s(%s) %s" % (arrow, st, h["url"]))
    L.append(u"")

    if r["issues"]:
        L.append(u"--- 诊断 ---")
        for it in r["issues"]:
            L.append(u"  ! %s" % ISSUE_TEXT.get(it["code"], it["code"]))
            if it.get("src"):
                L.append(u"      %s" % it["src"])
        L.append(u"")

    if r["self_checks"]:
        L.append(u"--- 自建域名体检 ---")
        for s in r["self_checks"]:
            stat = u"阻断" if s["blocked"] else u"正常(%d)" % s["status"]
            L.append(u"  %s -> %s" % (s["url"], stat))
        L.append(u"")

    L.append(u"--- 建议 ---")
    if r["system"] == "online":
        L.append(u"  你已经在线上，直接上网。若页面打不开，清一下浏览器缓存或换 DNS。")
    elif r["system"] in ("srun", "shifu"):
        L.append(u"  直接执行：python AnonymousAuth.py --auto")
        L.append(u"  或打开面板点「启动对应认证」。")
    elif r["system"] == "ruijie":
        L.append(u"  这是锐捷 ePortal，本工具两个引擎都不适配。")
        L.append(u"  门户地址：%s" % r["portal"])
    else:
        L.append(u"  1) 先连上校园 Wi-Fi 再识别（有线要插对 VLAN）")
        L.append(u"  2) 手动填门户地址：--portal http://10.x.x.x")
        L.append(u"  3) 关掉系统代理 / VPN / 广告拦截再试")
        L.append(u"  4) 看上面「诊断」里哪一跳断的")
    L.append(u"")
    return u"\n".join(L)


def render_json(r):
    return json.dumps(r, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------

# ============================================================
# 账号加密层（v9.16）
# ============================================================
#
# 为什么搬这一层过来：
#   深澜原来把 password 明文写进 engines/srun/config.ini，
#   室友打开文件夹就能看见。石斧早就在用 ANV4，格式一样，
#   这里直接复用同一套参数 —— 两个引擎的密文可以互解。
#
# 分层，各干各的：
#   PBKDF2-HMAC-SHA256 20 万次 + 随机盐  → 抬高"拿到文件后暴力"的成本
#   非标准 HKDF info（由盐派生，不落盘） → 不让你照着 RFC 抄一遍就复现
#   AES-256-GCM（有 cryptography 时）    → 带完整性校验，改一位就解不开
#   没装 cryptography                   → 退成 HMAC-SHA256 流 + 32 字节 tag
#   Windows DPAPI                        → 唯一真正"拷走文件也解不开"的一层
#
# 说清楚它防不住什么：
#   挡不住"已经能在你电脑上执行代码"的攻击者 —— 那种情况下他直接调
#   本程序的解密函数就行。它防的是：别人翻你的文件夹、拷走 config.ini、
#   把整个目录打包发出去。
# ============================================================

_ANV4_MAGIC = b"ANV4"
_ANV4_VER = 4
_ANV4_FLAGS_AESGCM = 0x01
_ANV4_BASE_ITER = 200000
_ANV4_HEAD = 4 + 1 + 1 + 16 + 12 + 16      # MAGIC|VER|FLAGS|SALT|NONCE|PAD
_ANV4_AAD = b"anonymous-accounts/v4"

_AESGCM = None
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
except Exception:
    _AESGCM = None

CRED_TXT = os.path.join(BASE_DIR, "cred.txt")
CRED_DP = os.path.join(BASE_DIR, "cred.dp")
_DP_PLACEHOLDER = u"DPAPI-ENABLED"
_MAT_CACHE = {"k": None, "v": None}


def _scrub(buf):
    u"""尽量把一块可写内存抹成 0。Python 里 str 不可变，抹不到所有副本，
    这只能缩短明文在内存里的存活时间，不是保证。"""
    try:
        if isinstance(buf, bytearray):
            for i in range(len(buf)):
                buf[i] = 0
            try:
                import ctypes
                n = len(buf)
                ctypes.memset(ctypes.addressof(
                    (ctypes.c_char * n).from_buffer(buf)), 0, n)
            except Exception:
                pass
    except Exception:
        pass


def _anv4_params(salt):
    u"""迭代次数与 HKDF info 都由盐派生，两样都不进文件。"""
    it = _ANV4_BASE_ITER + (salt[0] * 397)      # 200000 ~ 301235
    info = b"ANV4" + salt[4:12] + b"|anon"
    return it, info


def _hkdf_expand(key, info, length):
    u"""RFC 5869 的 expand 段。extract 直接用 PBKDF2 的输出当 PRK。"""
    out = b""
    t = b""
    i = 1
    while len(out) < length:
        t = hmac.new(key, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def seal_v4(obj, material):
    u"""dict → ANV4 二进制块。"""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    pad = os.urandom(16)
    it, info = _anv4_params(salt)
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
    plain = bytearray(raw)
    try:
        prk = hashlib.pbkdf2_hmac("sha256", material, salt, it, 32)
        key = _hkdf_expand(prk, info, 32)
        if _AESGCM is not None:
            body = _AESGCM(key).encrypt(nonce, bytes(plain), _ANV4_AAD)
            flags = _ANV4_FLAGS_AESGCM
        else:
            stream = _hkdf_expand(key, b"xor" + info, len(plain))
            ct = bytes(a ^ b for a, b in zip(plain, stream))
            tag = hmac.new(key, b"h" + nonce + ct, hashlib.sha256).digest()
            body = ct + tag
            flags = 0
        return _ANV4_MAGIC + bytes([_ANV4_VER, flags]) + salt + nonce + pad + body
    finally:
        _scrub(plain)


def open_v4(blob, material):
    u"""ANV4 二进制块 → dict。解不开就抛 ValueError，绝不返回半截数据。"""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < _ANV4_HEAD + 17:
        raise ValueError(u"不是 ANV4 格式")
    if bytes(blob[:4]) != _ANV4_MAGIC:
        raise ValueError(u"魔数不对，不是 ANV4 文件")
    ver, flags = blob[4], blob[5]
    if ver != _ANV4_VER:
        raise ValueError(u"ANV4 版本不认识: %d" % ver)
    salt = bytes(blob[6:22])
    nonce = bytes(blob[22:34])
    body = bytes(blob[_ANV4_HEAD:])

    it, info = _anv4_params(salt)
    prk = hashlib.pbkdf2_hmac("sha256", material, salt, it, 32)
    key = _hkdf_expand(prk, info, 32)
    try:
        if flags & _ANV4_FLAGS_AESGCM:
            if _AESGCM is None:
                raise ValueError(u"密文是 AES-GCM 的，本机没装 cryptography")
            plain = _AESGCM(key).decrypt(nonce, body, _ANV4_AAD)
        else:
            if len(body) < 32:
                raise ValueError(u"密文长度异常")
            ct, tag = body[:-32], body[-32:]
            want = hmac.new(key, b"h" + nonce + ct, hashlib.sha256).digest()
            if not hmac.compare_digest(tag, want):
                raise ValueError(u"完整性校验失败")
            stream = _hkdf_expand(key, b"xor" + info, len(ct))
            plain = bytes(a ^ b for a, b in zip(ct, stream))
    except ValueError:
        raise
    except Exception as e:
        raise ValueError(u"解密失败（文件被改过 / cred.txt 不对）：%s"
                         % (str(e) or type(e).__name__))
    buf = bytearray(plain)
    try:
        return json.loads(bytes(buf).decode("utf-8"))
    finally:
        _scrub(buf)


def is_v4(blob):
    return (isinstance(blob, (bytes, bytearray))
            and len(blob) >= 4 and bytes(blob[:4]) == _ANV4_MAGIC)


def _dpapi_protect(data):
    u"""Windows DPAPI：把材料绑到当前登录账户。Linux 返回 None。"""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD),
                        ("pbData", ctypes.POINTER(ctypes.c_char))]

        buf = ctypes.create_string_buffer(data, len(data))
        src = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        dst = DATA_BLOB()
        if not ctypes.windll.crypt32.CryptProtectData(
                ctypes.byref(src), None, None, None, None, 0x1,
                ctypes.byref(dst)):
            return None
        try:
            return ctypes.string_at(dst.pbData, dst.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(dst.pbData)
    except Exception:
        return None


def _dpapi_unprotect(blob):
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD),
                        ("pbData", ctypes.POINTER(ctypes.c_char))]

        buf = ctypes.create_string_buffer(blob, len(blob))
        src = DATA_BLOB(len(blob), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        dst = DATA_BLOB()
        if not ctypes.windll.crypt32.CryptUnprotectData(
                ctypes.byref(src), None, None, None, None, 0x1,
                ctypes.byref(dst)):
            return None
        try:
            return ctypes.string_at(dst.pbData, dst.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(dst.pbData)
    except Exception:
        return None


def _material_from_txt():
    u"""读取 cred.txt 密钥材料。

    v9.24 修复：旧实现首次生成时把 base32 随机串又 base32 了一次写盘，
    下次读回来得到的是外层文本，导致非 DPAPI 环境重启后旧密文全部解不开。
    新格式直接写单层 base32；遇到旧版 80 字符双层文本时还原为原始材料。
    返回 (材料或 None, 是否为需要整理写回的旧格式)。
    """
    try:
        if os.path.isfile(CRED_TXT):
            with open(CRED_TXT, "r", encoding="utf-8", errors="ignore") as f:
                body = f.read().strip()
            if len(body) >= 16 and body != _DP_PLACEHOLDER:
                # 旧版把 48 字符材料（os.urandom(30) 的 base32）再次 base32，
                # 落盘恰好 80 字符；解码后的 48 字节才是当时真正用于加密的材料。
                if len(body) == 80:
                    try:
                        raw = base64.b32decode(body.upper(), casefold=True)
                        if (len(raw) == 48 and
                                all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
                                    for c in raw)):
                            return raw, True
                    except Exception:
                        pass
                return body.encode("utf-8"), False
    except Exception:
        pass
    return None, False


def key_material():
    u"""密钥材料：cred.dp（DPAPI）→ cred.txt → 新建随机。

    绝不写死示例串。旧版用固定 RSA PEM 当材料，等于全世界共用一把钥匙，
    加密再强也白搭。这里首次生成走 os.urandom(30) → base32。
    """
    if _MAT_CACHE["v"] is not None:
        return _MAT_CACHE["v"]
    mat = None
    try:
        if os.path.isfile(CRED_DP):
            with open(CRED_DP, "rb") as f:
                blob = f.read()
            if len(blob) >= 32:
                mat = _dpapi_unprotect(blob)
    except Exception:
        mat = None
    legacy_txt = False
    if not mat:
        mat, legacy_txt = _material_from_txt()
    if not mat:
        mat = base64.b32encode(os.urandom(30))
        try:
            with open(CRED_TXT, "w", encoding="utf-8") as f:
                # mat 本身就是 base32(os.urandom(30))；只写这一层，读回逐字节一致。
                f.write(mat.decode("ascii") + "\n")
            try:
                os.chmod(CRED_TXT, 0o600)
            except Exception:
                pass
        except Exception:
            pass
        log(u"已生成新的本机密钥材料（cred.txt）", "INFO")
    elif legacy_txt and not os.path.isfile(CRED_DP):
        # 旧版双层编码文件：还原出的原始材料已经在上面的 mat 中。
        # 先把 cred.txt 整理为单层，再尝试 DPAPI；即使 DPAPI 不可用，
        # 下一次读取也不会再跑偏。
        try:
            with open(CRED_TXT, "w", encoding="utf-8") as f:
                f.write(mat.decode("ascii") + "\n")
            log(u"已修复旧版 cred.txt 密钥材料的重复编码", "INFO")
        except Exception:
            pass
    if os.name == "nt" and not os.path.isfile(CRED_DP):
        blob = _dpapi_protect(mat)
        if blob:
            try:
                with open(CRED_DP + ".tmp", "wb") as f:
                    f.write(blob)
                os.replace(CRED_DP + ".tmp", CRED_DP)
                try:
                    os.chmod(CRED_DP, 0o600)
                except Exception:
                    pass
                with open(CRED_TXT, "w", encoding="utf-8") as f:
                    f.write(_DP_PLACEHOLDER + "\n")
                log(u"密钥已用 DPAPI 绑定到当前 Windows 账户", "INFO")
            except Exception:
                pass
    _MAT_CACHE["v"] = mat
    return mat


def seal_cred(obj):
    u"""把凭据 dict 封成 base64 单行（塞 ini 用）。失败返回空串。"""
    try:
        return base64.b64encode(seal_v4(obj, key_material())).decode("ascii")
    except Exception as e:
        log(u"凭据加密失败: %s" % e, "ERROR")
        return ""


def open_cred(text):
    u"""解 base64 的 ANV4 密文。失败返回 None，调用方必须当成"没读到密码"。"""
    try:
        return open_v4(base64.b64decode((text or "").strip()), key_material())
    except Exception as e:
        log(u"凭据解密失败: %s" % e, "WARN")
        return None


def _cfg_for_disk(cfg):
    u"""写盘前的视图：密码换成密文，明文那行清空。"""
    import copy
    out = copy.deepcopy(cfg)
    acc = out.setdefault("account", {})
    pw = (acc.get("password") or "").strip()
    if pw:
        enc = seal_cred({"username": acc.get("username", ""), "password": pw})
        if enc:
            acc["password"] = ""
            acc["password_enc"] = enc
    return out


def _cfg_from_disk(cfg):
    u"""读盘后的视图：把密文解回 password，并标记是否需要迁移。"""
    acc = cfg.setdefault("account", {})
    acc.setdefault("password", "")
    acc.setdefault("password_enc", "")
    enc = (acc.get("password_enc") or "").strip()
    if enc:
        obj = open_cred(enc)
        if obj:
            acc["password"] = (obj.get("password") or "")
            if obj.get("username") and not acc.get("username"):
                acc["username"] = obj["username"]
        else:
            log(u"config.ini 里的 password_enc 解不开，"
                u"多半是换了机器或换了 Windows 账户，需要重填密码", "WARN")
    elif (acc.get("password") or "").strip():
        log(u"检测到明文密码，下次保存会自动转成密文", "INFO")
        acc["_migrate"] = "1"
    return cfg


DEFAULT_CFG = {
    "account": {"username": "", "password": ""},
    "detect": {"province": "", "timeout": "5", "limit": "7", "budget": "25",
               "self_domains": "", "portal_host": "", "auto_launch": "1",
               "lang": "auto", "keepalive": "1",
               # v9.20 自助管理页基地址（协议 + IP + 端口）。
               # 留空 = 用 portal_host，再从它推 http://<网关>。
               "self_url": ""},
    "advanced": {"source_ip": "", "gateway": "", "scan": "0",
                 "ssdp": "1", "snmp": "1", "debug": "0",
                 "online_oui": "0", "no_intranet": "0",
                 # v9.20 只读模式：勾上后**一包认证报文都不发**。
                 # 用途很具体 —— 每次覆盖新版本，程序一启动就会按 auto_launch
                 # 重跑一遍认证，等于每次升级都被迫"重新登录"一次。
                 # 打开它，升级后启动只探测、不认证，会话还在就一直在。
                 "no_auth": "0",
                 # v9.21 认证入口地址（快捷跳转用）。和 self_url 分开是有原因的：
                 #   认证：1.1.1.1 —— 裸地址、不带端口
                 #   自助：域名根本身 —— 不在 /webauth.do 下面
                 # 混用的后果用户已经踩过：把 /webauth.do 当自助页填，
                 # 回的是「未知网关，请检查接入设备是否配置正确」。
                 "auth_ip": "",
                 # 只用来记"问过了"，避免每次开自助窗都弹框。
                 # 用户点「以后再说」也会置 1 —— 反复弹框比不问更烦。
                 "auth_ip_asked": "0"},
    # v9.17 主播模式：账号 / IP / 学校域名 / 流量数值全部脱敏。
    # 默认关 —— 开着的时候用户自己排障会看不到任何有效信息。
    "privacy": {"mode": "0"},
    # v9.17 流量计量：采样间隔只接受 1 / 5 / 30 三档（见 AnonymousTraffic）。
    "traffic": {"interval": "1", "show": "1"},
    # v9.25 界面主题：original=原黑护眼（保留旧观感）；event_horizon=液态玻璃·黑洞粒子
    "ui": {"theme": "original"},
    # 深澜 / 石斧引擎的扩展参数（回写到各自 config.ini，缺省留空=引擎自适应）
    "engines": {
        "srun_suffix": "",            # 账号后缀 @cmcc/@unicom/@telecom
        "srun_double_stack": "0",     # 1=IPv6 双栈
        "srun_ac_id": "",             # 子网标识，留空自动提取
        "srun_local_ip": "",          # 多网卡绑定本机 IP
        "srun_otp": "0",              # 1=密码前缀 {OTP}
        "srun_portal": "",            # 认证服务器，留空=自动探测（302 劫持解析）
        "srun_entry_urls": "",        # 自定义入口域名，逗号分隔
        "srun_tls_verify": "1",       # 1=HTTPS 严格校验证书；0=兼容自签证书（有风险）
        "shifu_tls_verify": "1",      # 同上，同步到石斧引擎 config.ini
        "shifu_check_interval": "900",  # 石斧掉线检查间隔（秒）
    },
}


def smart_decode(raw, prefer=None):
    u"""把字节尽可能解成正确的中文。解不出来才用 replace，绝不让整行变 ▯。

    【为什么需要这个】v9.21 之前面板拉引擎用的是
    `Popen(..., universal_newlines=True, encoding="utf-8", errors="replace")`，
    等于**假定子进程一定吐 UTF-8**。这个假定在 Win10 正常，在 Win7 上直接崩：

      · Win7 没有 UTF-8 系统区域设置，子进程 stdout 默认走 cp936(GBK)
      · GBK 字节按 UTF-8 解 → 每个汉字变成 U+FFFD → 日志里一片 ▯▯▯
      · 而且 errors="replace" 是**不可逆**的，拿到手就已经是问号了，
        下游想再试 gbk 也没机会

    所以正确做法是：命令行这边先设 PYTHONIOENCODING=utf-8 让子进程吐 UTF-8，
    同时读取端**读字节、自己判编码**——两头都做，任何一头失效都不至于乱码。
    """
    if isinstance(raw, str):
        return raw
    if not raw:
        return u""
    cands = []
    # 有 BOM 就先信 BOM。gb18030 几乎什么字节都能"解码成功"，
    # 不先看 BOM 的话 UTF-16 的中文会被它抢先接走，解出一串鬼东西。
    if raw[:3] == b"\xef\xbb\xbf":
        cands.append(u"utf-8-sig")
    elif raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        cands.append(u"utf-16")
    if prefer:
        cands.append(prefer)
    cands.extend([u"utf-8", u"gb18030", u"utf-16"])
    for enc in cands:
        try:
            return raw.decode(enc)
        except Exception:
            continue
    # 全都严格解不开：按"汉字多、替换符少"打分挑一个
    best, best_score = None, None
    for enc in (u"utf-8", u"gb18030", u"big5", u"latin-1"):
        try:
            t = raw.decode(enc, "replace")
        except Exception:
            continue
        bad = t.count(u"\ufffd")
        cjk = sum(1 for ch in t if u"\u4e00" <= ch <= u"\u9fff")
        score = cjk * 3 - bad * 5
        if best_score is None or score > best_score:
            best, best_score = t, score
    return best if best is not None else raw.decode(u"utf-8", u"replace")


def readonly(cfg):
    u"""v9.20 只读模式：一包认证报文都不发。

    只认 "1"。配置里写 true / yes / on 一律当**关** ——
    宁可"勾了没生效"被吐槽一次，也不要因为字符串比对的宽松
    让一个本该认证的用户悄悄断网。失败的代价不对称。
    """
    try:
        return ((cfg or {}).get("advanced") or {}).get("no_auth", "0") == "1"
    except Exception:
        return False


def _norm_base(s):
    u"""把用户随手写的地址收成可用的 base。只做字符串处理，不发请求。

    【v9.21 重写】原来只做"补 http://"，实际用起来会踩四个坑，全都来自
    "用户从浏览器地址栏复制粘贴"这一个动作：

      1) 粘贴的是完整页面地址 http://host/self/index.html#/Login
         -> 直接拼 /self/tologin.do 会变成 .../index.html#/Login/self/tologin.do
      2) 粘贴的是认证入口 http://host/webauth.do?wlanacname=...
         -> 那根本不是自助管理，拼什么都是错的，必须认出来并告知
      3) 粘贴的是域名，但学校其实跑在 https 上
         -> 补成 http 就连不上，得让调用方有机会换协议重试
      4) 粘贴时带了端口号以外的杂物（空格、中文引号）

    所以这里只做"切干净"这件事：去掉 query / fragment / 已知的页面尾巴，
    把 /self 之后全部切掉（我们后面统一自己拼 /self/xxx.do），最后补协议。
    协议到底该 http 还是 https，交给 probe_base() 去实测。
    """
    s = (s or u"").strip()
    if not s:
        return u""
    # 引号/全角冒号：从聊天记录或 Excel 单元格里复制过来常带这些。
    # ASCII 引号也要去 —— 用户从表格里复制会带一对双引号，
    # 只去中文引号的话会剩下 "http://x.edu.cn/ 这种，urlsplit 直接判空。
    for a, b in ((u"“", u""), (u"”", u""), (u"‘", u""), (u"’", u""),
                 (u"\"", u""), (u"'", u""),
                 (u"：", u":"), (u"／", u"/")):
        s = s.replace(a, b)
    s = s.strip()
    s = s.split("#")[0].split("?")[0].strip()
    if not s:
        return u""

    if "://" not in s:
        s = "http://" + s
    try:
        p = urllib.parse.urlsplit(s)
    except Exception:
        return u""
    host = (p.netloc or u"").strip()
    if not host:
        return u""
    path = (p.path or u"")

    # 认证入口不是自助管理入口。留着让上层 _looks_like_webauth() 报清楚，
    # 这里只把路径砍掉，得到一个"能拼 /self/"的候选 base。
    low = path.lower()
    for tail in (u"/webauth.do", u"/portal/webauth", u"/self/tologin.do",
                 u"/self/login.do", u"/self/index.html", u"/self/index.htm"):
        i = low.find(tail)
        if i >= 0:
            path = path[:i]
            low = path.lower()
            break
    # 任何 /self 段之后都切掉 —— 自助页永远挂在 /self/ 下，我们自己拼
    i = low.find(u"/self")
    if i >= 0:
        path = path[:i]
    path = path.rstrip("/")
    if path in (u"/",):
        path = u""
    return u"%s://%s%s" % (p.scheme or u"http", host, path)


def probe_base(base, timeout=3.0):
    u"""实测这个 base 到底走 http 还是 https。返回 (可用 base, 说明)。

    【为什么必须实测而不是猜】用户填的是域名，学校这几年陆续上了 https，
    但内网自助页挂 https 又常常是自签证书 —— 两种都会让"猜"翻车。
    做法：先按用户给/默认的协议试一次 /self/tologin.do，
    失败且原地址没写协议时，换另一种协议再试。
    """
    base = _norm_base(base)
    if not base:
        return u"", u"空地址"

    def _try(b):
        try:
            import urllib.request
            # 用 GET 探活即可：能回 2xx/3xx/40x 都算"这个协议通了"，
            # 只有"连不上/TLS 失败"才算协议不对。
            req = urllib.request.Request(b + "/self/tologin.do", method="GET")
            req.add_header("User-Agent", u"Mozilla/5.0")
            with urllib.request.urlopen(req, timeout=timeout,
                                        context=_ssl_ctx(True)) as r:
                return True, u"HTTP %s" % getattr(r, "status", 200)
        except urllib.error.HTTPError as e:
            return True, u"HTTP %d（协议通，路径另说）" % e.code
        except Exception as e:
            return False, u"%s" % (e.__class__.__name__ or e)

    ok, note = _try(base)
    if ok:
        return base, note
    # 换协议再试一次
    if base.startswith("https://"):
        alt = "http://" + base[8:]
    else:
        alt = "https://" + base[7:]
    ok2, note2 = _try(alt)
    if ok2:
        return alt, u"换到 %s 才通（%s）" % (alt.split("://")[0], note2)
    return base, u"两种协议都不通（%s / %s）" % (note, note2)


def _ssl_ctx(strict=False):
    try:
        if strict:
            return ssl.create_default_context()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    except Exception:
        return None


def auth_portal(cfg):
    u"""认证入口（快捷跳转用）。和自助管理页是两个东西，别再混。

    【用户实测结论】校园网里这两个地址经常不是同一个：
      认证：http://1.1.1.1           —— 不携带端口号，裸访问可能报"未知网关"
      自助：http://<域名>            —— 自助管理在域名根下，不在 /webauth.do
    所以配置里拆成两个字段：auth_ip（认证）和 self_url（自助）。
    """
    adv = (cfg or {}).get("advanced") or {}
    det = (cfg or {}).get("detect") or {}
    for v in (adv.get("auth_ip"), det.get("portal_host")):
        v = _norm_base(v or u"")
        if v:
            return v
    try:
        gw = default_gateway()
    except Exception:
        gw = u""
    return _norm_base(gw) if gw else u""


def self_url(cfg):
    u"""自助管理页基地址。三级回退：self_url -> portal_host -> 默认网关。

    为什么最后一级是网关：石斧的自助页通常挂在网关同一台设备上
    （/self/ 是 BOSS 的自带路径），网关 IP 十次里有七八次能直接命中。
    """
    det = (cfg or {}).get("detect") or {}
    for key in ("self_url", "portal_host"):
        v = _norm_base(det.get(key) or u"")
        if v:
            return v
    try:
        gw = default_gateway()
    except Exception:
        gw = u""
    return _norm_base(gw) if gw else u""


def validate_self_base(base, timeout=3.5):
    u"""只做只读探活：GET /self/index.html 返回 200 才认为自助 JSON API 基址可用。"""
    base = _norm_base(base or u"")
    if not base:
        return False
    try:
        req = urllib.request.Request(base + "/self/index.html", headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            raw = r.read(2048)
            return int(getattr(r, "status", 200) or 200) == 200
    except Exception:
        return False


def _self_base_candidates(cfg):
    u"""按“可信程度”收集自助页候选基址，不发送任何账号密码。"""
    cfg = cfg or {}
    det = cfg.get("detect") or {}
    adv = cfg.get("advanced") or {}
    out = []

    def add(u, src):
        n = _norm_base(u or u"")
        if n and all(n != x[0] for x in out):
            out.append((n, src))

    add(det.get("self_url"), u"配置 self_url")
    # 上一次成功会话里记录的 base（会话文件里有 base 字段）
    try:
        sp = os.path.join(BASE_DIR, "self_session.json")
        if os.path.isfile(sp):
            with open(sp, "r", encoding="utf-8") as f:
                js = json.load(f)
            add(js.get("base"), u"上次自助会话")
    except Exception:
        pass
    # 石斧引擎最近实际打开过的认证页/新发现记录（真实发包地址）
    for rel in ("engines/shifu/portal_last.json", "portal_last.json"):
        try:
            pp = os.path.join(BASE_DIR, rel.replace("/", os.sep))
            if os.path.isfile(pp):
                with open(pp, "r", encoding="utf-8") as f:
                    js = json.load(f)
                add(js.get("base"), u"引擎最近认证门户")
        except Exception:
            pass
    try:
        lp = os.path.join(BASE_DIR, "engines", "shifu", "auth.log")
        if os.path.isfile(lp):
            with open(lp, "rb") as f:
                try:
                    f.seek(0, 2); sz = f.tell(); f.seek(max(0, sz - 240000))
                except Exception:
                    pass
                text = f.read().decode("utf-8", "replace")
            urls = re.findall(r"(?:认证页址|捕获到认证跳转|捕获到认证跳转:)[:：]?\s*(https?://[^\s\"'<>]+)", text)
            for u in reversed(urls[-8:]):
                try:
                    p = urllib.parse.urlsplit(u)
                    add(p.scheme + "://" + p.netloc, u"石斧认证日志")
                except Exception:
                    pass
    except Exception:
        pass
    ph = (det.get("portal_host") or u"").strip()
    if ph:
        for pref in (u"", u"https://", u"http://"):
            add((pref + ph) if not ph.startswith(("http://", "https://")) else ph, u"配置 portal_host")
            if ph.startswith(("http://", "https://")):
                break
    ai = (adv.get("auth_ip") or u"").strip()
    if ai and ai not in ("1.1.1.1", "0.0.0.0"):
        if ai.startswith(("http://", "https://")):
            add(ai, u"配置 auth_ip")
        else:
            add(u"https://" + ai, u"配置 auth_ip")
            add(u"http://" + ai, u"配置 auth_ip")
    try:
        gw = default_gateway()
        if gw:
            add(u"http://" + gw, u"默认网关")
    except Exception:
        pass
    return out


def discover_self_url(cfg=None, timeout=3.5, probe=True):
    u"""自动找“真正可用的自助管理基址”。

    v9.27：旧版 self_url 为空/填错时直接退回默认网关，而实际学校门户可能在
    auth.xxx.edu.cn。现在优先取上次会话、石斧最近真实认证门户、认证日志的 host，
    逐个只读探活 /self/index.html，找到即返回；第一个可用结果由调用方写回配置。
    """
    cands = _self_base_candidates(cfg)
    if not probe:
        return cands[0][0] if cands else u""
    for base, src in cands:
        if validate_self_base(base, timeout=timeout):
            return base
    return u""


def self_url_hint(cfg=None):
    u"""无网络请求的即时显示地址：优先上次会话/真实门户记录，而不是可能过期的旧配置。"""
    cands = _self_base_candidates(cfg)
    for base, src in cands:
        if src != u"配置 self_url":
            return base
    return cands[0][0] if cands else u""


def load_cfg():
    cfg = json.loads(json.dumps(DEFAULT_CFG))
    if not os.path.exists(CONFIG_FILE):
        save_cfg(cfg)
        return cfg
    section = None
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8-sig") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith(("#", ";", "//")):
                    continue
                if line.startswith("[") and line.endswith("]"):
                    section = line[1:-1].strip().lower()
                    cfg.setdefault(section, {})
                    continue
                if "=" in line and section:
                    k, v = line.split("=", 1)
                    cfg[section][k.strip().lower()] = v.strip()
    except Exception as e:
        log(u"配置读取失败: %s" % e, "WARN")
    # v9.17：隐私模式跟着配置走，但只在"读配置"这一处生效 ——
    # 面板勾选后走 set_privacy() 立刻生效，不必等重启。
    try:
        set_privacy(str((cfg.get("privacy") or {}).get("mode", "0")).strip() == "1")
    except Exception:
        pass
    cfg = _cfg_from_disk(cfg)
    # 账号和密码登记进隐私过滤器：它们出现在哪一行日志里都能被拦住，
    # 不依赖每个调用点都记得先 mask_text。
    try:
        _acc = cfg.get("account") or {}
        privacy_register(_acc.get("username"), _acc.get("password"))
    except Exception:
        pass
    return cfg


def save_cfg(cfg):
    u"""就地更新 config.ini：只改认识的键，注释和别人加的行一律保留。

    v8.x 的写法是整份重写，结果把注释、online_oui、budget 这些全冲掉了
    （真踩过：面板点一下"保存"，配置文件就变回默认模板）。这里改成逐行改。
    """
    try:
        _acc = cfg.get("account") or {}
        privacy_register(_acc.get("username"), _acc.get("password"))
    except Exception:
        pass
    cfg = _cfg_for_disk(cfg)          # v9.16：明文密码不落盘
    if not os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "w", encoding="utf-8", newline="\r\n") as f:
                f.write(u"; 匿名者 · 上网助手 配置文件\n"
                        u"\n[account]\nusername=\npassword=\npassword_enc=\n"
                        u"\n[detect]\nprovince=\ntimeout=5\nlimit=7\nbudget=25\n"
                        u"auto_launch=1\n"
                        u"; 界面语言：auto=跟随系统（Windows 读系统 UI 语言）\n"
                        u"lang=auto\n"
                        u"; 1=掉线自动重连 + 定时心跳（防空闲超时被踢）\n"
                        u"keepalive=1\n"
                        u"\n[advanced]\ngateway=\nscan=0\nssdp=1\nsnmp=1\n"
                        u"online_oui=0\n"
                        u"\n[engines]\nsrun_suffix=\nsrun_double_stack=0\n"
                        u"srun_ac_id=\nsrun_local_ip=\nsrun_otp=0\n"
                        u"shifu_check_interval=900\n")
        except Exception:
            return False

    try:
        with open(CONFIG_FILE, "r", encoding="utf-8-sig", errors="replace") as f:
            lines = f.read().splitlines()
    except Exception:
        return False

    section = None
    seen = set()
    for i, raw in enumerate(lines):
        t = raw.strip()
        if t.startswith("[") and t.endswith("]"):
            section = t[1:-1].strip().lower()
            continue
        if not t or t.startswith(("#", ";")) or "=" not in t:
            continue
        if section not in cfg:
            continue
        key = t.split("=", 1)[0].strip()
        # 配置里的键统一是小写，ini 里却有写成 Username 的。
        # 不转小写就会永远匹配不上，然后"补缺"那段再插一条同义键，
        # 每保存一次多一条，配置文件越滚越乱。
        lk = key.lower()
        if lk in cfg[section]:
            lines[i] = u"%s=%s" % (key, cfg[section][lk])
            seen.add((section, lk))

    for sec, kv in cfg.items():
        for key, val in kv.items():
            if (sec, key) in seen:
                continue
            # 补缺的键：塞到对应 section 的最后一行之后
            idx = None
            for i, raw in enumerate(lines):
                t = raw.strip()
                if t.lower() == u"[%s]" % sec:
                    idx = i
                    break
            if idx is None:
                lines += [u"", u"[%s]" % sec]
                idx = len(lines) - 1
            j = idx + 1
            while j < len(lines) and not lines[j].strip().startswith("["):
                j += 1
            lines.insert(j, u"%s=%s" % (key, val))

    try:
        with open(CONFIG_FILE, "w", encoding="utf-8", newline="\r\n") as f:
            f.write(u"\n".join(lines) + u"\n")
        return True
    except Exception:
        return False


ENGINE_DEPS = [
    ("requests", u"石斧引擎联网（必须）"),
    ("psutil", u"实时上下行 / 今日流量统计"),
    ("pystray", u"托盘骷髅图标"),
    ("PIL", u"生成/校验 skull.ico（缺了就用内嵌图标，不画备用图）"),
    ("cryptography", u"账号加密（缺了降级为弱加密）"),
]


def dep_status():
    out = {}
    for mod, _desc in ENGINE_DEPS:
        try:
            __import__(mod)
            out[mod] = True
        except Exception:
            out[mod] = False
    return out


def missing_deps():
    st = dep_status()
    return [m for m, _ in ENGINE_DEPS if not st[m]]


def install_deps():
    u"""在可见控制台里装依赖，用户能看见进度。"""
    pkgs = ["requests", "pystray", "pillow", "cryptography", "psutil"]
    cmd = [sys.executable, "-m", "pip", "install"] + pkgs
    kw = {}
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
    try:
        subprocess.Popen(cmd, **kw)
        return True, u"已在控制台里开始安装，装完重开本程序"
    except Exception as e:
        return False, u"%s" % e


def engine_exe(kind):
    e = ENGINES.get(kind)
    if not e:
        return ""
    return os.path.join(e["dir"], os.path.splitext(e["file"])[0] + ".exe")


def engine_cmd(kind, args=()):
    u"""给引擎拼一条能真正跑起来的命令行，返回 (cmd 或 None, 工作目录)。

    坑在哪：本程序一旦被 启动.cmd /build 打成 exe，sys.executable 就是
    "匿名者融合助手.exe" 本身。再拿它去跑 ShifuAuth.py，等于把主程序
    重开一遍并丢掉所有参数 —— 表现就是"点了没反应/弹出第二个窗口"。
    所以 frozen 时必须走引擎自己的 exe。
    """
    e = ENGINES.get(kind)
    if not e:
        return None, ""
    exe = engine_exe(kind)
    frozen = bool(getattr(sys, "frozen", False))
    script = os.path.join(e["dir"], e["file"])
    args = list(args or ())
    if not frozen and os.path.exists(script):
        return [sys.executable, script] + args, e["dir"]
    if os.path.exists(exe):
        return [exe] + args, e["dir"]
    if not frozen and os.path.exists(script):
        return [sys.executable, script] + args, e["dir"]
    return None, e["dir"]


def shifu_admin(args, timeout=10):
    u"""问石斧引擎要"当前账号 / 弹窗延迟"，或让它改这两样。

    为什么不直接在这里读 accounts.dat：那是加密文件，密钥在引擎目录里，
    两套解密逻辑各写一遍迟早对不上（一边能开、一边报"解不开"）。
    所以统一让引擎自己回答，本程序只解析它吐的那一行 JSON。

    返回 dict；失败时返回 {"ok": False, "error": ...}，绝不抛异常给 UI 线程。
    """
    cmd, work = engine_cmd("shifu", list(args or ()))
    if not cmd:
        return {"ok": False, "error": u"找不到石斧引擎"}
    try:
        kw = {"cwd": work, "stdout": subprocess.PIPE,
              "stderr": subprocess.PIPE, "timeout": timeout}
        if os.name == "nt":
            kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW，别弹黑框
        out = subprocess.run(cmd, **kw)
        text = (out.stdout or b"").decode("utf-8", "replace")
    except Exception as ex:
        return {"ok": False, "error": u"%s" % ex}
    # 只认最后一行 JSON：万一引擎升级了、往 stdout 多说了一句，也不至于全废
    for line in reversed([l.strip() for l in text.splitlines() if l.strip()]):
        if line.startswith("{"):
            try:
                return json.loads(line)
            except Exception:
                continue
    return {"ok": False, "error": u"引擎没有返回可解析的结果"}


def _last_json_line(text):
    u"""从一串输出里挑出最后一行 JSON。引擎万一多打一句人话，也不至于全废。"""
    for line in reversed([l.strip() for l in (text or "").splitlines() if l.strip()]):
        if line.startswith("{"):
            try:
                return json.loads(line)
            except Exception:
                continue
    return None


def shifu_upsert_account(user, password, timeout=12):
    u"""把账号存进石斧的加密账号库，并顺手设为当前账号。

    密码走 stdin，不走命令行参数：Windows 上任何进程都能用
    wmic process get commandline 看到别人的完整命令行，
    密码写进参数等于贴在公告板上。
    """
    cmd, work = engine_cmd("shifu", ["--upsert-account"])
    if not cmd:
        return {"ok": False, "error": u"找不到石斧引擎"}
    payload = json.dumps({"user": user, "password": password},
                         ensure_ascii=False).encode("utf-8")
    try:
        kw = {"cwd": work, "input": payload, "stdout": subprocess.PIPE,
              "stderr": subprocess.PIPE, "timeout": timeout}
        if os.name == "nt":
            kw["creationflags"] = 0x08000000
        out = subprocess.run(cmd, **kw)
        text = (out.stdout or b"").decode("utf-8", "replace")
    except Exception as ex:
        return {"ok": False, "error": u"%s" % ex}
    rep = _last_json_line(text)
    return rep or {"ok": False, "error": u"引擎没有返回可解析的结果"}


def shifu_set_account_policy(policy, timeout=12):
    u"""v9.26：把多账号选择策略经 stdin JSON 写给石斧引擎（不含密码）。"""
    cmd, work = engine_cmd("shifu", ["--set-account-policy"])
    if not cmd:
        return {"ok": False, "error": u"找不到石斧引擎"}
    payload = json.dumps(policy or {}, ensure_ascii=False).encode("utf-8")
    try:
        kw = {"cwd": work, "input": payload, "stdout": subprocess.PIPE,
              "stderr": subprocess.PIPE, "timeout": timeout}
        if os.name == "nt":
            kw["creationflags"] = 0x08000000
        out = subprocess.run(cmd, **kw)
        text = (out.stdout or b"").decode("utf-8", "replace")
    except Exception as ex:
        return {"ok": False, "error": u"%s" % ex}
    rep = _last_json_line(text)
    return rep or {"ok": False, "error": u"引擎没有返回可解析的结果"}


def engine_ready(kind):
    e = ENGINES.get(kind)
    if not e:
        return False
    return (os.path.exists(os.path.join(e["dir"], e["file"]))
            or os.path.exists(engine_exe(kind)))


# 融合层 cfg["engines"] 键 -> 引擎 config.ini 里的 (section, 引擎键名)
_ENGINE_KEY_MAP = {
    "srun": {
        "srun_suffix": ("srun", "suffix"),
        "srun_double_stack": ("srun", "double_stack"),
        "srun_ac_id": ("srun", "ac_id"),
        "srun_local_ip": ("srun", "local_ip"),
        "srun_otp": ("srun", "otp"),
        "srun_portal": ("srun", "portal"),
        "srun_entry_urls": ("srun", "entry_urls"),
        "srun_tls_verify": ("srun", "tls_verify"),
    },
    "shifu": {
        "shifu_check_interval": ("setting", "check_interval"),
        "shifu_tls_verify": ("setting", "tls_verify"),
    },
}


def _ini_set(lines, section, key, value):
    u"""在 ini 行列表里改一个键，注释/其他行保留；找不到就追加到段末。"""
    sec, seen = None, False
    for i, raw in enumerate(lines):
        t = raw.strip()
        if t.startswith("[") and t.endswith("]"):
            sec = t[1:-1].strip().lower()
            continue
        if sec == section and "=" in t and not t.startswith(("#", ";")):
            if t.split("=", 1)[0].strip().lower() == key.lower():
                lines[i] = u"%s=%s" % (key, value)
                seen = True
    if not seen:
        idx = None
        for i, raw in enumerate(lines):
            t = raw.strip()
            if t.lower() == u"[%s]" % section:
                idx = i
                break
        if idx is None:
            lines += [u"", u"[%s]" % section]
            idx = len(lines) - 1
        j = idx + 1
        while j < len(lines) and not lines[j].strip().startswith("["):
            j += 1
        lines.insert(j, u"%s=%s" % (key, value))


def sync_account(kind, cfg):
    u"""把融合层账号与扩展参数同步给指定引擎。

    v9.24：
      * 深澜仍只把 ANV4 密文写进 password_enc，明文 password 清空；
      * 石斧不再把明文密码写进 engines/shifu/config.ini。密码经 stdin 交给
        石斧自己的 --upsert-account 写入加密账号库 accounts.dat；config.ini
        只保留非敏感用户名，旧的 password= 行会被清空。
    写入失败的敏感数据不会落盘。
    """
    e = ENGINES.get(kind)
    if not e or not engine_ready(kind):
        return False, u"引擎文件缺失"
    user = cfg["account"].get("username", "")
    pwd = cfg["account"].get("password", "")
    if not user or not pwd:
        return False, u"融合层还没填账号"
    path = os.path.join(e["dir"], e["config"])
    lines = []
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
            lines = [raw.rstrip("\r\n") for raw in f]
    if kind == "srun":
        # v9.16：深澜不再收明文密码。落盘的是 ANV4 密文，
        # 老 SrunAuth.py 认不出 password_enc，但主路径已经走内嵌，
        # 这条只保证"就算有人手滑走了老入口，文件里也没有明文"。
        enc = seal_cred({"username": user, "password": pwd})
        if not enc:
            return False, u"凭据加密失败"
        _ini_set(lines, "account", "username", user)
        _ini_set(lines, "account", "password", "")
        _ini_set(lines, "account", "password_enc", enc)
    else:
        # 石斧的 AccountsStore 有自己的密钥材料；必须由引擎进程自己用
        # ANV4 写 accounts.dat，融合层不能也不会去伪造那份密文。
        rep = shifu_upsert_account(user, pwd)
        if not rep.get("ok"):
            msg = rep.get("error") or u"未知错误"
            log(u"石斧加密账号库写入失败：%s" % msg, "WARN")
            return False, u"石斧加密账号库写入失败：%s" % msg
        _ini_set(lines, "account", "username", user)
        _ini_set(lines, "account", "password", "")
        _ini_set(lines, "account", "password_enc", "")
    eng = cfg.get("engines", {})
    for ckey, (section, ekey) in _ENGINE_KEY_MAP.get(kind, {}).items():
        val = eng.get(ckey, "")
        if val != "":
            _ini_set(lines, section, ekey, val)
    with open(path, "w", encoding="utf-8", newline="\r\n") as f:
        f.write(u"\n".join(lines) + u"\n")
    log(u"账号已同步到 %s（%s）" % (e["name"], mask_text(user)))
    return True, e["name"]


def launch_engine(kind, cfg, sync=True):
    e = ENGINES.get(kind)
    if not e or not engine_ready(kind):
        return False, u"引擎不存在：%s" % kind
    if kind == "shifu":
        miss = missing_deps()
        if "requests" in miss:
            return False, u"石斧引擎缺 requests，先跑 启动.cmd（缺：%s）" % u", ".join(miss)
    if sync:
        ok_sync, msg_sync = sync_account(kind, cfg)
        if not ok_sync:
            return False, msg_sync
    import subprocess
    kw = {"cwd": e["dir"]}
    exe = engine_exe(kind)
    frozen = bool(getattr(sys, "frozen", False))
    # 打包后优先拉起引擎自己的 exe，没打包就交给当前解释器
    if frozen and os.path.exists(exe):
        cmd = [exe]
    elif frozen:
        return False, u"引擎 exe 缺失（%s）。请先用 启动.cmd /build 生成，或用 python 运行本程序" % exe
    else:
        script = os.path.join(e["dir"], e["file"])
        if not os.path.exists(script):
            return False, u"引擎脚本缺失：%s" % script
        cmd = [sys.executable, script]
        if os.name == "nt":
            kw["creationflags"] = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
    try:
        subprocess.Popen(cmd, **kw)
        log(u"已拉起 %s" % e["name"])
        return True, e["name"]
    except Exception as ex:
        return False, u"启动失败：%s" % ex


def autostart_enabled():
    u"""开机自启当前是开着的吗？读 HKCU Run 项实际值，不猜配置。"""
    if os.name != "nt":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Run",
                            0, winreg.KEY_READ) as k:
            v, _ = winreg.QueryValueEx(k, "AnonymousPortal")
        return bool(v)
    except Exception:
        return False


def set_autostart(enable=True, silent=True):
    u"""开关开机自启（写 HKCU 的 Run 项），返回 (ok, 说明)。

    为什么不放在 .cmd 里拼 reg add：Run 项的值里必须带引号，
    batch 的反斜杠不能转义引号，拼十次有九次会把路径拆开，
    最后变成一个永远启动失败的自启项。交给 Python 一次写对。
    """
    if os.name != "nt":
        return False, u"只有 Windows 支持开机自启"
    try:
        import winreg
    except Exception as e:
        return False, u"读不到注册表（%s）" % e
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    name = "AnonymousPortal"

    if not enable:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0,
                                winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, name)
        except FileNotFoundError:
            pass
        except Exception as e:
            return False, u"关闭失败：%s" % e
        return True, u"已关闭开机自启"

    if getattr(sys, "frozen", False):
        cmd = u'"%s"' % os.path.abspath(sys.executable)
    else:
        exe = os.path.abspath(sys.executable)
        cand = os.path.join(os.path.dirname(exe), "pythonw.exe")
        interp = cand if os.path.exists(cand) else exe
        script = os.path.join(BASE_DIR, "AnonymousPanel.py")
        if not os.path.exists(script):
            return False, u"找不到 AnonymousPanel.py"
        cmd = u'"%s" "%s"' % (interp, script)
    if silent:
        cmd += u" --silent-start"
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, cmd)
    except Exception as e:
        return False, u"写入失败：%s" % e
    return True, cmd


def find_engine_pids(kind):
    u"""按脚本名把这些引擎的 python 进程 PID 找出来（只找不杀）。

    独立出来是为了「优雅退出」：先请求引擎自己退，退不掉再杀。
    要判断"到底还有没有活在跑的引擎"，就必须能只查不杀。
    """
    e = ENGINES.get(kind)
    if not e:
        return []
    script = e["file"].lower()
    pids = []
    if os.name == "nt":
        # 【修】Win11 24H2 起 wmic 已被系统移除，只剩个空壳，
        # 一调就 "WMIC is not recognized" —— 兜底清理直接失效，
        # 用户点"停止引擎"等于没点。现在 wmic 拿不到就换 PowerShell。
        out = ""
        try:
            out = subprocess.check_output(
                ["wmic", "process", "where", "name like '%python%'",
                 "get", "ProcessId,CommandLine", "/format:list"],
                stderr=subprocess.DEVNULL).decode("gbk", "replace")
        except Exception:
            out = ""
        if "ProcessId=" not in out:
            try:
                ps = (u"Get-CimInstance Win32_Process -Filter \"Name like '%python%'\" "
                      u"| ForEach-Object { 'ProcessId=' + $_.ProcessId; "
                      u"'CommandLine=' + $_.CommandLine }")
                out = subprocess.check_output(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                    stderr=subprocess.DEVNULL,
                    creationflags=0x08000000).decode("gbk", "replace")
            except Exception:
                out = out or ""
        cur, cmdline = "", ""
        for line in out.splitlines():
            line = line.strip()
            if line.lower().startswith("commandline="):
                cmdline = line.split("=", 1)[1]
            elif line.lower().startswith("processid="):
                pid = line.split("=", 1)[1].strip()
                if script in cmdline.lower() and pid.isdigit() and int(pid) != os.getpid():
                    pids.append(pid)
    else:
        try:
            out = subprocess.check_output(["ps", "-eo", "pid=,args="],
                                          stderr=subprocess.DEVNULL).decode("utf-8", "replace")
        except Exception:
            out = ""
        for line in out.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            pid, args = parts
            if script in args.lower() and pid.isdigit() and int(pid) != os.getpid():
                pids.append(pid)
    return pids


def engine_pids_alive(kind):
    u"""当前真的还活着的引擎进程（过滤掉僵尸）。"""
    out = []
    for pid in find_engine_pids(kind):
        try:
            n = int(pid)
        except Exception:
            continue
        if _pid_alive(n):
            out.append(n)
    return out


def kill_engine_processes(kind):
    u"""按脚本名把指定引擎的 python 进程找出来杀掉。

    为什么需要它：石斧 `--autostart` 会先 detach 再让父进程退出，
    融合层 Popen 拿到的那个句柄早就结束了，`terminate()` 打空。
    这里按命令行里的脚本文件名兜底，保证「停止引擎」真的停得掉。
    """
    killed = []
    for pid in find_engine_pids(kind):
        try:
            n = int(pid)
        except Exception:
            continue
        if os.name == "nt":
            try:
                subprocess.run(["taskkill", "/f", "/pid", str(n)],
                               stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL,
                               creationflags=0x08000000)
                killed.append(str(n))
            except Exception:
                pass
        else:
            try:
                os.kill(n, 15)
                killed.append(str(n))
            except Exception:
                pass
    return killed


# ---------------- 优雅退出：quit.flag 协议 ----------------
# 为什么不用 terminate / taskkill：
#   石斧的认证状态、深澜的会话 cookie 都是在内存里的，硬杀会留下
#   "上次会话没注销"的脏状态，下次连上要等服务器超时。
#   所以先落一个 quit.flag，引擎主循环每轮看一眼，看到就自己收尾退出。
#   6 秒还不走，再升级为 terminate，最后才 taskkill。

def engine_quit_flag(kind):
    e = ENGINES.get(kind) or {}
    return os.path.join(e.get("dir") or BASE_DIR, "quit.flag")


def request_engine_quit(kind, reason=u"用户在面板点了停止"):
    u"""落 quit.flag。返回 flag 路径。"""
    fp = engine_quit_flag(kind)
    try:
        with open(fp, "w", encoding="utf-8") as f:
            f.write(u"%s\n%s\npid=%d\n"
                    % (time.strftime("%Y-%m-%d %H:%M:%S"), reason, os.getpid()))
        boot(u"已写入优雅退出标记 %s（%s）" % (fp, reason))
        return fp
    except Exception as e:
        boot(u"写 quit.flag 失败：%s" % e)
        return None


def clear_engine_quit(kind):
    for fp in (engine_quit_flag(kind),):
        try:
            if os.path.exists(fp):
                os.remove(fp)
        except Exception:
            pass


def should_quit(kind=None, cwd=None):
    u"""引擎侧调用：我是不是该退出了？

    kind 给了就查该引擎目录下的 quit.flag；只给 cwd 就查 cwd 下的。
    """
    if kind:
        fp = engine_quit_flag(kind)
    else:
        fp = os.path.join(cwd or os.getcwd(), "quit.flag")
    return os.path.exists(fp)


def launch_engine_panel(kind, cfg, sync=True):
    u"""打开引擎自带的完整面板（多账号 / 导出 CSV / 设置 / 实时统计）。

    石斧走 --panel；深澜不带 --headless 即进 ControlPanel。
    返回 (ok, msg, Popen句柄或 None)。
    """
    e = ENGINES.get(kind)
    if not e or not engine_ready(kind):
        return False, u"引擎不存在：%s" % kind, None
    if sync:
        ok_sync, msg_sync = sync_account(kind, cfg)
        if not ok_sync:
            return False, msg_sync, None
    if kind == "shifu":
        # --show-panel：石斧默认"有托盘就把面板藏起来"，
        # 不加这个开关，点「引擎完整面板」只会在托盘多一个图标、看不到窗口。
        cmd, work = engine_cmd(kind, ["--panel", "--show-panel"])
    else:
        cmd, work = engine_cmd(kind)
    if not cmd:
        return False, u"找不到可执行的引擎：%s" % kind, None
    kw = {"cwd": work or e["dir"]}
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
    try:
        pr = subprocess.Popen(cmd, **kw)
        log(u"已打开 %s 面板" % e["name"])
        return True, e["name"], pr
    except Exception as ex:
        return False, u"启动失败：%s" % ex, None


# ---------------------------------------------------------------------------
# 自检：本地假门户，验证识别逻辑真的能分辨
# ---------------------------------------------------------------------------

def _fake_servers():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class SrunH(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location", "/srun_portal_pc?ac_id=7&theme=demo")
                self.end_headers()
                return
            if self.path.startswith("/srun_portal_pc"):
                body = (u"<html><head><title>校园网认证</title>"
                        u"<script src='/site/srun_portal.js'></script></head>"
                        u"<body>var ac_id=7; var info='{SRBX1}xxxx'; srun_portal</body></html>")
                self._ok(body)
                return
            if self.path.startswith("/cgi-bin/get_challenge"):
                self._ok(u'json({"challenge":"a1b2c3d4","client_ip":"10.0.0.9","res":"ok"})',
                         ctype="application/javascript")
                return
            self._ok(u"not found", 404)

        def _ok(self, body, code=200, ctype="text/html; charset=utf-8"):
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class ShifuH(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location",
                                 "/webauth.do?wlanacip=10.1.1.1&wlanacname=demo&wlanuserip=10.2.2.2"
                                 "&mac=aa:bb:cc:dd:ee:ff&vlan=100&pageid=201"
                                 "&url=http://www.msftconnecttest.com/redirect")
                self.end_headers()
                return
            if self.path.startswith("/webauth.do"):
                body = (u"<html><head><title>上网认证</title>"
                        u"<script src='pcauth.js'></script></head><body>"
                        u"<form action='webauth.do' method='post'>"
                        u"<input type='hidden' name='wlanacip' value='10.1.1.1'>"
                        u"<input type='hidden' name='wlanuserip' value='10.2.2.2'>"
                        u"<input type='hidden' name='pageid' value='201'>"
                        u"<input name='username'></form>LOGINSUCC</body></html>")
                self._ok(body)
                return
            self._ok(u"blocked", 403)

        def _ok(self, body, code=200):
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class RuijieH(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location",
                                 "/eportal/portal/login?callback=dr1003&wlanuserip=10.3.3.3")
                self.end_headers()
                return
            self._ok(u"<html>dr1003 eportal</html>")

        def _ok(self, body):
            raw = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(raw)

    class HijackH(BaseHTTPRequestHandler):
        """网关原地劫持：任何路径都直接 200 吐认证页，不给 302。"""
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = (u"<html><head><title>请先登录</title></head><body>"
                    u"<form action='http://127.0.0.1:1/srun_portal_pc?ac_id=9' method='post'>"
                    u"<script>var info='{SRBX1}zzz'; var ac_id=9;</script>"
                    u"<input name='username'></form></body></html>")
            raw = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class SelfH(BaseHTTPRequestHandler):
        u"""v9.11 判据的靶子：ZX BOSS 自助门户（真实页面结构）。

        /self/index.html -> 200 + 用户自助管理；带 If-None-Match 时回 304。
        """
        PAGE = (u"<!DOCTYPE html>\n<html>\n    <head>\n        <meta charset=utf-8>\n"
                u"        <title>用户自助管理</title>\n"
                u"        <link href=./static/css/app.a5667913224624db70b1f1823d0a8c7e.css"
                u" rel=stylesheet>\n    </head>\n    <body>\n        <div id=app></div>\n"
                u"        <script type=text/javascript src=./static/js/manifest.3ad1d5771e9b13dbdad2.js>"
                u"</script>\n"
                u"        <script type=text/javascript src=./static/js/app.dcbe1ed2bd083abcb2a8.js>"
                u"</script>\n    </body>\n</html>")

        def log_message(self, *a):
            pass

        def do_GET(self):
            if not self.path.startswith("/self/index.html"):
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.headers.get("If-None-Match"):
                self.send_response(304)
                self.send_header("ETag", '"668cb6f2-20c"')
                self.end_headers()
                return
            raw = self.PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Set-Cookie", "JSESSIONID-BOSS-2=%s; Path=/" % ("A" * 32))
            self.end_headers()
            self.wfile.write(raw)

    class OkH(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            raw = b"Microsoft Connect Test"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(raw)

    servers = {}
    for name, handler in (("srun", SrunH), ("shifu", ShifuH),
                          ("ruijie", RuijieH), ("selfp", SelfH),
                          ("hijack", HijackH), ("ok", OkH)):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        srv.daemon_threads = True   # 自检收尾别被 handler 线程拖住
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers[name] = ("http://127.0.0.1:%d" % srv.server_port, srv)
    return servers


def _fake_brand_services():
    u"""假 SSDP 应答 + 假 SNMP agent + 假设备描述 XML，用来验品牌层。"""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    xml = (u'<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
           u'<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>'
           u'<friendlyName>TP-LINK Archer C7</friendlyName>'
           u'<manufacturer>TP-LINK Technologies Co.,Ltd.</manufacturer>'
           u'<modelName>Archer C7</modelName></device></root>')

    class XH(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            raw = xml.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/xml; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    xs = ThreadingHTTPServer(("127.0.0.1", 0), XH)
    xs.daemon_threads = True
    threading.Thread(target=xs.serve_forever, daemon=True).start()
    loc = "http://127.0.0.1:%d/desc.xml" % xs.server_port

    stop = {"v": False}

    # 假 SSDP 应答器
    ss = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ss.bind(("127.0.0.1", 0))
    ss.settimeout(0.4)

    def ssdp_loop():
        while not stop["v"]:
            try:
                _data, addr = ss.recvfrom(2048)
            except socket.timeout:
                continue
            except Exception:
                break
            resp = ("HTTP/1.1 200 OK\r\n"
                    "CACHE-CONTROL: max-age=60\r\n"
                    "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
                    "USN: uuid:test::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
                    "SERVER: Linux/3.14 UPnP/1.0 TP-LINK/1.0\r\n"
                    "LOCATION: %s\r\n\r\n" % loc)
            try:
                ss.sendto(resp.encode(), addr)
            except Exception:
                pass

    threading.Thread(target=ssdp_loop, daemon=True).start()

    # 假 SNMP agent
    sn = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sn.bind(("127.0.0.1", 0))
    sn.settimeout(0.4)

    def snmp_loop():
        while not stop["v"]:
            try:
                _data, addr = sn.recvfrom(2048)
            except socket.timeout:
                continue
            except Exception:
                break
            resp = _tlv(0x30, _ber_int(1) + _tlv(0x04, b"public") +
                        _tlv(0xA2, _ber_int(0x5A5A) + _ber_int(0) + _ber_int(0) +
                             _tlv(0x30, _tlv(0x30, _ber_oid(SNMP_SYS_DESCR) +
                                             _tlv(0x04, u"H3C Comware Software, Version 7.1.064".encode())))))
            try:
                sn.sendto(resp, addr)
            except Exception:
                pass

    threading.Thread(target=snmp_loop, daemon=True).start()
    return {"http_port": xs.server_port, "http": xs,
            "ssdp": ("127.0.0.1", ss.getsockname()[1]),
            "snmp_port": sn.getsockname()[1],
            "stop": stop, "socks": (ss, sn)}


def selftest():
    print(BANNER)
    print(u"[自检] 起 5 个假门户 + 假 SSDP/SNMP agent，验证识别与品牌层\n")
    servers = _fake_servers()
    fails = []
    try:
        cases = [
            ("srun", u"深澜"),
            ("shifu", u"石斧"),
            ("ruijie", u"锐捷"),
        ]
        for key, name in cases:
            base = servers[key][0]
            r = detect(sources=[{"url": base + "/redirect", "tag": u"selftest"}],
                       timeout=3.0, self_domains=[])
            ok = (r["system"] == key)
            print(u"  [%s] 假 %s 门户 -> 识别为 %s (%.0f%%) %s"
                  % (u"PASS" if ok else u"FAIL", name, r["label"],
                     r["confidence"] * 100, r["reason"]))
            if not ok:
                fails.append(key)

        # 【v9.11 核心回归】只剩"认证服务器域名"这一条线索时能不能定案。
        #   探测源全放通（相当于已登录），跳转链上没有门户，认证接口也不在网关上；
        #   唯一的信息是 自建域名 里配了 auth.xxx.edu.cn。
        #   打 /self/index.html 命中「用户自助管理」就必须判成石斧。
        base = servers["selfp"][0]
        r = detect(sources=[{"url": servers["ok"][0] + "/generate_204", "tag": u"已登录"}],
                   timeout=2.0, self_domains=[base])
        ok = (r["system"] == "shifu")
        print(u"  [%s] 仅凭自建域名 /self/index.html -> %s (%.0f%%) %s"
              % (u"PASS" if ok else u"FAIL", r["label"],
                 r["confidence"] * 100, r["reason"]))
        if not ok:
            fails.append("self_portal")

        # 同一判据的 304 分支：带条件头只回 304，文件在但没正文，也要算数（低权重）
        try:
            import http.client as _hc
            _p = urllib.parse.urlparse(base)
            _c = _hc.HTTPConnection(_p.hostname, _p.port, timeout=2.0)
            _c.request("GET", "/self/index.html", headers={"If-None-Match": '"x"'})
            _r = _c.getresponse()
            _st = _r.status
            _r.read(100)
            _c.close()
        except Exception:
            _st = -1
        ok = (_st == 304)
        print(u"  [%s] 条件请求 -> HTTP %d（304 时判据按「页面存在」计 4 分）"
              % (u"PASS" if ok else u"FAIL", _st))
        if not ok:
            fails.append("self_304")

        # 原地劫持（无 302，直接 200 吐认证页）
        base = servers["hijack"][0]
        r = detect(sources=[{"url": base + "/generate_204", "tag": u"selftest"}],
                   timeout=2.0, probe_active=False)
        ok = (r["system"] == "srun" and r["portal"] == "http://127.0.0.1:1")
        print(u"  [%s] 网关原地劫持 -> %s，门户 %s"
              % (u"PASS" if ok else u"FAIL", r["label"], r["portal"] or u"未定位"))
        if not ok:
            fails.append("hijack")

        # 网关直连：浏览器完全没被劫持（探测源全断），只靠打网关认人
        base = servers["srun"][0]
        r = detect(sources=[{"url": "http://127.0.0.1:1/redirect", "tag": u"dead"}],
                   timeout=2.0, gateway=base.replace("http://", ""))
        ok = (r["system"] == "srun")
        print(u"  [%s] 无劫持·仅网关直连 -> %s（网关 %s）"
              % (u"PASS" if ok else u"FAIL", r["label"],
                 (r.get("intranet") or {}).get("gateway") or u"-"))
        if not ok:
            fails.append("gateway")

        # 【v9.3 核心回归】已登录场景：探测源全部正常 200（拿不到门户），
        # 只有网关上的认证接口还活着 —— 必须依然判出是哪一家。
        # 老版本这里会直接定案 online 然后 return，用户一"重新识别"就失败。
        base = servers["srun"][0]
        r = detect(sources=[{"url": servers["ok"][0] + "/generate_204", "tag": u"已登录"}],
                   timeout=2.0, gateway=base.replace("http://", ""))
        ok = (r["system"] == "srun" and r.get("already_online") is True)
        print(u"  [%s] 已登录·仅靠认证接口取证 -> %s（已在线=%s，依据：%s）"
              % (u"PASS" if ok else u"FAIL", r["label"],
                 r.get("already_online"), (r.get("reason") or u"")[:34]))
        if not ok:
            fails.append("online_proof")

        # 已登录 + 石斧：同样是"放通状态"，要能从 webauth.do 认出来
        base = servers["shifu"][0]
        r = detect(sources=[{"url": servers["ok"][0] + "/generate_204", "tag": u"已登录"}],
                   timeout=2.0, gateway=base.replace("http://", ""))
        ok = (r["system"] == "shifu")
        print(u"  [%s] 已登录·石斧取证 -> %s"
              % (u"PASS" if ok else u"FAIL", r["label"]))
        if not ok:
            fails.append("online_proof_shifu")


        # OUI 解析：带库时按库里的全名，没库时按内置表
        v_h3c = oui_vendor("00:23:89:11:22:33")
        v_none = oui_vendor("aa:bb:cc:dd:ee:ff")
        ok = (("H3C" in v_h3c or u"华三" in v_h3c) and v_none == u"")
        print(u"  [%s] MAC 厂商库解析（24 位）-> %s" %
              (u"PASS" if ok else u"FAIL", v_h3c or u"(空)"))
        if not ok:
            fails.append("oui")

        # 28 / 36 位：库里有时必须能分开（00:55:DA:00 和 00:55:DA:10 是两家）
        c = oui_table_size()
        if c[7] or c[9]:
            v28 = oui_vendor("00:55:da:00:00:11")
            v28b = oui_vendor("00:55:da:10:00:01")
            v36 = oui_vendor("00:1b:c5:00:00:01")
            ok2 = (v28 and v28b and v28 != v28b)
            print(u"  [%s] MAC 28/36 位掩码（24位 %d / 28位 %d / 36位 %d）" %
                  (u"PASS" if ok2 else u"FAIL", c[6], c[7], c[9]))
            if ok2:
                print(u"        28位 %s | %s   36位 %s" % (v28, v28b, v36 or u"-"))
            if not ok2:
                fails.append("oui-mask")
        else:
            print(u"  [SKIP] 28/36 位掩码（没装 manuf，装一个再测）")

        # 品牌层：SSDP 自述 / SNMP sysDescr / IEEE oui.csv
        svc = _fake_brand_services()
        try:
            ident = router_identity("127.0.0.1:%d" % svc["http_port"], timeout=2.0,
                                    ssdp_target=svc["ssdp"], use_snmp=False)
            ok = (ident["ssdp_brand"] == u"TP-Link 普联")
            print(u"  [%s] SSDP 品牌自述 -> %s（%s）"
                  % (u"PASS" if ok else u"FAIL", ident["ssdp_brand"] or u"-",
                     ident.get("ssdp_evidence") or u"-"))
            if not ok:
                fails.append("ssdp")

            descr = snmp_get("127.0.0.1", port=svc["snmp_port"], timeout=1.5)
            ok = (u"H3C" in descr and u"Comware" in descr)
            print(u"  [%s] SNMP sysDescr -> %s"
                  % (u"PASS" if ok else u"FAIL", (descr or u"-")[:44]))
            if not ok:
                fails.append("snmp")

            csv_path = os.path.join(BASE_DIR, "oui.csv")
            with open(csv_path, "w", encoding="utf-8") as f:
                f.write('"Registry","Assignment","Organization Name","Organization Address"\n'
                        '"MA-L","112233","TestVendor Networks Inc.","Earth"\n')
            _OUI_CACHE["t"] = None
            got = oui_vendor("11:22:33:44:55:66")
            ok = (got == "TestVendor Networks Inc.")
            try:
                os.remove(csv_path)
            except Exception:
                pass
            _OUI_CACHE["t"] = None
            print(u"  [%s] IEEE oui.csv 离线库合并 -> %s"
                  % (u"PASS" if ok else u"FAIL", got or u"-"))
            if not ok:
                fails.append("ouicsv")
        finally:
            svc["stop"]["v"] = True
            for sk in svc["socks"]:
                try:
                    sk.close()
                except Exception:
                    pass
            try:
                svc["http"].shutdown()
            except Exception:
                pass

        # 已放通
        base = servers["ok"][0]
        r = detect(sources=[{"url": base + "/redirect", "tag": u"selftest"}],
                   timeout=3.0, probe_active=False)
        ok = (r["system"] == "online")
        print(u"  [%s] 已放通场景 -> %s" % (u"PASS" if ok else u"FAIL", r["label"]))
        if not ok:
            fails.append("online")

        # 全死（超时/拒绝）应判 unknown 且给诊断
        r = detect(sources=[{"url": "http://127.0.0.1:1/redirect", "tag": u"dead"}],
                   timeout=1.5, probe_active=True)
        codes = [i["code"] for i in r["issues"]]
        ok = (r["system"] == "unknown"
              and any(c in ("probe_reset", "probe_timeout", "probe_refused") for c in codes))
        print(u"  [%s] 全断场景 -> %s，诊断 %d 条"
              % (u"PASS" if ok else u"FAIL", r["label"], len(r["issues"])))
        if not ok:
            fails.append("dead")
    finally:
        for base, srv in servers.values():
            srv.shutdown()

    # ---------------- v9.17：隐私模式 / 归属地 / 在线取证 ----------------
    _p0 = privacy_on()
    privacy_register("X20261110", "Secr3tPwd!")
    try:
        set_privacy(True)
        ok = (mask_text("X20261110") == u"**" and mask_text("") == u"(未填)")
        print(u"  [%s] 隐私模式：账号全遮蔽 -> %s / %s"
              % (u"PASS" if ok else u"FAIL", mask_text("X20261110"), mask_text("")))
        if not ok:
            fails.append("priv_mask")

        dirty = (u"账号 X20261110 网关 10.37.7.223 门户 auth.example.edu.cn "
                 u"MAC 3c:46:d8:11:22:33 今日下行 86.56 GB")
        clean = privacy_filter(dirty)
        leaked = [x for x in ("X20261110", "10.37.7.223", "auth.example.edu.cn",
                              "86.56") if x in clean]
        ok = (not leaked) and (u"10.37.*.*" in clean) and (u"***.edu.cn" in clean)
        print(u"  [%s] 隐私模式：IP / 域名 / 流量同时脱敏（泄漏 %s）"
              % (u"PASS" if ok else u"FAIL", u",".join(leaked) or u"无"))
        if not ok:
            fails.append("priv_filter")
    finally:
        set_privacy(_p0)

    # 关掉隐私之后必须恢复原样：脱敏只能发生在输出层，绝不能写进数据
    ok = (mask_text("X20261110").startswith("X2")
          and u"10.37.7.223" in privacy_filter(u"10.37.7.223"))
    print(u"  [%s] 隐私模式可逆 -> %s"
          % (u"PASS" if ok else u"FAIL", mask_text("X20261110")))
    if not ok:
        fails.append("priv_reversible")

    # v9.19：脱敏结果从"中国**"改成行业通称"电信 / 联通 / 移动"。
    # 星号不给任何信息量，而"电信"既说明了这条出口是哪一类，
    # 又不足以定位到具体账户或分公司。
    _a, _b = mask_isp(u"中国电信"), mask_isp(u"")
    _c = mask_isp(u"中国移动通信集团重庆有限公司")
    ok = (_a == u"电信" and _b == u"" and _c == u"移动")
    print(u"  [%s] 运营商归一 -> %s / %s / %s"
          % (u"PASS" if ok else u"FAIL", _a or u"-", _b or u"(空)", _c or u"-"))
    if not ok:
        fails.append("isp_mask")

    # v9.20 只读模式：必须只认 "1"。写 true/yes 一律当关 ——
    # 认错了的代价不对称：误开 = 该认证的人悄悄断网，误关 = 多登一次。
    ok = (readonly({"advanced": {"no_auth": "1"}}) is True
          and readonly({"advanced": {"no_auth": "0"}}) is False
          and readonly({"advanced": {"no_auth": "true"}}) is False
          and readonly({}) is False)
    print(u"  [%s] 只读开关严格只认 1" % (u"PASS" if ok else u"FAIL"))
    if not ok:
        fails.append("readonly")

    # v9.20 自助页地址：补协议、去尾斜杠、三级回退
    ok = (self_url({"detect": {"self_url": "1.2.3.4:8081"}})
          == u"http://1.2.3.4:8081"
          and self_url({"detect": {"self_url": "http://5.6.7.8:80/"}})
          == u"http://5.6.7.8:80"
          and self_url({"detect": {"portal_host": "9.9.9.9"}})
          == u"http://9.9.9.9")
    print(u"  [%s] 自助页地址归一与回退" % (u"PASS" if ok else u"FAIL"))
    if not ok:
        fails.append("self_url")

    ok = (_prov_short(u"重庆市") == u"重庆"
          and _prov_short(u"内蒙古自治区") == u"内蒙古"
          and _prov_short(u"北京市") == u"北京"
          and _prov_short(u"") == u""
          and _prov_short(u"重庆") == u"重庆")
    print(u"  [%s] 省份归一（重庆市 / 内蒙古自治区 / 北京市）"
          % (u"PASS" if ok else u"FAIL"))
    if not ok:
        fails.append("prov_short")

    # 归属缓存往返：这条同时防"读不到就悄悄退回配置里的旧值"
    import tempfile as _tf
    _gf = os.path.join(_tf.gettempdir(), "anon_geo_test.json")
    try:
        os.remove(_gf)
    except Exception:
        pass
    _fake = {"ok": True, "ip": "1.2.3.4", "country": u"中国",
             "province": u"广东省", "city": u"深圳市", "isp": u"中国电信",
             "asn": "", "src": "selftest", "err": ""}
    _geo_save(_gf, {"ts": time.time(), "data": _fake})
    _GEO["ts"] = 0
    # 只验缓存解析，自检里不真联网 —— 无外网的机器上跑自检不能卡死
    _hit = _geo_load(_gf)
    _g = dict(_GEO.get("data") or {})
    ok = bool(_hit) and _g.get("province") == u"广东省" and u"广东" in geo_line(_g)
    print(u"  [%s] 归属地缓存命中（不联网也能显示真值）-> %s"
          % (u"PASS" if ok else u"FAIL", geo_line(_g)))
    if not ok:
        fails.append("geo_cache")
    try:
        os.remove(_gf)
    except Exception:
        pass

    ok = (subnet_candidates("169.254.3.4") == []
          and subnet_candidates("127.0.0.1") == []
          and subnet_candidates("10.37.7.223") == ["http://10.37.7.1",
                                                   "http://10.37.7.254"])
    print(u"  [%s] 网段候选跳过 169.254 / 127 -> %s"
          % (u"PASS" if ok else u"FAIL",
             u",".join(subnet_candidates("10.37.7.223")) or u"空"))
    if not ok:
        fails.append("subnet_cand")

    ok = (ptr_lookup("127.0.0.1") == u"" and ptr_lookup("") == u"")
    print(u"  [%s] PTR 对回环 / 空地址直接短路"
          % (u"PASS" if ok else u"FAIL"))
    if not ok:
        fails.append("ptr_short")

    # 在线取证线索必须进结果：字段在，面板才拿得到"查了哪些地方"
    ok = (u"local_hints" in r)
    print(u"  [%s] 识别结果带 local_hints 字段（在线取证线索）"
          % (u"PASS" if ok else u"FAIL"))
    if not ok:
        fails.append("local_hints")

    # ---------------- v9.12：诊断报告 + 双语 ----------------
    _old_lang = _LANG["v"]
    try:
        # 失败分类
        cases_cf = [
            ('{"error":"E2553"}', 200, "", "AUTH_FAIL"),
            ('{"error":"E2620"}', 200, "", "ONLINE_ALREADY"),
            (u'<html>用户名或密码错误</html>', 200, "", "AUTH_FAIL"),
            ('{"error":"E2616"}', 200, "", "ACCOUNT_LOCKED"),
            ("", -1, "timeout", "NETWORK_DOWN"),
            ("", 502, "", "GATEWAY_BUSY"),
        ]
        bad = [(raw, st, err, want) for raw, st, err, want in cases_cf
               if classify_failure(raw, st, err) != want]
        print(u"  [%s] 失败分类 6 种（%s）"
              % (u"PASS" if not bad else u"FAIL",
                 u"全对" if not bad else u"错 %d 项" % len(bad)))
        if bad:
            fails.append("diag_classify")

        # 脱敏：把密码/token/Cookie 混进原始响应，必须一个都不剩
        dirty = (u'POST /webauth.do?username=20230001&password=Secr3t! HTTP/1.1\n'
                 u'Cookie: portal_token=deadbeef; JSESSIONID-BOSS-2=9C59C0\n'
                 u'{"password":"Secr3t!"}')
        clean = _sanitize_raw(dirty, 900)
        leaked = [x for x in ("Secr3t", "deadbeef", "9C59C0", "20230001") if x in clean]
        print(u"  [%s] 诊断脱敏（泄漏 %s）"
              % (u"PASS" if not leaked else u"FAIL", u",".join(leaked) or u"无"))
        if leaked:
            fails.append("diag_sanitize")

        # 双语：两个语言各生成一份，段标题必须切换且都不含密码
        set_lang("zh")
        fn_zh, t_zh = build_diag_report("shifu", "AUTH_FAIL", "password=Secr3t!",
                                        [(u"提交", u"失败", 30)], "10.0.0.1", "20230001")
        set_lang("en")
        fn_en, t_en = build_diag_report("shifu", "AUTH_FAIL", "password=Secr3t!",
                                        [("submit", "failed", 30)], "10.0.0.1", "20230001")
        ok = (fn_zh == u"诊断.txt" and fn_en == "diagnosis.txt"
              and u"第一部分" in t_zh and "Part 1" in t_en
              and "Secr3t" not in t_zh and "Secr3t" not in t_en)
        print(u"  [%s] 诊断报告双语（%s / %s）"
              % (u"PASS" if ok else u"FAIL", fn_zh, fn_en))
        if not ok:
            fails.append("diag_i18n")

        # v9.13：在线判定三重校验 —— 204 空正文算在线，302 劫持算离线
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        class OcH(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass
            def do_GET(self):
                if self.path.startswith("/generate_204"):
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(302)
                self.send_header("Location", "http://10.1.2.3/portal")
                self.send_header("Content-Length", "0")
                self.end_headers()
        _srv = ThreadingHTTPServer(("127.0.0.1", 0), OcH)
        _srv.daemon_threads = True
        threading.Thread(target=_srv.serve_forever, daemon=True).start()
        _b = "http://127.0.0.1:%d" % _srv.server_port
        try:
            on_ok, on_src, _h = is_online(2.0, probes=[(_b + "/generate_204", "fake")])
            off_ok, _s2, hij = is_online(2.0, probes=[(_b + "/redirect", "fake")])
            ok = (on_ok is True and off_ok is False and "10.1.2.3" in (hij or ""))
            print(u"  [%s] 在线判定三重校验（204=在线，302 劫持=离线，抓到 %s）"
                  % (u"PASS" if ok else u"FAIL", hij or u"-"))
            if not ok:
                fails.append("is_online")
        finally:
            _srv.shutdown()

        # v9.14 -1：唤醒守卫。正常短睡不能误报；判定挂起后必须给出 3~8 秒抖动。
        g = AwakeGuard(stall=2.0)
        fake = (g.sleep(0.2), g.wake_count)
        g._on_wakeup(3600.0)
        j = g.jitter_now()
        ok = (fake == (False, 0) and g.wake_count == 1 and 3.0 <= j <= 8.0)
        print(u"  [%s] 休眠唤醒守卫（正常短睡误报=%s，挂起 1h 抖动 %.1fs）"
              % (u"PASS" if ok else u"FAIL", fake[0], j))
        if not ok:
            fails.append("awake_guard")

        # v9.14 -2：单实例锁必须能被本进程拿到，且重复拿不报错（幂等）
        ok1, why1 = single_instance("AnonymousPortalSelftest")
        ok2, _why2 = single_instance("AnonymousPortalSelftest")
        ok = (ok1 is True and ok2 is True)
        print(u"  [%s] 单实例锁（%s）" % (u"PASS" if ok else u"FAIL", why1))
        if not ok:
            fails.append("single_instance")

        # v9.14 -3：TLS 分级。严格必须是 CERT_REQUIRED，宽松才是 CERT_NONE。
        c_strict = _ssl_context(True)
        c_loose = _ssl_context(False)
        ok = (c_strict.verify_mode == ssl.CERT_REQUIRED
              and c_strict.check_hostname is True
              and c_loose.verify_mode == ssl.CERT_NONE
              and c_loose.check_hostname is False)
        print(u"  [%s] TLS 分级（严格=%s 主机名=%s / 宽松=%s）"
              % (u"PASS" if ok else u"FAIL",
                 c_strict.verify_mode, c_strict.check_hostname,
                 c_loose.verify_mode))
        if not ok:
            fails.append("tls_tier")

        # v9.16 -1：ANV4 凭据加密往返，且密文里不得出现明文
        _blob = seal_cred({"username": "u20260001", "password": "Secr3t!"})
        _back = open_cred(_blob) or {}
        ok = (_back.get("password") == "Secr3t!" and len(_blob) > 80
              and "Secr3t" not in _blob and "u20260001" not in _blob)
        print(u"  [%s] ANV4 凭据加密（%d 字符，明文不入密文）"
              % (u"PASS" if ok else u"FAIL", len(_blob)))
        if not ok:
            fails.append("anv4")

        # v9.16 -2：写盘视图必须把明文密码清空
        _cfg2 = {"account": {"username": "u", "password": "Secr3t!"}}
        _disk = _cfg_for_disk(_cfg2)
        ok = (_disk["account"].get("password") == ""
              and bool(_disk["account"].get("password_enc"))
              and _cfg2["account"]["password"] == "Secr3t!")   # 原件不能被改
        print(u"  [%s] 明文密码不落盘（原对象未被污染）" % (u"PASS" if ok else u"FAIL"))
        if not ok:
            fails.append("disk_view")

        # v9.16 -3：SRUN 引擎核必须存在，且动作策略可用
        try:
            _d = os.path.join(BASE_DIR, "engines", "srun")
            if _d not in sys.path:
                sys.path.insert(0, _d)
            import importlib
            _core = importlib.import_module("SrunCore")
            ok = (hasattr(_core, "SrunEngine")
                  and _core.action_of("E2553") == "STOP"
                  and _core.action_of("E2532") == "WAIT"
                  and _core.BROWSER_UA.startswith("Mozilla/5.0"))
            note = u"SrunEngine + 动作策略 + UA"
        except Exception as e:
            ok, note = False, u"导入失败：%s" % (str(e)[:60])
        print(u"  [%s] SRUN 引擎核（%s）" % (u"PASS" if ok else u"FAIL", note))
        if not ok:
            fails.append("sruncore")

        # v9.13：磁力通路分层（结构必须稳定，网络结果因环境而异）
        # v9.21：多了 L0（NAT），且 verdict 多了 THROTTLED；
        #        断言改成校验"层顺序"而不是死记某一层，否则加层就红。
        mr = magnet_probe(1.5)
        tags = [st[0] for st in (mr.get("steps") or [])]
        vd = mr.get("verdict")
        want = ["L0", "L1"] if vd == "NET_DOWN" else ["L0", "L1", "L2", "L3"]
        ok = (tags == want and vd in
              ("OPEN", "THROTTLED", "BLOCKED", "TRACKER_BLOCKED",
               "DHT_BLOCKED", "NET_DOWN")
              and isinstance(mr.get("nat"), dict)
              and (u"L0" not in tags or u"本机地址" in (mr["steps"][0][1] or u"")))
        # 报告渲染必须带上逐个端点明细，否则"全挂"时用户无从判断真假
        rp = magnet_report(mr)
        ok = ok and ((u"结论：" in rp) and
                     (u"明细" in rp or vd in ("NET_DOWN", "OPEN", "THROTTLED")))
        print(u"  [%s] 磁力通路分层 -> %s（层 %s）"
              % (u"PASS" if ok else u"FAIL", vd, u"/".join(tags)))
        if not ok:
            fails.append("magnet")

        # v9.21：NAT 判定的纯函数直接单测，不依赖网络
        _pc = [("10.37.7.223", True), ("192.168.1.5", True),
               ("172.16.0.1", True), ("172.31.255.254", True),
               ("172.32.0.1", False), ("127.0.0.1", True),
               ("169.254.1.1", True), ("202.202.1.1", False),
               ("", False)]
        bad = [ip for ip, exp in _pc if _is_private_ip(ip) != exp]
        print(u"  [%s] NAT 私网判定 %d 例" % (u"PASS" if not bad else u"FAIL", len(_pc)))
        if bad:
            fails.append("nat")
            print(u"       判错：%s" % u", ".join(bad or [u"-"]))
    finally:
        _LANG["v"] = _old_lang

    print(u"")
    if fails:
        print(u"[自检] 失败项：%s" % u", ".join(fails))
        return 1
    print(u"[自检] 全部通过：三家设备全部认出；单实例/唤醒守卫/TLS 分级三例也过。")
    return 0


# ---------------------------------------------------------------------------
# 面板
# ---------------------------------------------------------------------------

class Panel(object):
    BG = "#0b0f10"
    BG2 = "#12191b"
    FG = "#c9d4d4"
    DIM = "#6d7f7f"
    GREEN = "#38d996"
    AMBER = "#e0b341"
    RED = "#d8584f"

    def __init__(self, cfg):
        import tkinter as tk
        from tkinter import ttk, messagebox
        self.tk, self.ttk, self.messagebox = tk, ttk, messagebox
        self.cfg = cfg
        self.result = None
        self.busy = False

        self.root = tk.Tk()
        self.root.title(u"%s %s  ·  ANONYMOUS" % (APP_NAME, VERSION))
        self.root.geometry("880x680")
        self.root.minsize(760, 560)
        self.root.configure(bg=self.BG)
        self._set_icon()

    def _set_icon(self):
        u"""老面板的图标入口，统一交给 apply_icon。"""
        try:
            apply_icon(self.root, self.tk)
        except Exception:
            pass

        self._build()
        miss = missing_deps()
        if miss:
            self._write(u"依赖缺失：%s" % u", ".join(miss), "warn")
            self._write(u"缺 pillow 会让引擎回退成羽毛图标；缺 requests 石斧引擎直接起不来。", "dim")
            self._write(u"双击包里的「启动.cmd」会自动检测并安装。", "dim")
            self._write("")
        if self.cfg["advanced"].get("gateway"):
            self._write(u"网关已锁定：%s" % self.cfg["advanced"]["gateway"], "dim")
        self.root.after(300, self.on_detect)

    # ---------- UI ----------
    def _build(self):
        tk, ttk = self.tk, self.ttk
        head = tk.Frame(self.root, bg=self.BG)
        head.pack(fill="x", padx=14, pady=(12, 4))
        tk.Label(head, text=u"[ 匿名者 ]", bg=self.BG, fg=self.GREEN,
                 font=("Consolas", 12, "bold")).pack(side="left")
        tk.Label(head, text=u"\U0001F576 匿名者 · 上网助手 " + VERSION, bg=self.BG, fg=self.FG,
                 font=("Microsoft YaHei", 11)).pack(side="left", padx=(10, 0))
        tk.Label(head, text=u"单面板 · 自动识别", bg=self.BG, fg=self.DIM,
                 font=("Microsoft YaHei", 9)).pack(side="right")

        concl = tk.Frame(self.root, bg=self.BG2, bd=0, highlightthickness=1,
                         highlightbackground="#223033")
        concl.pack(fill="x", padx=14, pady=6)
        self.lb_sys = tk.Label(concl, text=u"识别中…", bg=self.BG2, fg=self.AMBER,
                               font=("Microsoft YaHei", 20, "bold"), anchor="w")
        self.lb_sys.pack(fill="x", padx=14, pady=(12, 2))
        self.lb_sub = tk.Label(concl, text=u"正在探测跳转链", bg=self.BG2, fg=self.DIM,
                               font=("Microsoft YaHei", 9), anchor="w", justify="left")
        self.lb_sub.pack(fill="x", padx=14, pady=(0, 10))

        wrap = tk.Frame(self.root, bg=self.BG)
        wrap.pack(fill="both", expand=True, padx=14, pady=4)
        self.txt = tk.Text(wrap, bg=self.BG2, fg=self.FG, insertbackground=self.FG,
                           font=("Consolas", 9), bd=0, wrap="none",
                           highlightthickness=1, highlightbackground="#223033")
        sb = tk.Scrollbar(wrap, command=self.txt.yview)
        self.txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.txt.pack(side="left", fill="both", expand=True)
        self.txt.tag_configure("ok", foreground=self.GREEN)
        self.txt.tag_configure("warn", foreground=self.AMBER)
        self.txt.tag_configure("err", foreground=self.RED)
        self.txt.tag_configure("dim", foreground=self.DIM)

        bar = tk.Frame(self.root, bg=self.BG)
        bar.pack(fill="x", padx=14, pady=(2, 12))
        self.btn_detect = tk.Button(bar, text=u"重新识别", command=self.on_detect,
                                    bg="#1b2a2c", fg=self.FG, bd=0, padx=14, pady=7,
                                    activebackground="#24393b", activeforeground=self.FG)
        self.btn_detect.pack(side="left")
        self.btn_launch = tk.Button(bar, text=u"启动对应认证", command=self.on_launch,
                                    bg="#16352a", fg=self.GREEN, bd=0, padx=14, pady=7,
                                    activebackground="#1d4a39", activeforeground=self.GREEN)
        self.btn_launch.pack(side="left", padx=8)
        self.btn_panel = tk.Button(bar, text=u"打开引擎面板", command=self.on_open_panel,
                                   bg="#1b2a2c", fg=self.FG, bd=0, padx=14, pady=7)
        self.btn_panel.pack(side="left")
        self.btn_save = tk.Button(bar, text=u"保存报告", command=self.on_save,
                                  bg="#1b2a2c", fg=self.FG, bd=0, padx=14, pady=7)
        self.btn_save.pack(side="left", padx=8)
        self.btn_cfg = tk.Button(bar, text=u"设置", command=self.on_settings,
                                 bg="#1b2a2c", fg=self.FG, bd=0, padx=14, pady=7)
        self.btn_cfg.pack(side="left")
        if missing_deps():
            self.btn_dep = tk.Button(bar, text=u"安装依赖", command=self.on_install_deps,
                                     bg="#3a2a12", fg=self.AMBER, bd=0, padx=14, pady=7)
            self.btn_dep.pack(side="left", padx=8)

        self.lb_status = tk.Label(self.root,
                                  text=u"账号 %s   属地 %s"
                                       % (mask_text(self.cfg["account"].get("username")),
                                          self.cfg["detect"].get("province") or u"全国"),
                                  bg=self.BG, fg=self.DIM, anchor="w",
                                  font=("Consolas", 8))
        self.lb_status.pack(fill="x", padx=16, pady=(0, 8))

    def on_install_deps(self):
        ok, msg = install_deps()
        (self.messagebox.showinfo if ok else self.messagebox.showerror)(u"安装依赖", msg)

    def _write(self, text, tag=None):
        self.txt.insert("end", text + u"\n", tag or ())

    # ---------- 行为 ----------
    def on_detect(self):
        if self.busy:
            return
        self.busy = True
        self.btn_detect.configure(state="disabled", text=u"识别中…")
        self.lb_sys.configure(text=u"识别中…", fg=self.AMBER)
        self.lb_sub.configure(text=u"正在探测跳转链")
        self.txt.delete("1.0", "end")
        threading.Thread(target=self._detect_worker, daemon=True).start()

    def _detect_worker(self):
        d = self.cfg["detect"]
        selfs = [x.strip() for x in (d.get("self_domains") or "").split(",") if x.strip()]

        def _prog(i, n, tag):
            try:
                self.root.after(0, lambda: self.lb_sub.configure(
                    text=u"第 %d/%d 个源：%s" % (i + 1, n, tag)))
            except Exception:
                pass

        try:
            r = detect(province=d.get("province", ""),
                       timeout=float(d.get("timeout", "5") or 5),
                       source_ip=self.cfg["advanced"].get("source_ip", ""),
                       self_domains=selfs,
                       limit=int(d.get("limit", "7") or 7),
                       gateway=self.cfg["advanced"].get("gateway", ""),
                       do_intranet=self.cfg["advanced"].get("no_intranet", "0") != "1",
                       do_scan=self.cfg["advanced"].get("scan", "0") == "1",
                       no_ssdp=self.cfg["advanced"].get("ssdp", "1") != "1",
                       no_snmp=self.cfg["advanced"].get("snmp", "1") != "1",
                       budget=float(d.get("budget", "30") or 30),
                       online_oui=(self.cfg["advanced"].get("online_oui", "0") == "1"),
                       progress=_prog)
        except Exception as e:
            r = {"system": "unknown", "label": u"识别异常", "confidence": 0,
                 "reason": u"%s" % e, "scores": {}, "hits": [], "portal": "",
                 "portal_candidates": [], "online": False, "issues": [],
                 "self_checks": [], "probes": [], "active_hops": [],
                 "elapsed": 0}
        self.result = r
        self.root.after(0, lambda: self._render(r))

    def _render(self, r):
        color = {"srun": self.GREEN, "shifu": self.AMBER,
                 "ruijie": "#7fb2ff", "online": self.GREEN}.get(r["system"], self.RED)
        self.lb_sys.configure(text=u"%s   %.0f%%" % (r["label"], r["confidence"] * 100),
                              fg=color)
        self.lb_sub.configure(text=r["reason"])
        self.txt.delete("1.0", "end")

        self._write(u"门户  %s" % (r["portal"] or u"(未定位)"),
                    "ok" if r["portal"] else "dim")
        self._write(u"耗时  %.2fs   探测源 %d 个" % (r["elapsed"], len(r["probes"])), "dim")

        it = r.get("intranet") or {}
        if it.get("enabled"):
            gw = it.get("gateway") or u"(没取到)"
            mac = it.get("gateway_mac") or u"-"
            vend = (u"   " + it["vendor"]) if it.get("vendor") else u""
            rt = it.get("router") or {}
            if rt.get("brand"):
                vend = u"   %s（%s）" % (rt["brand"], rt.get("source") or u"-")
            self._write(u"网关  %s  %s%s" % (gw, mac, vend), "dim")
            if it.get("skip"):
                self._write(u"       %s" % it["skip"], "warn")
            if it.get("title") or it.get("server"):
                self._write(u"       %s / %s" % (it.get("title") or u"-",
                                                 it.get("server") or u"-"), "dim")
        self._write("")

        if r["scores"]:
            self._write(u"── 得分 ──", "dim")
            for k, v in sorted(r["scores"].items(), key=lambda x: -x[1]):
                self._write(u"  %-12s %d" % (SYSTEM_LABEL.get(k, k), v))
            self._write("")

        seen = set()
        if r["hits"]:
            self._write(u"── 命中识别码 ──", "dim")
            for h in r["hits"]:
                key = (h["system"], h["label"])
                if key in seen:
                    continue
                seen.add(key)
                self._write(u"  +%-2d %s" % (h["weight"], h["label"]), "ok")
            self._write("")

        if r["portal_candidates"]:
            self._write(u"── 候选门户 ──", "dim")
            for c in r["portal_candidates"][:5]:
                st = u"[通]" if c.get("probed_ok") else (u"[断]" if c.get("probed_ok") is False else u"[ ]")
                self._write(u"  %s %s  (%d)" % (st, c["base"], c["score"]),
                            "ok" if c.get("probed_ok") else "dim")
            self._write("")

        self._write(u"── 跳转链 ──", "dim")
        for p in r["probes"]:
            if p["err"]:
                self._write(u"  %s  %s" % (p["tag"], ERR_TEXT.get(p["err"], p["err"])), "err")
                continue
            self._write(u"  %s  %d 跳" % (p["tag"], p["hops"]))
            for i, h in enumerate(p["chain"]):
                self._write(u"    %s(%s) %s" % (u"  " if i == 0 else u"->", h["status"], h["url"]),
                            "dim" if i else None)
        self._write("")

        if r["issues"]:
            self._write(u"── 诊断 ──", "dim")
            for it in r["issues"]:
                self._write(u"  ! %s" % ISSUE_TEXT.get(it["code"], it["code"]), "err")
                if it.get("src"):
                    self._write(u"    %s" % it["src"], "dim")
            self._write("")

        if r["self_checks"]:
            self._write(u"── 自建域名 ──", "dim")
            for s in r["self_checks"]:
                self._write(u"  %s  %s" % (s["url"], u"阻断" if s["blocked"] else u"正常"),
                            "err" if s["blocked"] else "ok")

        self.busy = False
        self.btn_detect.configure(state="normal", text=u"重新识别")
        self.lb_status.configure(
            text=u"账号 %s   属地 %s   引擎 %s"
                 % (mask_text(self.cfg["account"].get("username")),
                    self.cfg["detect"].get("province") or u"全国",
                    u"就绪" if engine_ready(r["system"]) else u"-"))

        # 自动模式
        if self.cfg["detect"].get("auto_launch") == "1" and r["system"] in ("srun", "shifu"):
            self._launch(r["system"])

    def on_launch(self):
        if not self.result:
            self.messagebox.showinfo(u"提示", u"先识别一次")
            return
        s = self.result["system"]
        if s in ("srun", "shifu"):
            self._launch(s)
        elif s == "online":
            self.messagebox.showinfo(u"提示", u"已经在线，不用认证")
        elif s == "ruijie":
            self.messagebox.showinfo(
                u"提示", u"这是锐捷 ePortal，两个引擎都不适配。\n门户：%s" % self.result["portal"])
        else:
            self.messagebox.showwarning(u"提示", u"没认出来，先看诊断再看要不要手动指定门户")

    def _launch(self, kind, require_account=True):
        if require_account and not self.cfg["account"].get("username"):
            self.messagebox.showwarning(u"提示", u"先在「设置」里填账号")
            return
        ok, msg = launch_engine(kind, self.cfg, sync=True)
        if ok:
            self.messagebox.showinfo(u"已启动", u"%s 已拉起，融合层账号已同步。\n账号 %s"
                                     % (msg, mask_text(self.cfg["account"]["username"])))
        else:
            self.messagebox.showerror(u"失败", msg)

    def on_open_panel(self):
        s = (self.result or {}).get("system")
        if s not in ("srun", "shifu"):
            self.messagebox.showinfo(u"提示", u"先识别出是哪一家")
            return
        self._launch(s, require_account=False)

    def on_save(self):
        if not self.result:
            return
        try:
            with open(REPORT_FILE, "w", encoding="utf-8") as f:
                f.write(render_text(self.result))
            self.messagebox.showinfo(u"已保存", REPORT_FILE)
        except Exception as e:
            self.messagebox.showerror(u"失败", u"%s" % e)

    def on_settings(self):
        tk = self.tk
        win = tk.Toplevel(self.root)
        win.title(u"设置")
        win.configure(bg=self.BG)
        win.geometry("440x330")
        rows = [
            (u"账号", "username", True),
            (u"密码", "password", True),
            (u"属地（重庆/北京/广东…）", "province", True),
            (u"探测超时（秒）", "timeout", True),
            (u"探测源数量", "limit", True),
            (u"自建域名（逗号分隔）", "self_domains", True),
            (u"出口网卡 IP（空=自动）", "source_ip", True),
            (u"网关（空=自动读路由）", "gateway", True),
        ]
        ents = {}
        for i, (label, key, _) in enumerate(rows):
            tk.Label(win, text=label, bg=self.BG, fg=self.DIM,
                     font=("Microsoft YaHei", 9)).grid(row=i, column=0, sticky="w",
                                                       padx=12, pady=6)
            e = tk.Entry(win, bg=self.BG2, fg=self.FG, insertbackground=self.FG, bd=0,
                         highlightthickness=1, highlightbackground="#223033")
            if key in ("username", "password", "province", "timeout", "limit", "self_domains"):
                e.insert(0, self.cfg["account"].get(key, "") if key in ("username", "password")
                         else self.cfg["detect"].get(key, ""))
            else:
                e.insert(0, self.cfg["advanced"].get(key, ""))
            if key == "password":
                e.configure(show="*")
            e.grid(row=i, column=1, sticky="we", padx=12, pady=6)
            ents[key] = e
        win.grid_columnconfigure(1, weight=1)

        def save():
            self.cfg["account"]["username"] = ents["username"].get().strip()
            self.cfg["account"]["password"] = ents["password"].get()
            for k in ("province", "timeout", "limit", "self_domains"):
                self.cfg["detect"][k] = ents[k].get().strip()
            self.cfg["advanced"]["source_ip"] = ents["source_ip"].get().strip()
            self.cfg["advanced"]["gateway"] = ents["gateway"].get().strip()
            save_cfg(self.cfg)
            self.lb_status.configure(
                text=u"账号 %s   属地 %s"
                     % (mask_text(self.cfg["account"]["username"]),
                        self.cfg["detect"].get("province") or u"全国"))
            win.destroy()

        tk.Button(win, text=u"保存", command=save, bg="#16352a", fg=self.GREEN,
                  bd=0, padx=18, pady=6).grid(row=len(rows), column=0, columnspan=2, pady=14)

    def run(self):
        boot(u"窗口已建，进入 mainloop")
        cancel_crash_guard()          # 窗口起来了就不再需要卡死看门狗
        try:
            self.root.mainloop()
        finally:
            boot(u"mainloop 退出")


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------

BOOT_LOG = os.path.join(BASE_DIR, "startup.log")


def _ascii_ico_copy():
    u"""把 skull.ico 复制到一个纯英文路径，返回那个路径。

    为什么会需要：tk 的 wm iconbitmap 在 Windows 上走的是 ANSI 路径，
    包放在「D:\我的下载\匿名者融合版\」这种中文目录里，
    设置图标会静默失败 —— 界面上就是回到了 tk 默认的羽毛。
    复制到 %TEMP% 之后路径全是 ASCII，就稳了。
    """
    src = os.path.join(BASE_DIR, "skull.ico")
    if not os.path.exists(src):
        return ""
    try:
        src.encode("ascii")
        return src                      # 本来就是英文路径，直接用
    except Exception:
        pass
    import tempfile
    try:
        dst = os.path.join(tempfile.gettempdir(), "_anon_skull.ico")
        with open(src, "rb") as f:
            data = f.read()
        if (not os.path.exists(dst)) or os.path.getsize(dst) != len(data):
            with open(dst, "wb") as f:
                f.write(data)
        return dst
    except Exception:
        return ""


def apply_icon(win, tk=None):
    u"""给任意 Tk 窗口/根窗口装上骷髅图标。

    三层保险，缺一层就会露出羽毛：
      1) iconphoto 多尺寸 —— 跨平台、跨缩放都认，引用必须挂在窗口上防 GC；
      2) iconbitmap 真 ico —— Windows 任务栏/Alt+Tab 认这个；
      3) ico 走纯英文临时路径 —— 中文目录下 iconbitmap 会静默失败。
    """
    if tk is None:
        try:
            import tkinter as tk
        except Exception:
            return False
    refs = []
    ok = False
    try:
        raw = base64.b64decode(ICON_PNG_B64)
        big = tk.PhotoImage(data=raw)        # 32x32
        refs.append(big)
        try:
            refs.append(big.subsample(2, 2))  # 16x16 标题栏
        except Exception:
            pass
        win.iconphoto(True, *refs)
        win._anon_icon_refs = refs            # 不挂住会被 GC，图标变回羽毛
        ok = True
    except Exception:
        pass
    if os.name == "nt":
        ico = _ascii_ico_copy()
        if ico:
            try:
                win.iconbitmap(ico)
                ok = True
            except Exception:
                pass
    return ok


def safe_stdio():
    u"""pythonw / 无控制台模式下 sys.stdout 是 None，任何 flush 都会 AttributeError。

    这是 v8.3 真实踩过的坑：无窗启动直接崩在 sys.stdout.flush()。
    统一在这里把三个流换成可写的空壳，后面的代码就不用到处判空。
    """
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is None:
            try:
                setattr(sys, name, open(os.devnull, "w"))
            except Exception:
                class _Sink(object):
                    def write(self, *_a):
                        return 0

                    def flush(self):
                        pass

                    def isatty(self):
                        return False
                setattr(sys, name, _Sink())
    if getattr(sys, "stdin", None) is None:
        try:
            sys.stdin = open(os.devnull, "r")
        except Exception:
            pass


def out(text=u""):
    u"""打印 + 立刻 flush，且永远不因为流是 None 而崩。"""
    try:
        sys.stdout.write(text + "\n")
        out()
    except Exception:
        pass


def boot(msg):
    u"""启动阶段留痕。黑屏时这里能看出卡在第几步。"""
    try:
        with open(BOOT_LOG, "a", encoding="utf-8") as f:
            f.write("%s  %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


STARTUP_ERROR = os.path.join(BASE_DIR, "startup_error.txt")


def dump_startup_error(msg, hint=u""):
    u"""启动失败时把原因写成同目录的 startup_error.txt。

    为什么：双击 启动.cmd 秒退，用户屏幕上什么都没有，只能来问"打不开"。
    现在黑框会 pause 停住，同目录还留一份 txt，直接发回来就能定位。
    """
    lines = [
        u"匿名者 · 上网助手  启动失败",
        u"时间  : %s" % time.strftime("%Y-%m-%d %H:%M:%S"),
        u"版本  : %s" % VERSION,
        u"Python: %s" % (sys.executable or u"-"),
        u"目录  : %s" % BASE_DIR,
        u"",
        u"【错误】",
        (msg or u"(空)").rstrip(),
    ]
    if hint:
        lines += [u"", u"【怎么办】", hint.rstrip()]
    text = u"\n".join(lines)
    try:
        with open(STARTUP_ERROR, "w", encoding="utf-8") as f:
            f.write(text)
    except Exception:
        pass
    try:
        print(text)
    except Exception:
        pass
    return STARTUP_ERROR


def log_icon_sizes(path=None):
    u"""把 ico 里到底有哪些尺寸写进启动日志。

    "看不到骷髅"基本只有三种：图标本来就只有一个 32x32（高 DPI 下糊）、
    被 Win11 折叠进了"隐藏的图标"托盘区、或者压根没加载成功。
    先把尺寸验出来，剩下的才判得清。
    """
    path = path or os.path.join(BASE_DIR, "skull.ico")
    if not os.path.exists(path):
        boot(u"托盘图标: 文件不存在 %s" % path)
        return []
    try:
        from PIL import Image
        im = Image.open(path)
        sizes = sorted(set(im.info.get("sizes") or [im.size]))
        boot(u"托盘图标: %s 尺寸 %s"
             % (os.path.basename(path),
                u", ".join(u"%dx%d" % tuple(x) for x in sizes)))
        need = [(16, 16), (32, 32), (48, 48)]
        miss = [x for x in need if tuple(x) not in [tuple(y) for y in sizes]]
        if miss:
            boot(u"托盘图标警告: 缺 %s，125%%/150%% 缩放下发虚"
                 % u", ".join(u"%dx%d" % tuple(x) for x in miss))
        return list(sizes)
    except Exception as e:
        boot(u"托盘图标: 读不出尺寸（%s），可能是 PIL 缺失" % e)
        return []


def install_crash_guard(seconds=25):
    u"""真卡死时把栈打到 startup.log —— 卡在哪个函数一目了然。

    Windows 上控制台开了 QuickEdit，点一下鼠标进程就会被冻住，
    这种"假死"用 faulthandler 看不出来（线程还在跑），所以顺便把 QuickEdit 关掉。
    """
    if os.name == "nt":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            h = k32.GetStdHandle(-10)          # STD_INPUT_HANDLE
            mode = ctypes.c_uint()
            if k32.GetConsoleMode(h, ctypes.byref(mode)):
                # 清掉 QUICK_EDIT(0x40) 和 INSERT(0x20)，补 ENABLE_EXTENDED_FLAGS(0x80)
                k32.SetConsoleMode(h, (mode.value & ~0x0040 & ~0x0020) | 0x0080)
                boot(u"QuickEdit 已关闭（防止点一下鼠标就假死）")
        except Exception as e:
            boot(u"QuickEdit 关闭失败：%s" % e)
    try:
        import faulthandler
        f = open(BOOT_LOG, "a", encoding="utf-8")
        faulthandler.enable(file=f)
        # seconds<=0 只装"真崩溃时打栈"，不装定时看门狗。
        # 常驻程序（TUI/面板）本来就活得比 25 秒久，装了只会往日志里
        # 灌一段看似崩溃的栈，反而误导排查。
        if seconds and seconds > 0:
            faulthandler.dump_traceback_later(seconds, repeat=False, file=f)
        return f
    except Exception:
        return None


def cancel_crash_guard(fh=None):
    try:
        import faulthandler
        faulthandler.cancel_dump_traceback_later()
    except Exception:
        pass


def _tail_lines(path, n=100):
    u"""取文件最后 n 行。文件不在就返回空列表。"""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return [ln.rstrip("\r\n") for ln in f.readlines()[-n:]]
    except Exception:
        return []


def build_diag_bundle(out_dir=None):
    u"""一键诊断包：把排查认证失败要看的全部东西打进一个纯文本。

    为什么要有它：以前用户报"认证失败"，我只能让他去翻 auth.log，
    十次有九次翻不到、或者翻到了不知道哪行有用。现在点一下按钮，
    生成一个可以直接发微信的 txt，里面该有的都有：
      环境 / 依赖 / 账号(脱敏) / 网关 / 门户探测链路 / 关键词命中 /
      识别结论 / 两家引擎日志尾部 / 启动日志尾部 / 异常文件状态
    账号密码一律脱敏，绝不把明文写进这个文件。
    返回 (路径, 内容)。
    """
    import platform
    out_dir = out_dir or BASE_DIR
    ts = time.strftime("%Y%m%d_%H%M%S")
    path = os.path.join(out_dir, u"诊断包_%s.txt" % ts)
    L = []

    def w(x=u""):
        L.append(x)

    bar = u"=" * 60
    w(bar)
    w(u"匿名者 · 上网助手  诊断包")
    w(u"生成时间: %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
    w(u"版本: %s" % VERSION)
    w(bar)

    # ---------- 一、环境 ----------
    w(u"")
    w(u"【一、环境】")
    w(u"系统    : %s %s" % (platform.system(), platform.release()))
    w(u"版本号  : %s" % platform.version()[:80])
    w(u"Python  : %s (%s)" % (platform.python_version(), sys.executable or u"-"))
    w(u"CPU     : %s · 探测 %d 路 · 扫描 %d 路"
      % (CPU_LABEL, PROBE_WORKERS, SCAN_WORKERS))
    try:
        import ctypes
        admin = bool(ctypes.windll.shell32.IsUserAnAdmin()) if os.name == "nt" else (os.geteuid() == 0)
    except Exception:
        admin = None
    w(u"权限    : %s" % (u"管理员" if admin else (u"普通用户" if admin is False else u"未知")))
    w(u"冻结exe : %s" % (u"是" if getattr(sys, "frozen", False) else u"否（源码运行）"))

    # ---------- 二、依赖 ----------
    w(u"")
    w(u"【二、依赖】")
    try:
        st = dep_status()
        for mod, desc in ENGINE_DEPS:
            w(u"%-14s %s   %s" % (mod, u"OK  " if st.get(mod) else u"MISS", desc))
    except Exception as e:
        w(u"依赖检查失败: %s" % e)
    try:
        import tkinter
        w(u"tkinter        OK   %s" % tkinter.TkVersion)
    except Exception as e:
        w(u"tkinter        MISS 缺了就没有图形界面（%s）" % e)

    # ---------- 三、账号（脱敏） ----------
    w(u"")
    w(u"【三、账号（已脱敏）】")
    try:
        cfg = load_cfg()
        acc = cfg.get("account", {})
        u_ = (acc.get("username") or u"").strip()
        p_ = acc.get("password") or u""
        w(u"主账号  : %s" % (mask_text(u_) if u_ else u"(未填)"))
        w(u"密码    : %s" % (u"已填（%d 位，不显示）" % len(p_) if p_ else u"(未填)"))
        eng = cfg.get("engines", {}) or {}
        w(u"深澜后缀: %s" % (eng.get("srun_suffix") or u"(自动)"))
        w(u"深澜acID: %s" % (eng.get("srun_ac_id") or u"(自动)"))
        w(u"双栈    : %s   OTP: %s"
          % (eng.get("srun_double_stack", "0"), eng.get("srun_otp", "0")))
        d = cfg.get("detect", {}) or {}
        w(u"属地    : %s   时限: %ss   源: %s"
          % (d.get("province") or u"-", d.get("budget"), d.get("limit")))
        w(u"自建域名: %s" % (d.get("self_domains") or u"-"))
    except Exception as e:
        w(u"配置读取失败: %s" % e)
        cfg = {}

    # ---------- 四、当前网络 ----------
    w(u"")
    w(u"【四、当前网络】")
    gw = u""
    try:
        gw = default_gateway() or u""
        lip = local_ip()
        w(u"默认网关: %s" % (gw or u"没读到"))
        w(u"本机 IP : %s" % (lip or u"没拿到"))
        if gw:
            mac = arp_table().get(gw, "")
            w(u"网关 MAC: %s  %s" % (mac or u"ARP 里没有",
                                    (u"厂商 " + oui_vendor(mac)) if mac else u""))
    except Exception as e:
        w(u"网络信息失败: %s" % e)

    # ---------- 五、门户探测链路 ----------
    w(u"")
    w(u"【五、网关/门户探测（最多 3 个目标，各 3 秒）】")
    KEYWORDS = [("{SRBX1}", u"深澜加密前缀"),
                ("webauth.do", u"中兴认证入口"),
                ("wlanacip", u"WLAN AC 参数"),
                ("srun_portal", u"深澜门户路径"),
                ("eportal", u"锐捷 ePortal"),
                ("rad_user_info", u"深澜在线查询")]
    targets = []
    if gw:
        targets.append("http://%s/" % gw)
    try:
        got = probe_intranet_gateway(gw, timeout=3.0) if gw else {}
        if got.get("base") and got["base"] not in targets:
            targets.insert(0, got["base"])
    except Exception:
        got = {}
    for t in targets[:3]:
        w(u"")
        w(u"→ %s" % t)
        try:
            chain = follow_chain(t, timeout=3.0, max_hops=3)
            for i, hop in enumerate(chain):
                loc = (hop.get("headers") or {}).get("location") or u"-"
                w(u"   #%d 状态=%s  用时=%sms  err=%s"
                  % (i + 1, hop.get("status"), hop.get("ms"), hop.get("err") or u"-"))
                w(u"       Location: %s" % loc[:120])
            body = u""
            for hop in chain:
                if hop.get("body"):
                    body = hop["body"]
                    break
            hits = [name for kw, name in KEYWORDS if kw.lower() in (body or u"").lower()]
            w(u"   关键词命中: %s" % (u"、".join(hits) if hits else u"无"))
            if got.get("title"):
                w(u"   网关标题: %s" % str(got["title"])[:80])
        except Exception as e:
            w(u"   探测异常: %s" % e)

    # ---------- 六、识别结论 ----------
    w(u"")
    w(u"【六、识别结论（轻量重跑，不上内网扫描）】")
    try:
        r = detect(timeout=3.0, limit=4, budget=12.0, do_intranet=False,
                   do_scan=False, no_ssdp=True, no_snmp=True)
        w(u"系统    : %s" % r.get("label"))
        w(u"置信度  : %.0f%%" % (r.get("confidence", 0) * 100))
        w(u"已在网  : %s" % (u"是" if r.get("already_online") else u"否"))
        w(u"依据    : %s" % r.get("reason"))
        if r.get("portal"):
            w(u"门户    : %s" % r["portal"])
    except Exception as e:
        w(u"识别失败: %s" % e)

    # ---------- 七、引擎日志 ----------
    for kind in ("srun", "shifu"):
        e = ENGINES.get(kind) or {}
        lp = os.path.join(e.get("dir") or BASE_DIR, "auth.log")
        w(u"")
        w(u"【七、引擎日志 · %s（最后 100 行）】" % e.get("name", kind))
        w(u"路径: %s" % lp)
        lines = _tail_lines(lp, 100)
        if lines:
            L.extend(lines)
        else:
            w(u"(没有日志文件，或还是空的)")

    # ---------- 八、启动日志 ----------
    w(u"")
    w(u"【八、startup.log 尾部】")
    lines = _tail_lines(BOOT_LOG, 60)
    if lines:
        L.extend(lines)
    else:
        w(u"(空)")

    # ---------- 九、异常状态 ----------
    w(u"")
    w(u"【九、异常与进程状态】")
    se = os.path.join(BASE_DIR, "startup_error.txt")
    if os.path.exists(se):
        w(u"startup_error.txt 存在，内容：")
        L.extend(_tail_lines(se, 40))
    else:
        w(u"startup_error.txt: 不存在（说明面板没有崩过）")
    pidf = os.path.join(BASE_DIR, "panel.pid")
    if os.path.exists(pidf):
        try:
            pid = int(open(pidf, encoding="utf-8").read().strip())
            alive = _pid_alive(pid)
            w(u"panel.pid: %d  进程存活=%s" % (pid, u"是" if alive else u"否（僵尸残留）"))
        except Exception:
            w(u"panel.pid: 存在但读不出内容")
    else:
        w(u"panel.pid: 不存在")
    for kind in ("srun", "shifu"):
        e = ENGINES.get(kind) or {}
        _qf = os.path.join(e.get("dir") or BASE_DIR, "quit.flag")
        w(u"%s quit.flag: %s"
          % (e.get("name", kind), u"存在" if os.path.exists(_qf) else u"不存在"))

    w(u"")
    w(bar)
    w(u"以上内容不含明文密码。把整个文件发过来即可定位问题。")
    w(bar)

    text = u"\n".join(L)
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    except Exception as e:
        return None, u"写文件失败: %s" % e
    return path, text


def _pid_alive(pid):
    u"""判断 PID 是否还活着（Windows / Linux 各一套）。"""
    try:
        if os.name == "nt":
            r = subprocess.run(["tasklist", "/fi", "PID eq %d" % pid, "/nh"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               creationflags=0x08000000)
            return str(pid).encode() in (r.stdout or b"")
        os.kill(pid, 0)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 双语：按系统语言自动判断
#
#   为什么不用 gettext：只有一个 .py 要发，po/mo 反而多出两个文件，
#   .mo 还是二进制，用户想改一句文案得装 msgfmt。字典最省事。
#   中文原文当 key，查不到就原样返回 —— 漏译最坏是显示中文，
#   绝不会抛异常，也不会显示空白。
# ---------------------------------------------------------------------------

_LANG = {"v": None}


def detect_lang():
    u"""返回 "zh" 或 "en"。

    优先级：config.ini 的 [detect] lang（zh/en/auto） > 系统界面语言。

    Windows 走 GetUserDefaultUILanguage()：这是"这台机器装的系统到底是什么
    语言"最直接的一手答案，不依赖 PATH、不依赖区域设置、不受终端编码影响。
    返回值低 10 位是主语言 ID，0x04 = LANG_CHINESE（简繁都算）。
    其它系统读 LANG / LC_ALL / LANGUAGE / LC_MESSAGES。
    """
    forced = "auto"
    try:
        forced = (load_cfg().get("detect", {}).get("lang") or "auto").strip().lower()
    except Exception:
        pass
    if forced in ("zh", "en"):
        return forced

    if os.name == "nt":
        try:
            import ctypes
            lid = int(ctypes.windll.kernel32.GetUserDefaultUILanguage())
            return "zh" if (lid & 0x3FF) == 0x04 else "en"
        except Exception:
            pass
        # 回退：非 Unicode 程序的 ANSI 代码页，936 = 简体中文
        try:
            import ctypes
            if int(ctypes.windll.kernel32.GetACP()) == 936:
                return "zh"
        except Exception:
            pass
        return "en"

    for env in ("LANG", "LC_ALL", "LANGUAGE", "LC_MESSAGES"):
        v = (os.environ.get(env) or "").lower()
        if v.startswith("zh") or "zh_cn" in v or "zh-cn" in v:
            return "zh"
    return "en"


def lang():
    if _LANG["v"] is None:
        _LANG["v"] = detect_lang()
    return _LANG["v"]


def set_lang(v):
    u"""手动切语言（设置里改完调一次）。只认 zh / en / auto。"""
    v = (v or "auto").strip().lower()
    if v == "auto":
        _LANG["v"] = None
    elif v in ("zh", "en"):
        _LANG["v"] = v
    return lang()


_ZH2EN = {
    # 窗口 / 标题
    u"\U0001F576 匿名者 · 上网助手": u"\U0001F576 Anonymous \u00b7 Net Aide",
    u"改账号/密码": "Account",
    # 第一行按钮
    u"立即识别并登录": "Detect & Sign In",
    u"网络诊断": "Diagnose",
    u"内网扫描": "LAN Scan",
    u"生成诊断包": "Diag Bundle",
    u"导出诊断.txt": "Export Diag.txt",
    # 第二行按钮
    u"引擎完整面板": "Engine Panel",
    u"停止引擎": "Stop Engine",
    u"打开日志": "Open Log",
    u"隐藏到托盘": "To Tray",
    u"退出程序": "Quit",
    u"磁力通路": "BT Path",
    u"保活": "Keep-alive",
    u"开机自启": "Autostart",
    u"探测中": "Probing",
    u"重连中": "Reconnecting",
    # 状态灯
    u"待机": "Idle",
    u"识别中": "Detecting",
    u"识别失败": "Detect Failed",
    u"未识别": "Unidentified",
    u"已能上网（未识别出认证系统）": "Online (vendor unknown)",
    u"待填账号": "No Account",
    u"引擎缺失": "Engine Missing",
    u"石斧运行中": "Shifu Running",
    u"深澜运行中": "Srun Running",
    u"引擎已退出": "Engine Exited",
    u"停止中": "Stopping",
    u"诊断中": "Diagnosing",
    u"打包诊断": "Bundling",
    u"扫描中": "Scanning",
    u"异常": "Error",
    # 状态栏字段
    u"账号 %s": u"Account %s",
    u"属地 %s": u"Region %s",
    u"CPU %s · 探测 %d 路 · 扫描 %d 路": u"CPU %s \u00b7 probe %d \u00b7 scan %d",
    # 设置区
    u"识别源": "Sources",
    u"总时限(秒)": "Budget(s)",
    u"启动时自动识别并登录": "Auto sign-in on start",
    u"保存": "Save",
    # 账号弹窗
    u"填一下账号": "Enter your account",
    u"账号": "Username",
    u"密码": "Password",
    u"保存并开始": "Save & Start",
    u"稍后再说": "Later",
    # 日志里的关键提示（只翻这几条，引擎原始输出保持原文）
    u"还没有账号。在弹出的窗口里填一下，填完自动开始。":
        "No account yet. Fill it in the popup and it starts automatically.",
    u"启动即用：1 秒后自动识别并进入保活":
        "Start-ready: detecting in 1s, then keep-alive.",
    u"设置已写入 config.ini": "Settings written to config.ini",
    u"缺组件：%s —— 双击 启动.cmd": "Missing: %s \u2014 double-click start.cmd",
    u"不探内网/品牌，只 3 个源、8 秒上限":
        "Safe mode: no intranet/brand, 3 sources, 8s cap",
}


def T(s):
    u"""按当前语言取文案。中文原文是 key，缺译就原样返回。"""
    if lang() == "zh":
        return s
    return _ZH2EN.get(s, s)


# ---------------------------------------------------------------------------
# 登录失败诊断报告（诊断.txt / diagnosis.txt）
#
#   设计原则（用户提的）：
#     第一段给结论 —— 翻译成人话，我该干什么
#     第二段给建议 —— 下一步具体怎么操作
#     第三段给技术细节 —— 发给开发者能看懂，账号已脱敏
#
#   我额外加了三道闸，因为"用户提的方案"在这里会漏：
#     1) 原始响应必须先洗一遍再落盘。表单回显、URL 参数、Cookie 都可能
#        带着密码 / 会话 token。只打码账号是不够的。
#     2) 文件名跟随语言，避免英文系统里冒出一个中文文件名。
#     3) 写到 BASE_DIR，不可写时退到用户目录 —— 装进 Program Files 时
#        cwd 不一定可写，写失败等于这个功能没有。
# ---------------------------------------------------------------------------

DIAG_TEXT = {
    "NETWORK_DOWN": (
        u"网络物理不通",
        u"请检查电脑是否连上了校园网 Wi-Fi，或者先随便打开一个网页看看能不能上网。",
        "No network link",
        "Check that this PC is connected to the campus Wi-Fi, then try opening any web page.",
    ),
    "AUTH_FAIL": (
        u"账号或密码没有被网关接受",
        u"网关明确拒绝了这次登录。点主界面的「改账号/密码」重新填一次，"
        u"注意区分字母 O 和数字 0、大小写。连续失败三次可能被临时锁定。",
        "Credentials rejected by the gateway",
        "The gateway refused this login. Click Account and re-enter it. "
        "Watch out for O vs 0 and letter case. Three failures in a row may lock the account.",
    ),
    "ACCOUNT_LOCKED": (
        u"账号被网关锁定或欠费",
        u"不是密码错，是账号状态不对（被锁 / 欠费 / 流量超限）。"
        u"去学校自助服务平台查一下账号状态，或直接找网络中心。",
        "Account locked, in arrears or over quota",
        "Not a wrong password \u2014 the account state is the problem. "
        "Check it on the campus self-service portal, or call the network centre.",
    ),
    "ONLINE_ALREADY": (
        u"这个账号/IP 已经在线了",
        u"不用重复登录。如果确实上不了网，先在自助平台把旧会话踢下线，再点「立即识别并登录」。",
        "This account/IP is already online",
        "No need to sign in again. If the network still does not work, "
        "kick the old session from the self-service portal, then click Detect & Sign In.",
    ),
    "GATEWAY_BUSY": (
        u"认证服务器没响应或过载",
        u"网络是通的，是认证服务器那边卡住了。等几分钟再试；一直这样就是学校侧的问题。",
        "Auth server not responding / overloaded",
        "The link is fine; the auth server is stuck. Retry in a few minutes. "
        "If it keeps happening it is a campus-side issue.",
    ),
    "UNKNOWN_PAGE": (
        u"认证页面结构变了，认不出来",
        u"学校可能换了新网关。把这份文件名整个发给作者，附一句「什么时候开始不行的」。",
        "Login page structure changed, unrecognised",
        "The campus may have switched gateways. Send this whole file to the author "
        "and mention when it stopped working.",
    ),
    "UNKNOWN": (
        u"没归类的失败",
        u"先重启软件试一次；还不行就把这份文件发给作者。",
        "Unclassified failure",
        "Restart the app once. If it still fails, send this file to the author.",
    ),
}

# 深澜的错误码。这张表是经验值，不是官方文档抄来的 ——
# 遇到不在表里的码，按关键词兜底，然后往这里补一行就行。
_SRUN_ERRCODE = {
    "E2531": "AUTH_FAIL",        # 用户不存在
    "E2532": "AUTH_FAIL",        # 密码错误（部分版本）
    "E2553": "AUTH_FAIL",        # 密码错误
    "E2611": "ACCOUNT_LOCKED",   # 账号被禁用
    "E2616": "ACCOUNT_LOCKED",   # 欠费
    "E2620": "ONLINE_ALREADY",   # 已经在线
    "E2621": "ACCOUNT_LOCKED",   # 流量/时长超限
    "E2833": "ACCOUNT_LOCKED",   # 账号被锁定
    "E2842": "AUTH_FAIL",        # 认证被拒绝
    "E2901": "GATEWAY_BUSY",     # 参数错误/服务异常
}

_KW_ONLINE = (u"已经在线", u"已在线", u"已登录", "already online",
              "ip_already_online", "already logged")
_KW_LOCKED = (u"欠费", u"锁定", u"禁用", u"超限", u"流量已用完",
              "suspend", "locked", "arrear", "quota")
_KW_AUTH = (u"密码错误", u"密码不正确", u"用户不存在", u"用户名或密码",
            u"账号或密码", u"认证失败", u"用户名不存在", u"密码有误",
            "invalid password", "wrong password", "auth failed",
            "login failed", "invalid user", "user not found")
_KW_BUSY = (u"服务器繁忙", u"系统繁忙", u"请稍后", u"服务不可用",
            "busy", "overload", "service unavailable", "try again later")
_KW_DOWN = (u"无法连接", u"连接超时", u"网络不可达", u"连接被拒绝",
            "timeout", "timed out", "connection refused", "unreachable",
            "name or service not known")


def classify_failure(raw="", status=None, err=""):
    u"""把人看不懂的响应归到 6 类里。优先错误码，其次关键词，最后看状态码。

    为什么不只靠关键词：深澜的响应是 `"error":"E2553"`，
    关键词匹配不到"密码错误"四个字（那句话在 error_msg 里，
    有的版本干脆不返回）。错误码是更稳的一手证据。
    """
    text = (raw or "") + " " + (err or "")
    low = text.lower()

    m = re.search(r"\bE(\d{4})\b", text)
    if m:
        code = "E" + m.group(1)
        if code in _SRUN_ERRCODE:
            return _SRUN_ERRCODE[code]

    for kw in _KW_ONLINE:
        if kw.lower() in low:
            return "ONLINE_ALREADY"
    for kw in _KW_LOCKED:
        if kw.lower() in low:
            return "ACCOUNT_LOCKED"
    for kw in _KW_AUTH:
        if kw.lower() in low:
            return "AUTH_FAIL"
    for kw in _KW_BUSY:
        if kw.lower() in low:
            return "GATEWAY_BUSY"
    for kw in _KW_DOWN:
        if kw.lower() in low:
            return "NETWORK_DOWN"

    if status in (401, 403):
        return "AUTH_FAIL"
    if status is not None and status >= 500:
        return "GATEWAY_BUSY"
    if status == -1:
        return "NETWORK_DOWN"
    return "UNKNOWN"


# 落盘前必须洗掉的：密码字段、会话票据、Cookie。
# 注意 password 只洗"值"，不洗字段名 —— 字段名本身能帮开发者定位。
_SECRET_RULES = (
    (re.compile(r"(?i)\b(password|passwd|pwd|pass|secret)=([^&\s\"'<>]+)"),
     r"\1=***"),
    (re.compile(r"(?i)(name=[\"']?password[\"']?[^>]{0,80}?value=[\"'])([^\"']+)"),
     r"\1***"),
    (re.compile(r"(?i)([\"'](?:password|passwd|pwd)[\"']\s*:\s*[\"'])([^\"']+)"),
     r"\1***"),
    (re.compile(r"(?i)(remebermecookie|remembermecookie|portal_token|jsessionid[\w\-]*)"
                r"=([^;,\s\"']+)"),
     r"\1=***"),
    (re.compile(r"(?i)\b(set-cookie|cookie):\s*([^\r\n]+)"),
     r"\1: ***"),
)


def _sanitize_raw(raw, limit=300):
    u"""洗掉密码和票据，再截断。顺序不能反 —— 先截断会把密钥切成半截更危险。"""
    s = raw or u""
    for pat, rep in _SECRET_RULES:
        try:
            s = pat.sub(rep, s)
        except Exception:
            pass
    # 账号也要打码：原始响应里常带 username=20230001，和密码同属凭据
    try:
        s = re.sub(r"(?i)\b(username|user|account|userid|user_name)=([^&\s\"'<>]+)",
                   lambda m: "%s=%s" % (m.group(1), mask_text(m.group(2))), s)
    except Exception:
        pass
    s = s.replace(u"\r\n", u"\n").strip()
    if len(s) > limit:
        s = s[:limit] + u"…(truncated)"
    return s or (u"（无原始响应）" if lang() == "zh" else "(no raw response)")


def build_diag_report(kind="", error_type="UNKNOWN", error_raw="",
                      timeline=None, gateway="", account="", extra=None):
    u"""生成诊断报告正文，返回 (filename, text)。不写盘，方便自检直接断言。"""
    et = error_type if error_type in DIAG_TEXT else "UNKNOWN"
    zh = lang() == "zh"
    reason = DIAG_TEXT[et][0] if zh else DIAG_TEXT[et][2]
    advice = DIAG_TEXT[et][1] if zh else DIAG_TEXT[et][3]

    tn = time.strftime("%Y-%m-%d %H:%M:%S")
    who = ENGINES.get(kind, {}).get("name") or kind or u"-"
    if not zh:
        who = {u"深澜 Srun 引擎": "Srun engine",
               u"石斧 / 中兴 ZX 引擎": "Shifu / ZTE ZX engine"}.get(who, "Srun engine")
    brand = APP_NAME if zh else _ZH2EN.get(APP_NAME, APP_NAME)

    if zh:
        lines = [
            "=" * 46,
            u"%s  登录失败诊断报告" % brand,
            u"生成时间：%s" % tn,
            "=" * 46,
            "",
            u"【第一部分：发生了什么？】",
            u"失败原因：%s" % reason,
            u"认证系统：%s" % who,
            "",
            u"【第二部分：我该怎么办？】",
            u"建议操作：%s" % advice,
            "",
            "-" * 46,
            u"【第三部分：技术细节】（求助开发者时，请复制这一整段）",
            "",
            u"1. 环境快照",
            u"   - 网关 IP：%s" % (gateway or u"未知"),
            u"   - 登录账号：%s（已打码）" % mask_text(account),
            u"   - 程序版本：%s" % VERSION,
            u"   - 报告类型：%s" % et,
            "",
            u"2. 运行时间线",
        ]
    else:
        lines = [
            "=" * 46,
            u"%s  Login Failure Report" % brand,
            u"Generated: %s" % tn,
            "=" * 46,
            "",
            u"[Part 1: What happened]",
            u"Reason  : %s" % reason,
            u"Engine  : %s" % who,
            "",
            u"[Part 2: What should I do]",
            u"Action  : %s" % advice,
            "",
            "-" * 46,
            u"[Part 3: Technical detail]  (copy this whole part when reporting)",
            "",
            u"1. Environment",
            u"   - Gateway IP : %s" % (gateway or "unknown"),
            u"   - Account    : %s (masked)" % mask_text(account),
            u"   - Version    : %s" % VERSION,
            u"   - Error type : %s" % et,
            "",
            u"2. Timeline",
        ]

    tl = timeline or []
    if not tl:
        lines.append(u"   [1] （无记录）" if zh else "   [1] (no records)")
    for i, step in enumerate(tl, 1):
        if isinstance(step, (tuple, list)):
            name = step[0] if len(step) > 0 else ""
            ok = step[1] if len(step) > 1 else ""
            ms = step[2] if len(step) > 2 else None
            seg = u"   [%d] %s" % (i, name)
            if ok:
                seg += u"：%s" % ok
            if ms is not None:
                seg += u"（%s ms）" % ms
            lines.append(seg)
        else:
            lines.append(u"   [%d] %s" % (i, step))

    lines += ["", u"3. 原始响应（已脱敏，最多 300 字）" if zh
              else "3. Raw response (sanitised, max 300 chars)",
              _sanitize_raw(error_raw, 300), ""]
    if extra:
        lines += [u"4. 附加信息" if zh else "4. Extra",
                  u"   %s" % _sanitize_raw(u"%s" % extra, 600), ""]

    lines += ["=" * 46,
              u"本文件不含密码明文；账号只保留前 2 后 3 位。" if zh
              else "This file contains no plain-text password; the account is masked.",
              "=" * 46]
    text = "\n".join(lines) + "\n"
    fname = (u"诊断.txt" if zh else "diagnosis.txt")
    return fname, text


def write_diag_report(kind="", error_type="UNKNOWN", error_raw="", timeline=None,
                      gateway="", account="", extra=None):
    u"""写诊断文件，返回路径；失败返回 None 并记日志（不抛异常）。

    写盘位置：先试 BASE_DIR，不可写再退用户目录。
    为什么要退：装进 Program Files 时 cwd 往往没有写权限，
    直接写会抛 PermissionError —— 用户看到的就是"点了没反应"。
    """
    fname, text = build_diag_report(kind, error_type, error_raw, timeline,
                                    gateway, account, extra)
    cands = [os.path.join(BASE_DIR, fname),
             os.path.join(os.path.expanduser("~"), fname)]
    for path in cands:
        try:
            # utf-8-sig：Windows 记事本不加 BOM 会把中文认成 ANSI，一片乱码
            with open(path, "w", encoding="utf-8-sig", newline="\r\n") as f:
                f.write(text)
            log(u"诊断报告已生成：%s" % path, "OK")
            return path
        except Exception:
            continue
    log(u"诊断报告写入失败（目录不可写）", "ERR")
    return None


# ---------------------------------------------------------------------------
# 单实例互斥（v9.14）
#
#   为什么必须有：双击两次会起两个面板，各自拉起一个引擎。
#   引擎有单实例锁，第二个抢不到会"唤醒"第一个并弹窗 ——
#   用户看到的就是"点一下冒出两个窗口、关掉一个另一个还在"。
#
#   为什么不用 pid 文件：进程被 taskkill /f 或硬崩之后 pid 文件留着，
#   下次启动误判"已有一个在跑"，用户只能自己去删文件。
#   Windows 命名互斥体 / POSIX flock 都是"进程死了锁自动释放"。
# ---------------------------------------------------------------------------

_INSTANCE = {"v": None, "why": ""}


def single_instance(name="AnonymousPortalPanel"):
    u"""拿单实例锁。返回 (ok, 说明)。ok=False 表示已经有一个在跑。"""
    if _INSTANCE["v"] is not None:
        return True, u"本进程已持锁"

    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateMutexW.restype = wintypes.HANDLE
            k32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL,
                                         wintypes.LPCWSTR]
            h = k32.CreateMutexW(None, True, u"Local\\%s" % name)
            err = ctypes.get_last_error()
            if not h:
                _INSTANCE["why"] = u"互斥体创建失败（%d）" % err
                return True, _INSTANCE["why"]        # 锁本身失败就别拦着用户
            if err == 183:                            # ERROR_ALREADY_EXISTS
                k32.CloseHandle(h)
                _INSTANCE["why"] = u"已经有一个在跑（命名互斥体被占用）"
                return False, _INSTANCE["why"]
            _INSTANCE["v"] = ("mutex", h, k32)
            return True, u"拿锁成功（命名互斥体）"
        except Exception as e:
            _INSTANCE["why"] = u"互斥体异常：%s" % e.__class__.__name__
            return True, _INSTANCE["why"]            # 同上，不因为锁坏掉就不让用

    try:
        import fcntl
        path = os.path.join(BASE_DIR, ".panel.lock")
        f = open(path, "a+")
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (IOError, OSError):
            f.close()
            _INSTANCE["why"] = u"已经有一个在跑（.panel.lock 被占用）"
            return False, _INSTANCE["why"]
        try:
            f.seek(0)
            f.truncate()
            f.write(u"%d\n" % os.getpid())
            f.flush()
        except Exception:
            pass
        _INSTANCE["v"] = ("flock", f)
        return True, u"拿锁成功（flock）"
    except Exception as e:
        _INSTANCE["why"] = u"flock 异常：%s" % e.__class__.__name__
        return True, _INSTANCE["why"]


def release_instance():
    got = _INSTANCE["v"]
    if not got:
        return
    try:
        if got[0] == "mutex":
            got[2].CloseHandle(got[1])
        else:
            got[1].close()
    except Exception:
        pass
    _INSTANCE["v"] = None


# ---------------------------------------------------------------------------
# 休眠唤醒守卫（v9.14）
#
#   用户提的根因是"time.sleep 在系统休眠时暂停，唤醒后瞬间到期，多线程一起炸"。
#   这句话一半对一半不对，必须说清楚：
#
#     Windows 的 Sleep() 在 S3 挂起期间是**停摆**的，唤醒后接着睡完剩余时间
#     —— 所以单纯 time.sleep(300) 不会瞬间到期，不会自己造成雪崩。
#
#     真正的雪崩源是**用墙钟算差值**：`if time.time() - last > 300: 重连`。
#     挂起一小时，墙钟跳了一小时，唤醒后所有线程同时判定"该动了"。
#
#     第二个真实雪崩源是**进程重启**：好几个线程同时从 sleep 返回，
#     各自判定离线、各自发一次登录请求。
#
#   所以守卫要同时看两个钟：
#     单调钟多走了     -> QPC 含挂起时间（部分平台/硬件）
#     墙钟-单调钟 > 0  -> QPC 停摆，但墙钟在走
#   任一命中都算"刚才被挂起过"。只用 monotonic 会漏第二种。
#
#   命中之后不是"加个随机 sleep 就完事"——那只是把并发推后 3~8 秒。
#   真正要做的是**让这一轮动作作废**：返回 True，调用方直接跳过本次重连，
#   等下一轮再说。抖动只用来错开多个线程的下一轮。
# ---------------------------------------------------------------------------

class AwakeGuard(object):
    u"""休眠唤醒检测。所有长周期线程都该用它代替裸 time.sleep。"""

    def __init__(self, stall=8.0, jitter=(3.0, 8.0)):
        self.stall = float(stall)
        self.jitter_range = jitter
        self._lock = threading.Lock()
        self.wake_count = 0
        self.last_gap = 0.0
        self.next_jitter = 0.0

    def sleep(self, seconds):
        u"""睡 seconds 秒。返回 True = 刚从休眠回来，这一轮不要执行重连。"""
        w0 = time.time()
        m0 = time.monotonic()
        budget = float(seconds)
        while True:
            mono_left = budget - (time.monotonic() - m0)
            if mono_left <= 0:
                break
            time.sleep(min(1.0, max(0.05, mono_left)))
        w1 = time.time()
        m1 = time.monotonic()
        wall = w1 - w0
        mono = m1 - m0
        # 判据一：单调钟也会跳（QPC 计入了挂起）
        jump1 = mono - budget
        # 判据二：墙钟比单调钟多走的那一截 = 挂起时长（QPC 停摆）
        jump2 = wall - mono
        gap = max(jump1, jump2)
        if gap > self.stall:
            self._on_wakeup(gap)
            return True
        return False

    def _on_wakeup(self, gap):
        with self._lock:
            self.wake_count += 1
            self.last_gap = gap
            lo, hi = self.jitter_range
            self.next_jitter = random.uniform(lo, hi)
            j = self.next_jitter
            n = self.wake_count
        try:
            log(u"检测到休眠唤醒（挂起约 %.0f 秒），本次动作作废，"
                u"下一轮错开 %.1f 秒" % (gap, j), "WARN")
        except Exception:
            pass
        boot(u"[WAKE] #%d gap=%.0fs jitter=%.1fs" % (n, gap, j))

    def jitter_now(self):
        u"""取一个当前该用的抖动值（多个线程共享同一个，避免叠加）。"""
        with self._lock:
            return self.next_jitter

    def quick_jitter(self, lo=3.0, hi=8.0):
        u"""一次性抖动，用于已经确认要动作、但需要错开的场合。"""
        return random.uniform(lo, hi)


# 全局共用一个守卫：所有长周期线程看同一份"刚才有没有被挂起"
AWAKEN = AwakeGuard()


# ---------------------------------------------------------------------------
# 在线判定 / 心跳保活 / 磁力通路探测（v9.13）
# ---------------------------------------------------------------------------

# 专为 Captive Portal 设计的 204 端点。选它们而不是"打开百度看看"，
# 因为这几个地址的正确答案是固定的：204 + 空正文。
# 被劫持时网关会给你 302 或 200+认证页 —— 那就是"离线"的确定信号。
PROBE_204 = [
    ("http://connect.rom.miui.com/generate_204", u"小米"),
    ("http://connectivitycheck.platform.hicloud.com/generate_204", u"华为"),
    ("http://wifi.vivo.com.cn/generate_204", u"vivo"),
    ("http://connectivitycheck.gstatic.com/generate_204", u"Google"),
]

# 心跳地址：国内、低负载、几乎不可能挂
HEARTBEAT_URLS = ("http://www.baidu.com/", "http://www.qq.com/",
                  "http://www.163.com/")


def is_online(timeout=4.0, probes=None):
    u"""三重校验判定"我现在到底通不通"。

    为什么不能用 ping：锐捷/深澜这类 Portal 不是物理断网，
    而是网关在应用层把所有 80/443 重定向到认证页。ping 照样通，
    会给你"网络正常"的错觉，于是保活逻辑永远不触发重连。

    三重校验，缺一不可：
      1) 状态码必须是 204
      2) 正文必须为空（防"200 + 其实是认证页"）
      3) 跳转目标不能是内网地址（防 204 端点被 DNS 劫持到网关）

    返回 (online, 源名, 劫持目标或空)。
    http_probe 本身不跟随跳转，所以这里天然满足 allow_redirects=False ——
    这正是最关键的一条：一旦跟随，客户端会默默跳到认证页并回 200。
    """
    hijack = ""
    for url, name in (probes or PROBE_204):
        r = http_probe(url, timeout=timeout, max_body=2048)
        if r["err"]:
            continue
        if r["status"] == 204 and not (r["body"] or "").strip():
            loc = (r["headers"].get("location") or "")
            try:
                h = urllib.parse.urlparse(loc).hostname or ""
            except Exception:
                h = ""
            if loc and h and is_private_host(h):
                hijack = hijack or loc
                continue
            return True, name, ""
        if r["status"] in REDIRECT_CODES:
            loc = r["headers"].get("location") or ""
            hijack = hijack or loc or url
        elif r["status"] == 200 and (r["body"] or "").strip():
            hijack = hijack or url
        elif r["status"] >= 500:
            continue
    return False, "", hijack


def heartbeat(timeout=5.0):
    u"""发一个真实 GET，制造一点流量，防 Idle Timeout。

    为什么要它：认证引擎只管"登进去"，不产生任何流量。
    锐捷的 Idle Timeout 缺省 15 分钟（官方文档口径），
    挂机不动就会被当成空闲会话踢掉 —— 这就是"长时间无流量掉线"。

    为什么用 GET 不用 HEAD：有些服务器对 HEAD 回 405，
    而且 GET 更像正常浏览器。只读前 512 字节就断开。
    为什么必须伪装 UA：部分 DPI 会拦脚本默认 UA。
    """
    for url in HEARTBEAT_URLS:
        r = http_probe(url, timeout=timeout, max_body=512, ua=DEFAULT_UA)
        if not r["err"] and r["status"] < 500:
            return True, r["ms"]
    return False, 0


class KeepAlive(threading.Thread):
    u"""保活/掉线重连的状态机。

    ONLINE  ──探测通过──> 继续睡；累计到 hb_interval 顺手发一次心跳
       │
       └─连续 2 次探测失败─> OFFLINE ──回调 on_offline──> 外部执行重登

    为什么"连续 2 次"才算掉线：单次 204 超时可能只是网关抖一下，
    立刻重登反而会给网关制造压力，甚至触发风控锁号。
    """

    def __init__(self, on_state=None, on_offline=None, on_heartbeat=None,
                 probe_interval=60, hb_interval=180, timeout=4.0, on_tick=None):
        threading.Thread.__init__(self)
        self.daemon = True
        self.on_state = on_state
        self.on_offline = on_offline
        self.on_heartbeat = on_heartbeat
        # on_tick：每轮探测结束都回调一次（不论状态变没变）。
        # 没有它，UI 拿不到"下一次什么时候校验"，只能自己猜个固定秒数 ——
        # 猜的那份一旦和实际脱节，倒计时就永远停在 0，看起来像卡死。
        self.on_tick = on_tick
        self.probe_interval = max(15, int(probe_interval))
        self.hb_interval = max(self.probe_interval, int(hb_interval))
        self.timeout = timeout
        self._stop = threading.Event()
        self.state = "INIT"
        self.misses = 0
        self._hb_acc = 0
        self.hb_count = 0
        self.last_hijack = ""

    def stop(self):
        self._stop.set()

    def alive(self):
        return not self._stop.is_set()

    def run(self):
        while not self._stop.is_set():
            try:
                ok, src, hij = is_online(self.timeout)
            except Exception:
                ok, src, hij = False, "", ""
            if self._stop.is_set():
                break
            if ok:
                self.misses = 0
                self.last_hijack = ""
                if self.state != "ONLINE":
                    self.state = "ONLINE"
                    self._emit("ONLINE", src, "")
                self._hb_acc += self.probe_interval
                if self._hb_acc >= self.hb_interval:
                    self._hb_acc = 0
                    try:
                        hb_ok, ms = heartbeat(self.timeout)
                        self.hb_count += 1
                        if self.on_heartbeat:
                            self.on_heartbeat(hb_ok, ms)
                    except Exception:
                        pass
            else:
                self.misses += 1
                self.last_hijack = hij
                if self.misses >= 2:
                    self.misses = 0
                    if self.state != "OFFLINE":
                        self.state = "OFFLINE"
                        self._emit("OFFLINE", "", hij)
                    if self.on_offline:
                        try:
                            self.on_offline(hij)
                        except Exception:
                            pass
            # v9.18：每轮都报一次"我探完了，下一次在 X 秒后"。
            # 只靠 on_state 的话，ONLINE 状态不变就一个回调都不发，
            # 调用方的倒计时减到 0 之后再也收不到更新 ——
            # 那就是用户报的"联网待机 · 0 秒后校验"卡死。
            if self.on_tick:
                try:
                    self.on_tick(ok, src, time.monotonic() + self.probe_interval)
                except Exception:
                    pass
            # v9.14：不再用裸 Event.wait —— 用唤醒守卫，睡完顺带判断
            # "刚才是不是被挂起过"。命中就本轮作废，先错开再进下一轮。
            if AWAKEN.sleep(self.probe_interval):
                j = AWAKEN.jitter_now()
                if j > 0:
                    self._stop.wait(j)
                continue

    def _emit(self, st, src, hij):
        if self.on_state:
            try:
                self.on_state(st, src, hij)
            except Exception:
                pass


# ---------------- 磁力（BT）通路探测 ----------------
# 校园网封 BT 不是靠端口，而是 DPI 认协议特征。所以分层验：
# 端口号改了照样连不上 => 说明封的是内容，不是端口。
BT_UDPMAGIC = 0x41727101980          # UDP Tracker 协议连接 ID
BT_DHT_PING = (b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping"
               b"1:t2:aa1:y1:qe")     # 最小合法 KRPC ping

# 【v9.21 重写】原来每层只测一个公共节点，这是个硬伤：
#   · tracker.opentrackr.org / router.bittorrent.com 这类公共节点
#     本身常年挂着或者换域名，DNS 都解析不出来
#   · 节点自己挂了 = 你探测失败 = 程序判"被封"，但你 BitComet 明明在跑
# 这就是"检测失效"的真正原因 —— 不是网络封了，是探针本身哑了。
# 现在每层给 4 个端点，只要有一个回应就算这层是通的。
BT_TRACKERS = (
    ("tracker.opentrackr.org", 1337),
    ("open.demonii.com", 1337),
    ("tracker.openbittorrent.com", 6969),
    ("exodus.desync.com", 6969),
)
BT_DHT_ROUTERS = (
    ("router.bittorrent.com", 6881),
    ("dht.transmissionbt.com", 6881),
    ("router.utorrent.com", 6881),
    ("dht.libtorrent.org", 25401),
)


def _udp_exchange(host, port, payload, timeout):
    u"""发一个 UDP 包等回应。返回 (ok, note, rtt_ms)。"""
    t0 = time.time()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
        if not infos:
            return False, u"DNS 无结果", 0
        addr = infos[0][4]
        s.sendto(payload, addr)
        data, _ = s.recvfrom(2048)
        return True, u"%d 字节" % len(data), int((time.time() - t0) * 1000)
    except socket.timeout:
        return False, u"超时（包被丢弃）", int((time.time() - t0) * 1000)
    except socket.gaierror:
        return False, u"DNS 解析失败", 0
    except Exception as e:
        return False, u"%s" % e.__class__.__name__, int((time.time() - t0) * 1000)
    finally:
        try:
            s.close()
        except Exception:
            pass


def _layer_probe(endpoints, payload, timeout):
    u"""对一组端点逐个试。返回 (命中数, 总数, 明细, 最好 rtt)。

    判据刻意放宽成"有一个回应就算通"：公共节点的可用性远低于网络本身，
    要求全通等于把节点的运维问题算成你学校封网。
    """
    hits = 0
    rows = []
    best_ms = 0
    for host, port in endpoints:
        ok, note, ms = _udp_exchange(host, port, payload, timeout)
        rows.append((u"%s:%d" % (host, port), ok, note, ms))
        if ok:
            hits += 1
            if ms and (best_ms == 0 or ms < best_ms):
                best_ms = ms
    return hits, len(endpoints), rows, best_ms


def _is_private_ip(ip):
    if not ip:
        return False
    if (ip.startswith("10.") or ip.startswith("192.168.")
            or ip.startswith("169.254.") or ip.startswith("127.")):
        return True
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except Exception:
            return False
    return False


def _nat_profile():
    u"""看一眼本机在不在 NAT 后面。纯本地读取，不发包。

    【为什么要看这个】"能跑但慢"最典型的原因不是被封，是**没有公网 IP**：
    BT 靠的是互相连，你连得出去、别人连不进你，能建立的连接数就少一大截，
    上传也拿不到对等回报（tit-for-tat 被 choke），于是下载一路趴着。
    这跟"封没封"是两个完全不同的结论，不能混着说。
    """
    info = {"local": u"", "private": False, "gw": u"", "note": u""}
    try:
        info["gw"] = default_gateway() or u""
    except Exception:
        pass
    # 取"默认出口网卡"的地址。UDP connect 只在内核里选一次路由，
    # 不真的发包 —— 比 gethostname() 靠谱得多：
    # 容器和多网卡机器上 hostname 经常解析不出东西，或者给出虚拟网卡。
    for target in ((u"223.5.5.5", 53), (u"8.8.8.8", 53)):
        try:
            sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sk.connect(target)
                ip = sk.getsockname()[0]
            finally:
                sk.close()
            if ip and not ip.startswith("127."):
                info["local"] = ip
                break
        except Exception:
            continue
    # 再兜一层：hostname 解析
    if not info["local"]:
        try:
            cands = []
            for it in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip = it[4][0]
                if ip and not ip.startswith("127."):
                    cands.append(ip)
            for ip in cands:
                if _is_private_ip(ip):
                    info["local"] = ip
                    break
            if not info["local"] and cands:
                info["local"] = cands[0]
        except Exception:
            pass
    info["private"] = _is_private_ip(info["local"])
    if info["local"].startswith("169.254."):
        info["note"] = (u"本机地址 %s 是 169.254 开头的链路本地地址 —— "
                        u"意思是没从网关拿到 DHCP 地址，网络本身就没通，"
                        u"这时候测 BT 没有意义。" % info["local"])
    elif info["private"]:
        info["note"] = (u"本机在私网段（%s），网关 %s —— 大概率没有公网 IP。"
                        u"BT 只能主动连出，对端连不进来，连接数和上传回报都要打折。"
                        % (info["local"] or u"?", info["gw"] or u"?"))
    elif info["local"]:
        info["note"] = u"本机地址 %s 看着不在私网段（也可能只是校园网内部路由）。" % info["local"]
    return info


def magnet_probe(timeout=4.0):
    u"""分层判断"磁力/BT 通路有没有被校园网封"。

    从轻到重：普通 TCP -> UDP Tracker -> DHT。哪一层开始断，
    就说明封禁发生在哪一层 —— 比一句"BT 被封了"有用得多。

    【v9.21】新增两件事：
      · 每层 4 个端点、命中即可，避免"探针自己哑了"被误判成封网
      · 加一层 NAT 判定。**"能跑但慢"和"被封"是两种结论**，
        前者是拓扑问题，后者是策略问题，处理方式完全不同。

    返回 dict：verdict / steps / text / nat / hits。
    """
    steps = []
    hits = {}

    # L0 本机地址与 NAT（纯本地，先给出来，后面结论要引用）
    nat = _nat_profile()
    steps.append((u"L0", u"本机地址 / NAT", True,
                  u"%s  网关 %s" % (nat["local"] or u"?", nat["gw"] or u"?"), 0))

    # L1 普通 TCP：先排除"整个网都断了"
    t0 = time.time()
    try:
        c = socket.create_connection(("223.5.5.5", 443), timeout=timeout)
        c.close()
        steps.append((u"L1", u"普通 TCP 出站", True, u"通",
                      int((time.time() - t0) * 1000)))
        tcp_ok = True
    except Exception as e:
        steps.append((u"L1", u"普通 TCP 出站", False,
                      u"%s" % e.__class__.__name__, int((time.time() - t0) * 1000)))
        tcp_ok = False

    if not tcp_ok:
        return {"verdict": "NET_DOWN", "steps": steps, "nat": nat, "hits": {},
                "text": u"整个网都不通，先解决认证/连接，再谈 BT。"}

    # L2 UDP Tracker：BT 最外层，客户端启动第一个包
    pkt = struct.pack(">QII", BT_UDPMAGIC, 0, 0x5A5A)
    tr_hit, tr_all, tr_rows, tr_ms = _layer_probe(BT_TRACKERS, pkt, timeout)
    hits["tracker"] = (tr_hit, tr_all)
    tr_ok = tr_hit > 0
    steps.append((u"L2", u"UDP Tracker", tr_ok,
                  u"%d/%d 个回应" % (tr_hit, tr_all) if tr_ok
                  else u"%d 个全超时" % tr_all, tr_ms))

    # L3 DHT：磁力链接靠它找 peer，被封则磁力基本废掉
    dh_hit, dh_all, dh_rows, dh_ms = _layer_probe(BT_DHT_ROUTERS, BT_DHT_PING, timeout)
    hits["dht"] = (dh_hit, dh_all)
    dh_ok = dh_hit > 0
    steps.append((u"L3", u"DHT（KRPC ping）", dh_ok,
                  u"%d/%d 个回应" % (dh_hit, dh_all) if dh_ok
                  else u"%d 个全超时" % dh_all, dh_ms))

    res = {"steps": steps, "nat": nat, "hits": hits,
           "tracker_rows": tr_rows, "dht_rows": dh_rows}

    if tr_ok and dh_ok:
        if nat.get("private"):
            res["verdict"] = "THROTTLED"
            res["text"] = (
                u"BT 通路是开的：Tracker %d/%d、DHT %d/%d 都有回应，"
                u"说明没有按协议特征封。你 BitComet 能跑、只是慢，跟这个结果是一致的。\n"
                u"慢的原因大概率在拓扑而不在封禁：%s\n"
                u"可试的顺序：① 路由器给本机做 BT 端口的端口映射（UPnP 也行），"
                u"② 别限制上传，BT 是上传换下载，上行被掐住下载就上不去，"
                u"③ 换热门种子的冷门时段，④ 确认启用 uTP 而不是只走 TCP。"
                % (tr_hit, tr_all, dh_hit, dh_all, nat.get("note", u"")))
        else:
            res["verdict"] = "OPEN"
            res["text"] = (u"BT 通路看起来是开的：Tracker %d/%d、DHT %d/%d 都有回应，"
                           u"本机也不像在 NAT 后面。还慢的话就是种子本身没什么人做种。"
                           % (tr_hit, tr_all, dh_hit, dh_all))
    elif not tr_ok and not dh_ok:
        res["verdict"] = "BLOCKED"
        res["text"] = (u"UDP 侧的 BT 流量大概率被拦了：%d 个 Tracker 和 %d 个 DHT 节点全超时。"
                       u"换端口仍然如此，基本可以确认是按协议特征丢包，不是端口问题。\n"
                       u"注意：也可能是这一刻 UDP 整个出不去（网关限了非 53 端口的 UDP），"
                       u"那就不是针对 BT 的封禁。"
                       % (tr_all, dh_all))
    elif not tr_ok:
        res["verdict"] = "TRACKER_BLOCKED"
        res["text"] = (u"Tracker 全没回（%d 个）、DHT 还有 %d/%d 回应。"
                       u"这种情况磁力链接反而更容易成（靠 DHT 找 peer），"
                       u".torrent 文件可能拿不到 peer 列表。"
                       % (tr_all, dh_hit, dh_all))
    else:
        res["verdict"] = "DHT_BLOCKED"
        res["text"] = (u"DHT 全没回（%d 个）、Tracker 还有 %d/%d 回应。"
                       u"磁力链接会很难找 peer，.torrent 文件反而能用。\n"
                       u"先别急着认封：%d 个公共 DHT 路由同时挂掉的概率不低，"
                       u"过十分钟再测一次，或者翻 BitComet 自己的 DHT 日志对一下。"
                       % (dh_all, tr_hit, tr_all, dh_all))
    return res


def _dwidth(s):
    u"""按"终端显示宽度"算长度：中文占 2 格，ASCII 占 1 格。
    直接 len() 排列会错位 —— %-18s 数的是字符数，不是格数。"""
    import unicodedata
    n = 0
    for ch in s or u"":
        n += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return n


def _dpad(s, width):
    s = s or u""
    return s + u" " * max(0, width - _dwidth(s))


def magnet_report(res):
    u"""把 magnet_probe 的结果排成能直接贴给人看的多行文本。

    【v9.21】多两段：每个端点的逐个结果（证明"不是我没测，是它没回"），
    以及 NAT 那一段（"能跑但慢"的真正落点）。只给一句结论的话，
    用户没法判断这个结论该不该信。
    """
    lines = []
    for tag, name, ok, note, ms in res.get("steps") or []:
        lines.append(u"  [%s] %s%s  %s%s"
                     % (tag, _dpad(name, 20), u"OK  " if ok else u"FAIL", note,
                        (u"  %dms" % ms) if ms else u""))

    # 逐个端点明细：全挂的时候最需要看这个
    for key, title in (("tracker_rows", u"Tracker 明细"),
                       ("dht_rows", u"DHT 明细")):
        rows = res.get(key) or []
        if not rows:
            continue
        lines.append(u"  %s：" % title)
        for host, ok, note, ms in rows:
            lines.append(u"    %s %s%s%s"
                         % (u"✓" if ok else u"×", _dpad(host, 34),
                            note, (u"  %dms" % ms) if ms else u""))

    nat = res.get("nat") or {}
    if nat.get("note"):
        lines.append(u"  NAT：%s" % nat["note"])
    lines.append(u"  结论：%s" % res.get("text", u"-"))
    return u"\n".join(lines)


def doctor():
    u"""启动体检：把"能不能起来"的每一环都验一遍，结果写文件，用户直接发我。"""
    lines = []

    def say(ok, name, detail=""):
        lines.append(u"[%s] %-22s %s" % (u"OK  " if ok else u"FAIL", name, detail))
        print(lines[-1])

    # ---- 归因两分法：环境侧 / 程序侧，分开列 ----
    # 只凭系统版本就定案是错的。前面两轮的教训：
    #   · "(x86)" 把 for /f 括号截断      —— 是脚本问题，不是系统问题
    #   · "py -3" 被引号包成文件           —— 是脚本问题，不是系统问题
    # 所以体检先把两侧的事实都摆出来，再谈结论。
    def section(title):
        lines.append(u"")
        lines.append(u"======== %s ========" % title)
        print(lines[-1])

    section(u"环境侧（系统 / 位数 / 编码，改不了，只能适配）")
    try:
        if os.name == "nt":
            v = sys.getwindowsversion()
            name = u"Windows"
            if v.major == 6 and v.minor == 1:
                name = u"Windows 7"
            elif v.major == 6 and v.minor == 2:
                name = u"Windows 8"
            elif v.major == 6 and v.minor == 3:
                name = u"Windows 8.1"
            elif v.major == 10:
                # Win10 与 Win11 都是 10.0，只能靠 build 分
                name = u"Windows 11" if v.build >= 22000 else u"Windows 10"
            say(True, u"系统", u"%s %d.%d.%d" % (name, v.major, v.minor, v.build))
        else:
            say(True, u"系统", u"%s %s" % (u"非 Windows", sys.platform))
    except Exception as e:
        say(False, u"系统", u"读不出来：%s" % e)
    try:
        if os.name == "nt":
            # 64 位机器上跑 32 位进程时 ARCHITECTURE 报 x86，
            # 必须再看 ARCHITEW6432，否则会把 64 位系统写成 32 位。
            wide = (os.environ.get("PROCESSOR_ARCHITEW6432")
                    or os.environ.get("PROCESSOR_ARCHITECTURE", ""))
            say(True, u"系统位数", u"%d 位" % (64 if wide.upper() in ("AMD64", "ARM64") else 32))
        else:
            import platform as _pf
            say(True, u"系统位数", _pf.machine())
    except Exception as e:
        say(False, u"系统位数", u"%s" % e)
    say(True, u"解释器位数", u"%d 位" % (64 if sys.maxsize > 2 ** 32 else 32))
    try:
        import locale
        say(True, u"编码", u"stdout=%s  fs=%s  locale=%s"
            % (getattr(sys.stdout, "encoding", "?"),
               sys.getfilesystemencoding(),
               locale.getpreferredencoding(False)))
    except Exception:
        pass
    try:
        if os.name == "nt":
            import ctypes
            say(True, u"代码页", u"ACP=%d  OEMCP=%d  ConsoleCP=%d"
                % (ctypes.windll.kernel32.GetACP(),
                   ctypes.windll.kernel32.GetOEMCP(),
                   ctypes.windll.kernel32.GetConsoleOutputCP()))
    except Exception:
        pass

    section(u"程序侧（解释器 / 依赖 / 文件，可修）")
    say(True, u"Python", sys.version.split()[0] + u"  " + sys.executable)
    say(True, u"工作目录", BASE_DIR)
    try:
        import tkinter
        r = tkinter.Tk()
        r.withdraw()
        r.destroy()
        say(True, u"tkinter", u"可建窗口")
    except Exception as e:
        say(False, u"tkinter", u"%s（缺 Tcl/Tk，重装 Python 时勾 tcl/tk）" % e)
    st = dep_status()
    for mod, desc in ENGINE_DEPS:
        say(st[mod], mod, desc)
    try:
        cfg = load_cfg()
        say(True, u"config.ini", u"账号=%s 属地=%s" % (mask_text(cfg["account"]["username"]),
                                                      cfg["detect"].get("province", u"-")))
    except Exception as e:
        say(False, u"config.ini", u"%s" % e)
    try:
        gw = default_gateway()
        say(bool(gw), u"默认网关", gw or u"没读到")
        if gw:
            say(True, u"网关 MAC", arp_table().get(gw, u"ARP 里没有（先 ping）"))
    except Exception as e:
        say(False, u"默认网关", u"%s" % e)
    try:
        c = oui_table_size()
        say(c[6] > 0, u"厂商库", u"24位 %d / 28位 %d / 36位 %d" % (c[6], c[7], c[9]))
    except Exception as e:
        say(False, u"厂商库", u"%s" % e)
    for eng, fn in ((u"深澜", "engines/srun/SrunAuth.py"), (u"石斧", "engines/shifu/ShifuAuth.py")):
        p_ = os.path.join(BASE_DIR, fn)
        say(os.path.exists(p_), u"引擎 " + eng, fn)
    try:
        socket.create_connection(("www.gov.cn", 80), timeout=3).close()
        say(True, u"外网 TCP", u"通")
    except Exception as e:
        say(False, u"外网 TCP", u"%s" % e)
    lines.append(u"")
    lines.append(u"【归因提示】上面两段要一起看：环境侧不对就适配环境，"
                 u"程序侧不对就改程序。")
    lines.append(u"别只凭「系统是 Win7」就认定跑不了 —— 那往往是另一回事。")
    print(lines[-1])

    out = os.path.join(BASE_DIR, u"启动诊断.txt")
    try:
        with open(out, "w", encoding="utf-8") as f:
            f.write(u"匿名者 启动诊断  %s\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
            f.write(u"\n".join(lines))
        print(u"\n已写入：%s" % out)
    except Exception:
        pass
    return 0 if all(not x.startswith(u"[FAIL") for x in lines) else 1


def main():
    # Windows 控制台自己会按代码页处理中文，硬改 utf-8 反而会花屏；
    # 只补 errors=replace，保证任何字符都不会把程序打崩。
    try:
        if os.name != "nt":
            sys.stdout.reconfigure(encoding="utf-8")
        else:
            sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass

    safe_stdio()
    boot(u"==== 启动 %s ====" % VERSION)
    guard = install_crash_guard(25)

    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--detect", action="store_true", help=u"只识别不启动")
    ap.add_argument("--json", action="store_true", help=u"JSON 输出")
    ap.add_argument("--auto", action="store_true", help=u"识别后自动拉起引擎")
    ap.add_argument("--run", choices=["srun", "shifu"], help=u"强制指定引擎")
    ap.add_argument("--panel", choices=["srun", "shifu"],
                    help=u"打开引擎自带完整面板（多账号/CSV/设置/统计）")
    ap.add_argument("--sync", choices=["srun", "shifu"], help=u"同步账号到引擎配置")
    ap.add_argument("--autostart", choices=["on", "off"],
                    help=u"开关开机自启（写 HKCU Run 项）")
    ap.add_argument("--selftest", action="store_true", help=u"本地假门户自检")
    ap.add_argument("--province", default="", help=u"属地，如 重庆")
    ap.add_argument("--portal", default="", help=u"手动指定门户地址")
    ap.add_argument("--source-ip", default="", help=u"绑定出口网卡 IP")
    ap.add_argument("--gateway", default="", help=u"指定网关，如 10.21.1.1 或 10.21.1.1:8080")
    ap.add_argument("--scan", action="store_true", help=u"开内网 /24 扫描（慢，约 6 秒）")
    ap.add_argument("--no-intranet", action="store_true", help=u"跳过网关/ARP 探测")
    ap.add_argument("--dep", action="store_true", help=u"只看依赖是否齐全")
    ap.add_argument("--brand", action="store_true",
                    help=u"只做品牌识别：MAC OUI / SSDP / SNMP / HTTP")
    ap.add_argument("--no-ssdp", action="store_true", help=u"禁用 SSDP 探测")
    ap.add_argument("--no-snmp", action="store_true", help=u"禁用 SNMP 探测")
    ap.add_argument("--oui-update", action="store_true",
                    help=u"下载厂商库（manuf + IEEE 三个 CSV），失败自动跳过")
    ap.add_argument("--oui-slow", action="store_true",
                    help=u"连 IEEE oui.txt（4~5MB，很慢）一起拉")
    ap.add_argument("--budget", type=float, default=0,
                    help=u"识别总时限（秒），默认 30；0=不限")
    ap.add_argument("--safe-start", action="store_true",
                    help=u"安全模式：只开面板，不探内网、不探品牌")
    ap.add_argument("--doctor", action="store_true", help=u"启动体检，逐项打印并写日志")
    ap.add_argument("--diag", action="store_true",
                    help=u"生成诊断包（认证失败时跑这个，把生成的 txt 发出来）")
    ap.add_argument("--gui", action="store_true",
                    help=u"打开 Tk 图形面板（日常用 启动.cmd 的控制台版）")
    ap.add_argument("--tui", action="store_true", help=u"打开控制台面板（同 启动.cmd）")
    ap.add_argument("--mac", default="", help=u"查一个 MAC 的厂商，如 28:6F:B9:11:22:33")
    ap.add_argument("--offline", action="store_true", help=u"--mac 时只查本地库，不联网")
    ap.add_argument("--online", action="store_true", help=u"--mac 时强制联网查（默认就联网）")
    ap.add_argument("--timeout", type=float, default=0, help=u"探测超时")
    ap.add_argument("--limit", type=int, default=0, help=u"探测源数量")
    ap.add_argument("--self-domain", default="", help=u"自建域名体检，逗号分隔")
    ap.add_argument("--account", default="", help=u"账号（仅本次运行）")
    ap.add_argument("--password", default="", help=u"密码（仅本次运行）")
    ap.add_argument("--no-banner", action="store_true")
    args = ap.parse_args()

    if args.brand:
        cfg_b = load_cfg()
        gw = args.gateway or cfg_b["advanced"].get("gateway", "") or default_gateway()
        if not gw:
            print(u"没拿到默认网关。用 --gateway 10.21.1.1 指定一个再试。")
            return 1
        t_b = args.timeout or float(cfg_b["detect"].get("timeout", "5") or 5)
        ident = router_identity(gw, timeout=t_b,
                                source_ip=args.source_ip or cfg_b["advanced"].get("source_ip", ""),
                                use_ssdp=not args.no_ssdp, use_snmp=not args.no_snmp,
                                online_oui=(cfg_b["advanced"].get("online_oui", "0") == "1"
                                            or args.online))
        print(u"=" * 60)
        print(u"  匿名者 · 路由器品牌识别  %s" % VERSION)
        print(u"=" * 60)
        print(u"  网关        : %s" % ident["gateway"])
        print(u"  网关 MAC    : %s" % (ident["mac"] or u"(ARP 里没有，先 ping 一次再读)"))
        print(u"  MAC 厂商    : %s" % (ident["oui_brand"] or u"(厂商库没这条)"))
        print(u"  HTTP 标题   : %s" % (ident.get("http_title") or u"-"))
        print(u"  SSDP 自述   : %s %s" % (ident["ssdp_brand"] or u"-",
                                          (u"/ " + ident["ssdp_evidence"]) if ident["ssdp_evidence"] else u""))
        print(u"  SNMP sysDescr: %s" % (ident["snmp_descr"] or u"-"))
        print(u"  HTTP 指纹   : %s" % (ident["http_brand"] or u"-"))
        print(u"  " + u"-" * 56)
        print(u"  结论        : %s" % (ident["brand"] or u"没认出来"))
        print(u"  依据        : %s" % (ident["source"] or u"四条线都没命中"))
        c = oui_table_size()
        print(u"  厂商库      : 24位 %d / 28位 %d / 36位 %d 条" % (c[6], c[7], c[9]))
        print(u"  探测过的线  : %s" % u", ".join(ident["tried"]))
        return 0 if ident["brand"] else 2

    if args.mac:
        mac = args.mac.strip()
        h = re.sub(r"[^0-9A-Fa-f]", "", mac).lower()
        if len(h) < 6:
            print(u"MAC 至少要 3 字节，比如 28:6F:B9")
            return 1
        print(u"=" * 60)
        print(u"  匿名者 · MAC 厂商查询")
        print(u"=" * 60)
        print(u"  MAC        : %s" % mac)
        v_off = oui_vendor(mac)
        c = oui_table_size()
        print(u"  本地库     : %s（24位 %d / 28位 %d / 36位 %d 条）"
              % (v_off or u"没这条", c[6], c[7], c[9]))
        if not v_off and not args.offline:
            r_ = oui_online(mac)
            if r_.get("ok"):
                print(u"  在线查询   : %s   [%s]" % (r_["vendor"], r_["src"]))
                if r_.get("country"):
                    print(u"  国家/地区  : %s" % r_["country"])
                if r_.get("type"):
                    print(u"  注册块     : %s  %s" % (r_["type"], r_.get("block", "")))
            else:
                print(u"  在线查询   : 失败 —— %s" % r_.get("err", u"未知"))
        elif args.offline and not v_off:
            print(u"  在线查询   : 已按 --offline 跳过")
        return 0

    if args.gui:
        # --gui 以前只声明没实现，传了等于落到默认分支，什么都不开。
        # 现在它是"唯一对外入口"：调起图形面板，面板再去调度两条引擎。
        # 面板自己读 sys.argv 认 --safe / --silent-start，这里把 .cmd 的写法翻译过去。
        #
        # 【修】面板是常驻程序，活几分钟很正常。上面 install_crash_guard(25)
        # 给 CLI 装的那个 25 秒定时器会把"正常运行中的栈"当崩溃写进
        # startup.log，用户翻日志只会以为自己程序炸了。这里先取消定时器，
        # 但保留 faulthandler 本身（真崩了照样打栈）。
        cancel_crash_guard(guard)
        import runpy
        if getattr(args, "safe_start", False) and "--safe" not in sys.argv:
            sys.argv.append("--safe")
        runpy.run_path(os.path.join(BASE_DIR, "AnonymousPanel.py"), run_name="__main__")
        return 0

    if args.tui:
        import runpy
        return runpy.run_path(os.path.join(BASE_DIR, "AnonymousTUI.py"), run_name="__main__") and 0

    if args.diag:
        print(u"=" * 58)
        print(u"  匿名者 · 诊断包  %s" % VERSION)
        print(u"=" * 58)
        path, text = build_diag_bundle()
        if not path:
            print(text)
            return 1
        print(u"已生成: %s" % path)
        print(u"大小  : %.1f KB" % (len(text.encode("utf-8")) / 1024.0))
        print(u"内容  : 环境 / 依赖 / 账号(脱敏) / 网关 / 探测链路 / 引擎日志尾部")
        print(u"接下来: 把这个 txt 原样发出来即可")
        return 0

    if args.doctor:
        return doctor()

    if args.oui_update:
        print(u"  匿名者 · 厂商库更新  %s" % VERSION)
        return oui_update(slow=args.oui_slow)

    if args.dep:
        st = dep_status()
        for mod, desc in ENGINE_DEPS:
            print(u"[%s] %-13s %s" % (u"OK  " if st[mod] else u"MISS", mod, desc))
        miss = missing_deps()
        print(u"")
        print(u"缺：%s" % (u", ".join(miss) if miss else u"无，全齐"))
        return 0 if not miss else 1

    if args.selftest:
        return selftest()

    cfg = load_cfg()
    if args.account:
        cfg["account"]["username"] = args.account
    if args.password:
        cfg["account"]["password"] = args.password
    if args.province:
        cfg["detect"]["province"] = args.province
    timeout = args.timeout or float(cfg["detect"].get("timeout", "5") or 5)

    if args.autostart:
        ok, msg = set_autostart(args.autostart == "on", silent=True)
        print(u"[自启] %s  %s" % (u"成功" if ok else u"失败", msg))
        return 0 if ok else 1

    if args.sync:
        ok, msg = sync_account(args.sync, cfg)
        print(u"[同步] %s  %s" % (u"成功" if ok else u"失败", msg))
        return 0 if ok else 1

    if args.run:
        ok, msg = launch_engine(args.run, cfg, sync=True)
        print(u"[启动] %s  %s" % (u"成功" if ok else u"失败", msg))
        return 0 if ok else 1

    if args.panel:
        ok, msg, _pr = launch_engine_panel(args.panel, cfg, sync=True)
        print(u"[面板] %s  %s" % (u"成功" if ok else u"失败", msg))
        return 0 if ok else 1

    if args.detect or args.auto:
        # --json 必须是"纯 JSON"：进度、横幅、报告提示一律走 stderr，
        # 否则管道里 json.loads 直接报 Extra data。
        def _p(msg=u""):
            (sys.stderr if args.json else sys.stdout).write(u"%s\n" % msg)
            try:
                (sys.stderr if args.json else sys.stdout).flush()
            except Exception:
                pass

        sources = None
        if args.portal:
            sources = [{"url": args.portal, "tag": u"手动指定"}]
            if not args.portal.lower().startswith(("http://", "https://")):
                sources[0]["url"] = "http://" + args.portal
        else:
            # 认证门户往往不等于默认网关（学校把它挂在独立 AC 上），
            # 只按网关探永远探不到。用户填了 portal_host 就先 DNS 解析，
            # 直接按真实 IP 探 —— 不依赖任何端口暴力扫描。
            _ph = [x.strip() for x in
                   (cfg["detect"].get("portal_host") or "").split(",") if x.strip()]
            if _ph:
                _ips = resolve_portal_hosts(_ph, timeout=3.0)
                if _ips:
                    sources = [{"url": "http://%s/" % ip, "tag": u"门户域名解析"}
                               for ip in _ips[:3]]
                    _p(u"[识别] 认证域名 %s 解析到 %s"
                       % (u",".join(_ph[:2]), u",".join(_ips[:3])))
                else:
                    _p(u"[识别] 认证域名 %s 解析失败，退回网关探测"
                       % u",".join(_ph[:2]))
        budget = args.budget or float(cfg["detect"].get("budget", "30") or 30)
        if args.safe_start:
            budget = args.budget or 8
        # 先把"我在干活"打出来：以前这里要等全部探完才输出，
        # 控制台长时间全黑，用户以为卡死了。
        if not args.no_banner:
            _p(BANNER)
        _p(u"[识别] 开始，最多等 %.0fs（Ctrl+C 可中断）" % budget)

        def _prog(i, n, tag):
            _p(u"  [%d/%d] 探测 %s ..." % (i + 1, n, tag))

        r = detect(province=args.province or cfg["detect"].get("province", ""),
                   timeout=timeout,
                   source_ip=args.source_ip or cfg["advanced"].get("source_ip", ""),
                   sources=sources,
                   self_domains=[x.strip() for x in
                                 (args.self_domain or
                                  cfg["detect"].get("self_domains") or "").split(",")
                                 if x.strip()],
                   limit=(2 if args.safe_start else
                          (args.limit or int(cfg["detect"].get("limit", "7") or 7))),
                   gateway=args.gateway or cfg["advanced"].get("gateway", ""),
                   do_intranet=(not args.no_intranet) and not args.safe_start,
                   do_scan=(bool(args.scan) or cfg["advanced"].get("scan", "0") == "1")
                           and not args.safe_start,
                   no_ssdp=args.no_ssdp or args.safe_start
                           or cfg["advanced"].get("ssdp", "1") != "1",
                   no_snmp=args.no_snmp or args.safe_start
                           or cfg["advanced"].get("snmp", "1") != "1",
                   budget=budget,
                   online_oui=(cfg["advanced"].get("online_oui", "0") == "1"),
                   progress=_prog)
        _p(u"[识别] 完成，用时 %.2fs%s"
           % (r["elapsed"], u"（到时限，结果可能不全）" if r.get("budget_hit") else u""))
        body = render_json(r) if args.json else render_text(r)
        print(body)
        # 启动.cmd /detect 里承诺过"报告已同时写入 detect_report.txt"，
        # 以前只定义了 REPORT_FILE 没真写 —— 这属于答应了没做，补上。
        try:
            with open(REPORT_FILE, "w", encoding="utf-8") as f:
                f.write(u"%s  %s  %s\n\n" % (APP_NAME, VERSION,
                                              time.strftime("%Y-%m-%d %H:%M:%S")))
                f.write(body + u"\n")
            _p(u"[报告] 已写入 %s" % REPORT_FILE)
        except Exception as e:
            _p(u"[报告] 写入失败：%s" % e)
        if args.auto:
            if r["system"] in ("srun", "shifu"):
                ok, msg = launch_engine(r["system"], cfg, sync=True)
                _p(u"[自动] 已拉起 %s" % msg if ok else u"[自动] 失败：%s" % msg)
                return 0 if ok else 1
            _p(u"[自动] 识别结果为 %s，不启动引擎" % r["label"])
            return 2
        return 0

    # 默认：面板
    if args.safe_start:
        cfg["advanced"]["ssdp"] = "0"
        cfg["advanced"]["snmp"] = "0"
        cfg["advanced"]["scan"] = "0"
        cfg["advanced"]["no_intranet"] = "1"
        cfg["detect"]["limit"] = "3"
        cfg["detect"]["budget"] = "8"
        boot(u"安全模式：关内网/SSDP/SNMP，限 3 源 8 秒")

    print(BANNER) if not args.no_banner else None
    out()
    boot(u"准备建窗口")
    Panel(cfg).run()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception:
        import traceback
        tb = traceback.format_exc()
        boot(u"未捕获异常：\n" + tb)
        try:
            import tkinter.messagebox as _mb
            _mb.showerror(u"匿名者 · 启动失败",
                          u"程序起不来，详情已写进 startup.log：\n\n" + tb[-1200:])
        except Exception:
            try:
                print(tb)
            except Exception:
                pass
        sys.exit(1)
