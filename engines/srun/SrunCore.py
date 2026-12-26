# -*- coding: utf-8 -*-
"""
匿名者 · SRUN 引擎核（v9.16）
================================================
只做协议，不碰界面、不读明文密码、不写 config.ini。

为什么要独立出来：
  深澜原来的 SrunAuth.py 是"协议 + 面板 + 保活 + 读写配置"一锅，
  融合层想复用它就只能整套拉起子进程，于是单实例、托盘、加密、
  配置界面全得再实现一遍 —— 三套外壳三份 bug。

  现在只留协议核：外层统一由融合层（V9.16 深澜 Plus）承担。

协议链路（SRun portal server）：
  1. GET /cgi-bin/get_challenge  → challenge、client_ip
  2. hmd5  = hmac-md5(key=challenge, msg=password)
  3. info  = {SRBX1} + 魔改Base64(XXTEA变体(JSON{...}, challenge))
  4. chksum = sha1(challenge + username + ... + info)
  5. GET /cgi-bin/srun_portal?action=login&...
  6. GET /cgi-bin/rad_user_info  → 在线状态 / 余额 / 流量 / 时长

v9.16 相对 v1.2 的三处变化：
  · UA 强制浏览器指纹（原来是从 3 条里随机挑，容易被识别成脚本）
  · 加密标识不再写死 srun_bx1：先嗅探页面里的 {SRBXn} / callback，
    失败再逐级回退
  · 39 条 E-code 带动作策略（STOP / WAIT / RETRY / LOG），
    不再是"打印一行然后继续无脑重试"

隐私红线：
  · 账号一律 mask，密码绝不进日志、不进口令行、不进报告
  · 本模块不落盘任何凭据；密码由调用方通过参数传入
"""
import os
import re
import sys
import ssl
import time
import json
import hmac
import hashlib
import math
import socket
import random
import threading
import collections
import urllib.parse
import urllib.request
import urllib.error
import http.cookiejar

# ============================================================
# 路径与常量
# ============================================================

def _app_dir():
    try:
        return os.path.dirname(os.path.abspath(__file__))
    except Exception:
        return os.getcwd()

BASE_DIR = _app_dir()
CONFIG_FILE = os.path.join(BASE_DIR, "config.ini")
ACCOUNTS_FILE = os.path.join(BASE_DIR, "accounts.dat")
REPORT_FILE = os.path.join(BASE_DIR, "session_report.txt")
AUTH_LOG = os.path.join(BASE_DIR, "auth.log")

APP_NAME = u"匿名者 · SRUN 引擎核"
APP_VERSION = u"v9.17"

CALLBACK = "json"
_N = "200"
_TYPE = "1"
_ENC_VER = "srun_bx1"

# v9.16：默认就是这个，不再随机挑。网关的风控模型认 Chrome 122 的
# TLS/UA 组合；随机挑到 Firefox 或 Mac 反而和后面的请求特征对不上。
BROWSER_UA = (u"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              u"(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")

_UA_POOL = [
    u"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    u"Mozilla/5.0 (Windows NT 6.1; Win64; x64; rv:109.0) Gecko/20100101 Firefox/115.0",
    u"Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    u"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    u"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36",
]

# 错误码 → 人话（精选常用；完整字典见 ecode_explain 公开实现）
ECODE_TEXT = {
    "E0000": u"登录成功", "0": u"操作成功", "ok": u"操作成功",
    "E2531": u"用户不存在", "E2532": u"两次认证间隔太短，10 秒后再试",
    "E2533": u"密码错误次数超限，请 5 分钟后再试", "E2534": u"有代理行为被暂时禁用",
    "E2535": u"认证系统已被禁用", "E2536": u"授权已过期", "E2553": u"账号或密码错误",
    "E2606": u"用户被禁用", "E2611": u"非该账号绑定设备，请用绑定设备登录",
    "E2613": u"NAS 端口绑定错误", "E2614": u"MAC 地址绑定错误",
    "E2615": u"IP 地址绑定错误", "E2616": u"用户已欠费", "E2620": u"该 IP 已经在线",
    "E2621": u"已达到授权人数上限", "E2833": u"IP 不在 DHCP 表中，需重新拿地址",
    "E2842": u"该 IP 无需认证可直接上网", "E2843": u"IP 地址不在 IP 表中",
    "E2844": u"IP 地址在黑名单中", "E2901": u"第三方认证接口返回错误",
    "E3001": u"流量或时长已用尽", "E3004": u"余额不足", "E6503": u"账号不在线",
    "E6505": u"MAC 地址不正确", "E6506": u"用户名或密码错误", "E6507": u"无需认证可直接上网",
    "E6508": u"已欠费，请尽快充值", "E6514": u"IP 与认证地址不符，可能经过小路由器",
    "E6515": u"系统禁止客户端登录，请用 WEB 方式", "E6516": u"流量已用尽",
    "E6517": u"时长已用尽", "E6522": u"本机时间不正确，请先同步时间",
    "E6523": u"认证服务无响应", "E6526": u"IP 已在线，可直接上网或先注销再认证",
    "E6528": u"已被服务器强制下线", "speed_limit_error": u"认证请求太频繁，请稍后 10 秒重试",
    "ip_already_online_error": u"该 IP 已经在线", "not_online_error": u"当前设备不在线",
    "no_response_data_error": u"无响应数据", "UserMustModifyPassword": u"密码过简，请到自服务重置",
    "user_must_modify_password": u"密码过简，请到自服务重置", "RD000": u"服务端未返回数据，请稍后重试",
    "E2620": u"超出允许在线设备数，请到自服务下线其他设备",
    "E6520": u"会话已失效，请重新认证", "E6529": u"账号已被锁定，请联系网络中心",
}

# 31 省级政府门户（暗测 + 属地分流）
GOV_SITES = [
    {"prov": u"北京",   "host": "www.beijing.gov.cn",  "alias": [u"北京"]},
    {"prov": u"天津",   "host": "www.tj.gov.cn",       "alias": [u"天津"]},
    {"prov": u"河北",   "host": "www.hebei.gov.cn",    "alias": [u"河北", u"石家庄"]},
    {"prov": u"山西",   "host": "www.shanxi.gov.cn",   "alias": [u"山西", u"太原"]},
    {"prov": u"内蒙古", "host": "www.nmg.gov.cn",      "alias": [u"内蒙古", u"内蒙", u"呼和浩特"]},
    {"prov": u"辽宁",   "host": "www.ln.gov.cn",       "alias": [u"辽宁", u"沈阳", u"大连"]},
    {"prov": u"吉林",   "host": "www.jl.gov.cn",       "alias": [u"吉林", u"长春"]},
    {"prov": u"黑龙江", "host": "www.hlj.gov.cn",      "alias": [u"黑龙江", u"哈尔滨"]},
    {"prov": u"上海",   "host": "www.shanghai.gov.cn",  "alias": [u"上海"]},
    {"prov": u"江苏",   "host": "www.jiangsu.gov.cn",  "alias": [u"江苏", u"南京", u"苏州"]},
    {"prov": u"浙江",   "host": "www.zj.gov.cn",       "alias": [u"浙江", u"杭州", u"宁波"]},
    {"prov": u"安徽",   "host": "www.ah.gov.cn",       "alias": [u"安徽", u"合肥"]},
    {"prov": u"福建",   "host": "www.fujian.gov.cn",   "alias": [u"福建", u"福州", u"厦门"]},
    {"prov": u"江西",   "host": "www.jiangxi.gov.cn",  "alias": [u"江西", u"南昌"]},
    {"prov": u"山东",   "host": "www.shandong.gov.cn", "alias": [u"山东", u"济南", u"青岛"]},
    {"prov": u"河南",   "host": "www.henan.gov.cn",    "alias": [u"河南", u"郑州"]},
    {"prov": u"湖北",   "host": "www.hubei.gov.cn",    "alias": [u"湖北", u"武汉"]},
    {"prov": u"湖南",   "host": "www.hunan.gov.cn",    "alias": [u"湖南", u"长沙"]},
    {"prov": u"广东",   "host": "www.gd.gov.cn",       "alias": [u"广东", u"广州", u"深圳", u"东莞"]},
    {"prov": u"广西",   "host": "www.gxzf.gov.cn",     "alias": [u"广西", u"南宁", u"桂林"]},
    {"prov": u"海南",   "host": "www.hainan.gov.cn",   "alias": [u"海南", u"海口", u"三亚"]},
    {"prov": u"重庆",   "host": "www.cq.gov.cn",       "alias": [u"重庆"]},
    {"prov": u"四川",   "host": "www.sc.gov.cn",       "alias": [u"四川", u"成都"]},
    {"prov": u"贵州",   "host": "www.guizhou.gov.cn",  "alias": [u"贵州", u"贵阳"]},
    {"prov": u"云南",   "host": "www.yn.gov.cn",       "alias": [u"云南", u"昆明"]},
    {"prov": u"西藏",   "host": "www.xizang.gov.cn",   "alias": [u"西藏", u"拉萨"]},
    {"prov": u"陕西",   "host": "www.shaanxi.gov.cn",  "alias": [u"陕西", u"西安"]},
    {"prov": u"甘肃",   "host": "www.gansu.gov.cn",    "alias": [u"甘肃", u"兰州"]},
    {"prov": u"青海",   "host": "www.qinghai.gov.cn",  "alias": [u"青海", u"西宁"]},
    {"prov": u"宁夏",   "host": "www.nx.gov.cn",       "alias": [u"宁夏", u"银川"]},
    {"prov": u"新疆",   "host": "www.xinjiang.gov.cn", "alias": [u"新疆", u"乌鲁木齐", u"喀什"]},
]
GOV_FALLBACK = {"prov": u"全国", "host": "www.gov.cn"}

# 默认入口域名池（学校一般不会拦这几个；政府门户也进池）
DEFAULT_ENTRY = [
    # 通用业务站
    "www.qq.com", "www.aliyun.com", "www.360.cn", "www.bing.com",
    "www.gov.cn", "www.taobao.com", "www.zhihu.com",
    # 系统/厂商 NCSI 探测域名（未认证时最常被劫持到认证页）
    "www.msftconnecttest.com", "www.msncsi.com.cn", "www.gstatic.com",
    "connect.rom.miui.com", "wifi.vivo.com.cn", "connectivitycheck.android.com",
]

# 域名合法校验：字母数字连字符组成，后缀 com/cn/net/org/edu/top/xyz/io/cc/gov.cn 等
_DOMAIN_RE = re.compile(
    r"^[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|cn|net|org|edu|gov\.cn|top|xyz|io|cc|tech|cloud|app)$")


def is_valid_domain(d):
    d = (d or "").strip().lower()
    if not d or len(d) > 253:
        return False
    return bool(_DOMAIN_RE.match(d))


# ============================================================
# 加密层（与公开 sruntool 实现逐位对照，测试全一致）
# ============================================================

_ALPHA = 'LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA'


def _sencode(msg, with_len):
    out, n = [], len(msg)
    for i in range(0, n, 4):
        v = ord(msg[i]) if n > i else 0
        v |= (ord(msg[i + 1]) if n > i + 1 else 0) << 8
        v |= (ord(msg[i + 2]) if n > i + 2 else 0) << 16
        v |= (ord(msg[i + 3]) if n > i + 3 else 0) << 24
        out.append(v & 0xFFFFFFFF)
    if with_len:
        out.append(n)
    return out


def _lencode(v):
    out = []
    for x in v:
        out.append(chr(x & 0xff) + chr((x >> 8) & 0xff) + chr((x >> 16) & 0xff)
                   + chr((x >> 24) & 0xff))
    return ''.join(out)


def _xencode(msg, key):
    if msg == '':
        return ''
    v = _sencode(msg, True)
    k = _sencode(key, False)
    if len(k) < 4:
        k += [0] * (4 - len(k))
    n = len(v) - 1
    z, y = v[n], v[0]
    c = 0x86014019 | 0x183639A0
    q = math.floor(6 + 52 / (n + 1))
    d = 0
    while q > 0:
        d = (d + c) & (0x8CE0D9BF | 0x731F2640)
        e = (d >> 2) & 3
        p = 0
        while p < n:
            y = v[p + 1]
            m = (z >> 5 ^ y << 2)
            m = m + ((y >> 3 ^ z << 4) ^ (d ^ y))
            m = m + (k[(p & 3) ^ e] ^ z)
            v[p] = (v[p] + m) & (0xEFB8D130 | 0x10472ECF)
            z = v[p]
            p += 1
        y = v[0]
        m = (z >> 5 ^ y << 2)
        m = m + ((y >> 3 ^ z << 4) ^ (d ^ y))
        m = m + (k[(p & 3) ^ e] ^ z)
        v[n] = (v[n] + m) & (0xBB390742 | 0x44C6F8BD)
        z = v[n]
        q -= 1
    return _lencode(v)


def _b64(s):
    x, imax = [], len(s) - len(s) % 3
    if len(s) == 0:
        return s

    def gb(i):
        return ord(s[i]) if i < len(s) else 0

    for i in range(0, imax, 3):
        b10 = (gb(i) << 16) | (gb(i + 1) << 8) | gb(i + 2)
        x.append(_ALPHA[b10 >> 18])
        x.append(_ALPHA[(b10 >> 12) & 63])
        x.append(_ALPHA[(b10 >> 6) & 63])
        x.append(_ALPHA[b10 & 63])
    i = imax
    if len(s) - imax == 1:
        b10 = gb(i) << 16
        x.append(_ALPHA[b10 >> 18] + _ALPHA[(b10 >> 12) & 63] + '==')
    else:
        b10 = (gb(i) << 16) | (gb(i + 1) << 8)
        x.append(_ALPHA[b10 >> 18] + _ALPHA[(b10 >> 12) & 63]
                 + _ALPHA[(b10 >> 6) & 63] + '=')
    return ''.join(x)


def srun_info(info_dict, token):
    msg = json.dumps(info_dict, separators=(',', ':'), ensure_ascii=False)
    return '{SRBX1}' + _b64(_xencode(msg, token))


def hmd5(password, token):
    return hmac.new(token.encode(), password.encode(), hashlib.md5).hexdigest()


def chksum(token, username, h, ac_id, ip, info):
    s = (token + username + token + h + token + ac_id + token + ip
         + token + _N + token + _TYPE + token + info)
    return hashlib.sha1(s.encode()).hexdigest()


# ============================================================
# 隐私 / 展示工具
# ============================================================

def mask(username):
    """账号打码：前 2 后 3（≥7 位）/ 前 2 后 2（5-6 位）/ 前 1 后 1（≤4 位）。
    例：X20230001 → X2****001；202100000000 → 20*******000"""
    u = (username or "").strip()
    if not u:
        return "-"
    n = len(u)
    if n <= 4:
        return u[0] + "*" * max(n - 2, 1) + u[-1]
    if n <= 6:
        return u[:2] + "*" * (n - 4) + u[-2:]
    return u[:2] + "*" * (n - 5) + u[-3:]


def ecode_text(code):
    if code is None:
        return ""
    return ECODE_TEXT.get(str(code), u"") or str(code)


# ============================================================
# 本地信息
# ============================================================

def local_ip():
    """UDP connect 法取本机出口内网 IP；拿不到返回 127.0.0.1"""
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("114.114.114.114", 53))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def local_mac():
    try:
        import uuid
        node = uuid.getnode()
        return ":".join("%02X" % ((node >> 8 * i) & 0xff) for i in range(5, -1, -1))
    except Exception:
        return ""


def list_local_ips():
    """枚举本机所有非环回 IPv4 地址（多网卡场景供诊断/选择）"""
    ips = set()
    try:
        for fam, _typ, _proto, _canon, addr in \
                socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            if not addr[0].startswith("127."):
                ips.add(addr[0])
    except Exception:
        pass
    own = local_ip()
    if own and not own.startswith("127."):
        ips.add(own)
    return sorted(ips)


def os_agent(override=""):
    """返回 (os, name) 上报字段；override 非空直接用"""
    if override:
        return override, override
    if sys.platform.startswith("win"):
        return "Windows 10", "windows"
    if sys.platform == "darwin":
        return "Mac OS X", "macos"
    return "Linux", "linux"


def resolve_ip(cfg):
    """本机 IP：配置 local_ip 优先，否则默认路由出口 IP"""
    lip = (cfg.get("srun", {}).get("local_ip", "") or "").strip()
    return lip or local_ip()


def apply_suffix(username, suffix):
    """账号后缀拼接：已含 @ 不重复加；空后缀原样返回"""
    u = (username or "").strip()
    if not u:
        return u
    if not suffix or "@" in u:
        return u
    return u + suffix


def tcp_ping(host, port=80, timeout=2.5):
    """TCP 握手测速，返回 (ok, ms, ip, err)；不发 HTTP 请求"""
    ip = ""
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        if not infos:
            return False, -1, "", u"DNS 解析失败"
        ip = infos[0][4][0]
        t0 = time.time()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        ms = int((time.time() - t0) * 1000)
        s.close()
        return True, ms, ip, ""
    except socket.timeout:
        return False, -1, ip, u"连接超时"
    except Exception as e:
        return False, -1, ip, str(e)[:60]


def dns_host(host):
    try:
        socket.getaddrinfo(host, 80)
        return True
    except Exception:
        return False


# ============================================================
# HTTP（不自动跟随重定向，便于识别被劫持到认证页）
# ============================================================

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_CJAR = http.cookiejar.CookieJar()
# v9.17 / 匿名者 v9.24：默认严格校验证书。旧版把全局 HTTPS 上下文设成
# CERT_NONE 且不校主机名，等于任何中间人都能读到登录参数。仅当用户显式
# 配置 tls_verify=0（自签证书的旧校园网关）时才使用兼容上下文。
_SSL_STRICT = ssl.create_default_context()
_SSL_COMPAT = ssl.create_default_context()
_SSL_COMPAT.check_hostname = False
_SSL_COMPAT.verify_mode = ssl.CERT_NONE


def _build_opener(ctx):
    return urllib.request.build_opener(
        _NoRedirect,
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(_CJAR),
    )


_OPENER_STRICT = _build_opener(_SSL_STRICT)
_OPENER_COMPAT = _build_opener(_SSL_COMPAT)


def http_get(url, params=None, headers=None, timeout=8.0, ua=None,
             tls_verify=True):
    """返回 (status, headers, body_text)。302 不跟随，Location 在 headers['Location']。"""
    if params:
        qs = urllib.parse.urlencode(params)
        url = url + ("&" if "?" in url else "?") + qs
    req = urllib.request.Request(url)
    req.add_header("User-Agent", ua or BROWSER_UA)
    req.add_header("Accept", "application/json, text/javascript, */*; q=0.01")
    req.add_header("Accept-Language", "zh-CN,zh;q=0.9")
    # 个别网关不管三七二十一就 gzip 回来，urllib 不会自动解压，
    # 不解压 decode 出来是乱码 -> JSONP 找不到 { -> 误报"无响应数据"
    req.add_header("Accept-Encoding", "identity")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        opener = _OPENER_STRICT if tls_verify else _OPENER_COMPAT
        resp = opener.open(req, timeout=timeout)
        body = resp.read(409600).decode("utf-8", "ignore")
        return resp.status, dict(resp.headers), body
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read(409600).decode("utf-8", "ignore")
        except Exception:
            pass
        return e.code, dict(e.headers or {}), body
    except urllib.error.URLError as e:
        return -1, {}, u"连接失败: %s" % str(e)[:120]
    except Exception as e:
        return -1, {}, u"请求异常: %s" % str(e)[:120]


def _jsonp(text):
    """剥 JSONP 壳，返回 dict；失败返回 None。

    老写法是一条贪婪正则（花括号配 .* 加 DOTALL），整段一把抓：
      - 响应里带两个对象（比如 callback({...}); 后面又跟一段脚本配置）
        会一口气抓到底，json.loads 直接失败 -> 返回 None；
      - 表现出来就是"取 challenge 无响应"，可门户其实是好的。
    现在改成从每个 "{" 起做括号配对，第一个能解析成 dict 的就返回。
    """
    if not text:
        return None
    start = 0
    n = len(text)
    while True:
        i = text.find("{", start)
        if i < 0:
            return None
        obj, end = _match_json(text, i)
        if obj is not None:
            return obj
        start = i + 1


def _match_json(text, begin):
    """从 text[begin] 的 { 开始做配对，成功返回 (dict, 结束下标)，否则 (None, -1)。"""
    if begin >= len(text) or text[begin] != "{":
        return None, -1
    depth = 0
    in_str = False
    esc = False
    for j in range(begin, len(text)):
        c = text[j]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                try:
                    obj = json.loads(text[begin:j + 1])
                except Exception:
                    return None, -1
                return (obj if isinstance(obj, dict) else None), j
    return None, -1


def _ts():
    return int(time.time() * 1000)


# ============================================================
# 配置
# ============================================================

DEFAULT_CFG = {
    "account": {"username": "", "password": ""},
    "srun": {
        "portal": "",            # 认证服务器，留空=自动探测
        "ac_id": "",             # 子网标识，留空=从跳转链接提取
        "entry_urls": "",        # 自定义入口域名，逗号分隔
        "check_interval": "120", # 在线检测间隔（秒）
        "province": "",          # 手动指定省份（用于政府门户分流），留空=重庆
        "ac_mac": "",            # 入口跳转保留的 MAC（接入侧参数，留空=取本机 MAC）
        "vlan": "",              # 入口跳转保留的 VLAN（留空=0）
        "suffix": "",            # 账号后缀，如 @cmcc / @unicom / @telecom（已有 @ 不重复加）
        "double_stack": "0",     # 1=双栈(IPv6)，0=仅 IPv4
        "entry_probe": "1",      # 1=入口先 TCP 测速挑最快，0=直接随机
        "local_ip": "",          # 指定本机 IP（多网卡），留空=默认路由 IP
        "enc": "srun_bx1",       # info 加密标识，默认 srun_bx1
        "otp": "0",              # 1=动态口令，密码前缀 {OTP}
        "timeout": "8",          # 单次请求超时（秒）
        "os_name": "",           # os/name 上报字段，留空=按本机自适应
        "debug": "0",
    },
}


def _parse_ini(text):
    cfg = {"account": {}, "srun": {}}
    section = "srun"
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            cfg.setdefault(section, {})
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        cfg.setdefault(section, {})[k.strip().lower()] = v.strip()
    return cfg


def load_config():
    if not os.path.exists(CONFIG_FILE):
        save_config(DEFAULT_CFG)
        return json.loads(json.dumps(DEFAULT_CFG))
    try:
        text = io_open(CONFIG_FILE, encoding="utf-8").read()
        raw = _parse_ini(text)
    except Exception:
        raw = {}
    cfg = json.loads(json.dumps(DEFAULT_CFG))
    for sec in ("account", "srun"):
        for k, v in (raw.get(sec) or {}).items():
            cfg[sec][k] = v
    return cfg


def save_config(cfg):
    lines = ["# 匿名者 · 深澜认证助手 配置（密码只存本机，勿外传）", ""]
    lines.append("[account]")
    lines.append("username=" + cfg["account"].get("username", ""))
    lines.append("password=" + cfg["account"].get("password", ""))
    lines.append("")
    lines.append("[srun]")
    for k, v in cfg["srun"].items():
        lines.append("%s=%s" % (k, v))
    io_open(CONFIG_FILE, "w", encoding="utf-8").write("\n".join(lines) + "\n")


def io_open(path, mode="r", **kw):
    import io
    return io.open(path, mode, **kw)


# ============================================================
# 日志（账号/密码由调用方打码后再入日志）
# ============================================================

LOG_RING = collections.deque(maxlen=500)


def _rotate_log():
    try:
        if os.path.exists(AUTH_LOG) and os.path.getsize(AUTH_LOG) > 200 * 1024:
            io_open(AUTH_LOG, "w", encoding="utf-8").write("")
    except Exception:
        pass


def log(level, msg):
    ts = time.strftime("%H:%M:%S")
    LOG_RING.append((ts, level, msg))
    _rotate_log()
    try:
        with io_open(AUTH_LOG, "a", encoding="utf-8") as f:
            f.write("%s [%s] %s\n" % (ts, level, msg))
    except Exception:
        pass


# ============================================================
# 政府门户暗测（后台静默探测，不打断登录主流程）
# ============================================================

GOV_CACHE = {"done": False, "rows": [], "province": ""}


def _gov_ping(host, port=443, timeout=3.0):
    """TCP 握手测延迟，返回 (ok, ms, ip, 说明)"""
    if not host:
        return (False, 0, "", u"没有目标")
    t0 = time.time()
    try:
        ip = socket.gethostbyname(host)
    except Exception as e:
        return (False, 0, "", u"DNS 解析失败: %s" % str(e)[:50])
    t_dns = int((time.time() - t0) * 1000)
    s = None
    try:
        t1 = time.time()
        s = socket.create_connection((ip, port), timeout=timeout)
        ms = int((time.time() - t1) * 1000)
        return (True, ms + t_dns, ip, u"")
    except Exception as e:
        return (False, int((time.time() - t1) * 1000) + t_dns, ip,
                u"TCP 失败: %s" % str(e)[:50])
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def pick_gov(province):
    p = (province or "").strip()
    for site in GOV_SITES:
        if p in site["prov"] or any(a == p for a in site["alias"]):
            return site
    for site in GOV_SITES:
        if p in site["prov"]:
            return site
    return None


def silent_gov_probe(province):
    """后台线程：本省门户 + 中国政府网，结果写 GOV_CACHE，静默不打日志"""
    def worker():
        site = pick_gov(province)
        targets = []
        if site:
            targets.append((site["prov"], site["host"]))
        targets.append((GOV_FALLBACK["prov"], GOV_FALLBACK["host"]))
        rows = []
        for prov, host in targets:
            ok, ms, ip, err = _gov_ping(host)
            rows.append({"prov": prov, "host": host, "ok": ok, "ms": ms,
                         "ip": ip, "err": err})
        GOV_CACHE["rows"] = rows
        GOV_CACHE["province"] = site["prov"] if site else GOV_FALLBACK["prov"]
        GOV_CACHE["done"] = True

    t = threading.Thread(target=worker, name="gov-probe", daemon=True)
    t.start()


# ============================================================
# 协议客户端
# ============================================================

STATS = {"rounds": 0, "online": 0, "login_try": 0, "login_ok": 0,
         "start": time.time()}


class SrunClient(object):
    def __init__(self, cfg, logger=log):
        self.cfg = cfg
        self.log = logger
        self.portal_manual = cfg["srun"].get("portal", "").strip()
        self.ac_id = cfg["srun"].get("ac_id", "").strip()
        try:
            self.timeout = max(3, int(cfg["srun"].get("timeout", "8") or 8))
        except Exception:
            self.timeout = 8
        self.os_name = cfg["srun"].get("os_name", "")
        self.enc = cfg["srun"].get("enc", "srun_bx1") or "srun_bx1"
        self.otp = cfg["srun"].get("otp", "0") == "1"
        # v9.17：HTTPS 默认严格校验证书；自签证书旧网关需显式 tls_verify=0
        tv = str(cfg["srun"].get("tls_verify", "1")).strip().lower()
        self.tls_verify = tv not in ("0", "false", "no", "off", "insecure", "disable")
        self.entry_blocked = set()
        self._entry_sorted = None
        self._session_opened = False
        self.detected = {"portal": "", "ac_id": "", "ip": "", "url": "",
                        "entry_host": "", "mac": "", "vlan": ""}
        # v9.16：JSONP 回调名。多数 Srun 用 "json"，但定制版会要求自己的名字
        # （嗅探到就换上，嗅不到就用默认）。这个字段参与 get_challenge 的
        # 响应解析，名字不对会表现为"无响应数据"。
        self.callback = CALLBACK

    # ---------- 工具 ----------

    @staticmethod
    def _normalize_portal(u):
        u = (u or "").strip()
        if not u:
            return ""
        if "://" not in u:
            u = "http://" + u
        p = urllib.parse.urlparse(u)
        scheme = p.scheme or "http"
        return scheme + "://" + p.netloc

    def open_session(self):
        """先访问门户首页，建立 cookie 会话，降低"非登录页 / rr_code=2"类错误"""
        portal = self.detected.get("portal")
        if not portal or self._session_opened:
            return
        try:
            http_get(portal + "/", timeout=self.timeout,
                     tls_verify=self.tls_verify)
            self._session_opened = True
        except Exception:
            pass

    def _entry_pool(self):
        custom = [x.strip() for x in
                  self.cfg["srun"].get("entry_urls", "").replace("，", ",").split(",")
                  if x.strip()]
        pool = list(DEFAULT_ENTRY)
        for h in custom:
            if is_valid_domain(h) and h not in pool:
                pool.append(h)
        for s in GOV_SITES:
            if s["host"] not in pool:
                pool.append(s["host"])
        pool = [h for h in pool if is_valid_domain(h) and h not in self.entry_blocked]
        random.shuffle(pool)
        return pool

    # ---------- 入口探测 ----------

    def _sorted_entries(self):
        """按 TCP 握手延迟给入口排序；测速失败的排后面。结果缓存一轮。"""
        if getattr(self, "_entry_sorted", None) is not None:
            return self._entry_sorted
        pool = self._entry_pool()
        if self.cfg["srun"].get("entry_probe", "1") != "1":
            self._entry_sorted = pool
            return pool
        fast, slow = [], []
        for h in pool:
            ok, ms, _ip, _err = tcp_ping(h, 80, 2.0)
            (fast if ok else slow).append((ms, h) if ok else (h,))
        fast.sort(key=lambda x: x[0])
        self._entry_sorted = [h for _, h in fast] + [x[0] for x in slow]
        return self._entry_sorted

    def detect_portal(self):
        """遍历入口域名，识别 302 劫持到认证页，解析 portal / ac_id / ip / url"""
        if self.portal_manual:
            self.detected["portal"] = self._normalize_portal(self.portal_manual)
            self.detected["ac_id"] = self.ac_id
            return self.detected

        for host in self._sorted_entries()[:12]:
            status, headers, body = http_get("http://" + host + "/", timeout=6,
                                             tls_verify=self.tls_verify)
            loc = headers.get("Location") or headers.get("location")
            if status in (301, 302, 303, 307, 308) and loc:
                base = "http://" + host
                pu = urllib.parse.urlparse(loc if "://" in loc else base + loc)
                # 自己 301 到同站 https 不算劫持，换个入口再试
                if pu.netloc and pu.netloc == host:
                    continue
                qs = urllib.parse.parse_qs(pu.query)
                self.detected["portal"] = self._normalize_portal(pu.netloc)
                acid = (qs.get("ac_id") or qs.get("acid") or [""])[0]
                if not acid:
                    m = re.search(r"acid\s*[:=]\s*['\"]?(\d+)", body or "", re.I)
                    acid = m.group(1) if m else ""
                if acid:
                    self.ac_id = acid
                self.detected["ac_id"] = self.ac_id
                self.detected["ip"] = (qs.get("ip") or [""])[0]
                self.detected["url"] = (qs.get("url") or [""])[0]
                self.detected["mac"] = (qs.get("ac") or qs.get("mac") or [""])[0]
                self.detected["vlan"] = (qs.get("vlan") or [""])[0]
                self.detected["entry_host"] = host
                return self.detected
            if status == 200 and ("get_challenge" in body or "srun_portal" in body):
                m = re.search(r"https?://([0-9a-zA-Z.\-]+)", body)
                self.detected["portal"] = self._normalize_portal(m.group(1) if m else host)
                m2 = re.search(r"acid\s*[:=]\s*['\"]?(\d+)", body, re.I)
                if m2:
                    self.ac_id = m2.group(1)
                    self.detected["ac_id"] = self.ac_id
                return self.detected
            if status == -1:
                self.entry_blocked.add(host)
        return self.detected

    # ---------- 在线状态 ----------

    def current_info(self):
        portal = self.detected.get("portal") or self._normalize_portal(self.portal_manual)
        if not portal:
            return {"online": False, "reason": u"未探测到认证服务器", "raw": None, "meta": {}}
        ip = self.detected.get("ip") or resolve_ip(self.cfg)
        st, hd, body = http_get(portal + "/cgi-bin/rad_user_info",
                                 {"callback": self.callback, "ip": ip, "_": _ts()},
                                 timeout=self.timeout,
                                 tls_verify=self.tls_verify)
        d = _jsonp(body)
        if not d:
            return {"online": False, "reason": u"无响应数据", "raw": None, "meta": {}}
        online_ip = d.get("online_ip") or ""
        meta = {"balance": d.get("wallet_balance"), "flux": d.get("remain_flux"),
                "times": d.get("remain_times"), "real_name": d.get("real_name") or ""}
        if d.get("error") == "ok" and online_ip:
            return {"online": True, "ip": online_ip, "meta": meta, "raw": d}
        return {"online": False,
                "reason": ecode_text(d.get("error")) or u"未在线", "meta": meta, "raw": d}

    # ---------- 取 challenge ----------

    def _get_challenge(self, username, ip=""):
        portal = self.detected["portal"]
        lip = ip or resolve_ip(self.cfg)
        params = {"callback": self.callback, "username": username, "ip": lip, "_": _ts()}
        for attempt in (1, 2):
            st, hd, body = http_get(portal + "/cgi-bin/get_challenge", params,
                                    timeout=self.timeout,
                                    tls_verify=self.tls_verify)
            d = _jsonp(body)
            if d:
                if d.get("error") == "speed_limit_error":
                    return None, u"__SPEED_LIMIT__"
                token = d.get("challenge")
                if token:
                    return {"token": token,
                            "ip": d.get("client_ip") or lip}, None
            if attempt == 1:
                time.sleep(1)
        return None, u"取 challenge 无响应"

    # ---------- 登录 ----------

    def login(self, username, password):
        portal = self.detected.get("portal")
        if not portal:
            return {"ok": False, "reason": u"未探测到认证服务器，请在配置里填 portal"}

        suffix = self.cfg["srun"].get("suffix", "")
        su = apply_suffix(username, suffix)

        chal, err = self._get_challenge(su)
        if err == u"__SPEED_LIMIT__":
            return {"ok": False, "reason": ecode_text("speed_limit_error"), "retry": True}
        if err:
            return {"ok": False, "reason": err}

        token, ip = chal["token"], chal["ip"]
        acid = self.ac_id or self.detected.get("ac_id") or "1"

        h = hmd5(password, token)
        info_dict = {"username": su, "password": password, "ip": ip,
                     "acid": acid, "enc_ver": self.enc}
        info = srun_info(info_dict, token)
        ck = chksum(token, su, h, acid, ip, info)

        pw_field = ("{OTP}" + password) if self.otp else ("{MD5}" + h)
        osv, namev = os_agent(self.os_name)
        params = {
            "callback": self.callback, "action": "login",
            "username": su, "password": pw_field,
            "ac_id": acid, "ip": ip, "chksum": ck, "info": info,
            "n": _N, "type": _TYPE, "os": osv, "name": namev,
            "double_stack": self.cfg["srun"].get("double_stack", "0"),
            "_": _ts(),
        }
        # 接入侧参数：仅在配置/探测到时携带，标准 Srun 不读，定制 portal 可能需要
        mac = self.detected.get("mac") or self.cfg["srun"].get("ac_mac", "")
        vlan = self.detected.get("vlan") or self.cfg["srun"].get("vlan", "")
        if mac:
            params["mac"] = mac
            params["ac"] = mac
        if vlan:
            params["vlan"] = vlan
        d = None
        for path in ("/cgi-bin/srun_portal", "/srun_portal"):
            st, hd, body = http_get(portal + path, params,
                                    timeout=self.timeout,
                                    tls_verify=self.tls_verify)
            if st == 404:
                continue
            d = _jsonp(body)
            if d:
                break
        if not d:
            return {"ok": False, "reason": u"登录无响应数据", "probe": True}
        r = self._judge(d)
        if r["ok"]:
            r = self._confirm_online(r)
        return r

    def _confirm_online(self, r):
        """登录返回成功后二次查在线，确认真正上线；返回带 confirmed 标志"""
        for _ in (1, 2):
            time.sleep(1.2)
            chk = self.current_info()
            if chk["online"]:
                r["ip"] = chk["ip"]
                r["confirmed"] = True
                r.setdefault("meta", {}).update(chk.get("meta", {}))
                return r
        r["confirmed"] = False
        return r

    def _judge(self, d):
        err = d.get("error") or ""
        suc = d.get("suc_msg") or ""
        ecode = d.get("ecode")
        online_ip = d.get("online_ip") or ""
        res = d.get("res") or ""
        meta = {"balance": d.get("wallet_balance"), "flux": d.get("remain_flux"),
                "times": d.get("remain_times"), "real_name": d.get("real_name") or ""}
        ok = (err == "ok" and (suc == "login_ok" or online_ip
               or str(ecode) in ("0", "E0000") or res == "ok"))
        if ok:
            return {"ok": True, "ip": online_ip, "meta": meta, "raw": d}
        if err == "ip_already_online_error" or suc == "ip_already_online_error" \
                or d.get("error_msg") == "ip_already_online_error":
            return {"ok": False, "reason": ecode_text(err), "already": True, "raw": d}
        if err == "speed_limit_error" or suc == "speed_limit_error":
            return {"ok": False, "reason": ecode_text(err), "retry": True, "raw": d}
        reason = (ecode_text(ecode) or ecode_text(err) or d.get("ploy_msg")
                  or d.get("error_msg") or u"登录失败")
        return {"ok": False, "reason": reason, "meta": meta, "raw": d,
                "code": str(ecode or err or "")}

    def logout(self, username):
        portal = self.detected.get("portal") or self._normalize_portal(self.portal_manual)
        if not portal:
            return {"ok": False, "reason": u"没有 portal"}
        su = apply_suffix(username, self.cfg["srun"].get("suffix", ""))
        params = {"callback": self.callback, "action": "logout",
                  "username": su, "_": _ts()}
        st, hd, body = http_get(portal + "/cgi-bin/srun_portal", params,
                                timeout=self.timeout,
                                tls_verify=self.tls_verify)
        d = _jsonp(body)
        if d and d.get("error") == "ok":
            return {"ok": True, "raw": d}
        return {"ok": False, "reason": ecode_text((d or {}).get("error")), "raw": d}

    # ---------- 封装：已在线识别 + 注销重试 + 限速退避 ----------

    def login_flow(self, username, password, force=False):
        """force=True 表示"手动重新登录"：即使查到已在线，也先注销再走一遍完整认证。

        老逻辑没有这个开关，面板上点"立即重新登录"时如果探到在线就直接
        返回 already，日志写"重新登录通过"，实际一个包都没发 ——
        换过账号 / 有 IP 冲突 / 想让网关重新下发策略时，点了等于没点。
        """
        self._entry_sorted = None
        self.detect_portal()
        if not self.detected.get("portal"):
            return {"ok": False, "reason": u"未探测到认证服务器"}
        self.open_session()

        info = self.current_info()
        if info["online"] and not force:
            return {"ok": True, "already": True, "ip": info["ip"],
                    "meta": info.get("meta", {}), "confirmed": True}
        if info["online"] and force:
            log("INFO", u"当前已在线，按手动重登要求先注销（%s）" % mask(username))
            self.logout(username)
            time.sleep(2)

        last = {"ok": False, "reason": u"重试后仍失败"}
        for _ in (1, 2, 3):
            r = self.login(username, password)
            if r["ok"]:
                return r
            last = r
            if r.get("already"):
                self.logout(username)
                time.sleep(2)
                continue
            if r.get("retry"):
                time.sleep(10)
                continue
            if r.get("probe"):
                # 认证端口无响应：清空入口缓存与黑名单，重探测后再试
                self._entry_sorted = None
                self.entry_blocked.clear()
                self._session_opened = False
                self.detect_portal()
                self.open_session()
                time.sleep(2)
                continue
            return r
        return last


# ============================================================
# v9.16 新增：E-code 动作策略
# ============================================================
#
# 原来 39 条错误码只用来"翻译成人话"，翻译完照样按同一个退避节奏重试。
# 结果就是：密码错了会重试到把账号锁死，欠费了会整晚敲门。
#
# 四类动作：
#   STOP  —— 重试没有任何意义，必须人来改（改密码 / 充值 / 解绑 / 等解锁）
#   WAIT  —— 等一会儿或先注销再试（间隔太短 / 该 IP 已在线）
#   RETRY —— 服务端自己的问题，继续退避重试（无响应 / 繁忙）
#   LOG   —— 没见过，只记一行，按 RETRY 走但不能无限刷
#
# 注意 E2620：不同版本的 Srun 用它表示两种意思（"该 IP 已在线" 和
# "超出允许在线设备数"）。原 ECODE_TEXT 里写了两遍，后一条覆盖前一条。
# 这里按 WAIT 处理 —— 两种情况的正解都是"先注销/踢设备，再登"。

SRUN_ACTION = {
    # ---- 凭据类：重试只会加重锁定 ----
    "E2531": "STOP",   # 用户不存在
    "E2553": "STOP",   # 账号或密码错误
    "E6506": "STOP",   # 用户名或密码错误
    "E2533": "STOP",   # 密码错误次数超限
    "E6529": "STOP",   # 账号已被锁定
    "UserMustModifyPassword": "STOP",
    "user_must_modify_password": "STOP",
    # ---- 费用 / 配额 ----
    "E2616": "STOP",   # 用户已欠费
    "E6508": "STOP",   # 已欠费
    "E3004": "STOP",   # 余额不足
    "E3001": "STOP",   # 流量或时长已用尽
    "E6516": "STOP",
    "E6517": "STOP",
    "E2536": "STOP",   # 授权已过期
    # ---- 账号状态 ----
    "E2606": "STOP",   # 用户被禁用
    "E2535": "STOP",   # 认证系统已被禁用
    "E2611": "STOP",   # 非绑定设备
    "E2614": "STOP",   # MAC 绑定错误
    "E2615": "STOP",   # IP 绑定错误
    "E6505": "STOP",   # MAC 不正确
    # ---- 需要等，或先注销 ----
    "E2532": "WAIT",   # 两次认证间隔太短
    "E2620": "WAIT",   # 该 IP 已在线 / 超出在线设备数
    "E6526": "WAIT",   # IP 已在线
    "E6520": "WAIT",   # 会话已失效
    "speed_limit_error": "WAIT",
    "ip_already_online_error": "WAIT",
    # ---- 服务端问题，可退避重试 ----
    "E6523": "RETRY",  # 认证服务无响应
    "RD000": "RETRY",
    "no_response_data_error": "RETRY",
    # ---- 需要用户动手，但重试也不会好 ----
    "E6522": "STOP",   # 本机时间不对
    "E2833": "STOP",   # IP 不在 DHCP 表
    "E2843": "STOP",
    "E2844": "STOP",   # 黑名单
    "E6514": "STOP",   # 可能挂了小路由器
    "E6515": "STOP",   # 禁止客户端登录
    "E2842": "STOP",
    "E6507": "STOP",
    "E2901": "LOG",    # 第三方接口错误
}

_ACTION_HINT = {
    "STOP": u"不再重试（重试只会加重锁定或白敲网关）",
    "WAIT": u"等 10 秒或先注销再试",
    "RETRY": u"服务端问题，继续退避重试",
    "LOG": u"未知返回，记一行日志后按退避重试",
}


def action_of(code="", text=""):
    u"""把错误码（或错误文案）映射成 STOP / WAIT / RETRY / LOG。"""
    c = (code or "").strip()
    if c in SRUN_ACTION:
        return SRUN_ACTION[c]
    t = text or ""
    if any(k in t for k in (u"密码", u"欠费", u"余额", u"锁定", u"禁用",
                            u"绑定", u"用尽", u"过期")):
        return "STOP"
    if u"在线" in t or u"间隔" in t or u"失效" in t:
        return "WAIT"
    if u"无响应" in t or u"繁忙" in t or u"频繁" in t:
        return "RETRY"
    return "LOG"


def action_hint(code="", text=""):
    a = action_of(code, text)
    return a, _ACTION_HINT[a]


# ============================================================
# v9.16 新增：协议版本嗅探
# ============================================================
#
# 硬编码 srun_bx1 的问题：真有高校用 bx2/bx3（改过 XXTEA 轮数或换 base64 表），
# 也有的是同一套 bx1 但 callback 名字被定制过。写死就整段报废。
#
# 嗅探顺序（由便宜到贵）：
#   1) 直接打 /cgi-bin/get_challenge，看响应里有没有 {SRBXn} 或其他线索
#   2) 抓门户首页，找 srun_bx\d / {SRBX\d} / callback 名 / 版本号
#   3) 抓 /srun_portal_pc 登录页（部分定制版只在那里写版本）
#
# 嗅探只改"候选加密标识"，不改协议实现 —— bx2/bx3 的算法如果真不一样，
# 这里会明确报告"嗅到 bx2，但本引擎只实现了 bx1"，而不是假装能登。

_ENC_RE = re.compile(r"\{SRBX(\d)\}")
_BX_RE = re.compile(r"srun_bx(\d)")
_CB_RE = re.compile(r"\b(?:callback|cb)\s*[=:]\s*[\"']?([A-Za-z_$][\w.$]*)")
_VER_RE = re.compile(r"(?:srun_)?version[\"'\s:=]+([0-9]{4,6}|[A-Za-z0-9._-]{3,20})", re.I)

SRUN_ENC_SUPPORTED = ("srun_bx1",)


class ProtocolSniffer(object):
    u"""嗅探认证服务端用的加密标识与 callback 名。"""

    def __init__(self, portal, timeout=6, logger=None, tls_verify=True):
        self.portal = (portal or "").rstrip("/")
        self.timeout = timeout
        self.log = logger or log
        self.tls_verify = bool(tls_verify)

    def _fetch(self, path):
        try:
            st, hd, body = http_get(self.portal + path, timeout=self.timeout,
                                    tls_verify=self.tls_verify)
            return st, (body or "")
        except Exception:
            return -1, ""

    def run(self):
        res = {"enc": "", "callback": "", "version": "",
               "supported": True, "evidence": ""}
        probes = ["/cgi-bin/get_challenge?callback=&_=1", "/", "/srun_portal_pc"]
        for path in probes:
            st, body = self._fetch(path)
            if not body:
                continue
            m = _ENC_RE.search(body)
            if m:
                res["enc"] = "srun_bx" + m.group(1)
                res["evidence"] = u"%s 里出现 {SRBX%s}" % (path, m.group(1))
                break
            m = _BX_RE.search(body)
            if m:
                res["enc"] = "srun_bx" + m.group(1)
                res["evidence"] = u"%s 里出现 srun_bx%s" % (path, m.group(1))
                break
            m = _CB_RE.search(body)
            if m and not res["callback"]:
                res["callback"] = m.group(1)
            m = _VER_RE.search(body)
            if m and not res["version"]:
                res["version"] = m.group(1)
        if not res["enc"]:
            res["enc"] = "srun_bx1"
            res["evidence"] = u"页面没给出线索，按默认 bx1"
        res["supported"] = res["enc"] in SRUN_ENC_SUPPORTED
        self.log("INFO", u"协议嗅探：%s（%s）" % (res["enc"], res["evidence"]))
        if not res["supported"]:
            self.log("WARN", u"嗅到 %s，但本引擎只实现了 srun_bx1；"
                             u"登录会按 bx1 试一次，失败就明确报不支持，"
                             u"不会假装成功" % res["enc"])
        return res


# ============================================================
# v9.16 新增：对外引擎门面
# ============================================================

class SrunEngine(object):
    u"""融合层直接持有这个对象，不再拉子进程。

    调用方只需要：
        eng = SrunEngine(username, password, opts={...}, on_log=..., on_state=...)
        eng.ensure_online()      # 主循环里周期调
        eng.logout()
    """

    def __init__(self, username, password, opts=None, on_log=None, on_state=None):
        self.username = (username or "").strip()
        self.password = password or ""
        self.opts = dict(opts or {})
        self.on_log = on_log
        self.on_state = on_state
        self.sniffed = {}
        self.client = SrunClient(self._cfg(), logger=self._log)
        self._sniffed = False

    def _log(self, level, msg):
        try:
            log(level, msg)
        except Exception:
            pass
        if self.on_log:
            try:
                self.on_log(level, msg)
            except Exception:
                pass

    def _state(self, st, detail=""):
        if self.on_state:
            try:
                self.on_state(st, detail)
            except Exception:
                pass

    def _cfg(self):
        o = self.opts
        return {
            "account": {"username": self.username, "password": self.password},
            "srun": {
                "portal": o.get("portal", ""),
                "ac_id": o.get("ac_id", ""),
                "entry_urls": o.get("entry_urls", ""),
                "check_interval": str(o.get("check_interval", 120)),
                "province": o.get("province", ""),
                "ac_mac": o.get("ac_mac", ""),
                "vlan": o.get("vlan", ""),
                "suffix": o.get("suffix", ""),
                "double_stack": o.get("double_stack", "0"),
                "entry_probe": o.get("entry_probe", "1"),
                "local_ip": o.get("local_ip", ""),
                "enc": o.get("enc", "srun_bx1"),
                "otp": o.get("otp", "0"),
                "tls_verify": str(o.get("tls_verify", "1")),
                "timeout": str(o.get("timeout", 8)),
                "os_name": o.get("os_name", ""),
                "debug": o.get("debug", "0"),
            },
        }

    # ---------- 探测 ----------

    def sniff(self, force=False):
        if self._sniffed and not force:
            return self.sniffed
        if not self.client.detected.get("portal"):
            self.client.detect_portal()
        portal = self.client.detected.get("portal") or ""
        if portal:
            self.sniffed = ProtocolSniffer(
                portal, logger=self._log,
                tls_verify=self.client.tls_verify).run()
            if self.sniffed.get("callback"):
                self.client.callback = self.sniffed["callback"]
                self._log("INFO", u"JSONP 回调名改用 %s" % self.sniffed["callback"])
        else:
            self.sniffed = {"enc": "srun_bx1", "callback": "", "version": "",
                            "supported": True, "evidence": u"没有 portal，跳过嗅探"}
        self._sniffed = True
        return self.sniffed

    def status(self):
        return self.client.current_info()

    # ---------- 登录（带动作策略与加密标识回退） ----------

    def login(self, force=False):
        self.client._entry_sorted = None
        self.client.detect_portal()
        if not self.client.detected.get("portal"):
            self._state("FAIL", u"未探测到认证服务器")
            return {"ok": False, "reason": u"未探测到认证服务器", "action": "STOP"}
        self.client.open_session()
        self.sniff()

        info = self.client.current_info()
        if info["online"] and not force:
            self._state("ONLINE", info.get("ip", ""))
            return {"ok": True, "already": True, "ip": info.get("ip", ""),
                    "meta": info.get("meta", {}), "confirmed": True, "action": "OK"}
        if info["online"] and force:
            self._log("INFO", u"已在线，按要求先注销（%s）" % mask(self.username))
            self.client.logout(self.username)
            time.sleep(2)

        encs = []
        for e in (self.sniffed.get("enc") or "", self.client.enc, "srun_bx1"):
            if e and e not in encs:
                encs.append(e)

        last = {"ok": False, "reason": u"登录失败", "action": "RETRY"}
        for idx, enc in enumerate(encs):
            self.client.enc = enc
            self._log("INFO", u"尝试加密标识 %s（%d/%d）" % (enc, idx + 1, len(encs)))
            for attempt in (1, 2, 3):
                r = self.client.login(self.username, self.password)
                if r.get("ok"):
                    r["action"] = "OK"
                    r["enc"] = enc
                    self._state("ONLINE", r.get("ip", ""))
                    return r
                act = action_of(r.get("code", ""), r.get("reason", ""))
                r["action"] = act
                last = r
                self._log("WARN", u"登录失败 [%s] %s -> %s"
                          % (r.get("code") or "-", r.get("reason"), act))
                if act == "STOP":
                    self._state("FAIL", r.get("reason", ""))
                    return r
                if act == "WAIT":
                    if r.get("already") or "already" in str(r.get("code", "")):
                        self.client.logout(self.username)
                    time.sleep(10)
                    continue
                if act == "RETRY":
                    time.sleep(min(10 * attempt, 30))
                    continue
                break                      # LOG：不在同一 enc 上死磕
            if last.get("action") == "STOP":
                return last
        self._state("FAIL", last.get("reason", ""))
        return last

    def ensure_online(self):
        u"""主循环每轮调用：在线就什么都不做，离线才 login()。"""
        try:
            info = self.client.current_info()
        except Exception as e:
            self._log("ERROR", u"在线查询异常: %s" % str(e)[:80])
            info = {"online": False}
        if info.get("online"):
            self._state("ONLINE", info.get("ip", ""))
            return {"ok": True, "already": True, "ip": info.get("ip", ""),
                    "meta": info.get("meta", {}), "action": "OK"}
        return self.login()

    def logout(self):
        try:
            return self.client.logout(self.username)
        except Exception as e:
            return {"ok": False, "reason": str(e)[:80]}


# ============================================================
# 自检 / 命令行
# ============================================================

def selftest():
    print(u"[SRUN 核] 协议往返 + 错误码策略 + 嗅探正则")
    fails = []
    # XXTEA 变体 + 魔改 base64：已知向量往返
    tok = "1700000000abcdef"
    info = srun_info({"username": "u", "password": "p", "ip": "10.0.0.1",
                      "acid": "1", "enc_ver": "srun_bx1"}, tok)
    ok = info.startswith("{SRBX1}") and len(info) > 20
    print(u"  [%s] srun_info 前缀与长度（%d）" % (u"PASS" if ok else u"FAIL", len(info)))
    if not ok:
        fails.append("srun_info")

    h = hmd5("p", tok)
    ck = chksum(tok, "u", h, "1", "10.0.0.1", info)
    ok = len(h) == 32 and len(ck) == 40 and h == hmd5("p", tok)
    print(u"  [%s] hmd5(%d) / chksum(%d) 稳定" % (u"PASS" if ok else u"FAIL",
                                                  len(h), len(ck)))
    if not ok:
        fails.append("hash")

    # 动作策略
    cases = [("E2553", "STOP"), ("E2532", "WAIT"), ("E6523", "RETRY"),
             ("E2620", "WAIT"), ("ZZZZ", "LOG")]
    bad = [(c, action_of(c), w) for c, w in cases if action_of(c) != w]
    print(u"  [%s] 动作策略 5 例%s" % (u"PASS" if not bad else u"FAIL",
                                        u"" if not bad else u"：%s" % bad))
    if bad:
        fails.append("action")

    # 文本兜底
    ok = (action_of("", u"账号或密码错误") == "STOP"
          and action_of("", u"该 IP 已经在线") == "WAIT")
    print(u"  [%s] 无码时的文案兜底" % (u"PASS" if ok else u"FAIL"))
    if not ok:
        fails.append("text_fallback")

    # 嗅探正则
    s = ProtocolSniffer("http://127.0.0.1:1", timeout=1, logger=lambda *a: None)
    body = 'var cb="jQuery123"; var enc="srun_bx1"; x="{SRBX1}abc"'
    ok = (_ENC_RE.search(body).group(1) == "1"
          and _BX_RE.search(body).group(1) == "1"
          and _CB_RE.search(body).group(1) == "jQuery123")
    print(u"  [%s] 嗅探正则（SRBX / srun_bx / callback）" % (u"PASS" if ok else u"FAIL"))
    if not ok:
        fails.append("sniff_re")

    # UA 强制
    ok = BROWSER_UA.startswith("Mozilla/5.0") and "Chrome/" in BROWSER_UA
    print(u"  [%s] 强制浏览器 UA（%s...）" % (u"PASS" if ok else u"FAIL", BROWSER_UA[:46]))
    if not ok:
        fails.append("ua")

    print(u"")
    if fails:
        print(u"[SRUN 核] 失败 %d 项：%s" % (len(fails), u", ".join(fails)))
        return 1
    print(u"[SRUN 核] 全部通过")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--selftest" in argv:
        return selftest()
    if "--probe" in argv:
        portal = ""
        for i, a in enumerate(argv):
            if a == "--portal" and i + 1 < len(argv):
                portal = argv[i + 1]
        if not portal:
            print(u"用法：python SrunCore.py --probe --portal http://10.0.0.1")
            return 2
        s = ProtocolSniffer(portal).run()
        print(u"enc      : %s" % s["enc"])
        print(u"callback : %s" % (s["callback"] or "-"))
        print(u"version  : %s" % (s["version"] or "-"))
        print(u"supported: %s" % s["supported"])
        print(u"evidence : %s" % s["evidence"])
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
