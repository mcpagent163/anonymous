# -*- coding: utf-8 -*-
"""
匿名者 · 深澜（Srun）校园网认证助手
================================================
仅用于本人合法账号、本人有权接入的网络。

协议链路（SRun portal server）：
  1. GET /cgi-bin/get_challenge?callback=&username=&ip=&_=ts
       → 取 challenge、client_ip
  2. hmd5  = hmac-md5(key=challenge, msg=password)
  3. info  = {SRBX1} + 魔改Base64(XXTEA变体(JSON{username,password,ip,acid,enc_ver}, challenge))
  4. chksum = sha1(challenge + username + challenge + hmd5 + ... + challenge + info)
  5. GET /cgi-bin/srun_portal?action=login&...
  6. 在线查询 GET /cgi-bin/rad_user_info?callback=&_=ts

隐私红线：
  - 日志、报告、面板、异常展示里的账号一律打码（mask），不出现完整账号
  - 密码绝不写日志、不进命令行、不进报告
  - 进程命令行不传账号；账号只从本地配置读取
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

APP_NAME = u"匿名者 · 深澜认证助手"
# v1.3（匿名者 v9.24）：凭据只读写 ANV4 密文，HTTPS 默认严格校验证书
APP_VERSION = u"v1.3"

CALLBACK = "json"
_N = "200"
_TYPE = "1"
_ENC_VER = "srun_bx1"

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
_SSL_STRICT = ssl.create_default_context()
_SSL_COMPAT = ssl.create_default_context()
_SSL_COMPAT.check_hostname = False
_SSL_COMPAT.verify_mode = ssl.CERT_NONE
_TLS_VERIFY = True


def _mk_opener(ctx):
    return urllib.request.build_opener(
        _NoRedirect,
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(_CJAR),
    )


_OPENER_STRICT = _mk_opener(_SSL_STRICT)
_OPENER_COMPAT = _mk_opener(_SSL_COMPAT)


def http_get(url, params=None, headers=None, timeout=8.0, ua=None):
    """返回 (status, headers, body_text)。302 不跟随，Location 在 headers['Location']。"""
    if params:
        qs = urllib.parse.urlencode(params)
        url = url + ("&" if "?" in url else "?") + qs
    req = urllib.request.Request(url)
    req.add_header("User-Agent", ua or random.choice(_UA_POOL))
    req.add_header("Accept", "*/*")
    req.add_header("Accept-Language", "zh-CN,zh;q=0.9")
    # 个别网关不管三七二十一就 gzip 回来，urllib 不会自动解压，
    # 不解压 decode 出来是乱码 -> JSONP 找不到 { -> 误报"无响应数据"
    req.add_header("Accept-Encoding", "identity")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        opener = _OPENER_STRICT if _TLS_VERIFY else _OPENER_COMPAT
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
    "account": {"username": "", "password": "", "password_enc": ""},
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
        "tls_verify": "1",       # v1.3：1=严格校验证书；0=兼容自签证书旧网关（有风险）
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
    global _TLS_VERIFY
    if not os.path.exists(CONFIG_FILE):
        save_config(DEFAULT_CFG)
        cfg_new = json.loads(json.dumps(DEFAULT_CFG))
        tv = str(cfg_new["srun"].get("tls_verify", "1")).strip().lower()
        _TLS_VERIFY = tv not in ("0", "false", "no", "off", "insecure", "disable")
        return cfg_new
    try:
        text = io_open(CONFIG_FILE, encoding="utf-8").read()
        raw = _parse_ini(text)
    except Exception:
        raw = {}
    cfg = json.loads(json.dumps(DEFAULT_CFG))
    for sec in ("account", "srun"):
        for k, v in (raw.get(sec) or {}).items():
            cfg[sec][k] = v
    # v1.3：TUI/融合层同步的是 password_enc（与 AnonymousAuth 共用 ANV4
    # 密钥材料）。旧入口以前只认明文 password，导致密文同步后登不上。
    try:
        penc = (cfg["account"].get("password_enc") or "").strip()
        if penc and not (cfg["account"].get("password") or "").strip():
            root_dir = os.path.abspath(os.path.join(BASE_DIR, "..", ".."))
            if root_dir not in sys.path:
                sys.path.insert(0, root_dir)
            import AnonymousAuth as _root_auth
            obj = _root_auth.open_cred(penc)
            if obj and obj.get("password"):
                cfg["account"]["password"] = obj.get("password") or ""
                if obj.get("username") and not (cfg["account"].get("username") or "").strip():
                    cfg["account"]["username"] = obj["username"]
    except Exception as e:
        try:
            sys.stderr.write(u"[深澜] 解密 password_enc 失败：%s\n" % e)
        except Exception:
            pass
    tv = str(cfg["srun"].get("tls_verify", "1")).strip().lower()
    _TLS_VERIFY = tv not in ("0", "false", "no", "off", "insecure", "disable")
    return cfg


def save_config(cfg):
    u"""保存引擎配置。

    v1.3：密码绝不再明文写回 config.ini。优先用融合层的 ANV4 密钥材料
    加密为 password_enc；写不出密文时宁可不写密码行，也不降级明文。
    """
    lines = ["# 匿名者 · 深澜认证助手 配置（密码只存本机，勿外传）", ""]
    lines.append("[account]")
    lines.append("username=" + cfg["account"].get("username", ""))
    pwd = cfg["account"].get("password", "") or ""
    enc = cfg["account"].get("password_enc", "") or ""
    if pwd:
        try:
            root_dir = os.path.abspath(os.path.join(BASE_DIR, "..", ".."))
            if root_dir not in sys.path:
                sys.path.insert(0, root_dir)
            import AnonymousAuth as _root_auth
            sealed = _root_auth.seal_cred({
                "username": cfg["account"].get("username", ""),
                "password": pwd,
            })
            if sealed:
                enc = sealed
                pwd = ""
        except Exception:
            pwd = ""
    cfg["account"]["password_enc"] = enc
    lines.append("password=")
    lines.append("password_enc=" + enc)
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
        self.entry_blocked = set()
        self._entry_sorted = None
        self._session_opened = False
        self.detected = {"portal": "", "ac_id": "", "ip": "", "url": "",
                        "entry_host": "", "mac": "", "vlan": ""}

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
            http_get(portal + "/", timeout=self.timeout)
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
            status, headers, body = http_get("http://" + host + "/", timeout=6)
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
                                 {"callback": CALLBACK, "ip": ip, "_": _ts()},
                                 timeout=self.timeout)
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
        params = {"callback": CALLBACK, "username": username, "ip": lip, "_": _ts()}
        for attempt in (1, 2):
            st, hd, body = http_get(portal + "/cgi-bin/get_challenge", params,
                                    timeout=self.timeout)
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
            "callback": CALLBACK, "action": "login",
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
            st, hd, body = http_get(portal + path, params, timeout=self.timeout)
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
        return {"ok": False, "reason": reason, "meta": meta, "raw": d}

    def logout(self, username):
        portal = self.detected.get("portal") or self._normalize_portal(self.portal_manual)
        if not portal:
            return {"ok": False, "reason": u"没有 portal"}
        su = apply_suffix(username, self.cfg["srun"].get("suffix", ""))
        params = {"callback": CALLBACK, "action": "logout",
                  "username": su, "_": _ts()}
        st, hd, body = http_get(portal + "/cgi-bin/srun_portal", params, timeout=self.timeout)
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
# 保活后台线程
# ============================================================

# ---- 优雅退出标记 ----
# 融合层点"停止引擎"不会先 taskkill，而是往本目录丢一个 quit.flag。
# 主循环每一小段看一眼，看到就自己收尾退出，避免硬杀留下
# "会话没注销 / 认证状态没回落"的脏数据。
_QUIT_FLAG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "quit.flag")


def _quit_requested():
    u"""融合层是否请求我退出。"""
    try:
        return os.path.exists(_QUIT_FLAG)
    except Exception:
        return False


def _ack_quit():
    u"""退出前把标记删掉，否则下次启动会立刻又退。"""
    try:
        if os.path.exists(_QUIT_FLAG):
            os.remove(_QUIT_FLAG)
    except Exception:
        pass


class Keeper(threading.Thread):
    def __init__(self, client, cfg, state):
        super(Keeper, self).__init__(name="srun-keeper", daemon=True)
        self.client = client
        self.cfg = cfg
        self.state = state
        self.fail_streak = 0

    def run(self):
        try:
            base = max(30, int(self.cfg["srun"].get("check_interval", "120") or 120))
        except Exception:
            base = 120
        user = self.cfg["account"].get("username", "")
        pwd = self.cfg["account"].get("password", "")

        while not self.state["quit"]:
            if _quit_requested():
                log("WARN", u"收到 quit.flag，优雅退出保活")
                self.state["quit"] = True
                break
            STATS["rounds"] += 1
            try:
                info = self.client.current_info()
                if info["online"]:
                    STATS["online"] += 1
                    self.fail_streak = 0
                    self.state["status"] = u"已在线 · 网络正常"
                    self.state["user"] = user
                else:
                    STATS["login_try"] += 1
                    r = self.client.login_flow(user, pwd)
                    if r["ok"]:
                        STATS["login_ok"] += 1
                        self.fail_streak = 0
                        if r.get("confirmed") is False:
                            self.state["status"] = u"已上线（二次确认待核实）"
                        else:
                            self.state["status"] = u"认证通过 · 已上线"
                    else:
                        self.fail_streak += 1
                        self.state["status"] = u"认证失败: " + r.get("reason", "")
            except Exception as e:
                self.fail_streak += 1
                log("ERROR", u"保活轮次异常: %s" % str(e)[:100])
                self.state["status"] = u"异常: %s" % str(e)[:60]

            # 连续失败时线性退避，封顶 6 倍间隔，避免对认证服务频繁尝试
            interval = min(base * (1 + self.fail_streak), base * 6)
            slept = 0
            while slept < interval and not self.state["quit"]:
                if _quit_requested():
                    log("WARN", u"收到 quit.flag，优雅退出保活")
                    self.state["quit"] = True
                    break
                time.sleep(0.5)
                slept += 0.5


# ============================================================
# 面板（tkinter，局部 import；Tk 对象只在主线程碰）
# ============================================================

def _make_state(cfg):
    return {"quit": False, "status": u"正在启动...",
            "user": cfg["account"].get("username", "")}


_ICON_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAGHUlEQVR4nMVXQW8b1xH+Zt9b7ooil6RsCz2nQHNoKp8sF5Xj1qKtGFHiBol7iw/pH2hQH+oCvaRo2lORHm0D8cEpICNFXFmqbcV27MaB1Cq++UIbKWC4diGLpEmKu8t9u9zd6WFFRhQpS2jc9gOIt+DOm5k3M9+bHUICASACoGezuV8R4RBALwOIAWj4ZljXwV8w45Ztr/0GQLtjkzoPuVzuMEAnATrKDAA8UBsRgYigaf1+RVEEAGAetJdABAC8APDv19bWbgAQBACZTGFC0/gLIiJm7njXY0EIgSiKEEURlFKIonafiXQ6AyKCYRiIomizIzGAiIh0ZuY4ppcdp75IuVwuz4xZIu2HzBwASG02zMxYW2tgeDiDdHoI+/aNY2LiB2i1WtA0DUSEIAgwM3MBnudhdfUJ0ulhmKY5yJGAiFLM8edEeIMyGeuUEOJ36yfXN0pKKdFsNkEEFItFvPvuzzA2NoahoSHk8/me0zMzVlZWoJSP8+fP48MPz+Hx43/CsvIgos1OtIlIj6Lol2RZuUWAvr/+oht2KSXq9RomJydx8uTPcfDgQRARfN9PNLTboCSpXaRSKcRxjEwmg0ePHuGjj/6IDz74A8KwDV1P3m1IBwD+O+VyBd5cNEJINBo1TE9P48KFGZim2S083/dh2zaklD2nYmYQEQqFAuI4RhRF0HUds7OzePvtExBCgEjr2UNEIMvKRxtPLoSA6zo4cOAA5ufnEMcxbNvGuXPnYNvJ/0ePvoJGowEhRNe4lBK+7+Ps2bOwbQcTExMoFidhmiY++eQiTpw4gaGh9MYoJJGwrDxv/OXzIyylzleuXOUgCNhxHH7rreOMhJdsmkN8/foNDoKAK5UK12o1rlarrJQaIHedPc9jpRRPTR1lISQXCrt67PU4UCjsYl1P8bFjb7Druux5Hs/OzrKUOu/atYdHR7/FUko+cmSKm80mP336lCuVCiultpB7hRuNBiul+OrVBc5kspzLFXoc6OE6EaHdDjA+vg+GYcAwDNy69VeEYcJ5pRSGh7NYXv4SlUoFuq4jDMNnyC2jWq0iiiKMjX0P+XwBYRj2FO+W1yyRBs/zcOjQjyBlwk7TNOG6NvbvH8eePXsQhiHS6TSUUlvKjY6OIgiCPsZ0sVUKPM/jcrnMvu/zm2/210AYhvzw4UNeWvobO47DnucNrBXP89h1XV5YGJwCsqx8Dwc1TYPj2Jibm8Phw0XYto04jnHmzJkuC6amjoCZMTc3j9Onz+DKlb/A8zy02+0uCzpsqVar2L17N6anX8dnn92AZeW6PaMvAp0opFIGT04W2XVdrtdrXC6XuQOlFK+urrLv+/zqq9MMgD/99BorpbharXblPM/jx4//xczMH3/8JzYMk/P5Ed5sr8+BxIndTKTxa6+9zq7rchAEXC6XuVwu88rKCrfbbb506RJLqbOUOheLh7nVanG1WuUnT57w6uoq12o1Zma+ePHPPDycYcvK9YW/jwUdRFGIQmEEly9fxrFjP8bNmzchpYQQApZlQSmFmZkLsCwLL7zwbdy9exeLi0vIZrMYHk6aUL3ewHvv/RrvvPPT9dSKgW26rwY2QkoJx3EQBArvv/9bnDr1C1y7dh0vvfRdLC9/ib1796JUKuHFF7+DUuke9u8fx1df/QMjIwUcP/4T3LtX2qoZfV1zWxkHgDAMkcvlAAC2bUPTNNy+fRvtdhsPHjyAlAKlUgmGYeD+/fuwbRt37txBpVKFUgqWlYemaVsa39YB4OuvHF1POJ7NZiGlRCqVgqZp3UZlmiYMI4VMJgPDSEEIgTAMn2l8Rw4AyQ2plIJt22i1Wmg2mwPXtbUmXNftUndHup9VAx0wc/dq9n2/ewVLKQeuQgh4nrft6XfsAADEcYw4jrs57RTWVmunVW8HuSMpJDdk5/twO+PPqvo+veh+Hm2PjtKdrjtArBHRNx08/mMQkaYxx0tIorDjSDwHxABi5nhJi2OeX49CtN2u54iIiLQ45nlNCDqdDAmkAwj+B8aDZDqKPxeCTu94NHsOGDiaaQCE49QXiXgK4IUkEv+NwiQt0c0LRDzlOPVFdIZT/B/H838D0Wb+JkUMEpsAAAAASUVORK5CYII="
)


def _apply_icon(root, tk):
    u"""把窗口左上角那个 tk 羽毛换成骷髅。

    深澜引擎是纯标准库写的，没有 PIL，所以缩放只能靠 PhotoImage.subsample
    （整数倍，32->16 正好）。引用必须挂在窗口上，否则会被 GC 掉、
    图标又会悄悄变回羽毛。
    """
    refs = []
    try:
        big = tk.PhotoImage(data=_ICON_B64)
        refs.append(big)
        try:
            refs.append(big.subsample(2, 2))
        except Exception:
            pass
        root.iconphoto(True, *refs)
        root._anon_icon_refs = refs
    except Exception:
        return False
    # Windows 任务栏认 ico；中文目录下 wm iconbitmap 会静默失败，
    # 所以先复制到一个纯英文路径再设。
    if os.name == "nt":
        ico = os.path.join(BASE_DIR, "skull.ico")
        if os.path.exists(ico):
            try:
                ico.encode("ascii")
                target = ico
            except Exception:
                import tempfile
                target = os.path.join(tempfile.gettempdir(), "_anon_srun_skull.ico")
                try:
                    with open(ico, "rb") as f:
                        data = f.read()
                    with open(target, "wb") as f:
                        f.write(data)
                except Exception:
                    target = ""
            if target:
                try:
                    root.iconbitmap(target)
                except Exception:
                    pass
    return True


class ControlPanel(object):
    def __init__(self, root, client, cfg, state):
        import tkinter as tk
        import tkinter.ttk as ttk
        self.tk, self.ttk, self.root = tk, ttk, root
        self.client, self.cfg, self.state = client, cfg, state
        self._last_log = 0
        self._tick_after = None

        root.title(APP_NAME)
        _apply_icon(root, tk)
        root.configure(bg="#111114")
        root.geometry("448x620")
        root.minsize(410, 540)

        font_big = ("Microsoft YaHei UI", 13, "bold")
        self.font_cn = ("Microsoft YaHei UI", 10)
        self.font_small = ("Microsoft YaHei UI", 9)

        tk.Label(root, text=u"⚰  " + APP_NAME, fg="#e8e8ea", bg="#111114",
                 font=font_big).pack(anchor="w", padx=14, pady=(10, 2))
        self.lbl_status = tk.Label(root, text=u"正在启动...", fg="#4ade80",
                                   bg="#111114", font=self.font_cn)
        self.lbl_status.pack(anchor="w", padx=14, pady=(4, 0))

        urow = tk.Frame(root, bg="#111114")
        urow.pack(fill="x", padx=14, pady=(2, 0))
        self.lbl_user = tk.Label(urow, text=u"账号: " + mask(state["user"]),
                                 fg="#9ca3af", bg="#111114", font=self.font_small)
        self.lbl_user.pack(side="left")
        tk.Button(urow, text=u"改账号 / 设置", command=self.open_settings,
                  bg="#2b2b31", fg="#fbbf24", activebackground="#3a3a42",
                  relief="flat", font=("Microsoft YaHei UI", 8),
                  cursor="hand2", padx=8, pady=1).pack(side="right")

        self.lbl_stats = tk.Label(root, text=u"轮次 0 · 在线 0 · 登录 0/0",
                                  fg="#6b7280", bg="#111114",
                                  font=self.font_small, anchor="w")
        self.lbl_stats.pack(anchor="w", padx=14, pady=(2, 0))

        tk.Label(root, text=u"运行记录", fg="#9ca3af", bg="#111114",
                 font=self.font_small).pack(anchor="w", padx=14, pady=(8, 2))
        self.txt = tk.Text(root, height=12, bg="#0b0b0d", fg="#d4d4d8",
                           insertbackground="#d4d4d8", font=("Consolas", 9),
                           relief="flat", wrap="word")
        self.txt.pack(fill="both", expand=True, padx=14)
        self.txt.configure(state="disabled")

        btns = tk.Frame(root, bg="#111114")
        btns.pack(fill="x", padx=14, pady=10)

        def mkbtn(text, cmd, color="#2b2b31"):
            b = tk.Button(btns, text=text, command=cmd, bg=color, fg="#e8e8ea",
                         activebackground="#3a3a42", activeforeground="#fff",
                         relief="flat", font=self.font_small, cursor="hand2",
                         padx=7, pady=6)
            b.pack(side="left", padx=(0, 5))
            return b

        mkbtn(u"重新登录", self.reconnect, "#1f6feb")
        mkbtn(u"网络诊断", self.diagnose, "#1d5c3a")
        mkbtn(u"注销下线", self.do_logout, "#4b1d1d")
        mkbtn(u"退出程序", self.shutdown, "#7f1d1d")

        root.protocol("WM_DELETE_WINDOW", self.shutdown)
        self._tick()

    # ---------- 刷新 ----------

    def _tick(self):
        if self.state.get("quit"):
            return
        try:
            self.lbl_status.configure(text=self.state.get("status") or "-")
            self.lbl_user.configure(text=u"账号: " + mask(self.state.get("user")))
            self.lbl_stats.configure(
                text=u"轮次 %d · 在线 %d · 登录 %d/%d"
                     % (STATS["rounds"], STATS["online"], STATS["login_ok"], STATS["login_try"]))
            # 【修】同 headless：deque 满了以后 len() 不再增长，
            # 用条数当游标会让日志面板永久停在 500 条。
            ring = list(LOG_RING)
            if ring:
                if getattr(self, "_last_ring_item", None) is None:
                    new_items = ring
                else:
                    idx = -1
                    for i in range(len(ring) - 1, -1, -1):
                        if ring[i] == self._last_ring_item:
                            idx = i
                            break
                    new_items = ring[idx + 1:]
                if new_items:
                    self.txt.configure(state="normal")
                    for t, lv, msg in new_items:
                        self.txt.insert("end", "%s [%s] %s\n" % (t, lv, msg))
                    self.txt.see("end")
                    self.txt.configure(state="disabled")
                self._last_ring_item = ring[-1]
        except Exception:
            pass
        self._tick_after = self.root.after(700, self._tick)

    # ---------- 动作 ----------

    def reconnect(self):
        def work():
            log("INFO", u"手动触发重新登录（账号 %s）" % mask(self.state.get("user")))
            self.state["status"] = u"正在重新登录..."
            r = self.client.login_flow(self.cfg["account"].get("username", ""),
                                       self.cfg["account"].get("password", ""),
                                       force=True)
            if r["ok"]:
                log("INFO", u"重新登录通过")
                if r.get("confirmed") is False:
                    self.state["status"] = u"已上线（二次确认待核实）"
                else:
                    self.state["status"] = u"认证通过 · 已上线"
            else:
                log("WARN", u"重新登录失败: %s" % r.get("reason", ""))
                self.state["status"] = u"认证失败: " + r.get("reason", "")
        threading.Thread(target=work, name="manual-login", daemon=True).start()

    def do_logout(self):
        def work():
            r = self.client.logout(self.cfg["account"].get("username", ""))
            if r["ok"]:
                log("INFO", u"已注销下线")
                self.state["status"] = u"已注销"
            else:
                log("WARN", u"注销失败: %s" % r.get("reason", ""))
        threading.Thread(target=work, name="manual-logout", daemon=True).start()

    def diagnose(self):
        self.client.detect_portal()
        win = self.tk.Toplevel(self.root)
        win.title(u"网络诊断")
        win.configure(bg="#111114")
        win.geometry("520x540")
        box = self.tk.Text(win, bg="#0b0b0d", fg="#d4d4d8", font=("Consolas", 9),
                           relief="flat", wrap="word")
        box.pack(fill="both", expand=True, padx=10, pady=10)

        lines = []
        lines.append(u"本机 IP : %s" % resolve_ip(self.cfg))
        lines.append(u"网卡 IP : %s" % (", ".join(list_local_ips()) or "-"))
        lines.append(u"本机 MAC: %s" % (local_mac() or "-"))
        lines.append(u"系统上报: %s / %s" % os_agent(self.cfg["srun"].get("os_name", "")))
        lines.append(u"本机时间: %s（认证报 E6522 请先同步系统时间）"
                     % time.strftime("%Y-%m-%d %H:%M:%S"))
        det = self.client.detected
        lines.append(u"认证服务器: %s" % (det.get("portal") or u"未探测到"))
        lines.append(u"入口域名 : %s" % (det.get("entry_host") or "-"))
        lines.append(u"ac_id    : %s" % (det.get("ac_id") or "-"))
        lines.append(u"MAC(ac) : %s" % (det.get("mac") or local_mac() or "-"))
        lines.append(u"VLAN     : %s" % (det.get("vlan") or "0"))
        lines.append(u"回跳 URL : %s" % (det.get("url") or "-"))
        lines.append(u"账号后缀: %s" % (self.cfg["srun"].get("suffix") or u"无"))
        lines.append(u"双栈     : %s" % (u"开启" if self.cfg["srun"].get("double_stack") == "1" else u"仅 IPv4"))
        info = self.client.current_info()
        lines.append(u"在线状态: %s" % (u"在线 " + info["ip"] if info["online"] else u"未在线（" + info["reason"] + u")"))
        meta = info.get("meta") or {}
        if meta.get("balance") not in (None, "", "0", 0):
            lines.append(u"账户余额: %s" % meta["balance"])
        if meta.get("flux") not in (None, "", "0", 0):
            lines.append(u"剩余流量: %s" % meta["flux"])
        if meta.get("times") not in (None, "", "0", 0):
            lines.append(u"剩余时长: %s" % meta["times"])
        if meta.get("real_name"):
            lines.append(u"实名     : %s" % mask(meta["real_name"]))

        lines.append(u"")
        lines.append(u"连通性自检：")
        portal_host = urllib.parse.urlparse(det.get("portal") or "").netloc
        for label, host in ((u"入口", det.get("entry_host")), (u"认证", portal_host)):
            if not host:
                lines.append(u"  %s -" % label)
                continue
            ok, ms, ip, err = tcp_ping(host, 80, 2.0)
            lines.append(u"  %s %-22s %s" % (label, host,
                         u"%dms %s" % (ms, ip) if ok else u"失败 " + err))
        lines.append(u"")
        lines.append(u"政府门户暗测（后台静默结果）：")
        if GOV_CACHE["done"]:
            for row in GOV_CACHE["rows"]:
                if row["ok"]:
                    lines.append(u"  %-4s %-22s %4dms  %s"
                                 % (row["prov"], row["host"], row["ms"], row["ip"]))
                else:
                    lines.append(u"  %-4s %-22s 失败 %s"
                                 % (row["prov"], row["host"], row["err"]))
        else:
            lines.append(u"  探测中，稍后再看")
        box.insert("end", "\n".join(lines))
        box.configure(state="disabled")

    def open_settings(self):
        cfg = self.cfg
        win = self.tk.Toplevel(self.root)
        win.title(u"设置")
        win.configure(bg="#111114")
        win.geometry("460x780")
        win.transient(self.root)

        def ent(row, label, value, secret=False):
            tk.Label(win, text=label, fg="#9ca3af", bg="#111114",
                     font=self.font_small).pack(anchor="w", padx=16, pady=(8, 0))
            e = tk.Entry(win, width=52, bg="#0b0b0d", fg="#e8e8ea",
                         insertbackground="#e8e8ea", relief="flat",
                         show="*" if secret else "")
            e.pack(anchor="w", padx=16, pady=(2, 0))
            e.insert(0, value)
            return e

        e_user = ent(0, u"账号（学号/工号）", cfg["account"].get("username", ""))
        e_pwd = ent(0, u"密码（只存本机）", cfg["account"].get("password", ""), True)
        e_portal = ent(0, u"认证服务器 portal（留空=自动探测）", cfg["srun"].get("portal", ""))
        e_ac = ent(0, u"ac_id（留空=自动提取）", cfg["srun"].get("ac_id", ""))
        e_urls = ent(0, u"自定义入口域名（逗号分隔，须 .com/.cn 等合法后缀）",
                     cfg["srun"].get("entry_urls", ""))
        e_interval = ent(0, u"检测间隔（秒）", cfg["srun"].get("check_interval", "120"))
        e_prov = ent(0, u"省份（用于政府门户分流，如 重庆）", cfg["srun"].get("province", ""))
        e_mac = ent(0, u"MAC/ac（接入侧参数，可留空=本机）", cfg["srun"].get("ac_mac", ""))
        e_vlan = ent(0, u"VLAN（可留空=0）", cfg["srun"].get("vlan", ""))
        e_suffix = ent(0, u"账号后缀（如 @cmcc / @unicom / @telecom，可留空）",
                       cfg["srun"].get("suffix", ""))
        e_dstack = ent(0, u"双栈 1=IPv6，0=仅 IPv4", cfg["srun"].get("double_stack", "0"))
        e_probe = ent(0, u"入口测速 1=先测速挑最快，0=随机", cfg["srun"].get("entry_probe", "1"))
        e_localip = ent(0, u"本机 IP（多网卡绑定，留空=自动）", cfg["srun"].get("local_ip", ""))
        e_enc = ent(0, u"info 加密标识 enc（默认 srun_bx1）", cfg["srun"].get("enc", "srun_bx1"))
        e_otp = ent(0, u"动态口令 1=是，0=否", cfg["srun"].get("otp", "0"))
        e_timeout = ent(0, u"请求超时（秒）", cfg["srun"].get("timeout", "8"))
        e_osname = ent(0, u"os/name 上报（留空=按本机自适应）", cfg["srun"].get("os_name", ""))

        def save():
            cfg["account"]["username"] = e_user.get().strip()
            cfg["account"]["password"] = e_pwd.get().strip()
            cfg["srun"]["portal"] = e_portal.get().strip()
            cfg["srun"]["ac_id"] = e_ac.get().strip()
            cfg["srun"]["entry_urls"] = e_urls.get().strip()
            cfg["srun"]["check_interval"] = e_interval.get().strip() or "120"
            cfg["srun"]["province"] = e_prov.get().strip()
            cfg["srun"]["ac_mac"] = e_mac.get().strip()
            cfg["srun"]["vlan"] = e_vlan.get().strip()
            cfg["srun"]["suffix"] = e_suffix.get().strip()
            cfg["srun"]["double_stack"] = "1" if e_dstack.get().strip() == "1" else "0"
            cfg["srun"]["entry_probe"] = "0" if e_probe.get().strip() == "0" else "1"
            cfg["srun"]["local_ip"] = e_localip.get().strip()
            cfg["srun"]["enc"] = e_enc.get().strip() or "srun_bx1"
            cfg["srun"]["otp"] = "1" if e_otp.get().strip() == "1" else "0"
            cfg["srun"]["timeout"] = e_timeout.get().strip() or "8"
            cfg["srun"]["os_name"] = e_osname.get().strip()
            save_config(cfg)
            self.client.portal_manual = cfg["srun"]["portal"]
            self.client.ac_id = cfg["srun"]["ac_id"]
            self.client.enc = cfg["srun"]["enc"]
            self.client.otp = cfg["srun"]["otp"] == "1"
            self.client.os_name = cfg["srun"]["os_name"]
            try:
                self.client.timeout = max(3, int(cfg["srun"]["timeout"] or 8))
            except Exception:
                self.client.timeout = 8
            self.state["user"] = cfg["account"]["username"]
            silent_gov_probe(cfg["srun"].get("province", ""))
            log("INFO", u"设置已保存（账号 %s）" % mask(cfg["account"]["username"]))
            win.destroy()

        tk.Button(win, text=u"保存", command=save, bg="#1f6feb", fg="#fff",
                  relief="flat", font=self.font_small, cursor="hand2",
                  padx=14, pady=5).pack(pady=12)

    def shutdown(self):
        self.state["quit"] = True
        try:
            if self._tick_after:
                self.root.after_cancel(self._tick_after)
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass


# ============================================================
# 单实例 + 入口
# ============================================================

_LOCK_FILE = os.path.join(BASE_DIR, "srun.lock")


def _single_instance():
    """简单 PID 锁；已在跑就返回 False"""
    if os.path.exists(_LOCK_FILE):
        try:
            old = int(io_open(_LOCK_FILE, encoding="utf-8").read().strip())
            # 进程还在（同 PID）则判定重复
            if os.name == "nt":
                import ctypes
                k = ctypes.windll.kernel32
                h = k.OpenProcess(0x1000, False, old)
                if h:
                    k.CloseHandle(h)
                    return False
            else:
                os.kill(old, 0)
                return False
        except Exception:
            pass
    try:
        io_open(_LOCK_FILE, "w", encoding="utf-8").write(str(os.getpid()))
    except Exception:
        pass
    return True


def main():
    # 清掉上一轮可能残留的 quit.flag，否则这次一启动就自己退
    _ack_quit()
    cfg = load_config()
    if not _single_instance():
        try:
            import tkinter.messagebox as mb
            r = tk.Tk()
            r.withdraw()
            mb.showinfo(APP_NAME, u"程序已经在运行了")
            r.destroy()
        except Exception:
            pass
        return

    argv = [a.lower() for a in sys.argv[1:]]
    headless = any(a in ("--headless", "--console", "--nowin") for a in argv)

    state = _make_state(cfg)
    client = SrunClient(cfg)
    silent_gov_probe(cfg["srun"].get("province", ""))

    keeper = Keeper(client, cfg, state)
    keeper.start()

    if headless:
        # 无窗口模式：只跑保活，日志直接刷在这个控制台里。
        # 融合面板用这个开关，避免再弹一个 Tk 窗口（用户嫌两个窗口）。
        try:
            print(u"[深澜] 无窗口模式，保活已启动（Ctrl+C 退出）")
            print(u"[深澜] 账号 %s   检查间隔 %ss"
                  % (mask(cfg["srun"].get("username", "")),
                     cfg["srun"].get("check_interval", "120")))
        except Exception:
            pass
        # 【修】游标不能是"已打印条数"：LOG_RING 是 deque(maxlen=500)，
        # 攒满之后 len(ring) 恒等于 500，shown 也涨到 500，
        # 条件永远是 False —— 日志从第 500 条起彻底静默，
        # 面板那边看着就像"引擎活着但一句话不说"。
        # 改成记住"最后打印出去的那一条"，下一轮从它后面接着打。
        last_item = None
        try:
            # 【修】原来是 while True：Keeper 收到 quit.flag 已经自己退了，
            # 主线程还在这儿无限转，进程永远不结束 —— 面板看着"停了"，
            # 实际上 python 进程还在，下次启动就撞单实例锁。
            # 现在跟着 state["quit"] 走，1 秒一查，最迟 2 秒内干净退出。
            while not state["quit"]:
                time.sleep(1)
                ring = list(LOG_RING)
                if not ring:
                    continue
                if last_item is None:
                    new_items = ring
                else:
                    idx = -1
                    for i in range(len(ring) - 1, -1, -1):
                        if ring[i] == last_item:
                            idx = i
                            break
                    new_items = ring[idx + 1:]
                for ts, lv, msg in new_items:
                    try:
                        print(u"  %s [%s] %s" % (ts, lv, msg))
                    except Exception:
                        pass
                last_item = ring[-1]
        except KeyboardInterrupt:
            pass
        state["quit"] = True
        _ack_quit()
        try:
            os.remove(_LOCK_FILE)
        except Exception:
            pass
        return

    import tkinter as tk
    root = tk.Tk()
    ControlPanel(root, client, cfg, state)
    root.mainloop()
    state["quit"] = True
    _ack_quit()
    try:
        os.remove(_LOCK_FILE)
    except Exception:
        pass


if __name__ == "__main__":
    main()
