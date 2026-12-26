# -*- coding: utf-8 -*-
"""
石斧 Portal 网页认证 自动登录保活客户端 v3.0 (Windows 一键版)

设计目标：
  1. 双击 / 开机自启 都不闪退，任何异常都落盘到 crash.log
  2. 不硬编码登录 URL，自动从 302 跳转 + 页面 <form> 中还原真实接口
  3. 所有请求强制超时，杜绝卡死假死
  4. 忽略系统代理(trust_env=False)，避免 WinHTTP 代理导致永久挂起

合规声明：仅限本人合法账号、授权的隔离内网环境使用。
"""

import os
import re
import sys
import time
import json
import hmac
import uuid
import base64
import random
import socket
import getpass
import hashlib
import logging
import platform
import unicodedata
import atexit
import traceback
import threading
import collections
import subprocess
from urllib.parse import urljoin, urlparse, parse_qs

# DNS 解析不受 requests timeout 控制，这里加系统级兜底，防止解析卡死
try:
    socket.setdefaulttimeout(8)
except Exception:
    pass

# ============================================================
# 0. 基础路径（打包成 exe 后取 exe 所在目录，而不是临时解包目录）
# ============================================================
def _app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


BASE_DIR = _app_dir()
CONFIG_FILE = os.path.join(BASE_DIR, "config.ini")
LOG_FILE = os.path.join(BASE_DIR, "auth.log")
CRASH_FILE = os.path.join(BASE_DIR, "crash.log")
DEBUG_DIR = os.path.join(BASE_DIR, "debug")
CRED_FILE = os.path.join(BASE_DIR, "credentials.dat")
ACCOUNTS_FILE = os.path.join(BASE_DIR, "accounts.dat")
KEY_TXT = os.path.join(BASE_DIR, "cred.txt")
SETTINGS_FILE = os.path.join(BASE_DIR, "settings.json")
REPORT_FILE = os.path.join(BASE_DIR, "session_report.txt")

# v6.15 (匿名者 v9.33)：DNS 未就绪不算失败/不退避 + 已连目标网等待就绪不重连 + 在线粘性 + 倒计时可取消/节流
VERSION = "6.15"

# 检测间隔（秒）。默认 15 分钟，别再每 120 秒去捅一次网关。
DEFAULT_INTERVAL = 900
MIN_INTERVAL = 60
MAX_INTERVAL = 86400
BRAND = u"ANONYMOUS  ·  匿名者"

# ============================================================
# 1. 控制台兜底：pythonw / --noconsole 下 sys.stdout 是 None，
#    任何 print 都会 AttributeError，这是"后台闪几下就没了"的头号原因。
#    先把 None 换成一个吃掉所有写入的假流，再处理编码。
# ============================================================
class _NullIO(object):
    encoding = "utf-8"
    errors = "replace"

    def write(self, s):
        return len(s) if s else 0

    def writelines(self, seq):
        return None

    def flush(self):
        return None

    def isatty(self):
        return False

    def fileno(self):
        raise OSError("no console")

    def reconfigure(self, **kw):
        return None


NO_CONSOLE = (sys.stdout is None or sys.stderr is None)
if sys.stdout is None:
    sys.stdout = _NullIO()
if sys.stderr is None:
    sys.stderr = _NullIO()

try:
    sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
try:
    sys.stderr.reconfigure(errors="replace")
except Exception:
    pass

# ============================================================
# 2. 依赖导入：只导入，不在 import 时静默执行 pip / 修改环境
# ============================================================
# v9.24 安全加固：旧版在 import 阶段发现缺 requests 就自动联网 pip install，
# 且从镜像 --trusted-host 下载。库模块不应有这种副作用；缺依赖时由用户
# 明确运行 启动.cmd 或 pip install -r requirements.txt 安装。
REQUESTS_IMPORT_ERROR = ""
try:
    import requests
    REQUESTS_OK = True
except Exception as _requests_exc:
    requests = None
    REQUESTS_OK = False
    REQUESTS_IMPORT_ERROR = u"%s" % _requests_exc


# ============================================================
# 3. 日志：文件 + 控制台双写，每行强制 flush，进程崩了也留痕
# ============================================================
logger = logging.getLogger("shifu")
logger.setLevel(logging.DEBUG)
logger.propagate = False

_file_handler = logging.FileHandler(LOG_FILE, mode="a", encoding="utf-8", delay=False)
_file_handler.setLevel(logging.DEBUG)
_file_handler.setFormatter(logging.Formatter(
    "%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))

_console_handler = logging.StreamHandler(sys.stdout)
_console_handler.setLevel(logging.INFO)
_console_handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))

logger.addHandler(_file_handler)
logger.addHandler(_console_handler)


_LEVEL_ALIAS = {
    "debug": "debug", "info": "info", "warn": "warning", "warning": "warning",
    "error": "error", "critical": "critical", "exception": "exception",
}


def log(level, msg):
    """写日志并立刻刷盘（level 大小写都兼容，绝不静默丢失）"""
    key = str(level).strip().lower()
    name = _LEVEL_ALIAS.get(key, "info")
    try:
        getattr(logger, name)(msg)
    except Exception:
        try:
            logger.info(msg)
        except Exception:
            pass
    try:
        _file_handler.flush()
        _console_handler.flush()
    except Exception:
        pass


def alert(msg, title=u"匿名者 · 上网助手"):
    """
    出错必须让人看得见。
    有黑框就打印；没有黑框（pythonw / 后台子进程）就弹 Windows 消息框。
    绝不允许"双击了、闪一下、没了、什么都不知道"。
    """
    try:
        print(msg)
    except Exception:
        pass
    if os.name != "nt":
        return
    try:
        visible_console = (sys.stdout is not None
                           and not isinstance(sys.stdout, _NullIO)
                           and sys.stdout.isatty())
    except Exception:
        visible_console = False
    if visible_console and not is_detached_child():
        return          # 有窗口能看，就别拿弹框打扰
    try:
        import ctypes
        MB_ICONERROR = 0x10
        MB_TOPMOST = 0x40000
        MB_SETFOREGROUND = 0x10000
        ctypes.windll.user32.MessageBoxW(
            None, msg, title, MB_ICONERROR | MB_TOPMOST | MB_SETFOREGROUND)
    except Exception:
        pass


def dump_crash(exc):
    """崩溃现场落盘，供事后排查"""
    tb = traceback.format_exc()
    text = "\n" + "=" * 60 + "\n" \
           + "时间: " + time.strftime("%Y-%m-%d %H:%M:%S") + "\n" \
           + "异常: " + repr(exc) + "\n" + tb + "=" * 60 + "\n"
    try:
        with open(CRASH_FILE, "a", encoding="utf-8") as f:
            f.write(text)
    except Exception:
        pass
    log("ERROR", "程序异常，详情已写入 crash.log")
    for line in tb.strip().splitlines()[-8:]:
        log("ERROR", line)


# ============================================================
# 3.5 界面 / 本机信息 / 凭据加密 / 跑马灯测速
# ============================================================
def _utf8_console():
    enc = (getattr(sys.stdout, "encoding", "") or "").lower()
    return "utf" in enc


def emo(uni, ascii_alt):
    """控制台是 UTF-8 就用表情，GBK 就退化为 ASCII，保证绝不因编码崩溃"""
    return uni if _utf8_console() else ascii_alt


def get_local_ip():
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))   # UDP 不发包，只用来取路由出口地址
        return s.getsockname()[0]
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def _mac_ok(mac):
    """可用 MAC 的门槛：17 位、非全 0、非广播、非组播。"""
    m = (mac or "").upper().replace("-", ":")
    if len(m) != 17 or m.count(":") != 5:
        return False
    if m in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return False
    try:
        first = int(m[:2], 16)
    except Exception:
        return False
    if first & 0x01:              # 组播位为 1 = 不是单播 MAC
        return False
    return True


# 虚拟网卡黑名单：这些卡上的 MAC 发给认证网关，等于报了个假地址。
_VIRT_HINTS = ("vmware", "virtualbox", "vbox", "hyper-v", "vethernet", "tap",
               "tun", "loopback", "npcap", "docker", "wsl", "zerotier",
               "tailscale", "radmin", "vpn", "bluetooth", "蓝牙")


def _mac_of_active_nic():
    """用 psutil 找一张"已启用、非虚拟"的网卡 MAC。找不到返回空串。"""
    try:
        import psutil
    except Exception:
        return ""
    try:
        stats = psutil.net_if_stats()
    except Exception:
        stats = {}
    try:
        addrs = psutil.net_if_addrs()
    except Exception:
        return ""
    for name, lst in addrs.items():
        low = (name or "").lower()
        if any(h in low for h in _VIRT_HINTS):
            continue
        try:
            if name in stats and not stats[name].isup:
                continue
        except Exception:
            pass
        for a in lst:
            addr = (getattr(a, "address", "") or "").upper().replace("-", ":")
            # 故意不看 family：psutil.AF_LINK 在不同版本/平台上取值不一致，
            # 有的版本根本没有这个属性（AttributeError 会被 except 吞掉，
            # 结果就是静默返回全 0）。按地址字符串形态判断反而最稳。
            if _mac_ok(addr):
                return addr
    return ""


def get_mac():
    """取本机真实 MAC；uuid.getnode() 拿到的是随机值时，Windows 改用 getmac 兜底

    v9.18 修：老版本把 getmac 的第一行直接当前返回，而中文 Windows 里
    第一行常常是"已断开"的网卡（00-00-00-00-00-00）。后果就是这个函数
    稳定返回全 0，拿去发包和做网关比对必然报错 —— 用户看到的
    "MAC 记录 0.0.0.0.0.0.0" 就是这么来的。
    """
    # ① 先问 psutil：它能区分"哪张卡是活的"，getmac 不能
    m = _mac_of_active_nic()
    if m:
        return m
    # ② 再问 uuid：第 41 位（多播位）为 1 说明是随机值，直接丢弃
    try:
        n = uuid.getnode()
        if not (n >> 40) % 2:
            mac = ":".join("%02X" % ((n >> i) & 0xFF) for i in range(40, -1, -8))
            if _mac_ok(mac):
                return mac
    except Exception:
        pass
    # ③ Windows 兜底：候选里挑第一个能用的，别拿第一条
    if platform.system() == "Windows":
        try:
            import subprocess
            out = subprocess.check_output(
                ["getmac", "/fo", "csv", "/nh"],
                stderr=subprocess.DEVNULL, timeout=5).decode("gbk", "ignore")
            for f in re.findall(r"([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})", out):
                mac = f.replace("-", ":").upper()
                if _mac_ok(mac):
                    return mac
        except Exception:
            pass
    return "00:00:00:00:00:00"


def get_host_info():
    try:
        host = socket.gethostname()
    except Exception:
        host = "unknown"
    try:
        sysname = "%s %s" % (platform.system(), platform.release())
    except Exception:
        sysname = "unknown"
    return host, sysname


# ---------------- 凭据加密：可逆混淆 + HMAC 校验 + MD5 摘要 ----------------
_SECRET_SALT = b"Anonymous-Portal-Auth-v5"

# 默认密钥材料：cred.txt 首次自动生成时写入这段（记事本可直接打开查看/替换）
DEFAULT_KEY_PEM = u"""-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAr9Vi49DmVChCl6zzyxRgdAjrezV4tvREItsImnAHT3KpjT3m
68Dgm7E9y2LIwWLUdfUNyE1t4mAGAQe0tCfhUjIk40bv4cGUNf2CPeXhRhQWXBxU
Fs9kba0KqmaUeISkp9JksPtPaoO+BiNUJnfBNQ4cYFfa4aN4AFdZ4i9SZ+2sCTKG
1dT29YT8GMwMxgXpVvpRA/IDpCG9vb3d31ICjN2y9hFQutUBDRm5L2bO/7zq7wFx
kgIYNcCSNWQQ7MaJMguRquinFEJPnK0HNM9A1QsiAbyCEkGCavuQ2DHZd6v8oEeA
dYwRidPDAIOknn4SPO+lY9CKDILvN0YTELE9BwIDAQABAoIBADIUisfsNc3+cYkV
v5I1yYsDB17eSfWB+O4ciITEJ7DfLZ+G5AB9vPtbLgiBqEA8T9sQ4s4MD6IMS2l7
smIlga2RjqQVDjm0kuwVukS69sCo8/1kLCcbBrWeNY13Dg6NaQBLklY+Hc5um27Q
HSWfsi3USQy/uR3PG1ythHJBnCzxMXaMGUxwUvggCuOlOB8eE5FNfrY7XoRSdIWd
1JDKm3Yu3dftUd41Mbxbnl4SMPFfb/69W7V/5F6xA1X3RW4lUICcF5u1MxUmcRVn
rylYcpN1EC2O6/4fezDTv/+MIOEHKmvly/tqSNyKYpzp1RegW4jEiCkaGnhLGU7D
rlZv1eECgYEAxDO2voXUe6jhqTr9qo4H9K9Y6CnlAaQoQpCfnhjnOuzbSjMB8sEL
0DV+1ueNweyMs/0KXim4EclgbhYByHr6NdtxcnguXGZgjRhSpjnTmfnpjUm79Z8E
C1y4fJXYZ1fddefe2G3hcCCPUhjOW6834SOHuwwr2UU9vYxtajDNTSkCgYEA5Wx2
N2USrPDRQRirI8/W2/MFD5mJD7gKedTKSOaMZ6pmlOKdkI/yuEukEBeeeZ6ijLcH
JLQjKMHTupZygIvDgwMLIO3QR4UgyiwE9JeVbESMQmvsxzCe9Yd11wTEsIK3k0S8
Q2bX6bRFI20ejzdy6dlpcFA0z6+hxjNEcVP/Tq8CgYBPS7NE5yPMYqHpWn0hDEws
2R1un1f9xNG8rWTFab0ydH3gTCMycFEM8kH0KxuAz9DCAbfJ/MR289N0SpKn6wPq
9miwYeAi2gGVpMnqgp6BsZ5xyuYbTAw/Z1bsi0ct5TYNLAxFnospXQ9vl7T3GybT
aB+4OiASrMhaLkIeU+D1mQKBgQChwXIsJmAffP8clYb8jeqgU1zLHeZsJceFFIm3
Eo4F/TesW4baSRPJ6tL24aBDgZx7+APaVgPAFcDxemeqyGAFvByZj/LcqjlvMdAg
n8ujdUUrA6sC2f4JgQONoXgIN3G1LK5MG3O5+/cPPj1gnqivxjE4FeTWVa+K7dSg
zqdgUwKBgECHbP9agdKlnkRt2uoj8xiQ1XbjpVUwElKclJXTAZxelHcTMcQ8F34l
clNvwLopOntIzPoWpH71I21En8n2n48t0hfNuV4NkAlzYR17y8y4LeWbMwo797QU
3TicGRu7uSXuDRV49uJXsUNzmCkgtP/NJ57UqYYpSYrqVM+ganMG
-----END RSA PRIVATE KEY-----"""

_KEY_TXT_TEMPLATE = u"""# ============================================================
# 凭据密钥文件 cred.txt
#
# 作用：accounts.dat 的加解密密钥材料
# 规则：整段文本都会被读取，BEGIN/END 之间的内容优先，至少 16 个字符
#
# ---- Windows 上 ----
# 首次运行会自动把材料用 DPAPI 封一份到 cred.dp，并把本文件的载荷行
# 改成占位串 "DPAPI-ENABLED"。也就是说：
#   cred.dp  才是真钥匙，绑定本机 + 当前 Windows 账户
#   cred.txt 拷走 / 打开看 都没有意义
# 换机器、换 Windows 账户、重装系统之后，cred.dp 解不开，
# 需要在面板里重新填一次账号（只填一次，不是每次）。
#
# ---- 想自己指定一长串密钥 ----
# 删掉 cred.dp，把下面的占位串换成你自己敲的 40 个以上随机字符，
# 下次启动程序会用它重新封一份 cred.dp。
# 换了之后旧 accounts.dat 立刻失效（本来就用旧钥匙锁的），重新填账号即可。
# ============================================================

-----BEGIN KEY-----
%s
-----END KEY-----
"""


def _extract_key_body(text):
    """
    只保留有效载荷行：去掉注释(#)、空行、所有 -----BEGIN/END----- 分隔行。
    这样无论外层包一层 BEGIN KEY 还是直接放 PEM，取到的都是同一串主体，
    保证「首次生成」与「二次读取」派生出完全相同的密钥。
    """
    out = []
    for ln in (text or "").splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or s.startswith("-----"):
            continue
        if s.startswith(";") or s.startswith("//"):
            continue
        out.append(s)
    return "".join(out)


_CRED_DP = os.path.join(BASE_DIR, "cred.dp")


def _dpapi_protect(data):
    u"""用 Windows DPAPI 把材料绑到「当前登录账户」。

    为什么要它：上面那一整套（动态迭代、非标准 info、前置垃圾、二进制格式）
    全都是"提高门槛"，因为密钥材料就在旁边的文件里，拿到文件就能解。
    只有 DPAPI 是真正改变了攻击面：
      - 密钥由 Windows 的 LSA 派生，绑定当前用户 SID
      - 拷到别的机器 / 换个 Windows 用户 / 重装系统 → 直接解不开
    Linux 上没有对应机制，返回 None，流程自动退回 cred.txt。
    """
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
        # 0x1 = CRYPTPROTECT_UI_FORBIDDEN，失败时不弹窗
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
    u"""DPAPI 解封。不是同一台机器的同一个用户，这里必然失败。"""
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


def _read_dp_material():
    u"""读 DPAPI 保护的那份材料。没有/解不开都返回 None。"""
    try:
        if not os.path.isfile(_CRED_DP):
            return None
        with open(_CRED_DP, "rb") as f:
            blob = f.read()
        if len(blob) < 32:
            return None
        mat = _dpapi_unprotect(blob)
        if mat and len(mat) >= 16:
            return mat
    except Exception:
        pass
    return None


def _write_dp_material(material):
    u"""把材料用 DPAPI 封一份到 cred.dp。成功返回 True。"""
    blob = _dpapi_protect(material)
    if not blob:
        return False
    try:
        tmp = _CRED_DP + ".tmp"
        with open(tmp, "wb") as f:
            f.write(blob)
        os.replace(tmp, _CRED_DP)
        try:
            os.chmod(_CRED_DP, 0o600)
        except Exception:
            pass
        return True
    except Exception:
        return False


def _gen_random_material():
    u"""生成一份本机独有的密钥材料（32 个 base32 字符）。

    【这是整套加密里最严重的一个洞】
    旧版首次生成时写死了一段 RSA PEM 示例串 —— 每台机器、每个人拿到的
    cred.txt 完全一样。也就是说"加密"用的是公开密钥：
    任何人拿到安装包，就能解开任何人的 accounts.dat。
    crypto 再强，钥匙是公开的也白搭。
    现在首次生成走 os.urandom(30) → base32，30 字节熵，不可猜。
    """
    try:
        return base64.b32encode(os.urandom(30)).decode("ascii")
    except Exception:
        return hashlib.sha256(os.urandom(64)).hexdigest().upper()[:32]


# cred.txt 被 DPAPI 接管后，载荷行会换成这个占位串。
# 它本身不是有效材料（长度不够 16 就直接跳过），作用是让"拷走 cred.txt"失效。
_DP_PLACEHOLDER = u"DPAPI-ENABLED"
_CRED_LEGACY = os.path.join(BASE_DIR, "cred.legacy.txt")


def _material_from_txt():
    try:
        if os.path.isfile(KEY_TXT):
            with open(KEY_TXT, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.read()
            body = _extract_key_body(raw)
            if len(body) >= 16 and body != _DP_PLACEHOLDER:
                return body.encode("utf-8")
    except Exception:
        pass
    return None


_MAT_CACHE = {}


def _read_key_material():
    u"""读密钥材料。优先级：DPAPI 封装的 cred.dp → 明文 cred.txt → 新建随机。

    为什么 DPAPI 优先：它是唯一"拷走文件也解不开"的一层。
    cred.txt 在启用 DPAPI 之后会被改写成占位串，原内容不进 backup
    （留 backup 等于把钥匙又放回门口）。
    代价说清楚：换 Windows 账户、重装系统、换机器之后，
    cred.dp 解不开、cred.txt 也是占位 → 账号需要重填一次。
    """
    # 同一份文件反复读会反复试 DPAPI（Windows 上每次都要过一遍 LSA），
    # 面板一开就调了七八次，白费时间还刷日志。按 (路径, mtime) 缓存。
    try:
        ck = (KEY_TXT, os.path.getmtime(KEY_TXT) if os.path.isfile(KEY_TXT) else 0,
              os.path.getmtime(_CRED_DP) if os.path.isfile(_CRED_DP) else 0)
    except Exception:
        ck = None
    if ck is not None and ck in _MAT_CACHE:
        return _MAT_CACHE[ck]

    # 1) DPAPI 那一份
    mat = _read_dp_material()
    if mat:
        if ck is not None:
            _MAT_CACHE[ck] = mat
        return mat

    # 2) 明文 cred.txt
    mat = _material_from_txt()
    if mat:
        # 有明文材料但还没有 DPAPI 封装 → 顺手绑一次
        if os.name == "nt" and _write_dp_material(mat):
            try:
                with open(KEY_TXT, "w", encoding="utf-8") as f:
                    f.write(_KEY_TXT_TEMPLATE % _DP_PLACEHOLDER)
                os.chmod(KEY_TXT, 0o600)
            except Exception:
                pass
            log("INFO", u"已启用 DPAPI 绑定：密钥改为绑定本机当前 Windows 账户")
            log("INFO", u"cred.txt 已置为占位；换机器/换账户需重新填一次账号")
        if ck is not None:
            _MAT_CACHE[ck] = mat
        return mat

    # 3) 全新机器：生成随机材料
    body = _gen_random_material()
    try:
        with open(KEY_TXT, "w", encoding="utf-8") as f:
            f.write(_KEY_TXT_TEMPLATE % body)
        try:
            os.chmod(KEY_TXT, 0o600)
        except Exception:
            pass
        log("INFO", u"已生成密钥材料（本机独有，非公开示例串）")
    except Exception:
        pass
    raw = body.encode("utf-8")
    if os.name == "nt" and _write_dp_material(raw):
        try:
            with open(KEY_TXT, "w", encoding="utf-8") as f:
                f.write(_KEY_TXT_TEMPLATE % _DP_PLACEHOLDER)
            os.chmod(KEY_TXT, 0o600)
        except Exception:
            pass
        log("INFO", u"已启用 DPAPI 绑定：密钥绑定本机当前 Windows 账户")
    _MAT_CACHE.clear()
    _MAT_CACHE[(KEY_TXT, 0, 0)] = raw
    return raw


def _machine_key():
    """
    密钥 = SHA256(cred.txt 密钥材料 + 固定盐)。
    不再使用 uuid.getnode()：虚拟机/容器每次取值都变，重启即解不开。
    现在密钥来源是磁盘上的文本文件，跨进程、跨重启都稳定。
    """
    try:
        return hashlib.sha256(_read_key_material() + _SECRET_SALT).digest()
    except Exception:
        seed = "%s|%s" % (socket.gethostname(), os.path.expanduser("~"))
        return hashlib.sha256(_SECRET_SALT + seed.encode("utf-8")).digest()


def _xor_bytes(data, keystream):
    out = bytearray(len(data))
    for i in range(len(data)):
        out[i] = data[i] ^ keystream[i % len(keystream)]
    return bytes(out)


def encrypt_text(plain, key):
    nonce = os.urandom(8)
    ks = hashlib.sha256(key + nonce).digest()
    return nonce.hex(), base64.b64encode(_xor_bytes(plain.encode("utf-8"), ks)).decode("ascii")


def decrypt_text(nonce_hex, b64_cipher, key):
    nonce = bytes.fromhex(nonce_hex)
    ks = hashlib.sha256(key + nonce).digest()
    cipher = base64.b64decode(b64_cipher.encode("ascii"))
    return _xor_bytes(cipher, ks).decode("utf-8", "strict")


# ------------------------------------------------------------
# v3 加密信封（v6.9）
# ------------------------------------------------------------
# 旧版（v1/v2）的三个硬伤，这一版全换了：
#
#   1. 密钥只做一次 SHA256，没有迭代
#      → 现在 PBKDF2-HMAC-SHA256 迭代 20 万次（本机 43ms），暴力成本高几个数量级
#
#   2. 盐是写死在源码里的固定串 _SECRET_SALT
#      → 现在每次写盘生成 16 字节随机盐，一人一文件一盐
#
#   3. 流密码是"32 字节 keystream 循环 XOR"
#      → 密码超过 32 字节就开始重复，两段密文一异或就能消掉 keystream
#      → 现在 AES-256-GCM（装了 cryptography）或分块 HMAC 流（没装时的退路），
#        每 32 字节一个独立块，不存在复用
#
# 另外顺手补了两点旧版没做的：
#
#   4. 摘要泄露：旧文件明文存着 sha256_user 和 md5_pass
#      拿到文件的人可以拿学号字典跑一遍 SHA256，命中就知道是哪个账号 ——
#      等于白送一个离线验证器。v3 把这些全部塞进密文，文件里一个不留。
#
#   5. 降级攻击：GCM 带 AAD，把 version/alg 绑进认证范围，
#      改任何一个字段都会解密失败，不能把 v3 文件改成 v2 骗过程序。
#
# 必须说清楚的边界：
#   程序要能自动登录，密钥就必须自动可得（cred.txt 就在旁边）。
#   所以这套加密挡的是「文件被拷走 / 被同步到网盘 / 被顺手打开看」，
#   挡不住「攻击者同时拿到 accounts.dat 和 cred.txt」。
#   这是自动登录的固有代价，任何同类工具都一样。
_TRAY_ICON = None
_ACCOUNTS_FORMAT = "anonymous-accounts"
_V3_KDF_ITER = 200000
_V3_AAD = b"anonymous-accounts|file|v3"

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
except Exception:
    _AESGCM = None


def v3_has_aes():
    """AES-GCM 是否可用（取决于有没有装 cryptography）"""
    return _AESGCM is not None


def _v3_key(material, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", material, salt, int(iterations), 32)


def _v3_keyid(key):
    """
    旧版直接把 SHA256(key)[:16] 写进文件，等于白送半个密钥指纹。
    这里改成 HMAC(key, "keyid") —— 仍然能快速判断"这把钥匙对不对"，
    但无法反推 key 本身。
    """
    return hmac.new(key, b"keyid", hashlib.sha256).hexdigest()[:16]


def _hkdf_xor(key, nonce, data):
    """
    分块 HMAC 流：第 i 块 = HMAC(key, nonce || i)。
    每块独立，绝不复用 —— 这就是要修的那个"32 字节循环"问题。
    """
    out = bytearray(len(data))
    off = 0
    ctr = 0
    while off < len(data):
        block = hmac.new(key, nonce + ctr.to_bytes(4, "big"), hashlib.sha256).digest()
        n = min(32, len(data) - off)
        for i in range(n):
            out[off + i] = data[off + i] ^ block[i]
        off += n
        ctr += 1
    return bytes(out)


# ============================================================
# v4：加密反向加固
#
# 起因：上一版的信封里明写着 kdf_iter=200000、kdf_salt、alg 字段名，
# 相当于把门牌号刻在门上。任何人拿到源码就知道该用多少轮、盐多长、
# 哪个算法，写个脚本就能离线穷举。
#
# 这一版做了五件事（每条后面写了它到底能挡住什么、挡不住什么）：
#
#   1. 迭代次数不落盘
#      真实轮数 = _V4_BASE_ITER + salt[0] * 397
#      文件里没有这个数字，只能靠 salt 推。
#      【实际效果】破解者从"知道 200000"变成"要猜 256 种之一"，
#      搜索空间只放大 256 倍（约 8 bit）。这是提高门槛，不是质变。
#
#   2. 派生参数混入机器指纹
#      info = b"ANV4" + 主机名/用户名/安装目录的哈希 + salt[4:8]
#      这台机器上生成的账号文件，换台机器/换个系统的用户解不开。
#      【注意】这是个坑：用户改名、搬目录就会锁死自己。
#      所以 open_v4 留了一条"指纹变了就退回无指纹模式"的降级路径，
#      能解开但会在日志里明确告警。
#
#   3. 密文前置 16 字节随机垃圾
#      真实密文从第 50 字节才开始。
#      【实际效果】纯混淆，逆向着看两眼就明白。不做白不做，但别指望它。
#
#   4. 二进制定长格式，没有字段名
#      MAGIC|VER|FLAGS|SALT|NONCE|PAD|BODY
#      【实际效果】JSON 解析器、记事本、各种"打开看看"的工具全部失效，
#      肉眼一看是乱码。挡的是"顺手打开看一眼"，不是专业逆向。
#
#   5. 用完擦内存（_scrub）
#      【实际效果】缩短明文在内存里的存活时间。
#      做不到"消除"—— Python 的 str/bytes 不可变、GC 不保证立即回收，
#      真有人拿 Cheat Engine 扫，仍有机会抓到窗口期。
#
# 必须再次说清的硬边界：
#   这个程序要能无人值守自动登录，密钥就必须自动可得。
#   所以整套加固挡的是"文件被拷走/被同步/被顺手打开"，
#   挡不住"攻击者拿到文件 + 反编译 exe + 有充足时间"。
#   想要真正防住最后一种，只有一条路：让用户每次开机输一次主密码。
#   那和"开机自启无人值守"直接冲突，选哪个是产品决策，不是技术问题。
# ============================================================

_MAGIC = b"ANV4"
_V4_VER = 4
_V4_FLAGS_AESGCM = 0x01
_V4_BASE_ITER = 200000
_V4_HEAD = 4 + 1 + 1 + 16 + 12 + 16   # MAGIC|VER|FLAGS|SALT|NONCE|PAD = 50
_V4_AAD = b"anonymous-accounts/v4"


def _scrub(buf):
    u"""尽量把一块内存抹成 0。

    能做的：bytearray 可写，逐字节清零，再用 ctypes.memset 覆一遍。
    做不到的：Python 里 str/bytes 是不可变对象，解释器可能另有副本
    （切片、拼接、日志格式化都会生成新对象），GC 也不保证立刻回收。
    所以这是"缩短明文在内存里的存活时间"，不是"消除"。
    """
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


def _machine_fp():
    u"""机器指纹：只用"换硬件也不会变"的三样。

    为什么不用 MAC：用户换网卡、开 VPN、虚拟机重装、容器重启都会变，
    一变就解不开自己的账号 —— 这是同类工具最常见的"把自己锁在门外"。
    主机名 + 登录用户名 + 安装目录，这三样足够区分机器，又足够稳定。
    """
    try:
        parts = [
            platform.node() or "",
            os.environ.get("USERNAME") or os.environ.get("USER") or "",
            BASE_DIR,
        ]
        return hashlib.sha256(u"|".join(parts).encode("utf-8", "ignore")).digest()
    except Exception:
        return b"\x00" * 32


def _v4_params(salt):
    u"""从 salt 推出真实迭代次数和 HKDF info。两样都不进文件。

    迭代次数：_V4_BASE_ITER + salt[0]*397，落在 200000~301235。
    info     ：b"ANV4" + salt[4:12] + b"|anon"，完全由盐派生。

    【为什么不用"明文哈希/机器指纹"混 info】
    这两条路都试过，都是死路：
      - 混明文哈希（你提的方案）：加密时能算，解密时正要还原明文，
        算不出来 → 文件永远解不开。这是自锁，不是加固。
      - 混机器指纹：换主机名、改 Windows 用户名、把文件夹搬到别处、
        虚拟机重装，全都会让指纹变 → 用户自己的账号解不开。
        要救就得把指纹存进文件，一存进文件就等于没绑定。
        绑定和降级不可兼得，只能二选一。
    所以这里只做"非标准派生"（不落盘 + 非常规 info），
    真正的机器绑定交给 DPAPI（Windows 上它绑定登录账户，这才是真有效的那层）。
    """
    it = _V4_BASE_ITER + (salt[0] * 397)
    info = b"ANV4" + salt[4:12] + b"|anon"
    return it, info


def _hkdf_expand(key, info, length):
    u"""HKDF-Expand（RFC 5869）。只做 expand，extract 用 PBKDF2 的输出当 PRK。"""
    out = b""
    t = b""
    i = 1
    while len(out) < length:
        t = hmac.new(key, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def seal_v4(obj, material):
    u"""把 dict 封成 v4 二进制块（返回 bytes，不是 JSON）。"""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    pad = os.urandom(16)              # 用户要的"前置 16 字节垃圾"
    it, info = _v4_params(salt)

    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
    plain = bytearray(raw)
    try:
        prk = hashlib.pbkdf2_hmac("sha256", material, salt, it, 32)
        key = _hkdf_expand(prk, info, 32)

        if _AESGCM is not None:
            body = _AESGCM(key).encrypt(nonce, bytes(plain), _V4_AAD)
            flags = _V4_FLAGS_AESGCM
        else:
            stream = _hkdf_expand(key, b"xor" + info, len(plain))
            ct = bytes(a ^ b for a, b in zip(plain, stream))
            tag = hmac.new(key, b"h" + nonce + ct, hashlib.sha256).digest()
            body = ct + tag
            flags = 0

        return (_MAGIC + bytes([_V4_VER, flags]) + salt + nonce + pad + body)
    finally:
        _scrub(plain)


def open_v4(blob, material):
    u"""解开 v4 二进制块。先按机器指纹解，解不开再退回无指纹模式（带告警）。"""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < _V4_HEAD + 17:
        raise ValueError(u"不是 v4 格式")
    if bytes(blob[:4]) != _MAGIC:
        raise ValueError(u"魔数不对，不是 v4 文件")
    ver, flags = blob[4], blob[5]
    if ver != _V4_VER:
        raise ValueError(u"v4 版本号不认识: %d" % ver)
    salt = bytes(blob[6:22])
    nonce = bytes(blob[22:34])
    body = bytes(blob[_V4_HEAD:])

    it, info = _v4_params(salt)
    prk = hashlib.pbkdf2_hmac("sha256", material, salt, it, 32)

    key = _hkdf_expand(prk, info, 32)
    try:
        if flags & _V4_FLAGS_AESGCM:
            if _AESGCM is None:
                raise ValueError(u"文件是 AES-GCM 加密的，本机没装 cryptography")
            plain = _AESGCM(key).decrypt(nonce, body, _V4_AAD)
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
        why = str(e) or type(e).__name__
        raise ValueError(u"v4 解密失败（文件被改过 / cred.txt 不对）：%s" % why)

    buf = bytearray(plain)
    try:
        return json.loads(bytes(buf).decode("utf-8"))
    finally:
        _scrub(buf)


def is_v4(blob):
    return isinstance(blob, (bytes, bytearray)) and bytes(blob[:4]) == _MAGIC


def seal_v3(obj, material, iterations=_V3_KDF_ITER):
    """把 dict 封成 v3 信封（返回值可直接 json.dump）"""
    salt = os.urandom(16)
    key = _v3_key(material, salt, iterations)
    plain = json.dumps(obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
    nonce = os.urandom(12)

    if _AESGCM is not None:
        ct = _AESGCM(key).encrypt(nonce, plain, _V3_AAD)
        alg = "AES-256-GCM"
    else:
        body = _hkdf_xor(key, nonce, plain)
        ct = body + hmac.new(key, nonce + body, hashlib.sha256).digest()
        alg = "HKDF-XOR-HMAC"

    return {
        "format": _ACCOUNTS_FORMAT,
        "version": 3,
        "alg": alg,
        "kdf": "PBKDF2-HMAC-SHA256",
        "kdf_iter": int(iterations),
        "kdf_salt": base64.b64encode(salt).decode("ascii"),
        "keyid": _v3_keyid(key),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


def open_v3(env, material):
    """解开 v3 信封，返回 dict。任何一步不对都抛异常，不返回半截数据"""
    if not isinstance(env, dict) or env.get("version") != 3:
        raise ValueError(u"不是 v3 格式")
    alg = env.get("alg") or ""
    salt = base64.b64decode(env["kdf_salt"])
    iterations = int(env.get("kdf_iter") or _V3_KDF_ITER)
    key = _v3_key(material, salt, iterations)

    kid = env.get("keyid")
    if kid and not hmac.compare_digest(str(kid), _v3_keyid(key)):
        raise ValueError(u"密钥不匹配（cred.txt 换过？）")

    nonce = base64.b64decode(env["nonce"])
    ct = base64.b64decode(env["ct"])

    if alg == "AES-256-GCM":
        if _AESGCM is None:
            raise ValueError(u"文件是 AES-GCM 加密的，本机没装 cryptography")
        try:
            plain = _AESGCM(key).decrypt(nonce, ct, _V3_AAD)
        except Exception:
            raise ValueError(u"认证失败：文件被改过，或 cred.txt 不对")
    elif alg == "HKDF-XOR-HMAC":
        if len(ct) < 32:
            raise ValueError(u"密文长度异常")
        body, tag = ct[:-32], ct[-32:]
        want = hmac.new(key, nonce + body, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, want):
            raise ValueError(u"完整性校验失败（被改过，或密钥不对）")
        plain = _hkdf_xor(key, nonce, body)
    else:
        raise ValueError(u"不认识的算法: %s" % alg)

    return json.loads(plain.decode("utf-8"))


def detect_store_format(raw):
    """判文件格式：'v3' / 'v2' / 'v1' / None"""
    if not isinstance(raw, dict):
        return None
    if raw.get("version") == 3 and raw.get("format") == _ACCOUNTS_FORMAT:
        return "v3"
    if "items" in raw or "active" in raw:
        return "v2"
    if "nonce_user" in raw:
        return "v1"
    return None


class CredentialStore(object):
    """单账号存储（旧接口保留；文件统一写 v3）"""

    def __init__(self, path=CRED_FILE):
        self.path = path
        self.material = _read_key_material()
        self.key = _machine_key()      # 只用于读 v1 旧文件

    def exists(self):
        return os.path.isfile(self.path)

    def save(self, username, password):
        try:
            data = {"user": username, "pass": password,
                    "saved_at": time.strftime("%Y-%m-%d %H:%M:%S")}
            env = seal_v3(data, self.material)
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump(env, f, ensure_ascii=False, indent=2)
            try:
                os.chmod(self.path, 0o600)
            except Exception:
                pass
            return True
        except Exception as e:
            log("ERROR", u"凭据保存失败: %s" % e)
            return False

    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                raw = json.load(f)

            fmt = detect_store_format(raw)
            if fmt == "v3":
                d = open_v3(raw, self.material)
                user = d.get("user") or ""
                pwd = d.get("pass") or ""
                return (user, pwd) if user else (None, None)

            payload = dict(raw)
            sig = payload.pop("hmac", "")
            blob = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
            want = hmac.new(self.key, blob, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, want):
                log("ERROR", u"凭据完整性校验失败（被篡改或换了机器），需重新输入")
                return None, None

            user = decrypt_text(payload["nonce_user"], payload["enc_user"], self.key)
            pwd = decrypt_text(payload["nonce_pass"], payload["enc_pass"], self.key)

            if hashlib.sha256(user.encode("utf-8")).hexdigest() != payload.get("sha256_user"):
                log("WARN", u"账号摘要不一致，已忽略旧凭据")
                return None, None

            log("INFO", u"单账号凭据是旧格式，已升级到 AES-256-GCM")
            self.save(user, pwd)
            return user, pwd
        except Exception as e:
            log("WARN", u"凭据读取失败: %s" % e)
            return None, None

    def describe(self):
        """只展示脱敏信息，绝不打印明文"""
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                p = json.load(f)
            if detect_store_format(p) == "v3":
                return {"saved_at": p.get("created", "-"),
                        "md5_pass": u"(已加密)", "host": "-"}
            return {
                "saved_at": p.get("saved_at", "-"),
                "md5_pass": (p.get("md5_pass", "") or "")[:12] + "...",
                "host": p.get("host", "-"),
            }
        except Exception:
            return {}


# ---------------- 多账号加密存储 ----------------
class AccountsStore(object):
    """
    多账号存储 accounts.dat
    v3：整包 AES-256-GCM（没装 cryptography 时退化为分块 HMAC 流）一次加密。
    账号密码在文件里不再有任何明文或可碰撞的摘要。
    内存结构固定为 {"active": str, "items": [{"u","p","saved_at"}]}。
    """

    def __init__(self, path=ACCOUNTS_FILE):
        self.path = path
        self.material = _read_key_material()
        self.key = _machine_key()      # 只用于读 v1/v2 旧文件
        self._cache = None

    def _empty(self):
        return {"active": "", "items": []}

    def _normalize(self, plain):
        out = {"active": (plain.get("active") or ""), "items": []}
        for it in (plain.get("items") or []):
            u = it.get("u") or it.get("user") or it.get("username") or ""
            p = it.get("p") or it.get("pass") or it.get("password") or ""
            if u:
                out["items"].append({"u": u, "p": p,
                                     "saved_at": it.get("saved_at", "-")})
        return out

    def _open_legacy(self, raw):
        """解开 v2（整包 HMAC + 逐条 XOR）；字段名不同则报错让上层处理"""
        payload = dict(raw)
        sig = payload.pop("hmac", None)

        if sig is not None:
            blob = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
            want = hmac.new(self.key, blob, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, want):
                raise ValueError(u"完整性校验失败")

        kid = payload.get("keyid")
        if kid:
            if kid != hashlib.sha256(self.key).hexdigest()[:16]:
                raise ValueError(u"cred.txt 换过")

        out = {"active": payload.get("active") or "", "items": []}
        for it in (payload.get("items") or []):
            try:
                u = decrypt_text(it["nonce_u"], it["enc_u"], self.key)
                p = decrypt_text(it["nonce_p"], it["enc_p"], self.key)
                out["items"].append({"u": u, "p": p,
                                     "saved_at": it.get("saved_at", "-")})
            except Exception:
                continue
        return out

    def _read(self):
        if self._cache is not None:
            return self._cache
        if not os.path.isfile(self.path):
            self._cache = self._empty()
            return self._cache

        # v4 是二进制，没有字段名。先按二进制读，读出来不是 v4 再当 JSON 解。
        try:
            with open(self.path, "rb") as f:
                blob = f.read()
        except Exception as e:
            log("WARN", u"accounts.dat 读取失败: %s" % e)
            self._cache = self._empty()
            return self._cache

        if is_v4(blob):
            try:
                self._cache = self._normalize(open_v4(blob, self.material))
                return self._cache
            except Exception as e:
                log("ERROR", u"accounts.dat 解密失败: %s" % e)
                self._cache = self._empty()
                return self._cache

        try:
            raw = json.loads(blob.decode("utf-8"))
        except Exception as e:
            log("WARN", u"accounts.dat 不是 v4 二进制，也不是 JSON: %s" % e)
            self._cache = self._empty()
            return self._cache

        fmt = detect_store_format(raw)
        payload = None

        if fmt == "v3":
            try:
                payload = self._normalize(open_v3(raw, self.material))
            except Exception as e:
                log("ERROR", u"accounts.dat 解密失败: %s" % e)
                payload = self._empty()
        elif fmt in ("v1", "v2"):
            try:
                payload = self._open_legacy(raw)
                if payload.get("items"):
                    log("INFO", u"账号文件是旧格式，正在升级到 AES-256-GCM")
                    kept = payload
                    if self._write(kept):
                        self._cache = kept
                        return self._cache
            except Exception as e:
                log("ERROR", u"旧账号文件解不开: %s" % e)
                payload = self._empty()
        else:
            payload = self._empty()

        self._cache = payload or self._empty()
        return self._cache

    def _write(self, payload):
        try:
            data = {
                "active": payload.get("active") or "",
                "items": [{"u": i.get("u") or "", "p": i.get("p") or "",
                           "saved_at": i.get("saved_at", "-")}
                          for i in (payload.get("items") or []) if i.get("u")],
            }
            blob = seal_v4(data, self.material)
            tmp = self.path + ".tmp"
            with open(tmp, "wb") as f:
                f.write(blob)
            os.replace(tmp, self.path)
            try:
                os.chmod(self.path, 0o600)
            except Exception:
                pass
            self._cache = None
            return True
        except Exception as e:
            log("ERROR", u"账号文件写入失败: %s" % e)
            return False

    # 对外接口
    def user_list(self):
        out = []
        for it in self._read().get("items", []):
            u = it.get("u") or ""
            if not u:
                continue
            p = it.get("p") or ""
            if p:
                md5 = hashlib.md5(p.encode("utf-8")).hexdigest()[:12] + "..."
            else:
                md5 = ""
            out.append({"user": u, "saved_at": it.get("saved_at", "-"),
                        "md5_pass": md5})
        return out

    def upsert(self, username, password):
        payload = self._read()
        item = {"u": username, "p": password,
                "saved_at": time.strftime("%Y-%m-%d %H:%M:%S")}
        items = [i for i in (payload.get("items") or []) if i.get("u") != username]
        items.append(item)
        payload["items"] = items
        payload["active"] = username
        return self._write(payload)

    def remove(self, username):
        payload = self._read()
        payload["items"] = [i for i in (payload.get("items") or [])
                            if i.get("u") != username]
        if payload.get("active") == username:
            payload["active"] = ""
        return self._write(payload)

    def get(self, username):
        for it in self._read().get("items", []):
            if it.get("u") == username:
                return it.get("u"), (it.get("p") or "")
        return (None, None)

    def active_pair(self):
        act = (self._read().get("active") or "").strip()
        if not act:
            lst = self.user_list()
            if not lst:
                return None, None
            act = lst[0]["user"]
        return self.get(act)

    def set_active(self, username):
        payload = self._read()
        payload["active"] = username
        return self._write(payload)

    def active_user(self):
        return (self._read().get("active") or "").strip()


# ---------------- 本地设置 ----------------
DEFAULT_SETTINGS = {
    "autostart": False,
    "autostart_asked": False,
    "pass_mode": "1",
    "check_interval": 0,
    "speed_test": -1,
    "net_info": 1,
    "mac_prompt_shown": False,
    # v6.10 模块1：检测到认证弹窗后，等几秒再登（0 = 无感立即）
    "portal_delay_seconds": 25,
    # v6.10 模块3：多账号模式。默认 False = 单账号，行为跟老版本一模一样
    "multi_account_mode": False,
    # 当前选中的账号。存账号本身而不是"第几个"：
    # 删掉中间的号、改个名，编号就全错位了，存账号名不会指错人。
    "current_account_id": "",
    # v9.26：多账号策略。仅 multi_account_mode=True 时生效。
    # manual=只用 current_account_id；ordered=按 account_order（勾选顺序）依次回退；
    # random=在 enabled_accounts 中随机洗牌后依次尝试（同一轮不重复）。
    "account_selection_mode": "manual",
    "enabled_accounts": [],
    "account_order": [],
}

# 设置窗口里给用户挑的几档。25 是被挤下线后最舒服的档：
# 人在网页前能看到"页面刷新了一下"，程序也正好在这时候把认证补上。
# --headless 给融合面板用时没有状态栏可改，靠这个前缀让面板
# 把倒计时贴到底部跑马灯上（原地改一行，不往日志里刷 N 行）。
MARQ_PREFIX = u"@@MARQ@@"

PORTAL_DELAY_CHOICES = (0, 5, 15, 25, 60)
PORTAL_DELAY_DEFAULT = 25


def clamp_portal_delay(n):
    try:
        n = int(n)
    except Exception:
        return PORTAL_DELAY_DEFAULT
    if n <= 0:
        return 0
    return min(max(n, 1), 600)


def set_current_account(accounts, settings, username):
    """
    把某个账号设为"当前账号"。两处一起写，缺一处就会出现
    "设置里写着 B、实际却拿 A 去登"这种自相矛盾的状态。

      * accounts.dat 的 active —— 老单账号路径也认它
      * settings.json 的 current_account_id —— 多账号路径读它

    写完立即生效：后台认证循环下一轮 reload 就会读到（不需要重启）。
    """
    username = (username or "").strip()
    if not username:
        return False
    ok1 = False
    try:
        ok1 = accounts.set_active(username)
    except Exception as e:
        log("ERROR", u"accounts.dat 切换当前账号失败: %s" % e)
    ok2 = False
    try:
        settings.set("current_account_id", username)
        settings.set("multi_account_mode", True)
        ok2 = settings.save()
    except Exception as e:
        log("ERROR", u"settings.json 写入当前账号失败: %s" % e)
    if ok1 and ok2:
        log("INFO", u"当前账号已切换为 %s（下一次认证立即生效）" % mask_text(username))
    return bool(ok1 and ok2)


class Settings(object):
    """
    settings.json 读写：带锁 + 原子替换。

    为什么要锁：设置窗口、后台认证循环、融合面板（另一个进程）会同时
    读写同一个文件。以前是 open(path, "w") 直接覆盖 —— 正好写到一半被
    打断，盘上就是个坏 JSON，下次读不出来，用户看到的是"设置又自己
    变回默认了"，而且怎么改都留不住。现在先写 .tmp 再 os.replace，
    读者要么看到旧的、要么看到新的，不存在"半个文件"。
    """

    def __init__(self, path=SETTINGS_FILE):
        self.path = path
        self._lock = threading.RLock()
        self.data = dict(DEFAULT_SETTINGS)
        self.load()

    def load(self):
        """返回 True 表示读成功；读失败（比如正好被别的进程写了一半）保持旧值"""
        with self._lock:
            try:
                if os.path.isfile(self.path):
                    with open(self.path, "r", encoding="utf-8") as f:
                        d = json.load(f)
                    if isinstance(d, dict):
                        nd = dict(DEFAULT_SETTINGS)
                        nd.update(d)
                        nd["portal_delay_seconds"] = clamp_portal_delay(
                            nd.get("portal_delay_seconds"))
                        self.data = nd
            except Exception:
                return False
            return True

    def save(self):
        with self._lock:
            try:
                # 临时文件名必须带线程号：两个线程同时写同一个 .tmp 时，
                # 后写的会覆盖前一个还没写完的内容，replace 上去就是个坏 JSON。
                # 带上 pid+线程号，每个写入者各有各的临时文件，互不踩。
                tmp = u"%s.%d.%d.tmp" % (self.path, os.getpid(),
                                         threading.current_thread().ident or 0)
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(self.data, f, ensure_ascii=False, indent=2)
                    f.flush()
                    try:
                        os.fsync(f.fileno())
                    except Exception:
                        pass
                os.replace(tmp, self.path)
                return True
            except Exception as e:
                log("ERROR", u"设置保存失败: %s" % e)
                return False

    def get(self, k, default=None):
        with self._lock:
            if k in self.data:
                return self.data[k]
        return DEFAULT_SETTINGS.get(k, default)

    def set(self, k, v):
        with self._lock:
            self.data[k] = v


# ---------------- 开机自启动（Windows 注册表 Run） ----------------
AUTOSTART_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_NAME = "ShifuAuthPortal"


def _q(p):
    return u'"%s"' % p


def autostart_supported():
    return os.name == "nt"


SILENT_VBS = os.path.join(BASE_DIR, "silent_start.vbs")


def _write_silent_vbs(py_exe):
    """
    没有 pythonw.exe 时的兜底：生成一个 VBS，用 WScript 静默拉起进程。
    窗口完全不可见，不会在全屏游戏/视频上抢焦点。
    """
    try:
        target = u"%s %s --autostart" % (_q(py_exe), _q(os.path.abspath(__file__)))
        body = u'CreateObject("WScript.Shell").Run "%s", 0, False\r\n' % target
        data = body.encode("gbk", "ignore")
        if os.path.isfile(SILENT_VBS):
            with open(SILENT_VBS, "rb") as f:
                if f.read() == data:
                    return SILENT_VBS
        with open(SILENT_VBS, "wb") as f:
            f.write(data)
        return SILENT_VBS
    except Exception:
        return ""


def autostart_command():
    """自启时使用的完整命令行（优先 pythonw，其次 VBS 静默器）"""
    if getattr(sys, "frozen", False):
        return _q(sys.executable) + u" --autostart"

    exe = sys.executable
    if os.name == "nt":
        pw = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.isfile(pw):
            # 首选：pythonw 本身无控制台
            return u"%s %s --autostart" % (_q(pw), _q(os.path.abspath(__file__)))

        # 次选：VBS 静默启动，彻底不出现黑框
        vbs = _write_silent_vbs(exe)
        if vbs:
            sysroot = os.environ.get("SystemRoot", r"C:\Windows")
            wscript = os.path.join(sysroot, "System32", "wscript.exe")
            return u"%s %s" % (_q(wscript), _q(vbs))

    return u"%s %s --autostart" % (_q(exe), _q(os.path.abspath(__file__)))


def autostart_get_value():
    """读出注册表里当前登记的命令（没有则空串）"""
    if not autostart_supported():
        return ""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY) as k:
            try:
                return winreg.QueryValueEx(k, AUTOSTART_NAME)[0] or ""
            except FileNotFoundError:
                return ""
    except Exception:
        return ""


def refresh_autostart_entry():
    """
    老版本写入的命令（python.exe 带黑框 / 路径变了）自动升级成新版。
    只在用户本来就开着自启时动它，不擅自开启。
    """
    if not autostart_supported():
        return False
    cur = autostart_get_value()
    if not cur:
        return False
    want = autostart_command()
    if cur.strip() == want.strip():
        return False
    ok, _ = autostart_set(True)
    if ok:
        log("INFO", u"开机自启命令已升级为 v%s 的静默方式（不会再闪黑框）" % VERSION)
    return ok


def autostart_is_on():
    if not autostart_supported():
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY) as k:
            try:
                val, _ = winreg.QueryValueEx(k, AUTOSTART_NAME)
                return bool(val)
            except FileNotFoundError:
                return False
    except Exception:
        return False


def autostart_set(on):
    """返回 (成功, 说明)"""
    if not autostart_supported():
        return False, u"当前系统不是 Windows，注册表自启动不可用"
    try:
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY) as k:
            if on:
                winreg.SetValueEx(k, AUTOSTART_NAME, 0, winreg.REG_SZ,
                                  autostart_command())
                return True, u"已写入 HKCU\\...\\Run\\%s" % AUTOSTART_NAME
            try:
                winreg.DeleteValue(k, AUTOSTART_NAME)
                return True, u"已移除自启动项"
            except FileNotFoundError:
                return True, u"自启动项本来就不存在"
    except Exception as e:
        return False, u"注册表操作失败: %s" % e


# ---------------- 多网卡 MAC 枚举 / 与 BRAS 比对 ----------------
_VIRTUAL_HINT = ("vmware", "virtualbox", "hyper-v", "vethernet", "loopback",
                 "bluetooth", "tap", "tun", "vpn", "docker", "wsl",
                 "teredo", "isatap", "虚拟", "蓝牙")


def _norm_mac(m):
    return re.sub(r"[^0-9A-Fa-f]", "", m or "").upper()


def list_mac_addresses():
    """返回 [(网卡名, MAC)]，过滤虚拟/环回/蓝牙"""
    out = []
    if os.name == "nt":
        try:
            import subprocess
            raw = subprocess.check_output(
                ["getmac", "/v", "/fo", "csv", "/nh"],
                stderr=subprocess.DEVNULL, timeout=6)
            text = raw.decode("gbk", "ignore")
            for line in text.splitlines():
                parts = [p.strip('" ') for p in line.split('","')]
                if len(parts) < 3:
                    continue
                mac = _norm_mac(parts[2])
                if len(mac) != 12:
                    continue
                name = (parts[0] or "").strip()
                blob = (name + " " + line).lower()
                if any(h in blob for h in _VIRTUAL_HINT):
                    continue
                out.append((name or u"未命名网卡",
                            ":".join(mac[i:i + 2] for i in range(0, 12, 2))))
        except Exception:
            pass
    else:
        try:
            import subprocess
            raw = subprocess.check_output(["ip", "-o", "link", "show"],
                                          stderr=subprocess.DEVNULL, timeout=6)
            for line in raw.decode("utf-8", "ignore").splitlines():
                m = re.search(r"^\d+:\s+([^:]+):.*?link/ether\s+([0-9a-fA-F:]{17})", line)
                if not m:
                    continue
                name, mac = m.group(1).strip(), m.group(2).upper()
                if any(h in name.lower() for h in _VIRTUAL_HINT):
                    continue
                out.append((name, mac))
        except Exception:
            pass

    if not out:
        out = [(u"系统默认", get_mac())]
    return out


def mac_matches(bras_mac):
    """BRAS 传参里的 mac 是否出现在本机真实网卡列表里"""
    want = _norm_mac(bras_mac)
    if not want:
        return True, u"BRAS 未带 mac 参数"
    for name, mac in list_mac_addresses():
        if _norm_mac(mac) == want:
            return True, u"与网卡「%s」一致" % name
    return False, u"与本机所有真实网卡均不一致"


# ---------------- 脱离控制台：关掉 cmd 窗口也不影响后台 ----------------
DETACH_MARK = "SHIFU_DETACHED"


def _detach_flags():
    """DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW"""
    return 0x00000008 | 0x00000200 | 0x08000000


def is_detached_child():
    return os.environ.get(DETACH_MARK) == "1"


# 脱壳的三种结果。以前只有 True/False，结果"本来就不需要脱壳"和
# "脱壳失败"共用 False，开机自启（pythonw 本来就没控制台）被误判成失败，
# 每次开机弹一个"没能转入后台"。这里必须分开。
DETACH_OK = "detached"      # 已经派出子进程，父进程应该退出
DETACH_SKIP = "skip"        # 压根不需要脱壳，接着往下跑就是
DETACH_FAIL = "failed"      # 真的失败了，要告诉用户并降级


def detach_to_background(extra_args):
    """
    把自己从当前控制台里摘出去，另起一个完全独立的进程继续跑。

    为什么需要：用 python.exe 双击启动时，进程挂在 cmd 的控制台上。
    点 cmd 窗口的 X = 给整个控制台发 CTRL_CLOSE_EVENT，几秒后
    TerminateProcess 兜底，子进程连同面板一起被杀——这就是
    "X 掉 cmd，后台也没了"的原因。脱壳之后没有任何父子关系。

    返回 DETACH_OK   = 子进程已确认驻留，本进程立刻退出
    返回 DETACH_SKIP = 不需要脱壳（非 Windows / 已经是子进程 / 本来无控制台）
    返回 DETACH_FAIL = 派生失败或孩子秒退，调用方应降级并报错
    """
    if os.name != "nt":
        return DETACH_SKIP
    if is_detached_child():
        return DETACH_SKIP
    # 本来就没控制台（pythonw / exe 无窗版），没人能 X 掉它，不用再套一层。
    # 开机自启走的正是这条路，属于正常情况，不是失败。
    if NO_CONSOLE:
        log("INFO", u"当前进程本身无控制台（pythonw），无需脱壳")
        return DETACH_SKIP

    env = dict(os.environ)
    env[DETACH_MARK] = "1"
    script = os.path.abspath(__file__)

    if getattr(sys, "frozen", False):
        cmd = [sys.executable] + list(extra_args)
    else:
        py = sys.executable
        pw = os.path.join(os.path.dirname(py), "pythonw.exe")
        if os.path.isfile(pw):
            py = pw
        cmd = [py, script] + list(extra_args)

    last_err = u"未知原因"
    # 先带 BREAKAWAY_FROM_JOB（任务计划/某些终端会套一层 Job），失败再退回普通脱壳
    for flags in (_detach_flags() | 0x01000000, _detach_flags()):
        try:
            proc = subprocess.Popen(
                cmd, cwd=BASE_DIR, env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True, creationflags=flags)
        except Exception as e:
            last_err = u"派生进程失败：%s" % e
            continue

        # 关键：盯它 1.8 秒。孩子站起来才算成功。
        # 孩子要是秒退（缺库、没账号、写日志的目录没权限），
        # 必须把原因捡回来交给父进程显示，不能假装成功然后全家消失。
        deadline = time.time() + 1.8
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            time.sleep(0.1)

        rc = proc.poll()
        if rc is None:
            log("INFO", u"已转入独立后台进程（PID %s，关掉当前窗口不影响它）"
                % getattr(proc, "pid", "?"))
            return DETACH_OK
        if rc == 0:
            # 正常退出：多半是发现已有实例，已经替我们把旧窗口叫出来了
            log("INFO", u"后台已在运行，子进程已发送唤醒请求")
            return DETACH_OK
        last_err = u"后台子进程启动后立刻退出（返回码 %d）" % rc
        log("WARN", last_err)

    log("WARN", u"转入后台失败，改为留在当前窗口里运行")
    return DETACH_FAIL


# ---------------- 设置菜单（ASCII 框） ----------------
def _disp_len(s):
    """按终端显示宽度计算：中日韩全角字符占 2 列"""
    n = 0
    for ch in s:
        try:
            n += 2 if unicodedata.east_asian_width(ch) in ("W", "F", "A") else 1
        except Exception:
            n += 1
    return n


# ---------------- 终端颜色 ----------------
_COLOR_ON = [None]


def _color_ready():
    """
    只有控制台真的支持 ANSI 才上色，否则老 conhost 会把
    "\033[36m" 原样打成 ←[36m，比不加还乱。
    """
    if _COLOR_ON[0] is not None:
        return _COLOR_ON[0]
    ok = False
    try:
        if os.name == "nt":
            import ctypes
            k = ctypes.windll.kernel32
            h = k.GetStdHandle(-11)
            mode = ctypes.c_uint32(0)
            if k.GetConsoleMode(h, ctypes.byref(mode)):
                if k.SetConsoleMode(h, mode.value | 0x0004):
                    ok = True
        else:
            ok = bool(getattr(sys.stdout, "isatty", lambda: False)())
    except Exception:
        ok = False
    _COLOR_ON[0] = ok
    return ok


def _paint(text, code):
    if not _color_ready():
        return text
    return u"\033[%sm%s\033[0m" % (code, text)


def _say(text, ok=True):
    """
    操作结果统一走这里。

    以前是直接 print 一行，跟菜单正文同色同缩进，用户分不清
    哪句是"我刚改成功了"。现在前后各空一行、加前缀、上颜色，
    跟菜单彻底分开。
    """
    tag = u"[已生效]" if ok else u"[没成功]"
    code = "32" if ok else "31"
    print("")
    print(_paint(u"  " + tag + u" " + text, code))
    print("")


def _ask(label):
    """输入提示也换个颜色，跟正文区分开"""
    try:
        return input(_paint(u"  " + label, "36"))
    except (EOFError, KeyboardInterrupt):
        raise


def _box(lines, width=60):
    """
    只画上下分隔线，不再画左右竖线。

    原因：中文是双宽字符，cmd 的字体一旦不是标准等宽点阵，
    _disp_len 算出来的列宽和实际渲染就对不上，右边那根竖线
    会直接压在汉字上，整屏看起来像文字叠在一起。
    去掉竖线后，无论什么字体都不会错位。
    """
    print("  " + u"-" * min(width, 58))
    for ln in lines:
        txt = ln.rstrip()
        if not txt:
            print("")
            continue
        # 丢掉旧版画的分隔行（全是 - 或空格）
        if set(txt.strip()) <= set(u"- "):
            continue
        print(txt)
    print("  " + u"-" * min(width, 58))


def clamp_interval(n):
    """把间隔卡进合法区间，顺手把非数字变成默认值"""
    try:
        n = int(float(str(n).strip()))
    except Exception:
        return DEFAULT_INTERVAL
    return max(MIN_INTERVAL, min(MAX_INTERVAL, n))


# ---- 优雅退出标记 ----
# 融合层点"停止引擎"时先丢一个 quit.flag 到引擎目录，
# 主循环看到就自己收尾退出。硬杀会留下"会话没注销"的脏状态。
_QUIT_FLAG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "quit.flag")


def _quit_requested():
    u"""融合层是否请求我退出。"""
    try:
        return os.path.exists(_QUIT_FLAG)
    except Exception:
        return False


def _ack_quit():
    u"""退出前删标记，否则下次启动会立刻又退。"""
    try:
        if os.path.exists(_QUIT_FLAG):
            os.remove(_QUIT_FLAG)
    except Exception:
        pass


def fmt_interval(n):
    """900 -> '15 分钟'；90 -> '1 分 30 秒'（只负责好看，不改值）"""
    try:
        n = int(float(str(n).strip()))
    except Exception:
        n = DEFAULT_INTERVAL
    if n < 60:
        return u"%d 秒" % n
    if n % 60 == 0:
        m = n // 60
        if m % 60 == 0:
            return u"%d 小时" % (m // 60)
        return u"%d 分钟" % m
    return u"%d 分 %d 秒" % (n // 60, n % 60)


def parse_interval(raw):
    """
    支持这几种写法：
      15 / 15m / 15分   -> 900 秒（光一个数字按分钟算，跟界面提示一致）
      900s / 900秒      -> 900 秒
      1h / 1小时        -> 3600 秒
    解析失败返回 None
    """
    s = (raw or u"").strip().lower().replace(" ", "")
    if not s:
        return None
    try:
        if s.endswith((u"h", u"小时", u"时")):
            return clamp_interval(float(s.rstrip(u"h小时")) * 3600)
        if s.endswith((u"m", u"分", u"分钟")):
            return clamp_interval(float(s.rstrip(u"m分钟")) * 60)
        if s.endswith((u"s", u"秒")):
            return clamp_interval(float(s.rstrip(u"s秒")))
        # 光一个数字：按分钟理解（用户想的是"多久一次"，不是"多少秒"）
        return clamp_interval(float(s) * 60)
    except Exception:
        return None


def settings_ui(settings, accounts, cfg):
    """
    文字版设置（图形界面起不来时的兜底）。

    排版原则：不画左右竖线、不靠空格硬对齐。
    中文是双宽字符，"现在：关着"这种靠空格凑的右对齐，
    换个字体就会插进说明文字中间，看起来像一堆字叠在一起。
    改成把当前值放进标题后的括号里，怎么都不会错位。
    """
    while True:
        auto_on = autostart_is_on()
        pass_show = settings.get("pass_mode") == "2"
        speed_on = settings.get("speed_test") in (-1, 1, True)
        _ni = settings.get("net_info")
        net_on = True if _ni is None else bool(_ni)
        interval = clamp_interval(settings.get("check_interval")
                                  or cfg.get("check_interval")
                                  or DEFAULT_INTERVAL)

        print("")
        print(_paint(u"  设 置", "1;36"))
        print(_paint(u"  输数字回车，改完立刻保存", "90"))
        print(_paint(u"  " + u"-" * 46, "90"))
        print(u"   [1] 开机自动连网（现在：%s）"
              % (u"开着" if auto_on else u"关着"))
        print(_paint(u"       电脑一开机就自己连上，不用手动点", "90"))
        print(u"   [2] 上网账号（现在存了 %d 个）" % len(accounts.user_list()))
        print(_paint(u"       可以存好几个换着用，也能删掉不要的", "90"))
        print(u"   [3] 输密码时（现在：%s）"
              % (u"看得见" if pass_show else u"看不见"))
        print(_paint(u"       %s" % (u"现在能看见，方便你自己核对"
                                     if pass_show else
                                     u"看不见 = 旁边人偷瞄也看不到"), "90"))
        print(u"   [4] 多久查一次掉线（现在：每 %s）" % fmt_interval(interval))
        print(_paint(u"       一般填 15 分钟，查太勤没必要", "90"))
        print(u"   [5] 登录后测速（现在：%s）" % (u"要测" if speed_on else u"不测"))
        print(_paint(u"       跑一次速度条，看有没有被限速", "90"))
        print(u"   [6] 登录后显示网络信息（现在：%s）"
              % (u"开" if net_on else u"关"))
        print(_paint(u"       出口 IP / 归属地 / 运营商 / NAT / DNS 延迟", "90"))
        print(u"   [7] 看本机网卡和地址")
        print(_paint(u"       排错用，对一下 MAC 有没有对上", "90"))
        print(u"   [8] 密码钥匙文件")
        print(_paint(u"       决定密码能不能被解开", "90"))
        print(u"   [0] 返回")
        print(_paint(u"  " + u"-" * 46, "90"))

        try:
            ch = (_ask(u"输入数字后回车: ") or u"").strip() or "0"
        except (EOFError, KeyboardInterrupt):
            return settings

        if ch == "1":
            if not autostart_supported():
                _say(u"这台系统不支持开机自启（只有 Windows 可以）", ok=False)
                continue
            cur = autostart_is_on()
            ok, msg = autostart_set(not cur)
            if ok:
                settings.set("autostart", autostart_is_on())
                settings.set("autostart_asked", True)
                settings.save()
                _say(u"下次开机会%s自己连网，右下角会出现骷髅图标"
                     % (u"自动" if not cur else u"不再"))
            else:
                _say(u"没改成功：%s" % msg, ok=False)

        elif ch == "2":
            _accounts_panel(accounts, settings)

        elif ch == "3":
            settings.set("pass_mode", "2" if not pass_show else "1")
            settings.save()
            _say(u"以后输密码%s"
                 % (u"会显示出来" if not pass_show else u"看不见（更安全）"))

        elif ch == "4":
            print(_paint(u"  直接写分钟数，比如 15 就是 15 分钟", "90"))
            print(_paint(u"  也能写 900s（秒）、15m（分）、1h（小时）", "90"))
            try:
                raw = (_ask(u"改成多久查一次？（直接回车不改）: ") or u"").strip()
            except (EOFError, KeyboardInterrupt):
                continue
            if not raw:
                continue
            n = parse_interval(raw)
            if n:
                settings.set("check_interval", n)
                settings.save()
                _say(u"以后每 %s 看一次有没有掉线" % fmt_interval(n))
                print(_paint(u"  后台正在跑的程序下一轮就会用上，不用重启", "90"))
            else:
                _say(u"没看懂这个写法（试试 15 或 15m 或 900s），这次没改", ok=False)

        elif ch == "5":
            settings.set("speed_test", 0 if speed_on else 1)
            settings.save()
            _say(u"登录成功后%s测速" % (u"不再" if speed_on else u"会"))

        elif ch == "6":
            settings.set("net_info", 0 if net_on else 1)
            settings.save()
            _say(u"登录后%s显示网络信息" % (u"不再" if net_on else u"会"))

        elif ch == "7":
            show_mac_panel()

        elif ch == "8":
            print("")
            print(u"   文件位置：%s" % KEY_TXT)
            print(u"   现在状态：%s" % (u"已存在" if os.path.isfile(KEY_TXT) else u"还没生成"))
            print(_paint(u"   用记事本打开它，里面的内容决定", "90"))
            print(_paint(u"   你存的账号密码能不能被解开。", "90"))
            print(_paint(u"   改掉里面的内容，以前存的账号就全解不开了，", "90"))
            print(_paint(u"   需要重新输一次密码。这是正常现象，不是坏了。", "90"))
            print("")

        elif ch == "0":
            settings.save()
            _say(u"设置已保存，可以关掉这个窗口了")
            return settings


def _accounts_panel(accounts, settings):
    """账号管理（文字版），排版同上：不画竖线、反馈单独占一块"""
    while True:
        lst = accounts.user_list()
        act = accounts.active_user()
        print("")
        print(_paint(u"  上网账号", "1;36"))
        print(_paint(u"  可以存好几个换着用", "90"))
        print(_paint(u"  " + u"-" * 46, "90"))
        if not lst:
            print(_paint(u"   还没有账号，按 a 添加一个", "90"))
        else:
            for i, x in enumerate(lst):
                mark = _paint(u"  ← 正在用", "32") if x["user"] == act else u""
                print(u"   %d. %s%s" % (i + 1, x["user"], mark))
                print(_paint(u"      存于 %s" % x["saved_at"], "90"))
        print(_paint(u"  " + u"-" * 46, "90"))
        print(u"   a = 添加    d = 删除    s = 换一个    0 = 返回")
        print(_paint(u"  " + u"-" * 46, "90"))

        try:
            ch = (_ask(u"输入字母后回车: ") or u"").strip().lower() or "0"
        except (EOFError, KeyboardInterrupt):
            return

        if ch == "a":
            try:
                u = (_ask(u"新的上网账号: ") or u"").strip()
            except (EOFError, KeyboardInterrupt):
                continue
            if not u:
                _say(u"账号不能空着，这次没加", ok=False)
                continue
            print(_paint(u"  接着输密码，打字时屏幕不显示，这是正常的", "90"))
            try:
                p = getpass.getpass(_paint(u"  密码: ", "36"))
            except (EOFError, KeyboardInterrupt):
                continue
            if not p:
                _say(u"密码不能空着，这次没加", ok=False)
                continue
            if accounts.upsert(u, p):
                accounts.set_active(u)
                _say(u"加好了，现在就用这个账号：%s" % u)
            else:
                _say(u"存不进去，看看授权日志", ok=False)

        elif ch == "d":
            if not lst:
                _say(u"还没有账号可删", ok=False)
                continue
            try:
                raw = (_ask(u"删掉第几个？: ") or u"").strip()
            except (EOFError, KeyboardInterrupt):
                continue
            if raw.isdigit() and 1 <= int(raw) <= len(lst):
                target = lst[int(raw) - 1]["user"]
                if accounts.remove(target):
                    _say(u"已经删掉：%s" % target)
                else:
                    _say(u"删不掉，看看授权日志", ok=False)
            else:
                _say(u"没这个编号", ok=False)

        elif ch == "s":
            if len(lst) < 2:
                _say(u"只有一个账号，不用换", ok=False)
                continue
            try:
                raw = (_ask(u"换成第几个？: ") or u"").strip()
            except (EOFError, KeyboardInterrupt):
                continue
            if raw.isdigit() and 1 <= int(raw) <= len(lst):
                target = lst[int(raw) - 1]["user"]
                if accounts.set_active(target):
                    _say(u"以后就用这个账号了：%s" % target)
                else:
                    _say(u"没设上，看看授权日志", ok=False)
            else:
                _say(u"没这个编号", ok=False)

        elif ch == "0":
            return


def show_mac_panel():
    pairs = list_mac_addresses()
    print("")
    _box([u"  你电脑上的网卡（虚拟网卡已自动跳过）",
          u" " + u"-" * 56] +
         [u"  %-20s  %s" % (n[:20], m) for n, m in pairs] +
         [u" " + u"-" * 56,
          u"  这些就是学校那边能看到的你的设备身份。",
          u"  登录失败时先来这里对一下：",
          u"  如果学校系统里记的 MAC 和这里不一样，说明你换了网卡，",
          u"  或者插了 USB 网卡 / 开了虚拟机，得先把网卡弄回原来那块。",
          u"  另外：网页地址栏里那串 mac= 是网关写给你看的，改它没用。"],
         width=66)


# ============================================================
# v6.10 弹窗检测 / 环境判定（模块 1、2 的基础件）
# ============================================================
# "网页弹认证页"这件事没什么神秘：系统做 Captive Portal 检测时，
# 会去要一个"必须长得跟模板完全一样"的小文件（204 空响应 / success.txt）。
# 只要拿回来的不是那个样子 —— 是 302、是登录页 HTML —— 就说明被网关劫持了。
# 我们照做一遍，就知道"打开网页会不会弹认证页"，不用等用户截图。
CAPTIVE_PROBES = (
    # (地址, 期望的样子)
    ("http://connect.rom.miui.com/generate_204", 204),
    ("http://connectivitycheck.platform.hicloud.com/generate_204", 204),
    ("http://www.gstatic.com/generate_204", 204),
    ("http://detectportal.firefox.com/success.txt", 200),
    ("http://www.msftconnecttest.com/connecttest.txt", 200),
)

# 手机热点的典型私网段：安卓 WiFi/USB 共享常是 192.168.42/43.x，
# iPhone 是 172.20.10.x，Windows 移动热点是 192.168.137.x。
HOTSPOT_PREFIXES = ("192.168.42.", "192.168.43.", "192.168.137.",
                    "172.20.10.", "10.42.0.")

# 认证页指纹。只认这几样，是因为它们出现几乎没有第二种解释：
# webauth.do / ebauth.do 是中兴 Web-Auth 入口，
# wlanacip / wlanuserip 是 BRAS 透传参数，pcauth 是石斧前端脚本。
PORTAL_BODY_SIGNS = ("webauth.do", "ebauth.do", "wlanacip", "wlanuserip",
                     "wlanacname", "pcauth", "pageid=")

# 正常的公网跳转（不算劫持）。命中这些就不当弹窗处理。
_BENIGN_HOSTS = ("microsoft.com", "msftconnecttest.com", "msftncsi.com",
                 "apple.com", "gstatic.com", "google.com", "firefox.com",
                 "miui.com", "hicloud.com", "vivo.com.cn", "msn.cn", "bing.com")


def _is_hotspot_ip(ip):
    """这个地址像不像手机热点分给你的"""
    if not ip:
        return False
    ip = str(ip).strip()
    return any(ip.startswith(p) for p in HOTSPOT_PREFIXES)


def _benign_redirect(target):
    low = (target or "").lower()
    return any(h in low for h in _BENIGN_HOSTS)


def _portal_signs(text):
    """返回命中的第一个认证页指纹，没有就返回空串"""
    low = (text or "").lower()
    for s in PORTAL_BODY_SIGNS:
        if s in low:
            return s
    return ""


def marquee_bar(pos, width=16):
    """
    跑马灯条：一个小三角在跑，其余是横线。

    为什么非要跑马灯、而不是"每秒打一行还剩 N 秒"：
    日志区是只追加的，25 行倒计时会把前面的报错整屏顶出去 ——
    用户回头想看出错原因，发现全是"还剩 24 秒"。真正能原地改的
    只有状态栏那一行，所以倒计时走状态栏，日志每 5 秒留一行痕迹。
    """
    width = max(4, int(width))
    run_ch, trail_ch = u"\u25b6", u"\u2500"
    try:
        # Win7 控制台默认 cp936，▶ ─ 这两个字符不在 GBK 里，
        # 直接写会抛 UnicodeEncodeError（跑到 pythonw 下更是什么都看不见）。
        run_ch.encode(sys.stdout.encoding or "utf-8")
        trail_ch.encode(sys.stdout.encoding or "utf-8")
    except Exception:
        run_ch, trail_ch = u">", u"-"
    cells = [trail_ch] * width
    cells[int(pos) % width] = run_ch
    return u"".join(cells)


def guess_gateway_ip():
    """本机默认网关。取不到返回空串 —— 只用来判"像不像热点"，不阻断任何流程。"""
    try:
        if os.name == "nt":
            out = subprocess.check_output(
                ["ipconfig"], stderr=subprocess.DEVNULL,
                creationflags=0x08000000).decode("gbk", "replace")
            m = re.search(r"(?:默认网关|Default Gateway)[^0-9]{0,24}"
                          r"(\d{1,3}(?:\.\d{1,3}){3})", out)
            if m:
                return m.group(1)
        else:
            out = subprocess.check_output(
                ["ip", "route"], stderr=subprocess.DEVNULL).decode("utf-8", "replace")
            m = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", out)
            if m:
                return m.group(1)
    except Exception:
        pass
    return ""


def mask_text(text, keep=3):
    if not text:
        return "-"
    if len(text) <= keep * 2:
        return text[0] + "*" * max(1, len(text) - 1)
    return text[:keep] + "*" * (len(text) - keep * 2) + text[-keep:]


# ---------------- 跑马灯测速 ----------------
# ================== 网络诊断：测速源 / DNS / NAT / IP 归属 ==================
# 说明：这一块全部是"测"，不改任何网络设置，失败就跳过，绝不拖垮主流程。

# 多套 UA 轮换。单一 UA 容易被 CDN 当成脚本直接拒（403/滑块），
# 轮换只是让请求看起来像正常浏览器，不涉及任何绕过。
USER_AGENTS = [
    # Windows Chrome
    u"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    u"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    # Windows Edge
    u"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    u"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    # Windows Firefox
    u"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) "
    u"Gecko/20100101 Firefox/133.0",
    # Android Chrome
    u"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    u"(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    # iPhone Safari
    u"Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) "
    u"AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
    # macOS Safari
    u"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    u"(KHTML, like Gecko) Version/17.6 Safari/605.1.15",
]


def random_ua():
    try:
        return random.choice(USER_AGENTS)
    except Exception:
        return USER_AGENTS[0]


# 测速 / 探测目标池，顺序就是优先级（你在需求里给的顺序）。
# 科福瑞 CDN 没有收录：它带人机验证，脚本过不去，
# 强行过验证码属于破解访问控制，不在这个工具的范围里。
# ------------------------------------------------------------
# 政府门户测速 / 探测（v6.8）
# ------------------------------------------------------------
# 为什么用政府网站：
#   校园网普遍对"陌生域名"做阻断，但对政府门户一般不敢拦，
#   而且政府站都是国内多线 CDN，延迟稳定、不容易被墙。
#   拿它当探针，比拿自己的域名或境外站点靠谱得多。
#
# 为什么只做 TCP 握手、不发 HTTP：
#   实测 31 个省级门户里有 7 个对普通 GET 返回 412 / 503（WAF 拦爬虫），
#   但它们的 TCP 443 和 TLS 全都是通的。
#   HTTP 状态码反映的是"这个网页允不允许你抓"，不是"网络通不通"。
#   只建连接、不发请求，既测得准，也不给人家站添负担。
GOV_SITES = [
    {"prov": u"北京",   "host": "www.beijing.gov.cn",  "alias": [u"北京"]},
    {"prov": u"天津",   "host": "www.tj.gov.cn",       "alias": [u"天津"]},
    {"prov": u"河北",   "host": "www.hebei.gov.cn",    "alias": [u"河北", u"石家庄"]},
    {"prov": u"山西",   "host": "www.shanxi.gov.cn",   "alias": [u"山西", u"太原"]},
    {"prov": u"内蒙古", "host": "www.nmg.gov.cn",      "alias": [u"内蒙古", u"内蒙", u"呼和浩特"]},
    {"prov": u"辽宁",   "host": "www.ln.gov.cn",       "alias": [u"辽宁", u"沈阳", u"大连"]},
    {"prov": u"吉林",   "host": "www.jl.gov.cn",       "alias": [u"吉林", u"长春"]},
    {"prov": u"黑龙江", "host": "www.hlj.gov.cn",      "alias": [u"黑龙江", u"哈尔滨"]},
    {"prov": u"上海",   "host": "www.shanghai.gov.cn", "alias": [u"上海"]},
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
    {"prov": u"香港",   "host": "www.gov.hk",          "alias": [u"香港", u"Hong Kong"]},
    {"prov": u"澳门",   "host": "www.gov.mo",          "alias": [u"澳门", u"Macau", u"Macao"]},
]

# 属地认不出来时的兜底：中国政府网
GOV_FALLBACK = {"prov": u"全国", "host": "www.gov.cn", "alias": []}

# 国内通用探测池：学校基本不会拦，也不用查属地就知道在哪
PROBE_POOL = [
    {"name": u"中国政府网", "url": "https://www.gov.cn/"},
    {"name": u"百度",       "url": "https://www.baidu.com/"},
    {"name": u"腾讯",       "url": "https://www.qq.com/"},
    {"name": u"阿里云",     "url": "https://www.aliyun.com/"},
    {"name": u"360",        "url": "https://www.360.cn/"},
]


def guess_province(text):
    """
    从归属地字符串里认出省份。
    ipip.net 给的是"中国 重庆 联通"，ip-api 给的是"中国 重庆市 重庆"，
    所以直接拿省名和城市别名做包含匹配就够了。
    先匹配长名字（内蒙古/黑龙江/广西），免得被短名字抢先。
    """
    t = (text or u"").strip()
    if not t:
        return None
    cand = sorted(GOV_SITES, key=lambda x: -max([len(a) for a in x["alias"]] or [0]))
    for site in cand:
        for a in site["alias"]:
            if a and a in t:
                return site
    return None


def is_domestic(region_text):
    """
    粗判国内 / 海外。
    有中文省名、或出现"中国/China"，就当国内；
    明确写着国外的，当海外。
    判断不了的时候按国内处理 —— 国内目标更可能通，误判代价也小。
    """
    t = (region_text or u"").strip()
    if not t:
        return True
    if guess_province(t) is not None:
        return True
    low = t.lower()
    if (u"中国" in t) or ("china" in low) or ("cn" == low.strip()):
        return True
    oversea_words = (u"美国", u"日本", u"韩国", u"新加坡", u"香港", u"台湾", u"德国",
                     u"英国", u"法国", u"荷兰", u"俄罗斯", u"加拿大", u"澳大利亚",
                     u"印度", u"越南", u"泰国", u"马来西亚", u"菲律宾", u"印尼",
                     "united states", "japan", "korea", "singapore", "germany",
                     "united kingdom", "france", "netherlands", "russia",
                     "canada", "australia")
    for w in oversea_words:
        if (w in t) or (w in low):
            # 香港/澳门算境外但走国内线路更稳，交给 GOV_SITES 处理
            if w in (u"香港", u"澳门"):
                return True
            return False
    return True


def gov_ping(host, port=443, timeout=3.0):
    """
    对一个政府门户做一次 TCP 握手，返回 (ok, 耗时ms, 解析到的IP, 失败原因)。

    只 connect、不 send，连上就立刻关。
    DNS 解析和 TCP 握手分开计时，因为学校 DNS 被污染时
    和链路被限速时，现象完全不同，混在一起看不出来。
    """
    if not host:
        return (False, 0, u"", u"没有目标")
    t0 = time.time()
    try:
        ip = socket.gethostbyname(host)
    except Exception as e:
        return (False, 0, u"", u"DNS 解析失败: %s" % str(e)[:60])
    t_dns = int((time.time() - t0) * 1000)
    s = None
    try:
        t1 = time.time()
        s = socket.create_connection((ip, port), timeout=timeout)
        ms = int((time.time() - t1) * 1000)
        return (True, ms + t_dns, ip, u"")
    except Exception as e:
        return (False, int((time.time() - t1) * 1000) + t_dns, ip,
                u"TCP 握手失败: %s" % str(e)[:60])
    finally:
        try:
            if s is not None:
                s.close()
        except Exception:
            pass


def pick_gov_site(region_text):
    """按属地挑政府门户；认不出就用中国政府网"""
    site = guess_province(region_text)
    return site if site else GOV_FALLBACK


def gov_bench(region_text=None, timeout=3.0, rounds=1):
    """
    测政府门户延迟，返回 [(名称, ok, ms, IP/说明)]。

    默认测两个：本省门户 + 中国政府网。
    本省那个能测出"到本地骨干的距离"，全国那个能测出"出省链路通不通"，
    两个数字对照着看，能分清是本地出口的问题还是整个网络的问题。
    """
    site = pick_gov_site(region_text)
    targets = []
    seen = set()
    for s in (site, GOV_FALLBACK):
        if s["host"] in seen:
            continue
        seen.add(s["host"])
        targets.append(s)

    results = [None] * len(targets)

    def run(i, s):
        best = None
        for _ in range(max(1, rounds)):
            ok, ms, ip, err = gov_ping(s["host"], timeout=timeout)
            if ok and (best is None or ms < best[1]):
                best = (ok, ms, ip, err)
            elif best is None:
                best = (ok, ms, ip, err)
        results[i] = best

    threads = []
    for i, s in enumerate(targets):
        th = threading.Thread(target=run, args=(i, s))
        th.daemon = True
        th.start()
        threads.append(th)

    deadline = time.time() + max(2.0, timeout * rounds + 2.0)
    for th in threads:
        left = deadline - time.time()
        if left > 0:
            th.join(left)

    out = []
    for i, s in enumerate(targets):
        r = results[i]
        label = u"%s政府门户" % s["prov"] if s["prov"] != u"全国" else u"中国政府网"
        if r is None:
            out.append((label, False, 0, u"超时"))
        else:
            out.append((label, r[0], r[1], r[2] if r[0] else r[3]))
    return out


SPEED_TARGETS = [
    {"name": u"1120.tech",       "url": u"http://www.1120.tech/",        "tag": u"探针", "v6": False},
    {"name": u"Bing",            "url": u"https://www.bing.com/",        "tag": u"国内", "v6": False},
    {"name": u"360",             "url": u"https://www.360.cn/",          "tag": u"国内", "v6": False},
    {"name": u"淘宝",            "url": u"https://www.taobao.com/",      "tag": u"国内", "v6": False},
    {"name": u"中科大 IPv6",     "url": u"https://ipv6.ustc.edu.cn/",    "tag": u"IPv6", "v6": True},
    {"name": u"test-ipv6",       "url": u"https://test-ipv6.com/",       "tag": u"IPv6", "v6": True},
    {"name": u"Speedtest CN",    "url": u"https://cst.speedtest.cn/",    "tag": u"国内", "v6": False},
    {"name": u"Speedtest M",     "url": u"https://m.speedtest.cn/",      "tag": u"国内", "v6": False},
    {"name": u"Speedtest 海外",  "url": u"https://www.speedtest.net/",   "tag": u"海外", "v6": False},
]


def pick_targets(n=3, include_v6=True, overseas=None):
    """
    随机挑几个测速目标。

    为什么要随机：固定的单一目标一旦被墙、被限速、或者那台 CDN 当机，
    就会误判成"网关没放通"，然后一遍遍去重登，越重登越乱。
    每轮换着来，任何一个通就算通。

    overseas 用来按出口属地分流（None = 不分流）：
      True  ：人已经在海外，国内站点没有参考价值，只走 speedtest
      False ：人在国内，海外站在校园网里基本必超时，排除掉免得空等
    两边都留了兜底，万一筛空了就退回全池，不会出现"没目标可测"。
    """
    pool = [t for t in SPEED_TARGETS if include_v6 or not t["v6"]]
    if overseas is True:
        pref = [t for t in pool if t["tag"] == u"海外"]
        pool = pref or pool
    elif overseas is False:
        keep = [t for t in pool if t["tag"] != u"海外"]
        pool = keep or pool
    if not pool:
        return []
    n = max(1, min(int(n), len(pool)))
    try:
        picked = random.sample(pool, n)
    except Exception:
        picked = pool[:n]
    return picked


# DNS 测试目标：DoH + 传统 UDP，含你给的重庆联通 IPv6 和 114 三套
DNS_TARGETS = [
    {"name": u"阿里 DoH",        "kind": "doh", "url": u"https://dns.alidns.com/dns-query"},
    {"name": u"阿里 DoH 223.5.5.5", "kind": "doh", "url": u"https://223.5.5.5/dns-query"},
    {"name": u"阿里 DoH 223.6.6.6", "kind": "doh", "url": u"https://223.6.6.6/dns-query"},
    {"name": u"重庆联通 IPv6",    "kind": "udp", "server": u"2408:8663::2", "v6": True},
    {"name": u"重庆联通 IPv6 备",  "kind": "udp", "server": u"2408:8662::2", "v6": True},
    {"name": u"114 纯净版",       "kind": "udp", "server": u"114.114.114.114"},
    {"name": u"114 纯净版 备",     "kind": "udp", "server": u"114.114.115.115"},
    {"name": u"114 安全版",       "kind": "udp", "server": u"114.114.114.119"},
    {"name": u"114 家庭版",       "kind": "udp", "server": u"114.114.114.110"},
]

DNS_TEST_NAME = u"www.baidu.com"

STUN_SERVERS = [(u"stun.miwifi.com", 3478), (u"stun.qq.com", 3478),
                (u"stun.chat.bilibili.com", 3478)]


def local_outbound_ip():
    """拿本机出口 IP（UDP connect 不会真的发包）"""
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("114.114.114.114", 53))
        return s.getsockname()[0]
    except Exception:
        return ""
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def has_ipv6():
    """
    真有 IPv6 出口吗？

    只看 socket(AF_INET6) 能不能创建是不够的 —— 能创建但没路由，
    发出去就干等超时，两个服务器白等 6 秒。用 UDP connect 探默认路由，
    connect 不实际发包，但能拿到本机在这个协议族下的出口地址。
    """
    s = None
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("2400:3200::1", 53))   # 阿里 IPv6 DNS，仅用于选路
        ip = s.getsockname()[0]
        if not ip:
            return False
        low = ip.lower()
        return not (low.startswith("::1") or low.startswith("fe80")
                    or low.startswith("::ffff"))
    except Exception:
        return False
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def _dns_packet(qname, qtype=1):
    """手工拼 DNS 查询包，省得为了测个延迟去装 dnspython"""
    import struct
    tid = random.randint(0, 65535)
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q = b""
    for part in (qname or "").split("."):
        if part:
            q += bytes([len(part)]) + part.encode("ascii", "ignore")
    q += b"\x00"
    return header + q + struct.pack(">HH", qtype, 1), tid


def dns_udp_latency(server, qname=DNS_TEST_NAME, timeout=3.0):
    """传统 DNS（UDP 53），返回 (ok, ms, 结果IP)"""
    s = None
    t0 = time.time()
    try:
        pkt, tid = _dns_packet(qname)
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        s = socket.socket(family, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(2048)
        ms = int((time.time() - t0) * 1000)
        if len(data) < 12:
            return False, ms, u""
        import struct
        rid = struct.unpack(">H", data[:2])[0]
        if rid != tid:
            return False, ms, u""
        return True, ms, _first_a_record(data)
    except Exception:
        return False, int((time.time() - t0) * 1000), u""
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def _first_a_record(data):
    """从 DNS 响应里抠第一个 A/AAAA 记录，解析不出来就返回空"""
    import struct
    try:
        ancount = struct.unpack(">H", data[6:8])[0]
        if ancount <= 0:
            return u""
        pos = 12
        # 跳过 question
        while pos < len(data) and data[pos] != 0:
            pos += 1 + data[pos]
        pos += 5
        # 扫 answer
        for _ in range(ancount):
            if pos + 12 > len(data):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[pos + 2:pos + 12])
            pos += 12
            rdata = data[pos:pos + rdlen]
            if rtype == 1 and rdlen == 4:
                return u".".join(str(b) for b in rdata)
            if rtype == 28 and rdlen == 16:
                try:
                    return socket.inet_ntop(socket.AF_INET6, rdata)
                except Exception:
                    pass
            pos += rdlen
    except Exception:
        pass
    return u""


def dns_doh_latency(session_obj, url, qname=DNS_TEST_NAME, timeout=(3, 6)):
    """
    DoH（DNS over HTTPS），返回 (ok, ms, 结果IP)

    必须按 RFC 8484 来：把整个 DNS 查询包做 base64url（去掉 = 补位）
    塞进 ?dns=，Accept 要 application/dns-message，返回的是二进制 wireformat。
    早先试过 ?name=xxx&type=A 的写法，服务端直接 400
    "no 'dns' query parameter found"。
    """
    t0 = time.time()
    try:
        pkt, _tid = _dns_packet(qname)
        q = base64.urlsafe_b64encode(pkt).rstrip(b"=").decode("ascii")
        r = session_obj.get(url, params={"dns": q},
                            headers={"Accept": "application/dns-message",
                                     "User-Agent": random_ua()},
                timeout=timeout, verify=True, allow_redirects=True)
        ms = int((time.time() - t0) * 1000)
        if r.status_code != 200:
            return False, ms, u"HTTP %d" % r.status_code
        ip = _first_a_record(r.content)
        return bool(ip), ms, ip
    except Exception:
        return False, int((time.time() - t0) * 1000), u""


def bench_dns(session_obj, targets=None, timeout=3.0):
    """
    逐个测 DNS，返回 [(名称, ok, ms, 结果IP)]
    IPv6 的服务器在本机没有 IPv6 时直接标不支持，不浪费时间等超时。
    """
    has_v6 = has_ipv6()
    items = targets if targets is not None else DNS_TARGETS

    # 9 个目标串行测，每个 UDP 3 秒 / DoH 3~6 秒，最坏能拖到半分钟。
    # 全部并发发出去，谁先回谁先算，总耗时 ≈ 最慢那一个，而不是它们的和。
    # 每个 DoH 用独立 Session，避免 requests.Session 跨线程抢连接池。
    def _one(t):
        name = t.get("name", u"?")
        if t.get("v6") and not has_v6:
            return (name, None, 0, u"本机无 IPv6")
        try:
            if t.get("kind") == "doh":
                ss = None
                try:
                    ss = requests.Session()
                    ss.trust_env = False
                    ss.headers.update({"User-Agent": random_ua()})
                except Exception:
                    ss = session_obj
                ok, ms, ip = dns_doh_latency(ss, t["url"], timeout=timeout)
            else:
                ok, ms, ip = dns_udp_latency(t.get("server", ""), timeout=timeout)
        except Exception:
            ok, ms, ip = False, 0, u""
        return (name, ok, ms, ip)

    results = [None] * len(items)
    threads = []
    for i, t in enumerate(items):
        def run(idx=i, tt=t):
            results[idx] = _one(tt)
        th = threading.Thread(target=run, name="dns-%d" % i)
        th.daemon = True
        th.start()
        threads.append(th)

    deadline = time.time() + max(2.0, timeout + 2.0)
    for th in threads:
        left = deadline - time.time()
        if left > 0:
            th.join(left)

    out = []
    for i, t in enumerate(items):
        if results[i] is None:
            out.append((t.get("name", u"?"), False, 0, u"超时"))
        else:
            out.append(results[i])
    return out


def _stun_bind(host, port=3478, timeout=1.8):
    """发一个 STUN Binding Request，返回公网映射的 (ip, port) 或 None"""
    import struct
    s = None
    try:
        txn = os.urandom(12)
        req = struct.pack(">HHI", 0x0001, 0, 0x2112A442) + txn
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(req, (host, port))
        data, _ = s.recvfrom(1024)
        if len(data) < 20:
            return None
        pos = 20
        while pos + 4 <= len(data):
            atype, alen = struct.unpack(">HH", data[pos:pos + 4])
            val = data[pos + 4:pos + 4 + alen]
            # 0x0020 XOR-MAPPED-ADDRESS / 0x0001 MAPPED-ADDRESS
            if atype in (0x0020, 0x0001) and len(val) >= 8:
                if atype == 0x0020:
                    port = struct.unpack(">H", val[2:4])[0] ^ 0x2112
                    ip = u".".join(str(val[4 + i] ^ b) for i, b in
                                   enumerate((0x21, 0x12, 0xA4, 0x42)))
                else:
                    port = struct.unpack(">H", val[2:4])[0]
                    ip = u".".join(str(b) for b in val[4:8])
                return ip, port
            pos += 4 + alen + ((4 - alen % 4) % 4)
        return None
    except Exception:
        return None
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def detect_nat_type(timeout=1.8):
    """
    判断 NAT 类型。返回 dict。

    能做到什么：区分「公网直连 / 锥形 NAT / 对称型 NAT」。
    做不到什么：分不出「全锥形」和「端口受限锥形」——
    那需要一台外部服务器从另一个 IP 主动发包回来，客户端单侧测不出来。
    谁要是说能单侧测出全锥形，那是在吹。
    """
    local_ip = local_outbound_ip()

    # 本机所有地址：只比出口 IP 会误判，多网卡（VMware / WSL）容易取错那张
    local_addrs = set()
    if local_ip:
        local_addrs.add(local_ip)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            local_addrs.add(info[4][0])
    except Exception:
        pass

    mapped = []          # [(ip, port), ...]
    for host, port in STUN_SERVERS:
        r = _stun_bind(host, port, timeout)
        if r:
            mapped.append(r)
        if len(mapped) >= 2:
            break

    if not mapped:
        return {"type": u"未知", "detail": u"STUN 全都不通（多半是防火墙拦了 UDP 3478）",
                "local": local_ip, "mapped": []}

    uniq = list(dict.fromkeys(mapped))
    if mapped[0][0] in local_addrs:
        t, d = u"公网直连", u"映射 IP 就是本机地址，没走 NAT"
    elif len(uniq) == 1:
        t, d = u"锥形 NAT（Cone）", u"两个 STUN 看到同一个映射，P2P 打洞有机会成功"
    else:
        t, d = (u"映射不一致", u"每个目标看到的映射都不同：对称型 NAT，或网关有多个出口 IP")
    return {"type": t, "detail": d, "local": local_ip,
            "mapped": [u"%s:%d" % (ip, pt) for ip, pt in mapped]}


def lookup_ip_info(session_obj, timeout=(3, 6)):
    """
    查出口 IP 的归属地和运营商。
    先试国内的 ipip.net（纯文本，准），不行再试 ip-api.com。
    注意：这一步会把你的出口 IP 告诉这两个公共服务，只查归属，不传别的东西。
    """
    # 1) ipip.net
    try:
        r = session_obj.get(u"https://myip.ipip.net/", timeout=timeout,
            verify=True, headers={"User-Agent": random_ua()})
        if r.status_code == 200:
            t = (r.text or "").strip()
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", t)
            if m:
                rest = t.split(u"来自于：", 1)[-1] if u"来自于" in t else t
                return {"ok": True, "ip": m.group(1),
                        "region": rest.strip(), "source": "ipip.net"}
    except Exception:
        pass

    # 2) ip-api.com
    try:
        r = session_obj.get(u"http://ip-api.com/json/?lang=zh-CN",
                            timeout=timeout, verify=True,
                            headers={"User-Agent": random_ua()})
        js = r.json() if r.status_code == 200 else {}
        if js.get("status") == "success":
            region = u" ".join(x for x in (js.get("country"), js.get("regionName"),
                                           js.get("city")) if x)
            return {"ok": True, "ip": js.get("query", u""),
                    "region": region, "isp": js.get("isp", u""),
                    "source": "ip-api.com"}
    except Exception:
        pass
    return {"ok": False, "ip": local_outbound_ip(), "region": u"查询失败", "source": u""}


def measure_http(session_obj, url, timeout=(3, 6)):
    """单次 HTTP 测延迟，返回 (ok, ms, 字节数)"""
    t0 = time.time()
    try:
        r = session_obj.get(url, timeout=timeout, verify=True,
                            allow_redirects=True,
                            headers={"User-Agent": random_ua(),
                                     "Accept": "text/html,*/*"})
        ms = int((time.time() - t0) * 1000)
        body = (r.text or "")[:1500].lower()
        if r.status_code >= 400:
            return False, ms, 0
        if "webauth.do" in body or "ebauth.do" in body:
            return False, ms, 0
        return True, ms, len(r.content or b"")
    except Exception:
        return False, int((time.time() - t0) * 1000), 0


def bench_targets(session_obj, targets, rounds=1, timeout=(3, 6)):
    """
    串行测一遍（数量不多，串行省事、结果也稳）。

    注意 IPv6 目标：本机没有 IPv6 出口时直接跳过。
    不跳的话 requests 会自动退回 IPv4，照样"连通"，
    但测出来的是 IPv4 速度，挂个 IPv6 的名字就是骗人。
    """
    rows = []
    v6_ok = has_ipv6()
    for t in targets:
        if t.get("v6") and not v6_ok:
            rows.append({"name": t["name"], "tag": t.get("tag", u""),
                         "url": t["url"], "ok": False, "ms": 0, "size": 0,
                         "skip": u"本机无 IPv6"})
            continue
        best = None
        for _ in range(max(1, rounds)):
            ok, ms, size = measure_http(session_obj, t["url"], timeout=timeout)
            if ok and (best is None or ms < best[1]):
                best = (True, ms, size)
            elif not ok and best is None:
                best = (False, ms, size)
        ok, ms, size = best or (False, 0, 0)
        rows.append({"name": t["name"], "tag": t.get("tag", u""),
                     "url": t["url"], "ok": ok, "ms": ms, "size": size})
    return rows


def network_report(session_obj, want_ip=True, want_dns=True, want_nat=True,
                   want_speed=True, rounds=1, budget=25.0, want_gov=True):
    """
    一次完整诊断，返回 dict。任何一段失败都不影响别段。

    【为什么要并发】以前四块是串行的：
      IP 归属 2 个站 (各 6s 超时) + NAT 2 次 STUN (1.8s) +
      DNS 9 个目标 (DoH 3~6s、UDP 3s) + 测速 4 个站。
    最坏情况能压到 60 秒以上，而这段代码是登录成功后同步跑的，
    整个保活主循环就跟着卡住 —— 用户看到的就是"登录成功了但界面不动了"。
    现在四块各自开线程、各用各的 Session（不共用一个连接池），
    再加一个总预算 budget 秒，到点就不等了，缺的那块如实标"超时未完成"。

    want_speed=False 用于"登录后先看网络身份，再单独跑带进度条的测速"。
    """
    rep = {"time": time.strftime("%Y-%m-%d %H:%M:%S"),
           "ip": {}, "nat": {}, "dns": [], "speed": [], "gov": [],
           "partial": []}

    def _mk_session():
        """每块用独立 Session：requests 的 Session 不是线程安全的，
        四块共用同一个会串 Cookie / 抢连接池，反而更慢更容易出错。"""
        try:
            s = requests.Session()
            s.trust_env = False
            s.max_redirects = 5
            s.headers.update({
                "User-Agent": random_ua(),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            })
            return s
        except Exception:
            return session_obj

    box = {}

    # gov 那一路要等 ip 回来才知道该测哪个省的站，所以给个事件信号
    ip_done = threading.Event()

    def job_ip():
        try:
            box["ip"] = lookup_ip_info(_mk_session())
        except Exception as e:
            box["ip"] = {"ok": False, "region": u"出错: %s" % e}
        finally:
            ip_done.set()

    def job_gov():
        """
        按属地测政府门户。
        海外出口就不测了——那是另一种场景（走 speedtest），
        这里只负责"人在国内、该 ping 哪个省的政府网"。
        """
        try:
            # 只有真去查 IP 的那一轮才需要等；want_ip=False 时别白等 8 秒
            if want_ip:
                ip_done.wait(8.0)
            region = (box.get("ip") or {}).get("region") or u""
            if region and not is_domestic(region):
                # 出口在境外，拿中国政府网当健康检查没有意义，
                # 它八成是慢或不通，反而会误判成"没认证"
                log("INFO", u"出口在境外（%s），跳过政府门户测速" % region)
                box["gov"] = {"items": [], "skipped": True,
                              "reason": u"境外出口，政府门户不适用"}
                return
            box["gov"] = gov_bench(region, timeout=2.5)
        except Exception as e:
            log("WARN", u"政府门户测速异常: %s" % e)

    def job_nat():
        try:
            box["nat"] = detect_nat_type()
        except Exception as e:
            box["nat"] = {"type": u"未知", "detail": str(e), "mapped": []}

    def job_dns():
        try:
            box["dns"] = bench_dns(_mk_session())
        except Exception as e:
            log("WARN", u"DNS 测试异常: %s" % e)

    def job_speed():
        try:
            region = u""
            if want_ip:
                ip_done.wait(6.0)
                region = (box.get("ip") or {}).get("region") or u""
            overseas = None
            if region:
                overseas = not is_domestic(region)
            box["speed"] = bench_targets(_mk_session(),
                                         pick_targets(4, overseas=overseas),
                                         rounds=rounds)
        except Exception as e:
            log("WARN", u"测速异常: %s" % e)

    plan = []
    if want_ip:
        plan.append(("ip", u"IP 归属", job_ip))
    if want_nat:
        plan.append(("nat", u"NAT 类型", job_nat))
    if want_dns:
        plan.append(("dns", u"DNS 延迟", job_dns))
    if want_speed:
        plan.append(("speed", u"测速", job_speed))
    if want_gov:
        plan.append(("gov", u"政府门户", job_gov))

    threads = []
    for key, label, fn in plan:
        t = threading.Thread(target=fn, name="diag-" + key)
        t.daemon = True
        t.start()
        threads.append((key, label, t))

    deadline = time.time() + max(3.0, budget)
    for key, label, t in threads:
        left = deadline - time.time()
        if left > 0:
            t.join(left)
        if t.is_alive():
            # 到预算还没完，不等了。如实标记，不给假数据。
            rep["partial"].append(label)
            log("WARN", u"网络诊断「%s」超过 %ds 未完成，已跳过" % (label, budget))

    rep["ip"] = box.get("ip") or {}
    rep["nat"] = box.get("nat") or {}
    rep["dns"] = box.get("dns") or []
    rep["speed"] = box.get("speed") or []
    rep["gov"] = box.get("gov") or []

    for k, label in (("ip", u"IP 归属"), ("nat", u"NAT 类型")):
        if k in [x[0] for x in plan] and not rep[k]:
            rep[k] = {"ok": False, "region": u"超时未完成", "type": u"超时未完成"}

    return rep


def print_network_report(rep):
    """终端里打印诊断结果"""
    print("")
    print(_paint(u"  网络诊断  %s" % rep.get("time", ""), "1;36"))
    print(_paint(u"  " + u"-" * 54, "90"))

    ip = rep.get("ip") or {}
    print(u"   出口 IP   : %s" % (ip.get("ip") or u"未知"))
    print(u"   归属地    : %s" % (ip.get("region") or u"未知"))
    if ip.get("isp"):
        print(u"   运营商    : %s" % ip["isp"])
    if ip.get("source"):
        print(_paint(u"   数据来源  : %s" % ip["source"], "90"))

    nat = rep.get("nat") or {}
    print(u"   网络类型  : %s" % (nat.get("type") or u"未测试"))
    if nat.get("detail"):
        print(_paint(u"               %s" % nat["detail"], "90"))
    if nat.get("mapped"):
        print(_paint(u"   映射地址  : %s" % u", ".join(nat["mapped"]), "90"))

    rows = rep.get("dns") or []
    if rows:
        print("")
        print(_paint(u"   DNS 延迟", "1;36"))
        for name, ok, ms, extra in rows:
            if ok is None:
                print(_paint(u"     %-18s 跳过（%s）" % (name, extra), "90"))
            elif ok:
                print(u"     %-18s " % name + _paint(u"%4d ms" % ms, "32")
                      + (u"   %s" % extra if extra else u""))
            else:
                reason = (u"  %s" % extra) if extra else u""
                print(u"     %-18s " % name + _paint(u"不通", "31")
                      + _paint(reason, "90"))

    rows = rep.get("speed") or []
    if rows:
        print("")
        print(_paint(u"  测速目标", "1;36"))
        for r in rows:
            if r.get("skip"):
                print(u"     %-16s " % r["name"]
                      + _paint(u"跳过（%s）" % r["skip"], "90"))
            elif r["ok"]:
                mbps = r["size"] * 8.0 / max(r["ms"], 1) / 1000.0
                print(u"     %-16s " % r["name"]
                      + _paint(u"%4d ms" % r["ms"], "32")
                      + u"   %.2f Mbps" % mbps)
            else:
                print(u"     %-16s " % r["name"] + _paint(u"不通", "31"))
    print(_paint(u"  " + u"-" * 54, "90"))
    print("")


def format_report_text(rep):
    """给 GUI / 日志用的纯文本版"""
    out = [u"网络诊断  %s" % rep.get("time", u""), u"-" * 52]
    ip = rep.get("ip") or {}
    out.append(u"出口 IP   : %s" % (ip.get("ip") or u"未知"))
    out.append(u"归属地    : %s" % (ip.get("region") or u"未知"))
    if ip.get("isp"):
        out.append(u"运营商    : %s" % ip["isp"])
    nat = rep.get("nat") or {}
    out.append(u"网络类型  : %s" % (nat.get("type") or u"未测试"))
    if nat.get("mapped"):
        out.append(u"映射地址  : %s" % u", ".join(nat["mapped"]))
    for name, ok, ms, extra in (rep.get("gov") or []):
        if ok:
            print(u"   %-10s: %dms  (%s)" % (name, ms, extra))
        else:
            print(u"   %-10s: 不通  %s" % (name, extra))

    for name, ok, ms, extra in (rep.get("dns") or []):
        if ok is None:
            out.append(u"DNS %-16s 跳过（%s）" % (name, extra))
        elif ok:
            out.append(u"DNS %-16s %4d ms  %s" % (name, ms, extra))
        else:
            out.append(u"DNS %-16s 不通" % name)
    for name, ok, ms, extra in (rep.get("gov") or []):
        if ok:
            out.append(u"政府 %-16s %4d ms  %s" % (name, ms, extra))
        else:
            out.append(u"政府 %-16s 不通（%s）" % (name, extra))
    for r in (rep.get("speed") or []):
        if r.get("skip"):
            out.append(u"测速 %-16s 跳过（%s）" % (r["name"], r["skip"]))
        elif r["ok"]:
            mbps = r["size"] * 8.0 / max(r["ms"], 1) / 1000.0
            out.append(u"测速 %-16s %4d ms  %.2f Mbps" % (r["name"], r["ms"], mbps))
        else:
            out.append(u"测速 %-16s 不通" % r["name"])
    out.append(u"-" * 52)
    return u"\n".join(out)


def marquee_speed_test(session_obj, urls, rounds=3, bar_len=28):
    """
    依次尝试 urls，第一个不通自动换下一个；
    终端内渲染进度条 + 实时 Mbps，返回 (best_mbps, url, ms, size)
    """
    best_mbps, best_url, best_ms, best_size = 0.0, "", 0, 0

    for url in urls:
        if not url:
            continue
        target_ok = False
        for i in range(rounds):
            t0 = time.time()
            try:
                r = session_obj.get(url, timeout=(4, 8), verify=True,
                                    allow_redirects=True)
                dt = time.time() - t0
                size = len(r.content or b"")
                if dt <= 0 or size <= 0 or r.status_code >= 400:
                    raise ValueError("bad response")

                # 被重定向回认证页不算测速成功
                final_url = (r.url or "").lower()
                body_head = (r.text or "")[:1500].lower()
                if ("webauth.do" in final_url or "ebauth.do" in final_url
                        or "webauth.do" in body_head or "ebauth.do" in body_head):
                    raise ValueError("portal page")

                mbps = size * 8.0 / dt / 1024.0 / 1024.0
                target_ok = True
                if mbps > best_mbps:
                    best_mbps, best_url = mbps, url
                    best_ms, best_size = int(dt * 1000), size

                pct = int((i + 1) * 100 / rounds)
                filled = int(bar_len * pct / 100.0)
                sys.stdout.write("\r  [%s%s] %3d%%  %7.2f Mbps  %s%s"
                                 % ("#" * filled, "-" * (bar_len - filled),
                                    pct, mbps, url, " " * 6))
                sys.stdout.flush()
            except Exception:
                sys.stdout.write("\r  [%s] 目标不可达，切换备用地址...%s"
                                 % ("-" * bar_len, " " * 12))
                sys.stdout.flush()
                break

        if target_ok and best_mbps > 0:
            sys.stdout.write("\n")
            sys.stdout.flush()
            return best_mbps, best_url, best_ms, best_size

    sys.stdout.write("\n")
    sys.stdout.flush()
    return best_mbps, best_url, best_ms, best_size


# ---------------- 运行统计 / 退出落盘 ----------------
STATS = {
    "start_ts": time.time(),
    "rounds": 0,
    "login_try": 0,
    "login_ok": 0,
    "speed_records": [],
    "online_rounds": 0,
    "reuse": 0,
    "local": {},
    "last_diag": {},
}

_STATS_SAVED = {"done": False}


def save_report():
    """退出时把本次会话统计追加写入 session_report.txt"""
    if _STATS_SAVED["done"]:
        return
    _STATS_SAVED["done"] = True
    try:
        dur = time.time() - STATS["start_ts"]
        hours = int(dur // 3600)
        mins = int((dur % 3600) // 60)
        secs = int(dur % 60)
        local = STATS.get("local", {}) or {}

        lines = []
        lines.append("=" * 58)
        lines.append(u"ANONYMOUS · 匿名者  Portal 会话报告")
        lines.append(u"结束时间: %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
        lines.append(u"运行时长: %d小时%d分%d秒" % (hours, mins, secs))
        lines.append(u"本机名称: %s" % local.get("host", "-"))
        lines.append(u"系统版本: %s" % local.get("os", "-"))
        lines.append(u"内网 IP : %s" % local.get("ip", "-"))
        lines.append(u"MAC 地址: %s" % local.get("mac", "-"))
        lines.append(u"检测轮次: %d（其中在线 %d 轮）"
                     % (STATS["rounds"], STATS.get("online_rounds", 0)))
        lines.append(u"登录尝试: %d 次，成功 %d 次"
                     % (STATS["login_try"], STATS["login_ok"]))
        if STATS["login_try"] == 0:
            if STATS.get("reuse"):
                lines.append(u"说明: 启动时网络已经是通的，本次会话一次登录都没发起，")
                lines.append(u"      所以上面是 0 次。这不是出错，是没轮到它出手。")
            else:
                lines.append(u"说明: 本次会话还没跑满一轮检测，没有产生登录记录。")
        recs = STATS.get("speed_records") or []
        if recs:
            lines.append(u"测速记录:")
            for t, v, u in recs[-20:]:
                lines.append(u"  %s  %.2f Mbps  %s" % (t, v, u))
        else:
            lines.append(u"测速记录: 无")
        lines.append("=" * 58)
        lines.append("")

        with open(REPORT_FILE, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except Exception:
        pass


atexit.register(save_report)


# ============================================================
# 4. 配置文件
# ============================================================
CONFIG_TEMPLATE = u"""# ==================================================
# 石斧 Portal 自动认证 配置文件
# 账号密码留空即可：由程序写入经 ANV4 加密的 accounts.dat。
# 不要在这里手填明文密码；旧的明文行会在迁移成功后自动清空。
# ==================================================

[account]
username =
password =

[setting]
# 认证网关地址。auto = 自动探测（推荐）
# 如果自动探测失败，改成你的 Portal 地址，例如 1.1.1.1
gateway = auto

# 在线检测间隔，单位秒。默认 900（15 分钟），不要过频敲门户
check_interval = 900

# ---- 以下为高级项，不懂就全部留空 ----
# 手动指定登录提交地址（例如 http://1.1.1.1/index.php）
# 留空 = 自动从页面表单中提取
login_url =

# 手动指定用户名/密码的字段名（例如 username / password）
# 留空 = 自动识别
user_field =
pass_field =

# 在线检测地址（认证通过后能正常打开的那个域名）
# auto = 按网络环境自动选探测源（推荐）
probe_url = auto

# 登录成功后等待几秒再跑测速（1 = 登录成功立刻测）
verify_delay = 1

# 每次检测后是否顺便展示测速：1 开 / 0 关
speed_test = 1

# 密码提交方式
# auto = 先试 MD5，被拒后才回退明文（v9.24 起不再先透明文）
# 1 / md5 = 只提交 MD5（推荐）
# 0 / plain = 只提交明文（仅明确知道门户要求时）
password_md5 = auto

# HTTPS 证书校验：1 = 严格校验（默认推荐）；0 = 兼容自签证书旧网关（有中间人风险）
tls_verify = 1

# 是否允许把密码放进 URL 查询串（表单 method=get）：默认拒绝，防代理/网关日志泄漏
allow_query_password = 0

# 是否允许向与认证页不同主机名的地址提交账号密码：默认拒绝，防恶意表单外传
allow_cross_host_login = 0

# 调试模式：1 = 把抓到的页面、JS 存到 debug 目录，方便对照
debug = 0

# ---- v9.25/9.26：Wi-Fi Guard（随程序启动即自动参与；设 0 可回到旧行为） ----
# 1=每轮先由 wifi_guard 做 Portal 探测 + Wi-Fi 连接/锁定，认证仍回调本引擎 do_login/legacy_login
wifi_guard_enabled = 1
# 配置文件路径；相对路径以引擎目录为基准。首次使用请把 wifi_guard.example.json 复制为 wifi_guard.json
wifi_guard_config = wifi_guard.json
# Wi-Fi Guard 在线巡检间隔（秒），建议 15~30；与原 check_interval 取较小值
wifi_guard_interval_seconds = 20
"""


def load_config():
    """返回 dict；首次运行会生成模板并返回 None"""
    if not os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                f.write(CONFIG_TEMPLATE)
        except Exception as e:
            log("ERROR", u"配置文件写入失败: %s" % e)
            return None
        return None

    cfg = {}
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                line = raw.strip()
                if not line or line[0] in "#;[":
                    continue
                if "=" not in line:
                    continue
                k, v = line.split("=", 1)
                cfg[k.strip().lower()] = v.strip()
    except Exception as e:
        log("ERROR", u"配置文件读取失败: %s" % e)
        return {}
    return cfg


# ============================================================
# 5. Portal 客户端
# ============================================================
class PortalClient(object):

    # 用户名 / 密码字段的候选关键字（小写匹配）
    PASS_HINTS = ("pass", "pwd", "secret")
    USER_HINTS = ("username", "user", "account", "login", "ddd", "usr", "name", "num")
    USER_BLACK = ("ip", "mac", "agent", "domain", "vlan", "port", "type", "time")

    # 未认证时用来触发 302 的探测地址（按顺序尝试）
    PROBES = (
        "http://www.msftconnecttest.com/redirect",
        "http://connect.rom.miui.com/generate_204",
        "http://www.apple.com/library/test/success.html",
        "http://www.gstatic.com/generate_204",
    )

    def __init__(self, cfg, username=None, password=None):
        self.cfg = cfg or {}
        self.username = (username if username is not None
                         else self.cfg.get("username", "")).strip()
        self.password = (password if password is not None
                         else self.cfg.get("password", "")).strip()
        self.interval = clamp_interval(self.cfg.get("check_interval")
                                       or DEFAULT_INTERVAL)
        # settings.json 热重载：面板/设置.cmd 改完，后台这一轮就能读到，不用重启
        self.settings = None
        self._settings_sig = None
        self._interval_ver = 0
        self.debug = self.cfg.get("debug", "0").strip().lower() in ("1", "true", "yes", "on")
        self.manual_login_url = self.cfg.get("login_url", "").strip()
        self.manual_user_field = self.cfg.get("user_field", "").strip()
        self.manual_pass_field = self.cfg.get("pass_field", "").strip()
        self.password_md5 = (self.cfg.get("password_md5", "auto") or "auto").strip().lower()
        # v9.24 安全选项：默认启用 HTTPS 证书校验；旧的自签证书网关可在
        # config.ini 明确写 tls_verify = 0 兼容（默认更安全，风险自担）。
        self.verify_tls = self._flag("tls_verify", True)
        # 默认不再允许把口令放进 URL，也不再向认证页以外的域名提交凭据。
        # 如确有旧门户需要，必须由用户显式在 config.ini 打开对应开关。
        self.allow_query_password = self._flag("allow_query_password", False)
        self.allow_cross_host_login = self._flag("allow_cross_host_login", False)
        # 【v6.8 重要】探测目标不能写死成自己的域名。
        # 用户实测：www.1120.tech 在校园网里直接 CONNECTION_TIMED_OUT（学校封了），
        # 换流量就正常。写死在这里的后果是 —— 探测永远失败 →
        # 误判"未认证" → 每 15 分钟重登一次，怎么登都没用。
        # 现在 auto = 交给自动池（政府门户 + 国内大站），手填才用手填的。
        _pu = (self.cfg.get("probe_url", "") or "").strip()
        self.probe_url = u"" if _pu.lower() in ("", "auto", u"自动") else _pu
        # 属地缓存：第一次查到就记住，探测选政府门户时用
        self._probe_region = None
        # 备用探测/测速目标：主目标挂了自动切换
        # 备用探测目标不再固定 bing 一个。固定单点一旦被墙/限速/宕机，
        # 就会被误判成"网关没放通"，然后疯狂重登。
        self.backup_probes = [t["url"] for t in pick_targets(4)]
        self.verify_delay = self._to_int(self.cfg.get("verify_delay"), 1)
        self.speed_on = (self.cfg.get("speed_test", "1") or "1").strip().lower() \
            in ("1", "true", "yes", "on")
        # 登录后是否显示出口 IP / 归属地 / 运营商 / NAT 类型 / DNS 延迟
        self.net_info_on = (self.cfg.get("net_info", "1") or "1").strip().lower() \
            in ("1", "true", "yes", "on")
        # v9.25：可选 Wi-Fi Guard（默认关闭，保持旧行为）。只补 Wi-Fi 连接与调度层，
        # 真正认证仍通过 login_callback 调用下面的 do_login()/legacy_login()。
        self.wifi_guard_enabled = str(self.cfg.get("wifi_guard_enabled", "0") or "0").strip().lower() \
            in ("1", "true", "yes", "on")
        self.wifi_guard_config = (self.cfg.get("wifi_guard_config", "wifi_guard.json")
                                  or "wifi_guard.json").strip()
        self.wifi_guard_interval = self._to_int(self.cfg.get("wifi_guard_interval_seconds"), 20)
        self.last_login_message = ""

        gw = self.cfg.get("gateway", "auto").strip()
        if gw.lower() in ("", "auto"):
            self.gateway = ""
        else:
            self.gateway = gw if gw.lower().startswith("http") else ("http://" + gw)

        # 单例 Session：Cookie 连贯；trust_env=False 屏蔽系统代理
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.max_redirects = 5
        self.session.headers.update({
            "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                           "AppleWebKit/537.36 (KHTML, like Gecko) "
                           "Chrome/120.0.0.0 Safari/537.36"),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
        })
        # (连接超时, 读取超时) —— 全链路强超时，永不挂死
        self.timeout = (4, 8)
        # 在线探测单独用更短的超时：单轮检测最多 5 秒必须出结果
        self.probe_timeout = (3, 5)
        self._last_page_url = ""
        # 首次登录成功回调（用于登录后询问是否开机自启）
        self.on_first_login_ok = None
        self._first_login_fired = False
        # 后台面板状态上报 + 手动重连请求
        self.status_sink = None
        self._relogin_flag = False
        # v9.33：早期 DNS/网络未就绪、在线粘性、倒计时取消状态机
        self.last_probe_not_ready = False
        self._delay_ver = 0
        self._wg_sticky_until = 0.0
        self._wg_sticky_miss = 0
        # 启动时若发现上次遗留的 quit.flag，当残留清掉。
        # 不清的话，上一轮没清干净的标记会让这次一启动就自杀。
        _ack_quit()
        self._quit = False
        # 账号热重载：面板改完账号密码，不用退出程序，下一轮登录就用新的
        self.accounts_store = None
        self._cred_sig = None
        try:
            self._cred_sig = self._cred_stamp()
        except Exception:
            self._cred_sig = None

    # ---------------- 工具 ----------------
    def _flag(self, key, default):
        u"""宽松读取配置里的布尔开关；缺省时返回安全默认值。"""
        raw = self.cfg.get(key, None)
        if raw is None or str(raw).strip() == "":
            return default
        val = str(raw).strip().lower()
        if val in ("1", "true", "yes", "on", "strict", "enable", "enabled"):
            return True
        if val in ("0", "false", "no", "off", "insecure", "disable", "disabled"):
            return False
        return default

    def _password_attempts(self):
        u"""返回登录时依次尝试的 (标签, 密码值) 列表。

        v9.24：auto 改为先 MD5 再回退明文，避免第一包就把明文密码交出去。
        只提交 MD5 请写 password_md5 = 1 / md5。
        """
        mode = (self.password_md5 or "auto").strip().lower()
        if mode in ("1", "true", "yes", "on", "md5", "md5_only", "hashed"):
            return [(u"MD5", self._md5(self.password))]
        if mode in ("0", "false", "no", "off", "plain", "plaintext"):
            return [(u"明文", self.password)]
        return [(u"MD5", self._md5(self.password)),
                (u"明文", self.password)]

    @staticmethod
    def _same_host(target_url, page_url):
        u"""凭据目标是否与认证页同主机（同域名的相对/绝对 action 均可）。"""
        try:
            t = urlparse(target_url)
            p = urlparse(page_url)
            if t.scheme.lower() not in ("http", "https"):
                return False
            th = (t.hostname or "").strip().lower().rstrip(".")
            ph = (p.hostname or "").strip().lower().rstrip(".")
            return bool(th and ph and th == ph)
        except Exception:
            return False

    @staticmethod
    def _to_int(val, default):
        try:
            n = int(str(val).strip())
            return n if n > 0 else default
        except Exception:
            return default

    @staticmethod
    def _md5(text):
        """中兴 / 石斧系 Portal 常见的密码处理：32 位小写 MD5"""
        try:
            return hashlib.md5(text.encode("utf-8")).hexdigest()
        except Exception:
            return text

    @staticmethod
    def scan_endpoints(text):
        """从 HTML / JS 里嗅探 .do 接口，便于定位真实登录提交地址"""
        found = []
        try:
            for m in re.finditer(r"[\"']([^\"']{1,120}?\.do(?:\?[^\"']*)?)[\"']", text or "", re.I):
                ep = m.group(1).strip()
                if ep and ep not in found:
                    found.append(ep)
        except Exception:
            pass
        return found[:12]

    def guess_fields_from_js(self, html, page_url):
        """
        页面没有 form 时，从 pcauth.js 等业务脚本里推断真实字段名。
        中兴系常见 userName / passWord（大小写敏感），猜错就登不上。
        """
        try:
            srcs = re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", html or "", re.I)
        except Exception:
            return "", ""

        keyword = ("pcauth", "page_init", "auth", "login", "connect")
        picked = [s for s in srcs if any(k in s.lower() for k in keyword)][:6]
        if not picked:
            return "", ""

        text = ""
        for src in picked:
            try:
                rr = self.session.get(urljoin(page_url, src),
                                      timeout=(3, 6), verify=self.verify_tls)
                text += "\n" + (rr.text or "")
            except Exception:
                continue
        if not text:
            return "", ""

        keys = set()
        # JS 对象键：{userName: xxx}
        try:
            keys |= set(re.findall(r"[\"']?([A-Za-z_][A-Za-z0-9_]{1,30})[\"']?\s*:", text))
        except Exception:
            pass
        # input name="xxx"
        try:
            keys |= set(re.findall(r"name=[\"']([^\"']{1,40})[\"']", text, re.I))
        except Exception:
            pass
        # $("#xxx")
        try:
            keys |= set(re.findall(r"\$\(\s*[\"']#([\w\-]{1,40})[\"']\s*\)", text))
        except Exception:
            pass

        user = ""
        pwd = ""
        for k in sorted(keys):
            lk = k.lower()
            if not pwd and ("pass" in lk or "pwd" in lk):
                pwd = k
            elif not user and ("user" in lk or "account" in lk or "loginname" in lk):
                if any(x in lk for x in ("ip", "mac", "agent", "domain", "vlan", "port")):
                    continue
                user = k
        return user, pwd

    def _dump_js(self, html, page_url):
        """debug 模式下把认证相关 JS 保存到本地，方便分析提交接口与字段"""
        if not self.debug:
            return
        try:
            srcs = re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", html or "", re.I)
        except Exception:
            return

        keyword = ("pcauth", "page_init", "connect.succ", "login", "auth", "md5")
        picked = [s for s in srcs if any(k in s.lower() for k in keyword)][:6]
        if not picked:
            return

        js_dir = os.path.join(DEBUG_DIR, "js")
        try:
            if not os.path.isdir(js_dir):
                os.makedirs(js_dir)
        except Exception:
            return

        for src in picked:
            try:
                u = urljoin(page_url, src)
                rr = self.session.get(u, timeout=self.timeout, verify=self.verify_tls)
                name = os.path.basename(urlparse(u).path) or "asset.js"
                fp = os.path.join(js_dir, name)
                with open(fp, "w", encoding="utf-8", errors="ignore") as f:
                    f.write(rr.text or "")
                log("DEBUG", u"已保存 JS: %s" % name)
            except Exception:
                continue

    def _save_debug(self, name, text):
        if not self.debug:
            return
        try:
            if not os.path.isdir(DEBUG_DIR):
                os.makedirs(DEBUG_DIR)
            fp = os.path.join(DEBUG_DIR, "%s_%s.txt" % (
                name, time.strftime("%Y%m%d_%H%M%S")))
            with open(fp, "w", encoding="utf-8", errors="ignore") as f:
                f.write(text or "")
        except Exception:
            pass

    # ---------------- 在线状态判定 ----------------
    def _probe_single(self, url):
        """探测单个目标，返回 (ok, 耗时ms, 字节数)"""
        t0 = time.time()
        try:
            r = self.session.get(url, timeout=self.probe_timeout,
                                 allow_redirects=False, verify=self.verify_tls)
            ms = int((time.time() - t0) * 1000)
            size = len(r.content or b"")

            # 被 302 到认证页 → 未认证
            if r.status_code in (301, 302, 303, 307, 308):
                return False, ms, size

            if r.status_code not in (200, 204):
                return False, ms, size

            # 200 但内容是登录页（网关劫持型）→ 仍未认证
            head = (r.text or "")[:3000].lower()
            if "webauth.do" in head or "ebauth.do" in head:
                return False, ms, size
            if "wlanacip" in head and "wlanuserip" in head:
                return False, ms, size

            return True, ms, size
        except Exception as _e:
            _low = (u"%s" % _e).lower()
            if any(k in _low for k in ("getaddrinfo", "name resolution", "failed to resolve",
                                       "nameresolutionerror", "temporary failure in name resolution")):
                self.last_probe_not_ready = True
            return False, int((time.time() - t0) * 1000), 0

    def probe_once(self):
        """
        单次在线探测：(ok, 耗时ms, 字节数)
        主目标不通时自动切备用目标，避免目标站自身挂掉导致误判为未认证
        """
        targets = []
        # 手填的就听手填的（config.ini 里 probe_url 写了具体地址）
        if self.probe_url:
            targets.append(self.probe_url)

        # 第二层：政府门户。学校封陌生域名基本都不封政府网，
        # 而且按属地选本省的门户，延迟最低、最不容易被误判。
        try:
            site = pick_gov_site(self._probe_region or u"")
            gurl = "https://%s/" % site["host"]
            if gurl not in targets:
                targets.append(gurl)
        except Exception:
            pass

        # 第三层：国内大站。百度腾讯阿里，校园网一般不会拦。
        for p in PROBE_POOL:
            if p["url"] not in targets:
                targets.append(p["url"])

        # 最后一层才是随机测速池（含境外站），只当兜底
        _ovs = None
        if self._probe_region:
            _ovs = not is_domestic(self._probe_region)
        for t in pick_targets(2, overseas=_ovs):
            if t["url"] not in targets:
                targets.append(t["url"])
        for alt in self.backup_probes:
            if alt and alt not in targets:
                targets.append(alt)

        last_ms, last_size = 0, 0
        self.last_probe_not_ready = False
        _dns_fail = 0
        for url in targets:
            ok, ms, size = self._probe_single(url)
            last_ms, last_size = ms, size
            if ok:
                return True, ms, size
            if self.last_probe_not_ready:
                _dns_fail += 1
                if _dns_fail >= 2:
                    # DNS 尚未生效时所有域名都会同样失败；连续两个解析失败就快速返回，
                    # 不再把整池域名每个都等一遍超时。
                    break
        return False, last_ms, last_size

    def check_online(self):
        return self.probe_once()[0]

    # ========================================================
    # v6.10 模块 2：先判环境，再决定要不要发认证包
    # ========================================================
    def portal_delay(self):
        """弹窗后等几秒（每次现读设置，改完下一次检测就生效）"""
        n = PORTAL_DELAY_DEFAULT
        try:
            if self.settings is not None:
                n = self.settings.get("portal_delay_seconds")
        except Exception:
            n = PORTAL_DELAY_DEFAULT
        return clamp_portal_delay(n)

    def _current_account(self):
        """
        v6.10 模块 3：登录只用"当前选中的那一个"，绝不并发。

        优先级：多账号模式下的 current_account_id
                > accounts.dat 里的 active
                > 启动时传进来的（单账号老行为）
        """
        store = self.accounts_store
        if store is None:
            return self.username, self.password
        multi = False
        try:
            if self.settings is not None:
                multi = bool(self.settings.get("multi_account_mode"))
        except Exception:
            multi = False
        if multi:
            cid = ""
            try:
                cid = (self.settings.get("current_account_id") or "").strip()
            except Exception:
                cid = ""
            if cid:
                u, p = store.get(cid)
                if u:
                    return u, p or ""
                log("WARN", u"当前账号 %s 不在账号库里，退回第一个可用账号"
                    % mask_text(cid))
        u, p = store.active_pair()
        if u:
            return u, p or ""
        return self.username, self.password

    def _account_candidates(self):
        u"""v9.26：按多账号策略返回本轮尝试顺序 [(user, pass), ...]。

        * manual：只返回当前账号，保持旧行为；
        * ordered：按 settings.account_order 中已勾选且存在的账号依次尝试
          （例如 [B, A]：先 B，失败再 A）；
        * random：在已勾选账号中随机洗牌，同一轮每个账号最多尝试一次。
        候选只来自 accounts.dat 加密库，不读取也不返回明文给日志/UI。
        """
        store = self.accounts_store
        if store is None:
            return [(self.username, self.password)] if self.username else []
        multi = False
        mode = "manual"
        enabled, order = [], []
        try:
            if self.settings is not None:
                multi = bool(self.settings.get("multi_account_mode"))
                mode = (self.settings.get("account_selection_mode") or "manual").strip().lower()
                enabled = self.settings.get("enabled_accounts") or []
                order = self.settings.get("account_order") or []
        except Exception:
            pass
        if not multi:
            u, p = self._current_account()
            return [(u, p)] if u else []
        try:
            all_users = [it["user"] for it in store.user_list() if it.get("user")]
        except Exception:
            all_users = []
        if not all_users:
            u, p = self._current_account()
            return [(u, p)] if u else []
        if not isinstance(enabled, (list, tuple)) or not enabled:
            enabled = list(all_users)
        enabled_set = {u for u in enabled if u in all_users}
        if not enabled_set:
            enabled_set = set(all_users)
        if mode == "random":
            pool = list(enabled_set)
            random.shuffle(pool)
        elif mode == "ordered":
            ordered = [u for u in (order or []) if u in enabled_set]
            ordered += [u for u in all_users if u in enabled_set and u not in ordered]
            pool = ordered
        else:
            u, _p = self._current_account()
            pool = [u] if u in all_users else []
            if not pool:
                pool = [all_users[0]]
        out = []
        for u in pool:
            got_u, got_p = store.get(u)
            if got_u and got_p:
                out.append((got_u, got_p))
        return out

    def _gateway_ip(self):
        if getattr(self, "_gw_cache", None) is None:
            self._gw_cache = guess_gateway_ip()
        return self._gw_cache

    def detect_captive_popup(self):
        """
        v6.10 模块 1：主动判断"打开网页会不会弹认证页"。

        就是系统做 Captive Portal 检测的那一套：要一个 204 / 一小段固定文本，
        拿回来的却是 302 或登录页 HTML —— 说明被网关劫持了。
        返回 (是否弹窗, 认证页地址, 证据)。

        注意：这里刻意"只读不登"。检测到弹窗也不代表要马上登录 ——
        网关刚把人踢下来时立刻回登，很容易撞上风控；等几秒反而一次就过。
        """
        t0 = time.time()
        for url, want in CAPTIVE_PROBES:
            # 总时限 6 秒：断网时每个目标都要等到超时，5 个目标挨个等
            # 就是 30 秒 —— 用户会以为程序卡死了。到点先用已有结论往下走。
            if time.time() - t0 > 6.0:
                log("DEBUG", u"弹窗检测超过 6 秒，按当前证据继续")
                break
            try:
                r = self.session.get(url, timeout=(2, 3),
                                     allow_redirects=False, verify=self.verify_tls)
            except Exception:
                continue
            code = r.status_code
            if code in (301, 302, 303, 307, 308):
                loc = r.headers.get("Location", "") or ""
                target = urljoin(url, loc) if loc else ""
                if not target or _benign_redirect(target):
                    # 跳到微软/苹果自己的成功页，属于正常公网行为
                    continue
                return True, target, u"%s 被劫持 → %d → %s" % (url, code, target[:90])
            if code == 200:
                body = (r.text or "")[:4000]
                hit = _portal_signs(body)
                if hit:
                    return True, (r.url or url), u"%s 返回登录页（命中 %s）" % (url, hit)
                continue
            # 204 或者被墙掉的其他状态：这个目标问不出结论，换下一个
        return False, "", ""

    def classify_env(self, known_ms=None):
        """
        v6.10 模块 2：这块网到底是不是"要认证的校园网"？

        返回 {"kind": online/portal/hotspot/plain, "why": 一句人话,
              "portal_url": ..., "ms": ...}

        判断顺序是刻意排的：
          1. 先看通不通（204 探测通过 = 已经能上网，根本不认证）
          2. 再看有没有劫持（有 = 校园网认证环境）
          3. 最后才看是不是热点私网段
        为什么热点放最后：学校寝室网也有用 192.168.43.x 的，
        先判热点会把正常校园网误杀成"移动热点，跳过认证"。
        """
        if known_ms is None:
            # 独立调用（自检 / 外部查）时自己探一次
            ok, ms, size = self.probe_once()
            if ok:
                return {"kind": "online", "ms": ms,
                        "why": u"204 探测通过（%dms），已经是正常上网状态" % ms,
                        "portal_url": ""}
        else:
            # 主循环刚刚探过并且离线，别在 1 秒内再探一遍同样的东西
            ms = int(known_ms or 0)

        found, url, ev = self.detect_captive_popup()
        if found:
            return {"kind": "portal", "ms": ms,
                    "why": u"页面被重定向到认证页：%s" % ev,
                    "portal_url": url, "evidence": ev}

        ip = ""
        try:
            ip = get_local_ip()
        except Exception:
            ip = ""
        gw = self._gateway_ip()
        if (ip and _is_hotspot_ip(ip)) or (gw and _is_hotspot_ip(gw)):
            return {"kind": "hotspot", "ms": ms, "portal_url": "",
                    "why": u"本机 %s / 网关 %s 属于手机热点网段，且没有任何认证页特征"
                           % (ip or "-", gw or "-")}
        return {"kind": "plain", "ms": ms, "portal_url": "",
                "why": u"探测全不通、也没抓到认证页（本机 %s / 网关 %s）—— "
                       u"普通网络或干脆没网" % (ip or "-", gw or "-")}

    def _note_skip(self, kind, why):
        """同一种情况只说一次。换网了才重新提示，免得日志被灌满。"""
        if getattr(self, "_skip_kind", None) == kind:
            return
        self._skip_kind = kind
        if kind == "not_ready":
            log("WARN", u"网络尚未就绪（DNS 解析失败/刚关联），不计登录失败、不进退避；2~3 秒后轻量重试")
            log("INFO", u"当前已关联 Wi-Fi 时不主动断开重连；等 IPv4/网关/DNS 生效后自动继续")
        elif kind == "hotspot":
            log("WARN", u"当前为普通网络/手机热点（上游可能已认证），跳过自动认证（%s）" % why)
            log("INFO", u"这种网不需要本机认证。换回需要认证的校园网后会自动恢复；"
                        u"整个过程不占认证重试线程，也不会反复登录")
        else:
            log("WARN", u"未确认目标认证环境，暂不发送认证包（%s）" % why)
            log("INFO", u"可能为普通网络或上游已完成认证；不发起认证请求，网络/Portal 恢复后自动继续")

    # ========================================================
    # v6.10 模块 1：倒计时（状态栏跑马灯）+ 延迟自动登录
    # ========================================================
    def _countdown_marquee(self, total):
        """
        倒计时。返回 False 表示被叫停（quit），True 表示可以继续登录。

        几件事同时满足：
          * 状态栏每秒更新一次跑马灯 —— 不刷日志、不卡界面；
          * 每 5 秒落一行日志，事后能查到"等了多久"；
          * 等的时候能被"手动重连"和"停止引擎"打断，不用等满 25 秒。
        """
        total = max(0, int(total))
        if total <= 0:
            self._status(u"[检测到弹窗] 无感模式，立即登录")
            return True

        t0 = time.time()
        try:
            # 先把初始值同步进缓存；之后 _delay_ver 变化才代表用户真的改了延迟。
            self.reload_settings_if_changed()
        except Exception:
            pass
        _ver0 = getattr(self, "_delay_ver", 0)
        step = 0
        last_mark = None
        while True:
            try:
                self.reload_settings_if_changed()
            except Exception:
                pass
            if self._quit or _quit_requested():
                self._status(u"[检测到弹窗] 已停止等待")
                return False
            if self._relogin_flag:
                self._relogin_flag = False
                self._status(u"[检测到弹窗] 手动重连，取消等待")
                log("INFO", u"[倒计时] 收到手动重连，立即登录")
                return True
            if getattr(self, "_delay_ver", 0) != _ver0:
                # 设置变更后旧倒计时立刻退出；无感直接登录，其它值按新延迟重新计时。
                _new_total = self.portal_delay()
                log("INFO", u"[倒计时] 弹窗延迟已变更，旧倒计时取消；新值 %s"
                    % (u"无感立即" if _new_total <= 0 else (u"%d 秒" % _new_total)))
                if _new_total <= 0:
                    self._status(u"[检测到弹窗] 无感模式，立即登录")
                    return True
                return self._countdown_marquee(_new_total)

            left = total - int(time.time() - t0)
            if left < 0:
                left = 0
            self._marquee_status(u"[检测到弹窗] %ds 后自动登录 %s"
                                 % (left, marquee_bar(step)))

            if left % 5 == 0 and left != last_mark:
                last_mark = left
                log("INFO", u"[倒计时] 还有 %ds 自动登录" % left)

            if left <= 0:
                break
            time.sleep(0.5)
            step += 1
        return True

    def _popup_login(self, portal_url, evidence, account=None, do_wait=True):
        """模块 1 全流程：报等待 → 跑马灯倒计时 → 取当前账号 → 登录 → 报结果"""
        delay = self.portal_delay()
        log("INFO", u"检测到用户弹窗，将在 %d 秒后进行登录" % delay)
        if evidence:
            log("INFO", u"弹窗证据: %s" % evidence)

        if do_wait:
            if not self._countdown_marquee(delay):
                self._marquee_stop()
                return False

        # 等这几秒里用户很可能去切了账号 / 改了密码，这里重新取一次
        try:
            self.reload_settings_if_changed()
            self.reload_credential_if_changed()
        except Exception:
            pass

        u, p = account if account is not None else self._current_account()
        if u:
            self.username, self.password = u, p
        log("INFO", u"弹窗已识别，获取当前账号 %s" % mask_text(self.username))
        self._status(u"弹窗已识别，正在登录...")

        ok = False
        try:
            ok = self.do_login()
        except Exception as e:
            dump_crash(e)
            ok = False
        if not ok:
            log("INFO", u"主通道未成功，启用多路径备用通道")
            try:
                ok = self.legacy_login(self.gateway or portal_url or "http://1.1.1.1")
            except Exception as e:
                log("WARN", u"备用通道异常: %s" % e)
                ok = False
        self._marquee_stop()
        if ok:
            log("INFO", u"弹窗尝试登录成功")
            self._status(u"弹窗登录成功")
        return ok

    def speed_test(self, rounds=2):
        """粗略测速：连续拉取目标页面，取最好的一次，返回 Mbps"""
        best = 0.0
        best_ms = 0
        for _ in range(max(1, rounds)):
            t0 = time.time()
            try:
                r = self.session.get(self.probe_url, timeout=(4, 10), verify=self.verify_tls)
                dt = time.time() - t0
                size = len(r.content or b"")
                if dt > 0 and size > 0:
                    mbps = (size * 8.0) / dt / 1024.0 / 1024.0
                    if mbps > best:
                        best = mbps
                        best_ms = int(dt * 1000)
            except Exception:
                continue
        return best, best_ms

    # ---------------- 旧版多路径方案（融合为备用通道） ----------------
    @staticmethod
    def extract_hidden_params(html):
        """从登录页提取隐藏表单参数，含石斧 / 中兴常见字段兜底"""
        params = {}
        try:
            pattern = (r'<input[^>]+type=["\']hidden["\'][^>]+'
                       r'name=["\']([^"\']+)["\'][^>]+value=["\']([^"\']*)["\']')
            for name, value in re.findall(pattern, html or "", re.I):
                params[name] = value
        except Exception:
            pass

        for field in ("ac_id", "challenge", "nas_ip", "user_mac",
                      "user_ip", "nas_port", "vlan",
                      "wlanacip", "wlanacname", "wlanuserip"):
            if field not in params:
                try:
                    m = re.search(rf'{field}\s*[:=]\s*["\']([^"\']+)["\']',
                                  html or "", re.I)
                    if m:
                        params[field] = m.group(1)
                except Exception:
                    pass
        return params

    def legacy_login(self, base_url):
        """多路径兜底：/login、/auth、/portal/login … 逐个试"""
        base = (base_url or self.gateway or "http://1.1.1.1").rstrip("/")
        try:
            page = self.session.get(base, timeout=self.timeout, verify=self.verify_tls)
            hidden = self.extract_hidden_params(page.text or "")
        except Exception as e:
            log("WARN", u"备用通道: 打不开网关 %s (%s)" % (base, e))
            return False

        log("INFO", u"备用通道: 隐藏参数 %d 个: %s"
            % (len(hidden), ",".join(sorted(hidden.keys())) or "无"))

        data = {"username": self.username, "password": self.password}
        data.update(hidden)

        for path in ("/login", "/auth", "/portal/login",
                     "/index.php/login", "/webauth/login"):
            url = base + path
            try:
                log("INFO", u"备用通道尝试: %s" % url)
                r = self.session.post(url, data=data, timeout=self.timeout,
                                      allow_redirects=False, verify=self.verify_tls)
                body = r.text or ""
                up_url = ((r.url or "") + " " +
                          (r.headers.get("Location", "") or "")).upper()
                if r.status_code in (301, 302, 303, 307, 308):
                    loc = r.headers.get("Location", "") or ""
                    if loc and "LOGINSUCC" not in up_url:
                        try:
                            abs_loc = urljoin(url, loc)
                            # 只 GET 结果页，不重放含明文密码的 POST 体。
                            r2 = self.session.get(abs_loc, timeout=self.timeout,
                                                  allow_redirects=True,
                                                  verify=self.verify_tls)
                            body = r2.text or ""
                            up_url += " " + (r2.url or "").upper()
                        except Exception:
                            pass
                if "LOGINSUCC" in up_url or "LOGINSUCC" in body.upper():
                    log("INFO", u"备用通道命中 LOGINSUCC: %s" % path)
                    return True
                if any(k in body for k in (u"成功", u"上线", u"已认证",
                                           u"logout", u"下线")):
                    if self.check_online():
                        log("INFO", u"备用通道登录成功: %s" % path)
                        return True
                m = re.search(u"(错误|失败|原因|msg)[\"':\\s]+([^<>\\n]{1,60})", body)
                if m:
                    log("WARN", u"备用通道 %s 失败: %s"
                        % (path, m.group(2).strip()[:50]))
            except Exception as e:
                log("DEBUG", u"备用通道 %s 异常: %s" % (path, e))
                continue
        return False

    # ---------------- 定位登录页 ----------------
    def find_portal_url(self):
        """
        定位认证页地址，优先级：
          1. config.ini 里手动填的 gateway
          2. probe_url 被 302 劫持的目标（本网络域名，最准）
          3. 常见连通性探测地址的 302 Location
          4. http://1.1.1.1/（中兴回跳目标）
        """
        if self.gateway:
            return self.gateway

        candidates = []
        if self.probe_url:
            candidates.append(self.probe_url)
        candidates.extend(self.PROBES)
        candidates.append("http://1.1.1.1/")

        for probe in candidates:
            try:
                r = self.session.get(probe, timeout=self.timeout,
                                     allow_redirects=False, verify=self.verify_tls)
                if r.status_code in (301, 302, 303, 307, 308):
                    loc = r.headers.get("Location", "")
                    if not loc:
                        continue
                    target = urljoin(probe, loc)
                    # 只接受非公网正常跳转：跳去微软/苹果官网说明没被劫持
                    low = target.lower()
                    if any(d in low for d in ("microsoft.com", "apple.com",
                                              "msn.cn", "bing.com", "miui.com",
                                              "gstatic.com", "google.com")):
                        log("DEBUG", u"%s 是正常公网跳转，跳过: %s" % (probe, target))
                        continue
                    log("INFO", u"捕获到认证跳转: %s" % target)
                    return target
            except Exception:
                continue
        return ""

    # ---------------- 抓取登录页 ----------------
    def open_portal_page(self, portal_url):
        try:
            r = self.session.get(portal_url, timeout=self.timeout,
                                 allow_redirects=True, verify=self.verify_tls)
        except Exception as e:
            log("WARN", u"打开认证页失败: %s" % e)
            return None, ""

        # 编码纠正：石斧系前端常见 UTF-8 / GBK 混用
        enc = (r.encoding or "").lower()
        if enc in ("", "iso-8859-1"):
            r.encoding = r.apparent_encoding or "utf-8"
        # 若出现典型 GBK 乱码，强制回退
        if u"锟" in (r.text or "") or u"\ufffd" in (r.text or ""):
            try:
                r.encoding = "gbk"
            except Exception:
                pass

        html = r.text or ""
        self._save_debug("portal_page", html)
        return r, html

    # ---------------- 表单解析 ----------------
    @staticmethod
    def parse_forms(html):
        """从 HTML 中解析所有 form，返回 [{action, method, inputs[], fields{}}]"""
        forms = []
        if not html:
            return forms

        for m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", html, re.I | re.S):
            attrs = m.group(1) or ""
            body = m.group(2) or ""

            action = ""
            am = re.search(r"action\s*=\s*[\"']([^\"']*)[\"']", attrs, re.I)
            if am:
                action = am.group(1).strip()

            method = "post"
            mm = re.search(r"method\s*=\s*[\"']([^\"']*)[\"']", attrs, re.I)
            if mm:
                method = mm.group(1).strip().lower()

            inputs = []
            fields = {}
            for im in re.finditer(r"<input\b([^>]*)>", body, re.I):
                a = im.group(1) or ""
                nm = re.search(r"name\s*=\s*[\"']([^\"']*)[\"']", a, re.I)
                if not nm:
                    continue
                name = nm.group(1)
                if not name:
                    continue
                vm = re.search(r"value\s*=\s*[\"']([^\"']*)[\"']", a, re.I)
                value = vm.group(1) if vm else ""
                tm = re.search(r"type\s*=\s*[\"']([^\"']*)[\"']", a, re.I)
                ftype = (tm.group(1) if tm else "text").strip().lower()
                inputs.append({"name": name, "value": value, "type": ftype})
                fields[name] = value

            if inputs:
                forms.append({
                    "action": action,
                    "method": method,
                    "inputs": inputs,
                    "fields": fields,
                })
        return forms

    @classmethod
    def pick_field(cls, inputs, kind):
        """在 input 列表里挑出用户名 / 密码字段名"""
        if kind == "pass":
            for i in inputs:
                n = (i["name"] or "").lower()
                if any(k in n for k in cls.PASS_HINTS):
                    return i["name"]
            return ""

        # kind == "user"
        # 第一轮：精确优先，先找 password 的兄弟字段不现实，按关键字打分
        best = ""
        best_score = -1
        for i in inputs:
            n = (i["name"] or "").lower()
            if not n:
                continue
            if any(b in n for b in cls.USER_BLACK):
                continue
            if i["type"] == "password":
                continue
            score = -1
            if "username" in n:
                score = 100
            elif "account" in n or "login" in n:
                score = 80
            elif "ddd" in n:
                score = 70
            elif "user" in n:
                score = 60
            elif "name" in n:
                score = 50
            elif "num" in n:
                score = 40
            if score > best_score:
                best_score = score
                best = i["name"]
        return best if best_score > 0 else ""

    # ---------------- 提交登录 ----------------
    def do_login(self):
        # v9.25：供 Wi-Fi Guard / 上层调度区分 STOP / ONLINE / RETRY 的最近一次结果。
        # 只存脱敏后的错误摘要，不存密码；成功时也写回，便于回调统一返回。
        self.last_login_message = ""
        # 面板刚改过账号密码的话，这里就换成新的，不用重启
        self.reload_credential_if_changed()
        portal_url = self.find_portal_url()
        if not portal_url:
            self.last_login_message = u"未能定位认证网关"
            log("ERROR", u"未能定位认证网关，请在 config.ini 的 gateway 里手动填写")
            return False

        resp, html = self.open_portal_page(portal_url)
        if resp is None:
            return False

        page_url = resp.url or portal_url
        self._last_page_url = page_url
        log("INFO", u"认证页址: %s" % page_url)
        # v9.27：把真实认证门户的 scheme://host 记给融合面板/自助查询做地址自动发现，
        # 不保存 queryString、账号、密码或 Cookie。
        try:
            from urllib.parse import urlsplit
            _pu = urlsplit(page_url)
            if _pu.scheme in ("http", "https") and _pu.hostname:
                _last = {"base": u"%s://%s" % (_pu.scheme, _pu.netloc),
                         "host": _pu.hostname, "at": time.strftime("%Y-%m-%d %H:%M:%S")}
                _lp = os.path.join(BASE_DIR, "portal_last.json")
                with open(_lp + ".tmp", "w", encoding="utf-8") as _f:
                    json.dump(_last, _f, ensure_ascii=False)
                os.replace(_lp + ".tmp", _lp)
        except Exception:
            pass

        forms = self.parse_forms(html)
        log("INFO", u"页面表单数量: %d" % len(forms))

        # 选表单：优先含 password 的那一个
        target_form = None
        for f in forms:
            if any(i["type"] == "password" for i in f["inputs"]):
                target_form = f
                break
        if target_form is None and forms:
            target_form = forms[0]

        # ---------- 收集 BRAS 透传参数 ----------
        # 中兴 ZAX-BRAS 的 Web-Auth 必须原样回传 wlanacip/wlanacname/
        # wlanuserip/mac/vlan 等，少一个就会被网关直接拒绝
        bras_params = {}
        try:
            for k, v in parse_qs(urlparse(page_url).query, keep_blank_values=True).items():
                if v:
                    bras_params[k] = v[0]
        except Exception:
            bras_params = {}

        if bras_params:
            log("INFO", u"捕获 BRAS 透传参数 %d 个: %s"
                % (len(bras_params), ",".join(sorted(bras_params.keys()))))
            self._save_debug("bras_params",
                             "&".join("%s=%s" % (k, v) for k, v in bras_params.items()))

            # MAC 一致性自检：BRAS 认的是报文源 MAC，参数只是记录
            bras_mac = bras_params.get("mac") or bras_params.get("user_mac") or ""
            if bras_mac:
                same, why = mac_matches(bras_mac)
                if same:
                    log("INFO", u"MAC 校验: %s（%s）" % (bras_mac.upper(), why))
                else:
                    log("WARN", u"MAC 校验: BRAS 记录 %s 与本机不一致 —— %s"
                        % (bras_mac.upper(), why))
                    log("WARN", u"网关按源 MAC 鉴权，本项不阻断；若反复登录失败请先核对网卡")

        # ---------- 组装提交数据 ----------
        post_data = {}
        submit_url = ""
        submit_method = "post"
        user_field = self.manual_user_field
        pass_field = self.manual_pass_field

        if target_form:
            post_data.update(bras_params)
            post_data.update(target_form["fields"])
            submit_method = target_form["method"] or "post"
            action = target_form["action"]
            submit_url = urljoin(page_url, action) if action else page_url
            if not user_field:
                user_field = self.pick_field(target_form["inputs"], "user")
            if not pass_field:
                pass_field = self.pick_field(target_form["inputs"], "pass")
        else:
            # 纯 JS 提交的 Portal（中兴 ebauth/webauth 常属此类）：
            # 直接回帖到带完整 BRAS 参数的页面地址
            post_data.update(bras_params)
            submit_url = page_url
            log("WARN", u"页面无 form，按纯 JS 提交处理（回帖到当前地址）")

            if not user_field or not pass_field:
                ju, jp = self.guess_fields_from_js(html, page_url)
                if ju and not user_field:
                    user_field = ju
                    log("INFO", u"从 JS 推断用户名字段: %s" % ju)
                if jp and not pass_field:
                    pass_field = jp
                    log("INFO", u"从 JS 推断密码字段: %s" % jp)

        # 接口嗅探（只记录，不盲试）
        endpoints = self.scan_endpoints(html)
        if endpoints:
            log("DEBUG", u"页面出现的接口: %s" % " | ".join(endpoints[:8]))
        self._dump_js(html, page_url)

        manual_abs = ""
        if self.manual_login_url:
            # 用户显式手填的登录地址视为受信任目标；其余从页面/JS 推断的
            # 地址必须与认证页同主机，除非打开 allow_cross_host_login。
            manual_abs = urljoin(page_url, self.manual_login_url)
            submit_url = manual_abs

        if not user_field:
            user_field = "username"
            log("WARN", u"未识别到用户名字段，回退使用 username")
        if not pass_field:
            pass_field = "password"
            log("WARN", u"未识别到密码字段，回退使用 password")

        # ---------- 候选提交地址（最多 2 个，且必须通过来源校验） ----------
        raw_candidates = [submit_url] if submit_url else []
        for ep in endpoints:
            low = ep.lower()
            if "login" in low or "auth" in low:
                cand = urljoin(page_url, ep)
                if cand not in raw_candidates:
                    raw_candidates.append(cand)
                break

        candidates = []
        for cand in raw_candidates:
            try:
                cand_abs = urljoin(page_url, cand)
                scheme = (urlparse(cand_abs).scheme or "").lower()
            except Exception:
                continue
            if scheme not in ("http", "https"):
                log("WARN", u"忽略非 HTTP(S) 的登录提交地址: %s" % cand_abs)
                continue
            is_manual = bool(manual_abs and cand_abs == manual_abs)
            if (not is_manual and not self.allow_cross_host_login
                    and not self._same_host(cand_abs, page_url)):
                log("WARN", u"拒绝向非同源地址提交账号密码: %s（认证页主机 %s；"
                    u"确需兼容可在 config.ini 设 allow_cross_host_login = 1）"
                    % (cand_abs, urlparse(page_url).hostname or "-"))
                continue
            if cand_abs not in candidates:
                candidates.append(cand_abs)
        if not candidates:
            self.last_login_message = u"没有通过安全校验的可提交地址"
            log("ERROR", u"没有通过安全校验的可提交地址")
            return False

        if submit_method == "get" and not self.allow_query_password:
            self.last_login_message = u"认证表单要求 GET 提交，已被安全策略拒绝"
            log("ERROR", u"认证表单要求用 GET 把密码放进 URL 查询串，已拒绝。"
                u"这会泄漏到代理/网关日志；如确认可信旧门户，"
                u"可在 config.ini 设 allow_query_password = 1")
            return False

        # ---------- 密码模式 ----------
        # v9.24：auto 改为 MD5 优先，明文只作为旧门户的兼容回退。
        attempts = self._password_attempts()

        fail_words = (u"密码错误", u"密码不正确", u"用户名不存在", u"账号不存在",
                      u"认证失败", u"登录失败", u"账号已在线", u"已达上限",
                      u"被锁定", u"余额不足", u"停机", u"用户名或密码")

        tried = 0
        max_try = 3
        last_body = ""

        for cand_url in candidates:
            for label, pwd in attempts:
                if tried >= max_try:
                    break
                tried += 1

                data = dict(post_data)
                data[user_field] = self.username
                data[pass_field] = pwd
                if tried == 1:
                    log("INFO", u"提交地址: %s (%s)" % (cand_url, submit_method.upper()))
                    log("INFO", u"字段映射: %s -> 账号 / %s -> 密码"
                        % (user_field, pass_field))
                    log("DEBUG", u"提交参数键: %s" % ",".join(sorted(data.keys())))
                log("INFO", u"第 %d 次提交，密码模式: %s" % (tried, label))

                try:
                    if submit_method == "get":
                        r = self.session.get(cand_url, params=data,
                                             timeout=self.timeout,
                                             allow_redirects=False,
                                             verify=self.verify_tls)
                    else:
                        # v9.24：提交凭据这一跳禁止自动跟随重定向，
                        # 防 307/308 把含密码的 POST 体原样转发到另一台主机。
                        r = self.session.post(cand_url, data=data,
                                              timeout=self.timeout,
                                              allow_redirects=False,
                                              verify=self.verify_tls)
                except Exception as e:
                    log("ERROR", u"提交异常: %s" % e)
                    continue

                # 提交后若返回 3xx：只读取 Location 判断成功标志，再用不带
                # 凭据的 GET 打开目标页查看结果，绝不自动重放 POST 凭据。
                resp_url_up = (r.url or "").upper()
                if r.status_code in (301, 302, 303, 307, 308):
                    loc = r.headers.get("Location", "") or ""
                    try:
                        abs_loc = urljoin(cand_url, loc) if loc else ""
                    except Exception:
                        abs_loc = ""
                    resp_url_up += " " + abs_loc.upper()
                    if "LOGINSUCC" not in resp_url_up and abs_loc:
                        try:
                            r = self.session.get(abs_loc, timeout=self.timeout,
                                                 allow_redirects=True,
                                                 verify=self.verify_tls)
                        except Exception:
                            pass

                if (r.encoding or "").lower() in ("", "iso-8859-1"):
                    r.encoding = r.apparent_encoding or "utf-8"
                body = r.text or ""
                last_body = body
                self._save_debug("login_response_%d" % tried, body)

                log("INFO", u"响应状态: %d  长度: %d" % (r.status_code, len(body)))

                # 中兴 webauth.do 的成功标志：act=LOGINSUCC
                # 出现在跳转后的 URL 或响应体里，优先级高于任何失败关键字
                resp_url_up = (resp_url_up + " " + ((r.url or "").upper()))
                resp_text_up = (body or "").upper()
                if "LOGINSUCC" in resp_url_up or "LOGINSUCC" in resp_text_up:
                    self.last_login_message = u"认证成功"
                    log("INFO", u"网关返回 LOGINSUCC，认证已通过（密码模式: %s）" % label)
                    return True

                hit = [w for w in fail_words if w in body]
                if hit:
                    self.last_login_message = u"、".join(hit)
                    log("WARN", u"网关拒绝: %s（当前密码模式 %s）"
                        % ("、".join(hit), label))
                    # 密码错且还没试 MD5，交给下一轮
                    continue

                time.sleep(1.0)
                if self.check_online():
                    self.last_login_message = u"认证成功"
                    log("INFO", u"认证成功（密码模式: %s），网络已放通" % label)
                    return True

                snippet = re.sub(r"\s+", " ", body)[:160]
                log("WARN", u"提交完成但网络仍未放通，响应片段: %s" % snippet)

        snippet = re.sub(r"\s+", " ", last_body)[:200]
        log("ERROR", u"%d 次提交均未成功，最后响应片段: %s" % (tried, snippet))

        m = re.search(u"(\u5931\u8d25|\u9519\u8bef|\u5f02\u5e38|error|fail|msg)[\"':\\s]+([^<>\"',\\n]{1,60})",
                      last_body, re.I)
        if m:
            self.last_login_message = m.group(2).strip()
            log("WARN", u"疑似失败原因: %s" % m.group(2).strip())
        elif snippet:
            self.last_login_message = snippet
        else:
            self.last_login_message = u"认证失败"
        log("INFO", u"排查建议: 打开 debug 目录看 login_response_*.txt 与 js\\ 下的脚本")
        return False

    # ---------------- v9.25：Wi-Fi Guard 适配（只调度，不替换认证核心） ----------------
    def _wifi_guard_module(self):
        project_root = os.path.abspath(os.path.join(BASE_DIR, "..", ".."))
        if project_root not in sys.path:
            sys.path.insert(0, project_root)
        import wifi_guard
        return wifi_guard

    def _wifi_guard_options(self, wg):
        path = self.wifi_guard_config or "wifi_guard.json"
        if not os.path.isabs(path):
            path = os.path.join(BASE_DIR, path)
        opts = wg.load_config(path)
        opts["account"] = self.username
        opts["password"] = self.password
        # 允许 config.ini 的 [setting] 覆盖/启用；JSON 负责列表、权重等复杂字段。
        opts["enabled"] = True
        return opts

    def _wifi_guard_login_cb(self, portal=None, portal_url=None, config=None,
                             stop_event=None, **kwargs):
        u"""Wi-Fi Guard 的 login_callback：复用现有石斧 do_login + legacy_login 发包。"""
        if str(self.cfg.get("no_auth", "0") or "0").strip() == "1":
            return {"ok": False, "engine": "shifu",
                    "message": u"只读模式已开启，不发送认证包", "code": "READONLY"}
        if not portal_url and isinstance(portal, dict):
            portal_url = portal.get("location") or ""
        portal_url = portal_url or self.gateway or ""
        # v9.27：每次认证前重新按策略取“成对的用户名+密码”。绝不复用旧用户名去配新密码，
        # 也不允许快速切换账号后仍拿上一个账号的密码去登录。
        try:
            if self.accounts_store is not None:
                cands = self._account_candidates()
                if cands:
                    cu, cp = cands[0]
                    if (cu, cp) != (self.username, self.password):
                        log("INFO", u"[Wi-Fi Guard] 使用当前账号对: %s" % mask_text(cu))
                    self.username, self.password = cu, cp
        except Exception as e:
            log("WARN", u"[Wi-Fi Guard] 读取当前账号失败，沿用启动账号对: %s" % e)
        ok = False
        try:
            ok = bool(self.do_login())
        except Exception as e:
            self.last_login_message = u"认证异常：%s" % e
            log("ERROR", u"[Wi-Fi Guard] 现有石斧认证异常: %s" % e)
        if not ok and not (stop_event is not None and stop_event.is_set()):
            try:
                log("INFO", u"[Wi-Fi Guard] 主通道未成功，尝试现有备用通道")
                ok = bool(self.legacy_login(self.gateway or portal_url or "http://1.1.1.1"))
                if ok:
                    self.last_login_message = u"认证成功"
            except Exception as e:
                log("WARN", u"[Wi-Fi Guard] 备用通道异常: %s" % e)
        msg = self.last_login_message or (u"认证成功" if ok else u"认证失败")
        return {"ok": bool(ok), "engine": "shifu", "message": msg,
                "code": "OK" if ok else "FAIL"}

    def _wifi_guard_round(self):
        wg = self._wifi_guard_module()
        opts = self._wifi_guard_options(wg)
        parent = self

        _delay_ver = getattr(self, "_delay_ver", 0)
        _last_reload = [0.0]

        class _StopAdapter(object):
            def is_set(self):
                # v9.33：改弹窗延迟/手动重连时立即取消旧倒计时，避免旧线程继续倒数。
                _now = time.monotonic()
                if _now - _last_reload[0] >= 0.4:
                    _last_reload[0] = _now
                    try:
                        parent.reload_settings_if_changed()
                    except Exception:
                        pass
                return bool(parent._quit or _quit_requested()
                            or getattr(parent, "_delay_ver", 0) != _delay_ver
                            or parent._relogin_flag)

        return wg.run_once(opts,
                           log_func=lambda m: log("INFO", u"%s" % m),
                           login_callback=self._wifi_guard_login_cb,
                           stop_event=_StopAdapter())

    def _sleep_with_beat(self, seconds):
        """
        分段睡眠并输出心跳。

        每 5 秒看一眼两个东西：
          1) settings.json —— 间隔被改小就立刻按新值等，不用先睡完旧的 15 分钟；
          2) quit.flag    —— 融合层点了"停止引擎"，自己收尾退出。
        以前是 30 秒一段，最坏要 30 秒才响应停止，用户以为点不动。
        """
        left = int(seconds)
        ver = self._interval_ver
        while left > 0:
            step = min(5, left)
            time.sleep(step)
            left -= step

            if _quit_requested():
                log("WARN", u"收到 quit.flag，优雅退出守护")
                self._quit = True
                return

            self.reload_settings_if_changed()
            # v9.27：账号库/选择策略/当前账号变化时，不等完 15 分钟睡眠，立即唤醒重新检测。
            try:
                stamp = self._cred_stamp()
                if stamp != self._cred_sig:
                    self.reload_credential_if_changed()
                    self._relogin_flag = True
                    log("INFO", u"账号或选择策略已变更，结束等待并立即重新检测（新账号下一轮生效）")
                    return
            except Exception:
                pass
            if self._interval_ver != ver:
                ver = self._interval_ver
                left = min(left, self.interval)

            if left > 0:
                # v9.33：倒计时只刷新状态栏/跑马灯，不再每 5 秒往日志区灌“守护中…”；
                # 长睡眠每满 5 分钟才落一行日志，短间隔（15s/20s）保持安静。
                self._marquee_status(u"守护中 · %s 后再次检测" % fmt_interval(left))
                try:
                    _elapsed = int(seconds) - left
                except Exception:
                    _elapsed = 0
                if _elapsed > 0 and _elapsed % 300 == 0:
                    log("INFO", u"守护中... %s后再次检测" % fmt_interval(left))

    # ---------------- 状态上报 / 手动重连 ----------------
    def _status(self, txt):
        try:
            if callable(self.status_sink):
                self.status_sink(txt)
        except Exception:
            pass

    def _marquee_status(self, txt):
        """
        倒计时那一行怎么显示，分两种情况：

          * 托盘/完整面板模式：有 status_sink，直接改状态栏文字；
          * --headless（融合面板拉起）：没有状态栏，发一条带前缀的行，
            面板收到就改它底部那条跑马灯 —— 同样只占一行。
        两种情况都不往日志里刷 25 行。
        """
        if callable(self.status_sink):
            self._status(txt)
            return
        try:
            sys.stdout.write(u"%s%s\n" % (MARQ_PREFIX, txt))
            sys.stdout.flush()
        except Exception:
            pass

    def _marquee_stop(self):
        """倒计时结束，把面板底部那条跑马灯收掉"""
        if callable(self.status_sink):
            return
        try:
            sys.stdout.write(MARQ_PREFIX + u"\n")
            sys.stdout.flush()
        except Exception:
            pass

    def _cred_stamp(self):
        """
        凭据指纹：accounts.dat 改没改 + 当前选的是谁。

        v6.10 加了后半截：多账号模式下"切了个账号"并不会动 accounts.dat
        的 mtime（只是把 active 换了个值，而且我们还能从设置里选），
        只盯文件时间的话，切完账号下一轮还是拿旧账号去登 —— 这正是
        "改完要重启才生效"的老毛病。
        """
        try:
            st = os.stat(ACCOUNTS_FILE)
            base = (int(st.st_mtime), st.st_size)
        except Exception:
            base = None
        cid, multi, sel_mode, enabled, order = "", False, "manual", (), ()
        try:
            if self.settings is not None:
                cid = (self.settings.get("current_account_id") or "")
                multi = bool(self.settings.get("multi_account_mode"))
                sel_mode = self.settings.get("account_selection_mode") or "manual"
                enabled = tuple(self.settings.get("enabled_accounts") or [])
                order = tuple(self.settings.get("account_order") or [])
        except Exception:
            pass
        return (base, cid, multi, sel_mode, enabled, order)

    def reload_credential_if_changed(self):
        """
        账号密码热重载。

        面板里点了「改账号/密码」→ 写进 accounts.dat →
        下一轮 do_login 前发现文件变了 → 换成新的账号密码再登。
        以前只有重启才生效，输错密码想改一下得整个退出重开，
        这是用户抱怨「没法快速重新输密码」的一半原因。
        """
        try:
            now = self._cred_stamp()
            if now is None or now == self._cred_sig:
                return False
            self._cred_sig = now
            store = self.accounts_store
            if store is None:
                return False
            u, p = self._current_account()
            if not u:
                return False
            if (u, p) == (self.username, self.password):
                return False
            self.username, self.password = u, p
            log("INFO", u"账号已更新，本次使用: %s" % mask_text(u))
            return True
        except Exception as e:
            log("WARN", u"账号热重载失败: %s" % e)
            return False

    def request_relogin(self):
        """面板/托盘上的「立即重新登录」"""
        self._relogin_flag = True
        log("INFO", u"收到手动重连请求")

    # ---------------- 设置热重载 ----------------
    def attach_settings(self, settings):
        """
        把 Settings 对象挂到客户端上。
        之后面板、托盘、设置.cmd（哪怕是另一个进程）改了 settings.json，
        主循环在下一轮就能读到，不用退出重开。
        """
        self.settings = settings
        self._settings_sig = self._settings_signature()
        # v9.33：先对齐延迟缓存，避免倒计时第一轮把初始填充误当成“设置变更”。
        try:
            self._delay_cache = self.portal_delay()
        except Exception:
            self._delay_cache = None

    def _settings_signature(self):
        """
        settings.json 的 (mtime_ns, size)。

        路径必须取 self.settings.path，不能写死 SETTINGS_FILE ——
        写死的话，只要设置对象指向的不是默认路径（换工作目录、
        自检用临时文件），签名就永远对不上，热更新等于失效。
        """
        path = SETTINGS_FILE
        try:
            if self.settings is not None:
                path = self.settings.path
        except Exception:
            pass
        try:
            st = os.stat(path)
            return (st.st_mtime_ns, st.st_size)
        except Exception:
            return None

    def reload_settings_if_changed(self):
        """返回 True 表示这次读到了新设置"""
        if self.settings is None:
            return False
        sig = self._settings_signature()
        if sig is None or sig == self._settings_sig:
            return False
        self._settings_sig = sig
        ok_load = False
        try:
            ok_load = self.settings.load()
        except Exception:
            ok_load = False
        if not ok_load:
            # 可能撞上写入中间态，把签名清掉，下一轮再试一次
            self._settings_sig = None
            return False

        changed = False
        n = self.settings.get("check_interval") or 0
        if n:
            n = clamp_interval(n)
            if n != self.interval:
                self.interval = n
                self._interval_ver += 1
                changed = True
                log("INFO", u"设置已更新：以后每 %s 检测一次" % fmt_interval(n))
        sp = self.settings.get("speed_test")
        if sp != -1:
            on = bool(sp)
            if on != self.speed_on:
                self.speed_on = on
                changed = True
                log("INFO", u"设置已更新：登录后%s测速"
                    % (u"会" if on else u"不再"))

        ni = self.settings.get("net_info")
        if ni is not None:
            on = bool(ni)
            if on != self.net_info_on:
                self.net_info_on = on
                changed = True
                log("INFO", u"设置已更新：登录后%s显示网络信息"
                    % (u"会" if on else u"不再"))

        # v6.10：弹窗延迟 —— 改完下一次检测就用新值，不用重开程序
        try:
            d = clamp_portal_delay(self.settings.get("portal_delay_seconds"))
        except Exception:
            d = PORTAL_DELAY_DEFAULT
        if d != getattr(self, "_delay_cache", None):
            self._delay_cache = d
            self._delay_ver = getattr(self, "_delay_ver", 0) + 1
            changed = True
            log("INFO", u"设置已更新：弹窗后%s自动登录"
                % (u"无感立即" if d == 0 else u"等 %d 秒" % d))

        # v6.10：多账号模式 —— 打开后按"当前选中账号"登，关掉回到单账号
        multi = bool(self.settings.get("multi_account_mode"))
        if multi != getattr(self, "_multi_cache", None):
            self._multi_cache = multi
            changed = True
            log("INFO", u"设置已更新：%s"
                % (u"多账号模式（登录时用当前选中的那个账号）" if multi
                   else u"单账号模式"))
        return changed

    # ---------------- 主循环 ----------------
    def run(self):
        # 启动时先按"当前选中账号"对齐一次。多账号模式下 active 和
        # current_account_id 万一不一致（比如只在设置里改过），以选中的为准；
        # 不对齐的话第一批日志写着 A、实际拿 B 去登，出了事根本对不上账。
        try:
            if self.accounts_store is not None:
                u, p = self._current_account()
                if u and (u, p) != (self.username, self.password):
                    log("INFO", u"按当前选中账号登录: %s" % mask_text(u))
                    self.username, self.password = u, p
        except Exception as e:
            log("DEBUG", u"启动对齐账号失败（不影响后续）: %s" % e)

        log("INFO", "=" * 52)
        log("INFO", u"%s  Portal Auto-Auth v%s" % (emo(u"🕶 ", ""), VERSION))
        log("INFO", u"账号: %s | 检测间隔: %s"
            % (mask_text(self.username), fmt_interval(self.interval)))
        _d = self.portal_delay()
        log("INFO", u"弹窗后延迟: %s | 账号模式: %s"
            % (u"无感立即" if _d == 0 else u"%d 秒" % _d,
               u"多账号（用当前选中的）" if (self.settings is not None
                                            and self.settings.get("multi_account_mode"))
               else u"单账号"))
        log("INFO", u"环境判定: 先确认是不是认证网络，热点/普通网络不发起认证")
        log("INFO", u"检测目标: %s" % (self.probe_url or u"自动（属地政府门户 + 国内大站）"))
        log("INFO", u"备用目标: %s" % ", ".join(self.backup_probes))
        log("INFO", u"可用测速源 %d 个: %s"
            % (len(SPEED_TARGETS), u", ".join(t["name"] for t in SPEED_TARGETS)))
        log("INFO", u"DNS 测试目标 %d 个" % len(DNS_TARGETS))
        log("INFO", u"登录后等待: %ds 再测速 | 测速展示: %s"
            % (self.verify_delay, u"开" if self.speed_on else u"关"))
        log("INFO", "=" * 52)

        fail_count = 0
        wg_fail_count = 0
        round_no = 0

        while not self._quit:
            try:
                round_no += 1
                STATS["rounds"] = round_no
                self.reload_settings_if_changed()

                # ---------- v9.25：可选 Wi-Fi Guard（默认关闭） ----------
                # 只负责“Wi-Fi 断开/漂移时的连接与调度”；真正认证仍由回调调用
                # 上面的 do_login()/legacy_login()，不改现有认证协议与账号存储。
                if getattr(self, "wifi_guard_enabled", False):
                    # v9.33 在线粘性：确认在线后 5~10 分钟内不再每轮跑全套 Guard/扫描/重复日志，
                    # 只做单次轻量 204 探测；连续 2 次失败才解除粘性重新进入完整检查。
                    if self._relogin_flag:
                        # 手动重连/账号切换：清掉粘性，走下面的完整在线检测→Portal 判定流程。
                        self._wg_sticky_until = 0.0
                        self._wg_sticky_miss = 0
                    try:
                        if (not self._relogin_flag
                                and time.monotonic() < getattr(self, "_wg_sticky_until", 0.0)):
                            _wg = self._wifi_guard_module()
                            _opts = self._wifi_guard_options(_wg)
                            _p = _wg.detect_portal(_opts.get("probe_url"), timeout=4.0)
                            if _p.get("status") == "ONLINE":
                                self._wg_sticky_miss = 0
                                self._status(u"在线 · 网络正常")
                                self._sleep_with_beat(max(5, min(self.interval, self.wifi_guard_interval)))
                                continue
                            self._wg_sticky_miss = getattr(self, "_wg_sticky_miss", 0) + 1
                            if self._wg_sticky_miss < 2:
                                self._status(u"在线 · 轻量探测抖动，稍后复测")
                                self._sleep_with_beat(3)
                                continue
                            self._wg_sticky_until = 0.0
                            self._wg_sticky_miss = 0
                            log("WARN", u"[Wi-Fi Guard] 连续 2 次轻量在线探测失败，解除在线粘性，重新检查网络/Portal")
                    except Exception as _e:
                        log("DEBUG", u"在线粘性轻量探测异常，回到完整检查: %s" % _e)
                    if self._relogin_flag:
                        # 手动重连/账号切换已经挂起：不再跑 Guard（否则会被立即取消并打出“已取消”），
                        # 直接进入下面的重新在线检测 → Portal 判断。
                        rep = None
                    else:
                        try:
                            rep = self._wifi_guard_round()
                        except Exception as e:
                            log("WARN", u"[Wi-Fi Guard] 本轮适配异常，回退原有流程: %s" % e)
                            rep = None
                    if rep is not None:
                        if rep.verified_online:
                            fail_count = 0
                            wg_fail_count = 0
                            STATS["online_rounds"] += 1
                            _ttl = 600.0
                            try:
                                _ttl = max(60.0, min(900.0, float(self.cfg.get("online_sticky_seconds", 600) or 600)))
                            except Exception:
                                pass
                            self._wg_sticky_until = time.monotonic() + _ttl
                            self._wg_sticky_miss = 0
                            self._status(u"在线 · Wi-Fi Guard 已确认")
                            log("INFO", u"[Wi-Fi Guard] 在线确认：%s" % (rep.message or u"204 通过"))
                            self._sleep_with_beat(max(5, min(self.interval, self.wifi_guard_interval)))
                            continue
                        msg = rep.message or u"未知原因"
                        self._wg_sticky_until = 0.0
                        self._wg_sticky_miss = 0
                        if u"网络未就绪" in msg:
                            # 关联后 IP/DNS 尚未生效：不计失败、不进退避、不重连。
                            self._status(u"等待网络就绪（IP/DNS）…")
                            self._sleep_with_beat(max(2, min(3, self.wifi_guard_interval)))
                            continue
                        # v9.27：Wi-Fi Guard 只是“连接助手”，不是认证前置门禁。
                        # 找不到目标 SSID / 未绑定白名单 / 普通热点 都不得阻断后面的
                        # 在线检测 → Portal 确认 → 当前账号登录。这里只记录原因后继续向下走。
                        log("WARN", u"[Wi-Fi Guard] 未完成自动 Wi-Fi 连接（不阻断登录，继续 Portal 检测）：%s"
                            % (u"%s" % msg)[:180])
                        self._status(u"继续检测认证环境…")

                manual_recheck = False
                if self._relogin_flag:
                    self._relogin_flag = False
                    manual_recheck = True
                    self._status(u"手动登录：重新检测中...")
                    log("WARN", u"手动触发登录：重新执行 在线检测 → Portal 判断 → 当前账号认证（不复用旧失败状态）")
                # 无论是自动巡检还是手动点击，都先重新做在线检测；已联网绝不重复发认证包。
                ok, ms, size = self.probe_once()

                if (not ok) and getattr(self, "last_probe_not_ready", False):
                    # v9.33：DNS 未生效/刚关联的 gaierror 属于“未就绪”，不是账号或认证失败。
                    # 不进 classify_env/do_login，不增加 fail_count，不触发 10/20/.../5 分钟退避。
                    self._note_skip("not_ready", u"探测域名解析失败")
                    self._status(u"网络尚未就绪（IP/DNS），2 秒后轻量重试…")
                    self._sleep_with_beat(2)
                    continue

                if ok:
                    fail_count = 0
                    STATS["online_rounds"] += 1
                    # 第 1 轮就通过，说明启动时网已经通了，这次会话根本没登录过。
                    # 不单独记这一笔，报告里的"登录尝试 0 次"就会被当成 bug。
                    if round_no == 1:
                        STATS["reuse"] = 1
                        log("INFO", u"启动时已是认证状态，本次会话无需登录，直接进入保活")
                    self._status(u"在线 · 网络正常")
                    if manual_recheck:
                        log("INFO", u"手动登录检测：当前已联网，跳过自动认证（不会重复发送认证包）")
                    log("INFO", u"[第%d轮] %s 在线 | 响应 %dms | %.1f KB"
                        % (round_no, emo(u"✔", "[OK]"), ms, size / 1024.0))
                    self._sleep_with_beat(self.interval)
                    continue

                # ---------- v6.10 模块2：先判环境，再决定要不要认证 ----------
                env = self.classify_env(known_ms=ms)
                kind = env.get("kind") or "plain"

                if kind == "online":
                    # 探测那一下抖了、判定又说通：按在线处理，绝不白登一次
                    fail_count = 0
                    STATS["online_rounds"] += 1
                    self._status(u"在线 · 网络正常")
                    log("INFO", u"[第%d轮] 判定为在线（%s），本轮不认证"
                        % (round_no, env.get("why")))
                    self._sleep_with_beat(self.interval)
                    continue

                if kind in ("hotspot", "plain"):
                    # 移动热点 / 普通网络：一个认证包都不发，也不占重试线程
                    self._note_skip(kind, env.get("why"))
                    if kind == "hotspot":
                        self._status(u"普通网络 / 手机热点（上游可能已认证），已跳过自动认证")
                    else:
                        self._status(u"未确认认证环境，暂不发送认证包")
                    gap = self.interval if kind == "hotspot" else max(120, min(self.interval, 600))
                    if getattr(self, "wifi_guard_enabled", False):
                        gap = max(5, min(gap, self.wifi_guard_interval))
                    self._sleep_with_beat(gap)
                    continue

                # ---------- v6.10 模块1：确认是认证环境 → 弹窗检测 + 延迟登录 ----------
                self._skip_kind = None
                self._status(u"掉线了，检测到认证环境...")
                log("WARN", u"[第%d轮] 未认证（响应 %dms），环境判定: %s"
                    % (round_no, ms, env.get("why")))

                STATS["login_try"] += 1
                # v9.26：多账号按策略尝试。ordered=B→A 顺序回退；random=勾选池随机洗牌；
                # manual/单账号仍是单候选，与旧版完全一致。每个候选只在同一次掉线事件里试一次。
                try:
                    candidates = self._account_candidates()
                except Exception as e:
                    log("WARN", u"读取多账号候选失败，回退当前账号: %s" % e)
                    candidates = []
                if not candidates:
                    candidates = [(self.username, self.password)]
                logged = False
                for ci, (cand_u, cand_p) in enumerate(candidates):
                    if self._quit:
                        break
                    if ci > 0:
                        log("WARN", u"上一个账号未成功，按多账号策略回退尝试: %s"
                            % mask_text(cand_u))
                    logged = self._popup_login(
                        env.get("portal_url") or "",
                        env.get("evidence") or env.get("why") or "",
                        account=(cand_u, cand_p), do_wait=(ci == 0))
                    if logged:
                        break
                # 尝试结束恢复到策略首选（下一轮重新按策略生成，不把随机结果固化）
                if candidates:
                    self.username, self.password = candidates[0]

                if logged:
                    STATS["login_ok"] += 1
                    fail_count = 0
                    log("INFO", u"认证通过，%d 秒后进行连通性测速..."
                        % self.verify_delay)
                    self._status(u"登录成功，正在测速...")
                    self._sleep_with_beat(self.verify_delay)

                    # 先认清"我是谁"：出口 IP、归属地、运营商、NAT 类型、DNS 延迟
                    # 测速交给下面那段带进度条的，这里不重复跑
                    if self.net_info_on:
                        self._status(u"正在识别网络环境...")
                        try:
                            diag = network_report(self.session, want_speed=False,
                                                 budget=15.0)
                            STATS["last_diag"] = diag
                            # 记下属地，之后探测就直接 ping 本省的政府门户
                            try:
                                self._probe_region = (diag.get("ip") or {}).get("region")
                            except Exception:
                                pass
                            print_network_report(diag)
                            log("INFO", u"网络环境: IP=%s | 属地=%s | 运营商=%s | %s"
                                % (diag["ip"].get("ip") or u"-",
                                   diag["ip"].get("region") or u"-",
                                   diag["ip"].get("isp") or u"-",
                                   diag["nat"].get("type") or u"-"))
                        except Exception as e:
                            log("WARN", u"网络信息读取失败（不影响认证）: %s" % e)

                    if self.speed_on:
                        # 测速目标排序：先政府门户（校园网里最可能通），
                        # 再用户手填的目标，最后才是测速池里的各家 CDN。
                        targets = []
                        try:
                            gs = pick_gov_site(self._probe_region or u"")
                            targets.append("https://%s/" % gs["host"])
                            if gs["host"] != GOV_FALLBACK["host"]:
                                targets.append("https://%s/" % GOV_FALLBACK["host"])
                        except Exception:
                            pass
                        if self.probe_url:
                            targets.append(self.probe_url)
                        targets += list(self.backup_probes)
                        mbps, hit_url, sms, ssize = marquee_speed_test(
                            self.session, targets, rounds=3)
                        if mbps > 0:
                            log("INFO", u"测速: %.2f Mbps（%dms / %.1f KB / %s）"
                                % (mbps, sms, ssize / 1024.0, hit_url))
                            STATS["speed_records"].append(
                                (time.strftime("%H:%M:%S"), mbps, hit_url))
                            self._status(u"在线 · %.1f Mbps" % mbps)
                        else:
                            log("WARN", u"所有测速目标均不可达，请检查是否真的放通")
                            self._status(u"已登录，但测速没通，可能被限速")
                    else:
                        vok, vms, vsize = self.probe_once()
                        if vok:
                            log("INFO", u"验证通过 | 响应 %dms" % vms)
                        else:
                            log("WARN", u"验证未通过（%dms）" % vms)
                            self._sleep_with_beat(5)
                            continue

                    # 首次登录成功：给用户一次设置开机自启的机会（只问一次）
                    if not self._first_login_fired and callable(self.on_first_login_ok):
                        self._first_login_fired = True
                        try:
                            self.on_first_login_ok()
                        except Exception as e:
                            log("DEBUG", u"首登回调异常: %s" % e)

                    self._sleep_with_beat(self.interval)
                else:
                    fail_count += 1
                    # 指数退避：10 / 20 / 40 / 60 ...
                    wait = min(10 * (2 ** (fail_count - 1)), 60)
                    if fail_count >= 5:
                        log("ERROR", u"连续失败 %d 次，暂停 5 分钟（避免触发网关风控）"
                            % fail_count)
                        fail_count = 0
                        self._sleep_with_beat(300)
                    else:
                        log("WARN", u"登录未成功，%ds 后重试（第 %d 次）"
                            % (wait, fail_count))
                        self._status(u"登录失败，%d 秒后自动重试" % wait)
                        self._sleep_with_beat(wait)

            except KeyboardInterrupt:
                log("INFO", u"收到 Ctrl+C，正在保存会话报告...")
                save_report()
                log("INFO", u"会话报告已写入: %s" % os.path.basename(REPORT_FILE))
                return
            except Exception as e:
                dump_crash(e)
                self._sleep_with_beat(15)

        # 走出 while 只有一种原因：quit.flag 让 self._quit 变 True。
        # 正常收尾比被 taskkill 好得多 —— 会话报告能落盘，flag 能清掉。
        log("INFO", u"已按请求停止，正在保存会话报告...")
        try:
            save_report()
            log("INFO", u"会话报告已写入: %s" % os.path.basename(REPORT_FILE))
        except Exception:
            pass
        _ack_quit()
        return


# ============================================================
# 6. 入口：任何异常都不让窗口直接消失
# ============================================================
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


def show_banner(force=False):
    """
    骷髅 LOGO 只在第一次运行时完整展示一次（记录在 settings.json 的 banner_shown），
    之后走精简版，避免每次开窗刷屏。
    """
    # 后台进程的 stdout 已经扔进空设备了，打出来也没人看见，
    # 别把“首次”这次机会消耗掉，留给控制面板。
    if is_detached_child() and not force:
        return

    try:
        s = Settings()
        first = not s.get("banner_console_shown")
        if force:
            first = True
    except Exception:
        s, first = None, False

    print("")
    if first:
        for ln in SKULL:
            print(ln)
        print("")
        print(u"        PRESS  WIFI  BROM !")
        print("")
        print("=" * 58)
        print(u"   %s   %s" % (emo(u"\U0001F576", "[A]"), BRAND))
        print(u"   Portal Auto-Auth Client    v%s   (首次启动)" % VERSION)
        print(u"   %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
        print("=" * 58)
        print(u"   本窗口只显示这一次骷髅头，之后就安静运行了。")
        print("")
        try:
            if s is not None:
                s.set("banner_console_shown", True)
                s.save()
        except Exception:
            pass
    else:
        print("=" * 58)
        print(u"   %s   %s   v%s" % (emo(u"\U0001F576", "[A]"), BRAND, VERSION))
        print(u"   %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
        print("=" * 58)
        print("")


# ---------------- 单实例：防止自启 + 手动双击开出两个进程 ----------------
# 互斥体名字带版本号，这一条是故意的：
# v6.6 那一版退出会死锁，留下过一批卡死的进程，它们死死占着
# Global\ShifuAuthPortal_v6 这个锁。升级到 6.7 后换个锁名，
# 新进程不用跟那些旧僵尸抢，一启动就能起来。
# （真正的僵尸清理逻辑见 poke_running_instance / kill_stale_instances）
SINGLE_MUTEX = u"Global\\ShifuAuthPortal_v7"
WAKE_FILE = os.path.join(BASE_DIR, "wake.request")


def acquire_single_instance():
    """
    Windows 用命名互斥体；已经有一个在跑就返回 False。
    其他系统返回 True（不做限制）。
    """
    if os.name != "nt":
        return True
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.CreateMutexW(None, False, SINGLE_MUTEX)
        if k32.GetLastError() == 183:      # ERROR_ALREADY_EXISTS
            return False
        return True
    except Exception:
        return True


def poke_running_instance(wait=3.0):
    """
    叫醒正在跑的那个实例，并且**确认它真的醒着**。

    做法：写一个 wake.request，看对方会不会把它删掉。
    主循环里每 700ms 会 consume_wake()，收走就说明它活得很好。

    收不走 = 它已经僵住了（典型：托盘退出时跨线程碰 Tk 卡死）。
    这种僵尸最爱干的事就是死死占着单实例互斥体，
    让用户看到"图标在、任务管理器里没进程、双击又打不开"。

    返回 True 表示对方活着，False 表示僵尸。
    """
    request_wake()
    deadline = time.time() + max(0.5, wait)
    while time.time() < deadline:
        time.sleep(0.15)
        if not os.path.isfile(WAKE_FILE):
            return True
    return False


def kill_stale_instances(keep_pid=None):
    """
    把不属于自己的 ShifuAuth 进程全部结束掉。

    只在"互斥体被占、但对方不回应"时才会走到这里 —— 也就是确认僵尸之后。
    按 进程名 + 命令行含 ShifuAuth 双条件筛，不会误杀别的 Python 程序。
    返回被结束的 PID 列表。
    """
    if os.name != "nt":
        return []
    me = keep_pid if keep_pid is not None else os.getpid()
    try:
        import subprocess
        ps = (
            "Get-CimInstance Win32_Process | "
            "Where-Object { ($_.Name -eq 'pythonw.exe' -or $_.Name -eq 'python.exe' "
            "-or $_.Name -eq 'ShifuAuth.exe') -and $_.CommandLine -match 'ShifuAuth' "
            "-and $_.ProcessId -ne %d } | "
            "ForEach-Object { $_.ProcessId }" % int(me)
        )
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True, timeout=12,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        text = (out.stdout or b"").decode("utf-8", "ignore")
        pids = [int(x) for x in text.split() if x.strip().isdigit()]
        killed = []
        for pid in pids:
            try:
                subprocess.run(["taskkill", "/F", "/PID", str(pid)],
                               capture_output=True, timeout=8,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                killed.append(pid)
            except Exception:
                pass
        return killed
    except Exception as e:
        log("WARN", u"清理残留进程失败: %s" % e)
        return []


def request_wake():
    """第二个实例留下的握手文件，让已经在跑的那个把界面叫出来"""
    try:
        with open(WAKE_FILE, "w", encoding="utf-8") as f:
            f.write(str(int(time.time())))
        return True
    except Exception:
        return False


def consume_wake():
    try:
        if os.path.isfile(WAKE_FILE):
            os.remove(WAKE_FILE)
            return True
    except Exception:
        pass
    return False


# ---------------- 托盘图标（pystray + Pillow，缺了自动装） ----------------
def _skull_icon_image(size=64):
    """用 PIL 现画一个骷髅图标，不依赖外部 .ico 文件"""
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, size - 1, size - 1], radius=14, fill=(14, 14, 16, 255))
    d.ellipse([11, 7, size - 11, 36], fill=(238, 238, 238, 255))
    d.ellipse([17, 15, 27, 26], fill=(14, 14, 16, 255))
    d.ellipse([37, 15, 47, 26], fill=(14, 14, 16, 255))
    d.polygon([(32, 25), (28, 33), (36, 33)], fill=(14, 14, 16, 255))
    d.rectangle([21, 35, 43, 41], fill=(238, 238, 238, 255))
    for x in range(25, 43, 4):
        d.line([(x, 35), (x, 41)], fill=(14, 14, 16, 255))
    return img


def ensure_skull_ico():
    """生成 skull.ico（多尺寸），给窗口图标和打包 exe 用"""
    p = os.path.join(BASE_DIR, "skull.ico")
    try:
        if os.path.isfile(p) and os.path.getsize(p) > 0:
            return p
    except Exception:
        pass
    try:
        from PIL import Image
        _skull_icon_image(64).save(
            p, format="ICO",
            sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64)])
        return p
    except Exception as e:
        log("WARN", u"skull.ico 生成失败: %s" % e)
        return None


def bind_clipboard(widget, is_text=False):
    """
    给 tkinter 输入框补上 Ctrl+C / Ctrl+V / Ctrl+X / Ctrl+A，
    再挂一个右键菜单（Windows 上右键粘贴是肌肉记忆）。

    为什么必须手动绑：tk 在 Windows 上只注册了 <<Copy>> / <<Paste>> 这些
    虚拟事件，并没有把 Ctrl+C / Ctrl+V 的按键序列接上去，
    所以用户按下没反应——不是他键盘坏了，是 tk 没绑。
    """
    def _get_sel():
        try:
            return widget.selection_get()
        except Exception:
            return ""

    def on_copy(_=None):
        txt = _get_sel()
        if txt:
            try:
                widget.clipboard_clear()
                widget.clipboard_append(txt)
            except Exception:
                pass
        return "break"

    def on_cut(_=None):
        txt = _get_sel()
        if not txt:
            return "break"
        try:
            widget.clipboard_clear()
            widget.clipboard_append(txt)
            widget.delete("sel.first", "sel.last")
        except Exception:
            pass
        return "break"

    def on_paste(_=None):
        try:
            data = widget.clipboard_get()
        except Exception:
            return "break"
        try:
            if is_text:
                widget.insert("insert", data)
            else:
                try:
                    widget.delete("sel.first", "sel.last")
                except Exception:
                    pass
                widget.insert("insert", data)
        except Exception:
            pass
        return "break"

    def on_select_all(_=None):
        try:
            if is_text:
                widget.tag_add("sel", "1.0", "end-1c")
                widget.mark_set("insert", "1.0")
            else:
                widget.selection_range(0, "end")
                widget.icursor("end")
        except Exception:
            pass
        return "break"

    for seq, fn in (("<Control-c>", on_copy), ("<Control-C>", on_copy),
                    ("<Control-v>", on_paste), ("<Control-V>", on_paste),
                    ("<Control-x>", on_cut), ("<Control-X>", on_cut),
                    ("<Control-a>", on_select_all), ("<Control-A>", on_select_all)):
        try:
            widget.bind(seq, fn)
        except Exception:
            pass

    # 右键菜单
    try:
        menu = widget.tk.Menu(widget, tearoff=0)
        menu.add_command(label=u"复制", command=on_copy)
        menu.add_command(label=u"粘贴", command=on_paste)
        menu.add_command(label=u"剪切", command=on_cut)
        menu.add_separator()
        menu.add_command(label=u"全选", command=on_select_all)

        def popup(ev):
            try:
                menu.tk_popup(ev.x_root, ev.y_root)
            except Exception:
                pass
            return "break"

        widget.bind("<Button-3>", popup)
    except Exception:
        pass
    return widget


def _apply_skull_icon(win):
    """
    把窗口左上角那个羽毛换掉。

    tk.Tk() 不指定图标就用自己的 Tk 羽毛 logo，跟托盘上的骷髅完全不搭，
    用户一眼就看出"这不是我的程序"。这里用同一张画出来的骷髅。

    两个坑：
      1. PhotoImage 没人引用会被 GC 掉，图标会悄悄变回羽毛，
         所以必须挂到窗口对象上（_skull_icon_refs）。
      2. 16px 直接缩会糊成白点，那个尺寸单独画。
    """
    refs = []
    ok = False
    try:
        from PIL import Image, ImageTk
        resample = getattr(getattr(Image, "Resampling", Image), "LANCZOS", 1)
        big = _skull_icon_image(64)
        # 64 给任务栏/大图标，32 和 16 给标题栏。
        # 16 必须让 PIL 自己缩，手画过一版，反而像蘑菇。
        for sz in (64, 32, 16):
            img = big if sz == 64 else big.resize((sz, sz), resample)
            refs.append(ImageTk.PhotoImage(img))
        win.iconphoto(True, *refs)
        win._skull_icon_refs = refs
        ok = True
    except Exception as e:
        log("WARN", u"窗口图标没设上（不影响使用）: %s" % e)

    # Windows 上 iconbitmap 才是任务栏认的那个。
    # 两个坑：
    #   1) 只写 default=ico 是给"将来新建的 Toplevel"用的，当前这个窗口
    #      根本没变 —— 这就是标题栏还是羽毛的第一个原因；
    #   2) 包放在中文目录里，tk 走 ANSI 路径会静默失败 —— 第二个原因。
    # 正确做法：当前窗口和 default 都设，且 ico 用纯英文临时路径。
    if os.name == "nt":
        try:
            ico = ensure_skull_ico()
            if ico:
                try:
                    ico.encode("ascii")
                    target = ico
                except Exception:
                    import tempfile
                    target = os.path.join(tempfile.gettempdir(), "_anon_shifu_skull.ico")
                    with open(ico, "rb") as f:
                        data = f.read()
                    with open(target, "wb") as f:
                        f.write(data)
                if target:
                    win.iconbitmap(target)
                    win.iconbitmap(default=target)
                    ok = True
        except Exception as e:
            log("WARN", u"窗口图标(ico)没设上: %s" % e)
    return ok


def open_path(p):
    """用系统默认程序打开文件/目录"""
    try:
        if not os.path.exists(p):
            return False
        if os.name == "nt":
            os.startfile(p)
        elif sys.platform == "darwin":
            subprocess.Popen(["open", p])
        else:
            subprocess.Popen(["xdg-open", p])
        return True
    except Exception:
        return False


# ---------------- 图形化设置窗口（v6.4） ----------------
class SettingsWindow(object):
    """
    为什么不再用命令行的字符画菜单：
    中文是双宽字符，一格中文占两列，框线和"现在：xx"永远对不齐；
    更麻烦的是——按完数字后打印的那行结果，和菜单正文挤在同一屏同一颜色里，
    用户根本分不清哪句是"我刚改成功了"、哪句是菜单说明。
    所以改成窗口：每一项一张卡片，改完的结果单独显示在最底下那条状态栏，
    成功是绿色、失败是红色，三秒自己消失，绝不和菜单文字混在一起。
    """

    BG   = "#12121a"
    CARD = "#1b1b24"
    LINE = "#2b2b38"
    FG   = "#f2f2f6"
    SUB  = "#8d8d9e"
    DIM  = "#5a5b6b"
    OK   = "#34d399"
    BAD  = "#f0727b"
    ACC  = "#4f9dff"
    FONT = "Microsoft YaHei UI"

    def __init__(self, settings, accounts, cfg):
        import tkinter as tk
        self.tk = tk
        self.settings = settings
        self.accounts = accounts
        self.cfg = cfg
        self._tip_job = None

        self.root = tk.Tk()
        _apply_skull_icon(self.root)
        self.root.title(u"匿名者 · 设置")
        self.root.geometry("500x740")
        self.root.minsize(470, 520)
        self.root.configure(bg=self.BG)
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self._build()

    # ---- 基础件 ----
    def f(self, size, bold=False):
        return (self.FONT, size, "bold") if bold else (self.FONT, size)

    def tip(self, text, color=None):
        """底部状态条：这是唯一允许显示操作结果的地方"""
        try:
            self.tip_label.configure(text=text, fg=(color or self.OK))
        except Exception:
            return
        if self._tip_job:
            try:
                self.root.after_cancel(self._tip_job)
            except Exception:
                pass
        self._tip_job = self.root.after(3200, self._clear_tip)

    def _clear_tip(self):
        try:
            self.tip_label.configure(text=u"")
        except Exception:
            pass

    def _on_cards(self, _=None):
        try:
            self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        except Exception:
            pass

    def _on_canvas(self, ev):
        try:
            self.canvas.itemconfigure(self._win, width=ev.width)
        except Exception:
            pass

    def _on_wheel(self, ev):
        try:
            self.canvas.yview_scroll(int(-1 * (ev.delta / 120)), "units")
        except Exception:
            pass

    # ---- 布局 ----
    def _build(self):
        tk = self.tk
        head = tk.Frame(self.root, bg=self.BG)
        head.pack(fill="x", padx=24, pady=(18, 0))
        tk.Label(head, text=u"设置", bg=self.BG, fg=self.FG,
                 font=self.f(20, True)).pack(anchor="w")
        tk.Label(head, text=u"点一下马上生效，后台正在跑的程序会自己读到，不用重启",
                 bg=self.BG, fg=self.SUB, font=self.f(8)).pack(anchor="w", pady=(4, 0))

        wrap = tk.Frame(self.root, bg=self.BG)
        wrap.pack(fill="both", expand=True, padx=12, pady=(12, 0))
        self.canvas = tk.Canvas(wrap, bg=self.BG, highlightthickness=0, bd=0)
        bar = tk.Scrollbar(wrap, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.cards = tk.Frame(self.canvas, bg=self.BG)
        self._win = self.canvas.create_window((0, 0), window=self.cards, anchor="nw")
        self.cards.bind("<Configure>", self._on_cards)
        self.canvas.bind("<Configure>", self._on_canvas)
        self.canvas.bind_all("<MouseWheel>", self._on_wheel)

        self._build_cards()
        self._build_bottom()

    def _card(self, title, hint, control):
        tk = self.tk
        box = tk.Frame(self.cards, bg=self.CARD)
        box.pack(fill="x", pady=4)
        row = tk.Frame(box, bg=self.CARD)
        row.pack(fill="x", padx=16, pady=(13, 0))
        tk.Label(row, text=title, bg=self.CARD, fg=self.FG,
                 font=self.f(11)).pack(side="left")
        holder = tk.Frame(row, bg=self.CARD)
        holder.pack(side="right")
        control(holder)
        if hint:
            tk.Label(box, text=hint, bg=self.CARD, fg=self.SUB, font=self.f(8),
                     justify="left", anchor="w", wraplength=380).pack(
                fill="x", padx=16, pady=(5, 13))
        else:
            tk.Frame(box, bg=self.CARD, height=13).pack()
        return box

    def _switch(self, parent, on, on_change):
        tk = self.tk
        lab = tk.Label(parent, font=self.f(9, True), padx=15, pady=5,
                       cursor="hand2", bd=0)
        state = {"on": bool(on)}

        def paint():
            if state["on"]:
                lab.configure(text=u"已开启", bg=self.OK, fg="#04291a")
            else:
                lab.configure(text=u"已关闭", bg="#33333f", fg=self.SUB)

        def toggle(_=None):
            state["on"] = not state["on"]
            paint()
            on_change(state["on"])

        paint()
        lab.bind("<Button-1>", toggle)
        lab.pack()
        return lab

    def _choice(self, parent, options, current, on_pick):
        """
        分段按钮当"下拉"用。

        为什么不用 ttk.Combobox：Win7 上 ttk 主题经常把下拉框画成一片白，
        深色界面上直接看不见字；而且下拉要展开才知道有哪几档，
        五档的事一眼摆开更省事。
        """
        tk = self.tk
        wrap = tk.Frame(parent, bg=self.CARD)
        state = {"v": current}
        chips = {}

        def paint():
            for val, lab in chips.items():
                if val == state["v"]:
                    lab.configure(bg=self.ACC, fg="#04121f")
                else:
                    lab.configure(bg="#2a2a36", fg=self.SUB)

        def pick(val):
            state["v"] = val
            paint()
            on_pick(val)

        for val, text in options:
            lab = tk.Label(wrap, text=text, font=self.f(8, True), padx=9, pady=5,
                           cursor="hand2", bg="#2a2a36", fg=self.SUB)
            lab.pack(side="left", padx=(0, 4))
            lab.bind("<Button-1>", lambda e, v=val: pick(v))
            chips[val] = lab
        paint()
        wrap.pack()
        return wrap

    def _button(self, parent, text, cmd, accent=False):
        tk = self.tk
        b = tk.Label(parent, text=text, font=self.f(9, True), padx=15, pady=5,
                     cursor="hand2",
                     bg=(self.ACC if accent else "#2a2a36"),
                     fg=("#04121f" if accent else self.FG))
        b.pack()
        b.bind("<Button-1>", lambda e: cmd())
        return b

    def _minutes(self, parent, minutes, on_commit):
        tk = self.tk
        tk.Label(parent, text=u"每", bg=self.CARD, fg=self.SUB,
                 font=self.f(9)).pack(side="left", padx=(0, 6))
        var = tk.StringVar(value=str(int(minutes)))
        ent = tk.Entry(parent, textvariable=var, width=5, justify="center",
                       bg="#0b0b12", fg=self.FG, insertbackground=self.ACC,
                       relief="flat", font=self.f(11, True),
                       highlightthickness=1, highlightbackground=self.LINE,
                       highlightcolor=self.ACC, disabledbackground="#0b0b12")
        ent.pack(side="left", ipady=3)
        bind_clipboard(ent)
        tk.Label(parent, text=u"分钟", bg=self.CARD, fg=self.SUB,
                 font=self.f(9)).pack(side="left", padx=(6, 0))

        def commit(_=None):
            raw = (var.get() or u"").strip()
            if not raw:
                var.set(str(int(minutes)))
                return
            sec = parse_interval(raw)
            if not sec:
                self.tip(u"这个数字看不懂，还是原来的 %d 分钟" % int(minutes), self.BAD)
                var.set(str(int(minutes)))
                return
            on_commit(int(sec))
        for ev in ("<Return>", "<KP_Enter>", "<FocusOut>"):
            ent.bind(ev, commit)
        return ent

    # ---- 七张卡片 ----
    def _build_cards(self):
        tk = self.tk

        # 1 开机自启
        self._card(
            u"开机自动连网",
            u"开了以后，电脑一开机就自己连上，不用你手动点。\n"
            u"右下角任务栏会出现一个骷髅图标。",
            lambda p: self._switch(p, autostart_is_on(), self._set_autostart))

        # 2 检测间隔
        cur_min = int(round(clamp_interval(
            self.settings.get("check_interval")
            or self.cfg.get("check_interval")
            or DEFAULT_INTERVAL) / 60.0))
        self._card(
            u"多久查一次有没有掉线",
            u"默认 15 分钟。查得太勤会一直去问网关，没必要。\n"
            u"范围 1 到 1440 分钟，填完按回车。",
            lambda p: self._minutes(p, cur_min, self._set_interval))

        # 3 测速
        self._card(
            u"登录成功后测个网速",
            u"顺手跑一次速度条，看有没有被限速。不想要就关掉。",
            lambda p: self._switch(
                p, self.settings.get("speed_test") in (-1, 1, True),
                self._set_speed))

        # 3.5 网络信息
        _ni = self.settings.get("net_info")
        self._card(
            u"登录后显示网络信息",
            u"出口 IP、归属地、运营商、NAT 类型，外加各家 DNS 的延迟。\n"
            u"查归属要访问 ipip.net / ip-api.com，只发你的出口 IP，不发账号密码。",
            lambda p: self._switch(p, True if _ni is None else bool(_ni),
                                   self._set_netinfo))

        # 3.6 v6.10 模块1：弹窗后延迟登录（五档，改完立即热更新）
        _dl = clamp_portal_delay(self.settings.get("portal_delay_seconds"))
        self._card(
            u"被挤下线后，等几秒再自动登回",
            u"网关把你踢下线、网页弹出认证页时，程序会先等一会儿再登录。\n"
            u"等这几秒是躲网关风控：刚被踢就立刻回登，很容易连撞几次都被拒。\n"
            u"倒计时在面板状态栏跑马灯，日志每 5 秒才留一行，不会刷屏。",
            lambda p: self._choice(
                p, [(0, u"无感"), (5, u"5 秒"), (15, u"15 秒"),
                    (25, u"25 秒"), (60, u"1 分钟")],
                _dl, self._set_delay))

        # 4 密码可见
        self._card(
            u"输密码的时候显示出来",
            u"关着 = 旁边人偷瞄也看不到，更安全。\n"
            u"开着 = 自己能看见，方便核对。",
            lambda p: self._switch(
                p, self.settings.get("pass_mode") == "2", self._set_pass))

        # 5 账号（v6.10 模块3：多账号选择式切换，默认还是单账号）
        n = len(self.accounts.user_list())
        _cu, _cp = self._cur_pair()
        _mode = u"多账号" if self.settings.get("multi_account_mode") else u"单账号"
        self._card(
            u"上网账号",
            u"存了 %d 个，当前生效：%s（%s模式）\n"
            u"多账号是选择式的：选谁就用谁登，不会同时登两个。\n"
            u"改完下一轮认证立即用新账号，不用重启。密码是加密存的。"
            % (n, mask_text(_cu) if _cu else u"未选定", _mode),
            lambda p: self._button(p, u"管理账号", self.open_accounts, accent=True))

        # 6 网卡
        self._card(
            u"本机的网卡和地址",
            u"排错用。对一下你电脑的 MAC 和学校登记的有没有对上。",
            lambda p: self._button(p, u"查看", self.show_mac))

        # 7 钥匙文件
        self._card(
            u"密码钥匙文件",
            u"决定密码能不能被解开。文件：%s\n"
            u"把它里面的内容改掉，以前存的账号就全解不开了，需要重新输一次密码。"
            % KEY_TXT,
            lambda p: self._button(p, u"打开位置", self.open_key))

    def _build_bottom(self):
        tk = self.tk
        foot = tk.Frame(self.root, bg=self.BG)
        foot.pack(fill="x", padx=24, pady=(10, 16))

        # 结果只在这条上显示，绿色成功 / 红色失败
        self.tip_label = tk.Label(foot, text=u"", bg=self.BG, fg=self.OK,
                                  font=self.f(9), anchor="w", height=2,
                                  justify="left", wraplength=440)
        self.tip_label.pack(fill="x", pady=(0, 8))

        done = tk.Label(foot, text=u"完 成", font=self.f(11, True),
                        bg=self.ACC, fg="#04121f", pady=9, cursor="hand2")
        done.pack(fill="x")
        done.bind("<Button-1>", lambda e: self.close())

    # ---- 具体动作 ----
    def _set_autostart(self, on):
        if not autostart_supported():
            self.tip(u"这台系统不支持开机自启（只有 Windows 可以）", self.BAD)
            return
        ok, msg = autostart_set(on)
        if ok:
            self.settings.set("autostart", autostart_is_on())
            self.settings.set("autostart_asked", True)
            self.settings.save()
            self.tip(u"已保存：下次开机%s自己连网" % (u"会" if on else u"不会"), self.OK)
        else:
            self.tip(u"没改成功：%s" % msg, self.BAD)

    def _set_interval(self, seconds):
        try:
            n = clamp_interval(int(seconds))
            self.settings.set("check_interval", n)
            self.settings.save()
            self.tip(u"已保存：以后每 %s 查一次有没有掉线" % fmt_interval(n), self.OK)
        except Exception as e:
            self.tip(u"没改成功：%s" % e, self.BAD)

    def _set_delay(self, seconds):
        try:
            n = clamp_portal_delay(seconds)
            self.settings.set("portal_delay_seconds", n)
            if not self.settings.save():
                self.tip(u"存不进去：settings.json 可能被别的程序占着", self.BAD)
                return
            self.tip(u"已保存：检测到弹窗后%s自动登录"
                     % (u"无感立即" if n == 0 else u"等 %d 秒" % n), self.OK)
        except Exception as e:
            self.tip(u"没改成功：%s" % e, self.BAD)

    def _cur_pair(self):
        """设置界面也要跟后台用同一套取账号逻辑，否则显示的和实际登的对不上"""
        multi = bool(self.settings.get("multi_account_mode"))
        cid = ""
        if multi:
            cid = (self.settings.get("current_account_id") or "").strip()
        if cid:
            u, p = self.accounts.get(cid)
            if u:
                return u, p
        return self.accounts.active_pair()

    def _set_speed(self, on):
        try:
            self.settings.set("speed_test", 1 if on else 0)
            self.settings.save()
            self.tip(u"已保存：登录成功后%s测速" % (u"会" if on else u"不再"), self.OK)
        except Exception as e:
            self.tip(u"没改成功：%s" % e, self.BAD)

    def _set_netinfo(self, on):
        try:
            self.settings.set("net_info", 1 if on else 0)
            self.settings.save()
            self.tip(u"已保存：登录后%s显示网络信息"
                     % (u"会" if on else u"不再"), self.OK)
        except Exception as e:
            self.tip(u"没改成功：%s" % e, self.BAD)

    def _set_pass(self, on):
        try:
            self.settings.set("pass_mode", "2" if on else "1")
            self.settings.save()
            self.tip(u"已保存：以后输密码%s"
                     % (u"会显示出来" if on else u"看不见（更安全）"), self.OK)
        except Exception as e:
            self.tip(u"没改成功：%s" % e, self.BAD)

    def show_mac(self):
        try:
            macs = list_mac_addresses()
        except Exception as e:
            self.tip(u"读不到网卡：%s" % e, self.BAD)
            return
        if not macs:
            self.tip(u"没找到可用的网卡", self.BAD)
            return
        self._popup(u"本机网卡", [(m[0], m[1]) for m in macs])

    def open_key(self):
        if open_path(os.path.dirname(KEY_TXT)):
            self.tip(u"已经打开存放钥匙文件的文件夹", self.OK)
        else:
            self.tip(u"打不开这个文件夹：%s" % KEY_TXT, self.BAD)

    def _popup(self, title, rows):
        tk = self.tk
        w = tk.Toplevel(self.root)
        w.title(title)
        w.geometry("440x330")
        w.configure(bg=self.BG)
        w.transient(self.root)
        tk.Label(w, text=title, bg=self.BG, fg=self.FG,
                 font=self.f(14, True)).pack(anchor="w", padx=20, pady=(16, 8))
        body = tk.Text(w, bg="#0b0b12", fg=self.FG, font=("Consolas", 10),
                       relief="flat", highlightthickness=1,
                       highlightbackground=self.LINE, wrap="none", padx=10, pady=8)
        body.pack(fill="both", expand=True, padx=20, pady=(0, 12))
        for name, mac in rows:
            body.insert("end", u"%-22s %s\n" % (name, mac))
        body.configure(state="disabled")
        bind_clipboard(body, is_text=True)

    def open_accounts(self):
        tk = self.tk
        w = tk.Toplevel(self.root)
        w.title(u"上网账号")
        w.geometry("450x500")
        w.configure(bg=self.BG)
        w.transient(self.root)

        tk.Label(w, text=u"上网账号", bg=self.BG, fg=self.FG,
                 font=self.f(15, True)).pack(anchor="w", padx=20, pady=(16, 2))
        tk.Label(w, text=u"可以存好几个换着用，密码是加密存的",
                 bg=self.BG, fg=self.SUB, font=self.f(8)).pack(anchor="w", padx=20)

        # v6.10：当前到底用谁登，写在这里（脱敏）。
        # 以前只有列表里那个"← 正在用"，账号一多、窗口一小就看不见了。
        cur_lb = tk.Label(w, text=u"", bg=self.BG, fg=self.ACC,
                          font=self.f(9, True), anchor="w")
        cur_lb.pack(fill="x", padx=20, pady=(6, 0))

        lb = tk.Listbox(w, bg="#0b0b12", fg=self.FG, font=self.f(10),
                        relief="flat", highlightthickness=1,
                        highlightbackground=self.LINE,
                        selectbackground=self.ACC, selectforeground="#04121f",
                        activestyle="none")
        lb.pack(fill="both", expand=True, padx=20, pady=12)

        msg = tk.Label(w, text=u"", bg=self.BG, fg=self.OK,
                       font=self.f(9), anchor="w")
        msg.pack(fill="x", padx=20)

        def refresh():
            lb.delete(0, "end")
            cu, _cp = self._cur_pair()
            for it in self.accounts.user_list():
                lb.insert("end", u"%s%s" % (mask_text(it["user"]),
                                            u"     ← 当前账号"
                                            if it["user"] == cu else u""))
            if cu:
                cur_lb.configure(text=u"当前生效：%s（下次认证就用它）" % mask_text(cu))
            else:
                cur_lb.configure(text=u"当前生效：未选定")
            msg.configure(text=u"")

        def say(text, color=None):
            msg.configure(text=text, fg=(color or self.OK))

        def picked():
            cur = lb.curselection()
            if not cur:
                say(u"先在上面点一个账号", self.BAD)
                return None
            return self.accounts.user_list()[cur[0]]["user"]

        bar = tk.Frame(w, bg=self.BG)
        bar.pack(fill="x", padx=20, pady=(6, 16))

        def do_add():
            d = tk.Toplevel(w)
            d.title(u"添加账号")
            d.geometry("380x250")
            d.configure(bg=self.BG)
            d.transient(w)
            tk.Label(d, text=u"添加账号", bg=self.BG, fg=self.FG,
                     font=self.f(14, True)).pack(anchor="w", padx=22, pady=(16, 10))
            uv, pv = tk.StringVar(), tk.StringVar()
            for lab, var, hide in ((u"账号", uv, False), (u"密码", pv, True)):
                r = tk.Frame(d, bg=self.BG)
                r.pack(fill="x", padx=22, pady=4)
                tk.Label(r, text=lab, bg=self.BG, fg=self.SUB, width=6,
                         anchor="w", font=self.f(9)).pack(side="left")
                e = tk.Entry(r, textvariable=var, show=("*" if hide else ""),
                             bg="#0b0b12", fg=self.FG, insertbackground=self.ACC,
                             relief="flat", font=self.f(10),
                             highlightthickness=1, highlightbackground=self.LINE,
                             highlightcolor=self.ACC)
                e.pack(side="left", fill="x", expand=True, ipady=4)
                bind_clipboard(e)

            def do_save(_=None):
                u = (uv.get() or u"").strip()
                pw = (pv.get() or u"").strip()
                if not u:
                    say(u"账号不能空着", self.BAD)
                    return
                if not pw:
                    say(u"密码不能空着", self.BAD)
                    return
                if self.accounts.upsert(u, pw):
                    d.destroy()
                    refresh()
                    say(u"已经存好：%s" % u, self.OK)
                else:
                    say(u"存不进去，看看授权日志", self.BAD)

            ok = tk.Label(d, text=u"存 好", font=self.f(10, True), bg=self.ACC,
                          fg="#04121f", pady=7, cursor="hand2")
            ok.pack(fill="x", padx=22, pady=(12, 14))
            ok.bind("<Button-1>", do_save)

        def do_act():
            u = picked()
            if not u:
                return
            if set_current_account(self.accounts, self.settings, u):
                refresh()
                say(u"已切换：以后用 %s 登录（下一次认证立即生效）"
                    % mask_text(u), self.OK)
            else:
                say(u"没设上，看看授权日志", self.BAD)

        def do_edit():
            u = picked()
            if not u:
                return
            d = tk.Toplevel(w)
            d.title(u"改密码")
            d.geometry("380x230")
            d.configure(bg=self.BG)
            d.transient(w)
            tk.Label(d, text=u"改 %s 的密码" % mask_text(u), bg=self.BG,
                     fg=self.FG, font=self.f(13, True)).pack(anchor="w",
                                                             padx=22, pady=(16, 10))
            pv = tk.StringVar()
            r = tk.Frame(d, bg=self.BG)
            r.pack(fill="x", padx=22, pady=4)
            tk.Label(r, text=u"新密码", bg=self.BG, fg=self.SUB, width=6,
                     anchor="w", font=self.f(9)).pack(side="left")
            tk.Entry(r, textvariable=pv, show="*", bg="#0b0b12", fg=self.FG,
                     insertbackground=self.ACC, relief="flat", font=self.f(10),
                     highlightthickness=1, highlightbackground=self.LINE,
                     highlightcolor=self.ACC).pack(side="left", fill="x",
                                                   expand=True, ipady=4)

            def do_save(_=None):
                pw = (pv.get() or u"").strip()
                if not pw:
                    say(u"新密码不能空着", self.BAD)
                    return
                if self.accounts.upsert(u, pw):
                    d.destroy()
                    refresh()
                    say(u"%s 的密码已经改好" % mask_text(u), self.OK)
                else:
                    say(u"存不进去，看看授权日志", self.BAD)

            ok = tk.Label(d, text=u"存 好", font=self.f(10, True), bg=self.ACC,
                          fg="#04121f", pady=7, cursor="hand2")
            ok.pack(fill="x", padx=22, pady=(12, 14))
            ok.bind("<Button-1>", do_save)

        def do_del():
            u = picked()
            if not u:
                return
            if self.accounts.remove(u):
                refresh()
                say(u"已经删掉：%s" % u, self.OK)
            else:
                say(u"删不掉，看看授权日志", self.BAD)

        for text, cmd, acc in ((u"添加", do_add, True),
                               (u"设为当前", do_act, False),
                               (u"改密码", do_edit, False),
                               (u"删除", do_del, False),
                               (u"关闭", w.destroy, False)):
            b = tk.Label(bar, text=text, font=self.f(9, True), padx=13, pady=6,
                         cursor="hand2",
                         bg=(self.ACC if acc else "#2a2a36"),
                         fg=("#04121f" if acc else self.FG))
            b.pack(side="left", padx=(0, 8))
            b.bind("<Button-1>", lambda e, c=cmd: c())

        refresh()

    def close(self):
        try:
            self.settings.save()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass


def settings_gui(settings, accounts, cfg):
    """返回 0 表示正常关闭；-1 表示图形界面起不来（交给命令行版兜底）"""
    try:
        win = SettingsWindow(settings, accounts, cfg)
    except Exception as e:
        log("WARN", u"图形设置界面起不来: %s" % e)
        return -1
    win.root.mainloop()
    return 0


class RingLogHandler(logging.Handler):
    """把日志塞进环形缓冲，供 GUI 面板实时显示"""

    def __init__(self, buf):
        logging.Handler.__init__(self)
        self.buf = buf

    def emit(self, record):
        try:
            self.buf.append((time.strftime("%H:%M:%S"), record.levelname,
                             self.format(record)))
        except Exception:
            pass


# ---------------- 控制面板（tkinter，无外部依赖） ----------------
# ============================================================
# 内网扫描（v7.0，从 ui.cpp v3.5 移植）
# ============================================================
# 对齐 C++ 版的探测分层：
#   ARP 95 / SMB 90 / TCP 开放 80 / ICMP 75 / TCP RST 65
# 全部只做"端口指纹"级别的事：
#   不伪造 MAC、不伪造 ARP 应答、不做原始 SYN 扫描、
#   不对 SMB 认证、不访问共享、TLB 只发 ClientHello 不完成握手。
import select
import ctypes

_LAN_WIN = (os.name == "nt")

try:
    if _LAN_WIN:
        _iphlpapi = ctypes.WinDLL("iphlpapi.dll")
    else:
        _iphlpapi = None
except Exception:
    _iphlpapi = None

_OUI = {
    "00-50-56": "VMware", "00-0C-29": "VMware", "00-1C-14": "VMware",
    "08-00-27": "VirtualBox", "00-15-5D": "Hyper-V",
    "00-03-FF": "Microsoft", "00-1D-D8": "Microsoft",
    "3C-97-0E": "Wistron(Acer/Lenovo)", "F4-8E-38": "Dell",
    "00-14-22": "Dell", "00-1A-A0": "Dell", "00-21-9B": "Dell",
    "00-23-AE": "Dell", "18-03-73": "Dell",
    "00-1E-C9": "Intel", "00-24-D7": "Intel", "8C-16-45": "Intel",
    "A4-4C-11": "Intel", "00-0E-7F": "Realtek", "52-54-00": "QEMU/KVM",
    "00-16-3E": "Cisco-Linksys", "00-18-39": "Cisco-Linksys",
    "00-1A-70": "Cisco-Linksys", "00-25-9C": "Cisco-Linksys",
    "30-0D-9E": "Intel", "00-1B-21": "Intel", "3C-A9-F4": "Intel",
    "D8-9E-F3": "Huawei", "00-E0-FC": "Huawei", "48-8A-E2": "Huawei",
    "00-26-82": "zte", "00-1E-73": "zte", "34-E0-D7": "zte",
    "0C-82-68": "TP-Link", "50-64-2B": "TP-Link", "A4-2B-B0": "TP-Link",
}

_LAN_SCAN = {
    "running": False,
    "stop": False,
    "done": 0,
    "total": 0,
    "alive": 0,
    "http": 0,
    "https": 0,
    "results": [],
    "start": 0.0,
    "prefix": "",
    "error": "",
    "proxy_hijack": False,
}
_LAN_LOCK = threading.Lock()

# 明文 HTTP 端口与 TLS 端口必须分开 —— 对 TLS 端口发明文 HEAD，
# 服务端在等 ClientHello，永远不会按 HTTP 应答，那片计数就会恒为 0。
_LAN_PLAIN_PORTS = (80, 8080)
_LAN_TLS_PORTS = (443, 8443)
_LAN_TCP_PORTS = (445, 135, 3389, 22, 80, 443, 8080, 8443,
                  9100, 3306, 6379, 5900, 21, 23, 25, 9200)

_LAN_UA = (u"Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 "
           u"(KHTML, like Gecko) Chrome/92.0.4515.159 Safari/537.36")

# 52 字节最小 ClientHello：单套件、无 SNI、无扩展
_LAN_HELLO = bytes([
    0x16, 0x03, 0x01, 0x00, 0x2F,
    0x01, 0x00, 0x00, 0x2B,
    0x03, 0x03,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0x00,
    0x00, 0x02, 0x00, 0x2F,
    0x01, 0x00,
    0x00, 0x00,
])

# 108 字节 SMB2 NEGOTIATE 请求（只协商，不认证）
_LAN_SMB = bytes([
    0x00, 0x00, 0x00, 0x68,
    0xFE, 0x53, 0x4D, 0x42, 0x40, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x24, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x02, 0x02, 0x10, 0x02,
])

_LAN_NB_QUERY = bytes([
    0x80, 0x94, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x41, 0x00, 0x00, 0x21, 0x00, 0x01,
])


def lan_local_prefix():
    """本机所在 /24 前缀，如 '10.32.130'；拿不到返回空串"""
    cands = []
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("114.114.114.114", 53))
        cands.append(s.getsockname()[0])
    except Exception:
        pass
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass
    # UDP connect 拿不到（被拦或无默认路由）时退回主机名解析
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            cands.append(ip)
    except Exception:
        pass
    for ip in cands:
        if not ip or ip.startswith("127.") or ip.startswith("169.254."):
            continue
        parts = ip.split(".")
        if len(parts) == 4 and all(p.isdigit() for p in parts):
            return ".".join(parts[:3])
    return ""


def lan_sanity():
    """TCP 证据可信度自检。
    192.0.2.0/24 是 RFC5737 的文档保留段，公网永远不可达。
    如果连它也"连接成功"，说明链路上有透明代理/端口劫持，
    这时候 TCP 全是假阳性，只能依赖 ARP 与 ICMP。"""
    port, kind = lan_tcp("192.0.2.123", 0.6)
    return kind != "open"


def _lan_vendor(mac):
    if not mac:
        return "-"
    return _OUI.get(mac[:8].upper(), u"未知厂商")


class _LAN_IPOPT(ctypes.Structure):
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte),
                ("Flags", ctypes.c_ubyte), ("OptionsSize", ctypes.c_ubyte),
                ("OptionsData", ctypes.c_void_p)]


class _LAN_ICMPREPLY(ctypes.Structure):
    _fields_ = [("Address", ctypes.c_ulong), ("Status", ctypes.c_ulong),
                ("RoundTripTime", ctypes.c_ulong),
                ("DataSize", ctypes.c_ushort), ("Reserved", ctypes.c_ushort),
                ("Data", ctypes.c_void_p), ("Options", _LAN_IPOPT)]


def lan_arp(ip):
    """Windows SendARP。只读取解析结果，不伪造应答、不改任何 ARP 缓存"""
    if not _LAN_WIN or _iphlpapi is None:
        return ""
    try:
        dest = int.from_bytes(socket.inet_aton(ip), "little")
        buf = (ctypes.c_ulong * 2)()
        size = ctypes.c_ulong(6)
        rc = _iphlpapi.SendARP(ctypes.c_ulong(dest), ctypes.c_ulong(0),
                               ctypes.cast(buf, ctypes.POINTER(ctypes.c_ulong)),
                               ctypes.byref(size))
        if rc != 0:
            return ""
        raw = bytes(bytearray(buf))[:6]
        return "-".join("%02X" % b for b in raw)
    except Exception:
        return ""


def lan_icmp(ip, timeout=800):
    """Windows IcmpSendEcho，返回 TTL；失败 -1"""
    if not _LAN_WIN or _iphlpapi is None:
        return -1
    h = None
    try:
        h = _iphlpapi.IcmpCreateFile()
        if not h:
            return -1
        dest = int.from_bytes(socket.inet_aton(ip), "little")
        payload = b"anonymous-probe"
        size = ctypes.sizeof(_LAN_ICMPREPLY) + len(payload) + 8
        buf = ctypes.create_string_buffer(size)
        n = _iphlpapi.IcmpSendEcho(ctypes.c_void_p(h), ctypes.c_ulong(dest),
                                   payload, len(payload), None,
                                   buf, size, ctypes.c_ulong(timeout))
        if not n:
            return -1
        rep = ctypes.cast(buf, ctypes.POINTER(_LAN_ICMPREPLY)).contents
        if rep.Status != 0:
            return -1
        return int(rep.Options.Ttl)
    except Exception:
        return -1
    finally:
        if h:
            try:
                _iphlpapi.IcmpCloseHandle(ctypes.c_void_p(h))
            except Exception:
                pass


def lan_tcp(ip, timeout=0.7):
    """非阻塞全连接（不是原始 SYN 扫描）。返回 (port, 'open'|'rst'|'')"""
    socks = []
    pmap = {}
    rst = 0
    try:
        for p in _LAN_TCP_PORTS:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setblocking(False)
                s.connect_ex((ip, p))
                socks.append(s)
                pmap[s] = p
            except Exception:
                pass
        if not socks:
            return 0, ""
        _r, w, x = select.select([], socks, socks, timeout)
        for s in set(list(w) + list(x)):
            try:
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            except Exception:
                continue
            if err == 0:
                return pmap[s], "open"
            if err in (10061, 111) and not rst:
                rst = pmap[s]
        return (rst, "rst") if rst else (0, "")
    except Exception:
        return 0, ""
    finally:
        for s in socks:
            try:
                s.close()
            except Exception:
                pass


def lan_smb(ip, timeout=0.7):
    """只做 SMB2 NEGOTIATE，看有没有协议魔数。不认证、不访问共享"""
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        if s.connect_ex((ip, 445)) != 0:
            return False
        s.sendall(_LAN_SMB)
        resp = b""
        while len(resp) < 8:
            chunk = s.recv(16 - len(resp))
            if not chunk:
                break
            resp += chunk
        if len(resp) < 8:
            return False
        return (resp[4:8] == b"\xfeSMB") or (resp[4:8] == b"\xffSMB")
    except Exception:
        return False
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def lan_tls(ip, port, timeout=0.8):
    """发最小 ClientHello，只读记录层头判版本。不校验证书、不完成握手"""
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        if s.connect_ex((ip, port)) != 0:
            return ""
        s.sendall(_LAN_HELLO)
        head = b""
        while len(head) < 5:
            chunk = s.recv(8 - len(head))
            if not chunk:
                break
            head += chunk
        if len(head) < 5:
            return ""
        if head[0] not in (0x16, 0x15, 0x17) or head[1] != 0x03:
            return ""
        return {0x01: "TLS1.0", 0x02: "TLS1.1",
                0x03: "TLS1.2", 0x04: "TLS1.3"}.get(head[2], u"TLS(未知)")
    except Exception:
        return ""
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def lan_http(ip, port, timeout=0.8):
    """明文 HEAD，取 Server 头。返回 (server, ms)"""
    s = None
    t0 = time.time()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        if s.connect_ex((ip, port)) != 0:
            return "", 0
        req = (u"HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: %s\r\n"
               u"Accept: */*\r\nConnection: close\r\n\r\n" % (ip, _LAN_UA))
        s.sendall(req.encode("utf-8", "ignore"))
        data = s.recv(2048)
        ms = int((time.time() - t0) * 1000)
        if not data:
            return "", ms
        low = data.lower()
        idx = low.find(b"server:")
        if idx >= 0:
            end = data.find(b"\r\n", idx)
            if end < 0:
                end = len(data)
            val = data[idx + 7:end].strip()
            return val.decode("utf-8", "ignore")[:60], ms
        return u"(已响应,无Server头)", ms
    except Exception:
        return "", 0
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def lan_netbios(ip, timeout=0.5):
    """NBNS Node Status，按协议结构定位名字表（偏移 63，不是硬编码 56）"""
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(_LAN_NB_QUERY, (ip, 137))
        data = s.recvfrom(1024)[0]
        if len(data) < 63 or data[12] != 0x20:
            return ""
        pos = 12 + 34 + 4
        if len(data) < pos + 13:
            return ""
        pos += 2 + 2 + 2 + 4
        rdlen = (data[pos] << 8) | data[pos + 1]
        pos += 2
        if rdlen < 1 or len(data) < pos + rdlen:
            return ""
        num = data[pos]
        pos += 1
        for _ in range(num):
            if pos + 18 > len(data):
                break
            suffix = data[pos + 15]
            flags = (data[pos + 16] << 8) | data[pos + 17]
            if suffix == 0x00 and not (flags & 0x8000):
                raw = data[pos:pos + 15].rstrip(b"\x00 ").decode("ascii", "ignore")
                return raw
            pos += 18
        return ""
    except Exception:
        return ""
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def lan_guess_os(ttl):
    if ttl < 0:
        return ""
    if 120 <= ttl <= 128:
        return u"Windows (TTL约128)"
    if 60 <= ttl <= 64:
        return u"Linux/macOS (TTL约64)"
    if ttl >= 240:
        return u"Unix/网络设备 (TTL约255)"
    return u"未知 (TTL=%d)" % ttl


def lan_scan_host(ip):
    """单台探测，分层证据，返回结果 dict"""
    r = {"ip": ip, "mac": "", "name": "", "ttl": -1, "os": "",
         "vendor": "-", "http": "", "http_port": 0,
         "https": "", "https_port": 0, "method": "", "status": "",
         "confidence": 0, "ms": 0}
    t0 = time.time()

    mac = lan_arp(ip)
    if mac:
        r["mac"] = mac
        r["vendor"] = _lan_vendor(mac)
        r["method"] = "ARP"
        r["status"] = u"已确认(同网段ARP)"
        r["confidence"] = 95
    else:
        ttl = lan_icmp(ip)
        if ttl >= 0:
            r["ttl"] = ttl
            r["os"] = lan_guess_os(ttl)
            r["method"] = "ICMP"
            r["status"] = u"较可信(ICMP回显)"
            r["confidence"] = 75
        elif lan_smb(ip):
            r["method"] = "SMB"
            r["status"] = u"已确认(SMB协商)"
            r["os"] = u"SMB服务(445)"
            r["confidence"] = 90
        else:
            port, kind = lan_tcp(ip)
            if kind == "open":
                r["method"] = "TCP-CONN"
                r["status"] = u"较可信(TCP开放)"
                r["os"] = u"TCP开放端口%d" % port
                r["confidence"] = 80
            elif kind == "rst":
                r["method"] = "TCP-CONN"
                r["status"] = u"弱证据(TCP RST)"
                r["os"] = u"TCP RST端口%d" % port
                r["confidence"] = 65
            else:
                r["method"] = ""
                r["status"] = u"无响应"
                r["confidence"] = 0

    # 证据够强才做信息补强；RST 弱证据只记录，避免无谓深探
    if r["confidence"] >= 75:
        nb = lan_netbios(ip)
        if nb:
            r["name"] = nb
        if r["ttl"] < 0:
            ttl = lan_icmp(ip)
            if ttl >= 0:
                r["ttl"] = ttl
                r["os"] = lan_guess_os(ttl)
        for p in _LAN_PLAIN_PORTS:
            srv, _ms = lan_http(ip, p)
            if srv:
                r["http"] = srv
                r["http_port"] = p
                break
        for p in _LAN_TLS_PORTS:
            ver = lan_tls(ip, p)
            if ver:
                r["https"] = ver
                r["https_port"] = p
                break

    r["ms"] = int((time.time() - t0) * 1000)
    return r


def lan_scan_run(prefix, workers=48):
    """扫描 prefix.1 - prefix.254，结果写回 _LAN_SCAN"""
    ips = ["%s.%d" % (prefix, i) for i in range(1, 255)]
    with _LAN_LOCK:
        _LAN_SCAN.update({"running": True, "stop": False, "done": 0,
                          "total": len(ips), "alive": 0, "http": 0,
                          "https": 0, "results": [], "error": "",
                          "start": time.time(), "prefix": prefix})

    # 先自检：链路有透明代理时 TCP 全是假阳性，只保留 ARP/ICMP 证据
    try:
        _LAN_SCAN["proxy_hijack"] = not lan_sanity()
    except Exception:
        _LAN_SCAN["proxy_hijack"] = False

    def work(ip):
        if _LAN_SCAN["stop"]:
            return
        try:
            r = lan_scan_host(ip)
        except Exception:
            r = None
        with _LAN_LOCK:
            _LAN_SCAN["done"] += 1
            if r is not None:
                _LAN_SCAN["results"].append(r)
                if r["confidence"] > 0 and r["confidence"] >= 65:
                    _LAN_SCAN["alive"] += 1
                if r["http"]:
                    _LAN_SCAN["http"] += 1
                if r["https"]:
                    _LAN_SCAN["https"] += 1

    try:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(work, ips))
    except Exception as e:
        _LAN_SCAN["error"] = str(e)
    _LAN_SCAN["running"] = False


class LANScanWindow(object):
    """内网扫描独立窗口"""

    COLS = ((u"IP", 110), (u"MAC", 130), (u"名称", 110), (u"TTL", 46),
            (u"厂商", 110), (u"HTTP", 130), (u"HTTPS", 64),
            (u"方式", 66), (u"可信", 40), (u"状态", 150))

    def __init__(self, master):
        import tkinter as tk
        import tkinter.ttk as ttk
        self.tk = tk
        self.ttk = ttk
        self.win = tk.Toplevel(master)
        self.win.title(u"匿名者 · 内网扫描")
        self.win.configure(bg="#111114")
        self.win.geometry("980x640")
        self.win.minsize(820, 480)
        self._poller = None

        top = tk.Frame(self.win, bg="#111114")
        top.pack(fill="x", padx=12, pady=(10, 6))
        tk.Label(top, text=u"网段", fg="#9ca3af", bg="#111114",
                 font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.ent = tk.Entry(top, width=18, bg="#0b0b0d", fg="#e8e8ea",
                            insertbackground="#e8e8ea", relief="flat")
        self.ent.pack(side="left", padx=6)
        self.ent.insert(0, lan_local_prefix())
        bind_clipboard(self.ent)

        self.btn_start = tk.Button(top, text=u"开始扫描", command=self.start,
                                   bg="#1f6feb", fg="#fff", relief="flat",
                                   font=("Microsoft YaHei UI", 9), padx=14, pady=4)
        self.btn_start.pack(side="left", padx=4)
        self.btn_stop = tk.Button(top, text=u"停止", command=self.stop,
                                  bg="#4b1d1d", fg="#fca5a5", relief="flat",
                                  font=("Microsoft YaHei UI", 9), padx=12, pady=4,
                                  state="disabled")
        self.btn_stop.pack(side="left", padx=4)
        tk.Button(top, text=u"导出 CSV", command=self.export, bg="#2b2b31",
                  fg="#e8e8ea", relief="flat", font=("Microsoft YaHei UI", 9),
                  padx=12, pady=4).pack(side="left", padx=4)

        self.lbl = tk.Label(self.win, text=u"就绪", fg="#9ca3af", bg="#111114",
                            font=("Microsoft YaHei UI", 9), anchor="w")
        self.lbl.pack(fill="x", padx=12)

        self.pb = ttk.Progressbar(self.win, mode="determinate", maximum=254)
        self.pb.pack(fill="x", padx=12, pady=4)

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("Scan.Treeview", background="#0b0b0d",
                        fieldbackground="#0b0b0d", foreground="#d4d4d8",
                        rowheight=22, borderwidth=0)
        style.configure("Scan.Treeview.Heading", background="#1b1b20",
                        foreground="#9ca3af")

        wrap = tk.Frame(self.win, bg="#111114")
        wrap.pack(fill="both", expand=True, padx=12, pady=(2, 10))
        self.tree = ttk.Treeview(wrap, columns=[c[0] for c in self.COLS],
                                 show="headings", style="Scan.Treeview")
        for name, w in self.COLS:
            self.tree.heading(name, text=name)
            self.tree.column(name, width=w, anchor="w")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        self.win.protocol("WM_DELETE_WINDOW", self.close)
        self.win.transient(master)
        self.win.deiconify()
        self.win.lift()

    def start(self):
        if _LAN_SCAN["running"]:
            return
        prefix = (self.ent.get() or "").strip().rstrip(".")
        parts = prefix.split(".")
        if len(parts) != 3 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            self.lbl.configure(text=u"网段格式不对，要三段数字，例如 10.32.130",
                               fg="#fca5a5")
            return
        self.tree.delete(*self.tree.get_children())
        self.pb["value"] = 0
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.lbl.configure(text=u"正在扫描 %s.1 - %s.254 ..." % (prefix, prefix),
                           fg="#9ca3af")
        t = threading.Thread(target=lan_scan_run, args=(prefix,), name="lan-scan")
        t.daemon = True
        t.start()
        self._poll()

    def stop(self):
        _LAN_SCAN["stop"] = True
        self.lbl.configure(text=u"正在停止...", fg="#fbbf24")

    def _poll(self):
        # 窗口被关掉后可能还有一次已排队的回调，先确认窗口还活着
        try:
            if not self.win.winfo_exists():
                return
        except Exception:
            return
        done = _LAN_SCAN["done"]
        total = _LAN_SCAN["total"] or 254
        self.pb["value"] = done
        self.lbl.configure(
            text=u"%d/%d   在线:%d   HTTP:%d   HTTPS:%d   耗时:%.0fs"
                 % (done, total, _LAN_SCAN["alive"], _LAN_SCAN["http"],
                    _LAN_SCAN["https"], time.time() - (_LAN_SCAN["start"] or time.time())),
            fg="#9ca3af")
        self._fill()
        if _LAN_SCAN["running"]:
            self._poller = self.win.after(400, self._poll)
        else:
            self.btn_start.configure(state="normal")
            self.btn_stop.configure(state="disabled")
            err = _LAN_SCAN.get("error") or ""
            if err:
                self.lbl.configure(text=u"出错: %s" % err, fg="#fca5a5")
            elif _LAN_SCAN.get("proxy_hijack"):
                self.lbl.configure(
                    text=u"完成   在线:%d   注意:检测到链路有透明代理，"
                         u"TCP/HTTP 结果不可信，只看 ARP 与 ICMP" % _LAN_SCAN["alive"],
                    fg="#fbbf24")
            else:
                self.lbl.configure(
                    text=u"完成   在线:%d   HTTP:%d   HTTPS:%d"
                         % (_LAN_SCAN["alive"], _LAN_SCAN["http"], _LAN_SCAN["https"]),
                    fg="#4ade80")

    def _fill(self):
        rows = [r for r in _LAN_SCAN["results"] if r["confidence"] >= 65]
        if len(rows) == len(self.tree.get_children()):
            return
        rows.sort(key=lambda x: int(x["ip"].rsplit(".", 1)[1]))
        self.tree.delete(*self.tree.get_children())
        for r in rows:
            self.tree.insert("", "end", values=(
                r["ip"], r["mac"] or "-", r["name"] or "-",
                r["ttl"] if r["ttl"] > 0 else "N/A",
                r["vendor"], r["http"] or "-", r["https"] or "-",
                r["method"] or "-", r["confidence"], r["status"]))

    def export(self):
        import csv
        path = os.path.join(BASE_DIR, u"内网扫描结果.csv")
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow(["IP", "MAC", u"厂商", u"名称", "TTL", u"OS", "HTTP",
                            u"HTTP端口", "HTTPS", u"TLS端口", u"方式", u"可信度",
                            u"状态", u"耗时ms"])
                for r in sorted(_LAN_SCAN["results"],
                                key=lambda x: int(x["ip"].rsplit(".", 1)[1])):
                    w.writerow([r["ip"], r["mac"], r["vendor"], r["name"],
                                r["ttl"], r["os"], r["http"], r["http_port"],
                                r["https"], r["https_port"], r["method"],
                                r["confidence"], r["status"], r["ms"]])
            self.lbl.configure(text=u"已导出: %s" % path, fg="#4ade80")
        except Exception as e:
            self.lbl.configure(text=u"导出失败: %s" % e, fg="#fca5a5")

    def close(self):
        try:
            if self._poller:
                self.win.after_cancel(self._poller)
        except Exception:
            pass
        try:
            self.win.destroy()
        except Exception:
            pass



class ControlPanel(object):
    """
    托盘点开的那个窗口。主线程跑 tk 事件循环，认证跑在后台线程。
    """

    def __init__(self, state, settings, cfg, accounts):
        import tkinter as tk
        from tkinter import ttk
        self.tk = tk
        self.state = state
        self.settings = settings
        self.cfg = cfg
        self.accounts = accounts
        self._last_log = 0
        self._shown_user = None
        self._hidden = False
        self._int_job = None

        self.root = tk.Tk()
        _apply_skull_icon(self.root)
        self.root.title(u"匿名者 · 上网助手")
        self.root.geometry("448x686")   # v7.1 多一行统计条，整体加高 26px
        self.root.minsize(410, 566)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        try:
            self.root.configure(bg="#111114")
        except Exception:
            pass
        # 【重要】窗口一建出来先藏起来。
        # 以前是构建完、进 mainloop 之前才 hide，中间有几十毫秒窗口是可见的；
        # 开机自启那一下就会闪出半个面板，看着像"没点它就自己跳出来了"。
        try:
            self.root.withdraw()
            self._hidden = True
        except Exception:
            pass

        font_cn = ("Microsoft YaHei UI", 10)
        font_big = ("Microsoft YaHei UI", 15, "bold")
        font_small = ("Microsoft YaHei UI", 9)

        # 顶部：状态
        head = tk.Frame(self.root, bg="#111114")
        head.pack(fill="x", padx=14, pady=(12, 6))

        # 骷髅只在第一次打开面板时出现，之后就不再刷了
        first_open = False
        try:
            first_open = not settings.get("banner_shown")
        except Exception:
            first_open = False
        if first_open:
            tk.Label(head, text="\n".join([x.rstrip() for x in SKULL]),
                     fg="#4ade80", bg="#111114", font=("Consolas", 5),
                     justify="left").pack(anchor="w")
            tk.Label(head, text=u"PRESS  WIFI  BROM !", fg="#6b7280",
                     bg="#111114", font=("Consolas", 8)).pack(anchor="w",
                                                              pady=(1, 4))
            try:
                settings.set("banner_shown", True)
                settings.save()
            except Exception:
                pass

        tk.Label(head, text=u"\u2620  匿名者 · 上网助手", fg="#e8e8ea",
                 bg="#111114", font=font_big).pack(anchor="w")
        self.lbl_status = tk.Label(head, text=u"正在启动...", fg="#4ade80",
                                   bg="#111114", font=font_cn)
        self.lbl_status.pack(anchor="w", pady=(6, 0))
        # 账号这一行右边直接挂个「改」——用户要的"快速返回上方重新输密码"。
        # 以前改密码要约 设置 → 管理账号 → 添加账号，点四层；现在一步到位。
        urow = tk.Frame(head, bg="#111114")
        urow.pack(fill="x", pady=(2, 0))
        self.lbl_user = tk.Label(urow, text=u"账号: %s" % (state.get("user") or "-"),
                                 fg="#9ca3af", bg="#111114", font=font_small)
        self.lbl_user.pack(side="left")
        tk.Button(urow, text=u"改账号 / 密码", command=self.quick_reauth,
                  bg="#2b2b31", fg="#fbbf24", activebackground="#3a3a42",
                  activeforeground="#ffffff", relief="flat",
                  font=("Microsoft YaHei UI", 8), cursor="hand2",
                  padx=8, pady=1).pack(side="right")
        self.lbl_tray = tk.Label(
            head, text=u"右下角图标: %s" % (state.get("tray_state") or u"正在准备"),
            fg="#6b7280", bg="#111114", font=font_small, anchor="w")
        self.lbl_tray.pack(anchor="w", pady=(2, 0))
        # 实时统计：以前这些数字只写进退出时的 session_report.txt，
        # 界面上一个都看不见，日志一句话一句话滚过去也凑不出全局。
        self.lbl_stats = tk.Label(
            head, text=u"轮次 0 · 在线 0 · 登录 0/0 · 测速 - · 扫描 -",
            fg="#6b7280", bg="#111114", font=font_small, anchor="w")
        self.lbl_stats.pack(anchor="w", pady=(2, 0))

        # 中部：日志
        tk.Label(self.root, text=u"运行记录", fg="#9ca3af", bg="#111114",
                 font=font_small).pack(anchor="w", padx=14, pady=(10, 2))
        self.txt = tk.Text(self.root, height=(9 if first_open else 14),
                           bg="#0b0b0d", fg="#d4d4d8",
                           insertbackground="#d4d4d8", font=("Consolas", 9),
                           relief="flat", wrap="word")
        self.txt.pack(fill="both", expand=True, padx=14)
        self.txt.configure(state="disabled")
        # 日志是只读的，但必须能选中复制 —— 用户要贴给别人看错在哪
        bind_clipboard(self.txt, is_text=True)

        # 按钮
        btns = tk.Frame(self.root, bg="#111114")
        btns.pack(fill="x", padx=14, pady=10)

        def mkbtn(text, cmd, color="#2b2b31", parent=None):
            b = tk.Button(parent or btns, text=text, command=cmd, bg=color,
                          fg="#e8e8ea",
                          activebackground="#3a3a42", activeforeground="#fff",
                          relief="flat", font=font_small, cursor="hand2",
                          padx=7, pady=6)
            b.pack(side="left", padx=(0, 5))
            return b

        mkbtn(u"立即重新登录", self.reconnect, "#1f6feb")
        mkbtn(u"网络诊断", self.diagnose, "#1d5c3a")
        mkbtn(u"内网扫描", self.open_scanner, "#3b2f6b")
        mkbtn(u"隐藏到托盘", self.hide)

        # 第二行：低频操作，避免六个按钮挤爆 448px 窗口宽度
        btns2 = tk.Frame(self.root, bg="#111114")
        btns2.pack(fill="x", padx=12, pady=(0, 2))
        mkbtn(u"打开日志", self.open_log, parent=btns2)
        # 不经过托盘的出口：Windows 的托盘图标由 explorer 托管，
        # 进程被强杀或异常退出后图标可能残留在任务栏，点它没反应、也退不掉。
        # 这种情况下托盘菜单根本叫不出来，必须留一条硬退出通道。
        mkbtn(u"退出程序", self.quit_app, "#7f1d1d", parent=btns2)

        # 设置区
        box = tk.LabelFrame(self.root, text=u" 常用设置（改完立即生效） ",
                            fg="#9ca3af", bg="#111114", bd=1,
                            font=font_small)
        box.pack(fill="x", padx=14, pady=(0, 10))

        self.var_auto = tk.BooleanVar(value=autostart_is_on())
        chk = tk.Checkbutton(
            box, text=u"开机自动帮你连网（默认关闭）", variable=self.var_auto,
            command=self.toggle_autostart, bg="#111114", fg="#d4d4d8",
            selectcolor="#2b2b31", activebackground="#111114",
            activeforeground="#fff", font=font_small, anchor="w")
        chk.pack(fill="x", padx=8, pady=(6, 2))

        self.var_speed = tk.BooleanVar(
            value=settings.get("speed_test") in (-1, 1, True))
        chk2 = tk.Checkbutton(
            box, text=u"登录成功后测一下网速", variable=self.var_speed,
            command=self.toggle_speed, bg="#111114", fg="#d4d4d8",
            selectcolor="#2b2b31", activebackground="#111114",
            activeforeground="#fff", font=font_small, anchor="w")
        chk2.pack(fill="x", padx=8, pady=2)

        row = tk.Frame(box, bg="#111114")
        row.pack(fill="x", padx=8, pady=(6, 2))
        tk.Label(row, text=u"多久查一次有没有掉线：每", bg="#111114",
                 fg="#d4d4d8", font=font_small).pack(side="left")
        _cur = clamp_interval(settings.get("check_interval")
                              or cfg.get("check_interval")
                              or DEFAULT_INTERVAL)
        self.var_min = tk.StringVar(value=str(max(1, int(round(_cur / 60.0)))))
        sp = tk.Spinbox(row, from_=1, to=1440, increment=1, width=5,
                        textvariable=self.var_min, command=self.apply_interval,
                        bg="#2b2b31", fg="#e8e8ea", relief="flat",
                        insertbackground="#e8e8ea", justify="center",
                        buttonbackground="#2b2b31", font=font_small)
        sp.pack(side="left", padx=4)
        bind_clipboard(sp)
        tk.Label(row, text=u"分钟", bg="#111114",
                 fg="#d4d4d8", font=font_small).pack(side="left")
        # 关键：手打数字不会触发 Spinbox 的 command，必须自己绑回车 / 失焦
        for _seq in ("<Return>", "<KP_Enter>", "<FocusOut>"):
            sp.bind(_seq, lambda e: self.apply_interval())
        sp.bind("<KeyRelease>", self._on_interval_key)

        self.lbl_int = tk.Label(
            box, text=u"默认 15 分钟。填完按回车（或点一下别处）就生效",
            bg="#111114", fg="#6b7280", font=font_small,
            anchor="w", justify="left")
        self.lbl_int.pack(fill="x", padx=8, pady=(0, 8))

        tk.Label(self.root, text=u"关闭窗口只是收进托盘，程序继续在后台守着",
                 fg="#6b7280", bg="#111114", font=font_small).pack(pady=(0, 8))

        if first_open:
            try:
                self.root.geometry("448x742")
            except Exception:
                pass

        self.root.after(600, self._tick)

    # ---- 行为 ----
    def show(self):
        try:
            self.root.deiconify()
            self.root.lift()
            self.root.attributes("-topmost", True)
            self.root.after(300, lambda: self.root.attributes("-topmost", False))
            self._hidden = False
        except Exception:
            pass

    def hide(self):
        try:
            self.root.withdraw()
            self._hidden = True
        except Exception:
            pass

    def close_now(self):
        """
        托盘线程只能调这个。

        它不碰任何 Tk 对象，只往 state 里写个标志；
        真正的 Tk 清理留给主线程（_tick 里看到 quit 标志再自己关）。
        跨线程直接 root.destroy() 会卡死在 Tcl 的锁上，这是上一次的教训。
        """
        try:
            self.state["quit"] = True
        except Exception:
            pass

    def quit_app(self):
        """
        面板上的「退出程序」—— 完全不依赖托盘。

        顺序：先让托盘图标自己消失，再关窗口，最后无条件结束进程。
        os._exit 不做任何清理，但能保证不管卡在哪一步都退得掉。
        这就是"退不掉"的最终兜底。
        """
        log("INFO", u"从面板退出（强制结束进程）")
        try:
            save_report()
        except Exception:
            pass
        try:
            icon = globals().get("_TRAY_ICON")
            if icon is not None:
                icon.stop()
        except Exception:
            pass
        try:
            self.state["quit"] = True
        except Exception:
            pass
        try:
            self.root.quit()
            self.root.destroy()
        except Exception:
            pass
        os._exit(0)

    def shutdown(self):
        """真正退出：停掉窗口事件循环，进程随后结束（只能在主线程调）"""
        try:
            self.root.quit()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    def _on_close(self):
        """
        有托盘图标 -> 收起来继续守着（点托盘图标能再叫出来）。
        没有托盘   -> 直接退干净。否则窗口一藏，用户再也找不到它。
        """
        if self.state.get("tray_ok"):
            self.hide()
            return
        log("INFO", u"没有托盘图标，关闭窗口即退出")
        try:
            save_report()
        except Exception:
            pass
        self.shutdown()

    def open_log(self):
        if not open_path(LOG_FILE):
            self.state["status"] = u"日志还没生成，说明还没连接过"

    def open_scanner(self):
        """内网扫描窗口（v7.0）。扫描在后台线程跑，窗口只负责显示"""
        try:
            if getattr(self, "_scan_win", None) is not None:
                try:
                    if self._scan_win.win.winfo_exists():
                        self._scan_win.win.deiconify()
                        self._scan_win.win.lift()
                        return
                except Exception:
                    pass
            self._scan_win = LANScanWindow(self.root)
            log("INFO", u"内网扫描窗口已打开")
        except Exception as e:
            log("ERROR", u"内网扫描窗口打不开: %s" % e)
            self.state["status"] = u"扫描窗口打不开: %s" % e

    def diagnose(self):
        """
        面板上的「网络诊断」：出口 IP / 属地 / 运营商 / NAT / DNS / 测速，一次跑完。

        用独立的 Session，不跟主循环抢连接池 —— 主循环这会儿可能正挂着长请求，
        共用会被拖慢甚至把测速结果带偏。
        """
        c = self.state.get("client")
        if c is None or not hasattr(c, "session"):
            log("WARN", u"客户端还没起来，稍等一下再点诊断")
            return

        log("INFO", u"开始网络诊断：IP / 属地 / 运营商 / NAT / DNS / 测速")
        self.state["status"] = u"正在诊断网络..."

        def work():
            sess = None
            try:
                sess = requests.Session()
                sess.headers.update({"User-Agent": random_ua(),
                                     "Accept": "*/*"})
                sess.verify = True
                rep = network_report(sess, want_ip=True, want_dns=True,
                                     want_nat=True, want_speed=True, rounds=1,
                                     budget=35.0)
                STATS["last_diag"] = rep
                for line in format_report_text(rep).split("\n"):
                    log("INFO", line)
                ip = rep["ip"].get("ip") or u"?"
                nat = rep["nat"].get("type") or u"?"
                self.state["status"] = u"诊断完成 · %s · %s" % (ip, nat)
            except Exception as e:
                log("ERROR", u"诊断失败: %s" % e)
                self.state["status"] = u"诊断失败，看运行记录"
            finally:
                try:
                    if sess:
                        sess.close()
                except Exception:
                    pass

        threading.Thread(target=work, daemon=True).start()

    def quick_reauth(self):
        """
        「改账号 / 密码」按钮的入口。

        外面必须包一层异常捕获：v6.7 这里抛的是 NameError，
        而 pythonw 下 sys.stderr 是 None，traceback 打到空处，
        用户看到的就只有"点了没反应"——连个红字都没有。
        任何失败都要落到状态栏和日志里，不能静默。
        """
        try:
            self._quick_reauth_impl()
        except Exception as e:
            log("ERROR", u"打开改密码窗口失败: %s" % e)
            self.state["status"] = u"打不开窗口: %s" % e
            try:
                import traceback
                for ln in traceback.format_exc().split("\n"):
                    if ln.strip():
                        log("ERROR", ln)
            except Exception:
                pass
            try:
                from tkinter import messagebox
                messagebox.showerror(
                    u"匿名者 · 上网助手",
                    u"打开「改账号 / 密码」窗口失败：\n\n%s\n\n"
                    u"临时办法：用 设置.cmd → 管理账号 改。" % e,
                    parent=self.root)
            except Exception:
                pass

    def _quick_reauth_impl(self):
        """
        面板上直接改账号密码，改完立刻重登。

        为什么放在面板而不是丢进设置里：
        密码输错时人的第一反应是"我马上重输一次"，
        而不是"我要进设置 → 管理账号 → 再添加一个账号"。
        跳三层菜单才找到一个输入框，是这个界面最反直觉的地方。
        """
        # 【v6.8 修】tk 只是 __init__ 里的局部变量，方法里拿不到。
        # 上一版这里直接写 tk.Toplevel，点按钮就是 NameError。
        tk = self.tk

        # 父窗口收在托盘里时，transient 出去的子窗口会跟着不显示。
        # 先把面板叫出来，弹窗才有地方可弹。
        try:
            if self._hidden:
                self.show()
        except Exception:
            pass

        d = tk.Toplevel(self.root)
        try:
            _apply_skull_icon(d)
        except Exception:
            pass
        d.title(u"重新输入账号密码")
        d.configure(bg="#111114")
        d.resizable(False, False)
        try:
            d.transient(self.root)
            d.grab_set()
        except Exception:
            pass
        try:
            d.deiconify()
            d.lift()
        except Exception:
            pass

        font_lab = ("Microsoft YaHei UI", 9)
        font_in = ("Consolas", 11)
        cur = self.state.get("user") or ""
        uv = tk.StringVar(value=cur)
        pv = tk.StringVar()
        show_pw = tk.BooleanVar(value=False)

        wrap = tk.Frame(d, bg="#111114")
        wrap.pack(fill="both", expand=True, padx=18, pady=14)

        tk.Label(wrap, text=u"\u2620  改完点「保存并重登」，程序不用重启",
                 fg="#9ca3af", bg="#111114", font=font_lab).pack(anchor="w",
                                                                pady=(0, 10))

        tk.Label(wrap, text=u"上网账号", fg="#d4d4d8", bg="#111114",
                 font=font_lab).pack(anchor="w")
        e_user = tk.Entry(wrap, textvariable=uv, bg="#0b0b0d", fg="#e8e8ea",
                          insertbackground="#e8e8ea", relief="flat",
                          font=font_in, width=32)
        e_user.pack(fill="x", ipady=5, pady=(3, 10))
        bind_clipboard(e_user)

        tk.Label(wrap, text=u"上网密码", fg="#d4d4d8", bg="#111114",
                 font=font_lab).pack(anchor="w")
        e_pass = tk.Entry(wrap, textvariable=pv, show="*", bg="#0b0b0d",
                          fg="#e8e8ea", insertbackground="#e8e8ea",
                          relief="flat", font=font_in, width=32)
        e_pass.pack(fill="x", ipady=5, pady=(3, 6))
        bind_clipboard(e_pass)

        def toggle_show():
            try:
                e_pass.configure(show="" if show_pw.get() else "*")
            except Exception:
                pass

        tk.Checkbutton(wrap, text=u"显示密码", variable=show_pw,
                       command=toggle_show, bg="#111114", fg="#9ca3af",
                       selectcolor="#2b2b31", activebackground="#111114",
                       activeforeground="#ffffff",
                       font=font_lab).pack(anchor="w")

        tip = tk.Label(wrap, text=u"", fg="#4ade80", bg="#111114",
                       font=font_lab, wraplength=340, justify="left")
        tip.pack(anchor="w", pady=(8, 0))

        def do_save(_evt=None):
            u = (uv.get() or "").strip()
            p = pv.get() or ""
            if not u:
                tip.configure(text=u"账号不能空着", fg="#f87171")
                return "break"
            if not p:
                tip.configure(text=u"密码不能空着", fg="#f87171")
                return "break"
            try:
                if not self.accounts.upsert(u, p):
                    tip.configure(text=u"存不下去，检查一下磁盘空间和权限",
                                  fg="#f87171")
                    return "break"
                self.accounts.set_active(u)
            except Exception as e:
                tip.configure(text=u"保存失败: %s" % e, fg="#f87171")
                return "break"
            self.state["user"] = u
            self.state["status"] = u"账号已更新，正在重新登录..."
            log("INFO", u"面板里更新了账号: %s" % mask_text(u))
            try:
                d.destroy()
            except Exception:
                pass
            self.reconnect()
            return "break"

        bf = tk.Frame(wrap, bg="#111114")
        bf.pack(fill="x", pady=(14, 0))
        tk.Button(bf, text=u"保存并重登", command=do_save, bg="#1f6feb",
                  fg="#ffffff", activebackground="#2d7ff9",
                  activeforeground="#ffffff", relief="flat",
                  font=("Microsoft YaHei UI", 10, "bold"), cursor="hand2",
                  padx=14, pady=6).pack(side="left")
        tk.Button(bf, text=u"取消", command=d.destroy, bg="#2b2b31",
                  fg="#e8e8ea", activebackground="#3a3a42",
                  activeforeground="#ffffff", relief="flat",
                  font=font_lab, cursor="hand2",
                  padx=12, pady=6).pack(side="left", padx=(8, 0))

        for _w in (e_user, e_pass):
            _w.bind("<Return>", do_save)
            _w.bind("<KP_Enter>", do_save)
        d.bind("<Escape>", lambda e: d.destroy())

        try:
            e_pass.focus_set()
            e_pass.icursor("end")
        except Exception:
            pass
        try:
            d.attributes("-topmost", True)

            def _unpin():
                # 用户可能 500ms 内就把窗口关了，这时再碰 d 会抛 TclError
                try:
                    d.attributes("-topmost", False)
                except Exception:
                    pass

            d.after(500, _unpin)
        except Exception:
            pass
        try:
            d.update_idletasks()
            x = self.root.winfo_x() + 70
            y = self.root.winfo_y() + 80
            d.geometry("+%d+%d" % (max(0, x), max(0, y)))
        except Exception:
            pass

    def reconnect(self):
        c = self.state.get("client")
        if c is not None and hasattr(c, "request_relogin"):
            c.request_relogin()
            self.state["status"] = u"正在重新登录..."
        else:
            self.state["status"] = u"还没连上，等它就绪"

    def toggle_autostart(self):
        want = bool(self.var_auto.get())
        ok, msg = autostart_set(want)
        self.settings.set("autostart", autostart_is_on())
        self.settings.set("autostart_asked", True)
        self.settings.save()
        self.state["status"] = (u"开机自启已开启" if ok and want
                                else (u"开机自启已关闭" if ok else msg))
        self.var_auto.set(autostart_is_on())

    def toggle_speed(self):
        on = bool(self.var_speed.get())
        self.settings.set("speed_test", 1 if on else 0)
        self.settings.save()
        self.cfg["speed_test"] = "1" if on else "0"
        c = self.state.get("client")
        if c is not None:
            c.speed_on = on

    def _on_interval_key(self, event=None):
        """用户还在打字，别每敲一个键就存一次；停手 0.8 秒再落盘"""
        if not hasattr(self, "lbl_int"):
            return
        try:
            if self._int_job:
                self.root.after_cancel(self._int_job)
        except Exception:
            pass
        try:
            self._int_job = self.root.after(800, self.apply_interval)
        except Exception:
            self._int_job = None

    def apply_interval(self):
        """把输入框里的分钟数落盘，并让正在跑的那个循环立刻用新值"""
        self._int_job = None
        raw = (self.var_min.get() or "").strip()
        try:
            mins = float(raw)
        except Exception:
            mins = None
        if mins is None or mins <= 0:
            cur = clamp_interval(self.settings.get("check_interval")
                                 or DEFAULT_INTERVAL)
            self.var_min.set(str(max(1, int(round(cur / 60.0)))))
            self.lbl_int.configure(text=u"这里只能填分钟数字，已恢复成原来的值")
            return
        n = clamp_interval(int(round(mins * 60)))
        self.var_min.set(str(max(1, int(round(n / 60.0)))))
        self.settings.set("check_interval", n)
        ok = self.settings.save()
        if ok:
            self.lbl_int.configure(
                text=u"已保存：每 %s 看一次（后台立刻就按新值走，不用重启）"
                     % fmt_interval(n))
        else:
            self.lbl_int.configure(text=u"没保存上：这个文件夹可能没有写权限")
        c = self.state.get("client")
        if c is not None:
            try:
                c.interval = n
                c._interval_ver += 1
            except Exception:
                pass

    def _refresh_stats(self):
        """把 STATS 与扫描状态压成一行，每 700ms 刷新一次"""
        try:
            recs = STATS.get("speed_records") or []
            sp = ("%.2f Mbps" % recs[-1][1]) if recs else "-"
            if _LAN_SCAN["running"]:
                sc = u"扫到 %d/%d" % (_LAN_SCAN["done"], _LAN_SCAN["total"])
            elif _LAN_SCAN["results"]:
                sc = u"%d 台在线" % _LAN_SCAN["alive"]
            else:
                sc = "-"
            self.lbl_stats.configure(
                text=u"轮次 %d · 在线 %d · 登录 %d/%d · 测速 %s · 扫描 %s"
                     % (STATS["rounds"], STATS.get("online_rounds", 0),
                        STATS["login_ok"], STATS["login_try"], sp, sc))
        except Exception:
            pass

    def _tick(self):
        # 托盘那边点了"退出"，标志在这里被主线程看到，由主线程关窗口。
        # 这样 Tk 对象永远只在主线程被碰。
        if self.state.get("quit"):
            try:
                self.shutdown()
            except Exception:
                pass
            return
        try:
            self.lbl_status.configure(text=self.state.get("status") or "-")
            _u = self.state.get("user")
            if _u and self._shown_user != _u:
                self._shown_user = _u
                self.lbl_user.configure(text=u"账号: %s" % mask_text(_u))
            self.lbl_tray.configure(
                text=u"右下角图标: %s" % (self.state.get("tray_state") or u"正在准备"))
            self._refresh_stats()
            logs = self.state.get("logs")
            if logs is not None and len(logs) > self._last_log:
                new = list(logs)[self._last_log:]
                self._last_log = len(logs)
                self.txt.configure(state="normal")
                for t, lv, msg in new:
                    self.txt.insert("end", "%s [%s] %s\n" % (t, lv, msg))
                self.txt.see("end")
                self.txt.configure(state="disabled")
            if consume_wake():
                self.show()
        except Exception:
            pass
        try:
            self.root.after(700, self._tick)
        except Exception:
            pass


def start_tray(panel, state):
    """返回托盘对象；依赖缺失或出错返回 None（不影响主功能）"""
    if os.name != "nt":
        log("INFO", u"当前系统不是 Windows，不启用托盘图标（后台静默运行）")
        return None
    if not _ensure_tray_deps():
        log("WARN", u"托盘组件没装（pystray / pillow），这次没有右下角图标")
        if not _TRAY_WARNED["done"]:
            _TRAY_WARNED["done"] = True
            alert(u"缺托盘组件（pystray / pillow）。\n\n"
                  u"程序会继续在后台保活，但右下角不会有骷髅图标，\n"
                  u"控制面板的 × 会直接退出程序。\n\n"
                  u"想让图标回来：双击「启动.cmd」，再重新启动。")
        return None
    try:
        import pystray
    except Exception:
        return None

    def on_show(icon=None, item=None):
        if panel is not None:
            panel.show()

    def on_relogin(icon=None, item=None):
        c = state.get("client")
        if c is not None and hasattr(c, "request_relogin"):
            c.request_relogin()
            state["status"] = u"正在重新登录..."

    def on_log(icon=None, item=None):
        if not open_path(LOG_FILE):
            alert(u"日志文件还没生成：\n%s\n\n"
                  u"说明程序还没真正跑起来过。" % LOG_FILE)

    def on_quit(icon=None, item=None):
        """
        托盘「退出程序」。

        【这里曾经是死锁现场】以前在 pystray 的线程里调 panel.shutdown()，
        它内部去碰 root.quit() / root.destroy()。tkinter 不是线程安全的，
        从非主线程改 Tk 对象会卡在 Tcl 的内部锁上：主线程在 mainloop 里等，
        这边在等主线程，两边互等。结果就是
          - 托盘图标留在任务栏
          - 进程退不掉，还把单实例互斥体一直占着
          - 用户再双击图标，新进程抢不到锁，写完 wake.request 就退出
          - 看起来就是「有图标、没有进程、点不开、退不掉」

        正确做法：pystray 这一侧只做两件事 —— 停图标，然后直接结束进程。
        窗口不需要手动 destroy，进程没了系统会回收。
        """
        log("INFO", u"从托盘退出（强制结束进程）")
        try:
            save_report()
        except Exception:
            pass
        try:
            if icon is not None:
                icon.stop()
        except Exception:
            pass
        try:
            if panel is not None:
                panel.close_now()
        except Exception:
            pass
        try:
            # 兜底：几毫秒后无条件结束，防止任何一步卡住
            time.sleep(0.05)
            os._exit(0)
        except Exception:
            raise SystemExit(0)

    def build_icon():
        return pystray.Icon(
            "shifu_portal",
            _skull_icon_image(64),
            u"匿名者 · 上网助手（双击我打开面板）",
            menu=pystray.Menu(
                pystray.MenuItem(u"打开控制面板", on_show, default=True),
                pystray.MenuItem(u"立即重新登录", on_relogin),
                pystray.MenuItem(u"打开日志文件", on_log),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem(u"退出程序", on_quit),
            ),
        )

    # 开机自启那几秒，explorer（任务栏）经常还没完全起来，
    # 第一次建图标会失败。给它三次机会，每次隔 2.5 秒。
    last_err = u""
    for attempt in range(1, 4):
        try:
            icon = build_icon()
            icon.run_detached()
            state["tray_state"] = u"已启用"
            if attempt > 1:
                log("INFO", u"托盘图标第 %d 次尝试成功（开机时任务栏起得慢）" % attempt)
            else:
                log("INFO", u"托盘图标已启用")
            return icon
        except Exception as e:
            last_err = str(e)
            log("WARN", u"托盘第 %d 次创建失败: %s" % (attempt, e))
            if attempt < 3:
                time.sleep(2.5)
    state["tray_state"] = u"没起来"
    log("ERROR", u"托盘最终没起来: %s" % last_err)
    return None


def _gui_available():
    """
    能不能安全地创建 tkinter 窗口。
    无桌面（或 DISPLAY 变量存在但 X server 其实没起）的 Linux 上，
    Tk() 会在 C 层直接 abort，连异常都接不住，所以这里保守判断：
    只有 Windows / macOS 默认走 GUI，Linux 必须显式 SHIFU_FORCE_GUI=1。
    """
    if os.name == "nt":
        return True
    if sys.platform == "darwin":
        return True
    return os.environ.get("SHIFU_FORCE_GUI") == "1"


def run_background(cfg, username, password, settings, accounts, force_show=False):
    """
    后台常驻模式（开机自启走这里）：
      - 不弹控制台（pythonw / --noconsole）
      - 托盘图标常驻，双击打开面板
      - 认证在后台线程，崩了也只写日志不闪退
    """
    state = {
        "status": u"正在启动...",
        "user": username,
        "logs": collections.deque(maxlen=500),
        "client": None,
    }

    handler = RingLogHandler(state["logs"])
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)

    def worker():
        try:
            state["status"] = u"正在连接网络..."
            client = PortalClient(cfg, username=username, password=password)
            client.attach_settings(settings)
            # 面板改完账号密码要能立刻生效，所以把账号库交给客户端
            client.accounts_store = accounts
            state["client"] = client

            def on_ok():
                state["status"] = u"已登录 · 网络正常"
            client.on_first_login_ok = on_ok
            client.status_sink = lambda txt: state.__setitem__("status", txt)
            client.run()
        except KeyboardInterrupt:
            pass
        except Exception as e:
            state["status"] = u"出错了：%s（详见 auth.log）" % e
            dump_crash(e)
            if not state.get("ui_ready"):
                alert(u"后台登录线程出错了：%s\n\n"
                      u"这台电脑上也没有可用界面。\n"
                      u"详细记录：%s" % (e, LOG_FILE))

    th = threading.Thread(target=worker, name="auth-worker")
    th.daemon = True
    th.start()

    panel = None
    if _gui_available():
        try:
            panel = ControlPanel(state, settings, cfg, accounts)
        except Exception as e:
            log("WARN", u"控制面板不可用（%s），转为纯托盘/后台模式" % e)
            panel = None
    else:
        log("INFO", u"当前环境没有图形界面，跳过控制面板（纯后台运行）")

    icon = start_tray(panel, state)
    globals()["_TRAY_ICON"] = icon
    state["tray_ok"] = icon is not None
    state["ui_ready"] = (panel is not None) or (icon is not None)

    if panel is None and icon is None:
        log("ERROR", u"既没有控制面板也没有托盘图标，只能纯后台运行")
        alert(u"这台电脑上既开不了控制面板，也放不出托盘图标。\n\n"
              u"程序会在后台继续保活，但你没有任何界面能操作它：\n"
              u"  1) 双击「启动.cmd」，装 pystray 和 pillow\n"
              u"  2) 确认 Python 安装时带了 tcl/tk\n"
              u"  3) 重新双击「启动.cmd」\n\n"
              u"要立刻停掉它：任务管理器里结束 pythonw.exe")

    if panel is not None:
        # 托盘可用就默认藏起来，只留托盘图标；
        # 但融合层用 --show-panel 明确要求露脸时必须老实显示出来。
        if icon is not None and not force_show:
            panel.hide()
        else:
            panel.show()
        try:
            panel.root.mainloop()
        except KeyboardInterrupt:
            pass
        try:
            save_report()
        except Exception:
            pass
        return 0

    # 没有 GUI：主线程守着 worker，靠托盘或 Ctrl+C 退出
    try:
        while th.is_alive():
            th.join(1.0)
    except KeyboardInterrupt:
        pass
    return 0


def _ensure_tray_deps():
    """
    只检查，不自动装。
    以前这里会同步跑 pip，pythonw 下没有任何输出，最长能卡一分钟，
    用户双击后完全没反应，以为程序坏了 —— 这也是"闪一下就没"的一种。

    仅 Windows 启用：pystray 的 xorg 后端在 import 阶段就去连 X server，
    连不上会在 C 层 abort（try/except 接不住，进程直接死）。
    """
    if os.name != "nt":
        return False
    try:
        import pystray  # noqa: F401
        import PIL       # noqa: F401
        return True
    except Exception:
        return False


_TRAY_WARNED = {"done": False}


def show_local_info():
    ip = get_local_ip()
    mac = get_mac()
    host, sysname = get_host_info()

    pairs = list_mac_addresses()
    if pairs:
        mac = pairs[0][1]
        STATS["local_macs"] = pairs

    log("INFO", u"本机名称 : %s" % host)
    log("INFO", u"系统版本 : %s" % sysname)
    log("INFO", u"内网 IP  : %s" % ip)
    log("INFO", u"MAC 地址 : %s" % mac)
    if len(pairs) > 1:
        for name, m in pairs[1:6]:
            log("INFO", u"其他网卡 : %-18s %s" % (name[:18], m))

    STATS["local"] = {"ip": ip, "mac": mac, "host": host, "os": sysname}
    return STATS["local"]


def ask_account(accounts, settings, cfg):
    """
    多账号登录入口：
      回车 = 用当前账号
      序号 = 切到该账号
      n    = 新增账号（会加密保存）
      s    = 打开设置面板
    返回 (username, password) 或 (None, None)
    """
    lst = accounts.user_list()
    act = accounts.active_user() or (lst[0]["user"] if lst else "")

    if lst:
        print("")
        _box([u"ACCOUNT / 选择上网账号"] +
             [u" [%d] %-18s %s%s"
              % (i + 1, x["user"], x["saved_at"],
                 u"  <当前>" if x["user"] == act else u"")
              for i, x in enumerate(lst)] +
             [u"-" * 52,
              u" 回车 = 使用当前账号   n = 新增   s = 设置"])
        try:
            ch = (input(u"  选择: ").strip() or "").lower()
        except (EOFError, KeyboardInterrupt):
            return None, None

        if ch == "s":
            settings_ui(settings, accounts, cfg)
            return ask_account(accounts, settings, cfg)

        if ch and ch.isdigit() and 1 <= int(ch) <= len(lst):
            target = lst[int(ch) - 1]["user"]
            accounts.set_active(target)
            u, p = accounts.get(target)
            if u and p:
                log("INFO", u"当前账号: %s" % mask_text(u))
                return u, p
            print(u"  该账号解密失败，请重新输入密码")
            ch = "n"

        if not ch:
            u, p = accounts.get(act)
            if u and p:
                log("INFO", u"沿用当前账号: %s" % mask_text(u))
                return u, p

    # ---- 新增账号 ----
    print("")
    print(u"  %s 请输入上网账号与密码" % emo(u"\U0001F511", "[KEY]"))
    try:
        user = input(u"  账号: ").strip()
    except (EOFError, KeyboardInterrupt):
        return None, None
    if not user:
        print(u"  %s 账号不能为空" % emo(u"\u2718", "[X]"))
        return None, None

    print(u"  密码输入方式:   [1] 隐藏输入（推荐）    [2] 显示输入")
    try:
        mode = (input(u"  请选择 [%s]: " % settings.get("pass_mode", "1")).strip()
                or settings.get("pass_mode", "1"))
    except (EOFError, KeyboardInterrupt):
        mode = "1"

    try:
        pwd = input(u"  密码（显示）: ") if mode == "2" else getpass.getpass(u"  密码（不显示）: ")
    except (EOFError, KeyboardInterrupt):
        return None, None

    if not pwd:
        print(u"  %s 密码不能为空" % emo(u"\u2718", "[X]"))
        return None, None

    if accounts.upsert(user, pwd):
        log("INFO", u"凭据已加密保存（多账号库 + HMAC 校验）: %s"
            % os.path.basename(ACCOUNTS_FILE))
    return user, pwd


def ask_autostart_once(settings):
    """首次登录成功后询问一次，默认不开启"""
    if settings.get("autostart_asked"):
        return
    settings.set("autostart_asked", True)
    settings.save()

    if not autostart_supported():
        settings.set("autostart", False)
        settings.save()
        return
    if not (sys.stdin is not None and sys.stdin.isatty()):
        return

    print("")
    _box([u"OPTIONAL / 可选设置",
          u" 是否让本程序开机自动登录网络？",
          u" 默认：不开启（只在你同意后写入注册表 Run 项）",
          u" 之后可随时在 设置面板[1] 里开关"])
    try:
        ans = (input(u"  开启开机自启？ [y/N]: ").strip().lower())
    except (EOFError, KeyboardInterrupt):
        ans = ""

    if ans in ("y", "yes", u"是"):
        ok, msg = autostart_set(True)
        print(u"  %s %s" % (u"[OK]" if ok else u"[X]", msg))
        settings.set("autostart", autostart_is_on())
    else:
        autostart_set(False)
        settings.set("autostart", False)
        print(u"  保持不开启")
    settings.save()


def wait_network_ready(max_wait=90):
    """
    开机自启时网络可能还没就绪：
    先看是否拿到正常内网 IP（169.254 是 DHCP 失败的自分配地址），
    再试网关 80 端口；都没有就继续等，最多 max_wait 秒。
    """
    log("INFO", u"等待网络就绪（最长 %d 秒）..." % max_wait)
    t0 = time.time()
    while time.time() - t0 < max_wait:
        ip = get_local_ip()
        if ip and not ip.startswith("169.254") and not ip.startswith("127."):
            log("INFO", u"已获取内网 IP %s，用时 %.1f 秒" % (ip, time.time() - t0))
            return True

        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect(("1.1.1.1", 80))
            log("INFO", u"网关 1.1.1.1:80 已可达，用时 %.1f 秒" % (time.time() - t0))
            return True
        except Exception:
            pass
        finally:
            try:
                if s:
                    s.close()
            except Exception:
                pass
        time.sleep(3)
    log("WARN", u"等待超时，直接进入检测流程（失败会自动重试）")
    return False


def scrub_config_password(path=None):
    u"""把 config.ini 中残留的明文 password 值清空（保留注释/换行/其他键）。

    v9.24：完成到加密账号库的迁移后自动调用，避免旧明文长期留在磁盘。
    仅处理键名恰为 password 的行，不碰 password_md5 等选项。
    """
    path = path or CONFIG_FILE
    try:
        if not os.path.isfile(path):
            return False
        with open(path, "r", encoding="utf-8", errors="ignore", newline="") as f:
            lines = f.readlines()
        changed = False
        out = []
        for raw in lines:
            stripped = raw.strip()
            if (stripped and not stripped.startswith(("#", ";", "["))
                    and "=" in stripped):
                key, val = stripped.split("=", 1)
                if key.strip().lower() == "password" and val.strip():
                    if raw.endswith("\r\n"):
                        nl = "\r\n"
                    elif raw.endswith("\n"):
                        nl = "\n"
                    else:
                        nl = ""
                    raw = u"password =" + nl
                    changed = True
            out.append(raw)
        if changed:
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8", errors="ignore", newline="") as f:
                f.writelines(out)
            os.replace(tmp, path)
            try:
                os.chmod(path, 0o600)
            except Exception:
                pass
        return changed
    except Exception as e:
        log("WARN", u"清理 config.ini 明文密码失败: %s" % e)
        return False


def prepare_account(accounts, settings, cfg, always_ask=False):
    """
    在脱壳之前把账号准备好。
    此时还站在用户双击出来的那个窗口里，能问就问得清楚；
    等进了后台、stdout 被丢掉，再想问也没人看得见了。
    """
    config_user = (cfg.get("username") or "").strip()
    config_pass = (cfg.get("password") or "").strip()
    config_ok = (config_user and config_user != u"你的账号"
                 and config_pass and config_pass != u"你的密码")

    if config_ok and not accounts.user_list():
        if accounts.upsert(config_user, config_pass):
            log("INFO", u"已将 config.ini 里的账号存进多账号库")
        else:
            log("WARN", u"config.ini 账号迁移到加密账号库失败，暂保留原配置")

    # v9.24：只要加密库已有账号（或刚迁移成功），就把遗留的明文密码行清掉。
    # 旧版宣称“自动迁移”，实际把明文一直留在 config.ini，是实打实的疏漏。
    if config_pass and accounts.user_list():
        if scrub_config_password():
            log("INFO", u"已清空 config.ini 中遗留的明文密码（账号保存在加密库）")

    can_ask = (sys.stdin is not None and sys.stdin.isatty())
    if can_ask and (always_ask or not accounts.user_list()):
        u, p = ask_account(accounts, settings, cfg)
        if u:
            return u, p

    # v6.10：多账号模式下先看"当前选中的那一个"，别拿 accounts.dat 的
    # active 顶替 —— 两者正常是一致的，但设置里被单独改过时就得听设置的。
    u, p = None, None
    try:
        if settings.get("multi_account_mode"):
            cid = (settings.get("current_account_id") or "").strip()
            if cid:
                u, p = accounts.get(cid)
                if not u:
                    log("WARN", u"当前选中账号 %s 不在账号库里，改用 active" % mask_text(cid))
    except Exception:
        u, p = None, None
    if not u:
        u, p = accounts.active_pair()
    if u:
        log("INFO", u"使用已保存账号: %s" % mask_text(u))
        return u, p
    if config_ok:
        return config_user, config_pass
    return None, None


def _cli_admin(raw):
    """
    给融合面板用的小工具参数：只读写本地文件就退出。

    不建窗口、不打骷髅 LOGO、不跑认证 —— 面板要的是一行干净 JSON，
    混进别的东西就解析失败了。
        --accounts-json          当前账号 / 账号列表 / 弹窗延迟
        --set-delay N            改弹窗延迟
        --set-account 账号名      切换当前账号
    """
    low = [a.lower() for a in raw]
    # stdout 只留那一行 JSON：密钥初始化之类的 INFO 会打进控制台，
    # 面板按 json.loads 解析整段就失败了，这里先把控制台通道摘掉。
    try:
        logger.removeHandler(_console_handler)
    except Exception:
        pass
    out = {"ok": False, "error": u"未知参数"}
    try:
        settings = Settings()
        accounts = AccountsStore()
    except Exception as e:
        print(json.dumps({"ok": False, "error": u"%s" % e}, ensure_ascii=False))
        return 1

    try:
        if "--set-delay" in low:
            i = low.index("--set-delay")
            val = raw[i + 1] if i + 1 < len(raw) else ""
            n = clamp_portal_delay(val)
            settings.set("portal_delay_seconds", n)
            ok = settings.save()
            out = {"ok": ok, "portal_delay_seconds": n}
        elif "--upsert-account" in low:
            # 密码走 stdin：Windows 上任何进程都能看别人的命令行，
            # 密码写在参数里等于贴在公告板上。
            try:
                payload = json.loads((sys.stdin.read() if sys.stdin else "") or "{}")
            except Exception:
                payload = {}
            u = (payload.get("user") or "").strip()
            p = payload.get("password") or ""
            if not u or not p:
                out = {"ok": False, "error": u"账号或密码为空"}
            else:
                ok1 = accounts.upsert(u, p)
                ok2 = set_current_account(accounts, settings, u)
                out = {"ok": bool(ok1 and ok2),
                       "current_account_id": u,
                       "current_masked": mask_text(u)}
        elif "--set-account" in low:
            i = low.index("--set-account")
            name = raw[i + 1] if i + 1 < len(raw) else ""
            ok = set_current_account(accounts, settings, name)
            if ok:
                # v9.27：显式切换就是“现在立刻用这个账号”——切回手动模式，
                # 避免 ordered/random 策略继续拿旧账号或另一账号去认证。
                settings.set("account_selection_mode", "manual")
                try:
                    settings.save()
                except Exception:
                    pass
            out = {"ok": ok, "current_account_id": name,
                   "current_masked": mask_text(name) if name else "",
                   "account_selection_mode": "manual"}
        elif "--remove-account" in low:
            i = low.index("--remove-account")
            name = raw[i + 1] if i + 1 < len(raw) else ""
            users = [it["user"] for it in accounts.user_list()]
            if not name or name not in users:
                out = {"ok": False, "error": u"账号不存在"}
            else:
                ok = bool(accounts.remove(name))
                remaining = [u for u in users if u != name]
                enabled = [u for u in (settings.get("enabled_accounts") or []) if u != name]
                order = [u for u in (settings.get("account_order") or []) if u != name]
                settings.set("enabled_accounts", enabled)
                settings.set("account_order", order)
                cur = (settings.get("current_account_id") or "").strip()
                if cur == name:
                    cur = remaining[0] if remaining else ""
                if cur and cur in remaining:
                    accounts.set_active(cur)
                    settings.set("current_account_id", cur)
                if not remaining:
                    settings.set("multi_account_mode", False)
                    settings.set("current_account_id", "")
                ok2 = settings.save()
                out = {"ok": bool(ok and ok2), "removed": name,
                       "current_account_id": cur}
        elif "--set-account-policy" in low:
            # 复杂策略走 stdin JSON，不把账号列表塞进命令行；密码永不进入本接口。
            try:
                payload = json.loads((sys.stdin.read() if sys.stdin else "") or "{}")
            except Exception:
                payload = {}
            users = [it["user"] for it in accounts.user_list()]
            mode = str(payload.get("mode") or "ordered").strip().lower()
            if mode not in ("manual", "ordered", "random"):
                mode = "ordered"
            raw_enabled = payload.get("enabled_accounts")
            if not isinstance(raw_enabled, list):
                raw_enabled = users
            enabled = []
            for u in raw_enabled:
                if u in users and u not in enabled:
                    enabled.append(u)
            if not users:
                out = {"ok": False, "error": u"账号库为空"}
            elif not enabled:
                out = {"ok": False, "error": u"至少勾选一个可用账号"}
            else:
                raw_order = payload.get("account_order")
                if not isinstance(raw_order, list):
                    raw_order = enabled
                order = [u for u in raw_order if u in enabled]
                order += [u for u in enabled if u not in order]
                cur = str(payload.get("current_account_id") or "").strip()
                if cur not in enabled:
                    cur = order[0]
                ok1 = bool(accounts.set_active(cur))
                settings.set("multi_account_mode", True)
                settings.set("account_selection_mode", mode)
                settings.set("enabled_accounts", enabled)
                settings.set("account_order", order)
                settings.set("current_account_id", cur)
                ok2 = settings.save()
                out = {"ok": bool(ok1 and ok2), "multi_account_mode": True,
                       "account_selection_mode": mode, "enabled_accounts": enabled,
                       "account_order": order, "current_account_id": cur,
                       "current_masked": mask_text(cur)}
        else:
            multi = bool(settings.get("multi_account_mode"))
            cid = (settings.get("current_account_id") or "").strip()
            cu = cid if (multi and cid) else (accounts.active_user() or "")
            mode = (settings.get("account_selection_mode") or "manual").strip().lower()
            enabled = list(settings.get("enabled_accounts") or [])
            order = list(settings.get("account_order") or [])
            items = []
            for it in accounts.user_list():
                items.append({"user": it["user"],
                              "masked": mask_text(it["user"]),
                              "saved_at": it["saved_at"],
                              "current": it["user"] == cu})
            out = {"ok": True,
                   "multi_account_mode": multi,
                   "account_selection_mode": mode,
                   "enabled_accounts": enabled,
                   "account_order": order,
                   "current_account_id": cu,
                   "current_masked": mask_text(cu) if cu else "",
                   "portal_delay_seconds": clamp_portal_delay(
                       settings.get("portal_delay_seconds")),
                   "items": items}
    except Exception as e:
        out = {"ok": False, "error": u"%s" % e}

    print(json.dumps(out, ensure_ascii=False))
    return 0 if out.get("ok") else 1


HELP_TEXT = u"""匿名者 · 石斧/中兴 Portal 认证引擎 v%s

用法：
  python ShifuAuth.py                  显示面板/进入认证流程
  python ShifuAuth.py --headless       无窗口认证循环（供融合面板调用）
  python ShifuAuth.py --accounts-json  输出账号库状态（JSON，一行）
  python ShifuAuth.py --upsert-account 从 stdin 读取 JSON 并写入加密账号库
  python ShifuAuth.py --help           显示本帮助

安全默认（v9.24）：
  * 账号密码写入 ANV4 加密账号库 accounts.dat；不再把明文留在 config.ini
  * HTTPS 默认严格校验证书；旧自签证书网关可在 config.ini 设 tls_verify = 0
  * password_md5 = auto 时先试 MD5，再回退明文
  * 默认拒绝 GET 查询串提交密码、拒绝向非同源主机提交凭据
  * 缺少 requests 时不再自动执行 pip，请显式安装 requirements.txt
""" % VERSION


def main():
    raw_argv = sys.argv[1:]
    argv = [a.lower() for a in raw_argv]
    if any(a in ("--help", "-h", "/?", "/help") for a in argv):
        print(HELP_TEXT)
        return 0
    autostart_mode = any(a in ("--autostart", "--silent", "/autostart") for a in argv)
    settings_mode = any(a == "--settings" for a in argv)
    panel_mode = any(a == "--panel" for a in argv)
    no_detach = any(a in ("--no-detach", "--foreground") for a in argv)
    # v9.4：--show-panel 只影响"面板要不要立刻露面"，认证逻辑一行没动。
    # 融合层点「引擎完整面板」必须能真看到窗口，否则按钮名就是骗人的。
    show_panel_mode = any(a == "--show-panel" for a in argv)
    if show_panel_mode:
        panel_mode = True
    # v9.6：--headless 给融合层用 —— 不建任何 Tk、不建托盘，
    # 只跑认证循环，日志走 stdout。这样"两个 py 一个弹窗"才成立：
    # 面板一个窗，两家引擎都在里面回显。
    headless_mode = any(a in ("--headless", "--nowin", "--console") for a in argv)

    # v6.10：面板查询/设置当前账号与弹窗延迟，走这条极短路径 ——
    # 不建窗口、不跑认证，输出只有一行 JSON。
    if any(a in ("--accounts-json", "--set-account", "--set-delay",
                 "--upsert-account", "--remove-account",
                 "--set-account-policy") for a in argv):
        return _cli_admin(raw_argv)

    # ================================================================
    # 第一步：凡是"可能失败"的事，全在还有窗口的时候先做完。
    # 这一段跑在用户双击出来的父进程里，出错他看得见。
    # （老版本把脱壳放在最前面，结果缺库、没账号都发生在
    #   已经没有控制台的子进程里 —— 用户只看到黑框一闪，然后全没了。）
    # ================================================================
    if not REQUESTS_OK:
        alert(u"缺少上网组件 requests。v9.24 起不会在后台自动联网安装依赖。\n\n"
              u"处理办法：双击「启动.cmd」并按提示确认安装，\n"
              u"或手动运行：python -m pip install -r requirements.txt\n"
              u"详情：%s" % (REQUESTS_IMPORT_ERROR or u"import requests 失败"))
        return 2

    show_banner()
    log("INFO", u"程序启动，工作目录: %s" % BASE_DIR)
    try:
        log("INFO", u"加密引擎: %s（PBKDF2 %d 次迭代）" % (
            u"AES-256-GCM" if v3_has_aes() else u"HKDF-XOR-HMAC（未装 cryptography，已降级）",
            _V3_KDF_ITER))
    except Exception:
        pass

    cfg = load_config() or {}
    settings = Settings()
    accounts = AccountsStore()

    # 旧版单账号凭据迁移到多账号库
    if not accounts.user_list() and os.path.isfile(CRED_FILE):
        try:
            legacy = CredentialStore()
            lu, lp = legacy.load()
            if lu and lp:
                accounts.upsert(lu, lp)
                os.replace(CRED_FILE, CRED_FILE + ".old")
                log("INFO", u"旧凭据已迁移到多账号库，原文件改名 .old")
        except Exception:
            pass

    show_local_info()

    # 老版自启命令（python.exe 带黑框）自动换成静默方式
    try:
        refresh_autostart_entry()
    except Exception:
        pass

    # 单独打开设置面板：改完直接退出
    if settings_mode:
        rc = -1
        if _gui_available():
            rc = settings_gui(settings, accounts, cfg)
        if rc != 0:
            # 图形界面起不来（没装 tkinter / 没有桌面）
            if NO_CONSOLE:
                # 这种时候是 pythonw 拉起来的，没有控制台，
                # 再走文字版等于什么都不显示，等于黑屏消失。
                alert(u"设置窗口打不开。\n\n"
                      u"多半是没装 tkinter，或者这台电脑没有图形桌面。\n"
                      u"先双击「启动.cmd」再试一次。")
            else:
                settings_ui(settings, accounts, cfg)
        log("INFO", u"设置面板已退出")
        return 0

    # 账号：此刻还在父进程，有控制台就能把话说清楚
    username, password = prepare_account(accounts, settings, cfg,
                                         always_ask=not (autostart_mode or panel_mode
                                                         or headless_mode))
    if not username:
        alert(u"还没有可用的上网账号，程序没法登录。\n\n"
              u"先双击「启动.cmd」，它会问你一次账号和密码。\n"
              u"存好之后，开机自启才有效。")
        return 5

    # 设置面板里的覆盖项优先
    if settings.get("check_interval"):
        cfg["check_interval"] = str(clamp_interval(settings.get("check_interval")))
    if settings.get("speed_test") != -1:
        cfg["speed_test"] = "1" if settings.get("speed_test") else "0"

    # ================================================================
    # 第二步：确认一切就绪，才脱壳进后台
    # ================================================================
    if ((autostart_mode or panel_mode) and not headless_mode
            and not no_detach and not show_panel_mode):
        child_args = [a for a in raw_argv
                      if a.lower() not in ("--no-detach", "--foreground")]
        detach_state = detach_to_background(child_args)
        if detach_state == DETACH_OK:
            try:
                if sys.stdin is not None and sys.stdin.isatty():
                    print(u"")
                    print(u"  已经在后台跑起来了，这个窗口可以直接关。")
                    print(u"")
            except Exception:
                pass
            return 0
        if detach_state == DETACH_FAIL:
            # 真失败了才打扰用户；DETACH_SKIP 是正常情况，不弹任何东西
            alert(u"没能转入后台（原因见 auth.log）。\n\n"
                  u"这次改为在当前窗口运行：窗口关掉，程序就没了。")
            log("WARN", u"脱壳失败，已降级为前台运行")

    # ================================================================
    # 第三步：抢单实例，正式跑
    # ================================================================
    if not acquire_single_instance():
        # 【修 v9.6】--headless 是融合面板拉起来的"无窗口"实例。
        # 如果这里还去 poke_running_instance()，它会把占着锁的那个旧实例
        # 唤醒并弹出它自己的面板 —— 用户看到的就是"点一下又冒出一个窗"，
        # 正好是这轮要消灭的东西。所以 headless 抢不到锁就直接认输，
        # 只写一行日志让上层知道"已经有实例在跑"，绝不叫醒任何窗口。
        if headless_mode:
            log("WARN", u"已有石斧实例在运行（单实例互斥体被占），本 headless 实例退出")
            try:
                print(u"  [石斧] 已有实例在运行，本实例退出（不弹窗）")
            except Exception:
                pass
            return 0
        # 抢不到互斥体，先确认那个"占着锁的"是真活着还是僵尸。
        # 以前是直接写个 wake.request 就退出，结果遇到僵尸进程时：
        # 用户双击 → 本进程秒退 → 界面没出来 → 反复双击都没反应，
        # 而那个僵尸既杀不掉也不响应，看起来就像程序彻底坏了。
        alive = poke_running_instance(wait=3.0)
        if alive:
            log("INFO", u"已有实例在运行（已确认在线），已发送唤醒请求，本进程退出")
            try:
                if sys.stdin is not None and sys.stdin.isatty():
                    print(u"")
                    print(u"  程序已经在后台运行了，已帮你把它叫出来。")
                    print(u"  如果没看到窗口，点一下右下角的骷髅图标。")
                    print(u"")
            except Exception:
                pass
            return 0
        # 对方不回应 —— 判定僵尸，强行清场后自己接管
        log("WARN", u"检测到残留实例没有响应，判定为僵尸进程，开始清理")
        killed = kill_stale_instances()
        if killed:
            log("WARN", u"已结束僵尸进程: %s" % ", ".join(str(x) for x in killed))
            time.sleep(0.8)
        else:
            log("WARN", u"没找到可清理的残留进程，继续尝试启动")
            time.sleep(0.3)
        try:
            if sys.stdin is not None and sys.stdin.isatty():
                print(u"")
                print(u"  发现上次的进程卡死了，已经清掉，正在重新启动。")
                print(u"")
        except Exception:
            pass

    if headless_mode:
        # 无窗口模式：不建 Tk、不建托盘，日志全部走 stdout 给融合面板读。
        log("INFO", u"无窗口模式（--headless）：日志回显到融合面板")
        client = PortalClient(cfg, username=username, password=password)
        client.attach_settings(settings)
        client.accounts_store = accounts
        client.on_first_login_ok = None
        try:
            client.run()
        except KeyboardInterrupt:
            return 0
        return 0

    if autostart_mode:
        log("INFO", u"开机自启模式：无控制台，托盘常驻")
        wait_network_ready(120)

    if autostart_mode or panel_mode:
        return run_background(cfg, username, password, settings, accounts,
                              force_show=show_panel_mode)

    client = PortalClient(cfg, username=username, password=password)
    client.attach_settings(settings)
    client.accounts_store = accounts
    client.on_first_login_ok = lambda: ask_autostart_once(settings)
    client.run()
    return 0


if __name__ == "__main__":
    exit_code = 0
    try:
        exit_code = main()
    except SystemExit:
        raise
    except BaseException as _exc:
        dump_crash(_exc)
        try:
            alert(u"程序出错了：%s\n\n详细记录已写到：\n%s"
                  % (_exc, CRASH_FILE))
        except Exception:
            pass
        exit_code = 1

    if not isinstance(exit_code, int):
        exit_code = 0

    # 非正常退出时留住窗口（双击运行时尤其重要，绝不闪退）
    if exit_code:
        try:
            time.sleep(1)
        except Exception:
            pass
        try:
            if sys.stdin is not None and sys.stdin.isatty():
                input(u"\n按回车键退出...")
        except Exception:
            pass

    sys.exit(exit_code)
