# -*- coding: utf-8 -*-
u"""匿名者 · Wi-Fi 安全连接 + Portal 认证调度模块（v9.25）

设计目标（交接单 A-J）：
  * 只补 Wi-Fi 连接、Portal 三重探测、认证调度、可信 AP 记录和退避这一层；
  * 不替换现有认证核心：run_once(..., login_callback=...) 优先复用调用方逻辑；
  * 不碰现有账号 DPAPI/ANV4 存储：校园网账号密码由调用方解密后传入；
  * 不新建托盘/自启项，不修改 MAC，不绕过计费；
  * 只用标准库 + Windows 自带 netsh（不 ctypes 调 wlanapi，不实现 WPA3/802.1X）。

安全提醒：
  * Wi-Fi 密码（wifi_password）与校园网账号密码（account/password）是两回事；
  * 本模块日志不打印任何密码；
  * 只有“认证成功（或引擎明确报告已在线）且 Portal 复验 ONLINE”后才写 known_aps.json；
  * 首次使用白名单为空时默认允许一次 TOFU（首次信任），成功复验后才落盘；
    如不接受首次信任，把 allow_first_time 设为 false 并预先配置可信 BSSID。
"""
from __future__ import print_function

import copy
import html as _html
import inspect
import json
import os
import random
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, asdict, field
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape as _xml_escape


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PACKAGE_VERSION = u"1.0.0"

DEFAULT_SSID_KEYWORDS = [u"campus", u"edu", u"student", u"dorm", u"wlan", u"school"]
DEFAULT_WEIGHTS = {"rssi": 0.4, "band": 0.2, "trust": 0.4}
DEFAULT_BACKOFF = [10, 20, 40, 60]

DEFAULT_CONFIG = {
    "target_ssids": [],
    "ssid_auto_keywords": list(DEFAULT_SSID_KEYWORDS),
    "reject_visual_clone": True,
    "interface": "",
    "wifi_password": "",
    "reject_untrusted_ap": True,
    "allow_first_time": True,
    "ap_score_weights": dict(DEFAULT_WEIGHTS),
    "max_ap_attempts": 3,
    "disable_autoswitch": True,
    "portal_delay_seconds": 25,
    "probe_url": "http://connect.rom.miui.com/generate_204",
    "engine": "auto",
    "whitelist_file": "known_aps.json",
    "backoff_seconds": list(DEFAULT_BACKOFF),
    # 以下为工程化扩展项（有默认值，不要求用户填写）
    "wifi_connect_timeout": 20.0,
    "portal_timeout": 6.0,
    "portal_max_bytes": 65536,
    "portal_url": "",
    # v9.26：已经能上网但当前连的是手机热点/别的 Wi-Fi 时，只要扫描到目标校园网，
    # 仍切回校园网并完成 Portal 登录；如当前就是目标 SSID 则绝不折腾 Wi-Fi。
    "prefer_campus_when_online": True,
}

STOP_KEYWORDS = (
    u"密码错误", u"密码不正确", u"用户名不存在", u"账号不存在",
    u"欠费", u"余额不足", u"停机", u"已被锁定", u"超过", u"上限",
    u"设备数", u"绑定", u"认证失败",
    "password error", "invalid password", "wrong password",
    "user not found", "account not found", "insufficient balance",
    "locked", "device limit", "authentication failed",
)
ONLINE_KEYWORDS = (
    u"已在线", u"已在别处", u"已登录",
    "already online", "already logged in", "already login",
)
RETRY_KEYWORDS = (
    u"繁忙", u"超时", u"服务器错误", u"系统繁忙", u"服务不可用",
    "busy", "timeout", "timed out", "server error", "temporarily unavailable",
    "500", "502", "503", "504",
)


class WifiGuardError(Exception):
    pass


@dataclass
class AuthResult:
    ok: bool
    engine: str = ""
    message: str = ""
    code: str = ""

    def to_dict(self):
        return {"ok": bool(self.ok), "engine": self.engine,
                "message": self.message, "code": self.code}


@dataclass
class RunReport:
    wifi: Optional[dict] = None
    portal: Optional[dict] = None
    auth: Optional[dict] = None
    verified_online: bool = False
    message: str = ""
    time: str = ""

    def to_dict(self):
        return asdict(self)


# ======================================================================
# 基础工具 / 日志
# ======================================================================
def _log(log_func, msg):
    if log_func is None:
        return
    try:
        log_func(u"%s" % msg)
    except Exception:
        try:
            log_func("INFO", u"%s" % msg)
        except Exception:
            pass


def _now_str():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _short(text, limit=200):
    return re.sub(r"\s+", " ", u"%s" % (text or "")).strip()[:limit]


def _as_bool(v, default=False):
    if isinstance(v, bool):
        return v
    if v is None:
        return default
    return str(v).strip().lower() in ("1", "true", "yes", "on", "enable", "enabled")


def _as_int(v, default):
    try:
        return int(v)
    except Exception:
        return default


def _as_float(v, default):
    try:
        return float(v)
    except Exception:
        return default


# ======================================================================
# 模块 A：netsh 封装（Win10/11 多编码回退、两级解析）
# ======================================================================
_POLL_INTERVAL = 0.5
_clock = time.monotonic
_sleep = time.sleep


def decode_netsh(raw):
    u"""netsh 输出解码：中文 Windows 常见 GBK/GB18030，英文/UTF-8 环境是 UTF-8。

    顺序很重要：先严格 UTF-8，成功就不再试 GB18030（后者几乎什么字节都能解）。
    再试 GB18030、cp936、mbcs 与系统首选编码，最后才 replace。
    """
    if isinstance(raw, str):
        return raw
    if not raw:
        return u""
    encs = ["utf-8-sig", "utf-8", "gb18030", "cp936"]
    try:
        pref = __import__("locale").getpreferredencoding(False)
        if pref:
            encs.append(pref)
    except Exception:
        pass
    if os.name == "nt":
        encs.append("mbcs")
    seen = set()
    for enc in encs:
        key = str(enc).lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError, TypeError):
            continue
    return raw.decode("utf-8", "replace")


def _run_netsh(args, timeout=25):
    u"""执行 netsh wlan <args>，返回 (returncode, 解码后的文本)。"""
    cmd = ["netsh", "wlan"] + list(args)
    kw = {"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT,
          "stdin": subprocess.DEVNULL, "timeout": timeout}
    if os.name == "nt":
        kw["creationflags"] = 0x08000000   # CREATE_NO_WINDOW
    try:
        cp = subprocess.run(cmd, **kw)
        return int(cp.returncode), decode_netsh(cp.stdout or b"")
    except FileNotFoundError:
        return 127, u"找不到 netsh 命令"
    except subprocess.TimeoutExpired:
        return 124, u"netsh 执行超时"
    except Exception as e:
        return 1, u"netsh 执行异常: %s" % e


_FIELD_LINE_RE = re.compile(r"^\s*([^:：]+?)\s*[:：]\s*(.*?)\s*$")
_SSID_HEAD_RE = re.compile(r"^\s*SSID\s+\d+\s*[:：]\s*(.*?)\s*$", re.I)
_BSSID_HEAD_RE = re.compile(
    r"^\s*BSSID\s+\d+\s*[:：]\s*([0-9A-Fa-f]{2}(?:[:\-][0-9A-Fa-f]{2}){5})\s*$", re.I)


def _key_norm(s):
    return re.sub(r"[\s_]+", "", (s or "")).lower()


def _field_from_line(line):
    m = _FIELD_LINE_RE.match(line)
    if not m:
        return None, None
    return _key_norm(m.group(1)), m.group(2).strip()


def _parse_interface_blocks(text):
    blocks = []
    cur = None
    for line in (text or "").splitlines():
        k, v = _field_from_line(line)
        if k is None:
            continue
        if k in ("name", u"名称"):
            if cur is not None:
                blocks.append(cur)
            cur = {"name": v}
        elif cur is not None:
            cur[k] = v
    if cur is not None:
        blocks.append(cur)
    return blocks


def _norm_bssid(s):
    return (u"%s" % (s or "")).strip().lower().replace("-", ":")


def get_wifi_interfaces():
    u"""返回无线接口名列表。"""
    rc, text = _run_netsh(["show", "interfaces"])
    if rc != 0 and not text:
        return []
    return [b["name"] for b in _parse_interface_blocks(text) if b.get("name")]


def _is_connected_state(state):
    s = (state or "").strip().lower()
    if not s:
        return False
    if "disconnected" in s or "未连接" in s or u"已断开" in s or u"断开连接" in s:
        return False
    return ("connected" in s or u"已连接" in s or u"已連線" in s
            or "已連" in s)


def _is_disconnected_state(state):
    u"""明确处于断开/尚未关联状态；空状态也视为未连上。"""
    s = (state or "").strip().lower()
    if not s:
        return True
    if u"正在连接" in s or "connecting" in s or "associating" in s or u"正在验证" in s:
        return False
    return ("disconnected" in s or "未连接" in s or u"已断开" in s
            or u"断开连接" in s or u"未連線" in s)


def get_interface_status(interface):
    u"""返回 {state, ssid, bssid}；bssid 来自 AP BSSID/BSSID 字段。"""
    rc, text = _run_netsh(["show", "interfaces"])
    out = {"state": "", "ssid": "", "bssid": ""}
    blocks = _parse_interface_blocks(text)
    chosen = None
    for b in blocks:
        if not interface or (b.get("name") or "").strip().lower() == interface.strip().lower():
            chosen = b
            break
    if not chosen:
        return out
    state = chosen.get("state", chosen.get(u"状态", ""))
    ssid = chosen.get("ssid", "")
    bssid = chosen.get("apbssid", chosen.get("bssid", ""))
    out["state"] = (state or "").strip()
    out["ssid"] = (ssid or "").strip()
    out["bssid"] = _norm_bssid(bssid)
    return out


def detect_connection_medium():
    u"""判断当前默认上网通道：有线/其它 vs Wi-Fi。

    返回 {"kind":"wifi"/"wired"/"none", "interface":..., "ssid":..., "bssid":..., "reason":...}
    首次运行只有 Wi-Fi 需要选择目标校园网 SSID；网线/其它上行直接忽略自动 Wi-Fi 连接。
    """
    wifi_ifaces = []
    try:
        wifi_ifaces = get_wifi_interfaces()
    except Exception:
        wifi_ifaces = []
    connected = []
    for name in wifi_ifaces:
        try:
            st = get_interface_status(name)
            if _is_connected_state(st.get("state", "")):
                connected.append((name, st))
        except Exception:
            pass
    local_ip = ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(0.3)
            s.connect(("223.5.5.5", 80))
            local_ip = s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        local_ip = ""
    if local_ip and wifi_ifaces:
        try:
            import psutil
            target = local_ip.lower()
            wifi_low = {x.strip().lower() for x in wifi_ifaces}
            for name, addrs in psutil.net_if_addrs().items():
                for a in addrs:
                    if (getattr(a, "address", "") or "").lower() == target:
                        if name.strip().lower() in wifi_low:
                            st = get_interface_status(name)
                            return {"kind": "wifi", "interface": name,
                                    "ssid": st.get("ssid", ""), "bssid": st.get("bssid", ""),
                                    "reason": "默认路由出口在无线网卡 %s" % name}
                        return {"kind": "wired", "interface": name, "ssid": "", "bssid": "",
                                "reason": "默认路由出口在非 Wi-Fi 网卡 %s" % name}
        except Exception:
            pass
    if connected:
        name, st = connected[0]
        return {"kind": "wifi", "interface": name, "ssid": st.get("ssid", ""),
                "bssid": st.get("bssid", ""), "reason": "无线网卡已连接 %s" % name}
    if not wifi_ifaces:
        return {"kind": "wired" if local_ip else "none", "interface": "", "ssid": "", "bssid": "",
                "reason": "未检测到无线网卡" + (u"（有线/其它上行可忽略 Wi-Fi）" if local_ip else "")}
    return {"kind": "none", "interface": wifi_ifaces[0], "ssid": "", "bssid": "",
            "reason": "无线网卡存在但当前未连接 Wi-Fi，且未检测到可用默认上行"}


def get_interface_ipv4(interface):
    u"""取指定无线接口已分配的 IPv4；169.254/127 不算就绪。无 psutil/未分配返回空串。"""
    try:
        import psutil
        for a in psutil.net_if_addrs().get(interface, []):
            if getattr(a, "family", None) == socket.AF_INET:
                ip = (getattr(a, "address", "") or "").strip()
                if ip and not ip.startswith(("169.254.", "127.")):
                    return ip
    except Exception:
        pass
    return u""


def _band_for(channel, radio):
    ch = _as_int(channel, 0)
    if ch > 14:
        return "5"
    rt = (radio or "").lower()
    if ch == 0 and any(x in rt for x in ("802.11a", "802.11ac")):
        return "5"
    return "2.4"


def scan_aps():
    u"""扫描（读取 netsh 缓存）并两级解析 SSID 块 -> BSSID 子块 -> AP 列表。

    每项：{ssid, bssid, rssi(0~100), band("2.4"/"5"), channel}
    禁止跨 SSID 全局抓 BSSID：本函数按当前 SSID 上下文解析，切换 SSID 时清空 BSSID 上下文。
    """
    rc, text = _run_netsh(["show", "networks", "mode=bssid"])
    if rc != 0 and not text:
        return []
    aps = []
    cur_ssid = None
    cur_ap = None

    def flush():
        nonlocal cur_ap
        if cur_ap is not None:
            cur_ap["band"] = _band_for(cur_ap.get("channel", 0), cur_ap.pop("_radio", ""))
            aps.append(cur_ap)
            cur_ap = None

    for line in (text or "").splitlines():
        m = _SSID_HEAD_RE.match(line)
        if m:
            flush()
            cur_ssid = _html.unescape(m.group(1).strip())
            continue
        m = _BSSID_HEAD_RE.match(line)
        if m and cur_ssid is not None:
            flush()
            cur_ap = {"ssid": cur_ssid, "bssid": _norm_bssid(m.group(1)),
                      "rssi": 0, "band": "2.4", "channel": 0, "_radio": ""}
            continue
        if cur_ap is None:
            continue
        k, v = _field_from_line(line)
        if k is None:
            continue
        if k in ("signal", u"信号"):
            mm = re.search(r"(\d+)", v)
            if mm:
                cur_ap["rssi"] = max(0, min(100, int(mm.group(1))))
        elif k in ("radiotype", u"无线电类型"):
            cur_ap["_radio"] = v
        elif k in ("channel", u"频道", u"通道"):
            mm = re.search(r"(\d+)", v)
            if mm:
                cur_ap["channel"] = int(mm.group(1))
    flush()
    return [ap for ap in aps if ap.get("bssid")]


def is_admin():
    u"""当前进程是否具备管理员令牌。非 Windows 或查询失败返回 False。"""
    if os.name != "nt":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _wlan_profile_xml(ssid, password):
    u"""生成 WPA2-PSK/AES 的 WLANProfile XML，SSID/密码做 XML 转义。"""
    s = _xml_escape(u"%s" % ssid)
    p = _xml_escape(u"%s" % password)
    return (
        u'<?xml version="1.0" encoding="UTF-8"?>\n'
        u'<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">\n'
        u'  <name>%s</name>\n'
        u'  <SSIDConfig><SSID><name>%s</name></SSID><nonBroadcast>false</nonBroadcast></SSIDConfig>\n'
        u'  <connectionType>ESS</connectionType>\n'
        u'  <connectionMode>manual</connectionMode>\n'
        u'  <MSM><security><authEncryption>\n'
        u'    <authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX>\n'
        u'  </authEncryption><sharedKey><keyType>passPhrase</keyType><protected>false</protected>'
        u'<keyMaterial>%s</keyMaterial></sharedKey></security></MSM>\n'
        u'</WLANProfile>\n' % (s, s, p)
    )


def connect_wifi(ssid, password, interface, timeout=20):
    u"""连接指定 SSID，返回 (ok, code, msg)。

    password=None/空：使用系统已保存的 profile 直接 connect。
    password 有值：要求管理员，生成临时 WLANProfile XML -> add profile -> 删除临时文件 -> connect。
    超时：仍断开/未连上 -> ASSOC_FAILED；处于连接中或连到了别的 SSID -> TIMEOUT。
    """
    ssid = (ssid or u"").strip()
    if not ssid:
        return False, "INVALID_SSID", u"SSID 不能为空"
    tmp_path = None
    if password:
        if not is_admin():
            return False, "NO_ADMIN", u"写入新 Wi-Fi 需要管理员权限（请以管理员身份运行）"
        try:
            xml = _wlan_profile_xml(ssid, password)
            fd, tmp_path = tempfile.mkstemp(prefix="wifi_guard_", suffix=".xml")
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(xml)
            rc, out = _run_netsh(["add", "profile", "filename=%s" % tmp_path,
                                  "user=current"])
            if rc != 0:
                return False, "PROFILE_FAILED", u"写入 WLAN 配置失败：%s" % _short(out, 140)
        except Exception as e:
            return False, "PROFILE_FAILED", u"生成/写入 WLAN 配置失败：%s" % e
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except Exception:
                    pass
    args = ["connect", "name=%s" % ssid, "ssid=%s" % ssid]
    if interface:
        args.append("interface=%s" % interface)
    try:
        rc, out = _run_netsh(args)
    except Exception as e:
        return False, "CONNECT_FAILED", u"连接命令异常：%s" % e
    if rc != 0:
        return False, "CONNECT_FAILED", u"连接命令失败：%s" % _short(out, 140)

    want_ssid = normalize_ssid(ssid)
    deadline = _clock() + max(0.0, _as_float(timeout, 20.0))
    while True:
        st = get_interface_status(interface)
        if (_is_connected_state(st.get("state", ""))
                and normalize_ssid(st.get("ssid", "")) == want_ssid):
            b = st.get("bssid") or ""
            return True, "CONNECTED", u"已连接到 %s%s" % (ssid, (u" / " + b) if b else u"")
        if _clock() >= deadline:
            break
        _sleep(min(_POLL_INTERVAL, max(0.0, deadline - _clock())))
    st = get_interface_status(interface)
    state = st.get("state", "")
    if _is_connected_state(state):
        # 已关联，但不是目标 SSID，或一直停在关联/认证中
        return False, "TIMEOUT", u"等待目标 SSID 超时（当前状态：%s，SSID：%s）" % (
            state or u"-", st.get("ssid") or u"-")
    if _is_disconnected_state(state):
        return False, "ASSOC_FAILED", u"关联失败或超时：仍处于断开状态（密码错/信号弱/SSID 不存在）"
    return False, "TIMEOUT", u"等待关联超时（当前状态：%s）" % (state or u"-")


def disconnect_wifi(interface):
    args = ["disconnect"]
    if interface:
        args.append("interface=%s" % interface)
    try:
        rc, _ = _run_netsh(args)
        return rc == 0
    except Exception:
        return False


def set_autoswitch(ssid, on):
    u"""设置该 SSID 的 WLAN profile 自动切换开关。on=True -> autoSwitch=yes。"""
    if not ssid:
        return False
    try:
        rc, _ = _run_netsh(["set", "profileparameter", "name=%s" % ssid,
                            "autoSwitch=%s" % ("yes" if on else "no")])
        return rc == 0
    except Exception:
        return False


# ======================================================================
# 模块 B：SSID 安全
# ======================================================================
def normalize_ssid(s):
    u"""NFKC 规范化 + 小写 + 去掉所有空白。"""
    if s is None:
        return u""
    try:
        t = unicodedata.normalize("NFKC", u"%s" % s).lower()
    except Exception:
        t = (u"%s" % s).lower()
    return re.sub(r"\s+", "", t)


_CLONE_MAP = str.maketrans({"0": "o", "o": "0", "1": "l", "l": "1", "i": "1"})


def _clone_skeleton(s):
    # 先把 0/o 归一到 0，把 1/l/i 归一到 1，再比较。
    return normalize_ssid(s).translate(str.maketrans({"o": "0", "l": "1", "i": "1"}))


def is_visual_clone(ssid, targets):
    u"""视觉仿冒判定：精确匹配（规范化后相等）不算仿冒；0/o、1/l/i 互换后相同算仿冒。"""
    ns = normalize_ssid(ssid)
    if not ns or not targets:
        return False
    norm_targets = [normalize_ssid(t) for t in targets if normalize_ssid(t)]
    if ns in norm_targets:
        return False
    sk = _clone_skeleton(ns)
    return any(sk == _clone_skeleton(t) for t in norm_targets)


def infer_target_ssids(aps, keywords):
    u"""target_ssids 为空时按关键词推断目标 SSID（保留原始大小写，去重、按出现顺序）。"""
    kws = [normalize_ssid(k) for k in (keywords or DEFAULT_SSID_KEYWORDS) if normalize_ssid(k)]
    if not kws:
        return []
    out = []
    seen = set()
    for ap in aps or []:
        raw = (ap or {}).get("ssid", u"")
        ns = normalize_ssid(raw)
        if not ns or ns in seen:
            continue
        if any(k in ns for k in kws):
            seen.add(ns)
            out.append(raw)
    return out


# ======================================================================
# 模块 C：BSSID 白名单
# ======================================================================
def load_whitelist(path):
    try:
        if not path or not os.path.isfile(path):
            return {}
        with open(path, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {}
        out = {}
        for ssid, rec in data.items():
            if not isinstance(rec, dict):
                continue
            trusted = []
            for b in rec.get("trusted") or []:
                nb = _norm_bssid(b)
                if nb and nb not in trusted:
                    trusted.append(nb)
            out[u"%s" % ssid] = {"trusted": trusted,
                                 "last_success": rec.get("last_success", "")}
        return out
    except Exception:
        return {}


def save_whitelist(path, wl):
    try:
        parent = os.path.dirname(os.path.abspath(path))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            json.dump(wl or {}, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)
        return True
    except Exception:
        return False


def trusted_bssids_for(wl, ssid):
    if not isinstance(wl, dict) or not ssid:
        return []
    rec = wl.get(ssid)
    if rec is None:
        ns = normalize_ssid(ssid)
        for k, v in wl.items():
            if normalize_ssid(k) == ns:
                rec = v
                break
    if not isinstance(rec, dict):
        return []
    return [_norm_bssid(b) for b in (rec.get("trusted") or []) if _norm_bssid(b)]


def add_trusted_bssid(wl, ssid, bssid):
    if not isinstance(wl, dict):
        raise TypeError("whitelist must be dict")
    b = _norm_bssid(bssid)
    if not ssid or not b:
        return wl
    rec = wl.get(ssid)
    if not isinstance(rec, dict):
        rec = {"trusted": [], "last_success": ""}
    trusted = [_norm_bssid(x) for x in (rec.get("trusted") or []) if _norm_bssid(x)]
    if b not in trusted:
        trusted.append(b)
    wl[ssid] = {"trusted": trusted, "last_success": _now_str()}
    return wl


# ======================================================================
# 模块 D：AP 评分
# ======================================================================
def score_ap(ap, weights=None, trusted=None):
    w = dict(DEFAULT_WEIGHTS)
    if isinstance(weights, dict):
        for k in ("rssi", "band", "trust"):
            if k in weights:
                try:
                    w[k] = float(weights[k])
                except Exception:
                    pass
    rssi = max(0.0, min(100.0, _as_float((ap or {}).get("rssi"), 0.0)))
    rssi_norm = rssi / 100.0
    band_score = 1.0 if str((ap or {}).get("band", "")) == "5" else 0.6
    tr = {_norm_bssid(x) for x in (trusted or [])}
    trust_score = 1.0 if _norm_bssid((ap or {}).get("bssid", "")) in tr else 0.3
    return w["rssi"] * rssi_norm + w["band"] * band_score + w["trust"] * trust_score


# ======================================================================
# 模块 E：Portal 探测（三重校验，禁止自动跟随重定向）
# ======================================================================
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_PORTAL_BODY_HINTS = (u"认证", u"登录", "portal", "eportal", "srun", "ruijie")


def _portal_body_hint(text):
    low = (text or "").lower()
    for k in _PORTAL_BODY_HINTS:
        if k in low:
            return k
    return ""


def detect_portal(probe_url, timeout=6.0):
    u"""三重校验：204 空正文=ONLINE；3xx=PORTAL(location)；200 认证关键词=PORTAL；其余 ONLINE。

    必须 allow_redirects=False：302 被自动跟随后可能返回 200 门户页，但探测结果必须是 PORTAL。
    """
    if not probe_url:
        return {"status": "NO_NETWORK", "detail": u"probe_url 为空", "location": ""}
    opener = urllib.request.build_opener(_NoRedirect())
    req = urllib.request.Request(probe_url, headers={
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36",
        "Cache-Control": "no-cache",
    })
    code, headers, raw = 0, None, b""
    try:
        resp = opener.open(req, timeout=max(0.5, _as_float(timeout, 6.0)))
        try:
            code = getattr(resp, "status", None) or resp.getcode() or 0
            headers = resp.headers
            raw = resp.read(65536) or b""
        finally:
            try:
                resp.close()
            except Exception:
                pass
    except urllib.error.HTTPError as e:
        code = int(e.code or 0)
        headers = e.headers
        try:
            raw = e.read(65536) or b""
        except Exception:
            raw = b""
        finally:
            try:
                e.close()
            except Exception:
                pass
    except Exception as e:
        return {"status": "NO_NETWORK", "detail": u"探测失败：%s" % _short(e, 140),
                "location": ""}
    loc = ""
    try:
        loc = (headers.get("Location", "") if headers is not None else "") or ""
    except Exception:
        loc = ""
    body = decode_netsh(raw) if raw else u""
    if code == 204 and not raw.strip():
        return {"status": "ONLINE", "detail": u"HTTP 204，正文为空", "location": loc}
    if code in (301, 302, 303, 307, 308):
        return {"status": "PORTAL", "detail": u"HTTP %d 重定向到认证页" % code,
                "location": loc}
    if code == 200:
        hint = _portal_body_hint(body)
        if hint:
            return {"status": "PORTAL", "detail": u"HTTP 200，正文命中认证关键词: %s" % hint,
                    "location": loc}
        return {"status": "ONLINE", "detail": u"HTTP 200，未发现认证页特征", "location": loc}
    if 200 <= code < 400:
        return {"status": "ONLINE", "detail": u"HTTP %d，网络可用" % code, "location": loc}
    return {"status": "NO_NETWORK", "detail": u"HTTP %s" % (code or u"0"), "location": loc}


# ======================================================================
# 模块 F：认证引擎
# ======================================================================
class _HttpSession(object):
    def __init__(self, timeout=8.0):
        import http.cookiejar
        self.timeout = _as_float(timeout, 8.0)
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))

    def request(self, url, data=None, method=None, headers=None, timeout=None):
        h = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                           "(KHTML, like Gecko) Chrome/124.0 Safari/537.36",
             "Accept": "text/html,application/json,*/*;q=0.8",
             "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"}
        if headers:
            h.update(headers)
        req = urllib.request.Request(url, data=data, headers=h, method=method)
        to = self.timeout if timeout is None else _as_float(timeout, self.timeout)
        try:
            with self.opener.open(req, timeout=to) as r:
                return int(r.getcode() or 0), r.geturl(), r.headers, r.read()
        except urllib.error.HTTPError as e:
            try:
                raw = e.read() or b""
            except Exception:
                raw = b""
            finally:
                try:
                    e.close()
                except Exception:
                    pass
            return int(e.code or 0), e.geturl() or url, e.headers, raw

    def get(self, url, timeout=None):
        return self.request(url, timeout=timeout)

    def post_form(self, url, fields, timeout=None, headers=None):
        body = urllib.parse.urlencode(fields).encode("utf-8")
        h = {"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}
        if headers:
            h.update(headers)
        return self.request(url, data=body, method="POST", headers=h, timeout=timeout)


def _decode_http(raw):
    if not raw:
        return u""
    if isinstance(raw, str):
        return raw
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", "replace")


def _extract_json_obj(text):
    if not text:
        return None
    s = text.strip()
    try:
        v = json.loads(s)
        return v if isinstance(v, dict) else None
    except Exception:
        pass
    i, j = s.find("{"), s.rfind("}")
    if i >= 0 and j > i:
        try:
            v = json.loads(s[i:j + 1])
            return v if isinstance(v, dict) else None
        except Exception:
            return None
    return None


def _ci_get(d, names):
    if not isinstance(d, dict):
        return None
    low = {str(k).lower(): v for k, v in d.items()}
    for n in names:
        if n.lower() in low:
            return low[n.lower()]
    return None


def _as_hex_int(value, exponent=False):
    if isinstance(value, int):
        return value if value > 0 else None
    if value is None:
        return None
    s = re.sub(r"[\s:]", "", str(value).strip().lower())
    if s.startswith("0x"):
        s = s[2:]
    if not s or not re.fullmatch(r"[0-9a-f]+", s):
        return None
    try:
        if exponent and s == "65537":
            # 少数门户把指数写成十进制字符串 65537，而非十六进制 10001
            return 65537
        n = int(s, 16)
        return n if n > 0 else None
    except Exception:
        return None


def extract_rsa_params(data):
    u"""从 pageInfo JSON 兼容提取 RSA 模数/指数。取不到返回 None。"""
    if not isinstance(data, dict):
        return None
    containers = [data]
    for k in ("data", "result", "publicKeyInfo", "publicKey"):
        v = _ci_get(data, [k])
        if isinstance(v, dict):
            containers.append(v)
    mod_names = ["publicKeyModulus", "modulus", "pubkey", "publicKey",
                 "publicKeyMod", "pkModulus", "rsaModulus", "n"]
    exp_names = ["publicKeyExponent", "publicexponent", "exponent",
                 "pubkeyExponent", "publicExponent", "e"]
    for c in containers:
        mod_v = _ci_get(c, mod_names)
        exp_v = _ci_get(c, exp_names)
        if isinstance(mod_v, dict):
            exp_v = exp_v or _ci_get(mod_v, exp_names)
            mod_v = _ci_get(mod_v, mod_names)
        # 有些接口把整个公钥放在 publicKey 对象里：{modulus, exponent}
        pk = _ci_get(c, ["publicKey"])
        if isinstance(pk, dict):
            mod_v = mod_v if isinstance(mod_v, str) else (_ci_get(pk, mod_names) or mod_v)
            exp_v = _ci_get(pk, exp_names) or exp_v
        n = _as_hex_int(mod_v, exponent=False)
        e = _as_hex_int(exp_v, exponent=True)
        if n and e:
            return n, e
    return None


def rsa_encrypt_pkcs1v15(message, modulus, exponent, randbytes=os.urandom):
    u"""手写 RSAES-PKCS1-v1_5 加密（不依赖 cryptography）。

    EM = 0x00 || 0x02 || PS(非零随机字节 >=8) || 0x00 || M；c = EM^e mod n。
    """
    if isinstance(message, str):
        message = message.encode("utf-8")
    n = int(modulus)
    e = int(exponent)
    if n <= 0 or e <= 0:
        raise ValueError("invalid RSA key")
    k = (n.bit_length() + 7) // 8
    if len(message) > k - 11:
        raise ValueError("message too long for RSA key")
    ps_len = k - len(message) - 3
    ps = bytearray()
    while len(ps) < ps_len:
        for b in randbytes(max(ps_len * 2, 32)):
            if b != 0:
                ps.append(b)
                if len(ps) == ps_len:
                    break
    em = b"\x00\x02" + bytes(ps) + b"\x00" + message
    c = pow(int.from_bytes(em, "big"), e, n)
    return c.to_bytes(k, "big")


def local_mac():
    try:
        n = uuid.getnode()
        return ":".join("%02X" % ((n >> (8 * i)) & 0xff) for i in range(5, -1, -1))
    except Exception:
        return "00:00:00:00:00:00"


def _body_success(body):
    low = (body or "").lower()
    return any(k in low for k in ("success", u"成功", "loginsucc", u"登录成功"))


class RuijieEngine(object):
    name = "ruijie"

    def __init__(self, timeout=8.0, session=None):
        self.timeout = timeout
        self.http = session or _HttpSession(timeout)
        self.last_encrypted = None

    @staticmethod
    def extract_query_string(html_text, page_url=""):
        m = re.search(r'queryString\s*[:=]\s*["\']([^"\']+)["\']', html_text or "", re.I)
        if m:
            return _html.unescape(m.group(1))
        try:
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(page_url).query)
            if q.get("queryString"):
                return q["queryString"][0]
        except Exception:
            pass
        return ""

    def login(self, portal_url, username, password, cfg=None, log_func=None):
        cfg = cfg or {}
        mac = (cfg.get("client_mac") or local_mac()).upper()
        try:
            code, final_url, _h, raw = self.http.get(portal_url)
            html_text = _decode_http(raw)
            if code >= 400 and not html_text:
                return AuthResult(False, self.name, u"打开认证页失败：HTTP %d" % code, "PAGE_FAIL")
            query = self.extract_query_string(html_text, final_url or portal_url)
            if not query:
                return AuthResult(False, self.name, u"认证页未找到 queryString", "NO_QUERY")
            base = urllib.parse.urljoin(final_url or portal_url, "/eportal/InterFace.do")
            pageinfo_url = base + "?" + urllib.parse.urlencode(
                {"method": "pageInfo", "queryString": query})
            code, _u, _h, raw = self.http.get(pageinfo_url)
            text = _decode_http(raw)
            data = _extract_json_obj(text)
            if code != 200 or data is None:
                return AuthResult(False, self.name,
                                  u"pageInfo 响应异常：HTTP %d %s" % (code, _short(text, 100)),
                                  "PAGEINFO_FAIL")
            q2 = _ci_get(data, ["queryString"])
            if q2:
                query = u"%s" % q2
            rsa = extract_rsa_params(data)
            password_encrypt = False
            pwd_field = password
            if rsa:
                try:
                    msg = (u"%s>%s" % (password, mac)).encode("utf-8")
                    cipher = rsa_encrypt_pkcs1v15(msg, rsa[0], rsa[1])
                    pwd_field = cipher.hex()
                    password_encrypt = True
                except Exception as e:
                    _log(log_func, u"[锐捷] RSA 加密失败，降级明文提交：%s" % e)
            else:
                _log(log_func, u"[锐捷] pageInfo 未返回 RSA 公钥，降级明文提交")
            self.last_encrypted = password_encrypt
            fields = {
                "userId": username, "password": pwd_field, "service": "",
                "queryString": query, "operatorPwd": "", "operatorUserId": "",
                "validcode": "", "passwordEncrypt": "true" if password_encrypt else "false",
            }
            login_url = base + "?" + urllib.parse.urlencode({"method": "login"})
            code, _u, _h, raw = self.http.post_form(
                login_url, fields, headers={"Referer": final_url or portal_url})
            body = _decode_http(raw)
            js = _extract_json_obj(body)
            result = ""
            msg = ""
            if js:
                result = u"%s" % (_ci_get(js, ["result"]) or "")
                msg = u"%s" % (_ci_get(js, ["message", "msg", "error", "reason"]) or "")
            ok = result.strip().lower() == "success" or _body_success(body)
            if not msg:
                msg = result or _short(body, 180)
            if ok and not result:
                result = "success"
            return AuthResult(ok, self.name, msg, result)
        except Exception as e:
            return AuthResult(False, self.name, u"锐捷认证异常：%s" % e, "EXCEPTION")


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.cur = None

    def handle_starttag(self, tag, attrs):
        tag = (tag or "").lower()
        d = {str(k).lower(): (v if v is not None else "") for k, v in attrs}
        if tag == "form":
            self.cur = {"action": d.get("action", ""), "method": d.get("method", "get"),
                        "inputs": []}
            self.forms.append(self.cur)
        elif tag in ("input", "button", "select", "textarea") and self.cur is not None:
            name = d.get("name", "")
            if name:
                self.cur["inputs"].append({"name": name,
                                           "type": d.get("type", "text").lower(),
                                           "value": d.get("value", "")})

    def handle_endtag(self, tag):
        if (tag or "").lower() == "form":
            self.cur = None


class GenericFormEngine(object):
    name = "generic"

    def __init__(self, timeout=8.0, session=None):
        self.timeout = timeout
        self.http = session or _HttpSession(timeout)

    def _pick_form(self, html_text):
        p = _FormParser()
        try:
            p.feed(html_text or "")
        except Exception:
            return None, None, None
        target = None
        for f in p.forms:
            if any(i["type"] == "password" for i in f["inputs"]):
                target = f
                break
        if target is None and p.forms:
            target = p.forms[0]
        if target is None:
            return None, None, None
        pass_field = ""
        user_field = ""
        for i in target["inputs"]:
            n = i["name"].lower()
            if not pass_field and (i["type"] == "password" or "pass" in n or "pwd" in n):
                pass_field = i["name"]
        for i in target["inputs"]:
            n = i["name"].lower()
            if i["name"] == pass_field or i["type"] in ("hidden", "submit", "button",
                                                         "checkbox", "radio", "password"):
                continue
            if any(k in n for k in ("user", "account", "name", "id")):
                user_field = i["name"]
                break
        return target, user_field, pass_field

    def login(self, portal_url, username, password, cfg=None, log_func=None):
        try:
            code, final_url, _h, raw = self.http.get(portal_url)
            html_text = _decode_http(raw)
            form, user_field, pass_field = self._pick_form(html_text)
            if form is None:
                return AuthResult(False, self.name, u"未找到登录表单", "NO_FORM")
            if not user_field or not pass_field:
                return AuthResult(False, self.name,
                                  u"表单缺少账号或密码字段", "NO_FIELDS")
            data = {}
            for i in form["inputs"]:
                if i["type"] in ("submit", "button", "checkbox", "radio", "file"):
                    continue
                data[i["name"]] = i["value"]
            data[user_field] = username
            data[pass_field] = password
            action = urllib.parse.urljoin(final_url or portal_url, form["action"] or "")
            method = (form["method"] or "get").strip().lower()
            if method == "post":
                code, _u, _h, raw = self.http.post_form(action, data,
                                                        headers={"Referer": final_url or portal_url})
            else:
                qs = urllib.parse.urlencode(data)
                sep = "&" if "?" in action else "?"
                code, _u, _h, raw = self.http.get(action + sep + qs)
            body = _decode_http(raw)
            ok = _body_success(body)
            msg = u"登录成功" if ok else _short(body, 180)
            return AuthResult(ok, self.name, msg, "OK" if ok else "FAIL")
        except Exception as e:
            return AuthResult(False, self.name, u"通用表单认证异常：%s" % e, "EXCEPTION")


SRUN_EXTERNAL = "srun-external"


def _portal_text(portal, cfg=None):
    parts = []
    if isinstance(portal, dict):
        parts += [u"%s" % (portal.get("location") or ""), u"%s" % (portal.get("detail") or ""),
                  u"%s" % (portal.get("url") or "")]
    else:
        parts.append(u"%s" % (portal or ""))
    if cfg:
        parts.append(u"%s" % (cfg.get("portal_url") or ""))
    return " ".join(parts).lower()


def choose_engine(portal, cfg=None):
    u"""auto：eportal/ruijie→RuijieEngine；srun/深澜→注入的 srun_engine（或标记）；其它→GenericFormEngine。"""
    cfg = cfg or {}
    mode = str(cfg.get("engine", "auto") or "auto").strip().lower()
    if mode in ("ruijie", "eportal"):
        return RuijieEngine()
    if mode in ("generic", "form"):
        return GenericFormEngine()
    if mode in ("srun", "deepblue"):
        return cfg.get("srun_engine") or cfg.get("srun_login") or SRUN_EXTERNAL
    text = _portal_text(portal, cfg)
    if "eportal" in text or "ruijie" in text or u"锐捷" in text:
        return RuijieEngine()
    if "srun" in text or u"深澜" in text:
        return cfg.get("srun_engine") or cfg.get("srun_login") or SRUN_EXTERNAL
    return GenericFormEngine()


# ======================================================================
# 模块 G：可中断倒计时
# ======================================================================
def countdown(seconds, log_func=None, stop_event=None):
    u"""每 0.1s 检查 stop_event；日志只在开始与每过 5 秒各落一行。True=走完，False=中断。"""
    try:
        total = float(seconds)
    except Exception:
        total = 0.0
    if total <= 0:
        return not (stop_event is not None and stop_event.is_set())
    deadline = _clock() + total
    last_bucket = -1
    while True:
        if stop_event is not None and stop_event.is_set():
            return False
        remain = deadline - _clock()
        if remain <= 0:
            return True
        # v9.33：按“已等待秒数 / 5”分桶，每 5 秒最多一条日志；不再每秒灌日志。
        # 用已等待时间分桶而不是对剩余秒数取模，避免浮点抖动跳过整 5 秒的打点。
        elapsed = max(0.0, total - remain)
        bucket = int((elapsed + 1e-6) // 5.0)
        if bucket != last_bucket:
            last_bucket = bucket
            secs = max(1, int(remain + 0.999))      # 向上取整显示“还有几秒”
            _log(log_func, u"[检测到弹窗] %ds 后自动登录" % secs)
        _sleep(min(0.1, remain))


# ======================================================================
# 模块 H：失败分类
# ======================================================================
def classify_auth_message(msg):
    s = (u"%s" % (msg or "")).strip().lower()
    if not s:
        return "RETRY"
    if any(k.lower() in s for k in ONLINE_KEYWORDS):
        return "ONLINE"
    if any(k.lower() in s for k in STOP_KEYWORDS):
        return "STOP"
    if any(k.lower() in s for k in RETRY_KEYWORDS):
        return "RETRY"
    return "RETRY"


# ======================================================================
# 模块 I：主流程 run_once
# ======================================================================
def _coerce_auth_result(value, engine_name="callback"):
    if isinstance(value, AuthResult):
        return value
    if isinstance(value, dict):
        return AuthResult(bool(value.get("ok")), u"%s" % (value.get("engine") or engine_name),
                          u"%s" % (value.get("message", "")), u"%s" % (value.get("code", "")))
    if isinstance(value, (tuple, list)) and len(value) >= 2:
        return AuthResult(bool(value[0]), engine_name, u"%s" % value[1], "")
    if isinstance(value, bool):
        return AuthResult(value, engine_name, u"认证成功" if value else u"认证失败",
                          "OK" if value else "FAIL")
    return AuthResult(False, engine_name, u"认证回调返回值无法识别", "BAD_RETURN")


def _invoke_callback(cb, ctx):
    try:
        sig = inspect.signature(cb)
        params = list(sig.parameters.values())
        if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params):
            return cb(**ctx)
        kwargs = {}
        for p in params:
            if p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                          inspect.Parameter.KEYWORD_ONLY) and p.name in ctx:
                kwargs[p.name] = ctx[p.name]
        return cb(**kwargs)
    except (ValueError, TypeError) as e:
        # 内置函数/签名不可读时最后尝试一次全 kwargs；TypeError 也可能来自回调内部，
        # 为避免误吞，调用方会把异常转成失败结果并带上文本。
        raise


def _invoke_engine(engine, portal_url, username, password, cfg, log_func):
    if engine == SRUN_EXTERNAL or engine is None:
        return AuthResult(False, "srun", u"检测到深澜 Portal，但未注入现有 Srun 认证核心", "NO_SRUN_CORE")
    if isinstance(engine, (RuijieEngine, GenericFormEngine)):
        return engine.login(portal_url, username, password, cfg=cfg, log_func=log_func)
    if callable(engine) and not hasattr(engine, "login"):
        ctx = {"portal": {"location": portal_url, "detail": str(engine)}, "portal_url": portal_url,
               "username": username, "password": password, "config": cfg,
               "log_func": log_func, "stop_event": None}
        return _coerce_auth_result(_invoke_callback(engine, ctx), "external")
    if hasattr(engine, "login"):
        ctx = {"portal": {"location": portal_url}, "portal_url": portal_url,
               "username": username, "password": password, "config": cfg,
               "log_func": log_func, "stop_event": None}
        try:
            sig = inspect.signature(engine.login)
            params = list(sig.parameters.values())
            kwargs = {}
            for p in params:
                if p.kind == inspect.Parameter.VAR_KEYWORD:
                    kwargs = ctx
                    kwargs["cfg"] = cfg
                    break
                if p.name in ctx:
                    kwargs[p.name] = ctx[p.name]
                elif p.name == "cfg":
                    kwargs[p.name] = cfg
            if not kwargs and not any(p.kind in (inspect.Parameter.VAR_POSITIONAL,
                                                 inspect.Parameter.VAR_KEYWORD) for p in params):
                return _coerce_auth_result(engine.login(username, password), "external")
            return _coerce_auth_result(engine.login(**kwargs), "external")
        except Exception as e:
            return AuthResult(False, "external", u"外部引擎异常：%s" % e, "EXCEPTION")
    return AuthResult(False, "external", u"无法识别的认证引擎", "BAD_ENGINE")


def _wait_seconds(seconds, stop_event=None):
    end = _clock() + max(0.0, _as_float(seconds, 0.0))
    while True:
        if stop_event is not None and stop_event.is_set():
            return False
        remain = end - _clock()
        if remain <= 0:
            return True
        _sleep(min(0.1, remain))


def _resolve_path(path, cfg):
    base = cfg.get("whitelist_dir") or BASE_DIR
    p = path or "known_aps.json"
    if not os.path.isabs(p):
        p = os.path.join(base, p)
    return os.path.normpath(p)


def _merge_config(config):
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if isinstance(config, dict):
        for k, v in config.items():
            if k == "ap_score_weights" and isinstance(v, dict):
                cfg[k].update(v)
            else:
                cfg[k] = copy.deepcopy(v)
    return cfg


def _report(wifi=None, portal=None, auth=None, verified=False, message=""):
    return RunReport(wifi=wifi, portal=portal,
                     auth=(auth.to_dict() if isinstance(auth, AuthResult) else auth),
                     verified_online=bool(verified), message=u"%s" % (message or ""),
                     time=_now_str())


def _auth_msg(auth):
    if isinstance(auth, AuthResult):
        return auth.message
    if isinstance(auth, dict):
        return u"%s" % (auth.get("message") or "")
    return u""


def run_once(config, log_func=None, login_callback=None, stop_event=None):
    u"""执行一次完整调度，固定顺序：Portal 探测 → 接口 → 扫描 → 优选 → 连接/锁定 → 倒计时 → 认证 → 复验。"""
    cfg = _merge_config(config)
    probe_url = cfg.get("probe_url")
    probe_timeout = _as_float(cfg.get("portal_timeout"), 6.0)
    username = u"%s" % (cfg.get("account") or cfg.get("username") or "")
    password = u"%s" % (cfg.get("password") or "")
    wl_path = _resolve_path(cfg.get("whitelist_file"), cfg)

    # 1) Portal 探测（三重校验）
    portal = detect_portal(probe_url, timeout=probe_timeout)
    was_online = (portal.get("status") == "ONLINE")
    portal_confirmed = (portal.get("status") == "PORTAL")
    prefer_campus = _as_bool(cfg.get("prefer_campus_when_online"), True)
    if was_online and not prefer_campus:
        _log(log_func, u"[Wi-Fi Guard] 已在线：%s，无需操作 Wi-Fi" % portal.get("detail", ""))
        return _report(None, portal, None, True, u"当前已联网，跳过自动认证（已在线，无需连接 Wi-Fi）")

    # 2) 无线接口
    interfaces = get_wifi_interfaces()
    if not interfaces:
        if was_online:
            return _report(None, portal, None, True, u"当前在线（未发现无线接口），保留现有网络")
        return _report(None, portal, None, False, u"未找到无线接口")
    want_iface = (u"%s" % (cfg.get("interface") or "")).strip()
    if want_iface:
        match = [x for x in interfaces if x.strip().lower() == want_iface.lower()]
        if not match:
            return _report(None, portal, None, False,
                           u"未找到指定无线接口：%s" % want_iface)
        interface = match[0]
    else:
        interface = interfaces[0]
    _log(log_func, u"[Wi-Fi Guard] 使用无线接口：%s" % interface)
    if stop_event is not None and stop_event.is_set():
        return _report(None, portal, None, False, u"已取消")
    current_ssid, current_bssid = u"", u""
    current_wifi = None
    configured = [u"%s" % x for x in (cfg.get("target_ssids") or []) if u"%s" % x]
    # v9.33：无论 Portal 探测结果如何都先读当前真实关联状态，避免“Windows 已连上目标网，
    # 但开机 DNS 尚未就绪→探测 NO_NETWORK→Guard 误以为没连而把好连接断开重连”。
    st0 = get_interface_status(interface)
    if _is_connected_state(st0.get("state", "")):
        current_ssid = u"%s" % (st0.get("ssid") or "")
        current_bssid = _norm_bssid(st0.get("bssid", ""))
        current_wifi = {"ssid": current_ssid, "bssid": current_bssid, "ok": True}
    # 当前已关联的就是配置的目标 SSID，且探测暂时 NO_NETWORK：判定为“网络未就绪”而不是离线。
    # 不扫描、不重连、不认证；等待本机 IPv4 与 Portal/DNS 就绪（默认最多 10 秒）。
    if (portal.get("status") == "NO_NETWORK" and current_ssid and configured
            and normalize_ssid(current_ssid) in {normalize_ssid(t) for t in configured}):
        _log(log_func, u"[Wi-Fi Guard] 当前已关联目标 %s，但网络尚未就绪：%s；不重连，等待 IP/DNS 生效"
             % (current_ssid, portal.get("detail", "")))
        ready_to = time.monotonic() + max(0.0, _as_float(cfg.get("assoc_ready_timeout"), 10.0))
        got_ip = u""
        while time.monotonic() < ready_to:
            if stop_event is not None and stop_event.is_set():
                return _report(current_wifi, portal, None, False, u"已取消")
            ip = get_interface_ipv4(interface)
            if ip:
                got_ip = ip
                portal = detect_portal(probe_url, timeout=min(probe_timeout, 3.0))
                if portal.get("status") in ("ONLINE", "PORTAL"):
                    break
            if not _wait_seconds(0.8, stop_event):
                return _report(current_wifi, portal, None, False, u"已取消")
        was_online = (portal.get("status") == "ONLINE")
        portal_confirmed = (portal.get("status") == "PORTAL")
        if was_online:
            _log(log_func, u"[Wi-Fi Guard] 关联就绪：已取得 IPv4 且 204 通过，无需重连/扫描")
            return _report(current_wifi, portal, None, True,
                           u"已在线且当前就是目标校园网（关联就绪后直接确认，无需重连）")
        if portal.get("status") == "NO_NETWORK":
            _log(log_func, u"[Wi-Fi Guard] 关联后 %.0fs 内仍未就绪（IP=%s，%s）；不重连，稍后重试"
                 % (_as_float(cfg.get("assoc_ready_timeout"), 10.0), u"已获取" if got_ip else u"未获取",
                    portal.get("detail", "")))
            return _report(current_wifi, portal, None, False,
                           u"网络未就绪：已关联目标 WiFi，等待 IP/DNS 生效，暂不重连/认证")
    if was_online:
        if not current_ssid:
            return _report(None, portal, None, True, u"当前在线（Wi-Fi 未连接），保留现有网络")
        if configured and normalize_ssid(current_ssid) in {normalize_ssid(t) for t in configured}:
            _log(log_func, u"[Wi-Fi Guard] 已在线且当前就是目标校园网 %s，不切换 Wi-Fi" % current_ssid)
            return _report(current_wifi, portal, None, True,
                           u"已在线且当前就是目标校园网，无需切换 Wi-Fi")
    if portal_confirmed and current_ssid:
        _log(log_func, u"[Wi-Fi Guard] 已确认 Portal 认证环境（%s），当前连接 %s；"
             u"无需绑定 target_ssids，直接使用当前网络认证" % (portal.get("detail", ""), current_ssid))

    # 3) 目标判定：Portal 已确认时，当前已连接 Wi-Fi 就是认证目标，target_ssids 不是前置条件。
    portal_direct = bool(portal_confirmed and current_ssid and current_bssid)
    if portal_direct:
        targets = [current_ssid]
        aps = [{"ssid": current_ssid, "bssid": current_bssid, "rssi": 60,
                "band": "5", "channel": 0}]
        _log(log_func, u"[Wi-Fi Guard] 跳过校园网 SSID 绑定/扫描：Portal 已确认，直接认证当前网络 %s"
             % current_ssid)
    else:
        try:
            aps = scan_aps()
        except Exception as e:
            if was_online:
                return _report(current_wifi, portal, None, True,
                               u"当前已联网但扫描失败：普通网络或上游可能已认证，保留现有网络（%s）" % e)
            return _report(None, portal, None, False, u"Wi-Fi 扫描失败：%s" % e)
        if not aps:
            if was_online:
                return _report(current_wifi, portal, None, True,
                               u"当前已联网（普通网络/上游可能已认证），未扫描到 Wi-Fi 列表，保留现有网络")
            return _report(None, portal, None, False, u"未扫描到可用 Wi-Fi")
        if configured:
            targets = configured
        else:
            targets = infer_target_ssids(aps, cfg.get("ssid_auto_keywords") or DEFAULT_SSID_KEYWORDS)
            if targets:
                _log(log_func, u"[Wi-Fi Guard] 按关键词推断目标 SSID：%s" % u"、".join(targets))
            elif was_online:
                _log(log_func, u"[Wi-Fi Guard] 当前已联网（SSID=%s）：普通网络或上游可能已完成认证，跳过自动认证"
                     % current_ssid)
                return _report(current_wifi, portal, None, True,
                               u"当前已联网（%s）：普通网络或上游可能已完成认证，跳过自动认证" % current_ssid)
            else:
                detail = u"未发现目标 SSID" if not portal_confirmed else u"Portal 未与当前 Wi-Fi 关联"
                _log(log_func, u"[Wi-Fi Guard] 未绑定目标 SSID（%s）；未确认可发送认证包的 Portal，暂不发送认证包" % detail)
                return _report(None, portal, None, False,
                               u"未确认目标认证环境，暂不发送认证包（%s；仅发现：%s）"
                               % (detail, u"、".join(sorted({a.get("ssid") or u"(隐藏)" for a in aps}))))
    norm_targets = {normalize_ssid(t) for t in targets if normalize_ssid(t)}
    if was_online and normalize_ssid(current_ssid) in norm_targets:
        _log(log_func, u"[Wi-Fi Guard] 已在线且当前就是目标校园网 %s，不切换 Wi-Fi" % current_ssid)
        return _report(current_wifi, portal, None, True,
                       u"已在线且当前就是目标校园网，无需切换 Wi-Fi")
    if was_online:
        _log(log_func, u"[Wi-Fi Guard] 当前在线来自非目标网络 %s，扫描到目标校园网，准备自动切回"
             % current_ssid)
    reject_clone = _as_bool(cfg.get("reject_visual_clone"), True)

    # 4) 过滤候选：目标 SSID + 非视觉仿冒
    wl = load_whitelist(wl_path)
    candidates = []
    seen_ap = set()
    for ap in aps:
        ssid = u"%s" % (ap.get("ssid") or "")
        bssid = _norm_bssid(ap.get("bssid"))
        if not ssid or not bssid or (normalize_ssid(ssid), bssid) in seen_ap:
            continue
        if reject_clone and is_visual_clone(ssid, targets):
            _log(log_func, u"[Wi-Fi Guard] 拒绝视觉仿冒热点：%s（%s）" % (ssid, bssid))
            continue
        if normalize_ssid(ssid) not in norm_targets:
            continue
        seen_ap.add((normalize_ssid(ssid), bssid))
        ap2 = dict(ap)
        ap2["bssid"] = bssid
        candidates.append(ap2)
    if not candidates:
        if was_online:
            _log(log_func, u"[Wi-Fi Guard] 当前已联网（SSID=%s）：普通网络或上游可能已完成认证，"
                 u"目标校园网暂不可见，保留现有网络" % current_ssid)
            return _report(current_wifi, portal, None, True,
                           u"当前已联网（%s）：普通网络或上游可能已完成认证，跳过自动认证并保留现有网络" % current_ssid)
        if portal_confirmed and current_ssid:
            return _report(current_wifi or {"ssid": current_ssid, "bssid": current_bssid, "ok": True},
                           portal, None, False,
                           u"已确认 Portal 但当前接口信息不完整，暂不发送认证包")
        return _report(None, portal, None, False,
                       u"未确认目标认证环境，暂不发送认证包（目标 SSID 不可用或仅有视觉仿冒热点）")

    # 5) 白名单 + 评分排序
    weights = cfg.get("ap_score_weights") or DEFAULT_WEIGHTS
    max_attempts = max(1, _as_int(cfg.get("max_ap_attempts"), 3))
    reject_untrusted = _as_bool(cfg.get("reject_untrusted_ap"), True)
    allow_first = _as_bool(cfg.get("allow_first_time"), True)
    ranked = []
    for ap in candidates:
        trusted = trusted_bssids_for(wl, ap["ssid"])
        ap["_trusted"] = ap["bssid"] in trusted
        if reject_untrusted and not ap["_trusted"]:
            if not allow_first:
                _log(log_func, u"[Wi-Fi Guard] %s 该 BSSID 不在白名单且禁止首次信任，跳过 %s"
                     % (ap["ssid"], ap["bssid"]))
                continue
            if trusted:
                # v9.32：同一校园 SSID 常有多个 BSSID（不同楼栋/2.4G/5G）。
                # 旧逻辑只要已有任一可信 BSSID 就把新 BSSID 当仿冒拒绝，导致换 AP 后永远不连。
                _log(log_func, u"[Wi-Fi Guard] %s 新 BSSID（%s）尚未在白名单：允许首次验证，成功后记录"
                     % (ap["ssid"], ap["bssid"]))
            else:
                _log(log_func, u"[Wi-Fi Guard] %s 首次接入：该 SSID 白名单为空，验证成功后才记录 %s"
                     % (ap["ssid"], ap["bssid"]))
        ap["_score"] = score_ap(ap, weights, trusted)
        ranked.append(ap)
    ranked.sort(key=lambda a: (a["_score"], _as_float(a.get("rssi"), 0),
                               a.get("_trusted", False)), reverse=True)
    ranked = ranked[:max_attempts]
    if not ranked:
        return _report(None, portal, None, False, u"没有可尝试的可信 AP")
    _log(log_func, u"[Wi-Fi Guard] 候选 AP（最多尝试 %d 个）：%s"
         % (max_attempts, u"；".join("%s[%s] 分数 %.3f" % (a["ssid"], a["bssid"], a["_score"])
                                     for a in ranked)))

    wifi_password = cfg.get("wifi_password") or None
    delay = _as_float(cfg.get("portal_delay_seconds"), 25.0)
    connect_timeout = _as_float(cfg.get("wifi_connect_timeout"), 20.0)
    last_wifi = None
    last_portal = portal
    last_auth = None
    last_msg = u"全部候选 AP 均失败"

    def record_success(ap):
        add_trusted_bssid(wl, ap["ssid"], ap["bssid"])
        if not save_whitelist(wl_path, wl):
            _log(log_func, u"[Wi-Fi Guard] 警告：可信 AP 已确认，但写入 %s 失败" % wl_path)

    # 6) 逐个尝试
    for ap in ranked:
        if stop_event is not None and stop_event.is_set():
            return _report(last_wifi, last_portal, last_auth, False, u"已取消")
        ssid, bssid = ap["ssid"], ap["bssid"]
        _log(log_func, u"[Wi-Fi Guard] 尝试连接 %s / %s（rssi=%s, band=%s）"
             % (ssid, bssid, ap.get("rssi"), ap.get("band")))
        # b) 连接
        already_current = bool(portal_direct and normalize_ssid(ssid) == normalize_ssid(current_ssid)
                               and bssid == current_bssid)
        if already_current:
            ok, code, msg = True, "CURRENT_NETWORK", u"当前已连接该网络，无需重连"
            _log(log_func, u"[Wi-Fi Guard] 当前已连接 %s，直接进入 Portal 认证（不重连、不换网）" % ssid)
        else:
            ok, code, msg = connect_wifi(ssid, wifi_password, interface,
                                         timeout=connect_timeout)
        last_wifi = {"ssid": ssid, "bssid": bssid, "ok": bool(ok)}
        if not ok:
            last_msg = u"%s：%s" % (code, msg)
            _log(log_func, u"[Wi-Fi Guard] 连接未成功 [%s] %s" % (code, msg))
            if code == "NO_ADMIN":
                return _report(last_wifi, last_portal, last_auth, False, msg)
            if code == "INVALID_SSID":
                continue
            continue
        # c) 等 1.5s 后核对实际 BSSID
        if not already_current and not _wait_seconds(1.5, stop_event):
            return _report(last_wifi, last_portal, last_auth, False, u"已取消")
        st = get_interface_status(interface)
        actual_b = _norm_bssid(st.get("bssid"))
        actual_s = st.get("ssid") or ""
        if (not _is_connected_state(st.get("state", ""))
                or actual_b != bssid or normalize_ssid(actual_s) != normalize_ssid(ssid)):
            last_msg = u"实际关联 AP 与候选不符（期望 %s，实际 %s / %s），已断开" % (
                bssid, actual_b or u"-", actual_s or u"-")
            _log(log_func, u"[Wi-Fi Guard] " + last_msg)
            disconnect_wifi(interface)
            last_wifi["ok"] = False
            continue
        last_wifi["ok"] = True
        # d) 锁定该 SSID profile，关 autoSwitch
        if _as_bool(cfg.get("disable_autoswitch"), True):
            if not set_autoswitch(ssid, False):
                _log(log_func, u"[Wi-Fi Guard] 警告：关闭 %s 的 autoSwitch 失败" % ssid)
        # e) 连接后再探测
        portal2 = detect_portal(probe_url, timeout=probe_timeout)
        last_portal = portal2
        if portal2.get("status") == "ONLINE":
            record_success(ap)
            _log(log_func, u"[Wi-Fi Guard] 连接 %s（%s）后 204 通过，已记录可信 AP"
                 % (ssid, bssid))
            return _report(last_wifi, portal2, None, True,
                           u"已连接到可信 AP 且网络在线")
        if portal2.get("status") != "PORTAL":
            last_msg = u"连接后 Portal 探测失败：%s" % portal2.get("detail", "")
            _log(log_func, u"[Wi-Fi Guard] " + last_msg)
            continue
        # f) 可中断倒计时
        if stop_event is not None and stop_event.is_set():
            return _report(last_wifi, portal2, None, False, u"已取消")
        if delay > 0:
            finished = countdown(delay, log_func=log_func, stop_event=stop_event)
            if not finished:
                return _report(last_wifi, portal2, None, False, u"倒计时被中断")
        # g) 认证：login_callback 优先；否则 choose_engine + Ruijie→Generic 回退
        portal_url = (portal2.get("location") or cfg.get("portal_url")
                      or probe_url)
        auth = None
        used_engine = None
        eng = None
        try:
            if login_callback is not None:
                ctx = {"portal": portal2, "portal_url": portal_url,
                       "username": username, "password": password,
                       "log_func": log_func, "config": cfg, "stop_event": stop_event}
                auth = _coerce_auth_result(_invoke_callback(login_callback, ctx), "callback")
                used_engine = "callback"
            else:
                eng = choose_engine(portal2, cfg)
                used_engine = (eng.name if hasattr(eng, "name") else
                               ("srun" if eng == SRUN_EXTERNAL else type(eng).__name__))
                auth = _invoke_engine(eng, portal_url, username, password, cfg, log_func)
        except Exception as e:
            auth = AuthResult(False, used_engine or "callback", u"认证调用异常：%s" % e, "EXCEPTION")
        last_auth = auth
        _log(log_func, u"[Wi-Fi Guard] 认证结果 [%s] %s：%s"
             % (auth.engine, u"成功" if auth.ok else u"失败", _short(auth.message, 160)))
        # Ruijie 失败且分类 RETRY → GenericFormEngine 再试一次
        if (not auth.ok and login_callback is None
                and isinstance(eng, RuijieEngine)
                and classify_auth_message(auth.message) == "RETRY"):
            _log(log_func, u"[Wi-Fi Guard] 锐捷通道失败且属于可重试错误，切换 GenericFormEngine 兜底")
            try:
                auth2 = GenericFormEngine(timeout=_as_float(cfg.get("http_timeout"), 8.0)).login(
                    portal_url, username, password, cfg=cfg, log_func=log_func)
            except Exception as e:
                auth2 = AuthResult(False, "generic", u"通用表单引擎异常：%s" % e, "EXCEPTION")
            auth = auth2
            last_auth = auth
            _log(log_func, u"[Wi-Fi Guard] 兜底认证结果 [%s] %s：%s"
                 % (auth.engine, u"成功" if auth.ok else u"失败", _short(auth.message, 160)))
        # h) 分类 + 204 复验
        if auth.ok:
            verify2 = detect_portal(probe_url, timeout=probe_timeout)
            last_portal = verify2
            if verify2.get("status") == "ONLINE":
                record_success(ap)
                _log(log_func, u"[Wi-Fi Guard] 认证成功且 204 复验通过，记录可信 AP %s" % bssid)
                return _report(last_wifi, verify2, auth, True, u"认证成功且 204 复验通过")
            last_msg = u"认证成功但 204 复验未通过：%s" % verify2.get("detail", "")
            _log(log_func, u"[Wi-Fi Guard] " + last_msg)
            continue
        cls = classify_auth_message(auth.message)
        if cls == "ONLINE":
            verify2 = detect_portal(probe_url, timeout=probe_timeout)
            last_portal = verify2
            if verify2.get("status") == "ONLINE":
                record_success(ap)
                return _report(last_wifi, verify2, auth, True,
                               u"引擎报告已在线，204 复验通过")
            last_msg = u"引擎报告已在线但 204 复验未通过：%s" % verify2.get("detail", "")
            _log(log_func, u"[Wi-Fi Guard] " + last_msg)
            continue
        if cls == "STOP":
            _log(log_func, u"[Wi-Fi Guard] 账号侧错误 STOP，立刻停止重试：%s" % auth.message)
            return _report(last_wifi, last_portal, auth, False, auth.message or u"认证失败（STOP）")
        # RETRY → 换下一个 AP
        last_msg = auth.message or u"认证暂时失败（RETRY）"
        _log(log_func, u"[Wi-Fi Guard] 可重试失败，准备换下一个 AP：%s" % _short(last_msg, 120))
    return _report(last_wifi, last_portal, last_auth, False, last_msg)


# ======================================================================
# 模块 J：退避
# ======================================================================
def backoff_seconds(attempt, base=10, cap=60):
    u"""指数退避 10/20/40/60 封顶 + 0~3 秒随机抖动。attempt 从 0 开始。"""
    try:
        a = max(0, int(attempt))
    except Exception:
        a = 0
    try:
        b = float(base)
        c = float(cap)
        wait = min(c, b * (2 ** a))
    except Exception:
        wait = 10.0
    return float(wait + random.uniform(0.0, 3.0))


# ======================================================================
# 配置读写 / CLI 小工具
# ======================================================================
def load_config(path=None):
    u"""读取 JSON 配置并与 DEFAULT_CONFIG 合并（不修改传入的 schema）。"""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg["enabled"] = False
    p = path or os.path.join(BASE_DIR, "wifi_guard.json")
    try:
        if p and os.path.isfile(p):
            with open(p, "r", encoding="utf-8-sig") as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                for k, v in raw.items():
                    cfg[k] = v
    except Exception:
        pass
    return cfg


def save_config(path, cfg):
    data = {k: v for k, v in (cfg or {}).items() if k in DEFAULT_CONFIG or k == "enabled"}
    try:
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        return True
    except Exception:
        return False


__all__ = [name for name in globals() if not name.startswith("_")]
