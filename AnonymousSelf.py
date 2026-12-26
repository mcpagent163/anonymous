# -*- coding: utf-8 -*-
u"""
匿名者 · 上网助手 —— 石斧「自助管理」只读查询 + 判型诊断（v9.21）

从 zax_self_client.py 搬进来的能力，改了两件事：
  1. 传输层换成 urllib + http.cookiejar，**不引入 requests** ——
     融合层现在的依赖只有 psutil，为了查一次在线设备多挂一个包不值得。
  2. 把"看输出对号入座"那张表写成了可执行的判定，跑完直接给结论和下一步，
     不用人去对着表猜。

==============================================================================
三条硬边界（别越）
==============================================================================
· 只查自己。所有请求的 accountId 都来自本机配置，不做枚举、不做遍历。
· 登录失败重试间隔 >= RETRY_GAP(30s)。撞上石斧的风控是锁号，
  比"查不到数据"严重一个量级。
· **只读**。石斧自助页里 "强制下线""修改套餐""停复机" 都是 POST 一个
  action 就生效的，误触的代价是断网。本模块的端点表里一个写操作都不包含。

==============================================================================
判型为什么分三种而不是两种
==============================================================================
  old     旧版 bossWeb /self SPA：/self/tologin.do 返回含 errcode 的 JSON
  new     新版 v3：/api/portal/user/*，Bearer 令牌，登录页含
          portalLegacyParams 或 /portal/webauth
  unknown 两者都不成立 —— 最常见的原因是**打到了没认证的页面**：
          校园网没登录时，任何 URL 都会被 302 到认证页，你拿到的是
          认证页的 HTML，自然既没有 errcode 也没有 portalLegacyParams。
          所以 unknown 不是"新版"，是"你没连上网或者地址填错了"。
"""

import base64
import hashlib
import http.cookiejar
import io
import json
import os
import shutil
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")

# 两次登录尝试之间的最小间隔。石斧的限流是按 IP + 账号算的，
# 30 秒以内连发两次，第二次大概率直接给 "请求太频繁"。
RETRY_GAP = 30.0

# 【v9.21】会话复用。这是"验证码"问题的真正解法：
# 验证码只在 login.do 出现，而 login.do 只在"没有有效会话"时才需要。
# 把登录成功后的 Cookie 存下来，下次先拿它去打 getonline.do：
#   通了  -> 整条登录链路都不走，验证码自然也不需要
#   不通  -> 才走完整登录，这时候才可能需要验证码
# 也就是说：一切正常的话，验证码一辈子只需要输第一次。
#
# 安全说明：这个文件里是会话 Cookie，等同"临时钥匙"。
# 权限写 600，不上传、不打包（打包脚本已排除 self_session.json）。
SESSION_FILE = "self_session.json"
SESSION_TTL = 6 * 3600.0        # 超过 6 小时就不必再试，直接重登（省一次请求）

# 用量 / 费用端点候选。只读，全是 get。
USAGE_ENDPOINTS = (
    "/self/getusage.do",
    "/self/getusagetime.do",
    "/self/getflow.do",
    "/self/getfee.do",
    "/self/getbalance.do",
    "/self/getbill.do",
    "/self/getaccountinfo.do",
    "/self/getuserinfo.do",
)

# v9.27：从学校当前实际自助 SPA（bossWeb，/self/index.html）静态前端确认过的只读端点。
# 这些是“查自己”的接口；绝不调用 kickonline / clearusermac / changepassword 等写操作。
CHART_ENDPOINT = "/self/getindexchart.do"       # baseUseVo + baseChartVo（流量/时长/图表）
BASEINFO_ENDPOINT = "/self/getbaseinfo.do"     # baseMessageVo / authMessageVo / bindingMessageVo
BILLDETAIL_ENDPOINT = "/self/getbilldetail.do"  # 上网清单（分页）
INDEXINFO_ENDPOINT = "/self/getindexinfo.do"    # 首页账号概要

# ---------------------------------------------------------------------------
# 对号入座表
#   key      -> (结论, 含义, 你该做什么)
#   判定顺序见 diagnose()，从上往下第一个命中的就是答案。
# ---------------------------------------------------------------------------
VERDICTS = {
    "old_ok": (
        u"成功：你学校是旧版门户",
        u"判型 old，且拿到了在线设备列表。onlineTime 就是本次上线时刻。",
        u"直接使用。本次在线时长 = 当前时间 - onlineTime。",
    ),
    "ep_hit": (
        u"查询成功：已获取流量/时长与自助明细",
        u"已验证 bossWeb 只读端点：getindexchart / getbaseinfo / getbilldetail / getonline。",
        u"下方已整理流量用量、当前周期、在线设备（IP/MAC）与上网清单；只读查询，不执行下线/改密等写操作。",
    ),
    "ep_miss": (
        u"候选端点均未命中",
        u"八个常见名字都不存在 —— 你学校的用量接口是私有命名。",
        u"走浏览器 F12 采样：登录自助页 → 打开「用量/费用」→ Network 里找那个 JSON。",
    ),
    "new_portal": (
        u"新版门户 / 无法判型",
        u"新版走 /api/portal/user/* 加 Bearer 令牌，旧流程的 .do 端点一个都不通。",
        u"别硬跑旧流程。先 POST /portal/webauth/auth 拿 result.token，再查 onlineUsers。",
    ),
    "session_dead": (
        u"会话断了",
        u"验证码为空、或者返回 errcode=-1 / 「请重新登录」。",
        u"重新跑一次即可。连续两次都这样，说明 Cookie 没被复用（检查 cookiejar）。",
    ),
    "bad_password": (
        u"自助登录失败：账号或密码错误",
        u"服务器返回 errcode=1 /「密码错误」。会话与验证码已送达，但密码校验未通过。",
        u"确认账号密码与 Portal 登录一致（明文密码由石斧库解密后按自助网页同样规则做 MD5）；若最近改过密码请先在匿名者更新账号。",
    ),
    "captcha_wrong": (
        u"验证码错误或已过期",
        u"服务器明确提示验证码不匹配；验证码与当前 Cookie 会话、时间绑定，且通常只能用一次。",
        u"重新点「开始查询」获取新的验证码图，尽快人工输入；不要复用旧图或别的会话的码。",
    ),
    "rate_limit": (
        u"撞限流了",
        u"服务端返回「请求太频繁」或 HTTP 429。",
        u"等 30 秒以上再跑。别连点 —— 连点是锁号的最快方式。",
    ),
    "http_fail": (
        u"连不上自助页",
        u"TCP 都建不起来，或者被重定向到了认证页。",
        u"确认已连上校园网、自助页地址（协议 + IP + 端口）填对了。",
    ),
}


# v9.21 新增：把"未知网关"这类响应单独拎出来。
# 用户踩过这个坑：把「域名/webauth.do?」当自助页填进去，
# 返回的是"未知网关，请检查接入设备是否配置正确"，而不是登录表单。
# 这不是"新版门户"，也不是"没连上网"，是**地址填错了**，
# 必须单独给一条结论，否则会被误判成 new_portal 去折腾令牌方案。
VERDICTS["not_self"] = (
    u"地址填错了：这是认证入口，不是自助管理页",
    u"返回的是「未知网关，请检查接入设备是否配置正确」这类网关报错。"
    u"/webauth.do 是认证下发入口，浏览器访问它必然报网关错误。",
    u"把地址改成自助管理的根地址：如果认证地址是 1.1.1.1，"
    u"自助页通常也是 http://1.1.1.1（不带端口、不带任何子路径）。"
    u"填域名也行，但要填域名本身，别带 /webauth.do、/self/index.html 这些尾巴。"
)


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


class Net(object):
    u"""带 Cookie 的最小 HTTP 客户端。一个实例 = 一个会话。

    v9.21：可以挂一个会话文件。挂了之后构造时自动把旧 Cookie 灌进来，
    这样同一个 base 的第二次查询不需要重新登录。
    """

    def __init__(self, base, timeout=10.0, session_file=None):
        self.base = (base or u"").rstrip("/")
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))
        self.session_file = session_file
        self.session_age = None      # 旧会话已存在多久（秒）；没用旧会话则 None
        if session_file:
            self._load_session()
        self.headers = {
            "Accept": "application/json, text/plain, */*",
            "User-Agent": UA,
            "Origin": self.base,
            "Referer": self.base + "/self/index.html",
        }
        self.last_err = u""
        self.last_status = 0

    def _req(self, path, payload=None, method="POST", timeout=None):
        url = self.base + path
        data = None
        hdrs = dict(self.headers)
        if payload is not None or method == "POST":
            data = json.dumps(payload if payload is not None else {}).encode("utf-8")
            hdrs["Content-Type"] = "application/json"     # 表单编码会被回 415
        req = urllib.request.Request(url, data=data, method=method)
        for k, v in hdrs.items():
            req.add_header(k, v)
        try:
            with self.opener.open(req, timeout=timeout or self.timeout) as r:
                raw = r.read()
                self.last_status = getattr(r, "status", 200) or 200
                ctype = r.headers.get("Content-Type", "") or ""
                self.last_err = u""
                return self.last_status, ctype, raw
        except urllib.error.HTTPError as e:
            self.last_status = e.code
            self.last_err = u"HTTP %d" % e.code
            try:
                return e.code, e.headers.get("Content-Type", "") or "", e.read()
            except Exception:
                return e.code, u"", b""
        except Exception as e:
            self.last_status = 0
            self.last_err = u"%s" % e
            return 0, u"", b""

    def post_json(self, path, payload=None, timeout=None):
        u"""返回 (status, dict|None)。非 JSON 一律给 None，绝不猜。"""
        st, ctype, raw = self._req(path, payload, "POST", timeout)
        if not raw:
            return st, None
        if "json" not in ctype.lower():
            # 有服务端返回 json 但 content-type 写成 text/html 的，兜一次
            try:
                return st, json.loads(raw.decode("utf-8", "replace"))
            except Exception:
                return st, None
        try:
            return st, json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            return st, None

    def get_text(self, path, timeout=None):
        st, ctype, raw = self._req(path, None, "GET", timeout)
        return st, raw.decode("utf-8", "replace")

    # -------------------------------------------------- 会话持久化（v9.21）
    def _load_session(self):
        u"""把上次存下来的 Cookie 灌回 jar。

        几个刻意的处理：
          · base 不一致直接不用 —— Cookie 是绑域名/IP 的，
            自助页地址换了（比如从 1.1.1.1 换成域名）就必须重登
          · 过期不读；文件坏了当没有，绝不因为一个缓存文件让整个查询失败
          · 只认 http.cookiejar.Cookie 能构造的字段，多余字段忽略
        """
        try:
            with io.open(self.session_file, "r", encoding="utf-8") as f:
                js = json.load(f)
        except Exception:
            return False
        if not isinstance(js, dict):
            return False
        if (js.get("base") or u"").rstrip("/") != self.base:
            return False
        age = time.time() - float(js.get("saved_at") or 0)
        if age < 0 or age > SESSION_TTL:
            return False
        self.session_age = age
        n = 0
        for c in (js.get("cookies") or []):
            try:
                self.jar.set_cookie(http.cookiejar.Cookie(
                    version=0,
                    name=c["name"], value=c["value"],
                    port=None, port_specified=False,
                    domain=c.get("domain") or u"",
                    domain_specified=bool(c.get("domain")),
                    domain_initial_dot=(c.get("domain") or u"").startswith("."),
                    path=c.get("path") or u"/", path_specified=True,
                    secure=bool(c.get("secure")), expires=None,
                    discard=False, comment=None, comment_url=None,
                    rest={}, rfc2109=False,
                ))
                n += 1
            except Exception:
                continue
        return n > 0

    def save_session(self):
        u"""登录成功后落盘。只存名字和值，不存任何账号密码。"""
        if not self.session_file:
            return False
        rows = []
        try:
            for c in self.jar:
                rows.append({"name": c.name, "value": c.value,
                             "domain": c.domain, "path": c.path,
                             "secure": bool(c.secure)})
        except Exception:
            return False
        if not rows:
            return False
        payload = {"base": self.base, "saved_at": time.time(), "cookies": rows}
        tmp = self.session_file + ".tmp"
        try:
            d = os.path.dirname(os.path.abspath(self.session_file))
            if d and not os.path.isdir(d):
                os.makedirs(d)
            with io.open(tmp, "w", encoding="utf-8") as f:
                f.write(json.dumps(payload, ensure_ascii=False))
            os.replace(tmp, self.session_file)
            try:
                os.chmod(self.session_file, 0o600)   # 等同临时钥匙，别让别的用户读
            except Exception:
                pass
            return True
        except Exception:
            return False

    def drop_session(self):
        u"""会话确认失效时立刻删掉磁盘上的旧 Cookie。

        不删的后果很隐蔽：下次查询还会先拿这个死会话试一次，
        于是每次都多一次无效请求，看起来像"查询变慢了"。
        """
        if not self.session_file:
            return
        try:
            os.remove(self.session_file)
        except Exception:
            pass


class ZaxSelf(object):
    u"""旧版 /self JSON API。一个实例一次会话，用完即弃。"""

    def __init__(self, base, account, password, timeout=10.0, session_file=None):
        self.net = Net(base, timeout, session_file)
        self.account = (account or u"").strip()
        self.password = password or u""
        self.logged = False
        self.captcha_saved = u""       # 存下来的验证码图片路径（没存为空）
        self.last_err = u""
        self._last_try = 0.0

    # ------------------------------------------------------------ 登录
    def fetch_captcha(self):
        u"""第 1 步：拿会话 Cookie 和 base64 PNG 验证码。

        返回 (b64 或 None)。没验证码的学校这里返回 None，后面按空串提交。
        """
        st, j = self.net.post_json("/self/tologin.do", {})
        if not j:
            self.last_err = self.net.last_err or u"tologin.do 没返回 JSON"
            return None
        data = j.get("data") or {}
        return data.get("verifyCode") or None

    @staticmethod
    def password_digest(password):
        u"""与石斧自助 SPA 登录页的 c(password) 完全一致。

        前端 MD5 实现按 charCodeAt(i)&0xff（每字符取 UTF-16 低 8 位）组装字节，
        输出 32 位小写十六进制。ASCII 密码就是标准 md5 hex；中文等字符也不能
        直接按 UTF-8 求 MD5，否则与网页不一致。
        注：这里不是拿 Portal 引擎加密保存的密文去填，而是对解密后的原始密码
        按自助网页自己的算法计算摘要。
        """
        raw = bytes((ord(ch) & 0xff) for ch in (password or u""))
        return hashlib.md5(raw).hexdigest()

    def login(self, captcha="", captcha_cb=None, save_dir=None):
        u"""完整登录。

        captcha    已经知道的验证码文本（可选）
        captcha_cb 回调，签名 cb(png_bytes, path) -> 文本。
                   不传就试 ddddocr；再不行才落盘等人工。
        返回 (ok, msg)
        """
        gap = time.monotonic() - self._last_try
        if self._last_try and gap < RETRY_GAP:
            return False, u"距上次尝试只有 %.0f 秒，等满 %d 秒再登（防锁号）" % (
                gap, int(RETRY_GAP))
        self._last_try = time.monotonic()

        b64 = self.fetch_captcha()
        if not captcha:
            if b64:
                try:
                    png = base64.b64decode(b64)
                except Exception:
                    png = b""
                if png:
                    if captcha_cb is not None:
                        try:
                            captcha = captcha_cb(png, save_dir) or u""
                        except Exception as e:
                            return False, u"取验证码失败：%s" % e
                    else:
                        captcha = _ocr(png)
                    if not captcha and save_dir:
                        p = os.path.join(save_dir, "captcha.png")
                        try:
                            with open(p, "wb") as f:
                                f.write(png)
                            self.captcha_saved = p
                        except Exception:
                            pass
                        return False, u"验证码没认出来，已存 %s，请手动输入" % (
                            self.captcha_saved or u"(写盘失败)")
            else:
                captcha = u""

        st, j = self.net.post_json("/self/login.do", {
            "accountId": self.account,
            "password": self.password_digest(self.password),
            "verifyCode": captcha or u"",
        })
        if not j:
            self.last_err = self.net.last_err or u"login.do 没返回 JSON（多半被重定向到认证页了）"
            return False, self.last_err
        ec = j.get("errcode")
        msg = j.get("errmsg") or u""
        if str(ec) in ("0", "0000"):
            self.logged = True
            # 会话写盘：下次查询就不用再走 login.do，验证码也就不需要了
            self.net.save_session()
            return True, u"登录成功"
        self.last_err = u"%s (errcode=%s)" % (msg or u"未知错误", ec)
        return False, self.last_err

    # -------------------------------------------------- 会话复用（v9.21）
    def alive(self, timeout=6.0):
        u"""旧 Cookie 还有效吗？返回 (True, rows) / (False, None)。

        【为什么拿 getonline.do 当探针】
        它是整个查询里唯一"必然被调用、且无副作用"的端点：
          · errcode == 0 -> 会话活着，还顺手把在线设备拿到了，等于白捡一次请求
          · errcode == -1 / "请重新登录" -> 会话死了，需要重登
          · 压根没返回 JSON -> 不是会话问题，是网络/地址问题，不要误判成死会话
        刻意不拿 tologin.do 探：那个端点本来就会重置会话 Cookie，
        用它探等于自己把旧会话作废，白存了。
        """
        if self.net.session_age is None:
            return False, None          # 没有旧会话，直接走登录
        st, j = self.net.post_json("/self/getonline.do",
                                   {"accountId": self.account}, timeout)
        if not isinstance(j, dict):
            return False, None          # 网络层问题，交给完整登录去报错
        if str(j.get("errcode")) in ("0", "0000"):
            return True, (j.get("rows") or [])
        msg = u"%s (errcode=%s)" % (j.get("errmsg") or u"", j.get("errcode"))
        if _looks_like(msg) == "session_dead" or u"登录" in msg:
            self.net.drop_session()     # 确认死了就删，别下次还白试
        return False, None

    # ------------------------------------------------------------ 只读查询
    def _post(self, path, payload=None, timeout=8.0):
        st, j = self.net.post_json(path, payload if payload is not None
                                   else {"accountId": self.account}, timeout)
        return st, j

    def online(self):
        u"""在线设备行。字段：accountIp / accountMac / onlineTime / terminalType / binded"""
        st, j = self._post("/self/getonline.do", {"accountId": self.account})
        if not j:
            self.last_err = self.net.last_err or u"getonline.do 无 JSON"
            return None
        if str(j.get("errcode")) not in ("0", "0000"):
            self.last_err = u"%s (errcode=%s)" % (j.get("errmsg") or u"", j.get("errcode"))
            return None
        return j.get("rows") or []

    def _get_json_ok(self, path, payload, timeout=None):
        u"""只读 POST，返回完整 JSON（dict）或 None；不把 errcode!=0 当成功。"""
        st, j = self._post(path, payload, timeout)
        if not isinstance(j, dict):
            return None
        ec = j.get("errcode")
        if ec not in (None, 0, "0", "0000"):
            self.last_err = u"%s (errcode=%s)" % (j.get("errmsg") or path, ec)
            return None
        return j

    def dashboard(self):
        u"""getindexchart.do → {baseUseVo, baseChartVo}。

        baseUseVo：sameDayFlow/sameDayTime、sameMonthFlow/sameMonthTime、累计、剩余金额等；
        baseChartVo：dates/uploadFlows/downloadFlows/allFlows/allUseTime（按日图表）。
        """
        try:
            j = self._get_json_ok(CHART_ENDPOINT, {"accountId": self.account}, 10.0)
            if not j:
                return None
            if "baseUseVo" not in j and "baseChartVo" not in j:
                return None
            return {"use": j.get("baseUseVo") or {}, "chart": j.get("baseChartVo") or {}}
        except Exception as e:
            self.last_err = u"%s" % e
            return None

    def baseinfo(self):
        u"""getbaseinfo.do → authMessageVo（本周期/上周期/累计流量、时长、剩余）、绑定信息。"""
        try:
            j = self._get_json_ok(BASEINFO_ENDPOINT, {"accountId": self.account}, 10.0)
            if not j:
                return None
            data = j.get("data") if isinstance(j.get("data"), dict) else j
            if not isinstance(data, dict):
                return None
            return data
        except Exception as e:
            self.last_err = u"%s" % e
            return None

    def billdetail(self, start_time="", end_time="", page_size=10, current_page=1):
        u"""getbilldetail.do → 上网清单（分页）。返回 {rows,total,data?}。"""
        payload = {"accountId": self.account, "startTime": start_time or "",
                   "endTime": end_time or "",
                   "page": {"pageSize": int(page_size), "currentPage": int(current_page)}}
        try:
            j = self._get_json_ok(BILLDETAIL_ENDPOINT, payload, 12.0)
            if not j:
                return None
            rows = j.get("rows")
            if rows is None and isinstance(j.get("data"), dict):
                rows = j["data"].get("rows")
            if rows is None:
                rows = []
            _total = j.get("total")
            if _total is None and isinstance(j.get("data"), dict):
                _total = j["data"].get("total")
            if _total is None:
                _total = len(rows)
            return {"rows": rows, "total": _total,
                    "titles": j.get("data") if isinstance(j.get("data"), (dict, list)) else {}}
        except Exception as e:
            self.last_err = u"%s" % e
            return None

    def bill_all(self, page_size=100, max_records=5000, page_delay=0.02):
        u"""离线抓取全部分页的上网清单。

        实测该 bossWeb 支持 pageSize=100（返回100行），total 是总条数。
        例如 total=327 → 4 次请求拿全 327 条，而不是只显示第一页10条。
        """
        rows = []
        total = 0
        page = 1
        last_ok = False
        while len(rows) < max_records:
            b = self.billdetail(start_time="", end_time="",
                                page_size=int(page_size), current_page=page)
            if b is None:
                if not last_ok:
                    return None
                break
            last_ok = True
            pr = b.get("rows") or []
            try:
                total = int(b.get("total") or 0)
            except Exception:
                total = 0
            if not pr:
                break
            rows.extend(pr)
            if total and len(rows) >= total:
                break
            if not total and len(pr) < int(page_size):
                break
            page += 1
            if page > 1000:      # 防御异常服务端导致无限循环
                break
            if page_delay:
                time.sleep(page_delay)
        if not total:
            total = len(rows)
        return {"rows": rows[:max_records], "total": total, "pages": page,
                "truncated": total > max_records}

    def probe_usage(self):
        u"""逐个试用量端点。只认 errcode==0 的，其余（404 / 非 JSON / 报错）当不存在。

        返回 [(path, dict)]，同时更新 self.last_err 供判定用。
        """
        found = []
        for p in USAGE_ENDPOINTS:
            st, j = self._post(p, {"accountId": self.account}, 6.0)
            if not j:
                continue
            if str(j.get("errcode")) in ("0", "0000"):
                found.append((p, j))
        return found


def detect_version(base, timeout=8.0):
    u"""判型。返回 (kind, detail)：kind in ('old','new','unknown')"""
    base = (base or u"").rstrip("/")
    if not base:
        return "unknown", u"没给自助页地址"
    n = Net(base, timeout)

    # 旧版：tologin.do 回的是带 errcode 的 JSON
    st, j = n.post_json("/self/tologin.do", {}, timeout)
    if st == 200 and isinstance(j, dict) and ("errcode" in j or "data" in j):
        return "old", u"/self/tologin.do 返回 JSON（HTTP %d）" % st

    # 新版：登录页里有令牌方案的痕迹
    st, html = n.get_text("/self/", timeout)
    if st == 200 and (u"portalLegacyParams" in html or u"/portal/webauth" in html):
        return "new", u"/self/ 提到 portalLegacyParams 或 /portal/webauth"

    if st == 0:
        return "unknown", u"连不上：%s" % (n.last_err or u"未知")

    # v9.21：先认"填错地址"这一类。用户把 /webauth.do 当自助页填，就会撞上这个，
    # 特征是网关直接吐一段报错页，既没有 SPA 骨架也没有登录表单。
    low = (html or u"")
    for kw in (u"未知网关", u"接入设备", u"webauth"):
        if kw in low:
            return "not_self", u"返回「未知网关/接入设备」报错页（HTTP %d）—— 这是认证入口不是自助页" % st
    # 登录表单特征：有账号/密码/验证码输入框，说明地址对了、只是判不出新旧版
    for kw in (u"verifyCode", u"验证码", u"accountId", u"password"):
        if kw in low:
            return "unknown", (u"是登录页（含 %s），但没认出 /self JSON API——"
                               u"多半是未登录状态被重定向到了认证页" % kw)

    return "unknown", u"两种特征都没有（HTTP %d，%d 字节）—— 大概率是被重定向到了认证页" % (
        st, len(html or u""))


def _ocr(png):
    u"""尽量自动识别。ddddocr 不在就返回空串，调用方转人工。"""
    try:
        import ddddocr
    except Exception:
        return u""
    try:
        return (ddddocr.DdddOcr(show_ad=False).classification(png) or u"").strip()
    except Exception:
        return u""


def _looks_like(err):
    e = (err or u"").lower()
    for k in (u"频繁", u"too many", u"429", u"rate"):
        if k in e:
            return "rate_limit"
    for k in (u"重新登录", u"errcode=-1", u"会话", u"未登录", u"超时登录"):
        if k in e:
            return "session_dead"
    return ""


def diagnose(kind, rows, found, err=u"", detail=u""):
    u"""把结果对到 VERDICTS 里的一条。返回 (key, 结论, 含义, 该做什么)。"""
    key = ""
    if err:
        low = (err or u"").lower()
        if (u"密码错误" in err or u"账号或密码" in err or u"用户名或密码" in err
                or "invalid password" in low or "wrong password" in low):
            key = "bad_password"
        elif u"验证码" in err and (u"错误" in err or u"过期" in err or u"失效" in err or u"不正确" in err):
            key = "captcha_wrong"
        if not key:
            key = _looks_like(err)
        if not key and (u"连不上" in err or u"没返回 JSON" in err or u"重定向" in err):
            key = "http_fail"
        if not key and (u"验证码" in err or u"请重新登录" in err or u"会话" in err):
            key = "session_dead"
        if not key and u"登录失败" in err:
            key = "bad_password"

    if not key:
        if kind == "not_self":
            key = "not_self"
        elif kind in ("new", "unknown"):
            key = "new_portal"
        elif found:
            key = "ep_hit"
        elif rows is not None and len(rows) >= 0 and kind == "old":
            key = "old_ok" if rows else "ep_miss"
        else:
            key = "http_fail"

    v = VERDICTS.get(key) or (key, u"", u"")
    return (key, v[0], v[1], v[2])


def _parse_time(s):
    u"""onlineTime 各家格式不一，能解析就解析，不能就 None。"""
    s = (s or u"").strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S",
                "%Y-%m-%d %H:%M", "%Y%m%d%H%M%S"):
        try:
            return time.mktime(time.strptime(s, fmt))
        except Exception:
            continue
    return None


def human_duration(sec):
    u"""秒 -> 3 小时 27 分。"""
    try:
        sec = int(max(0, sec))
    except Exception:
        return u"--"
    d, sec = divmod(sec, 86400)
    h, sec = divmod(sec, 3600)
    m = sec // 60
    if d:
        return u"%d 天 %d 小时 %d 分" % (d, h, m)
    if h:
        return u"%d 小时 %d 分" % (h, m)
    return u"%d 分" % m


def fmt_flow_mb(v):
    u"""bossWeb 流量字段单位是 MB：<1024 显示 MB，否则 GB。"""
    try:
        f = float(v)
    except Exception:
        return u"-" if v in (None, u"") else u"%s" % v
    if abs(f) >= 1024.0:
        return u"%.2f GB" % (f / 1024.0)
    return u"%.2f MB" % f


def fmt_hours(v):
    try:
        return u"%.2f 小时" % float(v)
    except Exception:
        return u"-" if v in (None, u"") else u"%s" % v


def hms(sec):
    u"""秒 -> HH:MM:SS（上网清单 chargingDuration）。"""
    try:
        s = int(max(0, float(sec)))
    except Exception:
        return u"-"
    return u"%02d:%02d:%02d" % (s // 3600, (s // 60) % 60, s % 60)


def is_zero_mac(v):
    s = (u"%s" % (v or u"")).replace(":", "").replace("-", "").replace(".", "").strip().lower()
    return bool(s) and set(s) <= {"0"}


def make_alias_mac(seed=u"anonymous"):
    u"""生成一个本地管理、单播的展示用伪 MAC（02:xx:xx:xx:xx:xx）。"""
    h = hashlib.sha256((seed or u"anonymous").encode("utf-8")).digest()
    return "02:%02x:%02x:%02x:%02x:%02x" % (h[0], h[1], h[2], h[3], h[4])


def make_alias_hostname(seed=u"anonymous"):
    h = hashlib.sha256((seed or u"anonymous").encode("utf-8")).hexdigest().upper()
    return u"ANON-" + h[:6]


def _display_mac(v, alias=None):
    alias = alias or {}
    fake = (alias.get("mac") or u"").strip()
    if is_zero_mac(v):
        return fake or u"未上报（服务端占位 00:00…）"
    if fake and alias.get("replace_all", True):
        return fake
    return v or u"-"


def _display_host(v, alias=None):
    alias = alias or {}
    fake = (alias.get("hostname") or u"").strip()
    if fake:
        return fake
    return v or u"-"


def _g(d, *keys):
    u"""安全取嵌套值：_g(rep,'usage','sameDayFlow')。"""
    cur = d
    for k in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


def format_report(rep, alias=None):
    u"""把 run() 的原始明细整理成适合面板/文本查看的中文清单（v9.27）。"""
    out = []
    if not isinstance(rep, dict) or not rep.get("ok"):
        return out
    use = rep.get("usage") or {}
    chart = rep.get("chart") or {}
    cycle = rep.get("cycle") or {}
    rows = rep.get("rows") or []
    history = rep.get("history") or []

    if use:
        out.append(u"【流量与时长概览】")
        if use.get("accountStatus") not in (None, u""):
            out.append(u"  账号状态：%s" % use.get("accountStatus"))
        out.append(u"  今日已用：%s  /  %s" % (fmt_flow_mb(use.get("sameDayFlow")),
                                              fmt_hours(use.get("sameDayTime"))))
        out.append(u"  本月已用：%s  /  %s" % (fmt_flow_mb(use.get("sameMonthFlow")),
                                              fmt_hours(use.get("sameMonthTime"))))
        out.append(u"  累计使用：%s  /  %s" % (fmt_flow_mb(use.get("cumulativeFlow")),
                                              fmt_hours(use.get("cumulativeTime"))))
        try:
            out.append(u"  账户余额：%.2f 元    本月费用：%.2f 元    累计费用：%.2f 元" % (
                float(use.get("remainMoney") or 0), float(use.get("sameMonthMoney") or 0),
                float(use.get("cumulativeMoney") or 0)))
        except Exception:
            pass
        if use.get("limtFlows") or use.get("limtTimes"):
            out.append(u"  套餐限制：流量 %s / 时长 %s" % (
                use.get("limtFlows") or u"-", use.get("limtTimes") or u"-"))
    if cycle:
        out.append(u"【本周期 / 累计明细】")
        flag = cycle.get("flowtimeflag")
        def _num(k):
            v = cycle.get(k)
            return u"-" if v in (None, u"") else u"%s" % v
        out.append(u"  本周期：流量 %s / 时长 %s / 金额 %s 元" % (
            fmt_flow_mb(cycle.get("currMonthFlow")), fmt_hours(cycle.get("currMonthTime")),
            _num("currMonthMoney")))
        out.append(u"  今日累计：流量 %s / 时长 %s" % (
            fmt_flow_mb(cycle.get("currAccumulateFlow")), fmt_hours(cycle.get("currAccumulateTime"))))
        out.append(u"  上周期：流量 %s / 时长 %s / 金额 %s 元" % (
            fmt_flow_mb(cycle.get("lastMonthFlow")), fmt_hours(cycle.get("lastMonthTime")),
            _num("lastMonthMoney")))
        out.append(u"  累计：流量 %s / 时长 %s / 金额 %s 元" % (
            fmt_flow_mb(cycle.get("accumulateFlow")), fmt_hours(cycle.get("accumulateTime")),
            _num("accumulateMoney")))
        rem_t = u"不限制" if str(flag) != "1" else fmt_hours(cycle.get("remaintime"))
        rem_f = u"不限制" if str(flag) != "2" else fmt_flow_mb(cycle.get("remainflow"))
        out.append(u"  本周期剩余：时长 %s / 流量 %s" % (rem_t, rem_f))
        if cycle.get("internetTacticsName"):
            out.append(u"  当前套餐：%s" % cycle.get("internetTacticsName"))
        if cycle.get("expirationDate"):
            out.append(u"  到期时间：%s" % cycle.get("expirationDate"))
    if chart.get("dates"):
        dates = chart.get("dates") or []
        allflows = chart.get("allFlows") or []
        alltime = chart.get("allUseTime") or []
        if dates:
            out.append(u"【按日图表数据】%d 天（最近：%s，总流量 %s，时长 %s）" % (
                len(dates), dates[-1],
                fmt_flow_mb(allflows[-1]) if allflows else u"-",
                fmt_hours(alltime[-1]) if alltime else u"-"))
    out.append(u"【在线设备】共 %d 台" % len(rows))
    for i, r in enumerate(rows, 1):
        _host_raw = r.get("hostName") or r.get("hostname") or r.get("deviceName") or r.get("terminalName")
        _host_txt = (u" | 主机名 %s" % _display_host(_host_raw, alias)) if _host_raw else u""
        out.append(u"  %d. 账号 %s | IP %s | MAC %s | 终端 %s | 上线时间 %s%s" % (
            i, r.get("accountId") or r.get("userId") or u"-",
            r.get("accountIp") or u"-", _display_mac(r.get("accountMac"), alias),
            r.get("terminalType") or r.get("binded") or u"-",
            r.get("onlineTime") or u"-", _host_txt))
    bindings = rep.get("bindings") or []
    if bindings:
        macs = []
        for b in bindings:
            if isinstance(b, dict) and b.get("accountMac"):
                macs.append(_display_mac(b.get("accountMac"), alias))
        if macs:
            out.append(u"【已绑定 MAC】%s" % u"、".join(macs))
    if rep.get("online_sec") is not None:
        out.append(u"【本次在线时长】%s（自 %s）" % (
            human_duration(rep.get("online_sec")), rep.get("online_since") or u"-"))
    if history:
        out.append(u"【上网清单】共 %s 条，已离线获取 %d 条 / %s 页（下面全部列出，可直接滚动查看）%s" % (
            rep.get("history_total", len(history)), len(history), rep.get("history_pages", u"-"),
            u"；达到本地上限已截断" if rep.get("history_truncated") else u""))
        out.append(u"  开始时间                 上行流量   下行流量   计费时长   费用(元)  套餐 / 网点 / 下线原因   IP / MAC")
        for r in history:
            out.append(u"  %-22s %-10s %-10s %-10s %-8s %s | %s | %s | IP %s | MAC %s" % (
                r.get("startDate") or u"-", fmt_flow_mb(r.get("uploadFlows")),
                fmt_flow_mb(r.get("downloadFlows")), hms(r.get("chargingDuration")),
                r.get("fee") if r.get("fee") not in (None, u"") else u"-",
                r.get("internetTacticsName") or u"-", r.get("areaName") or u"-",
                r.get("terminateCause") or u"-", r.get("accountIp") or u"-",
                _display_mac(r.get("accountMac"), alias)))
    elif rep.get("ok"):
        out.append(u"【上网清单】接口返回 0 条记录（可能当前周期尚无计费明细）")
    return out


def _swap_scheme(base):
    u"""http <-> https 换一次。内网门户两种协议都可能只开一种。"""
    b = (base or u"").rstrip("/")
    if b.startswith("https://"):
        return u"http://" + b[8:]
    if b.startswith("http://"):
        return u"https://" + b[7:]
    return u""


def run(base, account, password, captcha="", captcha_cb=None, save_dir=None,
        log=None, timeout=10.0, session_file=None):
    u"""一次完整查询。返回 report dict，字段见下方。

    不抛异常 —— 面板是 GUI，异常弹到 tkinter 回调里会被静默吞掉，
    用户看到的是"点了没反应"。所有失败都折进 report["err"]。

    session_file（v9.21）：传了就把登录会话存这儿。存过之后，
    下次查询先拿旧会话打一次 getonline.do：
      通 -> 直接出结果，不登录、不需要验证码（只有 1 次请求）
      不通 -> 删掉旧会话，走完整登录（这时才可能要验证码）
    """
    def _log(s):
        if log:
            try:
                log(s)
            except Exception:
                pass

    rep = {
        "base": (base or u"").rstrip("/"),
        "kind": "unknown", "detail": u"",
        "ok": False, "err": u"",
        "rows": [], "found": [], "usage_note": u"",
        "usage": {}, "chart": {}, "cycle": {}, "baseinfo": {}, "bindings": [],
        "history": [], "history_total": 0, "history_pages": 0, "history_truncated": False,
        "verdict": ("", u"", u"", u""),
        "online_sec": None, "online_since": u"",
        "session": u"",            # reuse / new / none
        "ts": _now(),
    }
    _log(u"自助查询开始：%s" % (rep["base"] or u"(空地址)"))

    c = ZaxSelf(rep["base"], account, password, timeout, session_file)
    rows = None
    kind, detail = "unknown", u""

    # ---- 第一优先：旧会话还在就直接用，整条登录链路跳过 ----
    if session_file and c.net.session_age is not None:
        _log(u"发现 %.0f 分钟前的会话，先试复用" % (c.net.session_age / 60.0))
        okalive, arows = c.alive()
        if okalive:
            rows = arows
            kind, detail = "old", u"复用旧会话（未触发登录，无需验证码）"
            rep["session"] = "reuse"
            _log(u"会话仍有效，跳过登录 —— 本次不涉及验证码")
        else:
            _log(u"旧会话已失效，转完整登录")

    # ---- 第二优先：判型 ----
    if rows is None:
        kind, detail = detect_version(rep["base"], timeout)
        rep["kind"], rep["detail"] = kind, detail
        _log(u"门户判型: %s（%s）" % (kind, detail))

        # 协议自适应：判型"连不上"时换 http/https 再试一次。
        # 内网门户常常只开一种协议，用户填错一个字母就全盘失败，
        # 而这一步的代价只有一个 GET。
        if kind == "unknown" and (u"连不上" in detail):
            alt = _swap_scheme(rep["base"])
            if alt:
                _log(u"换协议重试：%s" % alt)
                k2, d2 = detect_version(alt, timeout)
                if k2 != "unknown" or u"连不上" not in d2:
                    rep["base"] = alt
                    kind, detail = k2, d2
                    rep["kind"], rep["detail"] = k2, d2
                    _log(u"换协议后判型: %s（%s）" % (k2, d2))
                    c = ZaxSelf(alt, account, password, timeout, session_file)
                else:
                    _log(u"换协议也没通")

        if kind != "old":
            # 判型失败要区分"确实是新版"和"根本没连上"。
            # 分不清这两件事的代价很大：把"网线没插"误报成"学校升级了新版门户"，
            # 用户就会去研究令牌方案，而真正的问题在物理层。
            derr = detail if (u"连不上" in detail or u"重定向" in detail) else u""
            if derr:
                rep["err"] = derr
            rep["verdict"] = diagnose(kind, None, [], derr, detail)
            _log(u"结论：%s" % rep["verdict"][1])
            return rep

    # ---- 完整登录（只在没有可复用会话时才走到） ----
    if rows is None:
        ok, msg = c.login(captcha=captcha, captcha_cb=captcha_cb,
                          save_dir=save_dir)
        if not ok:
            rep["err"] = msg
            rep["verdict"] = diagnose(kind, None, [], msg, detail)
            _log(u"登录失败：%s" % msg)
            return rep
        rep["session"] = "new" if session_file else "none"
        _log(u"自助登录成功")
        if session_file:
            _log(u"会话已保存，下次查询不再需要验证码")

        rows = c.online()
        if rows is None:
            rep["err"] = c.last_err or u"取在线设备失败"
            rep["verdict"] = diagnose(kind, None, [], rep["err"], detail)
            _log(u"取在线设备失败：%s" % rep["err"])
            return rep

    rep["rows"] = rows
    rep["ok"] = True
    _log(u"在线设备 %d 台" % len(rows))

    # 本次在线时长：取所有在线行里最晚的一个 onlineTime
    best = None
    for r in rows:
        t = _parse_time(r.get("onlineTime"))
        if t and (best is None or t > best):
            best = t
    if best:
        rep["online_since"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(best))
        rep["online_sec"] = max(0, time.time() - best)
        _log(u"本次在线 %s（自 %s）" % (human_duration(rep["online_sec"]),
                                   rep["online_since"]))

    # v9.27：真实 bossWeb 自助接口（由公开 SPA 静态资源确认）：
    # 流量/时长概览、本周期明细、在线设备（上面 rows）、上网清单。
    details_ok = False
    chart = c.dashboard()
    if chart:
        rep["usage"] = chart.get("use") or {}
        rep["chart"] = chart.get("chart") or {}
        details_ok = True
        _log(u"已获取流量/时长概览：%s" % json.dumps(rep["usage"], ensure_ascii=False)[:260])
    base = c.baseinfo()
    if base:
        rep["baseinfo"] = base
        rep["cycle"] = base.get("authMessageVo") or {}
        try:
            rep["bindings"] = ((base.get("bindingMessageVo") or {}).get("bindMsgVo") or [])
        except Exception:
            rep["bindings"] = []
        details_ok = True
        _log(u"已获取本周期用量/累计明细（authMessageVo %d 项）" % len(rep["cycle"]))
    # v9.31：不只取网页第一页10条，离线遍历全部分页（每页100，实测服务端支持）。
    try:
        bill = c.bill_all(page_size=100, max_records=5000)
    except AttributeError:
        bill = c.billdetail(start_time="", end_time="", page_size=10, current_page=1)
    if bill is not None:
        rep["history"] = bill.get("rows") or []
        rep["history_total"] = bill.get("total") if bill.get("total") is not None else len(rep["history"])
        rep["history_pages"] = bill.get("pages") or 1
        rep["history_truncated"] = bool(bill.get("truncated"))
        details_ok = True
        _log(u"已离线获取全部上网清单：%d 页 / %d 条（服务端总计 %s 条%s）"
             % (rep["history_pages"], len(rep["history"]), rep["history_total"],
                u"，达到本地上限已截断" if rep["history_truncated"] else u""))

    found = []
    if details_ok:
        if rep["usage"] or rep["chart"]:
            found.append((CHART_ENDPOINT, {"baseUseVo": len(rep["usage"]), "baseChartVo": len(rep["chart"])}))
        if rep["cycle"]:
            found.append((BASEINFO_ENDPOINT, {"authMessageVo": len(rep["cycle"])}))
        if rep["history"] or rep["history_total"]:
            found.append((BILLDETAIL_ENDPOINT, {"rows": len(rep["history"]), "total": rep["history_total"]}))
    if not found:
        # 兼容其它旧校园门户：只在已知新端点全部没数据时才试旧的候选端点。
        found = c.probe_usage()
    rep["found"] = found
    for p, j in found:
        _log(u"[存在] %s -> %s" % (p, json.dumps(j, ensure_ascii=False)[:300]))
    if not found:
        rep["usage_note"] = u"候选端点均未命中"
        _log(u"候选端点均未命中")

    rep["verdict"] = diagnose(kind, rows, found, u"", detail)
    _log(u"结论：%s" % rep["verdict"][1])
    return rep


def selftest():
    ok = fail = 0

    def chk(name, cond, extra=u""):
        nonlocal ok, fail
        if cond:
            ok += 1
            print(u"  [PASS] %s" % name)
        else:
            fail += 1
            print(u"  [FAIL] %s %s" % (name, extra))

    print(u"== AnonymousSelf 自检 ==")

    chk(u"判型空地址", detect_version(u"")[0] == "unknown")
    chk(u"对号入座 old_ok", diagnose("old", [{"accountIp": "1.1.1.1"}], [])[0] == "old_ok")
    chk(u"对号入座 ep_hit", diagnose("old", [{"accountIp": "1.1.1.1"}],
                                     [("/self/getusage.do", {})])[0] == "ep_hit")
    chk(u"对号入座 ep_miss", diagnose("old", [], [])[0] == "ep_miss")
    chk(u"对号入座 new", diagnose("new", None, [])[0] == "new_portal")
    chk(u"对号入座 unknown", diagnose("unknown", None, [])[0] == "new_portal")
    chk(u"对号入座 会话断",
        diagnose("old", None, [], u"请重新登录")[0] == "session_dead")
    chk(u"对号入座 errcode=-1",
        diagnose("old", None, [], u"xxx (errcode=-1)")[0] == "session_dead")
    chk(u"对号入座 限流",
        diagnose("old", None, [], u"请求太频繁")[0] == "rate_limit")
    chk(u"对号入座 429", diagnose("old", None, [], u"HTTP 429")[0] == "rate_limit")
    chk(u"对号入座 连不上",
        diagnose("old", None, [], u"连不上：timed out")[0] == "http_fail")
    chk(u"每条结论都有下一步",
        all(len(v) == 3 and v[2] for v in VERDICTS.values()))

    chk(u"时间解析 标准", _parse_time(u"2026-12-04 08:30:00") is not None)
    chk(u"时间解析 斜杠", _parse_time(u"2026/12/04 08:30:00") is not None)
    chk(u"时间解析 垃圾", _parse_time(u"刚刚") is None)
    chk(u"时长 90 分", human_duration(5400) == u"1 小时 30 分", human_duration(5400))
    chk(u"时长 2 天", human_duration(180000).startswith(u"2 天"), human_duration(180000))

    chk(u"端点表全是 get",
        all(p.startswith("/self/get") for p in USAGE_ENDPOINTS))
    chk(u"端点表无写操作",
        not any(k in p for k in ("del", "kick", "update", "set", "modify")
                for p in USAGE_ENDPOINTS))
    chk(u"限流间隔 >= 30", RETRY_GAP >= 30.0)

    n = Net(u"http://127.0.0.1:1", timeout=0.5)
    st, j = n.post_json("/self/tologin.do", {})
    chk(u"连不上不抛异常", st == 0 and j is None)

    # ---------------- v9.21：会话复用 ----------------
    chk(u"结论表含 not_self（地址填错）", "not_self" in VERDICTS)
    chk(u"not_self 判型不被当成新版",
        diagnose("not_self", None, [])[0] == "not_self")
    chk(u"not_self 有可执行下一步", bool(VERDICTS["not_self"][2]))

    chk(u"换协议 https->http", _swap_scheme(u"https://a.b") == u"http://a.b")
    chk(u"换协议 http->https", _swap_scheme(u"http://a.b") == u"https://a.b")
    chk(u"换协议 无协议返回空", _swap_scheme(u"a.b") == u"")

    tmpd = tempfile.mkdtemp(prefix="selfsess_")
    sf = os.path.join(tmpd, SESSION_FILE)
    base = u"http://10.9.9.9"
    n1 = Net(base, session_file=sf)
    chk(u"无会话文件时 session_age 为 None", n1.session_age is None)
    n1.jar.set_cookie(http.cookiejar.Cookie(
        version=0, name="JSESSIONID", value="ABC123", port=None,
        port_specified=False, domain=u"10.9.9.9", domain_specified=True,
        domain_initial_dot=False, path=u"/", path_specified=True,
        secure=False, expires=None, discard=False, comment=None,
        comment_url=None, rest={}, rfc2109=False))
    chk(u"会话写盘成功", n1.save_session() is True)
    chk(u"会话文件已生成", os.path.isfile(sf))
    try:
        mode = oct(os.stat(sf).st_mode & 0o777)
    except Exception:
        mode = u"?"
    if os.name == "nt":
        # Windows 不按 POSIX mode 位限制访问，os.chmod(0o600) 读回仍是 0o666；
        # 实际保护来自当前用户目录 ACL。不要用 Linux 断言误报 Windows 失败。
        chk(u"会话文件权限（Windows 由用户目录 ACL 保护）", os.path.isfile(sf), mode)
    else:
        chk(u"会话文件权限 600", mode == "0o600", mode)

    n2 = Net(base, session_file=sf)
    names = [c.name for c in n2.jar]
    chk(u"同 base 能读回会话", n2.session_age is not None and u"JSESSIONID" in names,
        u"%s %s" % (n2.session_age, names))
    chk(u"存的不含密码", u"password" not in io.open(sf, encoding="utf-8").read().lower())

    n3 = Net(u"http://10.9.9.8", session_file=sf)
    chk(u"换 base 不误用旧会话", n3.session_age is None)

    # 过期不读
    raw = json.loads(io.open(sf, encoding="utf-8").read())
    raw["saved_at"] = time.time() - SESSION_TTL - 60
    io.open(sf, "w", encoding="utf-8").write(json.dumps(raw))
    n4 = Net(base, session_file=sf)
    chk(u"过期会话不读", n4.session_age is None)

    # 坏文件不炸
    io.open(sf, "w", encoding="utf-8").write(u"{这不是 json")
    n5 = Net(base, session_file=sf)
    chk(u"坏会话文件不抛异常", n5.session_age is None)

    n5.drop_session()
    chk(u"drop_session 删得掉", not os.path.exists(sf))

    # 没有会话时 alive() 必须立刻返回、不发请求
    t0 = time.time()
    okz, rz = ZaxSelf(u"http://127.0.0.1:1", u"x", u"y", 0.5,
                      os.path.join(tmpd, "none.json")).alive()
    chk(u"无会话时 alive 直接 False 且不发包",
        okz is False and rz is None and (time.time() - t0) < 0.5)

    try:
        shutil.rmtree(tmpd)
    except Exception:
        pass

    print(u"== %d PASS / %d FAIL ==" % (ok, fail))
    return fail == 0


if __name__ == "__main__":
    import sys
    if "--selftest" in sys.argv:
        sys.exit(0 if selftest() else 1)
    print(u"用法：python AnonymousSelf.py --selftest")
    print(u"交互查询请从面板的「自助查询」按钮进入。")
