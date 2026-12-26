# -*- coding: utf-8 -*-
u"""
匿名者 · 单一控制台面板（v9.2）

为什么单独一个文件：
  1. 你嫌"点一个程序弹两个窗口"——这版只有这一个控制台，不建 Tk 窗口；
  2. Tk 界面在无显卡/远程/被杀软拦住的环境里容易卡死，控制台不会；
  3. 主题沿用 6.x 启动.cmd 那套：方框 + 骷髅 + 编号菜单。

用法：双击 启动.cmd，或 python AnonymousTUI.py
"""

import os
import sys
import time
import subprocess

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import AnonymousAuth as A  # noqa: E402

GREEN = "\033[92m"
AMBER = "\033[93m"
RED = "\033[91m"
DIM = "\033[90m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def enable_vt():
    u"""让 Windows 控制台认 ANSI 颜色；失败就退纯文本，不崩。"""
    if os.name != "nt":
        return True
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.GetStdHandle(-11)
        mode = ctypes.c_uint()
        if k32.GetConsoleMode(h, ctypes.byref(mode)):
            k32.SetConsoleMode(h, mode.value | 0x0004)
        return True
    except Exception:
        return False


COLOR = True


def c(text, color=""):
    if not COLOR or not color:
        return text
    return color + text + RESET


def say(text=u"", color=""):
    try:
        sys.stdout.write(c(text, color) + "\n")
        sys.stdout.flush()
    except Exception:
        pass


SKULL = [
    r"          .-''''-.          ",
    r"        .'  .--.  '.        ",
    r"       /   /    \   \       ",
    r"      |   |  ()  |   |      ",
    r"      |   |      |   |      ",
    r"       \   \    /   /       ",
    r"        '.  '--'  .'        ",
    r"          '-....-'          ",
]


def banner():
    say()
    say(u"  " + u"=" * 58, DIM)
    for i, line in enumerate(SKULL):
        if i == 3:
            say(u"  " + line + c(u"   匿 名 者 · 上 网 助 手", GREEN) if COLOR
                else u"  " + line + u"   \U0001F576 匿名者 · 上网助手")
        elif i == 4:
            say(u"  " + line + c(u"   PRESS  WIFI  BROM !", DIM) if COLOR
                else u"  " + line + u"   PRESS  WIFI  BROM !")
        elif i == 5:
            say(u"  " + line + c(u"   %s  ·  单窗口控制台" % A.VERSION, AMBER) if COLOR
                else u"  " + line + u"   %s · 单窗口控制台" % A.VERSION)
        else:
            say(u"  " + line)
    say(u"  " + u"=" * 58, DIM)
    say()


def menu():
    say(u"  [1] 自动识别并登录        " + c(u"认出来是哪家就起哪家（回车默认）", DIM))
    say(u"  [2] 只识别，不登录        " + c(u"看证据，不动网络", DIM))
    say(u"  [3] 强制走 深澜 Srun      " + c(u"同窗口跑保活，不弹第二个窗", DIM))
    say(u"  [4] 强制走 石斧 / 中兴     " + c(u"后台托盘运行", DIM))
    say(u"  [5] 网关与品牌体检        " + c(u"硬上限 5 秒，超时就给已有结果", DIM))
    say(u"  [6] 更新厂商库            " + c(u"Wireshark manuf + IEEE CSV", DIM))
    say(u"  [7] 判断指引              " + c(u"到底该选哪家、卡住怎么办", DIM))
    say(u"  [8] 打开图形面板（可选）  " + c(u"Tk 窗口，老界面", DIM))
    say(u"  [9] 引擎完整面板        " + c(u"多账号/导出 CSV/设置/实时统计", DIM))
    say(u"  [s] 停止后台引擎        " + c(u"把还在跑的深澜/石斧一起收掉", DIM))
    say(u"  [0] 退出")
    say()


def ask(prompt=u"  选择 > "):
    try:
        sys.stdout.write(prompt)
        sys.stdout.flush()
        line = sys.stdin.readline()
        if not line:
            return "0"
        return line.strip()
    except Exception:
        return "0"


def pause(msg=u"  回车继续"):
    ask(msg)


# ---------------------------------------------------------------------------

def do_detect(limit=None, budget=25.0, intranet=True, ssdp=True, snmp=True):
    u"""跑一轮识别，进度直接刷在这个窗口里。"""
    cfg = A.load_cfg()
    d = cfg["detect"]
    say()
    say(u"  [识别] 开始，最多 %.0f 秒；卡住会自己收工" % budget, DIM)

    def prog(i, n, tag):
        say(u"    %d/%d  %s" % (i + 1, n, tag), DIM)

    t0 = time.time()
    r = A.detect(
        province=d.get("province", ""),
        timeout=float(d.get("timeout", "5") or 5),
        source_ip=cfg["advanced"].get("source_ip", ""),
        limit=limit or int(d.get("limit", "7") or 7),
        gateway=cfg["advanced"].get("gateway", ""),
        do_intranet=intranet,
        do_scan=cfg["advanced"].get("scan", "0") == "1",
        no_ssdp=not ssdp, no_snmp=not snmp,
        budget=budget,
        online_oui=(cfg["advanced"].get("online_oui", "0") == "1"),
        progress=prog)
    say(u"  [识别] 用时 %.2fs%s" % (time.time() - t0,
                                  u"（到时限，结果可能不全）" if r.get("budget_hit") else ""),
        DIM)
    return r, cfg


def show_result(r):
    color = {"srun": GREEN, "shifu": AMBER, "ruijie": CYAN,
             "online": GREEN}.get(r["system"], RED)
    say()
    say(u"  " + u"-" * 56, DIM)
    say(u"  结论 : " + c(u"%s  %.0f%%" % (r["label"], r["confidence"] * 100), color))
    say(u"  依据 : %s" % r["reason"])
    if r.get("portal"):
        say(u"  门户 : %s" % r["portal"])
    it = r.get("intranet") or {}
    if it.get("gateway"):
        line = u"  网关 : %s" % it["gateway"]
        if it.get("gateway_mac"):
            line += u"   %s" % it["gateway_mac"]
        if it.get("vendor"):
            line += u"   %s" % it["vendor"]
        say(line)
        rtr = it.get("router") or {}
        if rtr.get("brand"):
            say(u"  品牌 : %s（%s）" % (rtr["brand"], rtr.get("source") or u"-"))
        elif rtr.get("cut"):
            say(u"  品牌 : 超时放弃（只作线索，不影响结论）", DIM)
    if r.get("issues"):
        for iss in r["issues"]:
            tag = A.ISSUE_TEXT.get(iss["code"], iss["code"]) if hasattr(A, "ISSUE_TEXT") else iss["code"]
            say(u"  诊断 : " + c(u"%s" % tag, AMBER))
            if iss.get("detail"):
                say(u"         %s" % iss["detail"], DIM)
    say(u"  " + u"-" * 56, DIM)
    say()


def engine_path(kind):
    if kind == "srun":
        return os.path.join(BASE_DIR, "engines", "srun", "SrunAuth.py")
    return os.path.join(BASE_DIR, "engines", "shifu", "ShifuAuth.py")


def run_srun(cfg, extra=None):
    p = engine_path("srun")
    A.sync_account("srun", cfg)
    say()
    say(u"  [深澜] 无窗口模式启动，登录日志就刷在这个窗口里。", GREEN)
    say(u"  [深澜] 不想跑了按 Ctrl+C（会把引擎一起收掉，不留孤儿进程）。", DIM)
    say()
    cmd = [sys.executable, p, "--headless"]
    if extra:
        cmd += extra
    # 不能用 subprocess.call：Ctrl+C 只中断 Python，子进程会变孤儿继续跑
    try:
        pr = subprocess.Popen(cmd, cwd=os.path.dirname(p))
    except Exception as e:
        say(u"  [深澜] 起不来：%s" % e, RED)
        return 1
    try:
        return pr.wait()
    except KeyboardInterrupt:
        say()
        say(u"  [深澜] 收到 Ctrl+C，正在停止引擎…", AMBER)
        try:
            pr.terminate()
            pr.wait(timeout=5)
        except Exception:
            try:
                pr.kill()
            except Exception:
                pass
        try:
            A.kill_engine_processes("srun")
        except Exception:
            pass
        say(u"  [深澜] 已停止。", GREEN)
        return 0


def run_shifu(cfg, extra=None):
    p = engine_path("shifu")
    A.sync_account("shifu", cfg)
    say()
    say(u"  [石斧] 后台模式启动（--autostart），托盘会出现骷髅图标。", AMBER)
    say(u"  [石斧] 本窗口不会再弹第二个界面；双击托盘图标可开它的面板。", DIM)
    cmd = [sys.executable, p, "--autostart"]
    if extra:
        cmd += extra
    try:
        rc = subprocess.call(cmd, cwd=os.path.dirname(p))
    except Exception as e:
        say(u"  [石斧] 起不来：%s" % e, RED)
        return 1
    if rc == 0:
        say(u"  [石斧] 已在后台跑起来了。", GREEN)
    else:
        say(u"  [石斧] 返回码 %d，看上面的报错。" % rc, RED)
    return rc


def brand_check():
    say()
    cfg = A.load_cfg()
    gw = cfg["advanced"].get("gateway", "") or A.default_gateway()
    if not gw:
        say(u"  没读到默认网关。在 config.ini 里 [advanced] gateway=10.x.x.x 指定一个。", AMBER)
        return
    say(u"  [品牌] 目标网关 %s，硬上限 5 秒" % gw, DIM)
    ident = A.router_identity_capped(
        gw, cap=5.0, timeout=2.0,
        source_ip=cfg["advanced"].get("source_ip", ""),
        use_ssdp=cfg["advanced"].get("ssdp", "1") == "1",
        use_snmp=cfg["advanced"].get("snmp", "1") == "1",
        online_oui=cfg["advanced"].get("online_oui", "0") == "1")
    say(u"  网关 MAC : %s" % (ident.get("mac") or u"(ARP 里没有)"))
    say(u"  MAC 厂商 : %s" % (ident.get("oui_brand") or u"-"))
    say(u"  HTTP 标题: %s" % (ident.get("http_title") or u"-"))
    say(u"  SSDP 自述: %s" % (ident.get("ssdp_brand") or u"-"))
    say(u"  SNMP 描述: %s" % (ident.get("snmp_descr") or u"-"))
    if ident.get("cut"):
        say(u"  结论     : 超时放弃；网络慢或网关不理 UDP 时会这样", AMBER)
    else:
        say(u"  结论     : %s（%s）" % (ident.get("brand") or u"没认出来",
                                       ident.get("source") or u"四条线都没命中"))


GUIDE = u"""
  该选哪家？看下面这几条，命中哪条就是哪家：

    深澜 Srun
      门户地址里带 srun_portal / srun_portal_pc / ac_id=
      页面里有 {SRBX1} 或 srun_bx1
      登录接口 /cgi-bin/get_challenge、/cgi-bin/srun_portal

    石斧 / 中兴 ZX
      门户地址里带 webauth.do、ebauth.do
      参数里有 wlanacip=、wlanuserip=、wlanacname=、pageid=
      页面引入了 pcauth.js

    锐捷 ePortal
      /eportal/portal/login?callback=dr1003
      （本工具只识别，不适配登录）

    都不是
      网关是 TP-LINK / 小米 / 华为家用 这类，且没有任何门户跳转
      => 你在"光猫拨号 + 自己路由器"的内网里，认证发生在上游，
         本机永远收不到校园门户。要么直连光猫/校园网口，要么
         在路由器上做认证，别在这台机器上反复试。

  卡住了怎么办？
    1) 本面板的识别有总时限（默认 25 秒），到点自己收工；
    2) 品牌体检有 5 秒硬上限，超时直接给已有结论；
    3) 还是不动：看 startup.log 最后一行，那里记着卡在哪一步；
    4) 想彻底不联网试：菜单 [2] 只识别不登录 + 把探测源设少。
"""


def main():
    global COLOR
    A.safe_stdio()
    A.boot(u"==== TUI 启动 %s ====" % A.VERSION)
    A.install_crash_guard(0)    # 只关 QuickEdit + 崩溃打栈；常驻菜单不装定时看门狗
    COLOR = enable_vt() and (sys.stdout.isatty() if hasattr(sys.stdout, "isatty") else True)

    while True:
        banner()
        cfg = A.load_cfg()
        acct = cfg["account"]["username"]
        say(u"  账号 : %s    属地 : %s"
            % (c(A.mask_text(acct) or u"(未填)", GREEN if acct else AMBER),
               cfg["detect"].get("province", u"-")))
        say()
        menu()
        ch = ask()

        if ch in ("0", "q", "Q", "exit"):
            say(u"  已退出。", DIM)
            return 0

        if ch in ("", "1"):
            if not cfg["account"]["username"]:
                say()
                say(u"  [!] config.ini 里还没填账号，识别照跑，但登录会失败。", AMBER)
            r, cfg = do_detect()
            show_result(r)
            if r["system"] == "srun":
                say(u"  回车 = 启动深澜登录；输入 b 返回菜单", DIM)
                if ask().lower() != "b":
                    run_srun(cfg)
            elif r["system"] == "shifu":
                say(u"  回车 = 启动石斧后台登录；输入 b 返回菜单", DIM)
                if ask().lower() != "b":
                    run_shifu(cfg)
            elif r["system"] == "online":
                say(u"  这台机器已经能上网，不用认证。", GREEN)
                pause()
            else:
                say(u"  没认出来，不启动引擎。先看菜单 [7] 判断指引。", AMBER)
                pause()
            continue

        if ch == "2":
            r, _ = do_detect()
            show_result(r)
            pause()
            continue

        if ch == "3":
            run_srun(cfg)
            pause()
            continue

        if ch == "4":
            run_shifu(cfg)
            pause()
            continue

        if ch == "5":
            brand_check()
            pause()
            continue

        if ch == "6":
            say()
            A.oui_update()
            pause()
            continue

        if ch == "7":
            say(GUIDE)
            pause()
            continue

        if ch == "8":
            say(u"  打开图形面板（另开一个窗口）…", DIM)
            try:
                subprocess.Popen([sys.executable, os.path.join(BASE_DIR, "AnonymousAuth.py")])
            except Exception as e:
                say(u"  起不来：%s" % e, RED)
            else:
                say(u"  已拉起。这版面板仍保留，日常建议用本控制台。", DIM)
            pause()
            continue

        if ch.lower() == "s":
            say()
            say(u"  正在清理后台引擎…", DIM)
            n = 0
            for k in ("srun", "shifu"):
                try:
                    got = A.kill_engine_processes(k)
                except Exception:
                    got = []
                if got:
                    say(u"  %s：收掉 %d 个进程" % (k, len(got)), GREEN)
                    n += len(got)
            if n:
                say(u"  已停止 %d 个残留进程。" % n, GREEN)
            else:
                say(u"  没有在跑的后台引擎。", AMBER)
            pause()
            continue

        if ch == "9":
            say(u"  开哪个引擎？[1] 深澜 Srun  [2] 石斧 / 中兴（回车=1）")
            pick = ask().strip()
            target = "shifu" if pick == "2" else "srun"
            ok, msg, _pr = A.launch_engine_panel(target, cfg, sync=True)
            if ok:
                say(u"  已打开 %s 完整面板。" % msg, GREEN)
            else:
                say(u"  失败：%s" % msg, RED)
            pause()
            continue

        say(u"  没这个选项。", AMBER)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        say()
        say(u"  Ctrl+C 退出。", DIM)
        sys.exit(130)
