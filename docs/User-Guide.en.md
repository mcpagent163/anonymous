# Anonymous · Campus Network Assistant — User Guide

[简体中文](操作文档.md) | **English**

Applies to: **Anonymous v9.33 / Shifu Engine v6.15**  
Platform: Windows 10 / 11  
Note: Domains, SSIDs, IPs, accounts, and MACs in this guide are examples. Use the actual values of your campus network.

> [!IMPORTANT]
> **Non-Commercial Notice**: This project is licensed under the **PolyForm Noncommercial License 1.0.0** and is for noncommercial use only. Without separate written permission from the copyright holder, resale, paid distribution, commercial deployment, or any other commercial use is prohibited. See [LICENSE](../LICENSE) and Section 15.

---

## 1. What This Tool Does

Anonymous is a Windows desktop tool with one core workflow:

```text
online check → classify network (Portal / not ready / normal network / hotspot)
             → if authentication is needed, authenticate the current account with the right engine
             → 204/connectivity re-check → online keep-alive → reconnect automatically after a drop
```

It supports two authentication families:

| Family | Typical signs | Engine |
|---|---|---|
| Shifu / ZTE ZX | Login page redirects to `https://auth.*.edu.cn/webauth.do?...`; account managed by the Shifu self-service website | `engines/shifu/ShifuAuth.py` |
| Srun | `srun_bx1`, Srun Portal, `challenge` endpoints | `engines/srun/SrunCore.py` |
| Ruijie ePortal | Detection notice only; no dedicated engine bundled | — |

The tool does not send auth packets before a portal is confirmed, and Wi-Fi Guard scanning/binding failures never block manual login.

---

## 2. Installation & Launch

### 2.1 End Users (Release Archive)

1. Open [Releases · Latest](https://github.com/mcpagent163/anonymous/releases/latest) and download `AnonymousWiFiAssistant_v9.33_obfuscated.zip` (or the latest tag's asset if newer) plus `SHA256SUMS.txt`.
2. Verify the SHA-256, then extract the whole archive to a **fixed directory** (e.g. `D:\WIfibrom`). Do not run it from inside the archive.
3. Install Python 3.10 or newer (tick **Add Python to PATH** and tcl/tk).
4. Double-click `启动.cmd` (or `启动.vbs`). On first launch it checks/installs dependencies and opens the panel.

> Before upgrading, fully exit the old tray process, then launch from the new directory. Do not run scripts inside `backup_v*` folders.
>
> **About the obfuscated release**: The Releases attachment is an obfuscated build. Python modules have renamed local identifiers, stripped comments/docstrings, hoisted literals, and are packed with zlib + Base85 into self-loading modules; `tests/` is not included. Source in the repository stays readable. Obfuscation only raises the barrier to casual reading/copying; it is not irreversible encryption or a security boundary. The release remains cross-version Python source-level compatible and behaves like source `v9.33`. For auditing or modification, clone the repository source.

### 2.2 Developers (Source)

```powershell
git clone https://github.com/mcpagent163/anonymous.git
cd anonymous
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python AnonymousAuth.py --gui
```

Useful CLI entry points:

```powershell
python AnonymousAuth.py --selftest     # built-in self-test
python AnonymousSelf.py --selftest     # self-service module self-test
python AnonymousAuth.py --gui          # open the panel directly
```

### 2.3 Dependencies

`requirements.txt`:

```text
requests>=2.28,<3
pystray>=0.19.5
Pillow>=9.0
cryptography>=41
psutil>=5.9
```

`tkinter` comes with the official Python installer. If startup reports tkinter missing, reinstall Python with Tcl/Tk enabled.

---

## 3. First-Time Setup

### 3.1 Enter Your Campus Account

If the account is empty on first launch, a credential dialog appears automatically. Enter the username and password used for the portal, then save.

- Credentials are stored in the local encrypted vault (Windows DPAPI / ANV4 account store), never as plaintext in config.
- Add or modify accounts later from the account/settings area or advanced account management.

### 3.2 Choose an Authentication Engine (Important)

Click **“认证引擎” (Auth Engine)** on the panel/sidebar and choose:

- **Shifu / ZTE ZX**: the portal redirects to `.../webauth.do` and the account is managed on a Shifu self-service page (`/self/index.html`). Choose this.
- **Srun**: the school explicitly uses Srun, or traffic/pages show `srun_bx1`, `challenge`, etc. Choose this.

The choice is saved in `config.ini`:

```ini
[detect]
preferred_engine = shifu   ; or srun
```

Rules:

1. **The preferred engine has highest priority.** Once set, automatic detection will not overwrite it with another family even on low confidence or conflicting evidence.
2. With no preference set, only a high-confidence (≥85%) result with no “evidence conflict” is saved as the new preference.
3. On low confidence, conflict, or an unknown family, a manual chooser appears. Choosing “暂不选择” (Skip) sends no auth packets automatically.

> If auto-detection reports “Srun 60% but conflicts with Shifu evidence” while your school actually uses Shifu, click Auth Engine and pin Shifu. Do not keep retrying Srun.

### 3.3 First-Time Campus Wi-Fi Selection

At startup the tool checks the default uplink:

- **Wired / other uplink**: Wi-Fi is ignored and authentication proceeds without asking for an SSID.
- **Wi-Fi uplink with no target SSID configured**: the **“First setup · choose the campus Wi-Fi to auto-connect”** dialog appears:
  - Lists scanned SSIDs, signal strength, and band;
  - The currently connected SSID is marked ★ and preselected;
  - Hold `Ctrl` to select multiple SSIDs (a campus network may expose several);
  - Optional Wi-Fi password: leave blank to use the Windows-saved profile; if entered, it is stored only locally in `engines/shifu/wifi_guard.json`;
  - Click **“保存并自动连接” (Save and auto-connect)** to write config and immediately run auto-connect/authentication.
- **Wi-Fi uplink with a configured target SSID**: no prompt; automatic flow starts directly.

The manual “自动Wifi连接” (Auto Wi-Fi Connect) button follows the same order: wired is ignored; unconfigured wireless shows the chooser; configured wireless executes Wi-Fi Guard directly.

---

## 4. Main Panel

Layouts differ slightly among Original Dark, Liquid Glass · Black Hole Particles, and Aurora · Obsidian, but the core actions are the same:

| Control | Function |
|---|---|
| Identify & log in now | Re-run online check and family detection; start/keep-alive the preferred engine |
| Auto Wi-Fi connect | Wired ignored; unbound wireless shows SSID chooser first; otherwise Wi-Fi Guard: scan → score → connect/lock → portal auth → 204 re-check |
| Auth engine | Manually choose/pin the preferred engine (Shifu / Srun) |
| Stop engine | Gracefully stop background authentication engines (clears quit flags, etc.) |
| Self-service | Open the read-only Shifu self-service assistant |
| Network diagnosis / LAN scan | Auxiliary read-only probing |
| Build diagnostics / export diagnosis.txt | Export a report without plaintext passwords |
| Hide to tray | Same as clicking X: window hidden, keep-alive continues |
| Exit | Really exit: stop engines and close the tray |
| Theme | Switch instantly among `original`, `event_horizon`, `aurora_obsidian` |

### 4.1 Window X and Tray

- Click **X**: hides the window to the tray; the engine keeps running in the background.
- Restore: double-click the tray icon, or right-click → Show Panel.
- Fully exit: tray right-click → Exit, or panel “退出程序”.

### 4.2 Themes

| ID | Name | Notes |
|---|---|---|
| `original` | Original Dark | Classic layout and dark palette |
| `event_horizon` | Liquid Glass · Black Hole Particles | Liquid glass and black-hole particle effects |
| `aurora_obsidian` | Aurora · Obsidian | Left vertical navigation, three dashboard cards, log workspace |

The choice is written to `[ui] theme=` in `config.ini` and applied immediately.

---

## 5. Automatic Authentication Logic & States

### 5.1 Decision Order

1. **Online check first**: multiple probe sources decide whether the Internet already works.
2. **Already online**:
   - Shows “already online, skipping automatic authentication”; no repeated auth packets.
   - If Wi-Fi Guard is enabled and the current network is a target campus SSID, keep the connection: no scanning, no reconnect.
   - If the engine/vault indicates a known family, the correct engine is still started in the background for keep-alive and reconnect-on-drop.
3. **Not online**: classify environment:
   - **Portal**: redirects/login-page features found → confirm portal environment → optional popup delay → authenticate the current account.
   - **Normal network / phone hotspot**: shows “normal network / upstream may already be authenticated; not sending auth packets”; no repeated scanning or accidental login.
   - **Unconfirmed**: shows “portal environment not confirmed; not sending auth packets”.

### 5.2 Network Not Ready (Just After Wi-Fi Association, Before DNS Works)

The tool does not treat “just associated but DNS not ready yet” as a login failure:

- If Wi-Fi Guard sees the target SSID associated but probing reports `getaddrinfo failed` / `NO_NETWORK`:
  - Classified as “network not ready”;
  - **No scanning, no reconnect, no disconnect, no authentication**;
  - Wait for local IPv4 and portal readiness (up to about 10 seconds by default);
  - Once ready, confirm online directly; if still not ready, retry lightly after 2–3 seconds.
- Consecutive DNS resolution failures in the online probe return quickly instead of waiting for the whole pool to time out.
- Not-ready **is not counted as a login failure**, does not enter backoff, and does not trigger the 5-minute pause.

### 5.3 Countdown / Popup Delay

- After a portal popup is detected, auto-login waits for the configured delay; the countdown appears in the status area/ticker and no longer writes a log line every second.
- Changing the delay to **“instant”** during a countdown cancels the old countdown and logs in immediately; changing to another number restarts the countdown with the new value.
- Manual reconnect also cancels the old countdown.

---

## 6. Wi-Fi Guard Auto-Connect

### 6.1 Flow

```text
portal probe (204 / redirect / auth keywords)
  → read wireless interface and real association state
  → target SSID associated but not ready? → wait for IP/DNS; never reconnect
  → already online on the target SSID? → confirm directly (online stickiness)
  → offline / non-target: scan APs → keyword/target filtering → visual-clone filtering → whitelist/scoring
  → try candidates: connect → verify actual BSSID/SSID → lock → portal probe → countdown → auth callback → 204 re-check
  → write to trusted whitelist only after auth success and re-check pass
```

### 6.2 `engines/shifu/wifi_guard.json`

Generated after the first SSID selection; you may also copy it from `engines/shifu/wifi_guard.example.json`:

```json
{
  "target_ssids": ["Campus-WiFi"],
  "prefer_campus_when_online": true,
  "reject_untrusted_ap": true,
  "allow_first_time": true,
  "reject_visual_clone": true,
  "interface": "",
  "wifi_password": ""
}
```

| Field | Meaning |
|---|---|
| `target_ssids` | Campus SSIDs to auto-connect/keep; when empty only keyword inference applies |
| `prefer_campus_when_online` | While online on a hotspot/other network, whether to try switching back to a visible campus SSID |
| `reject_untrusted_ap` | Reject BSSIDs not in the whitelist |
| `allow_first_time` | Allow first-time verification for an unknown BSSID (recorded on success); `false` means only already-trusted BSSIDs are allowed |
| `reject_visual_clone` | Reject visually impersonating SSIDs |
| `interface` | Wireless interface name; empty picks automatically (e.g. `WLAN`) |
| `wifi_password` | Optional Wi-Fi password; empty uses the Windows-saved profile |

> `wifi_guard.json` may contain a Wi-Fi password and is excluded by `.gitignore`. Never commit or share it.

### 6.3 Whitelist & Visual Clones

- `known_aps.json` records BSSIDs verified successfully per SSID; entries are written only after auth success plus 204 re-check.
- One campus SSID usually has many BSSIDs (different APs/floors/2.4G/5G). Old versions wrongly rejected new BSSIDs; since v9.32, with `allow_first_time=true`, a new BSSID under the same SSID is allowed a first verification.
- Failed authentication (e.g. wrong password) never pollutes the whitelist.
- Highly similar, visually impersonating non-target SSIDs are filtered out.

### 6.4 Online Stickiness

- After Guard confirms online, it enters a sticky window of 600 seconds by default. You may add `online_sticky_seconds = 600` under `[setting]` in `engines/shifu/config.ini` (range 60–900).
- During stickiness each round performs only one lightweight 204 probe: no AP scan, no reconnect, no repeated “already online / no switch needed” logs.
- Two consecutive failed lightweight probes end stickiness and run the full check.
- Manual reconnect or switching the account clears stickiness immediately and still runs the full online check → portal decision.

### 6.5 Notes on First SSID Selection

- If your campus SSID is not listed: make sure the wireless adapter is enabled and the SSID has been seen before or scanning is permitted; close and reopen the panel to retry.
- On a wired connection no SSID selection is needed; Wi-Fi is ignored automatically.
- If both Ethernet and Wi-Fi are active, the actual uplink route decides. If detection is wrong, set `interface` manually in `wifi_guard.json`, or exit and reconnect using the intended uplink.
- After confirming Save, the dialog should close and auto-connect should continue. If an older build freezes, upgrade to v9.29 or newer.

---

## 7. Multi-Account Management

Accounts live in the Shifu encrypted vault `engines/shifu/accounts.dat`; password and username are read from the same account pair, so a “233 username with 255 password” mix-up cannot happen.

Strategies (stored in `engines/shifu/settings.json`):

| Strategy | Behaviour |
|---|---|
| `manual` | Use only the currently selected account |
| `ordered` | Try enabled accounts in user-defined order |
| `random` | Randomize the enabled account pool |

- Choosing an account in “切换账号” (Switch Account) immediately switches to manual mode and makes it current; if the engine is sleeping it wakes and rechecks immediately.
- Before each authentication the first account according to the current strategy is re-read as a username+password pair from the vault.
- The self-service assistant also uses the same current account pair (strategy first choice).
- Account management lets you enable accounts, reorder with ↑↓, delete, add/update, choose strategy, and save.

---

## 8. Self-Service Assistant (Read-Only Shifu Portal Wrapper)

### 8.1 Data Available

| Shifu endpoint (read-only) | Displayed in Anonymous |
|---|---|
| `/self/tologin.do` | Captcha image (PNG) and session cookie |
| `/self/login.do` | Login with account + MD5(password) + captcha |
| `/self/getindexchart.do` | Today/month/total traffic and time, balance, cost, limits, daily traffic/time chart data |
| `/self/getbaseinfo.do` | Current/previous/cumulative traffic, time, cost, remaining, plan, expiry, bound MACs |
| `/self/getonline.do` | Online device count and each device's IP, MAC, terminal type, login time |
| `/self/getbilldetail.do` | Surfing history: start time, upload/download traffic, billed duration, cost, plan, location, offline reason, IP, MAC, etc. |

> Only read-only endpoints are used. The module never calls `kickonline`, `clearusermac`, `changepassword`, suspend/reactivate, or other write operations.

### 8.2 Opening & UI

Click “自助查询” (Self-Service Query) on the main panel:

- The window appears immediately (URL validation/auto-discovery run in background threads; clicking again focuses the existing window).
- Header: **自助查询助手** (Self-Service Assistant); subtitle: read-only Shifu self-service data wrapped into Anonymous.
- Top card:
  - **Self-service URL**: usually auto-filled with the real portal base (e.g. `https://auth.example.edu.cn`), editable;
  - **Auth URL**: used only for opening the login page; not the same as the self-service management base;
  - **Start Query**, **Open Auth Page**, **Clear Saved Session**;
  - Top-right **“匿名别名…” (Anonymous Alias)**.

Auto-discovery order:

1. Base URL saved by the last successful self-service session;
2. Real portal recorded by the Shifu engine (`portal_last.json`);
3. Real portal host found in auth logs;
4. Configured `self_url` / `portal_host` / `auth_ip`;
5. Default gateway (fallback).

Each candidate is checked read-only with `GET /self/index.html`; HTTP 200 wins and is written back to `[detect] self_url` in `config.ini`.

### 8.3 First Login: Manual Captcha Entry

1. Click Start Query. The log shows “本次自助登录账号：…（来源：石斧加密账号库）” (self-service account and source).
2. Without a usable session, the server returns a captcha PNG and the **“输入验证码” (Enter Captcha)** dialog displays the image inline.
3. Read the image, type the captcha, press Enter or OK.
4. The same cookie session submits `accountId + password(MD5) + verifyCode`.
5. On success the session is saved locally to `self_session.json` (a temporary key; never share or commit it).

Notes:

- The captcha is tied to the current session cookie and is usually single-use. If wrong or expired, click Start Query again for a new image.
- Do not retry login rapidly, or the school side may throttle you.
- Password rule: the **decrypted original password** is MD5-hashed with the same rule as the Shifu page's front-end `c(password)`, producing 32 **lowercase hex** characters. For ASCII passwords this equals standard `md5(password).hexdigest()`, e.g. `123456 → e10adc3949ba59abbe56e057f20f883e`. It is neither plaintext transmission nor vault ciphertext.
- The real endpoint may return `errcode` as the string `"0"`; the tool accepts `"0"/"0000"/0`.

### 8.4 Session Reuse

- A saved session in its validity period (default 6 hours) is reused without a captcha.
- Expired/kicked sessions or a changed portal base invalidate it and fall back to full login.
- “清掉已存会话” (Clear Saved Session) deletes `self_session.json`.

### 8.5 Reading Results

On success the lower panel lists:

```text
[Traffic & Time Overview]
  account status / today's traffic and time / this month / cumulative / balance / monthly cost / cumulative cost / plan limits

[Current Cycle / Cumulative Details]
  current-cycle traffic, time, cost; today cumulative; previous cycle; cumulative; remaining time/traffic this cycle; plan; expiry

[Daily Chart Data] days, latest day, total traffic, time

[Online Devices] N in total
  index, account, IP, MAC, terminal type, login time (hostname if returned; may be replaced by alias)

[Bound MACs] ...
[Current Online Duration] ...

[Surfing History] total records, N fetched offline across P pages (all listed, scrollable)
  start time / upload / download / billed duration (HH:MM:SS) / cost / plan / location / offline reason / IP / MAC
```

### 8.6 Units & Full History

- Measured fields `sameDayFlow / sameMonthFlow / cumulativeFlow / uploadFlows / downloadFlows` are in **MB** (decimal), not kbps:
  - `< 1024 MB` shows MB; `≥ 1024 MB` converts to GB (e.g. `166745.66 MB → 162.84 GB`).
- Time fields (`sameDayTime / currMonthTime / accumulateTime`, etc.) are in hours; `chargingDuration` is in seconds and shown as `HH:MM:SS`.
- Since v9.31, surfing history automatically traverses all pages (100 per page): 327 records require 4 requests, 500 about 5, instead of only the first 10 rows. Default cap is 5000; the panel notes truncation.
- The endpoint `id` is a per-page local index and repeats across pages; the tool dedupes whole rows for display and never relies on `id`.

### 8.7 All-Zero MAC & Anonymous Alias

- If the endpoint returns `00:00:00:00:00:00` (with or without separators), that is a server placeholder, not your real NIC MAC. Without an alias configured the UI explicitly shows “未上报（服务端占位 00:00…）” (not reported / server placeholder).
- “匿名别名…” opens settings:
  - Pseudo MAC: six pairs of two hex digits (e.g. `02:11:22:33:44:55`);
  - Anonymous hostname: visible characters, recommended ≤32;
  - Random Generate: creates a local-administered unicast pseudo MAC starting with `02:` and an `ANON-XXXXXX` hostname;
  - Save writes `[privacy] alias_mac / alias_hostname` to local `config.ini`.
- Afterwards all MAC fields (zero or non-zero) and any hostname returned by the API are displayed as the alias.
- **Important: this is display-layer substitution only.** It changes text in the Anonymous window, not the real NIC MAC, Windows hostname, TLS fingerprint, or the identity seen by the school gateway. True system-level anonymity requires separate OS changes that may disconnect you or break MAC binding; this tool does not do that automatically.

### 8.8 Error Messages

| Message | Meaning | Action |
|---|---|---|
| Incorrect account or password (errcode=1) | Server rejected the password | Confirm portal credentials; update in Anonymous after a password change; v9.30+ submits the page MD5 |
| Captcha wrong or expired | Mismatch/expired captcha | Click Start Query for a new image and enter it promptly |
| Session lost | Saved session expired or relogin required | Start Query again; a captcha is usually needed |
| Rate limited / HTTP 429 | Too many requests | Wait at least 30 seconds; do not spam clicks |
| Cannot reach self-service page / wrong URL | Wrong address or network down | Confirm campus connectivity; base URL must be the domain root without `/webauth.do` or `/self/index.html` |
| No candidate endpoint matched | School is not the older bossWeb `/self` JSON API | May be a newer v3 portal that needs separate adaptation |

---

## 9. Privacy Mode & Read-Only Mode

### 9.1 Privacy Mode

When enabled, panel logs/display are masked:

- Registered secret accounts/passwords become `**`;
- IPv4: `10.0.0.223 → 10.0.*.*`;
- MAC: prefix kept, rest masked;
- School domains: `auth.example.edu.cn → ***.edu.cn`;
- Traffic values masked.

Privacy mode affects only new logs/display, not text already shown; the original in-memory buffer is kept so turning privacy off restores display. Logs on disk and diagnostic bundles may still contain sensitive data; do not share them.

### 9.2 Read-Only Mode

Enabling read-only means:

- Detection and online observation/keep-alive checks still run;
- No auth packets are sent and no engine flow that authenticates is launched;
- Useful when you only want network status or want to avoid accidental re-login.

---

## 10. Configuration Reference

### 10.1 `config.ini`

```ini
[account]
username =
password =            ; keep empty; use the encrypted vault

[detect]
province = 重庆        ; region for localization probes
timeout = 5
limit = 7
budget = 25
auto_launch = 1        ; auto-detect and keep alive at startup
self_url =             ; self-service base; empty = auto-discover
preferred_engine = shifu
last_engine = shifu

[engines]
shifu_tls_verify = 1   ; strict by default; set 0 only for legacy self-signed gateways
srun_tls_verify = 1

[advanced]
no_auth = 0            ; 1 = read-only, send no auth packets
auth_ip = 1.1.1.1      ; legacy auth entry; may be replaced by auto-discovered self URL

[privacy]
mode = 0
; alias_mac = 02:11:22:33:44:55
; alias_hostname = ANON-DESKTOP

[ui]
theme = original       ; original | event_horizon | aurora_obsidian
```

### 10.2 `engines/shifu/config.ini`

```ini
[setting]
check_interval = 900
password_md5 = auto
wifi_guard_enabled = 1
wifi_guard_interval_seconds = 20
; online_sticky_seconds = 600   ; optional, default 600, range 60-900
```

### 10.3 Runtime Files (Never Commit or Share)

| File | Contents |
|---|---|
| `cred.*` / `engines/shifu/accounts.dat` | Encrypted credential material / encrypted account vault |
| `engines/shifu/settings.json` | Runtime settings (delay, multi-account strategy, etc.) |
| `engines/shifu/wifi_guard.json` | Target SSIDs, optional Wi-Fi password, whitelist policy |
| `engines/shifu/known_aps.json` | Trusted verified AP BSSID whitelist |
| `self_session.json` | Self-service session cookie (temporary key) |
| `portal_last.json` | Most recent real portal base (no cookie/account) |
| `*.log`, `诊断包_*.txt`, `session_report.txt` | Logs and diagnostic reports |

All of the above are listed in `.gitignore`.

---

## 11. FAQ

### Q1: Clicking Auto Wi-Fi Connect says no SSID or does nothing?

- The first run must choose target campus SSIDs. v9.28+ shows the chooser automatically at first launch; the manual button shows it when unconfigured.
- Wired access needs no Wi-Fi; it is ignored automatically.
- v9.29 fixed a callback argument bug that froze the UI after clicking OK; make sure you run v9.29 or newer.

### Q2: After boot, the network takes 2–3 minutes to come up?

v9.33 fixes these causes:

1. Associated with the target Wi-Fi while DNS is not ready no longer triggers disconnect/reconnect; it waits for IPv4/DNS/portal readiness.
2. DNS failures count as “not ready”, retry lightly after 2 seconds, do not count as failures, and do not enter 10/20/40/60 s backoff or a 5-minute pause.
3. After a successful registration log/online confirmation, stickiness prevents AP rescans every round.

### Q3: Internet works, but the tool keeps detecting or does not auto-login at boot?

- If already logged in without an explicit logout, the gateway may stop returning the login page and web forensics can only conclude “online”. v9.29+ remembers the last engine and starts it directly in the background for keep-alive.
- Confirm the preferred engine matches the real family (e.g. Shifu). v9.32+ never lets low-confidence results overwrite the preference.

### Q4: Login fails with no challenge response / Srun RETRY?

First check whether Srun was started by mistake:

- If the school actually uses Shifu/ZTE (`webauth.do`), choose Shifu in Auth Engine and restart the flow;
- Sending Srun `challenge` requests to a Shifu gateway never gets a response; it is not a password problem.

### Q5: Self-service reports “login failed, wrong password (errcode=1)” although the password is right?

- You must run v9.30 or newer: the self-service page hashes the password with front-end MD5 before submission; older builds sent plaintext and are rejected.
- Confirm the current account pair comes from the updated encrypted vault (switching accounts switches both parts together). Update Anonymous after changing the school password.
- Wait at least 30 seconds after repeated failures before retrying.

### Q6: Captcha entered correctly but login still fails?

- Confirm v9.30+ (which also fixed string `"0"` errcode handling).
- The captcha is bound to the session cookie from which its image came and is usually single-use; click Start Query again if it expired.
- Never reuse a captcha from an earlier dialog or another source.

### Q7: Self-service shows only 10 history records?

v9.31+ fetches all pages automatically, 100 per page. If you still see 10, you are running an old build or an old backup directory.

### Q8: The self-service window needs several clicks to appear?

v9.31+ runs URL validation/auto-discovery/vault decryption/query in background threads; opening the window performs no network request and should be instant. If it still stalls, check that you launched the current build rather than a backup.

### Q9: Clicking X kills the program and I must start it again?

v9.29+ hides to the tray on X and keeps keep-alive running. Only “退出程序”/tray Exit really exits. If the process still disappears, verify the version and launch directory.

### Q10: Does the anonymous alias make me anonymous on the network?

No. It only changes MAC/hostname text shown in the Anonymous window; the real NIC, OS, and gateway records are untouched. See 8.7.

### Q11: Logs show `getaddrinfo failed` or DNS failures?

- Common in the first seconds after boot/association or during temporary system DNS trouble.
- v9.33 waits for readiness and retries lightly instead of entering failure backoff immediately.
- If it persists for minutes: check that Wi-Fi obtained IPv4/gateway/DNS, toggle Wi-Fi, ensure no VPN/proxy interferes, open the campus portal in a browser to check arrears/device limits, and contact the network center if needed.

### Q12: Does it run on non-Windows systems?

The panel, Wi-Fi Guard, and DPAPI vault depend on Windows (netsh, tray, Win32 DPAPI). Other platforms are not supported.

---

## 12. Tests & Self-Checks

From the project root:

```powershell
python tests\test_hardening.py
python tests\test_wifi_guard.py
python tests\test_theme_gui.py
python AnonymousSelf.py --selftest
```

- `test_hardening.py`: credential encryption/no plaintext fallback/TLS/multi-account pairing/self-service MD5 digest/full pagination/display alias — 18 tests.
- `test_wifi_guard.py`: scan parsing/whitelist/visual clones/readiness wait without reconnect/countdown 5-second throttling — 31 tests.
- `test_theme_gui.py`: three-theme and close-to-tray protocol GUI smoke test (requires a desktop session and tkinter).
- All tests use temporary directories and fake credentials; they do not touch real accounts or real config.

---

## 13. Data & Security Notes

1. **Credentials** are encrypted locally; neither the repository nor the release archive contains real accounts, cookies, Wi-Fi passwords, or logs.
2. **TLS** is strictly verified by default. Disable it in the relevant config only when a legacy gateway uses a self-signed certificate and you explicitly accept the risk.
3. **Self-service session**: `self_session.json` is a temporary key. Restrict permissions; never commit or send it.
4. **Read-only boundary**: the assistant does not call write endpoints. Do not modify it to call kickonline/clearmac/changepassword or similar.
5. **Compliance**: use only campus accounts and devices you are authorized to use and follow your school's network rules. Do not use it for credential stuffing, captcha brute force, or bypassing gateway risk controls.
6. **Public examples**: domains, SSIDs, IPs, accounts, and MACs in docs/tests are examples or sanitized values unrelated to any local configuration.

---

## 14. Version Quick Reference

| Version | Key changes |
|---|---|
| v9.33 / Shifu 6.15 | Not-ready is not a failure/no reconnect; DNS failures retry quickly without 5-minute backoff; online stickiness; countdown logs throttled to 5 s and old countdown cancelled; manual reconnect skips Guard |
| v9.32 | `preferred_engine` is pinned; low-confidence/conflicting results no longer switch to Srun; first-time trust for a new BSSID under the same SSID |
| v9.31 | Self-service window opens instantly with background URL check; full paginated history offline; display-layer alias |
| v9.30 | Self-service login sends MD5 lowercase hex as the Shifu page does; errcode string "0" accepted; error classification fixes |
| v9.29 | X hides to tray and keeps keep-alive; online sessions start the engine directly; SSID chooser confirmation freeze fixed; self-service button focus/raise |
| v9.28 | First-run SSID selection; wired ignores auto Wi-Fi; new self-service assistant UI |
| v9.27 | Wi-Fi Guard never blocks login; confirmed portal authenticates current Wi-Fi directly; paired account switching immediate; self-service URL auto-discovery; traffic/device/history details |
| v9.24–v9.26 | Security hardening (DPAPI/vault/TLS/no plaintext); initial Wi-Fi Guard; two/three themes; multi-account strategies |

For earlier debugging records, principles, and troubleshooting cases (in Chinese), see [版本历史与排障笔记.md](版本历史与排障笔记.md).

---

## 15. License & Non-Commercial Use

This project is licensed under the **PolyForm Noncommercial License 1.0.0**. The complete official English text is in [LICENSE](../LICENSE).

- **Permitted**: any noncommercial purpose, including personal study, research, experimentation, testing, private entertainment, hobby projects, and noncommercial use by charitable, educational, public research, and similar organizations.
- **Prohibited without separate written permission from the copyright holder — any commercial use**, including but not limited to:
  - selling, reselling, or flipping this software or its modified/derivative versions;
  - paid distribution, paywalled downloads, members-only access, paid file-hosting/resource-site bundles;
  - commercial deployment, paid authentication services, paid operations, commercial training, or commercial consulting;
  - bundling this software in whole or in part into paid products, commercial services, or ad-monetized products;
  - any other direct or indirect use for commercial gain.
- Redistributions must retain these terms or the official license URL and the `Required Notice` copyright lines.
- For commercial licensing, contact the copyright holder on GitHub [@mcpagent163](https://github.com/mcpagent163) for separate written permission.

> This section is a plain-language summary. If it conflicts with the official English text in [LICENSE](../LICENSE), the official text controls.
