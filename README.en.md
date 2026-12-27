# Anonymous · Campus Network Assistant

[简体中文](README.md) | **English**

> One entry point: identify the network first, then authenticate.  
> A Windows desktop tool for campus networks that automatically detects whether the portal is **Shifu / ZTE ZX** or **Srun** (and flags Ruijie ePortal hints), then launches the matching authentication engine. It also provides Wi-Fi Guard auto-connect, multi-account management, a read-only wrapper for the Shifu self-service portal, three UI themes, and tray background keep-alive.

Current version: **Anonymous v9.33 / Shifu Engine v6.15**  
Full user guide: [English User Guide](docs/User-Guide.en.md) · [中文操作手册](docs/操作文档.md)

> [!IMPORTANT]
> **Non-Commercial Notice**: This project is licensed under the **PolyForm Noncommercial License 1.0.0** and is for **noncommercial use only**. Without separate written permission from the copyright holder, **any commercial use is prohibited**, including but not limited to resale, paid distribution, commercial deployment, paid authentication/operations services, commercial training, or bundling into paid products or services. See [LICENSE](LICENSE) for the complete terms.

<p align="center">
  <a href="http://f7jvxj.bot-keep.xyz/">
    <img src="docs/demo.png" alt="Anonymous Network Assistant demo" width="800">
  </a>
</p>

<p align="center">
  <a href="https://f7jvxj.bot-keep.xyz/">👉 View the live online demo</a>
</p>

---

## 📥 Download the Latest Release

| Option | Where to get it | Notes |
|---|---|---|
| **Obfuscated release (recommended for end users)** | [GitHub Releases · Latest](https://github.com/mcpagent163/anonymous/releases/latest) | Download `AnonymousWiFiAssistant_v9.33_obfuscated.zip` and extract it; test sources are not included |
| **Full source (developers / auditors)** | `git clone https://github.com/mcpagent163/anonymous.git` | Readable source with `tests/` regression suites |
| **Checksum** | Release asset `SHA256SUMS.txt` | Verify the archive's SHA-256 after downloading |

> **About obfuscation**: The archive attached to Releases is an obfuscated build. Python modules are protected with local-identifier renaming, comment/docstring stripping, literal hoisting, and zlib + Base85 packed self-loading modules; the source kept in this repository remains readable. Obfuscation only raises the barrier to casual reading and copying; it is **not irreversible encryption or a security boundary**. The release remains source-level Python and installs its dependencies on first launch.
>
> The `v9.33` archive matches the functionality and version of the repository's `main` branch. If Releases has moved to a newer tag, always use the latest tag on that page.

---

## Features

- **Portal detection + preferred-engine lock**
  - Fingerprints portals, gateways, and login-page features to distinguish Shifu / ZTE ZX from Srun, and reports Ruijie ePortal hints.
  - The panel's “认证引擎” (Auth Engine) action lets you pin a preferred engine (`preferred_engine`). Low-confidence, conflicting, or already-online results no longer switch protocols blindly.
- **Wi-Fi Guard auto-connect**
  - On first run, scans nearby Wi-Fi and lets you choose your campus SSID(s); wired and other uplinks are ignored automatically.
  - Candidate AP scoring, RSSI/band preference, BSSID whitelist, and visual-clone filtering. A new BSSID under the same SSID is trusted only after its first successful verification.
  - Online stickiness: once online is confirmed, only lightweight 204 probes run for a while — no rescanning, reconnecting, or log flooding each round.
  - If already associated with the target Wi-Fi but DNS/IP is not ready yet, the tool waits instead of disconnecting; DNS failures are not counted as login failures and do not trigger backoff.
- **Automatic authentication & keep-alive**
  - Online check → portal confirmation → authenticate the current account → 204 re-verification.
  - Countdown hot-update: switching to “instant” cancels an old countdown immediately.
  - Background engine keep-alive; manual reconnect or account switching takes effect immediately.
- **Encrypted multi-account vault**
  - Credentials live in a local encrypted vault (Windows DPAPI / ANV4 account store), never in plaintext config.
  - Supports manual selection, ordered fallback, and random selection; username and password are always read as a pair.
- **Shifu self-service assistant (read-only)**
  - Auto-discovers the real self-service base URL from the previous session, recent portal, or auth logs instead of relying on a stale gateway address.
  - The captcha image is embedded in the dialog for manual entry; a successful login saves a session cookie for reuse.
  - The password is submitted after the same front-end MD5 digest used by the Shifu self-service page.
  - Displays today/month/total traffic and time, balance/cost, current and previous cycle details, online device IP/MAC, bound MACs, and the full surfing history (all pages fetched offline, 100 per page, up to 5000 records).
  - Only read-only endpoints are called. It never kicks devices offline, clears MACs, changes passwords, or suspends/reactivates accounts.
- **Display-layer anonymous alias**
  - “匿名别名…” (Anonymous Alias) at the top-right of the assistant can generate or accept a pseudo MAC and anonymous hostname used only for display.
  - **It only changes what the Anonymous window shows**; it does not alter the real NIC MAC, Windows hostname, or the identity seen by the campus gateway.
- **UI and tray**
  - Three themes: Original Dark (`original`), Liquid Glass · Black Hole Particles (`event_horizon`), and Aurora · Obsidian (`aurora_obsidian`).
  - Closing the window with X hides it to the system tray and keeps keep-alive running; fully exit from “退出程序” (Exit) in the panel or the tray menu.
- **Privacy and security**
  - Privacy mode masks accounts, IPs, MACs, domains, and traffic values in logs/display.
  - Read-only mode sends no auth packets and only performs online checks.
  - Strict TLS verification by default; only legacy self-signed gateways should disable it explicitly in config.
  - Ships with hardening, Wi-Fi Guard, and GUI smoke regression tests.

## Requirements

| Item | Requirement |
|---|---|
| OS | Windows 10 / 11 (`netsh wlan`, system tray) |
| Python | 3.10 or newer; tested on Python 3.14 |
| GUI | Tkinter (bundled with official Python installers) |
| Packages | `requests`, `pystray`, `Pillow`, `cryptography`, `psutil` |

## Quick Start

### Option 1: Download the obfuscated release (end users)

1. Open [Releases · Latest](https://github.com/mcpagent163/anonymous/releases/latest) and download `AnonymousWiFiAssistant_v9.33_obfuscated.zip` (or the asset of the latest version) plus `SHA256SUMS.txt`.
2. Verify the SHA-256, then extract to a **fixed directory**, for example `D:\WIfibrom`.
3. Make sure Python 3.10+ is installed and on PATH.
4. Double-click `启动.cmd` (or `启动.vbs`). On first launch it checks dependencies and opens the panel.
5. Complete the account, engine, and Wi-Fi SSID settings as described below.

> Do not launch from a `backup_v*` directory, or you will run an old build. After updating, fully exit the old tray process before starting the new directory.

### Option 2: Run from source (developers)

```powershell
git clone https://github.com/mcpagent163/anonymous.git
cd anonymous
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python AnonymousAuth.py --gui
```

You can also double-click `启动.cmd`; it picks an available Python interpreter on the machine.

## First-Time Setup (Three Steps)

1. **Enter your account**: On first run the panel asks for your portal username and password (the same credentials used for Shifu/Srun authentication). They are stored in the local encrypted vault.
2. **Choose an authentication engine**: Click “认证引擎” (Auth Engine) and select what your school actually uses:
   - Redirects to `.../webauth.do` and account management on a Shifu self-service page → choose **Shifu / ZTE ZX**.
   - School explicitly uses Srun (`srun_bx1` / `challenge` endpoints) → choose **Srun**.
   - The choice is saved as `preferred_engine`; automatic detection prefers it and weak results never overwrite it.
3. **Choose campus Wi-Fi (wireless only)**:
   - A wired uplink automatically skips Wi-Fi and goes straight to authentication.
   - On Wi-Fi without a bound target SSID, the “First setup · choose campus Wi-Fi” dialog appears: tick your campus SSID(s) (Ctrl for multiple; the currently connected one is preselected) → “保存并自动连接” (Save and auto-connect).
   - Leave the Wi-Fi password blank to use the profile saved in Windows; a password entered here is stored only on this machine in `engines/shifu/wifi_guard.json`.

The program then identifies the network and starts the matching engine. Clicking **X** only hides the window to the tray; to fully exit, use “退出程序” or the tray menu's Exit.

## Common Actions

| Action | Location | Description |
|---|---|---|
| Identify & log in now | Main panel | Re-run online check → engine detection → start preferred engine |
| Auto Wi-Fi connect | Main panel / sidebar | Wired ignored; if no SSID bound, shows chooser first; otherwise scan → rank → connect → auth → re-verify |
| Auth engine | Main panel / sidebar | Switch and pin the preferred engine (Shifu / Srun) |
| Self-service | Main panel / sidebar | Open the read-only Shifu self-service assistant |
| Stop engine | Main panel | Gracefully stop the background engine |
| Hide to tray | Main panel | Hide the window while keeping keep-alive (same as X) |
| Exit | Main panel | Gracefully stop the engine and leave the tray |
| Theme | Panel header / settings | Switch among three themes and persist to config |
| Privacy mode | Panel settings | Mask sensitive values in logs and UI |

See the **[English User Guide](docs/User-Guide.en.md)** ([中文](docs/操作文档.md)) for every control, configuration key, and troubleshooting step.

## Self-Service Assistant

1. Click “自助查询” (Self-Service Query). The window appears immediately; URL checking, auto-discovery, and credential decryption run on background threads and never block the UI.
2. The self-service base URL is usually auto-discovered as your school's real portal (for example `https://auth.example.edu.cn`) and can be edited manually.
3. Click “开始查询” (Start Query):
   - A valid saved session is reused and needs no captcha.
   - Otherwise, the dialog **embeds the captcha image**; enter it manually and press Enter or OK.
   - On success the session cookie is stored locally in `self_session.json` and reused until it expires or you click “清掉已存会话” (Clear Saved Session).
4. Results are listed below:
   - Traffic/time overview (today / this month / total, balance / cost);
   - Current-cycle, previous-cycle, and cumulative details, remaining traffic/time, plan;
   - Number of online devices with IP, MAC, terminal type, and login time for each;
   - Bound MAC addresses;
   - The complete surfing history (all pages traversed automatically, not just the first 10 rows).
5. “匿名别名…” at top-right sets the display-only pseudo MAC / anonymous hostname.

> Self-service only uses read-only endpoints. Before submission the password is hashed with the same lowercase hexadecimal MD5 rule used by the Shifu page JavaScript; it is neither sent in plaintext nor replaced with vault ciphertext.

## Repository Layout

```text
anonymous/
├─ AnonymousAuth.py            # detection, config, privacy, encryption, entry point
├─ AnonymousPanel.py           # Tk panel (3 themes), self-service UI, first-run Wi-Fi chooser
├─ AnonymousSelf.py            # Shifu read-only self-service, paginated history, display alias
├─ AnonymousTraffic.py         # traffic monitor
├─ AnonymousTUI.py             # terminal UI
├─ wifi_guard.py               # Wi-Fi Guard: scan/scoring/whitelist/readiness/portal probing
├─ ui_themes.py / ui_effects.py
├─ engines/
│  ├─ shifu/ShifuAuth.py       # Shifu / ZTE ZX engine (v6.15)
│  ├─ shifu/config.ini         # default engine config (no real credentials)
│  ├─ shifu/wifi_guard.example.json
│  ├─ srun/SrunCore.py / SrunAuth.py  # Srun authentication
│  └─ srun/config.ini
├─ tests/                      # hardening / self-service / Wi-Fi Guard / GUI smoke tests
├─ docs/操作文档.md            # Chinese user manual
├─ docs/User-Guide.en.md       # English user guide (this translation)
├─ docs/版本历史与排障笔记.md  # Chinese development & troubleshooting notes
├─ README.en.md                # English README
├─ LICENSE                     # PolyForm Noncommercial License 1.0.0
├─ 使用说明.txt / 功能矩阵.md  # legacy Chinese manual / feature matrix
├─ 启动.cmd / 启动.vbs         # Windows launchers
├─ requirements.txt
└─ config.ini                  # template (empty account)
```

Runtime files created locally and **never committed**: `cred.*`, `accounts.dat`, `settings.json`, `wifi_guard.json`, `known_aps.json`, `self_session.json`, `portal_last.json`, `*.log`, etc. (all listed in `.gitignore`).

## Configuration Overview

Main `config.ini`:

```ini
[account]
username =
password =

[detect]
auto_launch = 1
preferred_engine = shifu   ; shifu=Shifu/ZTE ZX, srun=Srun
last_engine = shifu
self_url =                 ; optional; self-service auto-discovers when empty

[engines]
shifu_tls_verify = 1       ; only set 0 for legacy self-signed gateways
srun_tls_verify = 1

[ui]
theme = original           ; original | event_horizon | aurora_obsidian

[privacy]
mode = 0
; alias_mac = 02:11:22:33:44:55
; alias_hostname = ANON-DESKTOP
```

- `engines/shifu/wifi_guard.json`: generated after the first SSID selection; stores `target_ssids`, optional `wifi_password`, whitelist policy, etc.
- `engines/shifu/settings.json`: runtime settings such as `portal_delay_seconds` and account strategy.
- The Shifu engine's `engines/shifu/config.ini` `[setting]` accepts optional `online_sticky_seconds` (default 600, range 60–900) for online stickiness.

## Tests & Self-Checks

```powershell
python tests\test_hardening.py      # crypto, multi-account, self-service digest/pagination, alias, etc.
python tests\test_wifi_guard.py     # scanning/scoring/whitelist/readiness wait/online stickiness
python tests\test_theme_gui.py      # three-theme and tray-close protocol GUI smoke test
python AnonymousSelf.py --selftest  # self-service module self-test
```

Current baseline: `test_hardening` 18 tests, `test_wifi_guard` 31 tests, GUI smoke passed; `AnonymousSelf --selftest` 38 PASS / 0 FAIL. The obfuscated release also passed self-check and regression smoke verification.

## Security & Privacy Notes

- Credentials are encrypted locally and never distributed with the repo; the `config.ini` template has an empty account.
- `self_session.json` is effectively a temporary session key. Keep it local; never share or commit it.
- The display-layer anonymous alias is **not real network anonymity**: it does not change the NIC MAC, hostname, or TLS fingerprint. Actually modifying system identity may cause disconnects or break MAC binding; evaluate at your own risk.
- Use only on campus accounts and networks you are authorized to use, and follow your school's network policies.
- See [开源发布注意事项.md](开源发布注意事项.md) for release notes (Chinese).

## License & Non-Commercial Use

This project is licensed under the **PolyForm Noncommercial License 1.0.0** ([full official English text in LICENSE](LICENSE)).

- **Permitted**: any noncommercial purpose, including personal study, research, experimentation, testing, private entertainment, hobby projects, and use by charitable, educational, public research, and similar noncommercial organizations.
- **Prohibited without separate written permission from the copyright holder — any commercial use**, including but not limited to:
  - selling, reselling, or flipping this software or modified/derivative versions;
  - paid distribution, paywalled downloads, members-only access, or paid file-hosting/resource-site bundling;
  - commercial deployment, paid authentication-as-a-service, paid operations, commercial training, or commercial consulting using this software;
  - bundling this software in whole or in part into paid products, commercial services, or ad-monetized products;
  - any other direct or indirect use for commercial advantage.
- Redistributions must retain these terms (or the official license URL) and the `Required Notice` copyright lines.
- For commercial licensing, contact the copyright holder on GitHub [@mcpagent163](https://github.com/mcpagent163) for separate written permission. This section is a plain-language summary; if it conflicts with the official text in [LICENSE](LICENSE), the official text controls.

## Version Highlights

- **v9.33**: Network-not-ready no longer counts as a failure or triggers reconnects; DNS failures retry quickly without entering backoff; online stickiness; countdown logs throttled to 5 seconds and old countdown cancelled; manual reconnect skips Guard.
- **v9.32**: Preferred engine is pinned by the user; low-confidence/conflicting detection no longer switches to Srun; first-time trust for new BSSIDs under the same SSID.
- **v9.31**: Self-service window opens instantly with background URL validation; full paginated history fetched offline; display-layer alias.
- **v9.30**: Self-service password submitted with the same lowercase-hex MD5 digest as the Shifu page; error classification fixes.
- **v9.29**: X hides to tray and keeps keep-alive; already-online sessions can start the engine directly; SSID chooser confirmation fixed.
- **v9.28**: First-run SSID selection; wired ignores auto Wi-Fi; new self-service assistant UI.
- **v4.0.0**: First AP network detection/scanning and login implementation.

For the complete Chinese changelog and troubleshooting notes, see [docs/版本历史与排障笔记.md](docs/版本历史与排障笔记.md).
