# 匿名者 · 上网助手

**简体中文** | [English](README.en.md)

> 一个入口，先认网络，再认证。  
> 面向 Windows 的校园网自动识别与认证工具：自动判断当前是 **石斧 / 中兴 ZX** 还是 **深澜 Srun**（并识别锐捷 ePortal 线索），拉起对应认证引擎；同时提供 Wi-Fi Guard 自动连接、多账号管理、石斧自助页只读查询套壳、三套界面主题与托盘后台保活。

当前版本：**匿名者 v9.33 / 石斧引擎 v6.15**  
详细操作手册：[docs/操作文档.md](docs/操作文档.md) · [English User Guide](docs/User-Guide.en.md)

> [!IMPORTANT]
> **禁止商用声明**：本项目采用 **PolyForm Noncommercial License 1.0.0**，仅限非商业用途。未经版权所有者单独书面许可，**禁止任何商业使用**，包括但不限于转售、倒卖、付费分发、商业部署、付费代认证/代运维、商业培训、捆绑进有偿产品或服务。完整条款见 [LICENSE](LICENSE)。

<p align="center">
  <a href="http://f7jvxj.bot-keep.xyz/">
    <img src="docs/demo.png" alt="匿名者网络助手演示图" width="800">
  </a>
</p>

<p align="center">
  <a href="https://f7jvxj.bot-keep.xyz/">👉 点击查看在线演示</a>
</p>

---

## 📥 下载最新版

| 方式 | 获取地址 | 说明 |
|---|---|---|
| **混淆发行版（推荐普通用户）** | [GitHub Releases · Latest](https://github.com/mcpagent163/anonymous/releases/latest) | 下载 `AnonymousWiFiAssistant_v9.33_obfuscated.zip`，解压即用；不包含测试源码 |
| **完整源码（开发者/审计）** | `git clone https://github.com/mcpagent163/anonymous.git` | 可读源码，含 `tests/` 回归测试 |
| **校验值** | [Releases](https://github.com/mcpagent163/anonymous/releases/latest) 附件 `SHA256SUMS.txt` | 下载后建议核对压缩包 SHA-256 |

> **关于混淆**：上传到 Releases 的压缩包为混淆构建——Python 模块经过局部标识符重命名、注释/文档字符串剥离、字面量提升，并以 zlib + Base85 封装为自解压模块；仓库内源码保持可读。混淆仅用于提高直接阅读和照搬门槛，**不是不可逆加密或安全边界**。发行版仍为 Python 源码级兼容，首次运行按提示安装依赖即可。
>
> 如果下载的是 `v9.33` 混淆包，版本号、功能与仓库 `main` 分支一致；若 Release 已更新到更高版本，请以 Releases 页面最新标签为准。

---

## 功能一览

- **认证体系识别 + 首选引擎锁定**
  - 通过探测链、内网网关、认证页特征识别石斧 / 中兴 ZX、深澜 Srun，并给出锐捷 ePortal 线索。
  - 面板「认证引擎」可手动固定首选引擎（`preferred_engine`）。低置信度、证据冲突、已在线认不出体系时，不再乱切协议。
- **Wi-Fi Guard 自动连接**
  - 首次运行扫描周边 Wi-Fi，由用户选择目标校园网 SSID（可多选）；有线/其它上行自动忽略。
  - 候选 AP 评分、RSSI/频段优选、BSSID 白名单、视觉仿冒过滤；同 SSID 的新 BSSID 首次验证成功后才信任。
  - 在线粘性：确认在线后一段时间只做轻量 204 探测，不再每轮扫描/重连/刷日志。
  - 已关联目标 Wi-Fi 但 DNS/IP 尚未就绪时等待就绪，不主动断开重连；DNS 解析失败不计登录失败、不触发退避。
- **自动认证与保活**
  - 在线检测 → Portal 确认 → 当前账号认证 → 204 复验。
  - 倒计时支持热更新：改“无感立即”后旧倒计时立即取消。
  - 引擎后台保活；手动重连/切换账号立即生效。
- **多账号加密账号库**
  - 账号密码保存在本机加密账号库（Windows DPAPI / ANV4 账号库），不写明文配置。
  - 支持手动选择、按顺序回退、随机选择；用户名与密码始终成对读取。
- **石斧自助查询助手（只读）**
  - 自动发现真实自助管理基址（从上次会话、最近认证门户、认证日志），不再依赖过期网关地址。
  - 验证码图片内嵌显示，人工识别填写；登录成功保存会话 Cookie 供后续复用。
  - 密码按石斧自助网页同款规则做前端 MD5 摘要后提交。
  - 展示：今日/本月/累计流量与时长、余额/费用、本周期/上周期明细、在线设备 IP/MAC、已绑定 MAC、上网清单（自动离线获取全部分页，默认每页 100、最多 5000 条）。
  - 只调用只读接口，不执行强制下线、清 MAC、改密码、停复机等写操作。
- **展示层匿名别名**
  - 自助查询助手右上角「匿名别名…」可自定义或随机生成伪 MAC 与匿名主机名，用于替换界面展示。
  - **仅影响匿名者窗口里的显示**，不会修改真实网卡 MAC、Windows 主机名或学校网关看到的身份。
- **界面与托盘**
  - 三套主题：原黑护眼（`original`）、液态玻璃 · 黑洞粒子（`event_horizon`）、极光 · 曜石（`aurora_obsidian`）。
  - 点窗口 X 隐藏到系统托盘继续后台保活；彻底退出请用面板「退出程序」或托盘菜单「退出」。
- **隐私与安全**
  - 隐私模式：日志/显示账号、IP、MAC、域名、流量数值打码。
  - 只读模式：不发认证包，只做在线巡检。
  - 登录 TLS 默认严格校验；旧自签证书网关可在配置中显式关闭。
  - 自带安全回归、Wi-Fi Guard、GUI 冒烟测试。

## 运行环境

| 项目 | 要求 |
|---|---|
| 系统 | Windows 10 / 11（需要 `netsh wlan`、系统托盘） |
| Python | 3.10 及以上；本项目在 Python 3.14 实测 |
| 图形 | Tkinter（Python 官方安装包自带） |
| 依赖 | `requests`、`pystray`、`Pillow`、`cryptography`、`psutil` |

## 快速开始

### 方式一：下载混淆发行包（普通用户）

1. 打开 [Releases · Latest](https://github.com/mcpagent163/anonymous/releases/latest)，下载 `AnonymousWiFiAssistant_v9.33_obfuscated.zip`（或最新版本附件）与 `SHA256SUMS.txt`。
2. 校验 SHA-256 后解压到**固定目录**，例如 `D:\WIfibrom`。
3. 确保系统已安装 Python 3.10+ 且加入 PATH。
4. 双击目录里的 `启动.cmd`（或 `启动.vbs`）。首次启动会检查依赖并拉起面板。
5. 按下方「首次使用」完成账号、认证引擎、Wi-Fi SSID 设置。

> 不要从 `backup_v*` 备份目录启动，否则运行的是旧版本。更新后请完全退出旧托盘进程再启动新目录。

### 方式二：源码运行（开发者）

```powershell
git clone https://github.com/mcpagent163/anonymous.git
cd anonymous
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python AnonymousAuth.py --gui
```

也可以双击 `启动.cmd`，它会优先使用本机可用的 Python 解释器。

## 首次使用（三步）

1. **填账号**：面板首次运行会弹出账号输入框。填写校园网 Portal 的账号和密码（与石斧/深澜认证一致）。凭据保存在本机加密账号库。
2. **选认证引擎**：点面板「认证引擎」，选择你所在学校实际使用的体系：
   - 门户跳转 `.../webauth.do`、账号在石斧网页管理 → 选 **石斧 / 中兴 ZX**；
   - 学校明确是深澜 Srun（`srun_bx1` / `challenge` 接口）→ 选 **深澜 Srun**。
   - 选择会保存为 `preferred_engine`，之后自动流程优先采用，弱识别结果不会覆盖它。
3. **选校园网 Wi-Fi（仅无线）**：
   - 若当前是有线上行，自动忽略 Wi-Fi，直接进入认证。
   - 若检测到无线且尚未绑定目标 SSID，会弹出「首次设置 · 选择要自动连接的校园网 Wi-Fi」：勾选你的校园网 SSID（可 Ctrl 多选，当前已连接项会预选）→「保存并自动连接」。
   - Wi-Fi 密码留空即使用 Windows 已保存的配置；也可填写的密码只保存在本机 `engines/shifu/wifi_guard.json`。

完成后程序会自动识别并拉起对应引擎。点窗口右上角 **X** 只是隐藏到托盘继续保活；需要彻底退出时用面板「退出程序」或托盘右键「退出」。

## 常用操作

| 操作 | 位置 | 说明 |
|---|---|---|
| 立即识别并登录 | 主面板 | 重新执行在线检测 → 体系识别 → 拉起首选引擎 |
| 自动Wifi连接 | 主面板 / 侧栏 | 有线自动忽略；未选 SSID 先弹选择器；已选则扫描/优选/连接/认证/复验 |
| 认证引擎 | 主面板 / 侧栏 | 切换并固定首选认证引擎（石斧 / 深澜） |
| 自助查询 | 主面板 / 侧栏 | 打开「自助查询助手」，只读查看石斧网页数据 |
| 停止引擎 | 主面板 | 通知后台认证引擎优雅退出 |
| 隐藏到托盘 | 主面板 | 隐藏窗口但保留后台保活（点 X 同效） |
| 退出程序 | 主面板 | 优雅停止引擎并退出托盘 |
| 外观主题 | 面板顶部/设置 | 三主题即时切换并写入配置 |
| 隐私模式 | 面板设置 | 日志与界面显示打码 |

更完整的界面说明、配置项、故障排查见 **[docs/操作文档.md](docs/操作文档.md)**（[English](docs/User-Guide.en.md)）。

## 自助查询助手

1. 点「自助查询」打开窗口。窗口会立即显示，地址验活/自动发现/账号解密均在后台线程执行，不会卡界面。
2. 自助页地址通常会自动发现为学校真实认证门户（例如 `https://auth.example.edu.cn`），可手动修改。
3. 点「开始查询」：
   - 复用有效会话时无需验证码；
   - 需要登录时，弹窗会**直接显示验证码图片**，人工输入后回车/点确定；
   - 登录成功后会话 Cookie 保存到本机 `self_session.json`，后续查询自动复用，直到过期或手动「清掉已存会话」。
4. 查询结果在窗口下方列出：
   - 流量与时长概览（今日/本月/累计、余额/费用）；
   - 本周期 / 上周期 / 累计明细、剩余流量时长、套餐；
   - 在线设备数量及每台设备的 IP、MAC、终端类型、上线时间；
   - 已绑定 MAC；
   - 上网清单全部记录（自动遍历分页，不再只有网页第一页 10 条）。
5. 右上角「匿名别名…」可设置展示用伪 MAC / 匿名主机名。

> 自助查询只使用只读接口。密码提交前会按石斧自助网页的 JavaScript 规则做 MD5 小写十六进制摘要，不是明文直传，也不是把账号库密文填进去。

## 目录结构

```text
anonymous/
├─ AnonymousAuth.py            # 识别/配置/隐私/加密与入口
├─ AnonymousPanel.py           # Tk 主面板（三主题）、自助查询助手、Wi-Fi 首次选择
├─ AnonymousSelf.py            # 石斧自助只读查询、全量上网清单、展示别名
├─ AnonymousTraffic.py         # 流量监控
├─ AnonymousTUI.py             # 终端界面
├─ wifi_guard.py               # Wi-Fi Guard：扫描/评分/白名单/就绪等待/Portal 探测
├─ ui_themes.py / ui_effects.py# 主题与视觉效果
├─ engines/
│  ├─ shifu/ShifuAuth.py       # 石斧 / 中兴 ZX 认证引擎（v6.15）
│  ├─ shifu/config.ini         # 石斧引擎默认配置（不含真实凭据）
│  ├─ shifu/wifi_guard.example.json
│  ├─ srun/SrunCore.py / SrunAuth.py  # 深澜 Srun 认证
│  └─ srun/config.ini
├─ tests/                      # 加固/自助/Wi-Fi Guard/GUI 回归测试
├─ docs/操作文档.md            # 中文完整操作手册
├─ docs/User-Guide.en.md       # English User Guide
├─ docs/版本历史与排障笔记.md  # 历史变更与详细排障记录
├─ README.en.md                # English README
├─ LICENSE                     # PolyForm Noncommercial License 1.0.0（禁止商用）
├─ 使用说明.txt / 功能矩阵.md
├─ 启动.cmd / 启动.vbs
├─ requirements.txt
└─ config.ini                  # 模板（账号留空）
```

运行后会生成且**不会提交到仓库**的本机文件：`cred.*`、`accounts.dat`、`settings.json`、`wifi_guard.json`、`known_aps.json`、`self_session.json`、`portal_last.json`、`*.log` 等（已列入 `.gitignore`）。

## 配置速览

主配置 `config.ini`：

```ini
[account]
username =
password =

[detect]
auto_launch = 1
preferred_engine = shifu   ; shifu=石斧/中兴ZX, srun=深澜
last_engine = shifu
self_url =                 ; 可留空，由自助查询助手自动发现

[engines]
shifu_tls_verify = 1       ; 自签证书旧网关才显式改 0
srun_tls_verify = 1

[ui]
theme = original           ; original | event_horizon | aurora_obsidian

[privacy]
mode = 0
; alias_mac = 02:11:22:33:44:55
; alias_hostname = ANON-DESKTOP
```

- `engines/shifu/wifi_guard.json`：首次选择 SSID 后自动生成，保存 `target_ssids`、可选 `wifi_password`、白名单策略等。
- `engines/shifu/settings.json`：运行期设置（如 `portal_delay_seconds` 弹窗延迟、账号策略）。
- 石斧引擎 `engines/shifu/config.ini` 的 `[setting]` 可选 `online_sticky_seconds`（默认 600，范围 60~900）控制在线粘性时长。

## 测试与自检

```powershell
python tests\test_hardening.py      # 加密/多账号/自助登录摘要/分页/展示别名等
python tests\test_wifi_guard.py     # 扫描/评分/白名单/就绪等待/在线粘性相关
python tests\test_theme_gui.py      # 三主题与托盘关闭协议 GUI 冒烟
python AnonymousSelf.py --selftest  # 自助模块自检
```

当前版本回归基线：`test_hardening` 18 项、`test_wifi_guard` 31 项、GUI 冒烟全过；`AnonymousSelf --selftest` 38 PASS / 0 FAIL。混淆发行版另经自检与回归冒烟验证。

## 安全与隐私说明

- 账号密码默认保存在本机加密存储中，不随仓库分发；仓库中的 `config.ini` 模板账号为空。
- 自助查询的 `self_session.json` 等同临时会话钥匙，只保存在本机，不要分享或提交。
- 展示层匿名别名**不等于真实网络匿名**：不会更改网卡 MAC / 主机名 / TLS 指纹；真实修改系统身份可能导致断网、绑定失效，需自行评估。
- 请只用于你本人有权使用的校园网账号与网络，遵守所在学校网络管理规定。
- 详细发布注意事项见 [开源发布注意事项.md](开源发布注意事项.md)。

## 许可与禁止商用

本项目采用 **PolyForm Noncommercial License 1.0.0**（[完整英文条款 LICENSE](LICENSE)）。

- **允许**：任何非商业目的，包括个人学习、研究、实验、测试、私人娱乐、兴趣项目，以及慈善组织、教育机构、公共研究机构等非商业使用。
- **禁止未经版权所有者单独书面许可的任何商业使用**，包括但不限于：
  - 出售、转售、倒卖本软件或其修改版、衍生版；
  - 付费分发、付费下载、会员专享、付费网盘/资源站打包；
  - 将本软件用于商业部署、商业代认证、付费代运维、商业培训或商业咨询服务；
  - 将本软件整体或部分捆绑进有偿产品、商业服务或广告变现产品；
  - 以其他直接或间接获取商业利益的方式使用。
- 再分发时必须保留本许可条款或官方许可 URL，以及 `Required Notice` 版权声明。
- 商业授权请联系版权所有者（GitHub：[@mcpagent163](https://github.com/mcpagent163)）取得单独书面许可。本段为中文摘要，若与 [LICENSE](LICENSE) 英文正式条款冲突，以正式条款为准。

## 版本要点

- **v9.33**：Wi-Fi 未就绪不再误判失败/不重连；DNS 解析失败快速重试不进退避；在线粘性；倒计时日志 5 秒节流与旧倒计时取消；手动重连跳过 Guard。
- **v9.32**：首选认证引擎人为锁定，低置信/冲突识别不再乱切深澜；同 SSID 新 BSSID 首次信任。
- **v9.31**：自助窗口后台验活秒开；上网清单全量分页离线获取；展示层匿名别名。
- **v9.30**：自助登录密码按石斧网页同款 MD5 摘要提交；错误分类修正。
- **v9.29**：点 X 隐藏到托盘继续保活；已登录未下线也能直启引擎保活；SSID 选择确认修复。
- **v9.28**：首次运行选 SSID；有线忽略自动 Wi-Fi；自助查询助手新界面。
- **v4.0.0**：实现了第一个 AP 网络探测扫描与登录。

完整历史见 [docs/版本历史与排障笔记.md](docs/版本历史与排障笔记.md)。
