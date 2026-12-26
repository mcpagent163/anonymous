@echo off
chcp 936 >nul
cd /d "%~dp0"
title 匿名者
setlocal enabledelayedexpansion
set "PYTHONIOENCODING=utf-8"

set "ARG=%~1"
if /i "%ARG%"=="/kill" goto KILL
if /i "%ARG%"=="kill"  goto KILL

rem ============================================================
rem  第一步：这台机器能不能跑 Python
rem  纯净 Windows 上最常见的情况是根本没有 Python，
rem  以前脚本一头扎进 pip，最后只丢一屏红字，用户不知道从哪下手。
rem ============================================================

rem ============================================================
rem  【v9.22】系统识别：只用于"给对的话"，绝不拿来当门槛
rem
rem  以前这块的写法等于给 Win7 判死刑：找不到 Python 就一律
rem  "去 python.org 下最新版"。而 Win7 上 3.9 及以上**根本装不上**
rem  （官方 3.9 起要求 Win8.1+），用户照做只会得到一堆安装失败。
rem  实测这套代码在 3.5 以上都能跑，所以：
rem    · 识别到 Win7  → 明确告诉它最高只能 3.8.10，给能用的直链
rem    · 识别到 Win10/11 → 正常
rem    · 识别不出来   → 当 Win10 处理，照样往下走
rem  任何情况下都不在这里退出。
rem ============================================================
set "WINNAME="
ver | findstr /c:"6.1." >nul 2>nul && set "WINNAME=Windows 7"
ver | findstr /c:"6.2." >nul 2>nul && set "WINNAME=Windows 8"
ver | findstr /c:"6.3." >nul 2>nul && set "WINNAME=Windows 8.1"
ver | findstr /c:"10.0." >nul 2>nul && set "WINNAME=Windows 10"
if not defined WINNAME set "WINNAME=Windows（版本没认出来）"

rem Win10 与 Win11 都报 10.0，靠 build 号区分：22000 起是 Win11。
rem 只用于把话说准，不影响任何判断。
set "WINBUILD="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuildNumber 2^>nul ^| findstr /i "CurrentBuildNumber"') do set "WINBUILD=%%a"
if defined WINBUILD if %WINBUILD% GEQ 22000 set "WINNAME=Windows 11"
if defined WINBUILD if %WINBUILD% LSS 22000 if /i "%WINNAME%"=="Windows 10" set "WINNAME=Windows 10 (build %WINBUILD%)"

rem 系统位数（注意：64 位机器上跑 32 位 cmd 时 PROCESSOR_ARCHITECTURE 会报 x86，
rem 必须再看 PROCESSOR_ARCHITEW6432，否则会把 64 位机器当成 32 位）。
set "OSARCH=32"
if /i "%PROCESSOR_ARCHITECTURE%"=="AMD64" set "OSARCH=64"
if /i "%PROCESSOR_ARCHITECTURE%"=="ARM64" set "OSARCH=64"
if defined PROCESSOR_ARCHITEW6432 set "OSARCH=64"

set "PY="
set "PYLAUNCH="
set "PYW="
set "PYVER="
set "PYDESC="
set "PYBITS="
set "OSARCH=32"
set "PYSAVE=%~dp0python_path.txt"

rem ============================================================
rem  【v9.22 重写】Python 从哪儿来
rem
rem  旧版有三个明显问题，全是实机踩出来的：
rem    1) 硬门槛 3.8。机房普遍装的是 3.6 / 3.7，明明能跑却被判死刑。
rem       实测这套代码的真实底线是 3.5（用了 subprocess.run），
rem       没有任何 f-string 和 3.8 才有的语法。所以 3.5 以上一律放行。
rem    2) 只有"装 python.org 官方版"一条路。校园网把 python.org 拦了，
rem       用户看到提示、点开链接、打不开，然后就没有然后了。
rem    3) 找不到就 exit。机器上明明有绿色版 / conda / 机房预装版，
rem       只是没在 PATH 里，程序却直接放弃。
rem
rem  现在按这个顺序找，任意一个命中就用：
rem    0) 程序目录下的 python_path.txt（上次手填的，最优先）
rem    1) py 启动器
rem    2) PATH 里的 python / python3
rem    3) 常见安装目录（官方安装包、conda、全屋扫 C:\Python*）
rem    4) 都找不到 → 弹三条路让你选，其中一条是"我直接填路径"
rem ============================================================

rem ---- 0) 上次手填的路径 ----
rem 这里刻意不用 if (...) 括号块：括号块里的 %PYCUSTOM% 是在解析整块时
rem 就展开的，set /p 还没执行，拿到的永远是空值 —— 这是批处理最常见的坑。
if exist "%PYSAVE%" set /p PYCUSTOM=<"%PYSAVE%"
if defined PYCUSTOM set "PYCUSTOM=%PYCUSTOM:"=%"
if defined PYCUSTOM call :PROBE "%PYCUSTOM%"

rem ---- 1) py 启动器 ----
rem py -3 只选"默认"那个；机器上同时装了 64 位和 32 位时，
rem 默认可能是任意一个，所以把带位数后缀的也试一遍。
if not defined PY call :PROBE "py -3"
if not defined PY call :PROBE "py -3-%OSARCH%"
if not defined PY call :PROBE "py -3-64"
if not defined PY call :PROBE "py -3-32"
if not defined PY call :PROBE "py"

rem ---- 2) PATH ----
if not defined PY call :PROBE "python"
if not defined PY call :PROBE "python3"

rem ---- 3) 常见安装目录 ----
if not defined PY for /d %%d in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
    if not defined PY call :PROBE "%%~d\python.exe"
)
if not defined PY for /d %%d in ("C:\Python3*") do (
    if not defined PY call :PROBE "%%~d\python.exe"
)
if not defined PY for /d %%d in ("C:\Program Files\Python3*") do (
    if not defined PY call :PROBE "%%~d\python.exe"
)
if not defined PY for /d %%d in ("C:\Program Files (x86)\Python3*") do (
    if not defined PY call :PROBE "%%~d\python.exe"
)
rem conda / miniconda / 绿色版常见位置
for %%p in (
    "%USERPROFILE%\anaconda3\python.exe"
    "%USERPROFILE%\miniconda3\python.exe"
    "C:\ProgramData\Anaconda3\python.exe"
    "C:\ProgramData\Miniconda3\python.exe"
    "%LOCALAPPDATA%\Continuum\anaconda3\python.exe"
    "D:\Python3\python.exe"
    "D:\Python\python.exe"
) do (
    if not defined PY if exist %%p call :PROBE %%p
)

if not defined PY goto PY_MISSING

:PY_OK

rem ---------- 版本说明：低版本只提醒，不拦 ----------
if %PYVER% LSS 308 (
    echo.
    echo   [i] 用的是 Python %PYMAJ%.%PYMIN% %PYBITS%位（%PYDESC%）
    echo       版本偏旧，但没到不能用 —— 继续启动，不拦你。
    echo       这套代码最低 3.5 就能跑，机房装的旧版放心用。
)

rem ---------- 无窗口解释器 ----------
rem 有 exe 路径就找同目录的 pythonw.exe；用 py 启动器就走 py -3w。
set "PYWPATH="
if defined PYLAUNCH (
    set "PYW=py -3w"
) else (
    for %%f in (%PY%) do (
        if exist "%%~dpfpythonw.exe" set "PYWPATH="%%~dpfpythonw.exe""
    )
    if defined PYWPATH (
        set "PYW=%PYWPATH%"
    ) else (
        rem 没在同目录找到 pythonw.exe：PATH 里装了 python 的话通常也有 pythonw
        where pythonw >nul 2>nul && (set "PYW=pythonw") || (set "PYW=%PY%")
    )
)

rem ---------- 高级参数（平时用不到，不写在界面上） ----------
if /i "%ARG%"=="/python" goto ASK_PATH

if /i "%ARG%"=="/selftest" (
    %PY% AnonymousAuth.py --selftest
    echo.
    pause
    exit /b 0
)
if /i "%ARG%"=="/doctor" (
    %PY% AnonymousAuth.py --doctor
    echo.
    pause
    exit /b 0
)
if /i "%ARG%"=="/tui" (
    %PY% AnonymousTUI.py
    pause
    exit /b 0
)
if /i "%ARG%"=="/update" (
    %PY% AnonymousAuth.py --oui-update
    echo.
    pause
    exit /b 0
)
if /i "%ARG%"=="/detect" (
    %PY% AnonymousAuth.py --detect
    echo.
    pause
    exit /b 0
)
if /i "%ARG%"=="/install" goto CHECK_DEPS
if /i "%ARG%"=="/autostart" goto AUTOSTART
if /i "%ARG%"=="/build" goto BUILD
if /i "%ARG%"=="/precheck" goto PRECHECK

rem ============================================================
rem  第二步：依赖齐不齐，缺哪些
rem ============================================================

:CHECK_DEPS
set "MISS="
for %%m in (requests pystray PIL cryptography psutil) do (
    %PY% -c "import %%m" >nul 2>nul
    if errorlevel 1 set "MISS=!MISS! %%m"
)

if not "%ARG%"=="/install" if not defined MISS goto LAUNCH

echo.
echo   ----------------------------------------------------------
if defined MISS (
    echo   还缺这几样：!MISS!
    echo     requests      石斧引擎联网，缺了直接起不来
    echo     pystray       右下角的骷髅托盘
    echo     pillow        窗口图标（缺了会变成 tk 的羽毛）
    echo     cryptography  账号加密（缺了降级成弱加密）
    echo     psutil        实时上下行 / 今日流量（缺了速度栏显示 --）
) else (
    echo   依赖已经齐了，什么都不用装。
)
echo   ----------------------------------------------------------
echo.

if not "%ARG%"=="/install" (
    set /p "ANS=  现在自动安装吗？直接回车＝装，输入 n＝跳过： "
    if /i "!ANS!"=="n" goto LAUNCH
)

echo.
echo   [1/3] 升级 pip ...
%PY% -m pip install --upgrade pip -i https://pypi.tuna.tsinghua.edu.cn/simple --disable-pip-version-check
echo.
echo   [2/3] 安装 requests / pystray / pillow / cryptography / psutil ...
if "%PYBITS%"=="32" echo   [i] 32 位解释器：个别包可能没有 32 位 wheel，装不上会再试一次换源。
%PY% -m pip install requests pystray pillow cryptography psutil -i https://pypi.tuna.tsinghua.edu.cn/simple --disable-pip-version-check
if errorlevel 1 (
    rem 32 位 / 老版本上清华源偶发缺 wheel，换阿里云再试一次，别一次失败就判死
    echo.
    echo   [i] 清华源这次没成，换阿里云重试一次 ...
    %PY% -m pip install requests pystray pillow cryptography psutil -i https://mirrors.aliyun.com/pypi/simple --disable-pip-version-check
)
echo.
echo   [3/3] 逐个验收 ...
set "FAIL="
for %%m in (requests pystray PIL cryptography psutil) do (
    %PY% -c "import %%m" >nul 2>nul
    if errorlevel 1 set "FAIL=!FAIL! %%m"
)

if defined FAIL (
    echo.
    echo   [x] 还有没装上的：!FAIL!
    echo       1^) 网络被挡：换清华源，脚本里已经带了 -i
    echo       2^) 装错解释器：先 where python，确认和这里用的是同一个
    echo       3^) 权限不足：右键这个文件，选「以管理员身份运行」
    echo.
    pause
    exit /b 1
)

echo   [OK] 五样都齐了（requests / pystray / pillow / cryptography / psutil）。
echo.
if /i "%ARG%"=="/install" (
    pause
    exit /b 0
)

rem ============================================================
rem  第三步：启动。黑窗一闪就退，只留面板。
rem ============================================================

:LAUNCH
set "EXTRA="
if /i "%ARG%"=="/safe" set "EXTRA=--safe-start"

rem ============================================================
rem  启动前三道门：Python 在、tkinter 在、脚本没语法错
rem  以前直接 start pythonw 然后 exit，pythonw 没有控制台，
rem  import 一崩就是静默死亡 —— 用户那边只看到"双击了，什么都没发生"。
rem ============================================================

set "PYT=%PY%"

%PYT% -c "import tkinter" >nul 2>nul
if errorlevel 1 goto NO_TK

%PYT% -c "import ast,io;ast.parse(io.open('AnonymousAuth.py',encoding='utf-8').read())" >nul 2>nul
if errorlevel 1 (
    echo.
    echo   [x] AnonymousAuth.py 解析失败，面板起不来。
    echo       注意：这多半不是文件坏了，而是 Python 版本太低读不懂新语法。
    echo       先看下面报的是哪一行、什么错：
    echo.
    %PYT% -c "import ast,io;ast.parse(io.open('AnonymousAuth.py',encoding='utf-8').read())"
    echo.
    echo   ----------------------------------------------------------
    echo   本机 Python %PYMAJ%.%PYMIN%，本身在能跑的范围内（3.5 以上都支持），
    echo   所以这里报错更可能是文件不完整（复制/解压断在中途）。
    echo   把上面那行错误原文发我；想先排除解释器因素，就执行：
    echo        启动.cmd /python
    echo   换一个 Python 再试。
    echo   ----------------------------------------------------------
    pause
    exit /b 1
)

del /q panel.pid >nul 2>nul

echo.
echo   正在启动面板 ...
rem %PYW% 已经是可直接执行的完整命令（可能带引号，也可能带 py -3w），
rem 所以这里不能再套一层引号，否则路径带空格时会被拆成两段。
start "" %PYW% "%~dp0AnonymousAuth.py" --gui %EXTRA%

rem 等 3 秒：面板建完窗口才写 panel.pid，没写出来就是没起来
ping -n 4 127.0.0.1 >nul

if exist panel.pid (
    echo   [OK] 面板已启动，这个黑窗 2 秒后自己关。
    ping -n 3 127.0.0.1 >nul
    exit /b 0
)

rem 走到这里 = 面板确实没起来。改用带控制台的方式重跑，让报错露出来。
echo   [x] 面板没起来（panel.pid 没出现）。下面用控制台方式重跑一次，
echo       报错会直接打在这里：
echo.
%PYT% "%~dp0AnonymousAuth.py" --gui %EXTRA%
echo.
echo   ----------------------------------------------------------
echo   上面就是真实报错。要么发给我，要么看 startup.log：
echo       月光宝盒：把这段文字整段复制
echo   ----------------------------------------------------------
pause
exit /b 1

rem ============================================================

rem ============================================================
rem  静默预检（启动.vbs 专用）
rem  只回答一件事：现在能不能直接起面板、全程不用交互。
rem  返回码：0=能   2=缺依赖   3=缺 tkinter   4=没 Python
rem  为什么要它：vbs 用隐藏窗口跑，一旦走到 set /p 或 pause
rem  就会永远挂在那儿（用户看不见也按不到）。所以先静默问一遍。
rem ============================================================

:PRECHECK
if not defined PY exit /b 4
set "PYT=%PY%"
%PYT% -c "import tkinter" >nul 2>nul
if errorlevel 1 exit /b 3
%PYT% -c "import requests, pystray, PIL, cryptography, psutil" >nul 2>nul
if errorlevel 1 exit /b 2
exit /b 0

:AUTOSTART
echo.
echo   开机自启：开机后自动识别并登录，不弹面板。
echo   [1] 开启（默认）
echo   [2] 关闭
echo.
set /p "PICK=  选择 1 或 2： "
if "%PICK%"=="2" goto AUTOSTART_OFF
%PY% AnonymousAuth.py --autostart on
echo.
pause
exit /b 0

:AUTOSTART_OFF
%PY% AnonymousAuth.py --autostart off
echo.
pause
exit /b 0

rem ============================================================

:BUILD
echo.
echo   打包成 exe（需要先装 pyinstaller）...
%PY% -c "import PyInstaller" >nul 2>nul
if errorlevel 1 (
    echo   正在装 pyinstaller ...
    %PY% -m pip install pyinstaller -i https://pypi.tuna.tsinghua.edu.cn/simple
)
echo.
echo   [1/3] 主程序 ...
%PY% -m PyInstaller -F -i skull.ico -n 匿名者 --distpath dist --workpath build\main --specpath build AnonymousAuth.py
if errorlevel 1 goto BUILD_FAIL
echo   [2/3] 深澜引擎 ...
pushd engines\srun
%PY% -m PyInstaller -F -w -i ..\..\skull.ico -n SrunAuth --distpath . --workpath ..\..\build\srun --specpath ..\..\build SrunAuth.py
if errorlevel 1 goto BUILD_FAIL_POP
popd
echo   [3/3] 石斧引擎 ...
pushd engines\shifu
%PY% -m PyInstaller -F -w -i ..\..\skull.ico -n ShifuAuth --distpath . --workpath ..\..\build\shifu --specpath ..\..\build ShifuAuth.py
if errorlevel 1 goto BUILD_FAIL_POP
popd
echo.
echo   [OK] 产物：
echo        dist\匿名者.exe
echo        engines\srun\SrunAuth.exe
echo        engines\shifu\ShifuAuth.exe
echo.
echo   注意：engines 目录要和主 exe 保持同级。
pause
exit /b 0

:BUILD_FAIL_POP
popd
:BUILD_FAIL
echo.
echo   [x] 打包失败，看上面的报错。
pause
exit /b 1

rem ============================================================

:KILL
rem 打包成 exe 的，按 exe 名直接杀
taskkill /f /im 匿名者.exe >nul 2>nul
taskkill /f /im 匿名者融合助手.exe >nul 2>nul
taskkill /f /im SrunAuth.exe >nul 2>nul
taskkill /f /im ShifuAuth.exe >nul 2>nul
rem 源码跑的时候进程名是 python.exe / pythonw.exe，按 exe 名根本杀不到。
rem 以前的 强制退出.cmd 就是栽在这里：用户以为杀干净了，其实还在跑。
rem 现在按"命令行里带本目录脚本名"精确匹配，只动自己的，不误伤别的 Python。
if defined PY (
    echo   按脚本名清理引擎 ...
    %PY% -c "import AnonymousAuth as A;print('  srun :', A.kill_engine_processes('srun'));print('  shifu:', A.kill_engine_processes('shifu'))" 2>nul
    echo   按 PID 结束面板 ...
    %PY% -c "import os;p=int(open('panel.pid').read().strip()) if os.path.exists('panel.pid') else 0;os.kill(p,9) if p else print('  panel: 未运行')" 2>nul
)
del /q panel.pid >nul 2>nul
del /q "engines\srun\quit.flag" >nul 2>nul
del /q "engines\shifu\quit.flag" >nul 2>nul
echo.
echo   已结束本工具留下的进程（不存在的会安静跳过）。
echo.
pause
exit /b 0

rem ============================================================

rem ============================================================
rem  缺 tkinter：不砍死，给两条能走的路
rem  机房预装版、conda 基础环境、微软商店版都可能没带 tcl/tk。
rem  以前这里直接 exit 1，等于告诉用户"你这台机器用不了"。
rem  其实换成它自己装的另一个 Python 就行，或者干脆用控制台版。
rem ============================================================
:NO_TK
if /i "%ARG%"=="/precheck" exit /b 3
echo.
echo   ----------------------------------------------------------
echo   这个 Python 没带 tkinter（图形界面库），面板画不出来。
echo   常见于：精简版 / conda 基础环境 / 微软商店版 / 机房定制版。
echo.
echo   当前用的：%PYDESC%（Python %PYMAJ%.%PYMIN% %PYBITS%位）
echo   ----------------------------------------------------------
echo.
echo   [1] 换一个 Python（我填路径）—— 装了官方版的话基本都在
echo   [2] 不换，用控制台版继续 —— 功能都在，只是没图形界面
echo   [3] 退出
echo.
set /p "PICK=  选 1 / 2 / 3（直接回车＝1）： "
if "%PICK%"=="2" goto RUN_TUI
if "%PICK%"=="3" goto GIVE_UP
goto ASK_PATH

:RUN_TUI
echo.
echo   正在启动控制台版 ...
echo.
%PYT% "%~dp0AnonymousTUI.py"
echo.
echo   控制台版已退出。
pause
exit /b 0

:PY_MISSING
rem 静默预检（启动.vbs 用隐藏窗口跑）里绝对不能出现 set /p 和 pause，
rem 否则窗口看不见、也按不到，用户只会觉得"双击了没反应"。
rem 以前的写法是先 goto NO_PYTHON 再问，正好踩了这个坑。
if /i "%ARG%"=="/precheck" exit /b 4

:NO_PYTHON
echo.
echo   ==========================================================
echo     没找到 Python —— 但先别急，这条路没堵死
echo   ==========================================================
echo.
echo   当前系统：%WINNAME%
echo.
echo   本工具是 Python 写的，机器上要有 Python 3.5 以上。
echo   注意：**不需要 3.8**，3.5 / 3.6 / 3.7 都能跑，机房预装的旧版直接能用。
echo.
echo   [1] 我电脑上其实装了（绿色版 / 机房预装 / conda 都算）
echo         -> 我告诉你 python.exe 在哪，你填进来就行
echo   [2] 帮我打开国内镜像下载安装包
echo         -> 不用翻墙、不受校园网拦 python.org 影响
echo   [3] 先不管，退出
echo.
set /p "PICK=  选 1 / 2 / 3（直接回车＝1）： "
if "%PICK%"=="2" goto DL_PYTHON
if "%PICK%"=="3" goto GIVE_UP
goto ASK_PATH

rem ============================================================
rem  CLEANPATH：把"人拖进来的东西"洗成能直接用的路径
rem
rem  拖文件到控制台窗口时，Windows 给的是：  "C:\Python37\python.exe" 加一个尾随空格
rem  带引号、还带空格。直接拿去 if exist，判定一定是不存在，
rem  然后把锅甩给用户 —— 这就是"我明明填对了它说找不到"的来源。
rem ============================================================
rem ============================================================
rem  CLEANPATH：把"人拖进来的东西"洗成能直接用的路径
rem
rem  拖文件到控制台窗口时，Windows 给的是：  "C:\Python37\python.exe" 加一个尾随空格
rem  带引号、还带空格。直接拿去 if exist，判定一定是不存在 ——
rem  用户明明填对了，却被告知"路径不存在"，这是本文件最不该犯的错。
rem ============================================================
rem ============================================================
rem  CLEANPATH：把"人拖进来的东西"洗成能直接用的路径
rem
rem  这一版修掉一个真 bug：目录判定原本写的是
rem        if exist "%CPATH%\"
rem  带引号的目录路径在 cmd 里**永远是假**（引号破坏了目录识别），
rem  所以"只填文件夹自动补 python.exe"从来没生效过。
rem  正确写法是借 NUL 设备：if exist "目录\NUL"，它对目录恒为真。
rem ============================================================
:CLEANPATH
if not defined CPATH goto :eof
rem 1) 去引号（可能有多对）
set "CPATH=%CPATH:"=%"
if not defined CPATH goto :eof
rem 2) 去首尾空格 / 制表符 / 全角空格（中文输入法下回车前经常带一个）
:CLEAN_T1
if not defined CPATH goto :eof
if "%CPATH:~-1%"==" " (
    set "CPATH=%CPATH:~0,-1%"
    goto CLEAN_T1
)
if "%CPATH:~-1%"=="	" (
    set "CPATH=%CPATH:~0,-1%"
    goto CLEAN_T1
)
if "%CPATH:~-1%"=="　" (
    set "CPATH=%CPATH:~0,-1%"
    goto CLEAN_T1
)
if "%CPATH:~0,1%"==" " (
    set "CPATH=%CPATH:~1%"
    goto CLEAN_T1
)
if "%CPATH:~0,1%"=="　" (
    set "CPATH=%CPATH:~1%"
    goto CLEAN_T1
)
rem 3) 去尾随反斜杠（C:\ 这种根路径留着，否则会变成光秃秃一个 C:）
:CLEAN_T2
if not defined CPATH goto :eof
if "%CPATH:~-1%"=="\" if not "%CPATH:~-2,1%"==":" (
    set "CPATH=%CPATH:~0,-1%"
    goto CLEAN_T2
)
rem 4) 只给了文件夹（C:\Python37 这种）→ 自己补 python.exe
rem    注意：必须用 \NUL 判目录，不能写 if exist "%CPATH%\"
if exist "%CPATH%\NUL" set "CPATH=%CPATH%\python.exe"
rem 5) 漏了 .exe（资源管理器默认隐藏扩展名，复制出来常是这样）
if not exist "%CPATH%" if exist "%CPATH%.exe" set "CPATH=%CPATH%.exe"
goto :eof

rem ============================================================
rem  ASK_PATH：让用户指一条路
rem
rem  规则改成和人直觉一致的那条：**回车＝确认你刚输入的那个路径**。
rem     · 有内容 + 回车  → 立刻认这个路径（洗一遍就拿去验证）
rem     · 空 + 回车      → 什么都没输入，重问一行（不退出）
rem     · 打 Q + 回车    → 退出
rem  整段包在 setlocal disabledelayedexpansion 里：路径有 ! 不会被吞；
rem  退出时 endlocal & set 把 :PROBE 的探测结果带回去，不会因作用域丢失。
rem ============================================================
:ASK_PATH
setlocal disabledelayedexpansion
:ASK_INPUT
echo.
echo   ----------------------------------------------------------
echo   把 python.exe 拖进这个窗口，或者粘贴完整路径，回车确认。
echo   例子：
echo      C:\Python37\python.exe
echo      D:\tools\python-3.6.8\python.exe
echo      C:\Users\你的名字\anaconda3\python.exe
echo.
echo   只填文件夹也行（比如 C:\Python37），会自动补 \python.exe。
echo   找不到：Win+R 开 cmd，敲  where python  ，把输出整条复制过来。
echo   ----------------------------------------------------------
echo.
set "CPATH="
set /p "CPATH=  路径（回车确认；留空则重来；Q 退出）： "
call :CLEANPATH
if /i "%CPATH%"=="Q" (endlocal & goto GIVE_UP)
if /i "%CPATH%"=="quit" (endlocal & goto GIVE_UP)
if /i "%CPATH%"=="exit" (endlocal & goto GIVE_UP)
if not defined CPATH (
    echo.
    echo   （这次什么都没输入，重来一次。要退出是打 Q 再回车。）
    goto ASK_INPUT
)
rem F＝跳过验证强制使用上一次输入的路径。给他留一条不被卡死的退路。
if /i "%CPATH%"=="F" (
    if not defined PLAST (
        echo.
        echo   （还没有可用的路径 —— 先把路径填一次，我才能记住它。）
        goto ASK_INPUT
    )
    set "CPATH=%PLAST%"
    if not exist "%CPATH%" (
        echo.
        echo   （上一次那个路径现在又不存在了：%CPATH%）
        goto ASK_INPUT
    )
    set "PY="%PLAST%""
    set "PYVER=999"
    set "PYBITS=?"
    set "PYMAJ=?"
    set "PYMIN=?"
    set "PYDESC=%PLAST%"
    set "PYLAUNCH="
    set "PYFORCED=1"
    echo.
    echo   [i] 已按你的要求跳过验证，直接用它。
    goto ASK_OK
)
echo.
echo   [1/3] 你输入的路径，清洗后是：
echo         %CPATH%
if exist "%CPATH%\NUL" (
    echo         ^(这是文件夹，应该已经被补成 python.exe；没补上说明目录名不对^)
)
if not exist "%CPATH%" (
    echo.
    echo   [x] 上面这个路径不存在。
    echo.
    echo       已经替你处理过：去引号、去首尾空格与全角空格、
    echo       去尾随反斜杠、文件夹自动补 python.exe、漏 .exe 自动补。
    echo       还不对就是路径本身打错了，或者盘符不对。
    echo.
    echo       最省事的办法：Win+R 开 cmd，敲  where python  ，
    echo       把输出的那一整行复制过来粘贴。
    echo.
    goto ASK_INPUT
)
echo   [2/3] 文件存在，正在试跑它（验版本）...
set "PLAST=%CPATH%"
call :PROBE "%CPATH%"
if not defined PY (
    echo.
    echo   [x] 没能确认它能跑起来。
    call :PROBE_WHY
    echo.
    echo   接下来两条路，选一条：
    echo     · 路径打错了 / 想换一个 -^> 直接重新输入路径
    echo     · 想先跳过验证、就用这个文件 -^> 输入 F 回车
    echo       ^(跳过版本检查，出问题自己承担；先确认它能双击打开^)
    echo.
    echo   如果黑窗刚才卡住过很久没反应，多半是弹了个错误框被挡住了，
    echo   到任务栏找找有没有一个小窗口要点"确定"。
    echo.
    goto ASK_INPUT
)
echo   [3/3] 验证通过：Python %PYMAJ%.%PYMIN% %PYBITS%位

:ASK_OK
rem 记住这个路径，下次双击就不用再填
> "%PYSAVE%" echo(%CPATH%
echo.
echo   [OK] 以后就用这个：%CPATH%
if defined PYFORCED (
    echo        ^(验证被跳过，版本号未知 —— 能用就行^)
) else (
    echo        Python %PYMAJ%.%PYMIN% %PYBITS%位，已记到 python_path.txt，下次双击自动用。
)
echo.
rem 把 :PROBE 的成果带出 setlocal，同时清掉 /python 参数免得回头又跳回来
endlocal & set "PY=%PY%" & set "PYVER=%PYVER%" & set "PYMAJ=%PYMAJ%" & set "PYMIN=%PYMIN%" & set "PYDESC=%PYDESC%" & set "PYBITS=%PYBITS%" & set "PYLAUNCH=%PYLAUNCH%" & set "PYFORCED=%PYFORCED%" & set "ARG=" & goto PY_OK

rem ---------------- 镜像下载 ----------------
:DL_PYTHON
echo.
if /i "%WINNAME%"=="Windows 7" (
    echo   [注意] 你是 Windows 7 —— 这一条很重要：
    echo       **Win7 最高只能装 Python 3.8.10**，3.9 及以上装不上
    echo       ^(官方从 3.9 起要求 Win8.1^)。所以别去下"最新版"，
    echo       那是白费劲 —— 装到一半会报错。
    echo.
    echo       下面这个是 Win7 能用的最后一版，直接下：
    echo       https://mirrors.huaweicloud.com/python/3.8.10/python-3.8.10-amd64.exe
    echo.
    echo       装的时候第一屏务必勾上：
    echo         [x] Add Python 3.8 to PATH
    echo         [x] Install launcher for all users
    echo.
    set /p "GO=  现在打开这个下载页吗？回车＝打开，n＝不打开： "
    if /i "!GO!"=="n" goto GIVE_UP
    start "" "https://mirrors.huaweicloud.com/python/3.8.10/python-3.8.10-amd64.exe"
) else (
    echo   给你两个国内镜像，都不经过 python.org，校园网拦不到：
    echo.
    echo     [A] 华为云（推荐，速度稳）
    echo         https://mirrors.huaweicloud.com/python/3.11.9/python-3.11.9-amd64.exe
    echo     [B] 阿里云
    echo         https://mirrors.aliyun.com/python-release/windows/python-3.9.9-amd64.exe
    echo.
    echo   装的时候第一屏务必勾上：
    echo     [x] Add python.exe to PATH
    echo     [x] py launcher
    echo.
    set /p "GO=  打开哪个？输入 A 或 B，直接回车＝A，n＝都不打开： "
    if /i "!GO!"=="n" goto GIVE_UP
    if /i "!GO!"=="B" (
        start "" "https://mirrors.aliyun.com/python-release/windows/python-3.9.9-amd64.exe"
    ) else (
        start "" "https://mirrors.huaweicloud.com/python/3.11.9/python-3.11.9-amd64.exe"
    )
)
echo.
echo   下完双击安装，装完关掉本窗口重新双击 启动.vbs 就行。
echo   如果这台机器上其实已经有 Python，只是没加进 PATH，
echo   下次启动时选 [1] 直接把路径填进来更省事。
echo.
pause
exit /b 1

:GIVE_UP
echo.
echo   已退出。任何时候重新双击 启动.vbs 都还能再来一次，
echo   也可以先用  启动.cmd /python  直接把解释器路径告诉它。
echo.
pause
exit /b 4

rem ============================================================
rem  PROBE：试一个解释器，能用就记下来
rem  用法：call :PROBE "py -3"   或   call :PROBE "C:\Python37\python.exe"
rem  成功：PY / PYVER / PYDESC 有值；PYLAUNCH=1 表示走的是 py 启动器
rem  失败：什么都不改，调用方继续试下一个
rem ============================================================
:PROBE
rem 探测一个解释器到底能不能跑。
rem 这里刻意不用 for /f 直接吃命令输出：引号 + 重定向 + usebackq 叠在一起时，
rem 只要命令本身报错（比如缺 DLL），for 什么都拿不到、也看不到原因，
rem 用户只能看到"跑不起来"——10 次 20 次都过不去，还查不出为什么。
rem 改成先落盘再读：失败的时候能把解释器自己说的话原样打出来。
set "PV="
set "POK="
set "PFILE=%TEMP%\anon_pyver.txt"
if not defined TEMP set "PFILE=%~dp0anon_pyver.txt"
rem exe 路径要加引号；py / py -3 这种"命令本身带空格"不能加
set "PCMD=%~1"
if exist "%~1" set "PCMD="%~1""
rem 只输出一行带前缀的版本号，避免警告信息混进来被当成版本号
rem 一次跑出两行：版本折算值 + 解释器位数。
rem 32 位 Python 装在 64 位系统上是完全合法的组合，但不显示出来就没法排查
rem pip 装不上 wheel 这类问题，所以顺手一起取。
%PCMD% -c "import sys,struct;print('PYVER='+str(sys.version_info[0]*100+sys.version_info[1]));print('PYBITS='+str(struct.calcsize('P')*8))" >"%PFILE%" 2>&1
set "PRC=%ERRORLEVEL%"
set "PV="
set "PYBITS="
for /f "tokens=2 delims==" %%v in ('findstr /b "PYVER=" "%PFILE%" 2^>nul') do set "PV=%%v"
for /f "tokens=2 delims==" %%v in ('findstr /b "PYBITS=" "%PFILE%" 2^>nul') do set "PYBITS=%%v"
if not defined PV goto :eof
rem 真实底线是 3.5（用了 subprocess.run）。低于它一定跑不起来，直接跳过。
if %PV% LSS 305 goto :eof
rem 这里存 PCMD，不是 %1：
rem   %1 对 "py -3" 这种命令是带引号的 -> PY="py -3" -> 后面 "%py%" -m pip
rem   会被当成一个叫 py -3 的文件，报 ""py -3"" 不是内部或外部命令。
rem   PCMD 已经按需处理过：是真实 exe 路径才加引号，是命令就保持裸文本。
set "PY=%PCMD%"
set "PYVER=%PV%"
set "PYDESC=%~1"
rem PV 是 3*100+minor 的整数（307 / 310），拆成两段给用户看。
set /a PYMAJ=PV/100
set /a PYMIN=PV%%100
rem 只有命令本身是 py 启动器时才走 py -3w；PATH 里的 python 不是启动器。
set "PYLAUNCH="
if /i "%~1"=="py" set "PYLAUNCH=1"
if /i "%~1"=="py -3" set "PYLAUNCH=1"
set "POK=1"
goto :eof

rem ------------------------------------------------------------
rem  PROBE_WHY：把解释器自己报的原话打出来，并认几个最常见的坑
rem ------------------------------------------------------------
:PROBE_WHY
echo.
echo   ---- 它自己报的原话 ----
if exist "%PFILE%" (
    type "%PFILE%"
) else (
    echo   ^(没有任何输出，可能被安全软件拦了，或者窗口被一个错误框挡住^)
)
echo   ------------------------
if not exist "%PFILE%" goto PROBE_WHY_END
findstr /i /c:"api-ms-win-crt" "%PFILE%" >nul 2>nul && (
    echo.
    echo   >>> 命中：Win7 上没有 Universal C Runtime。
    echo       Python 3.7 起必须依赖它，Win7 出厂不带，所以 python.exe
    echo       双击就报缺 api-ms-win-crt-runtime-l1-1-0.dll。
    echo       这一步不是路径错了，装运行库就好：
    echo         1. 装 KB2999226（Windows 更新里搜 KB2999226）
    echo         2. 或者装 VC++ 2015-2019 Redistributable，x86 与 x64 都装
    echo       装完重启，再重新跑本文件。
)
findstr /i /c:"api-ms-win-core" "%PFILE%" >nul 2>nul && (
    echo.
    echo   >>> 命中：同样是运行库缺失（api-ms-win-core-*），按上面两步装。
)
findstr /i /c:"0xc000007b" "%PFILE%" >nul 2>nul && (
    echo.
    echo   >>> 命中：0xc000007b，位数或运行库不匹配。
    echo       64 位系统请装 64 位的 Python 和 64 位的运行库；混装就会这样。
)
findstr /i /c:"拒绝访问" "%PFILE%" >nul 2>nul && (
    echo.
    echo   >>> 命中：拒绝访问。用管理员身份重新打开本文件试试。
)
:PROBE_WHY_END
echo.
echo   ==================== 归因分两侧 ====================
echo   【环境侧】改不了，只能适配
echo      系统      : %WINNAME%
echo      系统位数  : %OSARCH% 位
echo      解释器位数: %PYBITS% 位（32 位 Python 跑在 64 位系统上是正常的）
echo      判断要点  : 位数不一致本身不是错；pip 只装同位数 wheel，
echo                  所以装依赖失败时才需要回头看这一行。
echo.
echo   【程序侧】可修，通常是这里的问题
echo      候选解释器: %PCMD%
echo      真实输出  : 见上面那段「它自己报的原话」
echo      判断要点  : 有英文报错 -> 照报错办；没有输出 -> 多半卡在被挡住的
echo                  错误框，或被杀软拦了；括号、引号、空格这类问题
echo                  一律属于程序侧，不要往系统身上推。
echo   ====================================================
goto :eof
