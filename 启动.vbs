' ============================================================
'  匿名者 · 上网助手   无黑框启动器
'
'  它只是 启动.cmd 的一层"外壳"，不重复任何逻辑：
'    1) 先用隐藏窗口跑 启动.cmd /precheck（静默预检，不问任何问题）
'    2) 预检通过 → 隐藏窗口正式启动，全程看不到黑框
'    3) 预检没过 → 弹个提示，再把带黑框的 启动.cmd 打开，让用户自己看报错
'    4) 3 秒后还没起来 → 指出 startup_error.txt 在哪
'
'  为什么不直接 start pythonw：
'    pythonw 没有控制台，import 一崩就是静默死亡，用户只看到"双击了没反应"。
'  所以必须留一条能看见报错的路。
' ============================================================

Option Explicit

Dim fso, sh, here, cmdPath, q, rc, line

Set fso = CreateObject("Scripting.FileSystemObject")
Set sh  = CreateObject("WScript.Shell")

here = fso.GetParentFolderName(WScript.ScriptFullName)
sh.CurrentDirectory = here
cmdPath = here & "\启动.cmd"
q = Chr(34)

If Not fso.FileExists(cmdPath) Then
    MsgBox "找不到 启动.cmd。" & vbCrLf & vbCrLf & _
           "请确认整个文件夹是完整解压出来的（不要只把几个文件拖出来）。", _
           16, "匿名者 · 上网助手"
    WScript.Quit 1
End If

' ---------- 第一步：静默预检 ----------
' 返回码：0=能直接起  2=缺第三方库  3=缺 tkinter  4=没 Python
line = "cmd /c " & q & q & cmdPath & q & " /precheck" & q
rc = sh.Run(line, 0, True)

If rc <> 0 Then
    ' 预检没过：转成可见黑框，让用户看到 pip 输出、自己决定装不装。
    ' 隐藏窗口跑主脚本会死在 set /p 上（用户看不见也按不到），所以这里必须露出来。
    Dim tip
    Select Case rc
        Case 2
            tip = "缺 Python 第三方库（requests / pystray / pillow / cryptography / psutil）"
        Case 3
            tip = "这个 Python 没带 tkinter 图形库（装 Python 时没勾 tcl/tk）—— 可以换个 Python，或者用控制台版"
        Case 4
            tip = "这台机器上没找到 Python（3.5 以上都能跑，不需要 3.8）" & vbCrLf & _
                  "Win7 最高只能装 3.8.10，别去下最新版 —— 下一步里会给能用的下载地址"
        Case Else
            tip = "预检未通过，返回码 " & rc
    End Select
    MsgBox "准备阶段发现问题：" & vbCrLf & vbCrLf & _
           "    " & tip & vbCrLf & vbCrLf & _
           "接下来会打开命令行窗口，按里面的提示走就好。" & vbCrLf & _
           "第一次装大概 1~3 分钟，看到 Successfully 就是成功了。", _
           64, "匿名者 · 上网助手"
    sh.Run "cmd /c " & q & q & cmdPath & q & q, 1, False
    WScript.Quit rc
End If

' ---------- 第二步：一切齐全，无黑框直接起 ----------
sh.Run "cmd /c " & q & q & cmdPath & q & q, 0, False

' 面板要等 Tk 窗口建完才写 panel.pid，给 3.2 秒
WScript.Sleep 3200

If Not fso.FileExists(here & "\panel.pid") Then
    Dim msg
    msg = "面板 3 秒内没有起来。" & vbCrLf & vbCrLf
    If fso.FileExists(here & "\startup_error.txt") Then
        msg = msg & "原因已经写到同目录的 startup_error.txt（整份发给我就行）。" & vbCrLf & vbCrLf & _
                    "点「确定」后用记事本打开它。"
        MsgBox msg, 48, "匿名者 · 上网助手"
        sh.Run "notepad.exe " & q & here & "\startup_error.txt" & q, 1, False
    Else
        msg = msg & "没生成 startup_error.txt，说明卡在 Python 这一层。" & vbCrLf & vbCrLf & _
                    "点「确定」后会改用黑框方式再跑一次，报错直接看得到。"
        MsgBox msg, 48, "匿名者 · 上网助手"
        sh.Run "cmd /c " & q & q & cmdPath & q & q, 1, False
    End If
End If
