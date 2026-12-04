' ============================================================
' Project Hub - Hidden background launcher
' Starts the server with no visible console window.
' ============================================================
Option Explicit

Dim shell, fso, baseDir, cmd

Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

baseDir = fso.GetParentFolderName(WScript.ScriptFullName)

cmd = "cmd.exe /c cd /d """ & baseDir & """ && node server.js >> """ & baseDir & "\server.log"" 2>&1"

' 0 = hidden window, False = don't wait for it to finish
shell.Run cmd, 0, False
