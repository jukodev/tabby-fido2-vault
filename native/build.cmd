@echo off
setlocal
for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS=%%i"
if not defined VS exit /b 1
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" || exit /b 1
if not exist dist mkdir dist
cl /nologo /std:c++17 /EHsc /O2 /MT /W4 /WX /guard:cf native\main.cpp /Fodist\main.obj /Fedist\webauth.exe /link webauthn.lib bcrypt.lib user32.lib /guard:cf /CETCOMPAT /DEPENDENTLOADFLAG:0x800 /Brepro

