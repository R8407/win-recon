@echo off
setlocal
cd /d %~dp0\..

set VCVARS=
if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" (
  set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
)
if exist "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat" (
  set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
)
if exist "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" (
  set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
)
if "%VCVARS%"=="" (
  echo [-] vcvars64.bat not found — edit tools\build.bat
  exit /b 1
)
call "%VCVARS%" >nul 2>&1

if not exist out mkdir out

set INC=/I include
set CFLAGS=/nologo /O2 /W3 /EHsc /MT /DUNICODE /D_UNICODE %INC%
set SRCS=src\cli\main.cpp src\engine\ntfs_parser.cpp src\backends\backends.cpp src\offline\secrets.cpp

echo [*] Building HiveOracle.exe ...
cl.exe %CFLAGS% /Fe:out\HiveOracle.exe %SRCS% /link advapi32.lib bcrypt.lib /SUBSYSTEM:CONSOLE
if errorlevel 1 (
  echo [-] build failed
  exit /b 1
)
del /q *.obj 2>nul
echo [+] out\HiveOracle.exe
endlocal
