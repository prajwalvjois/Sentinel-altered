@echo off
rem Builds the Sentinel backend on Windows without Python.
rem   engine\build.cmd         build the program and the tests
rem   engine\build.cmd test    build, then run the tests
rem Uses %CC%, else gcc or clang on PATH, else the Zig C compiler in .venv.
setlocal
set "ROOT=%~dp0"
set "ZIG=%ROOT%..\.venv\Lib\site-packages\ziglang\zig.exe"
if not defined CC (where gcc >nul 2>nul && set "CC=gcc")
if not defined CC (where clang >nul 2>nul && set "CC=clang")
if not defined CC if exist "%ZIG%" set CC="%ZIG%" cc
if not defined CC (
  echo No C compiler found. Install gcc or clang, or run: pip install ziglang
  exit /b 1
)
if not exist "%ROOT%build" mkdir "%ROOT%build"
set FLAGS=-std=c11 -pedantic -Wall -Wextra -O2 -I "%ROOT%include"
set CORE=
for %%f in ("%ROOT%src\*.c") do if /i not "%%~nf"=="main" call set CORE=%%CORE%% "%%f"
%CC% %FLAGS% %CORE% "%ROOT%src\main.c" -o "%ROOT%build\sentinel_engine.exe" -lws2_32 || exit /b 1
%CC% %FLAGS% %CORE% "%ROOT%tests\test_main.c" "%ROOT%tests\test_server.c" -o "%ROOT%build\sentinel_tests.exe" -lws2_32 || exit /b 1
echo built: %ROOT%build\sentinel_engine.exe
if /i "%~1"=="test" "%ROOT%build\sentinel_tests.exe"
