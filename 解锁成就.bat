@echo off
setlocal
cd /d "%~dp0"
chcp 936 >nul 2>nul
title steam_ach

set "PY="
where python >nul 2>nul && set "PY=python"
if not defined PY (
    where py >nul 2>nul && set "PY=py -3"
)
if not defined PY goto :nopython

rem 带参数时按普通命令行处理
if not "%~1"=="" goto :run

echo.
echo   ===== Steam 成就直通 · 向导 =====
echo.
echo   输入行直接回车 = 退出
echo.

set "GAME="
set /p "GAME=   1) 游戏名或 AppID: "
if "%GAME%"=="" goto :end

echo.
%PY% "%~dp0steam_ach.py" "%GAME%" --list
if errorlevel 1 goto :end

echo.
echo   提示：可以一次填多个 ——  3,7,9   或   1-5   或   all（全部）
echo.
set "ACH="
set /p "ACH=   2) 要解锁的成就（回车 = 退出）: "
if "%ACH%"=="" goto :end

echo.
if /i "%ACH%"=="all" (
    %PY% "%~dp0steam_ach.py" "%GAME%" --unlock-all
) else (
    %PY% "%~dp0steam_ach.py" "%GAME%" --unlock "%ACH%"
)

echo.
pause
goto :end

:run
%PY% "%~dp0steam_ach.py" %*
goto :end

:nopython
echo.
echo   没找到 Python。请先安装 64 位 Python 3.9 或更新版本：
echo   https://www.python.org/downloads/
echo   安装时记得勾选 "Add python.exe to PATH"。
echo.
pause

:end
endlocal
