@echo off
setlocal
cd /d "%~dp0"
title steam_ach

set "PY="
where python >nul 2>nul && set "PY=python"
if not defined PY (
    where py >nul 2>nul && set "PY=py -3"
)
if not defined PY goto :nopython

rem If there are arguments, run as a normal command line.
if not "%~1"=="" goto :run

echo.
echo   ===== Steam achievement wizard =====
echo.
echo   Press Enter on an empty line to quit.
echo.

set "GAME="
set /p "GAME=   1) Game name or AppID: "
if not defined GAME goto :end

echo.
%PY% "%~dp0steam_ach.py" "%GAME%" --list
if errorlevel 1 goto :end

echo.
echo   Tip: you can do several at once --  3,7,9   or   1-5   or   all (everything)
echo.
set "ACH="
set /p "ACH=   2) Achievements (Enter = quit): "
if not defined ACH goto :end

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
echo   Python not found. Please install 64-bit Python 3.9+ from
echo   https://www.python.org/downloads/
echo   and tick "Add python.exe to PATH".
echo.
pause

:end
endlocal
