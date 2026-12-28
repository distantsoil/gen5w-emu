@echo off
setlocal
pushd "%~dp0..\.."
where pyw.exe >nul 2>&1
if not errorlevel 1 (
    start "" pyw.exe -3 -m supervisor.windows.gui
    popd
    exit /b 0
)
where pythonw.exe >nul 2>&1
if not errorlevel 1 (
    start "" pythonw.exe -m supervisor.windows.gui
    popd
    exit /b 0
)
echo Install Python 3.11 or newer with Tcl/Tk support, then open Gen5W.cmd again.
pause
popd
exit /b 1
