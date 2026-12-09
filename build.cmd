@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul

title Disk Investigator - Executable Packaging Build Tool

echo =======================================================
echo    Disk Investigator - One-Click Executable Builder    
echo =======================================================
echo.

:: 1. Detect Python Runtime
set "PYTHON_BIN="

if exist "D:\Python-3-12\python.exe" (
    set "PYTHON_BIN=D:\Python-3-12\python.exe"
    goto :PYTHON_FOUND
)

where python >nul 2>&1
if %ERRORLEVEL% equ 0 (
    set "PYTHON_BIN=python"
    goto :PYTHON_FOUND
)

where py >nul 2>&1
if %ERRORLEVEL% equ 0 (
    set "PYTHON_BIN=py -3.12"
    goto :PYTHON_FOUND
)

:PYTHON_NOT_FOUND
echo [ERROR] No suitable Python 3.12+ installation found!
echo Please ensure Python 3.12 is installed and added to PATH.
exit /b 1

:PYTHON_FOUND
echo [*] Using Python: %PYTHON_BIN%
%PYTHON_BIN% --version
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to execute Python runtime!
    exit /b 1
)
echo.

:: 2. Check & Install PyInstaller if missing
echo [*] Checking PyInstaller...
%PYTHON_BIN% -c "import PyInstaller" >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [!] PyInstaller not found. Installing via pip...
    %PYTHON_BIN% -m pip install --upgrade pyinstaller
    if %ERRORLEVEL% neq 0 (
        echo [ERROR] Failed to install PyInstaller via pip.
        exit /b 1
    )
) else (
    echo [+] PyInstaller is ready.
)
echo.

:: 3. Execute build_exe.py with all passed arguments
echo [*] [1/3] Compiling disk-investigator onedir CLI...
%PYTHON_BIN% "%~dp0build_exe.py" %*
set "BUILD_EXIT_CODE=%ERRORLEVEL%"

if %BUILD_EXIT_CODE% neq 0 (
    echo.
    echo [ERROR] Packaging failed for disk-investigator onedir CLI with exit code %BUILD_EXIT_CODE%.
    exit /b %BUILD_EXIT_CODE%
)

echo.
echo [*] [2/3] Packaging disk-investigator-setup.exe onefile...
%PYTHON_BIN% "%~dp0build_installer.py"
set "SETUP_EXIT_CODE=%ERRORLEVEL%"

if %SETUP_EXIT_CODE% neq 0 (
    echo.
    echo [ERROR] Installer packaging failed with exit code %SETUP_EXIT_CODE%.
    exit /b %SETUP_EXIT_CODE%
)

echo.
echo [*] [3/3] Packaging disk-investigator-uninstall.exe onefile...
%PYTHON_BIN% "%~dp0build_uninstaller.py"
set "UNINST_EXIT_CODE=%ERRORLEVEL%"

if %UNINST_EXIT_CODE% neq 0 (
    echo.
    echo [ERROR] Uninstaller packaging failed with exit code %UNINST_EXIT_CODE%.
    exit /b %UNINST_EXIT_CODE%
)

%PYTHON_BIN% -c "from pathlib import Path; from build_provenance_helper import write_release_sha256sums; write_release_sha256sums(Path('.').resolve(), ['disk-investigator-setup.exe', 'disk-investigator-uninstall.exe'])"
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed updating SHA256SUMS.txt.
    exit /b 1
)

echo.
echo [SUCCESS] Onedir CLI, 1-Click Setup EXE, and Uninstaller EXE are ready in project root:
echo   - disk-investigator\disk-investigator.exe and _internal\
echo   - disk-investigator-setup.exe
echo   - disk-investigator-uninstall.exe
echo   - SHA256SUMS.txt
exit /b 0
