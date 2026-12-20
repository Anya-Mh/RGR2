@echo off
setlocal
set "PROJECT_DIR=%~dp0.."
set "BUILD_DIR=%PROJECT_DIR%\build"
set "INSTALL_DIR=%ProgramFiles%\cryptum"

if not exist "%BUILD_DIR%\cryptum.exe" (
    echo Build the project first with CMake.
    exit /b 1
)

if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
copy /Y "%BUILD_DIR%\cryptum.exe" "%INSTALL_DIR%\cryptum.exe" >nul
copy /Y "%BUILD_DIR%\aes.dll" "%INSTALL_DIR%\aes.dll" >nul
copy /Y "%BUILD_DIR%\chacha20.dll" "%INSTALL_DIR%\chacha20.dll" >nul
copy /Y "%BUILD_DIR%\rsa.dll" "%INSTALL_DIR%\rsa.dll" >nul
setx PATH "%PATH%;%INSTALL_DIR%" >nul
echo cryptum installed to %INSTALL_DIR%
