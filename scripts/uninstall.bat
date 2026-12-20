@echo off
setlocal
set "INSTALL_DIR=%ProgramFiles%\cryptum"
if exist "%INSTALL_DIR%" rmdir /S /Q "%INSTALL_DIR%"
echo Remove %INSTALL_DIR% from PATH in Windows Environment Variables if it was added.
echo cryptum files removed.
