@echo off
setlocal
cd /d "%~dp0"
node "tools\make-key.mjs" %*
if errorlevel 1 exit /b %errorlevel%
