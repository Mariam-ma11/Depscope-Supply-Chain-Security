@echo off
title DEPSCOPE server
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is needed. Install it from https://nodejs.org and start again.
  pause
  exit /b 1
)
node scripts\server.mjs evaluate
pause
