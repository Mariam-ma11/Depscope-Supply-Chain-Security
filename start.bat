@echo off
title DEPSCOPE
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is needed. Install it from https://nodejs.org and start again.
  pause
  exit /b 1
)
node scripts\run.mjs start
if %errorlevel% neq 0 (
  echo.
  echo DEPSCOPE stopped with code %errorlevel%. The details are in start.log
  pause
)
