@echo off
title ChimeraGuard Web Console (Controlled Red/Blue/Purple Lab)
cd /d "%~dp0"
echo Starting ChimeraGuard Standalone Web Console...
node "%~dp0bin\cli.mjs" dashboard
pause
