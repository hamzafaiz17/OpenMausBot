@echo off
cd /d "%~dp0"
set ELECTRON_RUN_AS_NODE=
start pnpm dev:desktop
