@echo off
REM One company login: ShopEasy portal (9000) signs people in; Sentinel (8000) trusts it. Run from the project root.
REM Secrets are generated fresh on every start, so none are stored in this file. Signing in again after a restart is normal.
cd /d "%~dp0"
set SECRET=%RANDOM%%RANDOM%%RANDOM%-%RANDOM%%RANDOM%%RANDOM%-shop-session
set KEY=%RANDOM%%RANDOM%%RANDOM%-%RANDOM%%RANDOM%%RANDOM%-telemetry
start "Sentinel engine (8000)" cmd /k "cd backend && set SENTINEL_SSO_SECRET=%SECRET%&& set SENTINEL_API_KEYS=%KEY%&& set SENTINEL_FRONTEND_DIR=%CD%\frontend&& set SENTINEL_SIMULATE=1&& python -m sentinel"
start "ShopEasy company portal (9000)" cmd /k "set SHOP_SESSION_SECRET=%SECRET%&& set SENTINEL_KEY=%KEY%&& set SENTINEL_URL=http://127.0.0.1:8000&& cd company && python -m shopeasy"
timeout /t 5 >nul
start http://127.0.0.1:9000/staff
