@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "SENTINEL_ROOT=%~dp0"
set "SENTINEL_PYTHON=%SENTINEL_ROOT%.venv\Scripts\python.exe"
set "SENTINEL_PYTHONW=%SENTINEL_ROOT%.venv\Scripts\pythonw.exe"
if not exist "%SENTINEL_PYTHON%" goto missing_python
if not exist "%SENTINEL_ROOT%saved_models\wifi_ids_lgbm.pkl" goto missing_model
if not exist "%SENTINEL_ROOT%saved_models\model_features.pkl" goto missing_model
set "TEMP=%SENTINEL_ROOT%work\server-temp"
set "TMP=%TEMP%"
if not exist "%TEMP%" mkdir "%TEMP%"
set "PIP_CACHE_DIR=%SENTINEL_ROOT%work\pip-cache"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONIOENCODING=utf-8"
set "OMP_NUM_THREADS=2"
set "OPENBLAS_NUM_THREADS=2"
set "MKL_NUM_THREADS=2"
set "NUMEXPR_NUM_THREADS=2"
if not "%~1"=="" goto console_launch
if not exist "%SENTINEL_PYTHONW%" goto console_launch
start "" "%SENTINEL_PYTHONW%" -B "%SENTINEL_ROOT%scripts\desktop.py"
exit /b 0
:console_launch
echo WiFi Sentinel AI - native desktop tool. No training or automatic capture.
"%SENTINEL_PYTHON%" -B "%SENTINEL_ROOT%scripts\desktop.py" %*
set "SENTINEL_EXIT=%ERRORLEVEL%"
if "%SENTINEL_EXIT%"=="0" exit /b 0
echo.
echo Server exited with code %SENTINEL_EXIT%. Check the message above and README.md.
if "%~1"=="" pause
exit /b %SENTINEL_EXIT%
:missing_python
echo Project .venv is missing. Follow docs\INSTALL_WINDOWS.md. No automatic install was attempted.
if "%~1"=="" pause
exit /b 1
:missing_model
echo Trusted model artifacts are missing. Restore the original files; do not train to replace them.
if "%~1"=="" pause
exit /b 1
