@echo off
chcp 65001 >nul
cd /d "%~dp0"
title ByteGuard
echo ============================================
echo   ByteGuard - detector de phishing
echo ============================================
echo.

set "PY="
where py >nul 2>nul
if not errorlevel 1 set "PY=py -3"
if not defined PY (
  where python >nul 2>nul
  if not errorlevel 1 set "PY=python"
)
if not defined PY (
  echo [ERROR] No se encontro Python en esta computadora.
  echo Instalalo desde https://www.python.org/downloads/
  echo y marca la casilla "Add python.exe to PATH" al instalar.
  goto fin
)

if exist ".venv\Scripts\python.exe" goto instalar
echo Creando entorno de Python (solo la primera vez)...
%PY% -m venv .venv
if errorlevel 1 (
  echo [ERROR] No se pudo crear el entorno de Python.
  goto fin
)

:instalar
if exist ".venv\.instalado-web" goto correr
echo Instalando dependencias (solo la primera vez, puede tardar un minuto)...
".venv\Scripts\python.exe" -m pip install --upgrade pip >nul 2>nul
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
  echo.
  echo [ERROR] No se pudieron instalar las dependencias. Revisa tu conexion a internet.
  goto fin
)
echo ok>".venv\.instalado-web"

:correr
echo.
echo Iniciando ByteGuard. Se abrira en tu navegador (http://localhost:8000)
echo Para cerrarlo, cierra esta ventana o presiona Ctrl+C.
echo.
".venv\Scripts\python.exe" server.py

:fin
echo.
echo ByteGuard se detuvo. Si arriba hay un mensaje de error, copialo y enviamelo.
pause
