#!/usr/bin/env bash
# Lanzador de ByteGuard para Mac y Linux
cd "$(dirname "$0")" || exit 1
echo "ByteGuard - detector de phishing"
PY=$(command -v python3 || command -v python)
[ -z "$PY" ] && { echo "[ERROR] No se encontró Python 3."; exit 1; }
if [ ! -x .venv/bin/python ]; then
  echo "Creando entorno de Python (solo la primera vez)..."
  "$PY" -m venv .venv || { echo "[ERROR] No se pudo crear el entorno."; exit 1; }
fi
if [ ! -f .venv/.instalado-web ]; then
  echo "Instalando dependencias (solo la primera vez)..."
  .venv/bin/python -m pip install -q -r requirements.txt || { echo "[ERROR] Falló la instalación."; exit 1; }
  touch .venv/.instalado-web
fi
exec .venv/bin/python server.py
