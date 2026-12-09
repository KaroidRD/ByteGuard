"""
ByteGuard · servidor local
==========================

Sirve la página (carpeta web/) y expone el agente como una API:

    GET  /api/config     -> si hay clave en el servidor y el modelo por defecto
    GET  /api/ejemplos   -> correos de ejemplo para la demo
    POST /api/analizar   -> analiza un correo y devuelve el resultado en JSON

El agente en sí vive en backend.py (no se toca). Este archivo solo lo conecta con la web.
Ejecutar:  python server.py
"""

from __future__ import annotations

import os
import threading
import webbrowser

from flask import Flask, jsonify, request, send_from_directory

try:  # opcional: leer GEMINI_API_KEY desde un archivo .env
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from backend import DEFAULT_MODEL, analyze_email
from samples import EJEMPLOS

BASE = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.join(BASE, "web")
HOST = os.getenv("HOST", "127.0.0.1")      # solo tu computadora; no lo cambies si no sabes por qué
PORT = int(os.getenv("PORT", "8000"))

app = Flask(__name__, static_folder=WEB, static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = 300 * 1024          # un correo no necesita más de 300 KB
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0            # al editar html/css/js basta con recargar
app.json.ensure_ascii = False


@app.get("/")
def inicio():
    return send_from_directory(WEB, "index.html")


@app.get("/api/config")
def config():
    return jsonify(
        modelo=DEFAULT_MODEL,
        gemini_en_servidor=bool(os.getenv("GEMINI_API_KEY")),
        safe_browsing_en_servidor=bool(os.getenv("SAFE_BROWSING_API_KEY")),
    )


@app.get("/api/ejemplos")
def ejemplos():
    return jsonify([{"nombre": nombre, "correo": texto} for nombre, texto in EJEMPLOS.items()])


@app.post("/api/analizar")
def analizar():
    datos = request.get_json(silent=True) or {}
    correo = str(datos.get("correo", ""))
    if not correo.strip():
        return jsonify(ok=False, error="El correo está vacío. Pega el texto completo (idealmente con encabezados)."), 400

    clave_gemini = str(datos.get("clave_gemini") or "").strip() or os.getenv("GEMINI_API_KEY") or None
    clave_sb = str(datos.get("clave_sb") or "").strip() or os.getenv("SAFE_BROWSING_API_KEY") or None
    modelo = str(datos.get("modelo") or "").strip() or DEFAULT_MODEL
    redactar = bool(datos.get("redactar", True))

    try:
        r = analyze_email(correo, gemini_key=clave_gemini, model=modelo,
                          safe_browsing_key=clave_sb, redactar=redactar)
    except Exception as e:  # no mostramos detalles internos (podrían incluir datos del correo)
        app.logger.error("Error al analizar: %s", type(e).__name__)
        return jsonify(ok=False, error=f"Error interno al analizar ({type(e).__name__})."), 500

    # Nombres de campo sin «ñ» para que sea más cómodo en JavaScript
    if "señales_ia" in r:
        r["senales_ia"] = r.pop("señales_ia")
    if "señales_reglas" in r:
        r["senales_reglas"] = r.pop("señales_reglas")
    return jsonify(r)


@app.errorhandler(413)
def demasiado_grande(_):
    return jsonify(ok=False, error="El correo es demasiado largo (máximo 300 KB)."), 413


if __name__ == "__main__":
    url = f"http://localhost:{PORT}"
    print(f"\nByteGuard listo en {url}")
    print("Para cerrarlo, presiona Ctrl+C o cierra esta ventana.\n")
    if os.getenv("ABRIR_NAVEGADOR", "1") == "1":
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    try:
        app.run(host=HOST, port=PORT, debug=False)
    except OSError:
        print(f"[ERROR] El puerto {PORT} está ocupado. Cierra la otra ventana de ByteGuard "
              f"o usa otro puerto (por ejemplo, en .env pon PORT=8001).")
        raise SystemExit(1)
