# ByteGuard · detector de phishing con IA

MVP nivel 3 (prototipo programado) del proyecto final de TIA-311.
**Agente en Python + Gemini**, con una **página web en HTML, CSS y JavaScript** que puedes personalizar.

## Cómo correrlo

**Forma fácil**
- **Windows:** doble clic en `iniciar.bat` (la primera vez instala todo solo).
- **Mac / Linux:** en una terminal, `./iniciar.sh`.

Se abre en http://localhost:8000. Necesitas Python 3.10 o superior
(https://www.python.org/downloads/, marca «Add python.exe to PATH»).

**Forma manual**
```bash
python -m venv .venv
.venv\Scripts\activate          # Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
python server.py
```

**Clave de Gemini** (gratis en https://aistudio.google.com/apikey): cópiala en un archivo `.env`
(`copy .env.example .env` y pega la clave en `GEMINI_API_KEY=`) o pégala en el botón
«Configuración» de la página. Sin clave funciona igual, pero solo con las reglas locales.

## Cómo personalizar la página

Todo lo visual está en la carpeta `web/`. Edita y recarga el navegador (no hay que reiniciar nada):

| Archivo | Qué cambiar |
|---|---|
| `web/styles.css` | Las variables de arriba (`:root`) controlan colores, fuentes, bordes y anchos |
| `web/index.html` | La estructura: textos, orden de las secciones, piezas del resultado |
| `web/app.js` | Los textos del veredicto (`TITULOS`) y cómo se pinta cada parte (`pintarResultado`) |
| `web/img/` | El logo y el ícono |

Regla de oro en `app.js`: lo que viene del correo se escribe con `textContent`, nunca con `innerHTML`.
Un correo de phishing es contenido no confiable y podría traer HTML o scripts maliciosos.

## Archivos

| Archivo | Qué hace |
|---|---|
| `backend.py` | **El agente**: lee el correo, aplica reglas, consulta Gemini y decide |
| `server.py` | Conecta la web con el agente (API local con Flask) |
| `samples.py` | 5 correos de ejemplo ficticios para la demo |
| `web/` | La página (HTML, CSS y JS) |

## API (para la extensión de Gmail y otras integraciones futuras)

- `POST /api/analizar` con `{"correo": "...", "clave_gemini"?, "modelo"?, "clave_sb"?, "redactar"?}` devuelve el análisis en JSON.
- `GET /api/ejemplos` y `GET /api/config`.

## Cómo "piensa" el agente (para el PEAS y la demo)

1. **Percibe**: separa remitente, encabezados (SPF/DKIM/DMARC), cuerpo, enlaces y adjuntos.
2. **Usa herramientas**: reglas locales (dominios imitados, enlace que miente, urgencia, pide contraseñas…)
   y, opcionalmente, Google Safe Browsing.
3. **Razona**: Gemini recibe el correo y los hallazgos y responde un JSON
   (veredicto, riesgo, confianza, señales, acciones).
4. **Decide**: riesgo final = 40 % reglas + 60 % IA; si Safe Browsing marca una URL, sube a 90+.

Defensa contra *prompt injection*: el correo se envía como dato no confiable y el modelo tiene
instrucciones de tratar cualquier orden dentro del correo como señal de phishing (hay un ejemplo para demostrarlo).

## Privacidad (Ley 172-13)

- No se guarda ningún correo.
- Antes de enviar a la IA se enmascaran cédulas, tarjetas y teléfonos (809/829/849).
- El servidor solo escucha en tu computadora (127.0.0.1).

## Pendientes / ideas para la hoja de ruta

- Ampliar `MARCAS_OFICIALES` en `backend.py` con más bancos y empresas dominicanas.
- Extensión para Gmail/Outlook que llame a `/api/analizar` con cada correo entrante.
- Análisis de phishing por WhatsApp y SMS.
- Medir precisión con un conjunto de correos reales (KPI para el documento).
