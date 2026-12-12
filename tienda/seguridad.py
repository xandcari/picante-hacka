"""Piezas de seguridad compartidas: sesión, permisos, CSRF, límite de intentos y headers."""

import hmac
import secrets
import threading
import time
import unicodedata
from collections import defaultdict, deque
from functools import wraps

from flask import abort, current_app, flash, g, redirect, request, session, url_for
from markupsafe import Markup, escape

from .db import get_db

# Rutas que reciben POST desde afuera (la pasarela) y se validan con firma, no con CSRF.
RUTAS_SIN_CSRF = {"pedidos.webhook_pago"}

# Minutos sin actividad hasta que la sesión vence. El admin puede cambiar precios,
# stock y pedidos: su sesión dura mucho menos que la de un cliente.
INACTIVIDAD_ADMIN = 30 * 60
INACTIVIDAD_CLIENTE = 8 * 60 * 60

# Contraseñas: mínimo 10 caracteres (las cortas se adivinan rápido), máximo 128.
CLAVE_MIN = 10
CLAVE_MAX = 128


def error_clave(clave):
    """Mensaje de error si la contraseña no sirve; None si está bien."""
    if len(clave) < CLAVE_MIN or len(clave) > CLAVE_MAX:
        return f"La contraseña debe tener entre {CLAVE_MIN} y {CLAVE_MAX} caracteres."
    return None


def usuario_actual():
    if "usuario" not in g:
        g.usuario = None
        uid = session.get("usuario_id")
        if uid is not None:
            g.usuario = get_db().execute(
                "SELECT id, email, rol, nombre, direccion, ver_sesion FROM usuarios WHERE id = ?", (uid,)
            ).fetchone()
            # ver_sesion cambia al cerrar sesión: una cookie copiada antes del logout deja de servir.
            if g.usuario is None or g.usuario["ver_sesion"] != session.get("ver_sesion"):
                g.usuario = None
                session.clear()
            elif _vencio_por_inactividad(g.usuario):
                g.usuario = None
                session.clear()
                flash("Tu sesión se cerró por inactividad. Volvé a entrar.")
            else:
                session["actividad"] = int(time.time())
    return g.usuario


def _vencio_por_inactividad(usuario):
    """True si pasó más tiempo del permitido desde el último pedido de esta sesión."""
    ultima = session.get("actividad")
    if usuario["rol"] == "admin":
        # Una sesión de admin sin marca de actividad (cookie vieja) se da por vencida.
        return ultima is None or time.time() - ultima > INACTIVIDAD_ADMIN
    return ultima is not None and time.time() - ultima > INACTIVIDAD_CLIENTE


def login_requerido(vista):
    @wraps(vista)
    def envuelta(*args, **kwargs):
        if usuario_actual() is None:
            return redirect(url_for("auth.login", siguiente=request.path))
        return vista(*args, **kwargs)

    return envuelta


def admin_requerido(vista):
    """El rol se revisa en el servidor en cada pedido, no solo escondiendo el botón."""

    @wraps(vista)
    def envuelta(*args, **kwargs):
        usuario = usuario_actual()
        if usuario is None:
            return redirect(url_for("auth.login", siguiente=request.path))
        if usuario["rol"] != "admin":
            abort(403)
        return vista(*args, **kwargs)

    return envuelta


def iniciar_sesion(usuario_id):
    # Sesión nueva al entrar: evita reutilizar una sesión anterior.
    session.clear()
    session.permanent = True
    session["usuario_id"] = usuario_id
    fila = get_db().execute("SELECT ver_sesion FROM usuarios WHERE id = ?", (usuario_id,)).fetchone()
    session["ver_sesion"] = fila["ver_sesion"] if fila else None
    session["csrf"] = secrets.token_urlsafe(32)
    session["actividad"] = int(time.time())


def cerrar_sesion():
    """Cierra la sesión en este navegador y anula cualquier copia de la cookie.

    Sube ver_sesion del usuario: TODAS sus sesiones abiertas (otros navegadores,
    cookies robadas o copiadas) dejan de servir. Lo usan el logout y el botón
    "Cerrar todas mis sesiones" del perfil."""
    uid = session.get("usuario_id")
    if uid is not None:
        db = get_db()
        db.execute("UPDATE usuarios SET ver_sesion = ver_sesion + 1 WHERE id = ?", (uid,))
        db.commit()
    session.clear()


# --- Texto libre ------------------------------------------------------------

# Se permiten: salto de línea y tab (solo en textos de varias líneas) y el "unidor"
# de emojis (U+200D). Se rechaza el resto de los caracteres de control e invisibles,
# incluidos los que dan vuelta el texto (U+202E y similares).
_PERMITIDOS_MULTILINEA = {"\n", "\t"}
_INVISIBLES_OK = {"\u200d"}


def texto_limpio(valor, largo=None, multilinea=False):
    """Recorta espacios (y el largo si se indica). Devuelve None si hay caracteres de control."""
    texto = (valor or "").replace("\r\n", "\n").strip()
    for c in texto:
        if c in _INVISIBLES_OK or (multilinea and c in _PERMITIDOS_MULTILINEA):
            continue
        if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co"):
            return None
    return texto[:largo] if largo else texto


# --- CSRF -------------------------------------------------------------------

def _token_csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def csrf_input():
    return Markup(f'<input type="hidden" name="csrf" value="{escape(_token_csrf())}">')


def _revisar_csrf():
    if request.method != "POST" or request.endpoint in RUTAS_SIN_CSRF:
        return
    enviado = request.form.get("csrf", "")
    esperado = session.get("csrf", "")
    if not esperado or not hmac.compare_digest(enviado, esperado):
        abort(400)


# --- Límite de intentos -----------------------------------------------------

_intentos = defaultdict(deque)
# Varios threads atienden pedidos a la vez: el contador se toca con candado.
_candado = threading.Lock()
# Cada tanto se borran las claves sin fallos recientes. Sin esto el diccionario crece
# con cada email distinto que se prueba y un atacante llena la memoria del servidor.
VENTANA_MAXIMA = 3600  # la ventana más larga que se usa (registro: 1 hora)
LIMPIAR_CADA = 60
_ultima_limpieza = [0.0]


def _limpiar_viejas(ahora):
    if ahora - _ultima_limpieza[0] < LIMPIAR_CADA:
        return
    _ultima_limpieza[0] = ahora
    for clave in [c for c, cola in _intentos.items() if not cola or ahora - cola[-1] > VENTANA_MAXIMA]:
        del _intentos[clave]


def demasiados_intentos(clave, maximo=5, ventana=300):
    """True si `clave` tuvo `maximo` fallos en los últimos `ventana` segundos."""
    ahora = time.time()
    with _candado:
        # .get y no [clave]: solo consultar no crea una entrada nueva en memoria.
        cola = _intentos.get(clave)
        if not cola:
            return False
        while cola and ahora - cola[0] > ventana:
            cola.popleft()
        return len(cola) >= maximo


def anotar_fallo(clave):
    ahora = time.time()
    with _candado:
        _limpiar_viejas(ahora)
        _intentos[clave].append(ahora)


def reservar_intentos(limites):
    """Revisa y anota un intento de una sola vez, con el candado tomado.

    `limites` es una lista de (clave, maximo, ventana). Si alguna ya llegó a su máximo no anota nada
    y devuelve False; si no, anota un intento en todas y devuelve True. Se anota ANTES de la
    verificación lenta (el hash de la contraseña): si se revisara antes y se anotara después,
    varios pedidos simultáneos pasarían la revisión a la vez y saltearían el límite.
    """
    ahora = time.time()
    with _candado:
        _limpiar_viejas(ahora)
        for clave, maximo, ventana in limites:
            cola = _intentos.get(clave)
            if not cola:
                continue
            while cola and ahora - cola[0] > ventana:
                cola.popleft()
            if len(cola) >= maximo:
                return False
        for clave, _maximo, _ventana in limites:
            _intentos[clave].append(ahora)
        return True


def devolver_intento(clave):
    """Saca el intento anotado por reservar_intentos (el login salió bien: no fue un fallo)."""
    with _candado:
        cola = _intentos.get(clave)
        if cola:
            cola.pop()
            if not cola:
                del _intentos[clave]


def limpiar_fallos(clave):
    with _candado:
        _intentos.pop(clave, None)


# --- Headers de seguridad ---------------------------------------------------

def _headers(respuesta):
    respuesta.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
    )
    respuesta.headers["X-Frame-Options"] = "DENY"
    respuesta.headers["X-Content-Type-Options"] = "nosniff"
    respuesta.headers["Referrer-Policy"] = "same-origin"
    # La tienda no usa cámara, micrófono, ubicación ni la API de pagos del navegador: se apagan.
    respuesta.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    # HSTS en producción: con COOKIE_SEGURA=1 el sitio va siempre por HTTPS
    # (aunque el HTTPS lo termine el proxy de la plataforma).
    if request.is_secure or current_app.config.get("SESSION_COOKIE_SECURE"):
        respuesta.headers["Strict-Transport-Security"] = "max-age=31536000"
    # Las páginas con datos personales no se guardan en caché.
    if session.get("usuario_id"):
        respuesta.headers["Cache-Control"] = "no-store"
    return respuesta


def init_app(app):
    app.before_request(_revisar_csrf)
    app.after_request(_headers)
    app.jinja_env.globals["csrf_input"] = csrf_input
    app.jinja_env.globals["usuario_actual"] = usuario_actual
