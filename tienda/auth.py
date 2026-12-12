"""Función 1: registro, login y logout."""

import re
from urllib.parse import urlsplit

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db
from .seguridad import (
    anotar_fallo,
    cerrar_sesion,
    demasiados_intentos,
    error_clave,
    iniciar_sesion,
    limpiar_fallos,
    texto_limpio,
)

bp = Blueprint("auth", __name__)

EMAIL_VALIDO = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")
# Largo máximo de un email (estándar). Se corta antes de usarlo en los contadores
# de intentos: si no, cada email gigante quedaría guardado en la memoria del servidor.
EMAIL_MAX = 254
# Hash falso para que el login tarde lo mismo exista o no el email.
HASH_FALSO = generate_password_hash("contraseña-que-no-existe")

# Límites de login (fallos en 5 minutos):
# - misma IP y misma cuenta: 5  -> frena al que adivina claves de una cuenta;
# - misma IP, cualquier cuenta: 20 -> frena al que prueba muchas cuentas;
# - misma cuenta, cualquier IP: 50 -> frena ataques repartidos en muchas IPs,
#   sin que 5 intentos de un extraño dejen afuera al dueño de la cuenta.
LOGIN_IP_CUENTA = 5
LOGIN_IP = 20
LOGIN_CUENTA = 50
VENTANA_LOGIN = 300
# Contraseñas que cualquier diccionario de ataque prueba primero (todas de 8 o más caracteres).
CLAVES_COMUNES = {
    "12345678", "123456789", "12341234", "87654321", "11111111", "00000000",
    "password", "password1", "password123", "qwertyui", "qwerty123", "qwertyuiop", "abc12345",
    "iloveyou", "letmein1", "admin123", "contrasena", "contraseña", "contrasena1", "contraseña1",
    "picante123", "tienda123", "bienvenido", "bienvenida", "argentina", "boca1234", "riverplate",
}


def clave_debil(clave, email):
    """True si la clave es una de las más comunes, un solo carácter repetido o igual al email."""
    minuscula = clave.lower()
    return minuscula in CLAVES_COMUNES or len(set(clave)) == 1 or minuscula == email.lower()


# Registro: 10 intentos por IP por hora (evita crear cuentas o probar emails en masa).
REGISTROS_POR_HORA = 10


def _destino_seguro(destino):
    """Solo redirige a rutas internas (evita redirecciones a otros sitios)."""
    # Rechaza espacios y caracteres de control: el navegador los borra y
    # "/\t/evil.com" termina siendo "//evil.com" (otro sitio).
    if (
        destino
        and destino.isprintable()
        and not any(c.isspace() for c in destino)
        and destino.startswith("/")
        and not destino.startswith("//")
        and "\\" not in destino
    ):
        partes = urlsplit(destino)
        if not partes.scheme and not partes.netloc:
            return destino
    return url_for("catalogo.inicio")


@bp.route("/registro", methods=["GET", "POST"])
def registro():
    if request.method == "POST":
        clave_registro = f"registro:{request.remote_addr}"
        if demasiados_intentos(clave_registro, maximo=REGISTROS_POR_HORA, ventana=3600):
            abort(429)
        anotar_fallo(clave_registro)

        email = request.form.get("email", "").strip().lower()[:EMAIL_MAX + 1]
        clave = request.form.get("clave", "")
        nombre = texto_limpio(request.form.get("nombre"), 80)

        if nombre is None:
            flash("El nombre tiene caracteres no permitidos.")
        elif len(email) > EMAIL_MAX or not EMAIL_VALIDO.match(email):
            flash("El email no es válido.")
        elif error_clave(clave):
            flash(error_clave(clave))
        elif clave_debil(clave, email):
            flash("Esa contraseña es muy fácil de adivinar. Elegí otra.")
        else:
            db = get_db()
            try:
                # El rol siempre es 'cliente': no se toma del formulario.
                cursor = db.execute(
                    "INSERT INTO usuarios (email, password_hash, nombre) VALUES (?, ?, ?)",
                    (email, generate_password_hash(clave), nombre),
                )
                db.commit()
            except db.IntegrityError:
                flash("No se pudo crear la cuenta con ese email.")
            else:
                iniciar_sesion(cursor.lastrowid)
                flash("Cuenta creada.")
                return redirect(url_for("catalogo.inicio"))
    return render_template("auth/registro.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()[:EMAIL_MAX + 1]
        clave = request.form.get("clave", "")
        clave_ip = f"ip:{request.remote_addr}"
        clave_cuenta = f"cuenta:{email}"
        clave_ip_cuenta = f"ip-cuenta:{request.remote_addr}:{email}"

        if (
            demasiados_intentos(clave_ip_cuenta, maximo=LOGIN_IP_CUENTA, ventana=VENTANA_LOGIN)
            or demasiados_intentos(clave_ip, maximo=LOGIN_IP, ventana=VENTANA_LOGIN)
            or demasiados_intentos(clave_cuenta, maximo=LOGIN_CUENTA, ventana=VENTANA_LOGIN)
        ):
            abort(429)

        usuario = get_db().execute(
            "SELECT id, password_hash FROM usuarios WHERE email = ?", (email,)
        ).fetchone()
        hash_guardado = usuario["password_hash"] if usuario else HASH_FALSO

        if usuario and check_password_hash(hash_guardado, clave):
            limpiar_fallos(clave_ip_cuenta)
            iniciar_sesion(usuario["id"])
            return redirect(_destino_seguro(request.args.get("siguiente")))

        if not usuario:
            check_password_hash(hash_guardado, clave)
        anotar_fallo(clave_ip)
        anotar_fallo(clave_cuenta)
        anotar_fallo(clave_ip_cuenta)
        # El mismo mensaje si falla el email o la contraseña.
        flash("Email o contraseña incorrectos.")
    return render_template("auth/login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    # Además de borrar la cookie, anula cualquier copia (ver seguridad.cerrar_sesion).
    cerrar_sesion()
    flash("Sesión cerrada.")
    return redirect(url_for("catalogo.inicio"))
