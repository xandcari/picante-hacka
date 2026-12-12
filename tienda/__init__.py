"""Tienda segura: punto de entrada de la app Flask."""

import os
import secrets

from flask import Flask, render_template


# Valores de ejemplo de la documentación: si se usaron en serio, las firmas y las cookies se falsifican.
CLAVES_DE_EJEMPLO = {"algo-largo-y-al-azar", "otro-secreto", "dev", "secret", "changeme", "cambiar"}


def avisos_de_arranque(entorno):
    """Lista de avisos sobre la configuración. Nunca incluye el valor de un secreto."""
    avisos = []
    for variable in ("SECRET_KEY", "PAGO_SECRETO"):
        valor = entorno.get(variable) or ""
        if valor and (len(valor) < 32 or valor in CLAVES_DE_EJEMPLO):
            avisos.append(f"{variable} es corta (menos de 32 caracteres) o de ejemplo: generar una con "
                          "python -c \"import secrets; print(secrets.token_hex(32))\".")
    if not entorno.get("PAGO_SECRETO"):
        avisos.append("falta PAGO_SECRETO: se usa uno al azar por proceso (con varios workers no coincidiría).")
    if entorno.get("PAGO_SIMULADO", "0") == "1":
        avisos.append("PAGO_SIMULADO=1: cualquier cliente con sesión puede marcar su pedido como pagado. "
                      "Solo para demo; apagarlo en una operación comercial.")
    if entorno.get("COOKIE_SEGURA") == "1" and entorno.get("PROXIES", "0") in ("", "0"):
        avisos.append("COOKIE_SEGURA=1 sin PROXIES: si hay un proxy o túnel adelante, todos los clientes "
                      "comparten una IP y el límite de intentos los bloquea juntos. Poner PROXIES=1.")
    return avisos


def create_app():
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)

    clave = os.environ.get("SECRET_KEY")
    if not clave:
        # Sin SECRET_KEY se genera una al azar: las sesiones se pierden al reiniciar.
        clave = secrets.token_hex(32)
        print("AVISO: falta SECRET_KEY, se usa una clave temporal.")

    for aviso in avisos_de_arranque(os.environ):
        print(f"AVISO: {aviso}")

    app.config.update(
        SECRET_KEY=clave,
        DATABASE=os.environ.get("DATABASE", os.path.join(app.instance_path, "tienda.db")),
        # Cookie de sesión: no accesible por JavaScript y no se manda desde otros sitios.
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # En producción (HTTPS) poner COOKIE_SEGURA=1.
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SEGURA") == "1",
        PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
        MAX_CONTENT_LENGTH=3 * 1024 * 1024,  # 3 MB máximo por pedido (imágenes incluidas)
        CARPETA_SUBIDAS=os.path.join(app.root_path, "static", "subidas"),
        # Secreto compartido con la pasarela para firmar los avisos de pago.
        PAGO_SECRETO=os.environ.get("PAGO_SECRETO") or secrets.token_hex(32),
        # Pasarela simulada (sandbox): APAGADA salvo que se pida con PAGO_SIMULADO=1.
        # Prendida, cualquier cliente puede marcar sus pedidos como pagados sin pagar.
        PAGO_SIMULADO=os.environ.get("PAGO_SIMULADO", "0") == "1",
        # Minutos que un pedido puede quedar sin pagar antes de cancelarse y devolver el stock.
        PEDIDO_VENCE_MINUTOS=15,
    )

    # Detrás del proxy de la plataforma, la IP real del cliente y el https vienen en
    # X-Forwarded-For / X-Forwarded-Proto. Solo se les cree si PROXIES dice cuántos
    # proxies hay adelante (por defecto 0: no se les cree, cualquiera los puede falsear).
    try:
        proxies = int(os.environ.get("PROXIES", "0"))
    except ValueError:
        proxies = 0
    if proxies > 0:
        from werkzeug.middleware.proxy_fix import ProxyFix

        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxies, x_proto=proxies)

    from . import db, oraculos, registro, seguridad

    db.init_app(app)
    oraculos.init_app(app)
    seguridad.init_app(app)
    registro.init_app(app)
    __import__("tienda.endurecer").endurecer.registrar(app)

    from . import admin, auth, carrito, catalogo, pedidos, perfil, resenas

    for modulo in (auth, catalogo, carrito, pedidos, perfil, resenas, admin):
        app.register_blueprint(modulo.bp)

    @app.template_filter("plata")
    def plata(centavos):
        return f"$ {centavos / 100:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")

    # Errores genéricos: nunca mostrar detalles internos.
    @app.errorhandler(404)
    def no_encontrado(_e):
        return render_template("error.html", titulo="No encontrado", mensaje="La página no existe."), 404

    @app.errorhandler(403)
    def prohibido(_e):
        return render_template("error.html", titulo="Sin permiso", mensaje="No podés ver esta página."), 403

    @app.errorhandler(405)
    def metodo_no_permitido(e):
        # Se conserva el header Allow que exige el estándar HTTP para el 405.
        permitidos = {"Allow": ", ".join(e.valid_methods)} if getattr(e, "valid_methods", None) else {}
        return (
            render_template("error.html", titulo="No permitido", mensaje="Esa acción no está permitida."),
            405,
            permitidos,
        )

    # Ids gigantes (/productos/99999999999999999999) no entran en SQLite: es un 404, no un 500.
    @app.errorhandler(OverflowError)
    def id_gigante(_e):
        return no_encontrado(_e)

    @app.errorhandler(413)
    def muy_grande(_e):
        return render_template("error.html", titulo="Archivo muy grande", mensaje="El máximo es 3 MB."), 413

    @app.errorhandler(429)
    def demasiados(_e):
        return render_template("error.html", titulo="Demasiados intentos", mensaje="Esperá unos minutos."), 429

    @app.errorhandler(500)
    def error_interno(_e):
        return render_template("error.html", titulo="Error", mensaje="Algo salió mal. Probá de nuevo."), 500

    return app
