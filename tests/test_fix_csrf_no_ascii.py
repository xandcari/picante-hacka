"""Prueba del arreglo csrf-no-ascii."""

import json  # noqa: F401

from conftest import (  # noqa: F401
    CLAVE,
    comprar,
    consultar,
    login,
    logueado,
    registrar,
    token,
)


def test_csrf_con_caracteres_no_ascii_es_400_y_no_500(anon):
    """Un token CSRF con ñ o emojis se rechaza con 400 (antes daba 500)."""
    token(anon)  # abre la sesión con su token
    for malo in ("ñ", "ñandú" * 10, "🌶️"):
        respuesta = anon.post("/login", data={"email": "a@b.test", "clave": "x", "csrf": malo})
        assert respuesta.status_code == 400, malo
