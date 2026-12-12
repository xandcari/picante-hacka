"""Prueba del arreglo error-400."""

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


def test_error_400_usa_la_pagina_de_la_tienda(anon):
    """Un POST sin token CSRF da 400 con la página de error de la tienda, no la cruda de Werkzeug."""
    respuesta = anon.post("/login", data={"email": "a@b.test", "clave": "x"})
    assert respuesta.status_code == 400
    cuerpo = respuesta.get_data(as_text=True)
    assert "Pedido no válido" in cuerpo
    assert "Bad Request" not in cuerpo and "werkzeug" not in cuerpo.lower()
