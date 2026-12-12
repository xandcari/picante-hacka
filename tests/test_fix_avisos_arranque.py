"""Prueba del arreglo avisos-arranque."""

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


def test_avisos_de_arranque_sin_mostrar_secretos():
    """La configuración débil o riesgosa avisa al arrancar, sin imprimir el valor de ningún secreto."""
    from tienda import avisos_de_arranque

    fuerte = "a1" * 32
    ok = {"SECRET_KEY": fuerte, "PAGO_SECRETO": "b2" * 32, "PROXIES": "1", "COOKIE_SEGURA": "1"}
    assert avisos_de_arranque(ok) == []

    malo = {"SECRET_KEY": "algo-largo-y-al-azar", "PAGO_SIMULADO": "1", "COOKIE_SEGURA": "1", "PROXIES": "0"}
    avisos = " | ".join(avisos_de_arranque(malo))
    assert "SECRET_KEY" in avisos and "PAGO_SECRETO" in avisos
    assert "PAGO_SIMULADO=1" in avisos and "PROXIES" in avisos
    assert "algo-largo-y-al-azar" not in avisos  # nunca el valor

    corta = " | ".join(avisos_de_arranque({**ok, "PAGO_SECRETO": "corto-123"}))
    assert "PAGO_SECRETO" in corta and "corto-123" not in corta
