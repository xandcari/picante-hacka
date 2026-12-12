"""Prueba del arreglo headers-aislamiento."""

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


def test_headers_de_aislamiento(anon):
    """Todas las respuestas llevan COOP y CORP same-origin (y siguen los demás headers)."""
    for ruta in ("/", "/login", "/no-existe"):
        h = anon.get(ruta).headers
        assert h.get("Cross-Origin-Opener-Policy") == "same-origin", ruta
        assert h.get("Cross-Origin-Resource-Policy") == "same-origin", ruta
        assert h.get("X-Content-Type-Options") == "nosniff"
        assert "Permissions-Policy" in h
