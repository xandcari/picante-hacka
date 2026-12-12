"""Prueba del arreglo texto-invisibles."""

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


def test_texto_limpio_rechaza_caracteres_que_parecen_un_hueco():
    """Hangul filler, Braille vacío y separadores de línea/párrafo no se aceptan en textos libres."""
    from tienda.seguridad import texto_limpio

    for malo in ("Ana\u3164Luna", "\u2800\u2800", "Ana\u2028Luna", "Ana\u2029Luna", "Ana\u115fLuna", "Ana\u180eLuna"):
        assert texto_limpio(malo) is None, repr(malo)
        assert texto_limpio(malo, multilinea=True) is None, repr(malo)
    # Control: acentos, ñ, emojis con unidor y saltos de línea normales siguen andando.
    assert texto_limpio("Ñandú Pérez") == "Ñandú Pérez"
    assert texto_limpio("👩\u200d🍳 Chef") == "👩\u200d🍳 Chef"
    assert texto_limpio("línea 1\nlínea 2", multilinea=True) == "línea 1\nlínea 2"
