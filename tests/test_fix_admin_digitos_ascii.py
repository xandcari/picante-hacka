"""Prueba del arreglo admin-digitos-ascii."""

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


def test_precio_y_stock_del_admin_rechazan_digitos_de_otros_alfabetos():
    """Los dígitos árabes, devanagari o de ancho completo no cuentan como números del precio o stock."""
    import pytest
    from tienda import admin as modulo

    for texto in ("١٢٣", "१२३", "１２３", "12٣"):
        with pytest.raises(modulo.DatoInvalido):
            modulo._precio_a_centavos(texto)
        assert not modulo.STOCK_VALIDO.match(texto)
    # Control: lo normal sigue andando.
    assert modulo._precio_a_centavos("4500,50") == 450050
    assert modulo.STOCK_VALIDO.match("25")
