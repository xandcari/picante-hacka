"""Prueba del arreglo webhook-firma-unicode."""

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


def test_webhook_con_firma_no_ascii_es_400_y_no_500(anon):
    """Un X-Firma con caracteres que no son ASCII se rechaza con 400 (antes daba 500)."""
    cuerpo = json.dumps({"pedido_id": 1, "monto": 100, "estado": "aprobado"}).encode()
    for firma in ("é" * 64, "ñandú", "ÿ" * 64):
        respuesta = anon.post(
            "/pedidos/webhook-pago", data=cuerpo, headers={"X-Firma": firma, "Content-Type": "application/json"}
        )
        assert respuesta.status_code == 400, firma
