"""Prueba del arreglo clave-comun."""

from conftest import CLAVE, consultar, logueado, registrar


def test_registro_rechaza_contrasenas_comunes(app, anon):
    """password123, un solo carácter repetido o la clave igual al email no se aceptan; una normal sí."""
    for clave in ("password123", "Password123", "aaaaaaaaaaaa", "qwertyuiop"):
        registrar(anon, "nueva@prueba.test", clave=clave)
        assert not logueado(anon), clave
    registrar(anon, "igual@prueba.test", clave="igual@prueba.test")
    assert not logueado(anon)
    assert consultar(app, "SELECT COUNT(*) AS n FROM usuarios WHERE email IN ('nueva@prueba.test', 'igual@prueba.test')")[0]["n"] == 0
    registrar(anon, "nueva@prueba.test", clave=CLAVE)
    assert logueado(anon)
