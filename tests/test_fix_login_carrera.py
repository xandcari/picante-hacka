"""Prueba del arreglo login-carrera."""

from conftest import login, logueado, token


def test_limite_de_login_aguanta_pedidos_simultaneos(app, monkeypatch):
    """Con 40 intentos a la vez contra la misma cuenta, solo 5 llegan a verificar la clave.

    Antes se revisaba el límite al principio y se anotaba el fallo después del hash (lento):
    varios pedidos pasaban la revisión juntos y el límite de 5 se salteaba.
    """
    import threading
    import time

    from tienda import auth

    llamadas = []
    original = auth.check_password_hash

    def lento(hash_guardado, clave):
        llamadas.append(1)
        time.sleep(0.05)  # el hash real tarda ~100 ms: ahí se abre la ventana de la carrera
        return original(hash_guardado, clave)

    monkeypatch.setattr(auth, "check_password_hash", lento)
    clientes = []
    for _ in range(40):
        cliente = app.test_client()
        clientes.append((cliente, token(cliente)))
    llamadas.clear()
    codigos = []

    def intentar(cliente, tok):
        r = cliente.post("/login", data={"email": "victima@prueba.test", "clave": "mala-mala-1", "csrf": tok})
        codigos.append(r.status_code)

    hilos = [threading.Thread(target=intentar, args=c) for c in clientes]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join()
    assert len(llamadas) <= 5, f"{len(llamadas)} intentos llegaron a verificar la clave"
    assert codigos.count(429) >= 35


def test_login_correcto_no_cuenta_como_fallo(app, cliente_a):
    """Entrar bien muchas veces no acerca la cuenta ni la IP al bloqueo."""
    for _ in range(12):
        otro = app.test_client()
        login(otro, "a@prueba.test")
        assert logueado(otro)
    # Y un fallo suelto sigue siendo un fallo normal.
    assert login(app.test_client(), "a@prueba.test", clave="mala-mala-1").status_code == 200
