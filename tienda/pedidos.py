"""Funciones 6 y 7: checkout con pago y mis pedidos.

- El pedido se crea con precios de la base, nunca del navegador.
- La orden pasa a "pagada" SOLO cuando llega un aviso de la pasarela con firma
  válida y el monto coincide. La página de "gracias" no cambia nada.
- Cada cliente ve solo sus pedidos: WHERE id = ? AND usuario_id = ?.
- Un pedido sin pagar retiene stock solo 15 minutos: después se cancela solo,
  devuelve el stock y libera el cupón. Cada cliente tiene a lo sumo 1 pedido pendiente,
  de hasta UNIDADES_MAX_PEDIDO unidades. Un pedido vencido no se puede pagar.
"""

import hashlib
import hmac
import json

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, session, url_for

from .carrito import UNIDADES_MAX_PEDIDO, calcular_totales, cupon_valido, items_del_carrito
from .db import get_db
from .seguridad import login_requerido, usuario_actual

bp = Blueprint("pedidos", __name__, url_prefix="/pedidos")

# Freno contra acaparar stock (pedir todo, cancelar o dejar vencer, repetir):
# con CANCELADOS_MAX pedidos cancelados o vencidos en la última ventana, no se crea otro.
CANCELADOS_MAX = 3
CANCELADOS_VENTANA_MINUTOS = 60


def _cancelar(db, pedido_id):
    """Cancela un pedido pendiente: devuelve el stock y libera el cupón.

    Se llama dentro de una transacción. Solo actúa si el pedido sigue pendiente,
    así un pedido pagado nunca se cancela (ni se devuelve su stock dos veces).
    """
    cambio = db.execute(
        "UPDATE pedidos SET estado = 'cancelada' WHERE id = ? AND estado = 'pendiente'", (pedido_id,)
    )
    if cambio.rowcount != 1:
        return False
    for item in db.execute(
        "SELECT producto_id, cantidad FROM pedido_items WHERE pedido_id = ?", (pedido_id,)
    ).fetchall():
        db.execute("UPDATE productos SET stock = stock + ? WHERE id = ?", (item["cantidad"], item["producto_id"]))
    db.execute("DELETE FROM cupon_usos WHERE pedido_id = ?", (pedido_id,))
    return True


def liberar_vencidos():
    """Cancela los pedidos pendientes con más de PEDIDO_VENCE_MINUTOS (de cualquier cliente)."""
    db = get_db()
    limite = f"-{int(current_app.config['PEDIDO_VENCE_MINUTOS'])} minutes"
    vencidos = db.execute(
        "SELECT id FROM pedidos WHERE estado = 'pendiente' AND creado <= datetime('now', ?)", (limite,)
    ).fetchall()
    if not vencidos:
        return
    db.execute("BEGIN IMMEDIATE")
    try:
        for pedido in vencidos:
            _cancelar(db, pedido["id"])
        db.commit()
    except Exception:
        db.rollback()
        raise


@bp.route("/")
@login_requerido
def mis_pedidos():
    liberar_vencidos()
    pedidos = get_db().execute(
        "SELECT id, estado, total, creado FROM pedidos WHERE usuario_id = ? ORDER BY id DESC",
        (usuario_actual()["id"],),
    ).fetchall()
    return render_template("pedidos/lista.html", pedidos=pedidos)


def pedido_propio(pedido_id):
    """Busca el pedido SOLO entre los del usuario logueado. Si no es suyo: 404."""
    pedido = get_db().execute(
        "SELECT * FROM pedidos WHERE id = ? AND usuario_id = ?", (pedido_id, usuario_actual()["id"])
    ).fetchone()
    if pedido is None:
        abort(404)
    return pedido


@bp.route("/<int:pedido_id>")
@login_requerido
def detalle(pedido_id):
    pedido = pedido_propio(pedido_id)
    items = get_db().execute(
        "SELECT nombre, precio_unitario, cantidad FROM pedido_items WHERE pedido_id = ?", (pedido_id,)
    ).fetchall()
    return render_template("pedidos/detalle.html", pedido=pedido, items=items)


@bp.route("/checkout", methods=["POST"])
@login_requerido
def checkout():
    usuario = usuario_actual()
    db = get_db()
    liberar_vencidos()

    if not usuario["direccion"]:
        flash("Completá tu dirección de envío en el perfil.")
        return redirect(url_for("perfil.ver"))

    # Un solo pedido pendiente por cliente: evita retener stock con muchos pedidos sin pagar.
    pendiente = db.execute(
        "SELECT id FROM pedidos WHERE usuario_id = ? AND estado = 'pendiente' ORDER BY id DESC LIMIT 1",
        (usuario["id"],),
    ).fetchone()
    if pendiente is not None:
        flash("Ya tenés un pedido sin pagar: pagalo o cancelalo antes de hacer otro.")
        return redirect(url_for("pedidos.pagar", pedido_id=pendiente["id"]))

    # Los vencidos también quedan como 'cancelada' (liberar_vencidos), así que cuentan acá.
    cancelados = db.execute(
        "SELECT COUNT(*) FROM pedidos WHERE usuario_id = ? AND estado = 'cancelada' AND creado > datetime('now', ?)",
        (usuario["id"], f"-{CANCELADOS_VENTANA_MINUTOS} minutes"),
    ).fetchone()[0]
    if cancelados >= CANCELADOS_MAX:
        flash(
            f"Cancelaste o dejaste vencer {cancelados} pedidos en la última hora. "
            "Para que el stock quede libre para todos, esperá un rato antes de hacer otro pedido."
        )
        return redirect(url_for("carrito.ver"))

    items = items_del_carrito(usuario["id"])
    if not items:
        flash("El carrito está vacío.")
        return redirect(url_for("carrito.ver"))
    # Tope de unidades por pedido: un cliente no puede llevarse (ni retener sin pagar)
    # todo el stock de varios productos en un solo pedido.
    if sum(item["cantidad"] for item in items) > UNIDADES_MAX_PEDIDO:
        flash(f"Un pedido puede tener hasta {UNIDADES_MAX_PEDIDO} unidades en total.")
        return redirect(url_for("carrito.ver"))

    cupon = cupon_valido(session.get("cupon"), usuario["id"])
    subtotal, descuento, total = calcular_totales(items, cupon)
    if total <= 0:
        flash("El total no es válido.")
        return redirect(url_for("carrito.ver"))

    try:
        db.execute("BEGIN IMMEDIATE")
        # Se repite adentro de la transacción: dos checkouts a la vez no crean dos pendientes.
        if db.execute(
            "SELECT 1 FROM pedidos WHERE usuario_id = ? AND estado = 'pendiente'", (usuario["id"],)
        ).fetchone():
            raise ValueError("Ya tenés un pedido sin pagar.")
        # Descontar stock solo si alcanza (evita vender de más con pedidos simultáneos).
        for item in items:
            cambio = db.execute(
                "UPDATE productos SET stock = stock - ? WHERE id = ? AND stock >= ?",
                (item["cantidad"], item["id"], item["cantidad"]),
            )
            if cambio.rowcount != 1:
                raise ValueError(f"Sin stock: {item['nombre']}")

        cursor = db.execute(
            "INSERT INTO pedidos (usuario_id, subtotal, descuento, total, cupon_id, direccion_envio) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (usuario["id"], subtotal, descuento, total, cupon["id"] if cupon else None, usuario["direccion"]),
        )
        pedido_id = cursor.lastrowid
        db.executemany(
            "INSERT INTO pedido_items (pedido_id, producto_id, nombre, precio_unitario, cantidad) VALUES (?, ?, ?, ?, ?)",
            [(pedido_id, i["id"], i["nombre"], i["precio_centavos"], i["cantidad"]) for i in items],
        )
        if cupon:
            # UNIQUE(usuario_id, cupon_id): si ya se usó, falla y se deshace todo.
            db.execute(
                "INSERT INTO cupon_usos (usuario_id, cupon_id, pedido_id) VALUES (?, ?, ?)",
                (usuario["id"], cupon["id"], pedido_id),
            )
        db.execute("DELETE FROM carrito_items WHERE usuario_id = ?", (usuario["id"],))
        db.commit()
    except (ValueError, db.IntegrityError) as error:
        db.rollback()
        flash(str(error) if isinstance(error, ValueError) else "El cupón ya fue usado.")
        return redirect(url_for("carrito.ver"))

    session.pop("cupon", None)
    return redirect(url_for("pedidos.pagar", pedido_id=pedido_id))


@bp.route("/<int:pedido_id>/pagar")
@login_requerido
def pagar(pedido_id):
    liberar_vencidos()
    pedido = pedido_propio(pedido_id)
    if pedido["estado"] != "pendiente":
        return redirect(url_for("pedidos.detalle", pedido_id=pedido_id))
    return render_template("pedidos/pagar.html", pedido=pedido, simulado=current_app.config["PAGO_SIMULADO"])


@bp.route("/<int:pedido_id>/cancelar", methods=["POST"])
@login_requerido
def cancelar(pedido_id):
    """El cliente cancela SU pedido pendiente (devuelve stock y cupón)."""
    pedido_propio(pedido_id)
    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    try:
        cancelado = _cancelar(db, pedido_id)
        db.commit()
    except Exception:
        db.rollback()
        raise
    flash("Pedido cancelado." if cancelado else "Ese pedido ya no se puede cancelar.")
    return redirect(url_for("pedidos.detalle", pedido_id=pedido_id))


# --- Pasarela -----------------------------------------------------------------

def firmar(cuerpo: bytes) -> str:
    return hmac.new(current_app.config["PAGO_SECRETO"].encode(), cuerpo, hashlib.sha256).hexdigest()


def procesar_aviso_pago(cuerpo: bytes, firma: str) -> bool:
    """Marca la orden como pagada solo si la firma es válida y el monto coincide."""
    # Se compara en bytes: compare_digest con un str que no es ASCII lanza TypeError (500).
    if not firma or not hmac.compare_digest(firmar(cuerpo).encode(), firma.encode("utf-8", "replace")):
        return False
    try:
        datos = json.loads(cuerpo)
        pedido_id, monto, estado = int(datos["pedido_id"]), int(datos["monto"]), datos["estado"]
    except (ValueError, KeyError, TypeError):
        return False
    if estado != "aprobado":
        return False
    # Un pedido vencido no se puede pagar: primero se cancelan los vencidos (vuelve el
    # stock). Así el vencimiento vale en TODAS las rutas que confirman un pago, no solo
    # en las que listan pedidos (hallazgos #2, #3, #7, #8 y #11 de Faraday).
    liberar_vencidos()
    db = get_db()
    limite = f"-{int(current_app.config['PEDIDO_VENCE_MINUTOS'])} minutes"
    # Solo pasa de pendiente a pagada, si el monto es exactamente el total y si no venció
    # (se repite la fecha acá por si venció justo entre la línea de arriba y esta).
    cambio = db.execute(
        "UPDATE pedidos SET estado = 'pagada', pagado = CURRENT_TIMESTAMP "
        "WHERE id = ? AND estado = 'pendiente' AND total = ? AND creado > datetime('now', ?)",
        (pedido_id, monto, limite),
    )
    db.commit()
    if cambio.rowcount != 1:
        _avisar_pago_sin_pedido(db, pedido_id, monto)
    return cambio.rowcount == 1


def _avisar_pago_sin_pedido(db, pedido_id, monto):
    """La pasarela cobró (firma válida, aprobado) pero el pedido ya estaba cancelado o vencido.

    No se reabre el pedido (su stock ya se liberó), pero queda anotado en el registro
    y en el log para devolverle la plata al cliente.
    """
    pedido = db.execute("SELECT estado, total FROM pedidos WHERE id = ?", (pedido_id,)).fetchone()
    if pedido is None or pedido["estado"] != "cancelada":
        return
    aviso = {"tipo": "cobrado_sin_pedido", "pedido_id": pedido_id, "monto": monto, "accion": "devolver"}
    g.registro_aviso = aviso
    current_app.logger.warning("Pago cobrado sin pedido, hay que devolverlo: %s", aviso)


@bp.route("/webhook-pago", methods=["POST"])
def webhook_pago():
    """Aviso de la pasarela. Sin CSRF (viene de afuera), validado con firma HMAC."""
    if not procesar_aviso_pago(request.get_data(), request.headers.get("X-Firma", "")):
        abort(400)
    return {"ok": True}


@bp.route("/<int:pedido_id>/pagar-simulado", methods=["POST"])
@login_requerido
def pagar_simulado(pedido_id):
    """Pasarela SIMULADA: arma el aviso firmado como lo haría la pasarela real.

    Se apaga con PAGO_SIMULADO=0 cuando esté la pasarela definida.
    """
    if not current_app.config["PAGO_SIMULADO"]:
        abort(404)
    pedido = pedido_propio(pedido_id)
    cuerpo = json.dumps({"pedido_id": pedido["id"], "monto": pedido["total"], "estado": "aprobado"}).encode()
    if procesar_aviso_pago(cuerpo, firmar(cuerpo)):
        flash("Pago confirmado por el servidor.")
    else:
        flash("No se pudo confirmar el pago.")
    return redirect(url_for("pedidos.detalle", pedido_id=pedido_id))
