"""Función 10: panel de administración.

TODAS las rutas usan @admin_requerido: el rol se revisa en el servidor en cada pedido.
Un admin da de alta, edita, cambia precios y da de baja productos (con imagen), y ve todos los pedidos.

Reglas para las imágenes:
- Solo jpg, png o webp: se revisa la extensión, los primeros bytes (bytes mágicos) Y el
  final del archivo (JPEG termina en FF D9, PNG en el bloque IEND, WEBP mide lo que dice).
- SVG/XML nunca: ni por extensión ni por contenido. Tampoco se acepta un archivo que traiga
  HTML o script adentro (ej. un JPEG con <script> pegado: hallazgos #10, #15 y #16 de Faraday).
- Nombre nuevo al azar (secrets.token_hex), nunca el nombre que manda el usuario.
- Se guardan en current_app.config["CARPETA_SUBIDAS"]. El tamaño máximo ya está limitado a 3 MB.

"Borrar" un producto es una baja lógica (activo = 0): hay pedidos y reseñas que lo
referencian, así que la fila se conserva pero deja de verse y de poder comprarse.
"""

import os
import re
import secrets

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for

from .db import get_db
from .seguridad import admin_requerido, texto_limpio

bp = Blueprint("admin", __name__, url_prefix="/admin")

# Límites de los campos.
NOMBRE_MAX = 120
DESCRIPCION_MAX = 1000
PRECIO_MAX_CENTAVOS = 100_000_000 * 100  # $ 100.000.000
STOCK_MAX = 1_000_000

# Precio en pesos: solo dígitos, con hasta 2 decimales separados por punto o coma.
# re.ASCII: sin esa marca \d acepta dígitos de otros alfabetos (por ejemplo "١٢٣").
PRECIO_VALIDO = re.compile(r"^(\d{1,9})(?:[.,](\d{1,2}))?$", re.ASCII)
STOCK_VALIDO = re.compile(r"^\d{1,7}$", re.ASCII)

# Extensión permitida -> extensión con la que se guarda.
EXTENSIONES = {".jpg": ".jpg", ".jpeg": ".jpg", ".png": ".png", ".webp": ".webp"}
# Solo se borran del disco archivos con el formato de nombre que genera este módulo.
IMAGEN_SUBIDA = re.compile(r"^subidas/[0-9a-f]{32}\.(?:jpg|png|webp)$")


class DatoInvalido(ValueError):
    """Error de validación con un mensaje que se le puede mostrar al admin."""


# --- Validaciones -----------------------------------------------------------

def _precio_a_centavos(texto):
    """Convierte '1234,5' o '1234.50' a 123450. Sin floats, para no perder centavos."""
    coincidencia = PRECIO_VALIDO.match(texto.strip())
    if not coincidencia:
        raise DatoInvalido("El precio debe ser un número en pesos, con hasta 2 decimales (ej.: 4500,50).")
    enteros, decimales = coincidencia.group(1), coincidencia.group(2) or ""
    centavos = int(enteros) * 100 + int(decimales.ljust(2, "0"))
    if centavos <= 0:
        raise DatoInvalido("El precio debe ser mayor a cero.")
    if centavos > PRECIO_MAX_CENTAVOS:
        raise DatoInvalido("El precio es demasiado alto.")
    return centavos


def _leer_formulario(formulario):
    """Valida los campos de texto. Devuelve un dict listo para la base o lanza DatoInvalido."""
    nombre = texto_limpio(formulario.get("nombre"))
    descripcion = texto_limpio(formulario.get("descripcion"), multilinea=True)
    stock_texto = formulario.get("stock", "").strip()

    if nombre is None or descripcion is None:
        raise DatoInvalido("El nombre o la descripción tienen caracteres no permitidos.")
    if not 1 <= len(nombre) <= NOMBRE_MAX:
        raise DatoInvalido(f"El nombre debe tener entre 1 y {NOMBRE_MAX} caracteres.")
    if len(descripcion) > DESCRIPCION_MAX:
        raise DatoInvalido(f"La descripción puede tener hasta {DESCRIPCION_MAX} caracteres.")
    precio = _precio_a_centavos(formulario.get("precio", ""))
    if not STOCK_VALIDO.match(stock_texto) or int(stock_texto) > STOCK_MAX:
        raise DatoInvalido(f"El stock debe ser un número entero entre 0 y {STOCK_MAX}.")

    return {
        "nombre": nombre,
        "descripcion": descripcion,
        "precio_centavos": precio,
        "stock": int(stock_texto),
    }


# Texto que nunca va dentro de una imagen: si aparece, el archivo es (o esconde) HTML/SVG/script.
CONTENIDO_PROHIBIDO = (b"<script", b"<svg", b"<?xml", b"<html", b"<!doctype", b"<?php", b"javascript:")
# Último bloque de todo PNG: largo 0 + "IEND" + su CRC fijo.
PNG_FINAL = b"\x00\x00\x00\x00IEND\xaeB`\x82"


def _contenido_coincide(extension, datos):
    """Revisa el principio Y el final del archivo según el formato de la extensión.

    Solo mirar los primeros bytes deja pasar archivos con cualquier cosa pegada atrás.
    """
    if extension == ".jpg":
        return datos[:3] == b"\xff\xd8\xff" and datos[-2:] == b"\xff\xd9"
    if extension == ".png":
        return datos[:8] == b"\x89PNG\r\n\x1a\n" and len(datos) > 20 and datos[-12:] == PNG_FINAL
    if extension == ".webp":
        # El encabezado RIFF dice cuánto mide el archivo: no puede sobrar ni faltar nada.
        return (
            len(datos) >= 12
            and datos[:4] == b"RIFF"
            and datos[8:12] == b"WEBP"
            and int.from_bytes(datos[4:8], "little") + 8 == len(datos)
        )
    return False


def _trae_codigo(datos):
    """True si el archivo tiene adentro algo de HTML, SVG o script (en cualquier parte)."""
    minusculas = datos.lower()
    return any(prohibido in minusculas for prohibido in CONTENIDO_PROHIBIDO)


def _validar_imagen(archivo):
    """Devuelve (extensión, bytes) si el archivo es una imagen permitida, o None si no se mandó."""
    if archivo is None or not archivo.filename:
        return None
    extension = EXTENSIONES.get(os.path.splitext(archivo.filename)[1].lower())
    if extension is None:
        raise DatoInvalido("La imagen debe ser JPG, PNG o WEBP.")
    datos = archivo.read()
    if not datos:
        raise DatoInvalido("El archivo de imagen está vacío.")
    if not _contenido_coincide(extension, datos) or _trae_codigo(datos):
        raise DatoInvalido("El archivo no es una imagen válida del tipo indicado.")
    return extension, datos


def _guardar_imagen(extension, datos):
    """Guarda la imagen con un nombre al azar y devuelve la ruta relativa a static/."""
    carpeta = current_app.config["CARPETA_SUBIDAS"]
    os.makedirs(carpeta, exist_ok=True)
    nombre = secrets.token_hex(16) + extension
    # "xb": falla si el archivo ya existiera, nunca pisa otro.
    with open(os.path.join(carpeta, nombre), "xb") as destino:
        destino.write(datos)
    return f"subidas/{nombre}"


def _borrar_imagen(ruta):
    """Borra del disco una imagen subida por el panel. Ignora las imágenes de ejemplo."""
    if not ruta or not IMAGEN_SUBIDA.match(ruta):
        return
    try:
        os.remove(os.path.join(current_app.config["CARPETA_SUBIDAS"], ruta.split("/", 1)[1]))
    except OSError:
        pass


def _producto_o_404(producto_id):
    producto = get_db().execute(
        "SELECT id, nombre, descripcion, precio_centavos, stock, imagen, activo FROM productos WHERE id = ?",
        (producto_id,),
    ).fetchone()
    if producto is None:
        abort(404)
    return producto


def _precio_para_formulario(centavos):
    return f"{centavos // 100},{centavos % 100:02d}"


# --- Rutas ------------------------------------------------------------------

@bp.route("/")
@admin_requerido
def panel():
    db = get_db()
    productos = db.execute(
        "SELECT id, nombre, precio_centavos, stock, imagen, activo FROM productos ORDER BY activo DESC, id"
    ).fetchall()
    pedidos = db.execute(
        "SELECT p.id, p.estado, p.total, p.creado, p.direccion_envio, u.email FROM pedidos p "
        "JOIN usuarios u ON u.id = p.usuario_id ORDER BY p.id DESC"
    ).fetchall()
    return render_template("admin/panel.html", productos=productos, pedidos=pedidos)


@bp.route("/productos/nuevo", methods=["GET", "POST"])
@admin_requerido
def nuevo_producto():
    if request.method == "POST":
        try:
            datos = _leer_formulario(request.form)
            imagen = _validar_imagen(request.files.get("imagen"))
            if imagen is None:
                raise DatoInvalido("Falta la imagen del producto (JPG, PNG o WEBP).")
        except DatoInvalido as error:
            flash(str(error))
            return render_template("admin/producto_form.html", producto=None, valores=request.form), 400

        ruta = _guardar_imagen(*imagen)
        db = get_db()
        try:
            db.execute(
                "INSERT INTO productos (nombre, descripcion, precio_centavos, stock, imagen) VALUES (?, ?, ?, ?, ?)",
                (datos["nombre"], datos["descripcion"], datos["precio_centavos"], datos["stock"], ruta),
            )
            db.commit()
        except Exception:
            db.rollback()
            _borrar_imagen(ruta)
            raise
        flash("Producto creado.")
        return redirect(url_for("admin.panel"))

    return render_template("admin/producto_form.html", producto=None, valores={})


@bp.route("/productos/<int:producto_id>/editar", methods=["GET", "POST"])
@admin_requerido
def editar_producto(producto_id):
    producto = _producto_o_404(producto_id)

    if request.method == "POST":
        try:
            datos = _leer_formulario(request.form)
            imagen = _validar_imagen(request.files.get("imagen"))  # opcional al editar
        except DatoInvalido as error:
            flash(str(error))
            return render_template("admin/producto_form.html", producto=producto, valores=request.form), 400

        ruta_nueva = _guardar_imagen(*imagen) if imagen else None
        db = get_db()
        try:
            db.execute(
                "UPDATE productos SET nombre = ?, descripcion = ?, precio_centavos = ?, stock = ?, "
                "imagen = COALESCE(?, imagen) WHERE id = ?",
                (datos["nombre"], datos["descripcion"], datos["precio_centavos"], datos["stock"],
                 ruta_nueva, producto_id),
            )
            db.commit()
        except Exception:
            db.rollback()
            _borrar_imagen(ruta_nueva)
            raise
        if ruta_nueva:
            _borrar_imagen(producto["imagen"])
        flash("Producto actualizado.")
        return redirect(url_for("admin.panel"))

    valores = {
        "nombre": producto["nombre"],
        "descripcion": producto["descripcion"],
        "precio": _precio_para_formulario(producto["precio_centavos"]),
        "stock": producto["stock"],
    }
    return render_template("admin/producto_form.html", producto=producto, valores=valores)


@bp.route("/productos/<int:producto_id>/baja", methods=["POST"])
@admin_requerido
def baja_producto(producto_id):
    _producto_o_404(producto_id)
    db = get_db()
    db.execute("UPDATE productos SET activo = 0 WHERE id = ?", (producto_id,))
    db.commit()
    flash("Producto dado de baja: ya no aparece en la tienda. Sus pedidos y reseñas se conservan.")
    return redirect(url_for("admin.panel"))


@bp.route("/productos/<int:producto_id>/reactivar", methods=["POST"])
@admin_requerido
def reactivar_producto(producto_id):
    _producto_o_404(producto_id)
    db = get_db()
    db.execute("UPDATE productos SET activo = 1 WHERE id = ?", (producto_id,))
    db.commit()
    flash("Producto reactivado: vuelve a aparecer en la tienda.")
    return redirect(url_for("admin.panel"))
