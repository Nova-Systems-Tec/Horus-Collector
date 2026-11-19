"""
identidad_fugas_parser.py

Toma el reporte de IdentidadFugas/identidad_fugas_scanner.py y lo reduce a lo
importante: los hallazgos ya en el formato de la tabla `hallazgos`
(zz_BACK_NOVASYSTEMS/db/migrations/001_schema.sql) y los datos clave del
módulo (cuántos correos se publican y qué selectores DKIM se encontraron).

Se descarta la severidad del scanner: en la BD la criticidad la asigna después
el módulo de ML (`criticidad_ml`).

El scanner tiene tres revisiones independientes: "correos_sitio", "dkim" y
"brechas" (esta última necesita HIBP_API_KEY). Las que no pudieron correr
quedan en `fuentes_no_disponibles`: si "brechas" está ahí, "0 hallazgos de
fugas" significa "no se consultó", NO "sin fugas".

Privacidad: el resumen NO incluye la lista de correos del sitio, solo cuántos
son; el scanner ya limita lo que detalla en la evidencia (buzones de rol
visibles, personales enmascarados) y aquí se respeta tal cual.

Uso:
    python parsers/identidad_fugas_parser.py ejemplo.com             # corre el scanner y parsea
    python parsers/identidad_fugas_parser.py --entrada reporte.json  # parsea un reporte ya generado
    python parsers/identidad_fugas_parser.py ejemplo.com --salida resumen.json

Desde código (p. ej. una tarea Celery):
    from parsers.identidad_fugas_parser import parsear, guardar
    resumen = parsear(reporte_del_scanner)
    guardar(cursor, escaneo_id, resumen["hallazgos"])
"""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

MODULO_ORIGEN = "identidad_fugas"

# Mismas 4 categorías del score (enum categoria_riesgo)
CATEGORIAS_VALIDAS = frozenset({"infraestructura", "identidad", "configuracion", "fugas"})

# Recomendación por hallazgo; se busca por el inicio del título porque algunos
# incluyen datos variables (ej. "Versión expuesta: nginx 1.18.0").
RECOMENDACIONES = (
    ("Correos corporativos publicados en el sitio",
     "Reemplazar los correos del sitio por un formulario de contacto o buzones "
     "genéricos con filtro antispam, y evitar publicar correos personales."),
    ("No se detectó DKIM",
     "Confirmar con quien administra el correo que se firma con DKIM y, si no "
     "es así, publicar la clave DKIM del proveedor en el DNS."),
    ("Claves DKIM de 1024 bits",
     "Rotar las claves DKIM a RSA de 2048 bits desde el proveedor de correo."),
    ("Correos corporativos en brechas",
     "Forzar el cambio de contraseña de las cuentas afectadas, activar "
     "autenticación multifactor y revisar que no se reutilicen contraseñas."),
)

# Columnas de `hallazgos` que llena el collector. El resto las asigna la BD
# (id, estado='abierto') o el módulo de ML después (criticidad_ml,
# explicacion_shap, modelo_ml_id).
INSERT_HALLAZGO = """
INSERT INTO hallazgos
    (escaneo_id, modulo_origen, categoria, titulo, detalle,
     activo_afectado, evidencia, recomendacion, fecha_deteccion)
VALUES
    (%(escaneo_id)s, %(modulo_origen)s, %(categoria)s::categoria_riesgo,
     %(titulo)s, %(detalle)s, %(activo_afectado)s,
     %(evidencia)s::jsonb, %(recomendacion)s, %(fecha_deteccion)s)
"""


class IdentidadFugasParseError(ValueError):
    """Se lanza cuando el reporte del scanner no tiene la forma esperada."""


def _texto_obligatorio(datos, clave, contexto):
    # Devuelve el texto de "clave" o falla si falta, está vacío o no es texto
    valor = datos.get(clave)
    if not isinstance(valor, str) or not valor.strip():
        raise IdentidadFugasParseError(f"{contexto}: '{clave}' debe ser un texto no vacío")
    return valor.strip()


def _fecha_obligatoria(reporte):
    # Se conserva el texto original (ISO); aquí solo se valida que sea una fecha
    fecha = _texto_obligatorio(reporte, "fecha_escaneo", "reporte")
    try:
        datetime.fromisoformat(fecha.replace("Z", "+00:00"))
    except ValueError as error:
        raise IdentidadFugasParseError(
            f"reporte.fecha_escaneo: fecha ISO inválida {fecha!r}"
        ) from error
    return fecha


def _recomendacion(titulo):
    for prefijo, texto in RECOMENDACIONES:
        if titulo.startswith(prefijo):
            return texto
    return None


def _lista_de_textos(valor, contexto):
    if not isinstance(valor, list) or not all(isinstance(t, str) for t in valor):
        raise IdentidadFugasParseError(f"{contexto}: debe ser una lista de textos")
    return list(valor)


def _a_fila(hallazgo, indice, dominio, fecha):
    contexto = f"hallazgos[{indice}]"
    if not isinstance(hallazgo, dict):
        raise IdentidadFugasParseError(f"{contexto}: debe ser un objeto")

    categoria = _texto_obligatorio(hallazgo, "categoria", contexto)
    if categoria not in CATEGORIAS_VALIDAS:
        raise IdentidadFugasParseError(f"{contexto}: categoria desconocida {categoria!r}")

    evidencia = hallazgo.get("evidencia", {})
    if not isinstance(evidencia, dict):
        raise IdentidadFugasParseError(f"{contexto}: 'evidencia' debe ser un objeto")

    titulo = _texto_obligatorio(hallazgo, "titulo", contexto)
    return {
        "modulo_origen": MODULO_ORIGEN,
        "categoria": categoria,
        "titulo": titulo,
        "detalle": _texto_obligatorio(hallazgo, "detalle", contexto),
        # El activo es el dominio escaneado (correo y DNS del dominio)
        "activo_afectado": dominio,
        "evidencia": evidencia,
        "recomendacion": _recomendacion(titulo),
        "fecha_deteccion": fecha,
    }


def parsear(reporte):
    """Reporte del scanner (dict) -> resumen con una fila por hallazgo.

    No incluye `escaneo_id`: lo asigna quien guarde las filas en la BD.
    Lanza IdentidadFugasParseError si el reporte está mal formado.
    """
    if not isinstance(reporte, dict):
        raise IdentidadFugasParseError("el reporte debe ser un objeto")

    dominio = _texto_obligatorio(reporte, "dominio", "reporte").lower().rstrip(".")
    fecha = _fecha_obligatoria(reporte)

    lista = reporte.get("hallazgos", [])
    if not isinstance(lista, list):
        raise IdentidadFugasParseError("reporte: 'hallazgos' debe ser una lista")

    correos = reporte.get("correos_expuestos", [])
    if not isinstance(correos, list):
        raise IdentidadFugasParseError("reporte: 'correos_expuestos' debe ser una lista")

    hallazgos = [_a_fila(h, i, dominio, fecha) for i, h in enumerate(lista)]
    return {
        "dominio": dominio,
        "fecha_escaneo": fecha,
        # Solo el conteo: los correos concretos no salen de aquí
        "total_correos_expuestos": len(correos),
        "dkim_selectores": _lista_de_textos(
            reporte.get("dkim_selectores", []), "reporte.dkim_selectores"
        ),
        # Si "brechas" está aquí, "0 hallazgos de fugas" significa "no se consultó"
        "fuentes_no_disponibles": _lista_de_textos(
            reporte.get("checks_no_disponibles", []), "reporte.checks_no_disponibles"
        ),
        "total_hallazgos": len(hallazgos),
        "hallazgos": hallazgos,
    }


def guardar(cursor, escaneo_id, hallazgos):
    """Inserta los hallazgos en la BD. `cursor` es un cursor DB-API (psycopg/psycopg2).

    No hace commit: el que llama controla la transacción (el escaneo y sus
    hallazgos deben guardarse juntos).
    """
    for fila in hallazgos:
        cursor.execute(INSERT_HALLAZGO, {
            **fila,
            "escaneo_id": escaneo_id,
            "evidencia": json.dumps(fila["evidencia"], ensure_ascii=False),
        })
    return len(hallazgos)


def _obtener_reporte(args):
    if args.entrada:
        with open(args.entrada, "r", encoding="utf-8") as archivo:
            return json.load(archivo)
    # Import perezoso: parsear() no necesita `requests` ni `dnspython`, solo correr el scanner.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "IdentidadFugas"))
    from identidad_fugas_scanner import escanear  # pyright: ignore[reportMissingImports]
    return escanear(args.dominio)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Resume los hallazgos de identidad y fugas listos para la BD.")
    parser.add_argument("dominio", nargs="?", help="Dominio a escanear, ej. github.com")
    parser.add_argument("--entrada", help="Reporte .json ya generado por el scanner")
    parser.add_argument("--salida", help="Archivo .json donde guardar el resumen (opcional)")
    args = parser.parse_args()

    if bool(args.dominio) == bool(args.entrada):
        parser.error("indica un dominio o --entrada, pero no ambos")

    try:
        resumen = parsear(_obtener_reporte(args))
    except (ValueError, OSError, json.JSONDecodeError) as error:
        print(error, file=sys.stderr)
        return 1

    salida = json.dumps(resumen, ensure_ascii=False, indent=2)
    if args.salida:
        with open(args.salida, "w", encoding="utf-8") as archivo:
            archivo.write(salida)
        print(f"Resumen guardado en {args.salida}")
    else:
        print(salida)
    return 0


if __name__ == "__main__":
    sys.exit(main())