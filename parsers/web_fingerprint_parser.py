"""
web_fingerprint_parser.py

Toma el reporte de WebFingerprint/web_fingerprint_scanner.py y lo reduce a lo
importante: los hallazgos ya en el formato de la tabla `hallazgos`
(zz_BACK_NOVASYSTEMS/db/migrations/001_schema.sql) y los datos clave del sitio
(URL final, código HTTP y tecnologías detectadas).

Se descarta la severidad del scanner: en la BD la criticidad la asigna después
el módulo de ML (`criticidad_ml`).

Si el sitio no respondió, el scanner no genera hallazgos y marca
"sitio_web" en `checks_no_disponibles`. Ese caso NO es un error: el resumen sale
con 0 hallazgos y "sitio_web" en `fuentes_no_disponibles`, para que quien lo
use no confunda "sin sitio" con "sitio sin problemas".

Uso:
    python parsers/web_fingerprint_parser.py ejemplo.com             # corre el scanner y parsea
    python parsers/web_fingerprint_parser.py --entrada reporte.json  # parsea un reporte ya generado
    python parsers/web_fingerprint_parser.py ejemplo.com --salida resumen.json

Desde código (p. ej. una tarea Celery):
    from parsers.web_fingerprint_parser import parsear, guardar
    resumen = parsear(reporte_del_scanner)
    guardar(cursor, escaneo_id, resumen["hallazgos"])
"""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

MODULO_ORIGEN = "web_fingerprint"

# Mismas 4 categorías del score (enum categoria_riesgo)
CATEGORIAS_VALIDAS = frozenset({"infraestructura", "identidad", "configuracion", "fugas"})

# Recomendación por hallazgo; se busca por el inicio del título porque algunos
# incluyen datos variables (ej. "Versión expuesta: nginx 1.18.0").
RECOMENDACIONES = (
    ("Sitio sin HTTPS válido",
     "Instalar un certificado TLS válido y abrir el puerto 443."),
    ("HTTP no redirige a HTTPS",
     "Configurar una redirección permanente (301) de HTTP a HTTPS."),
    ("Falta la cabecera strict-transport-security",
     "Enviar Strict-Transport-Security con un max-age de al menos un año "
     "(ej. max-age=31536000; includeSubDomains)."),
    ("Falta la cabecera content-security-policy",
     "Definir una Content-Security-Policy que limite el origen de scripts y "
     "recursos; conviene empezar en modo Report-Only."),
    ("Falta la cabecera x-frame-options",
     "Enviar X-Frame-Options: DENY (o SAMEORIGIN), o usar frame-ancestors en "
     "la Content-Security-Policy."),
    ("Falta la cabecera x-content-type-options",
     "Enviar X-Content-Type-Options: nosniff."),
    ("Versión expuesta",
     "Ocultar la versión en la configuración del servidor (por ejemplo "
     "server_tokens off en nginx o ServerTokens Prod en Apache) y mantener el "
     "software actualizado."),
    ("Cookies sin atributo Secure",
     "Agregar el atributo Secure a las cookies, empezando por las de sesión."),
    ("Cookies sin atributo HttpOnly",
     "Agregar HttpOnly a las cookies de sesión y de autenticación."),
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


class WebFingerprintParseError(ValueError):
    """Se lanza cuando el reporte del scanner no tiene la forma esperada."""


def _texto_obligatorio(datos, clave, contexto):
    # Devuelve el texto de "clave" o falla si falta, está vacío o no es texto
    valor = datos.get(clave)
    if not isinstance(valor, str) or not valor.strip():
        raise WebFingerprintParseError(f"{contexto}: '{clave}' debe ser un texto no vacío")
    return valor.strip()


def _fecha_obligatoria(reporte):
    # Se conserva el texto original (ISO); aquí solo se valida que sea una fecha
    fecha = _texto_obligatorio(reporte, "fecha_escaneo", "reporte")
    try:
        datetime.fromisoformat(fecha.replace("Z", "+00:00"))
    except ValueError as error:
        raise WebFingerprintParseError(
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
        raise WebFingerprintParseError(f"{contexto}: debe ser una lista de textos")
    return list(valor)


def _parsear_tecnologias(lista):
    if not isinstance(lista, list):
        raise WebFingerprintParseError("reporte: 'tecnologias' debe ser una lista")
    tecnologias = []
    for indice, tecnologia in enumerate(lista):
        contexto = f"tecnologias[{indice}]"
        if not isinstance(tecnologia, dict):
            raise WebFingerprintParseError(f"{contexto}: debe ser un objeto")
        version = tecnologia.get("version")
        tecnologias.append({
            "nombre": _texto_obligatorio(tecnologia, "nombre", contexto),
            "version": version if isinstance(version, str) and version else None,
            "fuente": str(tecnologia.get("fuente") or "").strip(),
        })
    return tecnologias


def _a_fila(hallazgo, indice, dominio, fecha):
    contexto = f"hallazgos[{indice}]"
    if not isinstance(hallazgo, dict):
        raise WebFingerprintParseError(f"{contexto}: debe ser un objeto")

    categoria = _texto_obligatorio(hallazgo, "categoria", contexto)
    if categoria not in CATEGORIAS_VALIDAS:
        raise WebFingerprintParseError(f"{contexto}: categoria desconocida {categoria!r}")

    evidencia = hallazgo.get("evidencia", {})
    if not isinstance(evidencia, dict):
        raise WebFingerprintParseError(f"{contexto}: 'evidencia' debe ser un objeto")

    titulo = _texto_obligatorio(hallazgo, "titulo", contexto)
    return {
        "modulo_origen": MODULO_ORIGEN,
        "categoria": categoria,
        "titulo": titulo,
        "detalle": _texto_obligatorio(hallazgo, "detalle", contexto),
        # El activo es el sitio web del dominio escaneado
        "activo_afectado": dominio,
        "evidencia": evidencia,
        "recomendacion": _recomendacion(titulo),
        "fecha_deteccion": fecha,
    }


def parsear(reporte):
    """Reporte del scanner (dict) -> resumen con una fila por hallazgo.

    No incluye `escaneo_id`: lo asigna quien guarde las filas en la BD.
    Lanza WebFingerprintParseError si el reporte está mal formado.
    """
    if not isinstance(reporte, dict):
        raise WebFingerprintParseError("el reporte debe ser un objeto")

    dominio = _texto_obligatorio(reporte, "dominio", "reporte").lower().rstrip(".")
    fecha = _fecha_obligatoria(reporte)

    lista = reporte.get("hallazgos", [])
    if not isinstance(lista, list):
        raise WebFingerprintParseError("reporte: 'hallazgos' debe ser una lista")

    codigo = reporte.get("codigo_http", 0)
    if isinstance(codigo, bool) or not isinstance(codigo, int):
        raise WebFingerprintParseError("reporte: 'codigo_http' debe ser un entero")

    hallazgos = [_a_fila(h, i, dominio, fecha) for i, h in enumerate(lista)]
    return {
        "dominio": dominio,
        "fecha_escaneo": fecha,
        "url_final": str(reporte.get("url_final") or ""),
        "codigo_http": codigo,
        "tecnologias": _parsear_tecnologias(reporte.get("tecnologias", [])),
        # Si "sitio_web" está aquí, "0 hallazgos" significa "no hubo sitio que revisar"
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
    # Import perezoso: parsear() no necesita `requests`, solo correr el scanner.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "WebFingerprint"))
    from web_fingerprint_scanner import escanear  # pyright: ignore[reportMissingImports]
    return escanear(args.dominio)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Resume los hallazgos web listos para la BD.")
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