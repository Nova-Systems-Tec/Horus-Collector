"""
dns_parser.py

Toma el reporte de DNS/dns_scanner.py y lo reduce a lo importante: los
registros DNS clave del dominio y los hallazgos (solo categoría, detalle,
evidencia y recomendación). Por ahora NO inserta nada en la BD: solo devuelve
los datos.

Se descarta todo lo demás: registros TXT y SOA, la severidad del scanner, el
estado de cada registro y las revisiones no disponibles.

Uso:
    python parsers/dns_parser.py ejemplo.com                 # corre el scanner y parsea
    python parsers/dns_parser.py --entrada reporte.json      # parsea un reporte ya generado
    python parsers/dns_parser.py ejemplo.com --salida resumen.json

Desde código:
    from parsers.dns_parser import parsear
    resumen = parsear(reporte_del_scanner)
"""

import argparse
import json
import sys
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

# Tipos de registro que se conservan. TXT se descarta: trae muchos tokens de
# verificación de terceros y SPF/DMARC ya se evalúan en los hallazgos. SOA se
# descarta: son datos administrativos que no ayudan a detectar vulnerabilidades.
REGISTROS_CONSERVADOS = ("A", "AAAA", "NS", "MX", "CAA")

# Resultados posibles de una consulta DNS en el scanner
ESTADOS_VALIDOS = frozenset({"ok", "no_record", "nxdomain", "unavailable"})

# Solo estos estados dan una respuesta confiable: "ok" (hay valores) y
# "no_record" (el dominio no tiene ese registro)
ESTADOS_CONCLUYENTES = frozenset({"ok", "no_record"})

# Mismas 4 categorías del score
CATEGORIAS_VALIDAS = frozenset({"infraestructura", "identidad", "configuracion", "fugas"})

# Recomendación por hallazgo; se busca por el título que genera el scanner.
RECOMENDACIONES = {
    "Registro SPF ausente":
        "Publicar un registro SPF que liste solo los servidores autorizados a "
        "enviar correo del dominio.",
    "Múltiples registros SPF":
        "Unir los registros SPF en uno solo.",
    "SPF permisivo (+all)":
        "Reemplazar +all por -all (o ~all) para rechazar a los remitentes no "
        "autorizados.",
    "SPF en modo neutral (?all)":
        "Cambiar ?all por -all (o ~all) para indicar qué hacer con los "
        "remitentes no autorizados.",
    "Registro DMARC ausente":
        "Publicar un registro DMARC en _dmarc.<dominio>, empezando con p=none "
        "y avanzando a quarantine o reject.",
    "DMARC en modo monitoreo (p=none)":
        "Subir la política DMARC a quarantine o reject una vez revisados los "
        "reportes.",
    "DNSSEC no habilitado":
        "Activar DNSSEC en el proveedor de DNS y publicar el registro DS en el "
        "registrador.",
    "Sin registros CAA":
        "Publicar registros CAA que limiten qué entidades pueden emitir "
        "certificados del dominio.",
}


class DnsParseError(ValueError):
    """Se lanza cuando el reporte del scanner no tiene la forma esperada."""


def _texto_obligatorio(datos, clave, contexto):
    # Devuelve el texto de "clave" o falla si falta, está vacío o no es texto
    valor = datos.get(clave)
    if not isinstance(valor, str) or not valor.strip():
        raise DnsParseError(f"{contexto}: '{clave}' debe ser un texto no vacío")
    return valor.strip()


def _fecha_obligatoria(reporte):
    # Se conserva el texto original (ISO); aquí solo se valida que sea una fecha
    fecha = _texto_obligatorio(reporte, "fecha_escaneo", "reporte")
    try:
        datetime.fromisoformat(fecha.replace("Z", "+00:00"))
    except ValueError as error:
        raise DnsParseError(
            f"reporte.fecha_escaneo: fecha ISO inválida {fecha!r}"
        ) from error
    return fecha


def _parsear_registro(tipo, dato):
    # Devuelve la lista de valores, o None si la consulta no dio una respuesta
    # concluyente. Así, una lista vacía siempre significa "no tiene ese registro".
    contexto = f"registros.{tipo}"
    if not isinstance(dato, dict):
        raise DnsParseError(f"{contexto}: debe ser un objeto")

    estado = dato.get("estado")
    if not isinstance(estado, str) or estado not in ESTADOS_VALIDOS:
        raise DnsParseError(f"{contexto}: estado desconocido {estado!r}")
    if estado not in ESTADOS_CONCLUYENTES:
        return None

    valores = dato.get("valores", [])
    if not isinstance(valores, list) or not all(isinstance(v, str) for v in valores):
        raise DnsParseError(f"{contexto}: 'valores' debe ser una lista de textos")

    # dict.fromkeys quita repetidos conservando el orden
    return list(dict.fromkeys(valores))


def _parsear_registros(registros):
    # Solo los tipos de REGISTROS_CONSERVADOS que vengan en el reporte y cuya
    # consulta haya sido concluyente
    parseados = {
        tipo: _parsear_registro(tipo, registros[tipo])
        for tipo in REGISTROS_CONSERVADOS
        if tipo in registros
    }
    return {tipo: valores for tipo, valores in parseados.items() if valores is not None}


def _a_fila(hallazgo, indice):
    contexto = f"hallazgos[{indice}]"
    if not isinstance(hallazgo, dict):
        raise DnsParseError(f"{contexto}: debe ser un objeto")

    categoria = _texto_obligatorio(hallazgo, "categoria", contexto)
    if categoria not in CATEGORIAS_VALIDAS:
        raise DnsParseError(f"{contexto}: categoria desconocida {categoria!r}")

    evidencia = hallazgo.get("evidencia", {})
    if not isinstance(evidencia, dict):
        raise DnsParseError(f"{contexto}: 'evidencia' debe ser un objeto")

    titulo = _texto_obligatorio(hallazgo, "titulo", contexto)
    return {
        "categoria": categoria,
        "detalle": _texto_obligatorio(hallazgo, "detalle", contexto),
        "evidencia": evidencia,
        "recomendacion": RECOMENDACIONES.get(titulo),
    }


def parsear(reporte):
    """Reporte del scanner (dict) -> resumen con registros clave y una fila por hallazgo.

    No incluye `escaneo_id`: lo asigna quien guarde las filas en la BD.
    Lanza DnsParseError si el reporte está mal formado.
    """
    if not isinstance(reporte, dict):
        raise DnsParseError("el reporte debe ser un objeto")

    dominio = _texto_obligatorio(reporte, "dominio", "reporte").lower().rstrip(".")
    fecha = _fecha_obligatoria(reporte)

    registros = reporte.get("registros")
    if not isinstance(registros, dict):
        raise DnsParseError("reporte: falta 'registros'")

    lista = reporte.get("hallazgos", [])
    if not isinstance(lista, list):
        raise DnsParseError("reporte: 'hallazgos' debe ser una lista")

    hallazgos = [_a_fila(h, i) for i, h in enumerate(lista)]
    return {
        "dominio": dominio,
        "fecha_escaneo": fecha,
        "registros": _parsear_registros(registros),
        "total_hallazgos": len(hallazgos),
        "hallazgos": hallazgos,
    }


def _obtener_reporte(args):
    if args.entrada:
        with open(args.entrada, "r", encoding="utf-8") as archivo:
            return json.load(archivo)
    # Import perezoso: parsear() no necesita `dnspython`, solo correr el scanner.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "DNS"))
    from dns_scanner import (  # pyright: ignore[reportMissingImports]
        DomainNotFound,
        build_scanner,
        validate_domain,
    )

    dominio = validate_domain(args.dominio)
    try:
        reporte = build_scanner().run(dominio)
    except DomainNotFound as error:
        raise DnsParseError(f"El dominio {dominio} no existe en DNS.") from error
    # Ida y vuelta por JSON para quedarse solo con tipos simples (sin Enums)
    return json.loads(json.dumps(asdict(reporte)))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Resume los datos DNS listos para la BD.")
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
