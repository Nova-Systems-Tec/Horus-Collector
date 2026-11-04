"""
whois_parser.py

Toma el reporte de WHOIS/whois_rdap_scanner.py y lo reduce a lo importante:
los hallazgos (ya con las columnas de la tabla `hallazgos` de la base de
datos) y los datos clave del registro del dominio. Por ahora NO inserta nada
en la BD: solo devuelve los datos.

Se descarta todo lo demás: fecha de registro, nameservers, DNSSEC, roles de
contacto, la severidad del scanner y las revisiones no disponibles.

Uso:
    python parsers/whois_parser.py ejemplo.com                 # corre el scanner y parsea
    python parsers/whois_parser.py --entrada reporte.json      # parsea un reporte ya generado
    python parsers/whois_parser.py ejemplo.com --salida resumen.json

Desde código:
    from parsers.whois_parser import parsear
    resumen = parsear(reporte_del_scanner)
"""

import argparse
import json
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

# Mismas 4 categorías del score
CATEGORIAS_VALIDAS = frozenset({"infraestructura", "identidad", "configuracion", "fugas"})

# Etiqueta única que reemplaza a cualquier estado que contenga "prohibited"
ESTADO_PROHIBIDO = "prohibido"

# Recomendación por hallazgo; se busca por el inicio del título porque algunos
# incluyen datos variables (ej. "Dominio vence en 12 días").
RECOMENDACIONES = (
    ("Dominio vencido",
     "Renovar el dominio de inmediato con el registrador para evitar que otra "
     "persona lo registre."),
    ("Dominio vence en",
     "Confirmar con el titular que la renovación esté programada y activar la "
     "renovación automática."),
    ("Sin bloqueo de transferencia",
     "Activar el bloqueo de transferencia con el registrador."),
    ("Dominio en estado crítico",
     "Contactar al registrador para resolver la suspensión o el borrado "
     "pendiente del dominio."),
    ("Datos de contacto visibles",
     "Activar la protección de privacidad del registro para ocultar correos y "
     "teléfonos."),
    ("Sin hallazgos",
     "No se requiere ninguna acción."),
)


class WhoisParseError(ValueError):
    """Se lanza cuando el reporte del scanner no tiene la forma esperada."""


def _texto_obligatorio(datos, clave, contexto):
    # Devuelve el texto de "clave" o falla si falta, está vacío o no es texto
    valor = datos.get(clave)
    if not isinstance(valor, str) or not valor.strip():
        raise WhoisParseError(f"{contexto}: '{clave}' debe ser un texto no vacío")
    return valor.strip()


def _fecha_obligatoria(reporte):
    # Se conserva el texto original (ISO); aquí solo se valida que sea una fecha
    fecha = _texto_obligatorio(reporte, "fecha_escaneo", "reporte")
    try:
        datetime.fromisoformat(fecha.replace("Z", "+00:00"))
    except ValueError as error:
        raise WhoisParseError(
            f"reporte.fecha_escaneo: fecha ISO inválida {fecha!r}"
        ) from error
    return fecha


def _recomendacion(titulo):
    for prefijo, texto in RECOMENDACIONES:
        if titulo.startswith(prefijo):
            return texto
    return None


def _fecha_opcional(datos, clave, contexto):
    # Devuelve la fecha en formato ISO (UTC si no trae zona) o None si no hay
    valor = datos.get(clave)
    if valor is None:
        return None
    try:
        fecha = datetime.fromisoformat(str(valor).replace("Z", "+00:00"))
    except ValueError as error:
        raise WhoisParseError(f"{contexto}: fecha ISO inválida {valor!r}") from error
    if fecha.tzinfo is None:
        fecha = fecha.replace(tzinfo=timezone.utc)
    return fecha.isoformat()


def _generalizar_estado(estado):
    # Cualquier estado de bloqueo ("...prohibited") se guarda como "prohibido"
    return ESTADO_PROHIBIDO if "prohibited" in estado else estado


def _parsear_registro(rdap):
    # Datos clave del registro; None si no se pudo consultar RDAP
    if rdap.get("estado") != "ok":
        return None

    contexto = "registros.rdap"
    estados = rdap.get("estados", [])
    if not isinstance(estados, list):
        raise WhoisParseError(f"{contexto}: 'estados' debe ser una lista")

    return {
        "fuente": str(rdap.get("fuente") or "rdap").strip().lower(),
        "registrador": str(rdap.get("registrador") or "").strip(),
        "fecha_vencimiento": _fecha_opcional(rdap, "fecha_vencimiento", contexto),
        "ultima_modificacion": _fecha_opcional(rdap, "ultima_modificacion", contexto),
        # dict.fromkeys quita repetidos conservando el orden
        "estados": list(dict.fromkeys(
            _generalizar_estado(str(e).strip().lower())
            for e in estados
            if str(e).strip()
        )),
    }


def _a_fila(hallazgo, indice):
    contexto = f"hallazgos[{indice}]"
    if not isinstance(hallazgo, dict):
        raise WhoisParseError(f"{contexto}: debe ser un objeto")

    categoria = _texto_obligatorio(hallazgo, "categoria", contexto)
    if categoria not in CATEGORIAS_VALIDAS:
        raise WhoisParseError(f"{contexto}: categoria desconocida {categoria!r}")

    evidencia = hallazgo.get("evidencia", {})
    if not isinstance(evidencia, dict):
        raise WhoisParseError(f"{contexto}: 'evidencia' debe ser un objeto")

    titulo = _texto_obligatorio(hallazgo, "titulo", contexto)
    return {
        "categoria": categoria,
        "detalle": _texto_obligatorio(hallazgo, "detalle", contexto),
        "evidencia": evidencia,
        "recomendacion": _recomendacion(titulo),
    }


def parsear(reporte):
    """Reporte del scanner (dict) -> resumen con una fila por hallazgo.

    No incluye `escaneo_id`: lo asigna quien guarde las filas en la BD.
    Lanza WhoisParseError si el reporte está mal formado.
    """
    if not isinstance(reporte, dict):
        raise WhoisParseError("el reporte debe ser un objeto")

    dominio = _texto_obligatorio(reporte, "dominio", "reporte").lower().rstrip(".")
    fecha = _fecha_obligatoria(reporte)

    registros = reporte.get("registros")
    rdap = registros.get("rdap") if isinstance(registros, dict) else None
    if not isinstance(rdap, dict):
        raise WhoisParseError("reporte: falta 'registros.rdap'")

    lista = reporte.get("hallazgos", [])
    if not isinstance(lista, list):
        raise WhoisParseError("reporte: 'hallazgos' debe ser una lista")

    hallazgos = [_a_fila(h, i) for i, h in enumerate(lista)]
    return {
        "dominio": dominio,
        "fecha_escaneo": fecha,
        "registro": _parsear_registro(rdap),
        "total_hallazgos": len(hallazgos),
        "hallazgos": hallazgos,
    }


def _obtener_reporte(args):
    if args.entrada:
        with open(args.entrada, "r", encoding="utf-8") as archivo:
            return json.load(archivo)
    # Import perezoso: parsear() no necesita `requests`, solo correr el scanner.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "WHOIS"))
    from whois_rdap_scanner import (  # pyright: ignore[reportMissingImports]
        DomainNotFound,
        build_scanner,
        validate_domain,
    )

    dominio = validate_domain(args.dominio)
    try:
        reporte = build_scanner().run(dominio)
    except DomainNotFound as error:
        raise WhoisParseError(f"El dominio {dominio} no está registrado.") from error
    # Ida y vuelta por JSON para quedarse solo con tipos simples (sin Enums)
    return json.loads(json.dumps(asdict(reporte)))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Resume los hallazgos WHOIS listos para la BD.")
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