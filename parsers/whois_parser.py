"""
whois_parser.py

Interpreta el reporte JSON que genera WHOIS/whois_rdap_scanner.py y lo
convierte en objetos tipados, validados y normalizados, listos para entregarse
a la función común que los guarda en la base de datos.

Uso:
    from parsers.whois_parser import parse_whois

    parsed = parse_whois(module_report)  # module_report: dict del módulo
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# ---------------------------------------------------------------------------
# CONFIGURACIÓN
# ---------------------------------------------------------------------------

# Nombre del módulo; coincide con "modulo_origen" de cada hallazgo
MODULE_NAME = "whois_rdap"

# Categorías permitidas (las 4 del score)
VALID_CATEGORIES = frozenset({"infraestructura", "identidad", "configuracion", "fugas"})

# Etiqueta única que reemplaza a cualquier estado que contenga "prohibited"
PROHIBITED_LABEL = "prohibido"


# ---------------------------------------------------------------------------
# MODELOS DE SALIDA
# ---------------------------------------------------------------------------

class WhoisParseError(ValueError):
    """Se lanza cuando la salida del módulo no tiene la forma esperada."""


@dataclass(frozen=True)
class ParsedFinding:
    modulo_origen: str
    categoria: str
    titulo: str
    detalle: str
    evidencia: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ParsedRdapRecord:
    registrador: str
    fecha_vencimiento: datetime | None
    ultima_modificacion: datetime | None
    estados: tuple[str, ...]


@dataclass(frozen=True)
class ParsedWhois:
    modulo: str
    dominio: str
    fecha_escaneo: datetime
    estado_fuente: str                      # "ok", "unavailable", "no_server"...
    registro: ParsedRdapRecord | None       # None cuando la fuente no estuvo "ok"
    hallazgos: tuple[ParsedFinding, ...]


# ---------------------------------------------------------------------------
# FUNCIONES AUXILIARES
# ---------------------------------------------------------------------------

def _require(data: dict, key: str, expected_type: type, context: str) -> Any:
    # Devuelve el valor de "key" o falla si falta o tiene otro tipo
    value = data.get(key)
    if not isinstance(value, expected_type):
        raise WhoisParseError(
            f"{context}: '{key}' debe ser {expected_type.__name__}, "
            f"se recibió {type(value).__name__}"
        )
    return value


def _parse_datetime(value: Any, context: str, required: bool = False) -> datetime | None:
    if value is None:
        if required:
            raise WhoisParseError(f"{context}: falta la fecha obligatoria")
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as error:
        raise WhoisParseError(f"{context}: fecha ISO inválida {value!r}") from error
    # Las fechas sin zona horaria se asumen UTC, igual que en el scanner
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _unique_ordered(values: list[str]) -> tuple[str, ...]:
    # Quita vacíos y duplicados conservando el orden original
    return tuple(dict.fromkeys(value for value in values if value))


def _generalize_status(status: str) -> str:
    # Cualquier estado de bloqueo ("...prohibited") se guarda como "prohibido"
    return PROHIBITED_LABEL if "prohibited" in status else status


def _normalize_hostname(value: Any) -> str:
    return str(value).strip().lower().rstrip(".")


def _string_list(data: dict, key: str, context: str) -> list[str]:
    values = data.get(key, [])
    if not isinstance(values, list):
        raise WhoisParseError(f"{context}: '{key}' debe ser una lista")
    return [str(value) for value in values]


# ---------------------------------------------------------------------------
# INTERPRETACIÓN POR SECCIÓN
# ---------------------------------------------------------------------------

def _parse_rdap_record(rdap: dict) -> ParsedRdapRecord:
    context = "registros.rdap"
    return ParsedRdapRecord(
        registrador=str(rdap.get("registrador") or "").strip(),
        fecha_vencimiento=_parse_datetime(
            rdap.get("fecha_vencimiento"), f"{context}.fecha_vencimiento"
        ),
        ultima_modificacion=_parse_datetime(
            rdap.get("ultima_modificacion"), f"{context}.ultima_modificacion"
        ),
        estados=_unique_ordered(
            [
                _generalize_status(s.strip().lower())
                for s in _string_list(rdap, "estados", context)
            ]
        ),
    )


def _parse_finding(raw: Any, index: int) -> ParsedFinding:
    context = f"hallazgos[{index}]"
    if not isinstance(raw, dict):
        raise WhoisParseError(f"{context}: debe ser un objeto")

    categoria = _require(raw, "categoria", str, context)
    if categoria not in VALID_CATEGORIES:
        raise WhoisParseError(f"{context}: categoria desconocida {categoria!r}")

    evidencia = raw.get("evidencia", {})
    if not isinstance(evidencia, dict):
        raise WhoisParseError(f"{context}: 'evidencia' debe ser un objeto")

    return ParsedFinding(
        modulo_origen=_require(raw, "modulo_origen", str, context),
        categoria=categoria,
        titulo=_require(raw, "titulo", str, context).strip(),
        detalle=_require(raw, "detalle", str, context).strip(),
        evidencia=evidencia,
    )


# ---------------------------------------------------------------------------
# PUNTO DE ENTRADA
# ---------------------------------------------------------------------------

def parse_whois(report: dict[str, Any]) -> ParsedWhois:
    """Valida y normaliza el reporte del módulo WHOIS/RDAP.

    Lanza WhoisParseError si el reporte está mal formado.
    """
    if not isinstance(report, dict):
        raise WhoisParseError("el reporte debe ser un objeto")

    registros = _require(report, "registros", dict, "reporte")
    rdap = _require(registros, "rdap", dict, "registros")
    source_status = _require(rdap, "estado", str, "registros.rdap")

    findings = report.get("hallazgos", [])
    if not isinstance(findings, list):
        raise WhoisParseError("reporte: 'hallazgos' debe ser una lista")

    return ParsedWhois(
        modulo=MODULE_NAME,
        dominio=_normalize_hostname(_require(report, "dominio", str, "reporte")),
        fecha_escaneo=_parse_datetime(
            report.get("fecha_escaneo"), "reporte.fecha_escaneo", required=True
        ),
        estado_fuente=source_status,
        registro=_parse_rdap_record(rdap) if source_status == "ok" else None,
        hallazgos=tuple(_parse_finding(item, i) for i, item in enumerate(findings)),
    )