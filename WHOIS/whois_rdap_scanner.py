"""
whois_rdap_scanner.py

Script que recibe un dominio, consulta su información de registro con RDAP
y entrega un reporte JSON con los datos del registro y los hallazgos detectados.

Uso:
    python whois_rdap_scanner.py xxxxxx.com
    python whois_rdap_scanner.py xxxxxx.com --salida xxxxxxx.json
"""

import argparse
import json
import re
import socket
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum

import requests

# ---------------------------------------------------------------------------
# CONFIGURACIÓN
# Valores que controlan cómo se hacen las consultas y qué se considera riesgo.
# ---------------------------------------------------------------------------

# Lista oficial de IANA que indica qué servidor RDAP atiende cada extensión
# (.com, .net, .mx, etc.)
BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"

# TLDs without RDAP: queried through classic WHOIS (TCP port 43)
WHOIS_PORT = 43
WHOIS_ONLY_SERVERS = {
    "mx": "whois.mx",
}

# Segundos máximos de espera por petición web
HTTP_TIMEOUT = 15

# Cuántas veces se reintenta si el servidor falla, y espera base (se duplica)
RETRIES = 2
BACKOFF = 1.0

# Identifica al programa ante los servidores que consulta
USER_AGENT = "HorusOSINT/1.0 (+https://github.com/Nova-Systems-Tec)"

# Días de anticipación para avisar que el dominio está por vencer
DIAS_ALERTA = 30
DIAS_AVISO = 90

# Nombre del módulo; se guarda en cada hallazgo
MODULE_NAME = "whois_rdap"

# Contactos que no deberían ser públicos (el registrador y abuso sí lo son)
ROLES_CONTACTO = ("registrant", "administrative", "technical")

# Estados del dominio que se buscan
ESTADOS_BLOQUEO = ("clienttransferprohibited", "servertransferprohibited")
ESTADOS_CRITICOS = ("redemptionperiod", "pendingdelete", "clienthold", "serverhold")

# Frases con las que RDAP indica que un dato fue ocultado a propósito
MARCAS_OCULTO = ("redacted", "please query", "not disclosed", "withheld", "privacy")


# ---------------------------------------------------------------------------
# VALORES FIJOS Y MODELOS DE DATOS
# ---------------------------------------------------------------------------

class Category(str, Enum):
    # Las 4 categorías del score
    INFRASTRUCTURE = "infraestructura"
    IDENTITY = "identidad"
    CONFIGURATION = "configuracion"
    LEAKS = "fugas"


class Severity(str, Enum):
    LOW = "bajo"
    MEDIUM = "medio"
    HIGH = "alto"
    INFO = "informativo"


class FetchStatus(str, Enum):
    # Resultado de consultar RDAP. Separar estos casos evita falsos hallazgos.
    OK = "ok"                    # se obtuvo la información
    NOT_FOUND = "not_found"      # el dominio no está registrado
    NO_SERVER = "no_server"      # esa extensión no tiene servidor RDAP
    UNAVAILABLE = "unavailable"  # la fuente falló o tardó demasiado


@dataclass(frozen=True)
class FetchResult:
    # Query answer: a status, the received data (if any) and where it came from
    status: FetchStatus
    data: dict = field(default_factory=dict)
    source: str = "rdap"


@dataclass
class RdapInfo:
    # Datos del registro ya ordenados y listos para revisar
    registrador: str = ""
    fecha_registro: datetime = None
    fecha_vencimiento: datetime = None
    ultima_modificacion: datetime = None
    estados: list = field(default_factory=list)
    nameservers: list = field(default_factory=list)
    dnssec_firmado: bool = None
    roles_con_contacto_visible: list = field(default_factory=list)

    def to_dict(self):
        # Convierte las fechas a texto para poder guardarlas en JSON
        def iso(value):
            return value.isoformat() if value else None
        return {
            "registrador": self.registrador,
            "fecha_registro": iso(self.fecha_registro),
            "fecha_vencimiento": iso(self.fecha_vencimiento),
            "ultima_modificacion": iso(self.ultima_modificacion),
            "estados": self.estados,
            "nameservers": self.nameservers,
            "dnssec_firmado": self.dnssec_firmado,
            "roles_con_contacto_visible": self.roles_con_contacto_visible,
        }


@dataclass
class Finding:
    # Un problema detectado; campos parecidos a la tabla "hallazgos"
    modulo_origen: str
    categoria: Category
    severidad: Severity
    titulo: str
    detalle: str
    evidencia: dict = field(default_factory=dict)


@dataclass
class ScanReport:
    # Resultado completo del escaneo; misma forma que el módulo DNS
    dominio: str
    fecha_escaneo: str
    registros: dict = field(default_factory=dict)
    hallazgos: list = field(default_factory=list)
    checks_no_disponibles: list = field(default_factory=list)


class DomainNotFound(Exception):
    # Se lanza cuando el dominio no está registrado
    pass


# ---------------------------------------------------------------------------
# VALIDACIÓN DEL DOMINIO
# ---------------------------------------------------------------------------

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)


def validate_domain(raw_domain):
    normalized = raw_domain.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.match(normalized):
        raise ValueError(f"Dominio inválido: {raw_domain!r}")
    return normalized


# ---------------------------------------------------------------------------
# CLIENTE RDAP
# ---------------------------------------------------------------------------

class RdapClient:
    def __init__(
        self,
        http_timeout=HTTP_TIMEOUT,
        retries=RETRIES,
        backoff=BACKOFF,
        session=None,
    ):
        self._session = session or requests.Session()
        self._session.headers.update(
            {"User-Agent": USER_AGENT, "Accept": "application/rdap+json"}
        )
        self._http_timeout = http_timeout
        self._retries = retries
        self._backoff = backoff
        # La lista de IANA se descarga una sola vez por ejecución
        self._bootstrap = None

    def _get_json(self, url):
        # Pide una URL con reintentos; solo reintenta si el servidor falla
        for attempt in range(self._retries + 1):
            try:
                response = self._session.get(url, timeout=self._http_timeout)
            except requests.RequestException:
                response = None

            if response is not None:
                if response.status_code == 200:
                    try:
                        return FetchResult(FetchStatus.OK, response.json())
                    except ValueError:
                        return FetchResult(FetchStatus.UNAVAILABLE)
                if response.status_code == 404:
                    return FetchResult(FetchStatus.NOT_FOUND)
                # Errores del cliente (400, 403...) no mejoran al reintentar
                if response.status_code < 500 and response.status_code != 429:
                    return FetchResult(FetchStatus.UNAVAILABLE)

            # Falla temporal: espera (1s, 2s, 4s...) y vuelve a intentar
            if attempt < self._retries:
                time.sleep(self._backoff * 2 ** attempt)
        return FetchResult(FetchStatus.UNAVAILABLE)

    def _find_server(self, tld):
        # Looks up the RDAP server of the extension in the IANA list
        if self._bootstrap is None:
            result = self._get_json(BOOTSTRAP_URL)
            if result.status is not FetchStatus.OK:
                return FetchStatus.UNAVAILABLE, None
            self._bootstrap = result.data

        for service in self._bootstrap.get("services", []):
            if tld in service[0]:
                urls = [u for u in service[1] if u.startswith("https://")]
                if urls:
                    return FetchStatus.OK, urls[0].rstrip("/") + "/"
        return FetchStatus.NO_SERVER, None

    def lookup(self, domain):
        tld = domain.rsplit(".", 1)[-1]
        status, base_url = self._find_server(tld)
        if status is not FetchStatus.OK:
            return FetchResult(status)
        return self._get_json(f"{base_url}domain/{domain}")


class WhoisPortClient:
    # Classic WHOIS over TCP port 43, used for TLDs that have no RDAP server
    def __init__(
        self,
        servers=None,
        timeout=HTTP_TIMEOUT,
        retries=RETRIES,
        backoff=BACKOFF,
    ):
        self._servers = servers or WHOIS_ONLY_SERVERS
        self._timeout = timeout
        self._retries = retries
        self._backoff = backoff

    def _query(self, server, domain):
        # Returns the raw text answer, or None if the connection failed
        try:
            with socket.create_connection((server, WHOIS_PORT), timeout=self._timeout) as sock:
                sock.sendall(f"{domain}\r\n".encode("ascii"))
                chunks = []
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
        except OSError:
            return None
        return b"".join(chunks).decode("utf-8", errors="replace")

    @staticmethod
    def _classify(text):
        lowered = text.lower()
        if "domain name:" in lowered:
            return FetchResult(FetchStatus.OK, {"raw": text}, "whois")
        if "not_found" in lowered or "not found" in lowered or "no match" in lowered:
            return FetchResult(FetchStatus.NOT_FOUND)
        return FetchResult(FetchStatus.UNAVAILABLE)

    def lookup(self, domain):
        tld = domain.rsplit(".", 1)[-1]
        server = self._servers.get(tld)
        if server is None:
            return FetchResult(FetchStatus.NO_SERVER)

        for attempt in range(self._retries + 1):
            text = self._query(server, domain)
            if text is not None:
                return self._classify(text)
            if attempt < self._retries:
                time.sleep(self._backoff * 2 ** attempt)
        return FetchResult(FetchStatus.UNAVAILABLE)


class RegistryLookup:
    # Chooses WHOIS for TLDs without RDAP and RDAP for everything else
    def __init__(self, rdap_client, whois_client):
        self._rdap = rdap_client
        self._whois = whois_client

    def lookup(self, domain):
        tld = domain.rsplit(".", 1)[-1]
        if tld in WHOIS_ONLY_SERVERS:
            return self._whois.lookup(domain)
        return self._rdap.lookup(domain)

# ---------------------------------------------------------------------------
# INTERPRETACIÓN DE LA RESPUESTA
# Funciones que sacan los datos útiles del JSON de RDAP.
# ---------------------------------------------------------------------------

def parse_date(text):
    # Convierte "2026-12-01T00:00:00Z" en una fecha
    if not text:
        return None
    try:
        value = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


def event_date(data, action):
    # Busca un evento como "registration" o "expiration" y devuelve su fecha
    for event in data.get("events", []):
        if event.get("eventAction") == action:
            return parse_date(event.get("eventDate"))
    return None


def vcard_values(entity, field_name):
    # Lee los datos de contacto (vCard) de una entidad: "fn", "email", "tel"
    card = entity.get("vcardArray") or []
    items = card[1] if len(card) > 1 and isinstance(card[1], list) else []
    return [
        str(item[3])
        for item in items
        if isinstance(item, list) and len(item) >= 4 and item[0] == field_name
    ]


def is_hidden(value):
    return any(mark in value.lower() for mark in MARCAS_OCULTO)


def has_visible_contact(entity):
    # True si la entidad muestra un correo o teléfono real (no ocultado)
    emails = [e for e in vcard_values(entity, "email") if "@" in e and not is_hidden(e)]
    phones = [
        p for p in vcard_values(entity, "tel")
        if re.search(r"\d{6,}", p) and not is_hidden(p)
    ]
    return bool(emails or phones)


def normalize_status(value):
    # "client transfer prohibited" y "clientTransferProhibited" quedan iguales
    return re.sub(r"[\s_-]", "", str(value).lower())


def parse_rdap(data):
    info = RdapInfo()
    info.fecha_registro = event_date(data, "registration")
    info.fecha_vencimiento = event_date(data, "expiration")
    info.ultima_modificacion = event_date(data, "last changed")
    info.estados = [normalize_status(s) for s in data.get("status", [])]
    info.nameservers = [
        str(ns.get("ldhName", "")).lower() for ns in data.get("nameservers", [])
    ]
    secure_dns = data.get("secureDNS")
    if isinstance(secure_dns, dict) and "delegationSigned" in secure_dns:
        info.dnssec_firmado = bool(secure_dns["delegationSigned"])

    for entity in data.get("entities", []):
        roles = entity.get("roles", [])
        if "registrar" in roles and not info.registrador:
            names = vcard_values(entity, "fn")
            info.registrador = names[0] if names else ""
        for role in ROLES_CONTACTO:
            if role in roles and has_visible_contact(entity):
                info.roles_con_contacto_visible.append(role)
    return info

def parse_whois(data):
    # Reads the plain-text WHOIS answer of NIC Mexico into the same RdapInfo
    info = RdapInfo()
    section = ""

    for line in data.get("raw", "").splitlines():
        if not line.strip() or line.startswith("%"):
            continue

        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()

        if not line[0].isspace():
            section = key
            if key == "created on":
                info.fecha_registro = parse_date(value)
            elif key == "expiration date":
                info.fecha_vencimiento = parse_date(value)
            elif key == "last updated on":
                info.ultima_modificacion = parse_date(value)
            elif key == "registrar":
                info.registrador = value
            elif key == "dnssec ds records":
                info.dnssec_firmado = False
            continue

        if section == "name servers" and key == "dns" and value:
            info.nameservers.append(value.split()[0].lower())
        elif section == "dnssec ds records":
            info.dnssec_firmado = True

    return info


PARSERS = {"rdap": parse_rdap, "whois": parse_whois}

# ---------------------------------------------------------------------------
# REVISIONES (CHECKS)
# Cada revisión mira un aspecto del registro y devuelve cero o más hallazgos.
# Para agregar una nueva, se crea otra clase y se registra en build_scanner().
# ---------------------------------------------------------------------------

def has_any_status(info, codes):
    return any(code in status for status in info.estados for code in codes)


class ExpirationCheck:
    # Un dominio vencido o por vencer puede ser registrado por otra persona
    name = "vencimiento"

    def run(self, info, now):
        if info.fecha_vencimiento is None:
            return []
        days = (info.fecha_vencimiento - now).days
        evidence = {
            "fecha_vencimiento": info.fecha_vencimiento.isoformat(),
            "dias_restantes": days,
        }
        if days < 0:
            return [Finding(
                MODULE_NAME, Category.CONFIGURATION, Severity.HIGH,
                "Dominio vencido",
                "El registro del dominio ya venció y podría ser tomado por otra persona.",
                evidence,
            )]
        if days <= DIAS_ALERTA:
            return [Finding(
                MODULE_NAME, Category.CONFIGURATION, Severity.MEDIUM,
                f"Dominio vence en {days} días",
                "El vencimiento es inminente; si el titular no renueva a tiempo, "
                "el dominio podría caer en manos de un tercero.",
                evidence,
            )]
        if days <= DIAS_AVISO:
            return [Finding(
                MODULE_NAME, Category.CONFIGURATION, Severity.LOW,
                f"Dominio vence en {days} días",
                "El vencimiento está próximo; conviene confirmar con el titular "
                "que la renovación esté programada.",
                evidence,
            )]
        return []


class TransferLockCheck:
    # El bloqueo de transferencia evita que roben el dominio cambiándolo de registrador
    name = "bloqueo_transferencia"

    def run(self, info, now):
        if not info.estados or has_any_status(info, ESTADOS_BLOQUEO):
            return []
        return [Finding(
            MODULE_NAME, Category.CONFIGURATION, Severity.MEDIUM,
            "Sin bloqueo de transferencia",
            "El dominio no tiene activado el bloqueo contra transferencias no autorizadas.",
            {"estados": info.estados},
        )]


class CriticalStatusCheck:
    # Estados que indican que el dominio dejó de funcionar o está por borrarse
    name = "estado_critico"

    def run(self, info, now):
        found = [
            status for status in info.estados
            if any(code in status for code in ESTADOS_CRITICOS)
        ]
        if not found:
            return []
        return [Finding(
            MODULE_NAME, Category.CONFIGURATION, Severity.HIGH,
            "Dominio en estado crítico",
            "El registro está suspendido, en periodo de rescate o pendiente de borrado.",
            {"estados": found},
        )]


class ContactExposureCheck:
    # Contactos públicos facilitan phishing y suplantación contra el dominio.
    # Solo se guarda el rol expuesto, nunca el correo ni el teléfono.
    name = "contactos_expuestos"

    def run(self, info, now):
        if not info.roles_con_contacto_visible:
            return []
        return [Finding(
            MODULE_NAME, Category.LEAKS, Severity.LOW,
            "Datos de contacto visibles en RDAP",
            "El registro muestra correo o teléfono de contactos que normalmente se ocultan.",
            {"roles": info.roles_con_contacto_visible},
        )]

def build_no_findings():
    # Hallazgo informativo: deja constancia de que las revisiones no detectaron problemas
    return Finding(
        MODULE_NAME, Category.CONFIGURATION, Severity.INFO,
        "Sin hallazgos",
        "Las revisiones del registro no detectaron problemas.",
        {},
    )

# ---------------------------------------------------------------------------
# ORQUESTADOR
# Consulta RDAP, interpreta la respuesta, corre las revisiones y arma el reporte.
# ---------------------------------------------------------------------------

class WhoisScanner:
    def __init__(self, client, checks):
        self._client = client
        self._checks = checks

    def run(self, domain):
        now = datetime.now(timezone.utc)
        report = ScanReport(dominio=domain, fecha_escaneo=now.isoformat())

        # Paso 1: consultar RDAP
        result = self._client.lookup(domain)

        # Paso 2: si el dominio no está registrado, no hay nada que revisar
        if result.status is FetchStatus.NOT_FOUND:
            raise DomainNotFound(domain)
        report.registros["rdap"] = {
            "estado": result.status.value,
            "fuente": result.source,
        }

        # Paso 3: si no se pudo consultar, se anota como no disponible
        if result.status is not FetchStatus.OK:
            report.checks_no_disponibles.append("rdap")
            return report

        # Paso 4: ordenar los datos y correr cada revisión
        info = PARSERS[result.source](result.data)
        report.registros["rdap"].update(info.to_dict())
        for check in self._checks:
            report.hallazgos.extend(check.run(info, now))

        # Paso 5: si ninguna revisión encontró problemas, se deja constancia
        if not report.hallazgos:
            report.hallazgos.append(build_no_findings())
        return report


def build_scanner():
    # Aquí se decide qué revisiones están activas
    checks = [
        ExpirationCheck(),
        TransferLockCheck(),
        CriticalStatusCheck(),
        ContactExposureCheck(),
    ]
    return WhoisScanner(RegistryLookup(RdapClient(), WhoisPortClient()), checks)


# ---------------------------------------------------------------------------
# LÍNEA DE COMANDOS
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(
        description="Consulta WHOIS/RDAP de un dominio."
    )
    parser.add_argument("dominio", help="Dominio a analizar")
    parser.add_argument(
        "--salida", help="Archivo .json donde guardar el reporte (opcional)"
    )
    return parser.parse_args()


def main():
    # Fuerza UTF-8 para que los acentos no fallen en la consola de Windows
    sys.stdout.reconfigure(encoding="utf-8")
    args = parse_args()

    # Validar el dominio antes de hacer cualquier consulta
    try:
        domain = validate_domain(args.dominio)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1

    # Ejecutar el escaneo
    try:
        report = build_scanner().run(domain)
    except DomainNotFound:
        print(f"El dominio {domain} no está registrado.", file=sys.stderr)
        return 2

    output = json.dumps(asdict(report), ensure_ascii=False, indent=2)

    # Guardar en archivo si se pidió; si no, imprimir en pantalla
    if args.salida:
        with open(args.salida, "w", encoding="utf-8") as file:
            file.write(output)
        print(f"Reporte guardado en {args.salida}")
    else:
        print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())