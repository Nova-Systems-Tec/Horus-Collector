"""
dns_scanner.py

Script que recibe un dominio, consulta su información pública de DNS con
dnspython y entrega un reporte en formato JSON (registros + hallazgos).

Uso:
    python dns_scanner.py ------.com
    python dns_scanner.py ------.com --salida resultado.json
"""

import argparse
import json
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum

import dns.exception
import dns.resolver

# ---------------------------------------------------------------------------
# CONFIGURACIÓN
# Valores que controlan cómo se hacen las consultas. Si algo se quiere
# ajustar (servidores DNS, tiempos, tipos de registro), se cambia aquí.
# ---------------------------------------------------------------------------

# Servidores DNS públicos a los que se les hacen las preguntas
NAMESERVERS = ["1.1.1.1", "8.8.8.8"]

# Segundos máximos de espera por servidor
TIMEOUT = 3.0

# Cuántas veces se reintenta si el servidor no responde
RETRIES = 2

# Segundos base de espera entre reintentos (se duplica en cada intento)
BACKOFF = 0.5

# Tipos de registro que se guardan tal cual en el reporte
RECORD_TYPES = ["A", "AAAA", "NS", "MX", "TXT", "SOA", "CAA"]

# Nombre del módulo; se guarda en cada hallazgo para saber quién lo generó
MODULE_NAME = "dns"


# ---------------------------------------------------------------------------
# VALORES FIJOS Y MODELOS DE DATOS
# Son las "etiquetas" y las "fichas" que usa el resto del script.
# ---------------------------------------------------------------------------

class Category(str, Enum):
    # Las 4 categorías del score (las mismas del mockup)
    INFRASTRUCTURE = "infraestructura"
    IDENTITY = "identidad"
    CONFIGURATION = "configuracion"
    LEAKS = "fugas"


class Severity(str, Enum):
    LOW = "bajo"
    MEDIUM = "medio"
    HIGH = "alto"


class QueryStatus(str, Enum):
    # Resultado de una consulta DNS. Distinguir estos cuatro casos evita
    # falsos hallazgos (por ejemplo, "SPF ausente" cuando en realidad el
    # servidor DNS simplemente falló).
    OK = "ok"                    # el registro existe y se obtuvo
    NO_RECORD = "no_record"      # el nombre existe pero no tiene ese registro
    NXDOMAIN = "nxdomain"        # el nombre no existe
    UNAVAILABLE = "unavailable"  # el DNS falló o tardó demasiado


@dataclass(frozen=True)
class QueryResult:
    # Respuesta de una consulta: un estado y la lista de valores (en texto)
    status: QueryStatus
    records: tuple = ()


@dataclass
class Finding:
    # Un problema o riesgo detectado. Los campos se parecen a los de la tabla
    # "hallazgos" para que guardarlos después sea directo.
    modulo_origen: str
    categoria: Category
    severidad: Severity
    titulo: str
    detalle: str
    evidencia: dict = field(default_factory=dict)


@dataclass
class ScanReport:
    # Resultado completo del escaneo de un dominio
    dominio: str
    fecha_escaneo: str
    registros: dict = field(default_factory=dict)
    hallazgos: list = field(default_factory=list)
    checks_no_disponibles: list = field(default_factory=list)


class SourceUnavailable(Exception):
    # Se lanza cuando una revisión no se pudo hacer porque el DNS falló
    def __init__(self, check_name):
        super().__init__(check_name)
        self.check_name = check_name


class DomainNotFound(Exception):
    # Se lanza cuando el dominio no existe en DNS
    pass


# ---------------------------------------------------------------------------
# VALIDACIÓN DEL DOMINIO
# Protege contra entradas raras o maliciosas antes de hacer cualquier consulta
# (riesgo A05 Injection de tu slide de OWASP).
# ---------------------------------------------------------------------------

# Reglas: etiquetas de 1 a 63 caracteres (letras, números y guion), sin
# empezar ni terminar en guion, separadas por puntos, máximo 253 en total
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)


def validate_domain(raw_domain):
    # Quita espacios, pasa a minúsculas y elimina el punto final si lo hay
    normalized = raw_domain.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.match(normalized):
        raise ValueError(f"Dominio inválido: {raw_domain!r}")
    return normalized


# ---------------------------------------------------------------------------
# CLIENTE DNS
# Es el único lugar que habla con dnspython. Si algún día se cambia la
# librería o la forma de consultar, solo se toca esta clase.
# ---------------------------------------------------------------------------

class DnsClient:
    def __init__(
        self,
        nameservers=NAMESERVERS,
        timeout=TIMEOUT,
        retries=RETRIES,
        backoff=BACKOFF,
    ):
        # configure=False: ignora el DNS del sistema para que los resultados
        # sean iguales en cualquier computadora
        self._resolver = dns.resolver.Resolver(configure=False)
        self._resolver.nameservers = list(nameservers)
        # Espera máxima por servidor y espera máxima total por consulta
        self._resolver.timeout = timeout
        self._resolver.lifetime = timeout * 2
        self._retries = retries
        self._backoff = backoff

    def query(self, name, record_type):
        # Intenta la consulta varias veces; solo reintenta cuando el DNS falla
        for attempt in range(self._retries + 1):
            try:
                answer = self._resolver.resolve(name, record_type)
                return QueryResult(
                    QueryStatus.OK, tuple(r.to_text() for r in answer)
                )
            except dns.resolver.NXDOMAIN:
                # El nombre no existe: no tiene sentido reintentar
                return QueryResult(QueryStatus.NXDOMAIN)
            except dns.resolver.NoAnswer:
                # El nombre existe pero sin ese tipo de registro
                return QueryResult(QueryStatus.NO_RECORD)
            except (dns.resolver.NoNameservers, dns.exception.Timeout):
                # Falla temporal: espera (0.5s, 1s, 2s...) y vuelve a intentar
                if attempt < self._retries:
                    time.sleep(self._backoff * 2 ** attempt)
            except dns.exception.DNSException:
                # Cualquier otro error de dnspython se trata como falla
                break
        return QueryResult(QueryStatus.UNAVAILABLE)


# ---------------------------------------------------------------------------
# RECOLECTOR DE REGISTROS
# Pide cada tipo de registro del dominio y lo guarda tal cual (sin juzgarlo).
# ---------------------------------------------------------------------------

class RecordsCollector:
    def __init__(self, client, record_types=RECORD_TYPES):
        self._client = client
        self._record_types = record_types

    def collect(self, domain):
        records = {}
        for record_type in self._record_types:
            result = self._client.query(domain, record_type)
            records[record_type] = {
                "estado": result.status.value,
                "valores": list(result.records),
            }
        return records


# ---------------------------------------------------------------------------
# REVISIONES (CHECKS)
# Cada revisión es una clase independiente que mira un aspecto del dominio y
# devuelve una lista de hallazgos. Para agregar una revisión nueva basta con
# crear otra clase y registrarla en build_scanner().
# ---------------------------------------------------------------------------

class DnsCheck:
    # Clase base: define cómo es una revisión y da una ayuda común
    name = ""

    def __init__(self, client):
        self._client = client

    def run(self, domain):
        raise NotImplementedError

    def _query_or_fail(self, name, record_type):
        # Consulta y, si el DNS falló, corta la revisión avisando que no se
        # pudo hacer (así no se inventan hallazgos falsos)
        result = self._client.query(name, record_type)
        if result.status is QueryStatus.UNAVAILABLE:
            raise SourceUnavailable(self.name)
        return result


def clean_txt(raw_text):
    # Un TXT llega como '"parte1" "parte2"'. Se unen las partes y se quitan
    # las comillas externas para obtener el texto real.
    return raw_text.replace('" "', "").strip('"')


class SpfCheck(DnsCheck):
    # SPF: lista de servidores autorizados a enviar correo por el dominio
    name = "spf"

    def run(self, domain):
        result = self._query_or_fail(domain, "TXT")
        texts = [clean_txt(r) for r in result.records]
        spf_records = [t for t in texts if t.lower().startswith("v=spf1")]

        # Caso 1: no hay SPF
        if not spf_records:
            return [Finding(
                MODULE_NAME, Category.IDENTITY, Severity.MEDIUM,
                "Registro SPF ausente",
                "El dominio no publica SPF, por lo que es más fácil "
                "suplantar su correo.",
            )]

        # Caso 2: hay más de un SPF (es un error de configuración)
        if len(spf_records) > 1:
            return [Finding(
                MODULE_NAME, Category.IDENTITY, Severity.MEDIUM,
                "Múltiples registros SPF",
                "Solo debe existir un SPF; con varios, el correo puede "
                "fallar la validación.",
                {"registros": spf_records},
            )]

        # Caso 3: se revisa cómo termina el SPF ("all" decide qué pasa con
        # los remitentes que no están en la lista)
        tokens = spf_records[0].lower().split()
        if "+all" in tokens or "all" in tokens:
            return [Finding(
                MODULE_NAME, Category.IDENTITY, Severity.HIGH,
                "SPF permisivo (+all)",
                "Cualquier servidor puede enviar correo a nombre del dominio.",
                {"registro": spf_records[0]},
            )]
        if "?all" in tokens:
            return [Finding(
                MODULE_NAME, Category.IDENTITY, Severity.LOW,
                "SPF en modo neutral (?all)",
                "El SPF no indica qué hacer con remitentes no autorizados.",
                {"registro": spf_records[0]},
            )]
        return []


class DmarcCheck(DnsCheck):
    # DMARC: política que dice qué hacer con los correos que fallan SPF/DKIM
    name = "dmarc"

    def run(self, domain):
        # DMARC siempre vive en el subdominio "_dmarc"
        result = self._query_or_fail(f"_dmarc.{domain}", "TXT")
        texts = [clean_txt(r) for r in result.records]
        dmarc_records = [t for t in texts if t.lower().startswith("v=dmarc1")]

        # Caso 1: no hay DMARC
        if not dmarc_records:
            return [Finding(
                MODULE_NAME, Category.IDENTITY, Severity.MEDIUM,
                "Registro DMARC ausente",
                "No hay una política contra el correo suplantado.",
            )]

        # Caso 2: se leen las etiquetas del tipo "p=reject; rua=..."
        tags = {}
        for part in dmarc_records[0].split(";"):
            if "=" in part:
                key, value = part.split("=", 1)
                tags[key.strip().lower()] = value.strip().lower()

        # "p=none" significa que solo se monitorea, no se bloquea nada
        if tags.get("p") == "none":
            return [Finding(
                MODULE_NAME, Category.IDENTITY, Severity.LOW,
                "DMARC en modo monitoreo (p=none)",
                "La política no bloquea ni envía a spam el correo falso.",
                {"registro": dmarc_records[0]},
            )]
        return []


class DnssecCheck(DnsCheck):
    # DNSSEC: firmas que evitan que falsifiquen las respuestas DNS.
    # Se detecta buscando el registro DS (la huella de la llave).
    name = "dnssec"

    def run(self, domain):
        result = self._query_or_fail(domain, "DS")
        if result.status is not QueryStatus.OK:
            return [Finding(
                MODULE_NAME, Category.CONFIGURATION, Severity.LOW,
                "DNSSEC no habilitado",
                "El dominio no tiene cadena de confianza DNSSEC.",
            )]
        return []


class CaaCheck(DnsCheck):
    # CAA: lista de entidades autorizadas a emitir certificados del dominio
    name = "caa"

    def run(self, domain):
        result = self._query_or_fail(domain, "CAA")
        if result.status is not QueryStatus.OK:
            return [Finding(
                MODULE_NAME, Category.CONFIGURATION, Severity.LOW,
                "Sin registros CAA",
                "Cualquier entidad certificadora podría emitir certificados "
                "para el dominio.",
            )]
        return []


# ---------------------------------------------------------------------------
# ORQUESTADOR
# Junta todo: recolecta los registros, corre cada revisión y arma el reporte.
# ---------------------------------------------------------------------------

class DnsScanner:
    def __init__(self, collector, checks):
        self._collector = collector
        self._checks = checks

    def run(self, domain):
        report = ScanReport(
            dominio=domain,
            fecha_escaneo=datetime.now(timezone.utc).isoformat(),
        )

        # Paso 1: recolectar los registros del dominio
        report.registros = self._collector.collect(domain)

        # Paso 2: si el NS dice que el dominio no existe, no tiene sentido seguir
        if report.registros["NS"]["estado"] == QueryStatus.NXDOMAIN.value:
            raise DomainNotFound(domain)

        # Paso 3: anotar los tipos de registro que no se pudieron consultar
        for record_type, data in report.registros.items():
            if data["estado"] == QueryStatus.UNAVAILABLE.value:
                report.checks_no_disponibles.append(f"registro_{record_type}")

        # Paso 4: correr cada revisión; si una falla, las demás continúan
        for check in self._checks:
            try:
                report.hallazgos.extend(check.run(domain))
            except SourceUnavailable:
                report.checks_no_disponibles.append(check.name)

        return report


def build_scanner():
    # Aquí se arma el escáner con las revisiones activas
    client = DnsClient()
    checks = [
        SpfCheck(client),
        DmarcCheck(client),
        DnssecCheck(client),
        CaaCheck(client),
    ]
    return DnsScanner(RecordsCollector(client), checks)


# ---------------------------------------------------------------------------
# LÍNEA DE COMANDOS
# Lo que se ejecuta al correr "python dns_scanner.py dominio.com"
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(
        description="Recolecta información DNS de un dominio."
    )
    parser.add_argument("dominio", help="Dominio a analizar, ej. github.com")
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
        print(f"El dominio {domain} no existe en DNS.", file=sys.stderr)
        return 2

    # Convertir el reporte a JSON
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