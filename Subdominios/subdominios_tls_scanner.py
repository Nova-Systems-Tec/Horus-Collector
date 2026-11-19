"""
subdominios_tls_scanner.py

Script que recibe un dominio, descubre sus subdominios (crt.sh + amass/subfinder
en modo pasivo) y revisa los certificados TLS encontrados en Certificate
Transparency. Entrega un reporte en formato JSON (subdominios + hallazgos).

Uso:
    python subdominios_tls_scanner.py ------.com
    python subdominios_tls_scanner.py ------.com --salida resultado.json
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

import requests

# ---------------------------------------------------------------------------
# CONFIGURACIÓN
# ---------------------------------------------------------------------------

CRTSH_URL = "https://crt.sh/?q=%25.{dominio}&output=json"
HTTP_TIMEOUT = 15.0
HTTP_RETRIES = 2
HTTP_BACKOFF = 1.0
USER_AGENT = "Horus-Collector/1.0 (+https://github.com/Nova-Systems-Tec)"

# Días antes de expirar un certificado para marcarlo como hallazgo
DIAS_AVISO_EXPIRACION = 30

# Tiempo máximo de cada herramienta externa. Subfinder tardó ~30-60 s con
# github.com y con 60 s se cortaba; crt.sh + 90 + 120 cabe en los 300 s que
# el orquestador le da al módulo.
SUBFINDER_TIMEOUT_S = 90
AMASS_TIMEOUT_S = 120

# Un dominio grande puede devolver decenas de miles de subdominios (github.com:
# ~50 000). Se revisan todos, pero el reporte guarda solo una parte para no
# inflar Redis ni la base de datos.
MAX_SUBDOMINIOS_REPORTE = 5000
MAX_SUBDOMINIOS_EVIDENCIA = 200

# Nombre del módulo; se guarda en cada hallazgo para saber quién lo generó
MODULE_NAME = "subdominios_tls"
# Mismo patrón estricto que usan el orquestador y dns_scanner.py: rechaza
# "-config", "../../etc/x", espacios y cualquier cosa que no sea un dominio.
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)

class Category(str, Enum):
    INFRASTRUCTURE = "infraestructura"
    IDENTITY = "identidad"
    CONFIGURATION = "configuracion"
    LEAKS = "fugas"


class Severity(str, Enum):
    LOW = "bajo"
    MEDIUM = "medio"
    HIGH = "alto"


class FuenteStatus(str, Enum):
    OK = "ok"
    UNAVAILABLE = "unavailable"
    NO_INSTALADO = "no_instalado"   # para amass/subfinder si no están en el PATH


@dataclass
class Certificado:
    id_crtsh: int
    common_name: str
    nombres_alternativos: list
    emisor: str
    no_antes: str
    no_despues: str
    serial: str


@dataclass
class Finding:
    modulo_origen: str
    categoria: Category
    severidad: Severity
    titulo: str
    detalle: str
    evidencia: dict = field(default_factory=dict)


@dataclass
class ScanReport:
    dominio: str
    fecha_escaneo: str
    subdominios: list = field(default_factory=list)
    subdominios_total: int = 0      # cuántos se encontraron (el listado puede estar recortado)
    certificados: list = field(default_factory=list)
    hallazgos: list = field(default_factory=list)
    checks_no_disponibles: list = field(default_factory=list)


class SourceUnavailable(Exception):
    def __init__(self, check_name):
        super().__init__(check_name)
        self.check_name = check_name


# ---------------------------------------------------------------------------
# CLIENTE CRT.SH (Certificate Transparency)
# ---------------------------------------------------------------------------

class CrtShClient:
    def __init__(self, timeout=HTTP_TIMEOUT, retries=HTTP_RETRIES, backoff=HTTP_BACKOFF):
        self._timeout = timeout
        self._retries = retries
        self._backoff = backoff
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": USER_AGENT})

    def consultar(self, dominio):
        # Devuelve la lista cruda de entradas JSON de crt.sh, o lanza
        # SourceUnavailable si no se pudo obtener tras los reintentos.
        url = CRTSH_URL.format(dominio=dominio)
        for intento in range(self._retries + 1):
            try:
                resp = self._session.get(url, timeout=self._timeout)
                if resp.status_code == 200:
                    # crt.sh a veces regresa vacío en vez de "[]" si no hay nada
                    texto = resp.text.strip()
                    return json.loads(texto) if texto else []
                # 503/429: crt.sh saturado, vale la pena reintentar
            except (requests.RequestException, json.JSONDecodeError):
                pass
            if intento < self._retries:
                time.sleep(self._backoff * 2 ** intento)
        raise SourceUnavailable("crtsh")


# ---------------------------------------------------------------------------
# PARSEO DE RESULTADOS DE CRT.SH
# ---------------------------------------------------------------------------

VENTANA_RELEVANCIA_DIAS = 730  # ~2 años; certificados más viejos que esto se ignoran (ruido histórico)


def parsear_entradas_crtsh(entradas_crudas, dominio_base):
    subdominios = set()
    mas_reciente_por_cn = {}

    for entrada in entradas_crudas:
        nombres = {
            n.strip().lower()
            for n in entrada.get("name_value", "").split("\n")
            if n.strip()
        }
        nombres_validos = {
            n for n in nombres
            if n == dominio_base or n.endswith("." + dominio_base)
        }
        if not nombres_validos:
            continue

        subdominios.update(nombres_validos)
        common_name = entrada.get("common_name", "") or "(sin common_name)"

        try:
            fecha_no_antes = datetime.fromisoformat(
                entrada.get("not_before", "").replace("Z", "+00:00")
            )
        except ValueError:
            fecha_no_antes = datetime.min.replace(tzinfo=timezone.utc)
        if fecha_no_antes.tzinfo is None:
            fecha_no_antes = fecha_no_antes.replace(tzinfo=timezone.utc)

        actual = mas_reciente_por_cn.get(common_name)
        if actual is None or fecha_no_antes > actual[0]:
            mas_reciente_por_cn[common_name] = (fecha_no_antes, entrada, nombres_validos)

    # Filtro de relevancia: si el certificado más reciente de ese common_name
    # sigue siendo viejo (nadie lo ha renovado en VENTANA_RELEVANCIA_DIAS),
    # se asume que el subdominio ya no está en uso y no se reporta como hallazgo.
    limite = datetime.now(timezone.utc) - __import__("datetime").timedelta(days=VENTANA_RELEVANCIA_DIAS)
    certificados = [
        Certificado(
            id_crtsh=entrada.get("id"),
            common_name=cn,
            nombres_alternativos=sorted(nombres_validos),
            emisor=entrada.get("issuer_name", "desconocido"),
            no_antes=entrada.get("not_before", ""),
            no_despues=entrada.get("not_after", ""),
            serial=entrada.get("serial_number", ""),
        )
        for cn, (fecha_no_antes, entrada, nombres_validos) in mas_reciente_por_cn.items()
        if fecha_no_antes >= limite
    ]

    return sorted(subdominios), certificados

# ---------------------------------------------------------------------------
# AMASS / SUBFINDER (enumeración pasiva externa)
# ---------------------------------------------------------------------------

def _herramienta_disponible(nombre):
    return shutil.which(nombre) is not None


def correr_subfinder(dominio, timeout=SUBFINDER_TIMEOUT_S):
    # subfinder -d dominio -silent  ->  un subdominio por línea en stdout
    if not _herramienta_disponible("subfinder"):
        return FuenteStatus.NO_INSTALADO, []
    try:
        resultado = subprocess.run(
            ["subfinder", "-d", dominio, "-silent"],
            capture_output=True, text=True, timeout=timeout,
        )
        encontrados = {
            linea.strip().lower()
            for linea in resultado.stdout.splitlines()
            if linea.strip()
        }
        return FuenteStatus.OK, sorted(encontrados)
    except (subprocess.SubprocessError, OSError):
        return FuenteStatus.UNAVAILABLE, []


# Amass 4.x imprime relaciones del grafo, una por línea, por ejemplo:
#   github.com (FQDN) --> ns_record --> dns1.p08.nsone.net (FQDN)
#   140.82.112.0/22 (Netblock) --> contains --> 140.82.112.21 (IPAddress)
# (la opción -json de la versión 3 ya no existe). Solo interesan los (FQDN).
FQDN_AMASS = re.compile(r"([A-Za-z0-9*._-]+) \(FQDN\)")


def pertenece_al_dominio(nombre, dominio):
    return nombre == dominio or nombre.endswith("." + dominio)


def nombres_de_amass(texto, dominio):
    """Subdominios de `dominio` que aparecen en la salida de texto de amass."""
    encontrados = set()
    for linea in texto.splitlines():
        for nombre in FQDN_AMASS.findall(linea):
            nombre = nombre.lower().rstrip(".")
            # amass también lista nombres de otros dominios (ej. los NS de AWS)
            if pertenece_al_dominio(nombre, dominio):
                encontrados.add(nombre)
    return sorted(encontrados)


def correr_amass(dominio, timeout=AMASS_TIMEOUT_S):
    # amass enum -passive -d dominio -o archivo.txt
    if not _herramienta_disponible("amass"):
        return FuenteStatus.NO_INSTALADO, []
    try:
        with tempfile.TemporaryDirectory() as carpeta:
            salida = Path(carpeta) / "amass.txt"
            subprocess.run(
                ["amass", "enum", "-passive", "-d", dominio, "-o", str(salida)],
                capture_output=True, text=True, timeout=timeout,
            )
            texto = salida.read_text(encoding="utf-8", errors="replace")
        return FuenteStatus.OK, nombres_de_amass(texto, dominio)
    except (subprocess.SubprocessError, OSError):
        return FuenteStatus.UNAVAILABLE, []


# ---------------------------------------------------------------------------
# CHECKS (revisiones sobre los datos ya recolectados)
# ---------------------------------------------------------------------------

def _dias_hasta(fecha_iso):
    # crt.sh entrega fechas tipo "2026-01-15T00:00:00"
    fecha = datetime.fromisoformat(fecha_iso.replace("Z", "+00:00"))
    if fecha.tzinfo is None:
        fecha = fecha.replace(tzinfo=timezone.utc)
    return (fecha - datetime.now(timezone.utc)).days


def check_certificados_expirados(certificados):
    # Un certificado expirado en CT logs es historial: no confirma que el sitio
    # lo siga usando. Por eso se agrupan en UN solo hallazgo de severidad media.
    expirados = []
    for cert in certificados:
        if not cert.no_despues:
            continue
        try:
            dias = _dias_hasta(cert.no_despues)
        except ValueError:
            continue
        if dias < 0:
            expirados.append({
                "common_name": cert.common_name,
                "dias_expirado": -dias,
                "no_despues": cert.no_despues,
                "id_crtsh": cert.id_crtsh,
            })
    if not expirados:
        return []

    expirados.sort(key=lambda c: c["dias_expirado"])   # los más recientes primero
    recientes = sum(c["dias_expirado"] <= 90 for c in expirados)
    return [Finding(
        MODULE_NAME, Category.CONFIGURATION, Severity.MEDIUM,
        "Certificados TLS expirados",
        f"{len(expirados)} certificado(s) expirado(s) según CT logs, "
        f"{recientes} en los últimos 90 días. Un certificado expirado en el "
        "registro no confirma que el sitio lo siga usando: conviene revisar "
        "primero los más recientes.",
        {"total": len(expirados), "ultimos_90_dias": recientes,
         "certificados": expirados},
    )]


def check_certificados_por_expirar(certificados, dias_aviso=DIAS_AVISO_EXPIRACION):
    hallazgos = []
    for cert in certificados:
        if not cert.no_despues:
            continue
        try:
            dias = _dias_hasta(cert.no_despues)
        except ValueError:
            continue
        if 0 <= dias <= dias_aviso:
            hallazgos.append(Finding(
                MODULE_NAME, Category.CONFIGURATION, Severity.MEDIUM,
                "Certificado TLS próximo a expirar",
                f"El certificado de {cert.common_name} expira en {dias} día(s).",
                {"common_name": cert.common_name, "no_despues": cert.no_despues,
                 "emisor": cert.emisor, "id_crtsh": cert.id_crtsh},
            ))
    return hallazgos


# Palabras que suelen indicar superficie expuesta sin querer.
# Las cortas (dev, test, vpn, git) deben ser una palabra completa del nombre
# para no marcar "digital" ni "latest"; las largas también cuentan si el nombre
# las contiene al inicio o al final de una palabra (ej. "examadmin").
PALABRAS_CORTAS = ("dev", "test", "vpn", "git")
PALABRAS_LARGAS = (
    "admin", "staging", "jenkins", "grafana", "kibana", "backup", "intranet",
)
COMPUESTOS = ("api-internal",)


def _nombre_sensible(etiquetas):
    """`etiquetas` es la parte del nombre a la izquierda del dominio (ej. 'dev-days')."""
    if any(compuesto in etiquetas for compuesto in COMPUESTOS):
        return True
    for palabra in re.split(r"[.\-_]", etiquetas):
        palabra = palabra.rstrip("0123456789")   # dev01, test2, staging2
        if palabra in PALABRAS_CORTAS:
            return True
        if any(palabra.startswith(p) or palabra.endswith(p) for p in PALABRAS_LARGAS):
            return True
    return False


def check_subdominios_sensibles(subdominios, dominio_base):
    hallazgos = []
    encontrados = set()
    for nombre in subdominios:
        # "*.x.dominio" y "x.dominio" son el mismo subdominio
        limpio = nombre.removeprefix("*.")
        # El dominio raíz no es un subdominio: su propio nombre no cuenta
        if limpio == dominio_base:
            continue
        if _nombre_sensible(limpio.removesuffix("." + dominio_base)):
            encontrados.add(limpio)
    encontrados = sorted(encontrados)
    if encontrados:
        hallazgos.append(Finding(
            MODULE_NAME, Category.INFRASTRUCTURE, Severity.MEDIUM,
            "Subdominios con nombre sensible expuestos",
            f"Se encontraron {len(encontrados)} subdominio(s) cuyo nombre sugiere "
            "un panel administrativo, entorno de pruebas o herramienta interna.",
            {
                "total": len(encontrados),
                "subdominios": encontrados[:MAX_SUBDOMINIOS_EVIDENCIA],
            },
        ))
    return hallazgos


# ---------------------------------------------------------------------------
# ORQUESTADOR DEL MÓDULO
# Junta crt.sh + amass/subfinder + checks y arma el reporte.
# ---------------------------------------------------------------------------

class SubdominiosTlsScanner:
    def __init__(self, crtsh_client):
        self._crtsh = crtsh_client

    def run(self, dominio):
        report = ScanReport(
            dominio=dominio,
            fecha_escaneo=datetime.now(timezone.utc).isoformat(),
        )

        # Paso 1: crt.sh (fuente principal, obligatoria)
        try:
            entradas_crudas = self._crtsh.consultar(dominio)
        except SourceUnavailable:
            report.checks_no_disponibles.append("crtsh")
            entradas_crudas = []

        subdominios_crtsh, certificados = parsear_entradas_crtsh(entradas_crudas, dominio)
        report.certificados = [asdict(c) for c in certificados]

        # Paso 2: amass y subfinder (fuentes complementarias, no bloquean)
        estado_subfinder, subdominios_subfinder = correr_subfinder(dominio)
        estado_amass, subdominios_amass = correr_amass(dominio)

        for nombre_fuente, estado in (("subfinder", estado_subfinder), ("amass", estado_amass)):
            if estado in (FuenteStatus.UNAVAILABLE, FuenteStatus.NO_INSTALADO):
                report.checks_no_disponibles.append(nombre_fuente)

        # Paso 3: unir y deduplicar subdominios de las 3 fuentes
        todos = set(subdominios_crtsh) | set(subdominios_subfinder) | set(subdominios_amass)
        # subfinder puede traer nombres fuera del dominio escaneado
        todos = {n for n in todos if pertenece_al_dominio(n.removeprefix("*."), dominio)}
        ordenados = sorted(todos)
        report.subdominios_total = len(ordenados)
        report.subdominios = ordenados[:MAX_SUBDOMINIOS_REPORTE]

        # Paso 4: correr los checks sobre los datos ya recolectados
        report.hallazgos.extend(check_certificados_expirados(certificados))
        report.hallazgos.extend(check_certificados_por_expirar(certificados))
        report.hallazgos.extend(check_subdominios_sensibles(ordenados, dominio))

        return report


def build_scanner():
    return SubdominiosTlsScanner(CrtShClient())


def escanear(dominio):
    # Punto de entrada que usará el orquestador: recibe un dominio,
    # regresa el reporte ya como dict (listo para json.dumps o para
    # que el orquestador tome report["hallazgos"] y lo guarde).
    dominio = validate_domain(dominio)
    report = build_scanner().run(dominio)
    return asdict(report)

# ---------------------------------------------------------------------------
# LÍNEA DE COMANDOS
# ---------------------------------------------------------------------------

def validate_domain(raw_domain):
    normalized = raw_domain.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.match(normalized):
        raise ValueError(f"Dominio inválido: {raw_domain!r}")
    return normalized


def parse_args():
    parser = argparse.ArgumentParser(
        description="Descubre subdominios y revisa certificados TLS (CT logs)."
    )
    parser.add_argument("dominio", help="Dominio a analizar, ej. github.com")
    parser.add_argument(
        "--salida", help="Archivo .json donde guardar el reporte (opcional)"
    )
    return parser.parse_args()


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    args = parse_args()

    try:
        dominio = validate_domain(args.dominio)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1

    report = build_scanner().run(dominio)
    output = json.dumps(asdict(report), ensure_ascii=False, indent=2)

    if args.salida:
        with open(args.salida, "w", encoding="utf-8") as file:
            file.write(output)
        print(f"Reporte guardado en {args.salida}")
    else:
        print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())