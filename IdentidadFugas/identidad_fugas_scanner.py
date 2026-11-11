"""
identidad_fugas_scanner.py

Busca señales de identidad y fugas de un dominio usando solo fuentes públicas:
correos publicados en su sitio, selectores DKIM y (opcional) brechas conocidas.
No prueba credenciales ni descarga nada más allá de unas pocas páginas HTML.

SPF y DMARC NO se revisan aquí: ya los cubre el módulo DNS.

Uso:
    python identidad_fugas_scanner.py ejemplo.com
    python identidad_fugas_scanner.py ejemplo.com --salida reporte.json
"""

import argparse
import base64
import binascii
import html as html_lib
import json
import os
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from urllib.parse import quote, urlparse

import dns.exception
import dns.resolver
import requests

MODULE_NAME = "identidad_fugas"

# Mismo patrón estricto que usa el orquestador: rechaza "-config", "../x", espacios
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


class SourceUnavailable(Exception):
    """La fuente no respondió (timeout, sin conexión, TLS inválido...)."""


@dataclass
class Finding:
    modulo_origen: str
    categoria: str
    severidad: str
    titulo: str
    detalle: str
    evidencia: dict = field(default_factory=dict)


@dataclass
class ScanReport:
    dominio: str
    fecha_escaneo: str
    correos_expuestos: list = field(default_factory=list)
    dkim_selectores: list = field(default_factory=list)
    hallazgos: list = field(default_factory=list)
    checks_no_disponibles: list = field(default_factory=list)


def validate_domain(raw_domain):
    normalized = raw_domain.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.match(normalized):
        raise ValueError(f"Dominio inválido: {raw_domain!r}")
    return normalized


def nuevo_hallazgo(categoria, severidad, titulo, detalle, evidencia):
    return Finding(MODULE_NAME, categoria.value, severidad.value, titulo, detalle, evidencia)


# ---------------------------------------------------------------------------
# CLIENTE HTTP
# ---------------------------------------------------------------------------

USER_AGENT = "HorusOSINT/1.0 (monitoreo academico ITESM)"
TIMEOUT_S = 10
MAX_REDIRECCIONES = 5
MAX_BYTES_HTML = 200_000     # no hace falta bajar la página completa
REINTENTOS = 2
BACKOFF_S = 1.0


@dataclass
class PaginaWeb:
    url_final: str
    codigo: int
    html: str                    # solo los primeros MAX_BYTES_HTML


class WebClient:
    def __init__(self, session=None):
        self._session = session or requests.Session()
        self._session.max_redirects = MAX_REDIRECCIONES
        self._session.headers.update({"User-Agent": USER_AGENT})

    def obtener(self, dominio, ruta="/"):
        """GET a una ruta del dominio: primero https; si falla la conexión, http."""
        try:
            return self._pedir(f"https://{dominio}{ruta}")
        except SourceUnavailable as error_https:
            try:
                return self._pedir(f"http://{dominio}{ruta}")
            except SourceUnavailable as error_http:
                raise SourceUnavailable(
                    f"https: {error_https} | http: {error_http}"
                ) from error_http

    def _pedir(self, url):
        ultimo_error = ""
        for intento in range(REINTENTOS + 1):
            try:
                resp = self._session.get(url, timeout=TIMEOUT_S, stream=True)
            except requests.exceptions.SSLError as error:
                # Un certificado inválido no mejora al reintentar
                raise SourceUnavailable(f"TLS inválido: {error}") from error
            except requests.exceptions.TooManyRedirects as error:
                raise SourceUnavailable("demasiadas redirecciones") from error
            except requests.exceptions.RequestException as error:
                ultimo_error = type(error).__name__
                if intento < REINTENTOS:
                    time.sleep(BACKOFF_S * 2 ** intento)
                continue
            return self._armar_pagina(resp)
        raise SourceUnavailable(f"sin respuesta ({ultimo_error})")

    @staticmethod
    def _armar_pagina(resp):
        try:
            contenido = next(resp.iter_content(MAX_BYTES_HTML), b"")
        finally:
            resp.close()
        return PaginaWeb(
            url_final=resp.url,
            codigo=resp.status_code,
            html=contenido.decode(resp.encoding or "utf-8", errors="replace"),
        )


# ---------------------------------------------------------------------------
# CHECK 1: CORREOS EXPUESTOS EN EL SITIO
# ---------------------------------------------------------------------------

# Páginas donde es normal que un sitio publique correos. Son pocas a propósito.
RUTAS_CONTACTO = ("/", "/contacto", "/contact", "/contact-us", "/about")
MAX_CORREOS_REPORTADOS = 50

CORREO_PATTERN = re.compile(r"[a-z0-9._%+\-]{1,64}@[a-z0-9.\-]{1,255}\.[a-z]{2,24}")

# Buzones de rol: más valiosos para un atacante (phishing dirigido, soporte falso)
ROLES_SENSIBLES = {
    "admin", "administrator", "root", "webmaster", "it", "ti", "sistemas",
    "soporte", "support", "helpdesk", "security", "seguridad", "rh",
    "nominas", "finanzas", "tesoreria", "pagos", "billing",
}


def pertenece_al_dominio(host, dominio):
    host = (host or "").lower().rstrip(".")
    return host == dominio or host.endswith("." + dominio)


def extraer_correos(html, dominio):
    """Correos del dominio (o sus subdominios) que aparecen en el HTML."""
    texto = html_lib.unescape(html).lower()
    encontrados = set()
    for correo in CORREO_PATTERN.findall(texto):
        parte_dominio = correo.rsplit("@", 1)[1]
        if pertenece_al_dominio(parte_dominio, dominio):
            encontrados.add(correo)
    return encontrados


def check_correos_expuestos(cliente, dominio):
    """Regresa (correos, paginas_revisadas, hallazgos). Lanza SourceUnavailable
    solo si ninguna página respondió."""
    correos = set()
    paginas = []
    motivos = []
    for ruta in RUTAS_CONTACTO:
        try:
            pagina = cliente.obtener(dominio, ruta)
        except SourceUnavailable as error:
            motivos.append(f"{ruta}: {error}")
            continue
        if pagina.codigo >= 400:
            motivos.append(f"{ruta}: HTTP {pagina.codigo}")
            continue
        # Una redirección a otro sitio no es contenido del dominio
        if not pertenece_al_dominio(urlparse(pagina.url_final).hostname, dominio):
            motivos.append(f"{ruta}: redirige a {pagina.url_final}")
            continue
        # Varias rutas pueden terminar en la misma página
        if pagina.url_final not in paginas:
            paginas.append(pagina.url_final)
        correos |= extraer_correos(pagina.html, dominio)

    if not paginas:
        raise SourceUnavailable("; ".join(motivos))
    if not correos:
        return [], paginas, []

    ordenados = sorted(correos)
    sensibles = [c for c in ordenados if c.split("@")[0] in ROLES_SENSIBLES]
    severidad = Severity.MEDIUM if sensibles else Severity.LOW
    hallazgo = nuevo_hallazgo(
        Category.IDENTITY, severidad,
        "Correos corporativos publicados en el sitio",
        "El sitio publica direcciones de correo del dominio. Facilitan el "
        "phishing dirigido y son la base para buscar cuentas en brechas.",
        {
            "total": len(ordenados),
            # Solo los buzones de rol se detallan; los personales solo se cuentan
            "buzones_de_rol": sensibles,
            "paginas_revisadas": paginas,
        },
    )
    return ordenados[:MAX_CORREOS_REPORTADOS], paginas, [hallazgo]


# ---------------------------------------------------------------------------
# CLIENTE DNS
# ---------------------------------------------------------------------------

NAMESERVERS = ["1.1.1.1", "8.8.8.8"]
DNS_TIMEOUT_S = 3.0
DNS_REINTENTOS = 2
DNS_BACKOFF_S = 0.5


class DnsClient:
    def __init__(self):
        # configure=False: ignora el DNS del sistema para que el resultado
        # sea igual en cualquier computadora
        self._resolver = dns.resolver.Resolver(configure=False)
        self._resolver.nameservers = list(NAMESERVERS)
        self._resolver.timeout = DNS_TIMEOUT_S
        self._resolver.lifetime = DNS_TIMEOUT_S * 2

    def consultar(self, nombre, tipo):
        """Regresa (estado, textos). estado: ok | sin_registro | no_disponible."""
        for intento in range(DNS_REINTENTOS + 1):
            try:
                respuesta = self._resolver.resolve(nombre, tipo)
                return "ok", [r.to_text() for r in respuesta]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return "sin_registro", []
            except (dns.resolver.NoNameservers, dns.exception.Timeout):
                if intento < DNS_REINTENTOS:
                    time.sleep(DNS_BACKOFF_S * 2 ** intento)
            except dns.exception.DNSException:
                break
        return "no_disponible", []


# ---------------------------------------------------------------------------
# CHECK 2: DKIM
# ---------------------------------------------------------------------------

# DKIM no se puede listar: cada proveedor elige su "selector". Se prueban los
# más comunes (Google, Microsoft 365, Mailchimp/Mandrill, genéricos).
SELECTORES_DKIM = (
    "default", "google", "selector1", "selector2", "k1", "s1", "s2",
    "dkim", "mail", "smtp",
)

# Una clave RSA de 1024 bits mide ~162 bytes en formato DER; la de 2048, ~294.
BYTES_CLAVE_DEBIL = 200


def leer_etiquetas_dkim(textos):
    """Convierte el TXT de DKIM ("v=DKIM1; k=rsa; p=...") en un diccionario."""
    crudo = "".join(re.findall(r'"([^"]*)"', " ".join(textos)))
    etiquetas = {}
    for parte in crudo.split(";"):
        if "=" in parte:
            clave, valor = parte.split("=", 1)
            etiquetas[clave.strip().lower()] = valor.strip()
    return etiquetas


def bytes_de_clave(etiquetas):
    """Tamaño en bytes de la clave pública, o None si no se puede leer."""
    try:
        return len(base64.b64decode(etiquetas.get("p", ""), validate=False))
    except (binascii.Error, ValueError):
        return None


def check_dkim(dns_client, dominio):
    """Regresa (selectores_encontrados, hallazgos). Lanza SourceUnavailable
    si el DNS no permite concluir nada."""
    estado_mx, _ = dns_client.consultar(dominio, "MX")
    if estado_mx == "no_disponible":
        raise SourceUnavailable("no se pudo consultar MX")
    if estado_mx == "sin_registro":
        # Sin MX el dominio no recibe correo: DKIM no aplica
        return [], []

    encontrados = {}
    fallidos = 0
    for selector in SELECTORES_DKIM:
        estado, textos = dns_client.consultar(f"{selector}._domainkey.{dominio}", "TXT")
        if estado == "no_disponible":
            fallidos += 1
        elif estado == "ok":
            etiquetas = leer_etiquetas_dkim(textos)
            # p vacío = clave revocada: ese selector ya no firma
            if etiquetas.get("p"):
                encontrados[selector] = etiquetas
    if fallidos == len(SELECTORES_DKIM):
        raise SourceUnavailable("fallaron todas las consultas DKIM")

    hallazgos = []
    if not encontrados:
        hallazgos.append(nuevo_hallazgo(
            Category.IDENTITY, Severity.LOW,
            "No se detectó DKIM con selectores comunes",
            "El dominio recibe correo pero no se encontró una firma DKIM en "
            "los selectores más usados. Puede usar otro selector, así que "
            "conviene confirmarlo con quien administra el correo.",
            {"selectores_probados": list(SELECTORES_DKIM)},
        ))
    debiles = []
    for selector, etiquetas in sorted(encontrados.items()):
        tamano = bytes_de_clave(etiquetas)
        es_rsa = etiquetas.get("k", "rsa").lower() == "rsa"
        if es_rsa and tamano and tamano < BYTES_CLAVE_DEBIL:
            debiles.append({"selector": selector, "bytes_de_clave": tamano})
    if debiles:
        hallazgos.append(nuevo_hallazgo(
            Category.IDENTITY, Severity.LOW,
            "Claves DKIM de 1024 bits",
            "Una o más claves DKIM parecen ser RSA de 1024 bits. Cumple el "
            "mínimo del RFC 8301, pero se recomienda rotarlas a 2048 bits.",
            {"total": len(debiles), "claves": debiles},
        ))
    return sorted(encontrados), hallazgos


# ---------------------------------------------------------------------------
# CHECK 3: BRECHAS CONOCIDAS (Have I Been Pwned, opcional)
# ---------------------------------------------------------------------------
# Necesita la variable de entorno HIBP_API_KEY (key de pago de HIBP). Sin ella
# el check queda como "no disponible" y el resto del módulo corre igual.
# HIBP solo dice en qué brechas salió un correo; nunca entrega contraseñas.

HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/"
HIBP_KEY_PATTERN = re.compile(r"^[0-9a-f]{32}$", re.I)
HIBP_ESPERA_S = 2.0          # pausa entre correos; el límite real depende de la key
HIBP_ESPERA_MAX_S = 60       # tope si HIBP pide esperar con Retry-After
HIBP_MAX_CORREOS = 20        # no se consultan listas enormes
HIBP_ANIOS_RECIENTE = 3      # una brecha con contraseñas es más grave si es reciente


class HibpClient:
    def __init__(self, api_key=None, session=None):
        self._api_key = (api_key or "").strip()
        self._session = session or requests.Session()
        self._session.headers.update({
            "User-Agent": USER_AGENT,
            "hibp-api-key": self._api_key,
        })

    def verificar_key(self):
        if not self._api_key:
            raise SourceUnavailable("HIBP_API_KEY no definida")
        if not HIBP_KEY_PATTERN.match(self._api_key):
            raise SourceUnavailable("HIBP_API_KEY con formato inválido")

    def brechas_de(self, correo):
        """Lista de brechas (dicts) donde aparece el correo; [] si en ninguna."""
        url = (f"{HIBP_URL}{quote(correo, safe='')}"
               "?truncateResponse=false&IncludeUnverified=false")
        for intento in range(2):
            try:
                resp = self._session.get(url, timeout=TIMEOUT_S)
            except requests.exceptions.RequestException as error:
                # Solo el tipo de error: el mensaje podría traer el correo en la URL
                raise SourceUnavailable(f"HIBP sin respuesta ({type(error).__name__})") from error
            if resp.status_code == 200:
                try:
                    return resp.json()
                except ValueError as error:
                    raise SourceUnavailable("HIBP devolvió JSON inválido") from error
            if resp.status_code == 404:
                return []
            if resp.status_code == 429 and intento == 0:
                try:
                    espera = int(resp.headers.get("Retry-After", "5"))
                except ValueError:
                    espera = 5
                time.sleep(min(max(espera + 1, 0), HIBP_ESPERA_MAX_S))
                continue
            raise SourceUnavailable(f"HIBP respondió HTTP {resp.status_code}")
        raise SourceUnavailable("HIBP sigue limitando las consultas (429)")


def enmascarar(correo):
    """juan.perez@dominio.com -> j***@dominio.com"""
    usuario, dominio = correo.split("@", 1)
    return f"{usuario[:1]}***@{dominio}"


def es_reciente(fecha_texto):
    """True si la brecha (YYYY-MM-DD) ocurrió en los últimos HIBP_ANIOS_RECIENTE años."""
    try:
        fecha = datetime.strptime(fecha_texto, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return False
    return (datetime.now(timezone.utc) - fecha).days <= HIBP_ANIOS_RECIENTE * 365


def check_brechas(hibp, correos):
    """Regresa la lista de hallazgos. Lanza SourceUnavailable si no hay key o
    HIBP no permite concluir nada."""
    hibp.verificar_key()
    if not correos:
        return []   # no hay nada que consultar: no es un error

    revisados = correos[:HIBP_MAX_CORREOS]
    afectados = {}                      # correo -> lista de brechas
    for posicion, correo in enumerate(revisados):
        if posicion:
            time.sleep(HIBP_ESPERA_S)
        brechas = hibp.brechas_de(correo)
        if brechas:
            afectados[correo] = brechas
    if not afectados:
        return []

    todas = [b for lista in afectados.values() for b in lista]
    con_contrasenas = [b for b in todas if "Passwords" in b.get("DataClasses", [])]
    grave = any(es_reciente(b.get("BreachDate")) for b in con_contrasenas)
    severidad = Severity.HIGH if grave else Severity.MEDIUM

    def visible(correo):
        usuario = correo.split("@")[0]
        return correo if usuario in ROLES_SENSIBLES else enmascarar(correo)

    return [nuevo_hallazgo(
        Category.LEAKS, severidad,
        "Correos corporativos en brechas de datos conocidas",
        "Correos del dominio aparecen en brechas públicas. Si se reutilizaron "
        "contraseñas, esas cuentas están expuestas a ataques de credenciales.",
        {
            "correos_revisados": len(revisados),
            "correos_en_brechas": len(afectados),
            "correos": sorted(visible(c) for c in afectados),
            "brechas": sorted({b.get("Name", "?") for b in todas}),
            "brechas_con_contrasenas": sorted({b.get("Name", "?") for b in con_contrasenas}),
        },
    )]


class IdentidadFugasScanner:
    def __init__(self, cliente, cliente_dns, cliente_hibp):
        self._cliente = cliente
        self._dns = cliente_dns
        self._hibp = cliente_hibp

    def run(self, dominio):
        reporte = ScanReport(
            dominio=dominio,
            fecha_escaneo=datetime.now(timezone.utc).isoformat(),
        )
        try:
            correos, _paginas, hallazgos = check_correos_expuestos(self._cliente, dominio)
            reporte.correos_expuestos = correos
            reporte.hallazgos.extend(hallazgos)
        except SourceUnavailable as error:
            reporte.checks_no_disponibles.append("correos_sitio")
            # A stderr para no ensuciar el JSON de salida
            print(f"correos_sitio no disponible -> {error}", file=sys.stderr)
        try:
            selectores, hallazgos = check_dkim(self._dns, dominio)
            reporte.dkim_selectores = selectores
            reporte.hallazgos.extend(hallazgos)
        except SourceUnavailable as error:
            reporte.checks_no_disponibles.append("dkim")
            print(f"dkim no disponible -> {error}", file=sys.stderr)
        try:
            reporte.hallazgos.extend(check_brechas(self._hibp, reporte.correos_expuestos))
        except SourceUnavailable as error:
            reporte.checks_no_disponibles.append("brechas")
            print(f"brechas no disponible -> {error}", file=sys.stderr)
        return reporte


def build_scanner():
    return IdentidadFugasScanner(
        WebClient(), DnsClient(), HibpClient(os.environ.get("HIBP_API_KEY"))
    )


def escanear(dominio):
    # Punto de entrada para cuando se conecte con el orquestador:
    # recibe un dominio y regresa el reporte como dict.
    dominio = validate_domain(dominio)
    return asdict(build_scanner().run(dominio))


# ---------------------------------------------------------------------------
# LÍNEA DE COMANDOS
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(
        description="Busca señales de identidad y fugas de un dominio con fuentes públicas."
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