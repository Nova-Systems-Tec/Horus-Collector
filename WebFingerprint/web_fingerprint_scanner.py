"""
web_fingerprint_scanner.py

Hace UNA petición GET a la raíz del dominio (https, con http de respaldo),
identifica las tecnologías visibles y revisa cabeceras y cookies de seguridad.
No prueba rutas ni credenciales.

Uso:
    python web_fingerprint_scanner.py ejemplo.com
    python web_fingerprint_scanner.py ejemplo.com --salida reporte.json
"""

import argparse
import json
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum

import requests

MODULE_NAME = "web_fingerprint"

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
    """El sitio no respondió (timeout, sin conexión, TLS inválido...)."""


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
    url_final: str = ""
    codigo_http: int = 0
    tecnologias: list = field(default_factory=list)
    hallazgos: list = field(default_factory=list)
    checks_no_disponibles: list = field(default_factory=list)


def validate_domain(raw_domain):
    normalized = raw_domain.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.match(normalized):
        raise ValueError(f"Dominio inválido: {raw_domain!r}")
    return normalized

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
class RespuestaWeb:
    esquema: str                 # "https" o "http": con cuál se logró conectar
    url_final: str
    codigo: int
    cabeceras: dict              # nombres en minúsculas
    cookies: list                # cada Set-Cookie crudo
    html: str                    # solo los primeros MAX_BYTES_HTML
    cadena_redireccion: list


class WebClient:
    def __init__(self, session=None):
        self._session = session or requests.Session()
        self._session.max_redirects = MAX_REDIRECCIONES
        self._session.headers.update({"User-Agent": USER_AGENT})

    def obtener(self, dominio):
        """GET a la raíz: primero https; si no hay conexión segura, http."""
        try:
            return self._pedir("https", dominio)
        except SourceUnavailable as error_https:
            try:
                return self._pedir("http", dominio)
            except SourceUnavailable as error_http:
                raise SourceUnavailable(
                    f"https: {error_https} | http: {error_http}"
                ) from error_http

    def _pedir(self, esquema, dominio):
        url = f"{esquema}://{dominio}/"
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
            return self._armar_respuesta(esquema, resp)
        raise SourceUnavailable(f"sin respuesta ({ultimo_error})")

    @staticmethod
    def _armar_respuesta(esquema, resp):
        try:
            contenido = next(resp.iter_content(MAX_BYTES_HTML), b"")
            cookies = resp.raw.headers.getlist("Set-Cookie")
        finally:
            resp.close()
        return RespuestaWeb(
            esquema=esquema,
            url_final=resp.url,
            codigo=resp.status_code,
            cabeceras={k.lower(): v for k, v in resp.headers.items()},
            cookies=list(cookies),
            html=contenido.decode(resp.encoding or "utf-8", errors="replace"),
            cadena_redireccion=[r.url for r in resp.history] + [resp.url],
        )

# ---------------------------------------------------------------------------
# TECNOLOGÍAS
# ---------------------------------------------------------------------------

PRODUCTO_VERSION = re.compile(r"^([A-Za-z][A-Za-z0-9_.+\- ]*?)[/ ]v?(\d[\w.\-]*)$")

META_GENERATOR = (
    re.compile(r'''<meta[^>]+name=["']generator["'][^>]*content=["']([^"']+)["']''', re.I),
    re.compile(r'''<meta[^>]+content=["']([^"']+)["'][^>]*name=["']generator["']''', re.I),
)


def separar_producto(texto):
    """'nginx/1.18.0' -> ('nginx', '1.18.0'); 'Express' -> ('Express', None)."""
    texto = re.sub(r"\([^)]*\)", "", texto).strip()   # quita "(https://...)" y "(Ubuntu)"
    coincidencia = PRODUCTO_VERSION.match(texto)
    if coincidencia:
        return coincidencia.group(1).strip(), coincidencia.group(2)
    return texto, None


def _es_el_dominio(nombre, dominio):
    # Algunos sitios (ej. GitHub) mandan "Server: github.com": es el nombre del
    # sitio, no un software
    nombre = nombre.lower().rstrip(".")
    return bool(dominio) and (nombre == dominio or nombre.endswith("." + dominio))


def detectar_tecnologias(respuesta, dominio=None):
    """Lista de {nombre, version, fuente} sin repetidos."""
    encontradas = []

    def agregar(texto, fuente):
        nombre, version = separar_producto(texto)
        if nombre and not _es_el_dominio(nombre, dominio):
            encontradas.append({"nombre": nombre, "version": version, "fuente": fuente})

    for cabecera in ("server", "x-powered-by"):
        valor = respuesta.cabeceras.get(cabecera, "")
        valor = re.sub(r"\([^)]*\)", "", valor)      # quita "(Ubuntu)"
        for producto in valor.split():
            agregar(producto, f"cabecera {cabecera}")

    generador = respuesta.cabeceras.get("x-generator")
    if generador:
        agregar(generador, "cabecera x-generator")

    for patron in META_GENERATOR:
        for contenido in patron.findall(respuesta.html):
            agregar(contenido, "meta generator")

    unicas, vistas = [], set()
    for tecnologia in encontradas:
        clave = (tecnologia["nombre"].lower(), tecnologia["version"])
        if clave not in vistas:
            vistas.add(clave)
            unicas.append(tecnologia)
    return unicas


# ---------------------------------------------------------------------------
# CHECKS
# ---------------------------------------------------------------------------

CABECERAS_SEGURIDAD = (
    # (cabecera, severidad si falta, para qué sirve)
    ("strict-transport-security", Severity.MEDIUM,
     "HSTS obliga al navegador a usar siempre HTTPS."),
    ("content-security-policy", Severity.MEDIUM,
     "CSP limita de dónde se cargan scripts y recursos (frena ataques XSS)."),
    ("x-frame-options", Severity.LOW,
     "Evita que el sitio se cargue dentro de un iframe ajeno (clickjacking)."),
    ("x-content-type-options", Severity.LOW,
     "Evita que el navegador adivine el tipo de archivo (valor nosniff)."),
)


def nuevo_hallazgo(categoria, severidad, titulo, detalle, evidencia):
    return Finding(MODULE_NAME, categoria.value, severidad.value, titulo, detalle, evidencia)


def redirige_a_https(dominio):
    """True si http://dominio termina en https; False si se queda en http;
    None si el puerto 80 no responde (no es un problema)."""
    sesion = requests.Session()
    sesion.max_redirects = MAX_REDIRECCIONES
    sesion.headers.update({"User-Agent": USER_AGENT})
    try:
        resp = sesion.get(f"http://{dominio}/", timeout=TIMEOUT_S, stream=True)
        url_final = resp.url
        resp.close()
    except requests.exceptions.RequestException:
        return None
    return url_final.startswith("https://")


def check_https(respuesta, redirige):
    if respuesta.esquema != "https":
        return [nuevo_hallazgo(
            Category.CONFIGURATION, Severity.HIGH, "Sitio sin HTTPS válido",
            "No se logró una conexión HTTPS válida (certificado inválido o "
            "puerto 443 cerrado); el sitio solo respondió por HTTP.",
            {"url": respuesta.url_final},
        )]
    if redirige is False:
        return [nuevo_hallazgo(
            Category.CONFIGURATION, Severity.MEDIUM, "HTTP no redirige a HTTPS",
            "El sitio responde por HTTP sin enviar al visitante a HTTPS, "
            "así que el tráfico puede viajar sin cifrar.",
            {"url": respuesta.url_final},
        )]
    return []


def check_cabeceras_seguridad(respuesta):
    hallazgos = []
    csp = respuesta.cabeceras.get("content-security-policy", "").lower()
    for cabecera, severidad, para_que in CABECERAS_SEGURIDAD:
        if cabecera in respuesta.cabeceras:
            continue
        if cabecera == "strict-transport-security" and respuesta.esquema != "https":
            continue   # HSTS solo aplica sobre HTTPS
        if cabecera == "x-frame-options" and "frame-ancestors" in csp:
            continue   # la CSP ya cubre el clickjacking
        hallazgos.append(nuevo_hallazgo(
            Category.CONFIGURATION, severidad, f"Falta la cabecera {cabecera}",
            para_que, {"cabecera": cabecera, "url": respuesta.url_final},
        ))
    return hallazgos


def check_versiones_expuestas(tecnologias):
    # Versión exacta = trae punto (7.4.3). "Drupal 11" es solo la rama mayor.
    hallazgos = []
    for tecnologia in tecnologias:
        version = tecnologia.get("version")
        if not version or "." not in version:
            continue
        hallazgos.append(nuevo_hallazgo(
            Category.INFRASTRUCTURE, Severity.LOW,
            f"Versión expuesta: {tecnologia['nombre']} {version}",
            "El sitio anuncia la versión exacta del software, lo que facilita "
            "buscar vulnerabilidades conocidas. Conviene ocultarla en la "
            "configuración del servidor.",
            dict(tecnologia),
        ))
    return hallazgos


def analizar_cookie(crudo):
    partes = [p.strip() for p in crudo.split(";")]
    nombre = partes[0].split("=", 1)[0].strip()
    atributos = {p.split("=", 1)[0].strip().lower() for p in partes[1:]}
    return nombre, atributos


def check_cookies(respuesta):
    sin_secure, sin_httponly = set(), set()
    for crudo in respuesta.cookies:
        nombre, atributos = analizar_cookie(crudo)
        if not nombre:
            continue
        if respuesta.esquema == "https" and "secure" not in atributos:
            sin_secure.add(nombre)
        if "httponly" not in atributos:
            sin_httponly.add(nombre)

    hallazgos = []
    if sin_secure:
        hallazgos.append(nuevo_hallazgo(
            Category.CONFIGURATION, Severity.LOW, "Cookies sin atributo Secure",
            "Estas cookies pueden enviarse por conexiones sin cifrar. "
            "Revisar si alguna es de sesión.",
            {"cookies": sorted(sin_secure)},
        ))
    if sin_httponly:
        hallazgos.append(nuevo_hallazgo(
            Category.CONFIGURATION, Severity.LOW, "Cookies sin atributo HttpOnly",
            "Estas cookies pueden leerse desde JavaScript. Revisar si alguna "
            "es de sesión (las de analítica suelen necesitarlo).",
            {"cookies": sorted(sin_httponly)},
        ))
    return hallazgos


# ---------------------------------------------------------------------------
# SCANNER
# ---------------------------------------------------------------------------

class WebFingerprintScanner:
    def __init__(self, cliente, comprobar_redireccion=redirige_a_https):
        self._cliente = cliente
        self._comprobar_redireccion = comprobar_redireccion

    def run(self, dominio):
        reporte = ScanReport(
            dominio=dominio,
            fecha_escaneo=datetime.now(timezone.utc).isoformat(),
        )
        try:
            respuesta = self._cliente.obtener(dominio)
        except SourceUnavailable:
            # Un dominio sin sitio web no es un error: solo no hay nada que revisar
            reporte.checks_no_disponibles.append("sitio_web")
            return reporte

        reporte.url_final = respuesta.url_final
        reporte.codigo_http = respuesta.codigo
        reporte.tecnologias = detectar_tecnologias(respuesta, dominio)

        redirige = None
        if respuesta.esquema == "https":
            redirige = self._comprobar_redireccion(dominio)
        reporte.hallazgos.extend(check_https(respuesta, redirige))
        reporte.hallazgos.extend(check_versiones_expuestas(reporte.tecnologias))

        if respuesta.codigo >= 400:
            # Una página de error o un firewall suele traer pocas cabeceras:
            # evaluarlas daría falsos positivos.
            reporte.checks_no_disponibles.append("cabeceras_seguridad")
        else:
            reporte.hallazgos.extend(check_cabeceras_seguridad(respuesta))
            reporte.hallazgos.extend(check_cookies(respuesta))
        return reporte


def build_scanner():
    return WebFingerprintScanner(WebClient())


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
        description="Identifica tecnologías y revisa la configuración web de un dominio."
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