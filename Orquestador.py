"""
orquestador.py

Recibe un dominio, lanza cada módulo de recolección como un subproceso
(shell, sin shell=True), lee el JSON que cada uno imprime y entrega un
reporte consolidado.

Uso:
    python orquestador.py ejemplo.com
    python orquestador.py ejemplo.com --salida reporte.json
    python orquestador.py ejemplo.com --modulos dns
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

# ---------------------------------------------------------------------------
# CONFIGURACIÓN
# Para agregar un módulo nuevo basta con añadir una entrada aquí.
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class ModuleSpec:
    nombre: str          # clave en el reporte consolidado
    script: str          # archivo .py del módulo
    timeout: int         # segundos máximos antes de matar el proceso


MODULES = [
    ModuleSpec("dns", "DNS/dns_scanner.py", timeout=60),
    # amass (120s) + subfinder (60s) + crt.sh con reintentos
    ModuleSpec("subdominios_tls", "Subdominios/subdominios_tls_scanner.py", timeout=300),
    # RDAP: bootstrap de IANA + consulta al registro, con 15s y 2 reintentos cada una
    ModuleSpec("whois_rdap", "WHOIS/whois_rdap_scanner.py", timeout=120),
    # GET https + respaldo http + comprobación de redirección, con 10s y 2 reintentos cada uno
    ModuleSpec("web_fingerprint", "WebFingerprint/web_fingerprint_scanner.py", timeout=90),
    # 5 páginas del sitio + selectores DKIM + hasta 20 consultas a HIBP (si hay HIBP_API_KEY)
    ModuleSpec("identidad_fugas", "IdentidadFugas/identidad_fugas_scanner.py", timeout=300),
]

# Cuántos módulos corren al mismo tiempo (uno por módulo, para que ninguno espere turno)
MAX_WORKERS = 5

# Reintentos solo cuando el módulo falla por timeout o error inesperado
RETRIES = 1
BACKOFF = 2.0

# Mismas reglas que dns_scanner.py: se valida AQUÍ antes de lanzar procesos
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)


# ---------------------------------------------------------------------------
# MODELOS
# ---------------------------------------------------------------------------

class ModuleStatus(str, Enum):
    OK = "ok"
    FAILED = "failed"            # exit code != 0 o JSON inválido
    TIMEOUT = "timeout"
    NOT_FOUND = "script_no_encontrado"
    DOMAIN_NOT_FOUND = "dominio_no_existe"   # exit code 2 de dns_scanner


@dataclass
class ModuleRun:
    modulo: str
    estado: ModuleStatus
    duracion_s: float
    intentos: int = 1
    error: str = ""
    datos: dict = field(default_factory=dict)   # JSON del módulo


@dataclass
class OrchestratorReport:
    dominio: str
    fecha_escaneo: str
    ejecuciones: list = field(default_factory=list)   # estado de cada módulo
    hallazgos: list = field(default_factory=list)     # todos, unificados
    resumen: dict = field(default_factory=dict)
    modulos: dict = field(default_factory=dict)       # JSON completo por módulo


# ---------------------------------------------------------------------------
# VALIDACIÓN
# ---------------------------------------------------------------------------

def validate_domain(raw_domain):
    normalized = raw_domain.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.match(normalized):
        raise ValueError(f"Dominio inválido: {raw_domain!r}")
    return normalized


# ---------------------------------------------------------------------------
# EJECUTOR DE MÓDULOS (la parte "shell")
# ---------------------------------------------------------------------------

class ModuleRunner:
    def __init__(self, retries=RETRIES, backoff=BACKOFF):
        self._retries = retries
        self._backoff = backoff

    def _build_command(self, spec, domain):
        # Lista de argumentos (nunca un string con shell=True) para que el
        # dominio no pueda inyectar comandos. El "--" evita que un valor
        # que empiece con "-" se interprete como opción.
        return [sys.executable, str(BASE_DIR / spec.script), "--", domain]

    def _run_once(self, spec, domain):
        script_path = BASE_DIR / spec.script
        if not script_path.exists():
            return ModuleStatus.NOT_FOUND, {}, f"No existe {script_path}"

        # Fuerza UTF-8 en el hijo para que los acentos no rompan el JSON
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
        try:
            proc = subprocess.run(
                self._build_command(spec, domain),
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=spec.timeout,
                env=env,
                cwd=BASE_DIR,
            )
        except subprocess.TimeoutExpired:
            return ModuleStatus.TIMEOUT, {}, f"Excedió {spec.timeout}s"
        except OSError as error:
            return ModuleStatus.FAILED, {}, str(error)

        # Convención de dns_scanner.py: 2 = el dominio no existe
        if proc.returncode == 2:
            return ModuleStatus.DOMAIN_NOT_FOUND, {}, proc.stderr.strip()
        if proc.returncode != 0:
            return ModuleStatus.FAILED, {}, proc.stderr.strip()[-500:]

        try:
            return ModuleStatus.OK, json.loads(proc.stdout), ""
        except json.JSONDecodeError as error:
            return ModuleStatus.FAILED, {}, f"JSON inválido: {error}"

    def run(self, spec, domain):
        inicio = time.monotonic()
        estado, datos, error = ModuleStatus.FAILED, {}, ""
        intentos = 0
        for intento in range(self._retries + 1):
            intentos = intento + 1
            estado, datos, error = self._run_once(spec, domain)
            # Solo vale la pena reintentar fallas transitorias
            if estado not in (ModuleStatus.TIMEOUT, ModuleStatus.FAILED):
                break
            if intento < self._retries:
                time.sleep(self._backoff * 2 ** intento)
        return ModuleRun(
            modulo=spec.nombre,
            estado=estado,
            duracion_s=round(time.monotonic() - inicio, 2),
            intentos=intentos,
            error=error,
            datos=datos,
        )


# ---------------------------------------------------------------------------
# ORQUESTADOR
# ---------------------------------------------------------------------------

class Orchestrator:
    def __init__(self, runner, modules, max_workers=MAX_WORKERS):
        self._runner = runner
        self._modules = modules
        self._max_workers = max_workers

    def run(self, domain):
        report = OrchestratorReport(
            dominio=domain,
            fecha_escaneo=datetime.now(timezone.utc).isoformat(),
        )

        # Los módulos son independientes: se lanzan en paralelo.
        # pool.map conserva el orden de self._modules.
        with ThreadPoolExecutor(max_workers=self._max_workers) as pool:
            runs = list(pool.map(
                lambda spec: self._runner.run(spec, domain), self._modules
            ))

        for run in runs:
            report.ejecuciones.append({
                "modulo": run.modulo,
                "estado": run.estado.value,
                "duracion_s": run.duracion_s,
                "intentos": run.intentos,
                "error": run.error,
                "checks_no_disponibles": run.datos.get("checks_no_disponibles", []),
            })
            if run.estado is ModuleStatus.OK:
                report.modulos[run.modulo] = run.datos
                # Cada hallazgo ya trae "modulo_origen", así que se unen tal cual
                report.hallazgos.extend(run.datos.get("hallazgos", []))

        report.resumen = self._resumir(report, runs)
        return report

    @staticmethod
    def _resumir(report, runs):
        return {
            "modulos_ok": sum(r.estado is ModuleStatus.OK for r in runs),
            "modulos_con_error": sum(r.estado is not ModuleStatus.OK for r in runs),
            "total_hallazgos": len(report.hallazgos),
            "por_severidad": dict(Counter(h["severidad"] for h in report.hallazgos)),
            "por_categoria": dict(Counter(h["categoria"] for h in report.hallazgos)),
        }


def build_orchestrator(selected=None):
    modules = [m for m in MODULES if not selected or m.nombre in selected]
    return Orchestrator(ModuleRunner(), modules)


# ---------------------------------------------------------------------------
# LÍNEA DE COMANDOS
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(description="Orquestador de módulos OSINT.")
    parser.add_argument("dominio", help="Dominio a analizar, ej. github.com")
    parser.add_argument("--salida", help="Archivo .json donde guardar el reporte")
    parser.add_argument(
        "--modulos", nargs="+", choices=[m.nombre for m in MODULES],
        help="Correr solo estos módulos (por defecto, todos)",
    )
    return parser.parse_args()


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    args = parse_args()

    try:
        domain = validate_domain(args.dominio)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1

    report = build_orchestrator(args.modulos).run(domain)
    output = json.dumps(asdict(report), ensure_ascii=False, indent=2)

    if args.salida:
        with open(args.salida, "w", encoding="utf-8") as file:
            file.write(output)
        print(f"Reporte guardado en {args.salida}")
    else:
        print(output)

    # Código de salida distinto de 0 si algún módulo falló (útil en CI/cron)
    return 0 if report.resumen["modulos_con_error"] == 0 else 3


if __name__ == "__main__":
    sys.exit(main())