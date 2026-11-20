"""Celery tasks exposed to the rest of the Horus application."""

from collections import Counter
from dataclasses import asdict

from celery_app import celery_app
from Orquestador import MODULES, build_orchestrator, validate_domain
from parsers import subdominios_parser, whois_parser

WHOIS_MODULE = "whois_rdap"
SUBDOMAINS_MODULE = "subdominios_tls"


def _without_module(hallazgos, module):
    return [h for h in hallazgos if h.get("modulo_origen") != module]


def apply_parsers(report):
    """Pasa los reportes de WHOIS y subdominios por sus parsers.

    - WHOIS: cada hallazgo gana su `recomendacion` y se agrega el resumen del
      registro (registrador, vencimiento, estados) en `registros_parseados`.
    - Subdominios: se reemplazan los hallazgos del módulo por uno por nivel de
      severidad (alto/medio según el patrón de nombre), con la lista de
      subdominios afectados como evidencia.
    Si un parser falla, se conservan los hallazgos originales y el error queda
    en `errores_parser`.
    """
    hallazgos = report["hallazgos"]
    parsed_info, errors = {}, {}

    whois_data = report["modulos"].get(WHOIS_MODULE)
    if whois_data is not None:
        try:
            parsed = whois_parser.parsear(whois_data)
            enriched = [
                {**raw, "recomendacion": row["recomendacion"]}
                for raw, row in zip(whois_data.get("hallazgos", []), parsed["hallazgos"])
            ]
            hallazgos = _without_module(hallazgos, WHOIS_MODULE) + enriched
            parsed_info[WHOIS_MODULE] = parsed["registro"]
        except ValueError as error:
            errors[WHOIS_MODULE] = str(error)

    sub_data = report["modulos"].get(SUBDOMAINS_MODULE)
    if sub_data is not None:
        try:
            parsed = subdominios_parser.parsear(sub_data)
            # El parser ya clasifica cada grupo por severidad real (alto/medio).
            hallazgos = _without_module(hallazgos, SUBDOMAINS_MODULE) + parsed["hallazgos"]
            parsed_info[SUBDOMAINS_MODULE] = {
                "total_inseguros": parsed["total_inseguros"],
                "fuentes_no_disponibles": parsed["fuentes_no_disponibles"],
            }
        except ValueError as error:
            errors[SUBDOMAINS_MODULE] = str(error)

    report["hallazgos"] = hallazgos
    report["resumen"].update(
        total_hallazgos=len(hallazgos),
        por_severidad=dict(Counter(h["severidad"] for h in hallazgos)),
        por_categoria=dict(Counter(h["categoria"] for h in hallazgos)),
    )
    report["registros_parseados"] = parsed_info
    if errors:
        report["errores_parser"] = errors
    return report


@celery_app.task(name="horus_collector.run_scan")
def run_scan(domain, modules=None):
    """Run the collector and return its consolidated JSON-compatible report."""
    normalized_domain = validate_domain(domain)
    available_modules = {module.nombre for module in MODULES}

    if modules is not None:
        if not modules:
            raise ValueError("Debe seleccionarse al menos un módulo.")
        if not isinstance(modules, list) or not all(
            isinstance(module, str) for module in modules
        ):
            raise ValueError("modules debe ser una lista de nombres de módulos.")
        unknown_modules = set(modules) - available_modules
        if unknown_modules:
            raise ValueError(
                f"Módulos desconocidos: {', '.join(sorted(unknown_modules))}"
            )

    report = build_orchestrator(modules).run(normalized_domain)
    return apply_parsers(asdict(report))
