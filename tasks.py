"""Celery tasks exposed to the rest of the Horus application."""

from dataclasses import asdict

from celery_app import celery_app
from Orquestador import MODULES, build_orchestrator, validate_domain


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
    return asdict(report)
