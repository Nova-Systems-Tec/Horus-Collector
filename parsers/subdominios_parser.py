"""
subdominios_parser.py

Toma el reporte de Subdominios/subdominios_tls_scanner.py y lo reduce a lo
importante: solo los subdominios inseguros, ya en el formato de la tabla
`hallazgos` (zz_BACK_NOVASYSTEMS/db/migrations/001_schema.sql) para guardarlos
en la base de datos.

Se descarta todo lo demás: subdominios seguros, certificados TLS y avisos de
expiración.

Uso:
    python subdominios_parser.py ejemplo.com                  # corre el scanner y parsea
    python subdominios_parser.py --entrada reporte.json       # parsea un reporte ya generado
    python subdominios_parser.py ejemplo.com --salida resumen.json

Desde código (p. ej. una tarea Celery):
    from parsers.subdominios_parser import parsear, guardar
    resumen = parsear(reporte_del_scanner)
    guardar(cursor, escaneo_id, resumen["hallazgos"])
"""

import argparse
import json
import sys
from pathlib import Path

MODULO_ORIGEN = "subdominios_tls"
CATEGORIA = "infraestructura"   # valor del enum categoria_riesgo (migración 003)
RECOMENDACION = (
    "Restringir el acceso (VPN o lista de IPs permitidas) o eliminar el "
    "registro DNS si el subdominio no es necesario."
)

# Mismos fragmentos que PATRONES_SENSIBLES del scanner, pero separados por el
# riesgo real de exposición en vez de marcar todo con severidad fija "medio".
PATRONES_ALTO = ("admin", "vpn", "git", "jenkins", "grafana", "kibana", "backup", "api-internal", "intranet")
PATRONES_MEDIO = ("staging", "dev", "test")

TITULOS = {
    "alto": "Subdominio de administración/control expuesto",
    "medio": "Subdominio de entorno no productivo expuesto",
}
DETALLES = {
    "alto": "sugiere un panel administrativo, VPN, CI/CD o herramienta interna con acceso privilegiado.",
    "medio": "sugiere un entorno de desarrollo o pruebas accesible públicamente.",
}


def _clasificar(subdominio, dominio_base):
    nombre = subdominio.removesuffix("." + dominio_base) if dominio_base else subdominio
    if any(patron in nombre for patron in PATRONES_ALTO):
        return "alto"
    if any(patron in nombre for patron in PATRONES_MEDIO):
        return "medio"
    return "medio"  # fragmento sensible no catalogado: se trata como medio por defecto

# Columnas de `hallazgos` que llena el collector. El resto las asigna la BD
# (id, estado='abierto') o el módulo de ML después (criticidad_ml,
# explicacion_shap, modelo_ml_id).
INSERT_HALLAZGO = """
INSERT INTO hallazgos
    (escaneo_id, modulo_origen, categoria, titulo, detalle,
     activo_afectado, evidencia, recomendacion, fecha_deteccion)
VALUES
    (%(escaneo_id)s, %(modulo_origen)s, %(categoria)s::categoria_riesgo,
     %(titulo)s, %(detalle)s, %(activo_afectado)s,
     %(evidencia)s::jsonb, %(recomendacion)s, %(fecha_deteccion)s)
"""


def parsear(reporte):
    """Reporte del scanner (dict) -> resumen con un hallazgo por nivel de severidad
    (no uno por subdominio), clasificado por el patrón de nombre encontrado.
    """
    dominio = reporte.get("dominio", "")
    fecha = reporte.get("fecha_escaneo")

    inseguros = sorted({
        sub
        for h in reporte.get("hallazgos", [])
        if h.get("modulo_origen") == MODULO_ORIGEN
        for sub in (h.get("evidencia") or {}).get("subdominios", [])
    })

    por_severidad = {"alto": [], "medio": []}
    for sub in inseguros:
        por_severidad[_clasificar(sub, dominio)].append(sub)

    hallazgos = [
        {
            "modulo_origen": MODULO_ORIGEN,
            "categoria": CATEGORIA,
            "severidad": severidad,
            "titulo": TITULOS[severidad],
            "detalle": (
                f"{len(subs)} subdominio(s) ({', '.join(subs[:5])}"
                f"{', …' if len(subs) > 5 else ''}) {DETALLES[severidad]}"
            ),
            "activo_afectado": f"{len(subs)} subdominio(s)",
            "evidencia": {"dominio": dominio, "subdominios": subs},
            "recomendacion": RECOMENDACION,
            "fecha_deteccion": fecha,
        }
        for severidad, subs in por_severidad.items()
        if subs
    ]

    return {
        "dominio": dominio,
        "fecha_escaneo": fecha,
        "total_inseguros": len(inseguros),
        "subdominios_inseguros": inseguros,
        # Fuentes que no respondieron: si crtsh está aquí, "0 inseguros" no es confiable
        "fuentes_no_disponibles": reporte.get("checks_no_disponibles", []),
        "hallazgos": hallazgos,
    }


def guardar(cursor, escaneo_id, hallazgos):
    """Inserta los hallazgos en la BD. `cursor` es un cursor DB-API (psycopg/psycopg2).

    No hace commit: el que llama controla la transacción (el escaneo y sus
    hallazgos deben guardarse juntos).
    """
    for fila in hallazgos:
        cursor.execute(INSERT_HALLAZGO, {
            **fila,
            "escaneo_id": escaneo_id,
            "evidencia": json.dumps(fila["evidencia"], ensure_ascii=False),
        })
    return len(hallazgos)


def _obtener_reporte(args):
    if args.entrada:
        with open(args.entrada, "r", encoding="utf-8") as archivo:
            return json.load(archivo)
    # Import perezoso: parsear() no necesita `requests`, solo correr el scanner.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "Subdominios"))
    from subdominios_tls_scanner import escanear
    return escanear(args.dominio)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Resume los subdominios inseguros listos para la BD.")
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

