# Horus-Collector: worker de Celery que ejecuta los módulos de recolección.
#
# Etapa 1: compila amass y subfinder (binarios de Go, sin dependencias).
#   - amass se fija en v4.2.0 porque el scanner de Subdominios usa su CLI v4
#     (`amass enum -passive -d ... -json ...`); la v5 cambió los argumentos.
#   - Compilar aquí (en lugar de bajar binarios) funciona igual en amd64 y en
#     arm64 (Mac con chip Apple).
FROM golang:1.24-bookworm AS herramientas
ENV CGO_ENABLED=0
# subfinder 2.17 exige Go >= 1.26 y esta imagen trae 1.24 con GOTOOLCHAIN=local:
# "auto" deja que Go descargue por sí solo la versión que pida cada herramienta.
ENV GOTOOLCHAIN=auto
RUN go install github.com/owasp-amass/amass/v4/...@v4.2.0 \
 && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0

# Etapa 2: imagen final, la misma base que la API del Backend.
FROM python:3.13-slim

# Usuario sin privilegios: los escaneos hacen peticiones a internet y no
# necesitan root.
RUN useradd --create-home --uid 10001 horus

COPY --from=herramientas /go/bin/amass /go/bin/subfinder /usr/local/bin/

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN chown -R horus:horus /app
USER horus

# Dos escaneos a la vez como máximo: cada uno lanza 5 módulos en paralelo.
CMD ["celery", "-A", "celery_app:celery_app", "worker", "--loglevel=INFO", "--concurrency=2"]