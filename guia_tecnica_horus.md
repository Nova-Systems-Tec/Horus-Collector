# Guía técnica de Horus

**Nova Systems — Reto ITESM-IKUSI — Seguridad Informática (Gpo 602)**

## 1. Propósito

Horus es una plataforma de monitoreo de superficie de ataque basada en inteligencia de fuentes abiertas (OSINT). A partir de un dominio autorizado, reconstruye la vista que tendría un atacante externo, la organiza por categoría de riesgo y la presenta como una calificación de 0 a 100 con hallazgos accionables. Esta guía describe su funcionamiento, arquitectura, modelo de calificación y despliegue.

## 2. Problema que resuelve

Las organizaciones suelen desconocer parte de lo que exponen en internet. Tres situaciones concentran el riesgo:

- **Activos olvidados:** subdominios, certificados y servicios que nadie administra.
- **Credenciales expuestas:** cuentas corporativas presentes en filtraciones públicas.
- **Configuración débil:** certificados por vencer, tecnologías desactualizadas y registros DNS incompletos.

## 3. Enfoque OSINT

Horus no interactúa con los sistemas del cliente de forma intrusiva: solo consulta información que ya es pública. Esto aporta cuatro ventajas:

- **Sin intrusión:** no requiere agentes, accesos ni ventanas de mantenimiento.
- **Vista externa:** muestra lo mismo que vería un atacante.
- **Rapidez:** un análisis completo se obtiene en cerca de un minuto.
- **Economía:** se apoya en fuentes públicas y software abierto.

## 4. Información que recolecta

| Módulo | Qué obtiene |
|---|---|
| DNS | Registros del dominio y su configuración |
| Subdominios y TLS | Subdominios descubiertos y estado de sus certificados |
| WHOIS / RDAP | Titularidad y datos de registro del dominio |
| Web fingerprint | Tecnologías y versiones publicadas por el sitio |
| Identidad y fugas | Cuentas asociadas al dominio y su aparición en filtraciones |

Cada módulo es independiente y se ejecuta de forma aislada: si una fuente no responde, el resto del análisis continúa y la fuente se reporta como no disponible. La arquitectura modular permite incorporar nuevas fuentes, por ejemplo inteligencia de dispositivos expuestos, sin modificar el resto del sistema.

## 5. Flujo operativo

1. **Autorizar:** el administrador registra el dominio que tiene permiso de analizar.
2. **Analizar:** el Collector ejecuta los módulos sobre el dominio.
3. **Calificar:** la API consolida los hallazgos y calcula la puntuación por categoría y total.
4. **Decidir:** el portal presenta el resultado, la prioridad de cada hallazgo y un reporte redactado.

## 6. Arquitectura

Horus se compone de cinco elementos que se despliegan como contenedores de un mismo `docker-compose.yml`.

| Componente | Tecnología | Función |
|---|---|---|
| Portal | React, Vite, nginx | Interfaz web; reenvía `/api` a la API |
| API | Python, FastAPI | Autenticación, dominios, escaneos, calificación y reportes |
| Base de datos | PostgreSQL 16 | Usuarios, dominios, escaneos, hallazgos y puntuaciones |
| Cola | Redis 7 | Comunicación entre la API y el Collector |
| Collector | Python, Celery | Orquesta los módulos OSINT y entrega un reporte consolidado |

El procesamiento sigue cuatro etapas: **recolecta** (módulos OSINT), **ordena** (normaliza hallazgos), **prioriza** (puntuación y severidad) y **muestra** (portal y reportes). El portal solo se comunica con la API; la API persiste en PostgreSQL y encola los escaneos en Redis; el worker del Collector los toma, consulta las fuentes públicas y devuelve el resultado.

Repositorios en la organización `Nova-Systems-Tec`: Horus-Backend (API, base de datos y orquestación), Horus-Collector (módulos y tarea de escaneo) y Horus-Frontend (portal).

## 7. Modelo de calificación

Los hallazgos se agrupan en cuatro categorías, cada una con una puntuación de 0 a 100:

| Categoría | Qué evalúa |
|---|---|
| Infraestructura | Subdominios, DNS y superficie publicada |
| Identidad digital | Titularidad, cuentas y correos asociados al dominio |
| Configuración | Certificados, tecnologías y buenas prácticas |
| Fugas de datos | Credenciales y datos del dominio en filtraciones públicas |

La puntuación total combina las categorías con **pesos ajustables**, de modo que cada organización puede priorizar lo que más le importa. El resultado se traduce a un nivel de riesgo de cuatro escalones, donde **Crítico** corresponde a una puntuación igual o superior a 80. El portal muestra el nivel mediante indicadores, medidor y contadores en el tablero.

## 8. Reporte redactado con IA

Horus genera un reporte en lenguaje natural para un dominio o para toda la red autorizada, pensado para quien debe decidir sin leer cada hallazgo.

- **Cifras calculadas por el sistema:** puntuaciones, conteos y severidades provienen del código, nunca del modelo; el modelo solo redacta la narrativa.
- **Privacidad:** antes de enviar información al modelo de lenguaje (Groq) se enmascaran los correos y se trunca el texto. Los datos viajan delimitados como información, no como instrucciones.
- **Continuidad:** si no hay clave de servicio o el proveedor no responde, se genera un reporte con plantilla equivalente y la respuesta indica cuál se usó.
- **Acceso:** disponible para los roles administrador y editor desde la sección Reportes. El reporte puede copiarse o descargarse en Markdown.

## 9. Seguridad y control de acceso

- **Solo observación:** los módulos consultan fuentes públicas; no explotan ni alteran sistemas.
- **Dominios autorizados:** únicamente se analizan dominios registrados explícitamente en el portal.
- **Autenticación:** contraseñas con bcrypt y sesiones con JWT firmado, de duración configurable.
- **Roles:** administrador, editor, usuario y solo lectura, con permisos diferenciados sobre dominios, escaneos y reportes.
- **Modelo de amenazas:** el diseño se evaluó con STRIDE (documento *Reporte de Threat Modeling de Horus*).

## 10. Despliegue

Todo el sistema se levanta con Docker Compose desde `Horus-Backend`, con los tres repositorios clonados como carpetas hermanas.

```bash
cp .env.example .env
docker compose up -d --build
docker compose exec api python setup_admin.py
```

| Puerto | Servicio |
|---|---|
| 8081 | Portal web |
| 8001 | API |
| 5433 | PostgreSQL |
| 6379 | Redis |

La configuración se define en `.env`: credenciales de base de datos, `JWT_SECRET`, `CORS_ORIGINS` y, de forma opcional, `HIBP_API_KEY` para la consulta de brechas y `GROQ_API_KEY` / `GROQ_MODEL` para el reporte con IA. El procedimiento detallado está en el *Manual de instalación de Horus*.

## 11. Integración con el entorno del cliente

Horus complementa, no reemplaza, las herramientas de seguridad existentes. Aporta la perspectiva externa que los controles internos (SIEM, escáneres de vulnerabilidades, EDR) no tienen, y su resultado puede consumirse por API. Ver también `posicionamiento_siem_xdr_soar.md`.

## 12. Modelo de costos y servicio

| Concepto | Monto |
|---|---|
| Inversión inicial (Capex) | USD 34,000 |
| Costo operativo anual (Opex) | USD 720 |

El servicio se ofrece por suscripción por dominio, con IKUSI y sus integradores como canal principal de comercialización.
