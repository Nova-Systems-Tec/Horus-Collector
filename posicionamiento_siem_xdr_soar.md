# Posicionamiento de la Plataforma OSINT frente a SIEM, XDR y SOAR

**Reto ITESM-IKUSI — Seguridad Informática (Gpo 602)**
**Historia de backlog:** "Posicionamiento frente a SIEM/XDR/SOAR (diagrama + texto)"

## 1. Qué es cada tecnología

| Tecnología | Qué hace | Dónde mira |
|---|---|---|
| **SIEM** (Security Information and Event Management) | Recolecta y correlaciona logs y eventos de seguridad de muchas fuentes para detectar anomalías y generar alertas | **Hacia adentro**: firewalls, servidores, endpoints, aplicaciones de la organización |
| **XDR** (Extended Detection and Response) | Extiende la detección y respuesta a través de endpoints, red, correo y nube, unificando la telemetría en una sola vista correlacionada | **Hacia adentro**: la misma infraestructura, pero con telemetría más profunda y unificada |
| **SOAR** (Security Orchestration, Automation and Response) | Automatiza y orquesta la respuesta a incidentes: playbooks, tickets, bloqueos, notificaciones | **Sobre las alertas** que ya generaron el SIEM/XDR |

Las tres operan **dentro del perímetro de la organización**: analizan lo que ya está pasando en su propia infraestructura.

## 2. Dónde entra nuestra plataforma

Nuestra plataforma es **OSINT de superficie de ataque**: monitorea lo que es visible **desde fuera** — subdominios expuestos, certificados TLS, registros DNS/WHOIS, fugas de credenciales, fingerprinting de servicios públicos. Es inteligencia que SIEM/XDR no generan, porque ellos no miran hacia afuera de la red de la organización.

**No reemplaza, no duplica, no compite con SIEM/XDR/SOAR.** Es una fuente de inteligencia externa adicional que los alimenta.

## 3. Punto de integración concreto

El módulo de **alertas** de nuestra arquitectura (ya definido desde Fase 1) expone un **webhook saliente**: cuando el motor de score detecta un hallazgo de riesgo alto (ej. un subdominio olvidado con TLS vencido, una credencial filtrada), envía un evento estructurado (JSON) a esa URL.

Esa URL puede ser la de un conector de ingesta de un SIEM real (Splunk, Microsoft Sentinel, Wazuh, etc.). Una vez ahí:

1. El **SIEM** correlaciona ese hallazgo externo con la telemetría interna (¿ese subdominio apunta a un servidor que también aparece en los logs internos?).
2. El **XDR** lo suma a su vista unificada de endpoints/red si el hallazgo señala un activo gestionado.
3. El **SOAR** puede disparar un playbook automático (abrir un ticket, notificar al equipo, revocar un certificado) a partir de esa alerta correlacionada.

```
┌─────────────────────────┐
│   Plataforma OSINT       │
│  (nuestro proyecto)      │
│                          │
│  Módulos OSINT →         │
│  Motor de Score →        │
│  Alertas                 │
└───────────┬──────────────┘
            │ Webhook (JSON)
            ▼
┌─────────────────────────┐        ┌──────────────────────────┐
│         SIEM             │◄──────┤  Telemetría interna        │
│  Correlación de eventos  │        │  (logs, firewalls,         │
│                          │        │   endpoints, apps)          │
└───────────┬──────────────┘        └──────────────┬───────────┘
            │                                        │
            ▼                                        ▼
┌─────────────────────────┐        ┌──────────────────────────┐
│         SOAR              │        │           XDR             │
│  Orquesta la respuesta:  │        │  Detección y respuesta     │
│  ticket, bloqueo, aviso  │        │  unificada (endpoint/red)  │
└─────────────────────────┘        └──────────────────────────┘
```
*(Ver también `diagrama_siem_xdr_soar.png` para la versión gráfica.)*

## 4. Conclusión para la presentación

> "Nuestra plataforma no es un SIEM, ni un XDR, ni un SOAR — es una fuente de inteligencia externa sobre la superficie de ataque que ninguno de los tres puede ver por sí solo, porque todos miran hacia adentro. El punto de integración es el webhook de alertas que ya diseñamos desde la Fase 1: ahí es donde nuestros hallazgos entran al ecosistema de un SOC real."

**Alcance confirmado con el equipo:** documentar la relación (no implementar integración real), por ser lo adecuado para el alcance del reto.
