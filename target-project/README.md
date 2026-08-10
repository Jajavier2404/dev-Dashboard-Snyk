# target-project/

**Este es el proyecto que Snyk analiza.** Es un proyecto de demostración con dependencias que tienen CVEs públicos conocidos, usado por el DevSecOps Dashboard para mostrar hallazgos.

El resto del repositorio (`backend/`, `frontend/`, `scripts/`, etc.) es **el código del propio dashboard** y **NO es target de Snyk** — son herramientas que muestran las métricas, no la aplicación analizada.

## Para el plugin de Snyk en VS Code

El workspace está configurado en `.vscode/settings.json` con:

```json
"snyk.scan.implicitProjectFolder": "target-project"
```

Esto hace que Snyk escanee **solo este directorio**, ignorando `backend/` y `frontend/`. Si abres el workspace desde la raíz del repo, el plugin sabrá automáticamente qué escanear.

## Estructura

```
target-project/
├── package.json          # Dependencias JS con CVEs (npm test)
├── requirements.txt      # Dependencias Python con CVEs (pip install)
├── node_modules/         # Instalado por npm install (necesario para Snyk)
└── .snyk                # Policy específica de este proyecto
```

## Dependencias con CVEs conocidos (demostración)

### JavaScript (npm)

| Paquete | Versión | CVE típico | Severidad |
|---|---|---|---|
| lodash | 4.17.20 | CVE-2021-23337 (command injection) | High |
| axios | 0.21.1 | CVE-2021-3749 (ReDoS) | High |
| minimist | 1.2.5 | CVE-2021-44906 (Prototype Pollution) | Critical |
| handlebars | 4.7.6 | CVE-2021-23369 (RCE) | Critical |
| js-yaml | 3.13.1 | CVE-2020-7598 (Prototype Pollution) | Medium |
| marked | 1.1.1 | CVE-2021-21388 (ReDoS) | Medium |
| elliptic | 6.5.4 | CVE-2024-48948 (key recovery) | High |
| follow-redirects | 1.14.8 | CVE-2022-0155 (Information Exposure) | Medium |

### Python (pip)

| Paquete | Versión | CVE típico | Severidad |
|---|---|---|---|
| flask | 3.0.3 | múltiples | Medium |
| jinja2 | 3.1.4 | CVE-2024-22195 (XSS) | Medium |
| cryptography | 42.0.4 | CVE-2024-26130 (NULL deref) | High |
| pyjwt | 2.8.0 | CVE-2024-53861 (algorithm confusion) | Medium |
| django | 4.2.11 | múltiples | Medium |
| werkzeug | 3.0.3 | CVE-2024-34069 (debugger bypass) | High |
| aiohttp | 3.9.5 | CVE-2024-23829 (memory leak) | High |
| sqlalchemy | 2.0.30 | CVE-2019-7164 (SQL injection) | Low |

> ⚠️ **NO usar en producción**. Este proyecto es solo para demostrar las capacidades de Snyk.

## Cómo se ejecuta Snyk aquí

```bash
# Desde la raíz del repo (escanea todo, pero el .snyk excluye lo que no es target)
snyk test --all-projects

# Solo este proyecto (recomendado)
cd target-project
snyk test

# Solo JS
snyk test --all-projects

# Solo Python
snyk test --file=requirements.txt

# Monitor continuo (sube el SBOM a Snyk.io)
snyk monitor
```
