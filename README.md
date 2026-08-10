# 🛡️ DevSecOps Dashboard — Shift-Left Security Metrics

> Plataforma de visualización de métricas de seguridad del software integrada con **Snyk**, diseñada para exponer cómo DevSecOps y el principio **Shift-Left** mitigan riesgos legales, brechas de datos y vulnerabilidades críticas en fases tempranas del SDLC.

---

## 📚 1. ¿Qué es este software?

**DevSecOps Dashboard** es una herramienta de visualización de métricas de seguridad que integra el análisis de composición de software (**SCA**) mediante **Snyk** dentro de un pipeline CI/CD siguiendo la filosofía **DevSecOps**.

Su objetivo principal es **demostrar con datos y visualizaciones** que:

- La seguridad aplicada en **fases tempranas** del desarrollo (Shift-Left) reduce costes hasta **100x** comparado con detección en producción.
- La integración de herramientas como **Snyk** en el SDLC permite **mitigar riesgos legales** (licencias restrictivas), **brechas de datos** (CVEs críticos explotables) y **vulnerabilidades críticas** antes de que lleguen a producción.
- Las **métricas de seguridad** son tan importantes como las métricas funcionales: MTTR, Security Score, Shift-Left Coverage y SBOM son hoy requisitos en normativas como **NIS2**, **EO 14028** y **EU Cyber Resilience Act**.

---

## 🎯 2. ¿Qué hace el software?

### 2.1 Capacidades principales

| Módulo | Función |
|---|---|
| **KPIs de seguridad** | Muestra Security Score (0-100), vulnerabilidades abiertas, MTTR, Shift-Left Coverage y compliance de licencias |
| **Distribución por severidad** | Gráfico doughnut con CVEs clasificados en Critical / High / Medium / Low |
| **Tendencia temporal** | Evolución de vulnerabilidades en los últimos 6 meses (mejora continua del equipo) |
| **Pipeline Shift-Left** | 7 fases del SDLC (Plan → Operate) con herramientas, findings y gates de seguridad |
| **Análisis de licencias** | Distribución de licencias (Permissive / Copyleft / Restrictive) con riesgo legal |
| **SBOM** | Software Bill of Materials en formato CycloneDX |
| **Tabla de CVEs** | Lista filtrable de vulnerabilidades con CVE-ID, CVSS, fix disponible y fase de detección |

### 2.2 Integración con Snyk

El backend ejecuta **`snyk test --json --all-projects`** sobre el proyecto `target-project/` que contiene dependencias con CVEs conocidos. Cuando Snyk CLI no está disponible o autenticado, el sistema genera **datos sintéticos basados en CVEs públicos reales** (CVE-2020-8203, CVE-2021-44906, etc.) para que el dashboard siempre sea presentable.

---

## 🔍 3. ¿Qué es Snyk y cómo se mide?

### 3.1 ¿Qué es Snyk?

**Snyk** es una plataforma de seguridad para desarrolladores que detecta vulnerabilidades en:

- 📦 **Dependencias de código abierto** (SCA — Software Composition Analysis)
- 🐳 **Imágenes de contenedores** (Docker, OCI)
- ☁️ **Infraestructura como código** (Terraform, Kubernetes, CloudFormation)
- 📝 **Código fuente** (SAST)
- ⚖️ **Licencias** (compliance legal)

Snyk mantiene su propia **base de datos de vulnerabilidades** (Snyk Vulnerability Database) que cruza información con **NVD**, **GitHub Security Advisories**, **CVE** y **proyectos open source**. Cuando se publica un nuevo CVE, Snyk lo correlaciona con paquetes en ecosistemas como npm, PyPI, Maven, Go, etc.

### 3.2 ¿Cómo mide Snyk la seguridad?

Snyk utiliza múltiples dimensiones para evaluar la seguridad de un proyecto:

#### A. **CVSS (Common Vulnerability Scoring System)**
Puntuación de 0.0 a 10.0 que mide la severidad técnica de una vulnerabilidad:
- **9.0 – 10.0** → Critical (RCE, deserialization, authentication bypass)
- **7.0 – 8.9** → High (SSRF, SQL injection, privilege escalation)
- **4.0 – 6.9** → Medium (XSS stored, CSRF, information disclosure)
- **0.1 – 3.9** → Low (information leak minor, DoS limitado)

#### B. **Exploit Maturity (Madurez del exploit)**
Indica si existe un exploit público funcional:
- 🔴 **Mature** → exploits automatizados en herramientas como Metasploit
- 🟠 **Functional** → exploits publicados y probados
- 🟡 **Proof of Concept** → existe PoC pero no exploit funcional
- � **No known exploit** → vulnerabilidad teórica

#### C. **Fix Availability (Disponibilidad de parche)**
- ✅ **Upgradeable** → existe versión que corrige la vulnerabilidad
- � **Patchable** → existe parche sin upgrade (snyk-fix)
- � **No remediation** → no hay fix; requiere mitigación o reemplazo

#### D. **Reachability (Alcance)**
Análisis estático que determina si el código de la aplicación **realmente invoca** la función vulnerable. Una CVE en una dependencia que no se usa no es explotable → Snyk lo marca como **"Not exploitable"**.

#### E. **License Compliance**
Detección de licencias con riesgo legal:
- 🟢 **Permissive** (MIT, Apache-2.0, BSD) → OK
- 🟡 **Weak Copyleft** (LGPL) → requiere revisión
- 🔴 **Strong Copyleft** (GPL, AGPL) → **bloqueante** para software comercial

### 3.3 Comandos clave de Snyk CLI

```bash
# Autenticación
snyk auth                              # abre el navegador para autenticarte
snyk whoami                            # verifica la cuenta activa

# Análisis de dependencias (SCA)
snyk test                              # escanea el proyecto actual
snyk test --all-projects               # escanea todos los proyectos (monorepo)
snyk test --json                       # salida en JSON para CI/CD
snyk test --severity-threshold=high    # falla solo si hay >= high

# Monitor continuo
snyk monitor                           # sube el SBOM a Snyk.io para alertas de nuevos CVEs

# Imágenes de contenedor
snyk container test python:3.8-slim    # escanea imagen Docker
snyk container monitor <registry/image>

# Infrastructure as Code
snyk iac test                          # escanea Terraform/K8s/CloudFormation

# Licencias
snyk licenses                          # listado de todas las licencias detectadas

# Seguridad del propio código
snyk code test                         # SAST (análisis estático de código)
```

### 3.4 Métricas que calcula nuestro dashboard a partir de Snyk

| Métrica | Fórmula | Significado |
|---|---|---|
| **Security Score** | `100 - 12×critical - 6×high - 2×medium - 0.5×low` | Puntuación global del proyecto (0-100) |
| **Total Vulnerabilities** | Conteo total de CVEs abiertos | Magnitud del riesgo |
| **MTTR (Mean Time To Remediate)** | `Σ(tiempo_fix - tiempo_detección) / N` | Velocidad de respuesta del equipo |
| **Shift-Left Coverage** | `% de vulnerabilidades detectadas antes de Release` | Eficacia del enfoque temprano |
| **License Compliance** | `% de dependencias con licencias aprobadas` | Riesgo legal |
| **SBOM Completeness** | `componentes_documentados / componentes_totales` | Madurez del inventario |

---

## 🏗 4. Arquitectura

```
┌─────────────────────────────────────────────────────────────────────┐
│                         USUARIO / PRESENTACIÓN                       │
└─────────────────────────────┬───────────────────────────────────────┘
                              │ HTTP
                              ▼
┌─────────────────────────────────────────────────────────────────────┐
│   Frontend (HTML + CSS + Chart.js)                                  │
│   - Dashboard dark/glassmorphism                                     │
│   - 6 KPIs · 7 fases pipeline · Gráficos · Tabla CVE                │
│   - Auto-refresh · Filtros por severidad                            │
└─────────────────────────────┬───────────────────────────────────────┘
                              │ fetch /api/*
                              ▼
�─────────────────────────────────────────────────────────────────────┐
│   Backend (Python + FastAPI)                                        │
│   ┌────────────────┐    ┌──────────────────────────┐               │
│   │  SnykService   │───▶│  run_snyk() subprocess    │               │
│   │  - summary()   │    │  → snyk test --json       │               │
│   │  - vulns()     │    └──────────────────────────┘               │
│   │  - licenses()  │             │ fallback                          │
│   │  - shiftleft() │             ▼                                   │
│   │  - trend()     │    ┌──────────────────────────┐               │
│   │  - sbom()      │    │  Datos sintéticos CVEs   │               │
│   └────────────────�    │  públicos (determinista) │               │
│                          └──────────────────────────┘               │
└─────────────────────────────────────────────────────────────────────┘
                              ▲
                              │ CI/CD pipeline
                              │
┌────────────────┬───────────┴───────────┬───────────────────────────┐
│  GitHub Actions│   GitLab CI           │   Pipeline Simulator       │
│  (.github/     │   (.gitlab-ci.yml)    │   (scripts/                │
│   workflows/)  │                       │    pipeline_simulator.py) │
└────────────────┴───────────────────────┴───────────────────────────┘
                              │
                              ▼
                    ┌────────────────────┐
                    │  Snyk CLI + Cloud  │
                    │  - Snyk.io API     │
                    │  - Vulnerability DB│
                    └────────────────────┘
```

---

## 🚀 5. Cómo usar el software

### 5.1 Arranque rápido (modo demo)

```bash
cd devsecops-dashboard
./start.sh
```

Abrir **http://localhost:8000**.

El dashboard arranca en **modo demo** con datos sintéticos basados en CVEs públicos. No requiere credenciales.

### 5.2 Activar Snyk real (datos en vivo)

> ⚠️ **Snyk es un servicio cloud. La autenticación es OBLIGATORIA para escaneos reales.** Sin token, ningún escaneo de Snyk funciona (es por diseño).

```bash
# 1. Instalar Snyk CLI
./scripts/install-snyk.sh
# o manualmente:
npm install -g snyk

# 2. Autenticar (necesitas cuenta en https://snyk.io — gratuita)
snyk auth
# → te abrirá el navegador para vincular tu cuenta y obtener el token

# 3. Verificar autenticación
snyk whoami    # debe mostrar tu email/org

# 4. Instalar deps en target-project (si no lo hiciste)
cd target-project
npm install
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cd ..

# 5. Reiniciar dashboard
./start.sh
```

Cuando Snyk CLI está autenticado, el badge superior cambia a **"Snyk CLI · Datos en vivo"** y el dashboard ejecuta `snyk test` real sobre `target-project/`.

**Alternativa con variable de entorno** (ideal para CI/CD):
```bash
export SNYK_TOKEN="<tu-token-de-https://app.snyk.io/account>"
```

### 5.3 Simular el pipeline completo

```bash
# Ver las 7 fases del SDLC ejecutándose con sus herramientas
python3 scripts/pipeline_simulator.py

# Solo una fase específica
python3 scripts/pipeline_simulator.py --phase build

# Salida JSON para integrar en CI
python3 scripts/pipeline_simulator.py --json > pipeline-result.json
```

Esto ejecuta cada fase del SDLC (Plan → Operate) y muestra qué herramientas se invocan, qué se detecta y qué gates se aplican. **Es la pieza central para la exposición.**

### 5.4 Desplegar el pipeline en CI/CD

#### GitHub Actions
1. Sube el repo a GitHub.
2. En **Settings → Secrets → Actions**, agrega `SNYK_TOKEN` con tu token de https://app.snyk.io/account.
3. El pipeline corre automáticamente en cada push.

#### GitLab CI
1. Sube el repo a GitLab.
2. En **Settings → CI/CD → Variables**, agrega `SNYK_TOKEN` (Masked + Protected).
3. El pipeline corre automáticamente.

### 5.5 Plugin de Snyk en VS Code — Estructura del workspace

> ⚠️ **Si viste el error "Failed to get dependencies for all 3 potential projects" en el plugin de VS Code**, esto se debe a que Snyk intenta escanear **todos los `package.json` y `requirements.txt`** desde la raíz del workspace, incluyendo los del dashboard (`backend/requirements.txt`). El proyecto ya está configurado para resolver esto.

**Cómo está configurado el workspace:**

1. **`.vscode/settings.json`** le dice al plugin de Snyk que escanee **solo `target-project/`**:
   ```json
   "snyk.scan.implicitProjectFolder": "target-project"
   ```

2. **`target-project/` es un proyecto Snyk autocontenido:**
   - Tiene su propio `node_modules/` instalado (`npm install`)
   - Tiene su propio `.venv/` con deps Python (`pip install -r requirements.txt`)
   - Tiene su propio `.snyk` con policies

3. **El `backend/` y `frontend/` NO son targets de Snyk:**
   - `backend/` es el código del propio dashboard (herramienta de visualización)
   - `frontend/` es HTML/CSS/JS estático (sin deps externas)
   - El `.snyk` raíz excluye explícitamente estos directorios

**Qué hacer si abres el workspace desde la raíz:**

```bash
# 1. Instalar deps del target (una sola vez)
cd target-project
npm install
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 2. Autenticar Snyk (NECESARIO para que el plugin funcione)
snyk auth
# → te pedirá ir a https://app.snyk.io/account a copiar el token

# 3. Reiniciar VS Code → el plugin detectará target-project/
```

**¿Por qué Snyk pide autenticación?**

Snyk es un servicio cloud. Para detectar vulnerabilidades consulta su **base de datos de vulnerabilidades** (que cruza NVD, GitHub Security Advisories, CVEs, etc.). Sin autenticación, **ningún escaneo de Snyk puede funcionar** — esto es por diseño, no un bug.

Si no quieres/ puedes autenticarte:
- Usa el **modo demo del dashboard** (datos sintéticos realistas)
- Usa el **pipeline simulator** (`scripts/pipeline_simulator.py`)
- Para la exposición, ambos son suficientes y no requieren credenciales

**Configuración manual del plugin de VS Code** (si la del workspace no se aplica):

1. Abre VS Code en la raíz del repo
2. Click en el icono de Snyk en la barra lateral
3. Click en �️ (settings) del panel de Snyk
4. Busca "**Snyk: Scan Implicity Project Folder**" y configúralo a: `target-project`
5. Busca "**Snyk: Severity Threshold**" y configúralo a: `medium`
6. El plugin ahora solo escaneará `target-project/`

---

## 📊 6. Estructura del proyecto

```
devsecops-dashboard/
├── backend/
│   ├── main.py                 # API FastAPI + servicio Snyk
│   └── requirements.txt        # NO escaneado por Snyk (es el dashboard, no target)
├── frontend/
│   ├── index.html              # Dashboard
│   ├── styles.css              # Estética dark + glassmorphism
│   └── app.js                  # Lógica + Chart.js
├── target-project/             # ⭐ Proyecto Snyk (autocontenido)
│   ├── package.json            # Deps JS con CVEs (npm install requerido)
│   ├── requirements.txt        # Deps Python con CVEs (pip install requerido)
│   ├── node_modules/           # Instalado
│   ├── .venv/                  # Instalado
│   ├── .snyk                   # Policy específica
│   └── README.md               # Explica qué escanea Snyk aquí
├── .vscode/
│   └── settings.json           # ⭐ Configura el plugin para escanear solo target-project/
├── scripts/
│   ├── pipeline_simulator.py   # ⭐ Simulador del pipeline Shift-Left
│   └── install-snyk.sh         # Instalador automático de Snyk CLI
├── .github/
│   └── workflows/
│       └── devsecops.yml       # ⭐ Pipeline GitHub Actions con Snyk
├── .gitlab-ci.yml              # ⭐ Pipeline GitLab CI con Snyk
├── .snyk                       # ⭐ Policy file: severidad, ignores, exclusions
├── .gitignore
├── start.sh
└── README.md                   # este archivo
```

---

## 🎤 7. Guion de exposición (10-15 min)

### Slide 1 — Contexto y problema
> "El coste de arreglar una vulnerabilidad encontrada en producción puede ser **30 a 100 veces mayor** que si se detecta en desarrollo. La seguridad no puede seguir siendo un gate al final: hay que **Shift-Left**."

### Slide 2 — DevSecOps
> "DevSecOps integra seguridad en cada fase del SDLC. No como auditoría final, sino como **gates automatizados** que bloquean builds problemáticos antes de que se propaguen."

### Slide 3 — Demo en vivo
> 1. `./start.sh` → abrir http://localhost:8000
> 2. Mostrar KPIs: Security Score, vulnerabilidades, MTTR, Shift-Left Coverage.
> 3. Mostrar tabla de CVEs con CVSS, fix disponible, fase de detección.
> 4. Mostrar pipeline: 7 fases con herramientas, findings y gates.

### Slide 4 — Snyk en detalle
> "Snyk es la herramienta de SCA líder. Mide con **CVSS**, **Exploit Maturity**, **Reachability** y **Fix Availability**. Calcula el riesgo real, no solo el CVE nominal."

### Slide 5 — Pipeline Shift-Left
> Ejecutar `python3 scripts/pipeline_simulator.py` y explicar:
> - **Plan**: threat modeling
> - **Code**: secret scanning + SAST
> - **Build**: Snyk Open Source
> - **Test**: container + IaC + DAST
> - **Release**: license + SBOM
> - **Deploy**: gates
> - **Operate**: monitor continuo

### Slide 6 — Cierre
> "La pregunta no es **'¿podemos permitirnos DevSecOps?'** sino **'¿podemos permitirnos NO tenerlo?'**. Una brecha promedio cuesta **$4.45M** (IBM 2023). Shift-Left reduce ese riesgo de forma medible."

---

## 📚 8. Referencias y normativas

- [Snyk Documentation](https://docs.snyk.io)
- [NIST CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [EU Cyber Resilience Act](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act)
- [NIST SP 800-218 (Secure Software Development Framework)](https://csrc.nist.gov/Projects/ssdf)
- [Executive Order 14028 (Improving the Nation's Cybersecurity)](https://www.whitehouse.gov/wp-content/uploads/2024/02/M-24-04-Update-to-Existing-Background-Check-Requirement-for-Existing-Federal-Employees-and-Federal-Applicants-and-New-Hire-Federal-Employees.pdf)
- [NIS2 Directive](https://www.enisa.europa.eu/topics/nis-directive)

---

## 🧪 9. Datos técnicos relevantes para defensa

Si te preguntan en la exposición:

- **¿Por qué Snyk y no OWASP Dependency-Check?** Snyk tiene DB propia más actualizada, integra reachability analysis y ofrece fix automático. OWASP es buena pero menos accionable.
- **¿Qué pasa si Snyk no está autenticado?** El dashboard usa datos sintéticos basados en CVEs públicos para que la presentación sea siempre posible. Al autenticar, los datos vienen de `snyk test` real.
- **¿Es seguro subir el SBOM a Snyk.io?** Sí, Snyk cumple SOC2 Type II, ISO 27001 y GDPR. Para empresas con restricciones, Snyk también tiene self-hosted (Snyk Broker).
- **¿Por qué CVSS 9.8 es crítico?** CVSS ≥ 9.0 indica RCE, deserialization, o auth-bypass con exploit público. Es la prioridad #1.

---

## ✅ 10. Checklist para la exposición

- [ ] `./start.sh` → dashboard cargado
- [ ] `python3 scripts/pipeline_simulator.py` → ejecutado
- [ ] Mostrar `.github/workflows/devsecops.yml` → hablar del pipeline real
- [ ] Mostrar `.snyk` → hablar de policies declarativas
- [ ] Mostrar tabla de CVEs → señalar CVSS, fix, exploit maturity
- [ ] Mostrar gráfico de tendencia → mejora continua del equipo
- [ ] Mostrar pipeline visual → 7 fases con sus herramientas

**Todo listo para exponer.** 🚀
