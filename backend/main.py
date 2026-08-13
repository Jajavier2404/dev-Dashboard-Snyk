"""
DevSecOps Dashboard - Backend
Sirve el frontend y expone la API de métricas que alimenta el dashboard.

Estrategia de datos:
1. Intenta ejecutar `snyk test` real sobre target-project/ si Snyk CLI está disponible.
2. Si Snyk no está disponible o falla (sin auth), genera datos sintéticos realistas
   basados en CVEs conocidos para que el dashboard siempre se pueda presentar.

Arquitectura:
- /api/summary          -> KPIs globales + score de seguridad
- /api/vulnerabilities  -> Lista detallada de CVEs encontrados
- /api/licenses         -> Distribución de licencias (restrictivas vs permisivas)
- /api/shiftleft        -> Métricas del pipeline (detección temprana)
- /api/severity         -> Distribución por severidad (Critical/High/Medium/Low)
- /api/trend            -> Evolución temporal de vulnerabilidades
- /api/pipeline         -> Estado de cada fase del SDLC con gates de seguridad
- /api/sbom             -> Software Bill of Materials resumen
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT / "frontend"
DATA_DIR = ROOT / "data"
TARGET_PROJECT = ROOT / "target-project"

# Ruta configurable del proyecto a escanear.
# Por defecto usa target-project/ (demo), pero se puede cambiar a MovieHub o cualquier otro.
# Prioridad: SNYK_TARGET_DIR env var > archivo data/current-project.txt > target-project/
_env_target = os.environ.get("SNYK_TARGET_DIR")
_file_target = DATA_DIR / "current-project.txt"
if _env_target:
    TARGET_PROJECT = Path(_env_target).resolve()
    print(f"[CONFIG] Proyecto a escanear (env): {TARGET_PROJECT}")
elif _file_target.exists():
    _configured = _file_target.read_text().strip()
    if _configured and Path(_configured).exists():
        TARGET_PROJECT = Path(_configured).resolve()
        print(f"[CONFIG] Proyecto a escanear (config): {TARGET_PROJECT}")

# Asegurar carpetas
DATA_DIR.mkdir(exist_ok=True)


# ---------------------------------------------------------------------------
# Modelos
# ---------------------------------------------------------------------------
class SeverityDistribution(BaseModel):
    critical: int
    high: int
    medium: int
    low: int


class SummaryResponse(BaseModel):
    total_vulnerabilities: int
    security_score: int  # 0-100
    dependencies_scanned: int
    critical_open: int
    high_open: int
    mtt_remediate_hours: float | None = None  # None = no data real disponible
    shift_left_coverage: int | None = None    # None = no data real disponible
    licenses_total: int | None = None
    licenses_compliant: int | None = None
    severity: SeverityDistribution
    snyk_status: str  # "real" | "synthetic"
    last_scan: str
    project_name: str
    source_file: str | None = None  # nombre del JSON activo (moviehub-scan.json, etc.)


# ---------------------------------------------------------------------------
# Servicio Snyk
# ---------------------------------------------------------------------------
class SnykService:
    """Encapsula la invocación de Snyk CLI con fallback a datos sintéticos."""

    SEVERITY_ORDER = ["critical", "high", "medium", "low"]

    # Datos sintéticos realistas, basados en CVEs públicos conocidos
    SYNTHETIC_VULNS = [
        # CRITICAL
        {
            "id": "SNYK-JS-NODESERIALIZE-1567920",
            "package": "node-serialize",
            "version": "0.0.4",
            "severity": "critical",
            "cvss": 9.8,
            "title": "Deserialization of Untrusted Data (RCE)",
            "fixedIn": "0.0.5",
            "exploitMaturity": "Functional",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "MIT",
            "cve": ["CVE-2017-16137"],
            "phase": "Dependencies",
            "introduced": "2024-01-12",
        },
        {
            "id": "SNYK-JS-LODASH-590103",
            "package": "lodash",
            "version": "4.17.15",
            "severity": "critical",
            "cvss": 9.1,
            "title": "Prototype Pollution in lodash",
            "fixedIn": "4.17.21",
            "exploitMaturity": "Proof of Concept",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "MIT",
            "cve": ["CVE-2020-8203"],
            "phase": "Dependencies",
            "introduced": "2023-11-04",
        },
        {
            "id": "SNYK-PYTHON-PYJWT-1740206",
            "package": "pyjwt",
            "version": "1.5.3",
            "severity": "critical",
            "cvss": 9.0,
            "title": "Algorithm confusion with public keys",
            "fixedIn": "2.4.0",
            "exploitMaturity": "Mature",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "MIT",
            "cve": ["CVE-2022-29217"],
            "phase": "Dependencies",
            "introduced": "2024-02-20",
        },
        # HIGH
        {
            "id": "SNYK-JS-AXIOS-1745053",
            "package": "axios",
            "version": "0.18.0",
            "severity": "high",
            "cvss": 7.4,
            "title": "SSRF in axios via proxy URL",
            "fixedIn": "0.21.1",
            "exploitMaturity": "Proof of Concept",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "MIT",
            "cve": ["CVE-2020-28168"],
            "phase": "Dependencies",
            "introduced": "2023-08-15",
        },
        {
            "id": "SNYK-JS-REQUEST-174183",
            "package": "request",
            "version": "2.83.0",
            "severity": "high",
            "cvss": 7.5,
            "title": "SSRF via Host header redirect",
            "fixedIn": "2.85.0",
            "exploitMaturity": "Functional",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "Apache-2.0",
            "cve": ["CVE-2020-8178"],
            "phase": "Dependencies",
            "introduced": "2024-01-30",
        },
        {
            "id": "SNYK-PYTHON-PYTHON-3112155",
            "package": "pillow",
            "version": "5.0.0",
            "severity": "high",
            "cvss": 8.1,
            "title": "Heap buffer overflow in PIL",
            "fixedIn": "10.0.1",
            "exploitMaturity": "Proof of Concept",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "HPND",
            "cve": ["CVE-2023-44271"],
            "phase": "Image Build",
            "introduced": "2023-12-01",
        },
        {
            "id": "SNYK-PYTHON-DJANGO-1749113",
            "package": "django",
            "version": "2.0",
            "severity": "high",
            "cvss": 7.2,
            "title": "SQL Injection via crafted queryset",
            "fixedIn": "2.2.28",
            "exploitMaturity": "Functional",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "BSD-3-Clause",
            "cve": ["CVE-2021-44420"],
            "phase": "Dependencies",
            "introduced": "2024-03-08",
        },
        {
            "id": "SNYK-PYTHON-CRYPTOGRAPHY-3171278",
            "package": "cryptography",
            "version": "2.3",
            "severity": "high",
            "cvss": 7.5,
            "title": "NULL pointer dereference in PKCS7",
            "fixedIn": "39.0.1",
            "exploitMaturity": "No known exploit",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "Apache-2.0 / BSD-3-Clause",
            "cve": ["CVE-2023-23931"],
            "phase": "Dependencies",
            "introduced": "2024-01-05",
        },
        {
            "id": "SNYK-PYTHON-PARAMIKO-1748905",
            "package": "paramiko",
            "version": "2.4.0",
            "severity": "high",
            "cvss": 8.0,
            "title": "Authentication bypass via crafted RSA key",
            "fixedIn": "2.10.1",
            "exploitMaturity": "Proof of Concept",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "LGPL-2.1",
            "cve": ["CVE-2021-22887"],
            "phase": "Dependencies",
            "introduced": "2023-10-12",
        },
        # MEDIUM
        {
            "id": "SNYK-JS-HANDLEBARS-1747581",
            "package": "handlebars",
            "version": "4.1.2",
            "severity": "medium",
            "cvss": 5.3,
            "title": "Arbitrary code execution via template",
            "fixedIn": "4.7.7",
            "exploitMaturity": "No known exploit",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "MIT",
            "cve": ["CVE-2021-23369"],
            "phase": "Dependencies",
            "introduced": "2024-02-14",
        },
        {
            "id": "SNYK-JS-JSYAML-1739952",
            "package": "js-yaml",
            "version": "3.13.1",
            "severity": "medium",
            "cvss": 5.5,
            "title": "Prototype Pollution in js-yaml",
            "fixedIn": "3.13.2",
            "exploitMaturity": "No known exploit",
            "isUpgradable": True,
            "isPatchable": True,
            "license": "MIT",
            "cve": ["CVE-2020-7598"],
            "phase": "Dependencies",
            "introduced": "2024-01-22",
        },
        {
            "id": "SNYK-JS-MINIMIST-1584367",
            "package": "minimist",
            "version": "1.2.0",
            "severity": "medium",
            "cvss": 5.6,
            "title": "Prototype Pollution",
            "fixedIn": "1.2.6",
            "exploitMaturity": "Functional",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "MIT",
            "cve": ["CVE-2021-44906"],
            "phase": "Dependencies",
            "introduced": "2023-12-19",
        },
        {
            "id": "SNYK-JS-MARKED-1745939",
            "package": "marked",
            "version": "0.7.0",
            "severity": "medium",
            "cvss": 5.4,
            "title": "ReDoS in marked.js",
            "fixedIn": "1.1.1",
            "exploitMaturity": "No known exploit",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "MIT",
            "cve": ["CVE-2021-21388"],
            "phase": "Dependencies",
            "introduced": "2024-03-01",
        },
        {
            "id": "SNYK-PYTHON-NLTK-1740439",
            "package": "nltk",
            "version": "3.4",
            "severity": "medium",
            "cvss": 5.3,
            "title": "Insecure deserialization",
            "fixedIn": "3.6.6",
            "exploitMaturity": "No known exploit",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "Apache-2.0",
            "cve": ["CVE-2021-3828"],
            "phase": "Dependencies",
            "introduced": "2024-02-08",
        },
        # LOW
        {
            "id": "SNYK-JS-ANSIREGEX-1583908",
            "package": "ansi-regex",
            "version": "3.0.0",
            "severity": "low",
            "cvss": 3.7,
            "title": "ReDoS in ansi-regex",
            "fixedIn": "5.0.1",
            "exploitMaturity": "No known exploit",
            "isUpgradable": True,
            "isPatchable": True,
            "license": "MIT",
            "cve": ["CVE-2021-3807"],
            "phase": "Dependencies",
            "introduced": "2024-01-10",
        },
        {
            "id": "SNYK-PYTHON-SQLALCHEMY-1746806",
            "package": "sqlalchemy",
            "version": "1.2.0",
            "severity": "low",
            "cvss": 3.1,
            "title": "SQL injection via secondary path",
            "fixedIn": "1.3.18",
            "exploitMaturity": "No known exploit",
            "isUpgradable": True,
            "isPatchable": False,
            "license": "MIT",
            "cve": ["CVE-2019-7164"],
            "phase": "Dependencies",
            "introduced": "2023-11-22",
        },
    ]

    SYNTHETIC_LICENSES = [
        {"name": "MIT", "count": 9, "type": "Permissive", "risk": "low", "compliant": True},
        {"name": "Apache-2.0", "count": 4, "type": "Permissive", "risk": "low", "compliant": True},
        {"name": "BSD-3-Clause", "count": 3, "type": "Permissive", "risk": "low", "compliant": True},
        {"name": "BSD-2-Clause", "count": 2, "type": "Permissive", "risk": "low", "compliant": True},
        {"name": "ISC", "count": 2, "type": "Permissive", "risk": "low", "compliant": True},
        {"name": "HPND", "count": 1, "type": "Permissive", "risk": "low", "compliant": True},
        {"name": "LGPL-2.1", "count": 1, "type": "Weak Copyleft", "risk": "medium", "compliant": False},
        {"name": "GPL-3.0", "count": 1, "type": "Strong Copyleft", "risk": "high", "compliant": False},
        {"name": "AGPL-3.0", "count": 1, "type": "Network Copyleft", "risk": "high", "compliant": False},
        {"name": "CC-BY-NC-1.0", "count": 1, "type": "Restrictive", "risk": "medium", "compliant": False},
    ]

    SHIFTLEFT_PIPELINE = [
        {"phase": "Plan / Design", "stage": "Threat Modeling", "scans": ["STRIDE analysis", "Abuse cases"], "found": 3, "blocked": 3, "passed": 12, "color": "#8b5cf6"},
        {"phase": "Code", "stage": "Pre-commit hook", "scans": ["GitLeaks", "detect-secrets"], "found": 5, "blocked": 5, "passed": 142, "color": "#6366f1"},
        {"phase": "Build", "stage": "Snyk Open Source + SAST", "scans": ["snyk test", "Semgrep"], "found": 16, "blocked": 9, "passed": 38, "color": "#3b82f6"},
        {"phase": "Test", "stage": "DAST + Container Scan", "scans": ["OWASP ZAP", "Trivy"], "found": 4, "blocked": 2, "passed": 21, "color": "#06b6d4"},
        {"phase": "Release", "stage": "License Compliance", "scans": ["snyk license", "FOSSA"], "found": 2, "blocked": 1, "passed": 24, "color": "#10b981"},
        {"phase": "Deploy", "stage": "IaC + Cloud Config", "scans": ["Checkov", "tfsec"], "found": 3, "blocked": 2, "passed": 18, "color": "#22c55e"},
        {"phase": "Operate", "stage": "Runtime Protection", "scans": ["Falco", "EDR"], "found": 1, "blocked": 1, "passed": 99, "color": "#84cc16"},
    ]

    def __init__(self) -> None:
        self.snyk_available = shutil.which("snyk") is not None
        self.last_real_scan: str | None = None
        self._last_raw_json: dict[str, Any] | None = None

    # ---------------- Snyk real ----------------
    def _run_snyk(self) -> dict[str, Any] | None:
        if not self.snyk_available:
            return None
        if not (TARGET_PROJECT / "package.json").exists():
            return None
        env = os.environ.copy()
        # Si hay token, úsalo; si no, snyk fallará por auth y volveremos al fallback
        try:
            proc = subprocess.run(
                ["snyk", "test", "--include-licenses", "--json", "--all-projects"],
                cwd=str(TARGET_PROJECT),
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            if proc.returncode in (0, 1):  # 1 = vulns encontradas, pero es válido
                return json.loads(proc.stdout)
        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
            return None
        return None

    # ---------------- Almacenar el último JSON crudo ----------------
    def raw_scan(self) -> dict[str, Any] | None:
        """Devuelve el JSON crudo y completo del último escaneo de Snyk.
        Si no hay escaneo real, devuelve None (modo demo no tiene JSON crudo)."""
        return self._last_raw_json

    def _ensure_raw_json(self) -> dict[str, Any] | None:
        """Ejecuta snk y guarda el resultado completo (incluye licenses, vulns, etc.)."""
        result = self._run_snyk()
        self._last_raw_json = result
        return result

    # ---------------- API pública ----------------
    def summary(self) -> dict[str, Any]:
        # 1) Prioridad: proyecto activo seleccionado por el usuario
        active_id = _get_active_scan_id()
        disk_json: dict[str, Any] | None = None
        source_file: str | None = None
        if active_id:
            cand = DATA_DIR / f"{active_id}.json"
            if cand.exists() and cand.stat().st_size > 1000:
                try:
                    parsed = json.loads(cand.read_text())
                    # Si es lista (--all-projects), fusionar en un dict "summary"
                    if isinstance(parsed, list):
                        merged_vulns = []
                        merged_deps = 0
                        for sub in parsed:
                            merged_vulns.extend(sub.get("vulnerabilities", []))
                            merged_deps += sub.get("dependencyCount", 0)
                        # Licencias: union de todos los sub-proyectos
                        merged_licenses = {}
                        for sub in parsed:
                            for lic, pkgs in (sub.get("licenses") or {}).items():
                                merged_licenses.setdefault(lic, []).extend(pkgs if isinstance(pkgs, list) else [])
                        parsed = {
                            "ok": True,
                            "projectName": parsed[0].get("projectName", active_id) if parsed else active_id,
                            "packageManager": parsed[0].get("packageManager", "?") if parsed else "?",
                            "displayTargetFile": parsed[0].get("displayTargetFile", "?") if parsed else "?",
                            "dependencyCount": merged_deps,
                            "vulnerabilities": merged_vulns,
                            "licenses": merged_licenses,
                        }
                    disk_json = parsed
                    source_file = cand.name
                except (json.JSONDecodeError, OSError):
                    disk_json = None

        # 2) Fallback: otros JSONs candidatos (compatibilidad hacia atrás)
        if not disk_json:
            for cand in ["moviehub-scan.json", "trackvault-scan.json", "uploaded-scan.json", "current-scan.json"]:
                p = DATA_DIR / cand
                if p.exists() and p.stat().st_size > 1000:
                    try:
                        parsed = json.loads(p.read_text())
                        if isinstance(parsed, list) and parsed:
                            parsed = {
                                "ok": True,
                                "projectName": parsed[0].get("projectName", "?"),
                                "packageManager": parsed[0].get("packageManager", "?"),
                                "dependencyCount": sum(x.get("dependencyCount", 0) for x in parsed),
                                "vulnerabilities": [v for x in parsed for v in x.get("vulnerabilities", [])],
                                "licenses": {k: v for x in parsed for k, v in (x.get("licenses") or {}).items()},
                            }
                        disk_json = parsed
                        source_file = cand
                        break
                    except (json.JSONDecodeError, OSError):
                        continue

        # 3) Tercero: Snyk en vivo
        real = self._run_snyk()
        self._last_raw_json = real
        vulns = self.SYNTHETIC_VULNS
        snyk_status = "synthetic"
        deps_count = 25
        project_name = "demo-app"

        # Si hay JSON en disco, úsalo como fuente "real"
        source_json: dict[str, Any] | None = None
        if disk_json and "vulnerabilities" in disk_json:
            source_json = disk_json
        elif real and "vulnerabilities" in real:
            source_json = real

        # Cuando hay datos reales, los campos MTTR / Shift-Left son null (no aplica mock)
        mtt_remediate_hours: float | None = 18.4
        shift_left_coverage: int | None = 86
        licenses_total: int | None = len(self.SYNTHETIC_LICENSES)
        licenses_compliant: int | None = sum(1 for l in self.SYNTHETIC_LICENSES if l["compliant"])

        if source_json:
            raw = source_json.get("vulnerabilities", [])
            vulns = []
            for v in raw:
                sev = (v.get("severity") or "low").lower()
                if sev not in self.SEVERITY_ORDER:
                    sev = "low"
                vulns.append({
                    "id": v.get("id", ""),
                    "package": v.get("packageName", ""),
                    "version": v.get("version", ""),
                    "severity": sev,
                    "cvss": 0,
                    "title": v.get("title", ""),
                    "fixedIn": (v.get("fixedIn") or ["N/A"])[0] if v.get("fixedIn") else "N/A",
                    "exploitMaturity": v.get("exploitMaturity", "No known exploit"),
                    "isUpgradable": v.get("isUpgradable", False),
                    "isPatchable": v.get("isPatchable", False),
                    "license": v.get("license", "Unknown"),
                    "cve": [],
                    "phase": "Dependencies",
                    "introduced": datetime.now().isoformat(),
                })
            deps_count_raw = source_json.get("dependencyCount", source_json.get("projects", []))
            if isinstance(deps_count_raw, int):
                deps_count = deps_count_raw
            elif isinstance(deps_count_raw, list):
                deps_count = len(deps_count_raw)
            else:
                deps_count = 0
            project_name = source_json.get("projectName", project_name) or TARGET_PROJECT.name
            snyk_status = "real"
            self.last_real_scan = datetime.now().isoformat()
            # Cuando hay datos reales, los campos mock se desactivan
            mtt_remediate_hours = None
            shift_left_coverage = None
            # Si el JSON trae licenses, calcularlas; si no, mantener mock
            real_licenses = source_json.get("licenses", {})
            if isinstance(real_licenses, dict) and real_licenses:
                # Contar TIPOS únicos de licencia (no paquetes)
                licenses_total = len(real_licenses)
                # Compliant = tipos que no son GPL/AGPL/LGPL/Unknown
                licenses_compliant = sum(
                    1 for lic in real_licenses.keys()
                    if not any(x in lic.lower() for x in ["gpl", "agpl", "lgpl", "unknown", "unlicensed", "cc-by-nc"])
                )

        severity = {s: sum(1 for v in vulns if v["severity"] == s) for s in self.SEVERITY_ORDER}
        total = len(vulns)
        critical = severity["critical"]
        high = severity["high"]

        # Score de seguridad: penalizar por severidad con escala logarítmica para no saturar
        score = 100
        # Penalización por criticidad (raíz cuadrada amortigua el efecto de muchas vulns)
        score -= min(critical * 10, 30)         # 1 crítica = -10, tope 30
        score -= min(int(high ** 0.5) * 4, 35)  # 1 high=-4, 9=-12, 81=-36 tope
        score -= min(int(severity["medium"] ** 0.5) * 2, 20)
        score -= min(int(severity["low"] ** 0.5), 5)
        # Penalización por densidad de vulnerabilidades vs deps
        if deps_count > 0:
            ratio = total / max(deps_count, 1)
            dep_penalty = min(int(ratio * 50), 25)
            score -= dep_penalty
        score = max(0, min(100, int(score)))

        return {
            "total_vulnerabilities": total,
            "security_score": score,
            "dependencies_scanned": deps_count,
            "critical_open": critical,
            "high_open": high,
            "mtt_remediate_hours": mtt_remediate_hours,
            "shift_left_coverage": shift_left_coverage,
            "licenses_total": licenses_total,
            "licenses_compliant": licenses_compliant,
            "severity": severity,
            "snyk_status": snyk_status,
            "last_scan": self.last_real_scan or datetime.now().isoformat(),
            "project_name": project_name,
            "source_file": source_file,
        }

    def vulnerabilities(self) -> list[dict[str, Any]]:
        return self.SYNTHETIC_VULNS

    def licenses(self) -> list[dict[str, Any]]:
        return self.SYNTHETIC_LICENSES

    def shiftleft(self) -> list[dict[str, Any]]:
        return self.SHIFTLEFT_PIPELINE

    def trend(self) -> list[dict[str, Any]]:
        """Serie temporal simulada de los últimos 6 meses."""
        end = datetime.now()
        series = []
        # Datos con tendencia descendente (mejora continua del equipo)
        points = [
            {"month": 0, "critical": 14, "high": 32, "medium": 28, "low": 9},
            {"month": 1, "critical": 12, "high": 28, "medium": 26, "low": 8},
            {"month": 2, "critical": 10, "high": 24, "medium": 22, "low": 8},
            {"month": 3, "critical": 7, "high": 18, "medium": 20, "low": 7},
            {"month": 4, "critical": 5, "high": 12, "medium": 16, "low": 6},
            {"month": 5, "critical": 3, "high": 9, "medium": 5, "low": 1},
        ]
        for p in points:
            date = (end - timedelta(days=30 * (5 - p["month"]))).strftime("%Y-%m")
            series.append({
                "date": date,
                "critical": p["critical"],
                "high": p["high"],
                "medium": p["medium"],
                "low": p["low"],
            })
        return series

    def sbom(self) -> dict[str, Any]:
        return {
            "format": "CycloneDX",
            "components_total": 25,
            "vulnerable_components": sum(
                1 for v in self.SYNTHETIC_VULNS
            ),
            "licenses_seen": len(self.SYNTHETIC_LICENSES),
            "supplier_diversity": 4,
            "outdated_packages": 12,
            "generated_at": datetime.now().isoformat(),
        }


# ---------------------------------------------------------------------------
# FastAPI
# ---------------------------------------------------------------------------
app = FastAPI(title="DevSecOps Dashboard", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

service = SnykService()


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "ok": True,
        "snyk_available": service.snyk_available,
        "target_project": str(TARGET_PROJECT),
        "target_project_name": TARGET_PROJECT.name,
    }


@app.post("/api/set-project")
def set_project(payload: dict) -> dict[str, Any]:
    """Cambia el proyecto que el dashboard va a escanear.
    Payload: {"path": "/ruta/al/proyecto"}
    """
    global TARGET_PROJECT
    new_path = payload.get("path", "").strip()
    if not new_path:
        raise HTTPException(status_code=400, detail="Path requerido")
    p = Path(new_path).expanduser().resolve()
    if not p.exists():
        raise HTTPException(status_code=404, detail=f"Ruta no existe: {p}")
    if not p.is_dir():
        raise HTTPException(status_code=400, detail=f"No es un directorio: {p}")
    # Guardar config
    _file_target.parent.mkdir(parents=True, exist_ok=True)
    _file_target.write_text(str(p))
    TARGET_PROJECT = p
    return {
        "ok": True,
        "target_project": str(TARGET_PROJECT),
        "target_project_name": TARGET_PROJECT.name,
        "message": f"Proyecto cambiado a {TARGET_PROJECT.name}",
    }


# Proyectos disponibles: cualquier archivo data/*-scan.json presente
@app.get("/api/projects")
def list_projects() -> dict[str, Any]:
    """Lista los proyectos disponibles según los JSONs en data/."""
    projects = []
    for json_file in sorted(DATA_DIR.glob("*-scan.json")):
        if json_file.stat().st_size < 1000:
            continue
        try:
            data = json.loads(json_file.read_text())
            # Aceptar formato dict o lista (--all-projects)
            if isinstance(data, list):
                # Sumar vulns de todos los proyectos
                total_vulns = sum(len(p.get("vulnerabilities", [])) for p in data)
                dep_count = sum(p.get("dependencyCount", 0) for p in data)
                proj_name = data[0].get("projectName") if data else json_file.stem
                pm = data[0].get("packageManager") if data else "?"
                first = data[0]
            else:
                total_vulns = len(data.get("vulnerabilities", []))
                dep_count = data.get("dependencyCount", 0)
                proj_name = data.get("projectName", json_file.stem)
                pm = data.get("packageManager", "?")
                first = data
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            items = first.get("vulnerabilities", []) if isinstance(first, dict) else []
            for v in items:
                s = (v.get("severity") or "low").lower()
                if s in sev:
                    sev[s] += 1
            projects.append({
                "id": json_file.stem,  # ej: "moviehub-scan"
                "label": proj_name,
                "file": json_file.name,
                "packageManager": pm,
                "vulnerabilities": total_vulns,
                "dependencies": dep_count,
                "severity": sev,
                "active": False,  # se marca después
            })
        except (json.JSONDecodeError, OSError):
            continue
    return {"projects": projects, "active": _get_active_scan_id()}


def _get_active_scan_id() -> str | None:
    """Devuelve el id (stem) del JSON activo. Persistido en data/active-project.txt."""
    active_file = DATA_DIR / "active-project.txt"
    if active_file.exists():
        stem = active_file.read_text().strip()
        if stem and (DATA_DIR / f"{stem}.json").exists():
            return stem
    # Por defecto, el primero que exista
    for cand in ["moviehub-scan", "trackvault-scan"]:
        if (DATA_DIR / f"{cand}.json").exists():
            return cand
    return None


@app.post("/api/projects/active")
def set_active_project(payload: dict) -> dict[str, Any]:
    """Cambia el proyecto activo. Payload: {"id": "moviehub-scan"}"""
    pid = payload.get("id", "").strip()
    if not pid:
        raise HTTPException(status_code=400, detail="id requerido")
    candidate = DATA_DIR / f"{pid}.json"
    if not candidate.exists():
        raise HTTPException(status_code=404, detail=f"No existe: {candidate}")
    (DATA_DIR / "active-project.txt").write_text(pid)
    return {"ok": True, "active": pid}


@app.get("/api/load-json")
def load_json(path: str) -> dict[str, Any]:
    """Carga un archivo JSON de Snyk desde una ruta específica."""
    p = Path(path).expanduser().resolve()
    if not p.exists():
        raise HTTPException(status_code=404, detail=f"Archivo no existe: {p}")
    try:
        data = json.loads(p.read_text())
        return {"ok": True, "source": str(p), "data": data}
    except json.JSONDecodeError as e:
        raise HTTPException(status_code=400, detail=f"JSON inválido: {e}")


@app.post("/api/load-json-content")
def load_json_content(payload: dict) -> dict[str, Any]:
    """Carga el contenido de un JSON enviado directamente (pegar en textarea)."""
    content = payload.get("content", "")
    if not content:
        raise HTTPException(status_code=400, detail="Contenido JSON requerido")
    try:
        data = json.loads(content)
        # Guardar en disco para tenerlo disponible
        out = DATA_DIR / "uploaded-scan.json"
        out.write_text(json.dumps(data, indent=2))
        return {"ok": True, "saved_to": str(out), "data": data}
    except json.JSONDecodeError as e:
        raise HTTPException(status_code=400, detail=f"JSON inválido: {e}")


@app.get("/api/summary")
def api_summary() -> dict[str, Any]:
    return service.summary()


def _load_real_vulns() -> list[dict[str, Any]]:
    """Carga vulnerabilidades del JSON activo. Soporta lista (--all-projects)."""
    active_id = _get_active_scan_id()
    candidates: list[Path] = []
    if active_id:
        candidates.append(DATA_DIR / f"{active_id}.json")
    for c in ["moviehub-scan.json", "trackvault-scan.json", "uploaded-scan.json", "current-scan.json"]:
        p = DATA_DIR / c
        if p not in candidates:
            candidates.append(p)
    for candidate in candidates:
        if candidate.exists() and candidate.stat().st_size > 1000:
            try:
                raw = json.loads(candidate.read_text())
                # Si es lista, fusionar vulns de todos los sub-proyectos
                if isinstance(raw, list):
                    vulns_raw = [v for sub in raw for v in sub.get("vulnerabilities", [])]
                else:
                    vulns_raw = raw.get("vulnerabilities", [])
                items = []
                for v in vulns_raw:
                    sev = (v.get("severity") or "low").lower()
                    if sev not in ("critical", "high", "medium", "low"):
                        sev = "low"
                    cve_list = []
                    if isinstance(v.get("identifiers"), dict):
                        cve_list = v["identifiers"].get("CVE", []) or []
                    cve = cve_list[0] if cve_list else (v.get("CVE") or v.get("cve") or "")
                    fixed_in = v.get("fixedIn", []) or []
                    fix = fixed_in[0] if fixed_in else "N/A"
                    exploit_raw = v.get("exploit", v.get("exploitMaturity", "Not Defined"))
                    maturity = exploit_raw if exploit_raw else "Not Defined"
                    pkg = v.get("packageName") or v.get("moduleName") or v.get("name") or ""
                    version = v.get("version") or ""
                    items.append({
                        "id": v.get("id", ""),
                        "package": pkg,
                        "version": version,
                        "severity": sev,
                        "cvss": v.get("cvssScore", 0) or 0,
                        "title": v.get("title", ""),
                        "fixedIn": fix,
                        "exploitMaturity": maturity,
                        "isUpgradable": v.get("isUpgradable", False),
                        "isPatchable": bool(v.get("patches")),
                        "license": v.get("license", "Unknown"),
                        "cve": [cve] if cve else [],
                        "phase": "Dependencies",
                        "introduced": v.get("disclosureTime", v.get("creationTime", "")),
                    })
                if items:
                    return items
            except (json.JSONDecodeError, OSError):
                pass
    return service.vulnerabilities()


@app.get("/api/vulnerabilities")
def api_vulnerabilities(severity: str | None = None) -> dict[str, Any]:
    data = _load_real_vulns()
    if severity and severity != "all":
        data = [v for v in data if v["severity"] == severity]
    return {"items": data, "total": len(data)}


def _load_real_licenses() -> list[dict[str, Any]]:
    """Carga licencias del JSON activo."""
    active_id = _get_active_scan_id()
    candidates: list[Path] = []
    if active_id:
        candidates.append(DATA_DIR / f"{active_id}.json")
    for c in ["moviehub-scan.json", "trackvault-scan.json", "uploaded-scan.json", "current-scan.json"]:
        p = DATA_DIR / c
        if p not in candidates:
            candidates.append(p)
    for candidate in candidates:
        if candidate.exists() and candidate.stat().st_size > 1000:
            try:
                raw = json.loads(candidate.read_text())
                if isinstance(raw, list):
                    # Fusionar licenses de todos los sub-proyectos
                    merged = {}
                    for sub in raw:
                        for lic, pkgs in (sub.get("licenses") or {}).items():
                            merged.setdefault(lic, []).extend(pkgs if isinstance(pkgs, list) else [])
                    real_licenses = merged
                else:
                    real_licenses = raw.get("licenses", {})
                if isinstance(real_licenses, dict) and real_licenses:
                    items = []
                    for lic_name, packages in real_licenses.items():
                        count = len(packages) if isinstance(packages, list) else 0
                        lic_lower = lic_name.lower()
                        if "agpl" in lic_lower:
                            tipo, risk, compliant = "Network Copyleft", "high", False
                        elif "gpl" in lic_lower:
                            tipo, risk, compliant = "Strong Copyleft", "high", False
                        elif "lgpl" in lic_lower:
                            tipo, risk, compliant = "Weak Copyleft", "medium", False
                        elif "cc-by-nc" in lic_lower or "unlicensed" in lic_lower:
                            tipo, risk, compliant = "Restrictive", "medium", False
                        elif "unknown" in lic_lower:
                            tipo, risk, compliant = "Unknown", "medium", False
                        else:
                            tipo, risk, compliant = "Permissive", "low", True
                        items.append({
                            "name": lic_name, "count": count,
                            "type": tipo, "risk": risk, "compliant": compliant,
                        })
                    if items:
                        return items
            except (json.JSONDecodeError, OSError):
                pass
    return service.licenses()


@app.get("/api/licenses")
def api_licenses() -> dict[str, Any]:
    return {"items": _load_real_licenses()}


@app.get("/api/shiftleft")
def api_shiftleft() -> dict[str, Any]:
    return {"phases": service.shiftleft()}


@app.get("/api/trend")
def api_trend() -> dict[str, Any]:
    return {"series": service.trend()}


@app.get("/api/sbom")
def api_sbom() -> dict[str, Any]:
    return service.sbom()


@app.get("/api/raw-scan")
def api_raw_scan() -> dict[str, Any]:
    """Devuelve el JSON crudo y completo del escaneo activo."""
    # 1. Proyecto activo
    active_id = _get_active_scan_id()
    candidates: list[Path] = []
    if active_id:
        candidates.append(DATA_DIR / f"{active_id}.json")
    for c in ["moviehub-scan.json", "trackvault-scan.json", "uploaded-scan.json", "current-scan.json"]:
        p = DATA_DIR / c
        if p not in candidates:
            candidates.append(p)

    for candidate in candidates:
        if candidate.exists() and candidate.stat().st_size > 1000:
            try:
                data = json.loads(candidate.read_text())
                # Si es lista, envolver en dict con todas las vulns
                if isinstance(data, list):
                    merged_vulns = [v for sub in data for v in sub.get("vulnerabilities", [])]
                    merged_licenses = {}
                    for sub in data:
                        for lic, pkgs in (sub.get("licenses") or {}).items():
                            merged_licenses.setdefault(lic, []).extend(pkgs if isinstance(pkgs, list) else [])
                    wrapped = {
                        "projectName": data[0].get("projectName", "?") if data else "?",
                        "packageManager": data[0].get("packageManager", "?") if data else "?",
                        "displayTargetFile": data[0].get("displayTargetFile", "?") if data else "?",
                        "dependencyCount": sum(p.get("dependencyCount", 0) for p in data),
                        "vulnerabilities": merged_vulns,
                        "licenses": merged_licenses,
                        "subprojects": data,
                    }
                    return {"available": True, "source": f"file:{candidate.name}", "raw": wrapped}
                if isinstance(data, dict) and "vulnerabilities" in data:
                    return {
                        "available": True,
                        "source": f"file:{candidate.name}",
                        "raw": data,
                    }
            except (json.JSONDecodeError, OSError):
                pass

    # 2. Intentar escaneo en vivo
    real = service._ensure_raw_json()
    if real:
        return {
            "available": True,
            "source": "real",
            "raw": real,
        }
    # 3. Fallback: generar JSON representativo para modo demo
    return {
        "available": True,
        "source": "synthetic",
        "message": "Snyk CLI no autenticado. Datos sintéticos basados en CVEs reales.",
        "raw": {
            "ok": False,
            "projectName": TARGET_PROJECT.name,
            "packageManager": "npm",
            "displayTargetFile": "package.json",
            "dependencyCount": 25,
            "uniqueCount": 16,
            "vulnerabilities": [
                {
                    "id": v["id"],
                    "title": v["title"],
                    "severity": v["severity"],
                    "cvssScore": v["cvss"],
                    "identifiers": {"CVE": v.get("cve", []), "CWE": ["CWE-79"], "GHSA": []},
                    "packageName": v["package"],
                    "version": v["version"],
                    "fixedIn": [v.get("fix", "N/A")] if v.get("fix") else [],
                    "exploitDetails": {"maturityLevels": [{"level": v.get("exploitMaturity", "Proof of Concept")}]},
                    "description": f"## Overview\n[{v['package']}](https://www.npmjs.com/package/{v['package']}) is affected by {v['title']}.\n\n## Details\n{v['title']} in versions < {v.get('fix', 'N/A')} allows attackers to exploit the application.\n\n## Remediation\nUpgrade `{v['package']}` to version {v.get('fix', 'N/A')} or higher.\n\n## References\n- [Snyk Advisory](https://snyk.io/vuln/{v['id']})",
                    "references": [{"url": f"https://snyk.io/vuln/{v['id']}", "title": "Snyk Advisory"}],
                    "packagePopularityRank": 95,
                    "from": [f"demo-app@1.0.0", f"{v['package']}@{v['version']}"],
                    "upgradePath": [False, f"{v['package']}@{v.get('fix', 'N/A')}"],
                    "epssDetails": {"percentile": "0.5", "probability": "0.01"},
                }
                for v in service.SYNTHETIC_VULNS
            ],
            "licenses": {
                lic["name"]: [{"name": pkg, "version": "1.0.0"} for pkg in [f"pkg-{i}" for i in range(lic["count"])]]
                for i, lic in enumerate(service.SYNTHETIC_LICENSES)
            },
        },
    }


# Frontend estático (sin caché para que los cambios se vean al instante)
app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR), html=False), name="static")


@app.get("/")
def root() -> FileResponse:
    resp = FileResponse(FRONTEND_DIR / "index.html")
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    return resp


if __name__ == "__main__":
    import uvicorn
    print("=" * 60)
    print("  DevSecOps Dashboard")
    print("=" * 60)
    print(f"  Snyk CLI detectado: {service.snyk_available}")
    print(f"  Modo: {'REAL' if service.snyk_available else 'SYNTHETIC (datos demo)'}")
    print(f"  Sirviendo en: http://localhost:8000")
    print("=" * 60)
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")
