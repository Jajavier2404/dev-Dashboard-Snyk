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
    mtt_remediate_hours: float
    shift_left_coverage: int  # %
    licenses_total: int
    licenses_compliant: int
    severity: SeverityDistribution
    snyk_status: str  # "real" | "synthetic"
    last_scan: str
    project_name: str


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
                ["snyk", "test", "--json", "--all-projects"],
                cwd=str(TARGET_PROJECT),
                env=env,
                capture_output=True,
                text=True,
                timeout=90,
            )
            if proc.returncode in (0, 1):  # 1 = vulns encontradas, pero es válido
                return json.loads(proc.stdout)
        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
            return None
        return None

    # ---------------- API pública ----------------
    def summary(self) -> dict[str, Any]:
        real = self._run_snyk()
        vulns = self.SYNTHETIC_VULNS
        snyk_status = "synthetic"
        deps_count = 25
        project_name = "demo-app"

        if real and "vulnerabilities" in real:
            # Mapear respuesta de snyk a nuestro formato
            raw = real.get("vulnerabilities", [])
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
            deps_count = len(real.get("dependencyCount", real.get("projects", [])))
            project_name = real.get("projectName", project_name)
            snyk_status = "real"
            self.last_real_scan = datetime.now().isoformat()

        severity = {s: sum(1 for v in vulns if v["severity"] == s) for s in self.SEVERITY_ORDER}
        total = len(vulns)
        critical = severity["critical"]
        high = severity["high"]

        # Score de seguridad: penalizar por severidad
        score = 100
        score -= critical * 12
        score -= high * 6
        score -= severity["medium"] * 2
        score -= severity["low"] * 0.5
        score = max(0, min(100, int(score)))

        return {
            "total_vulnerabilities": total,
            "security_score": score,
            "dependencies_scanned": deps_count,
            "critical_open": critical,
            "high_open": high,
            "mtt_remediate_hours": 18.4,
            "shift_left_coverage": 86,
            "licenses_total": len(self.SYNTHETIC_LICENSES),
            "licenses_compliant": sum(1 for l in self.SYNTHETIC_LICENSES if l["compliant"]),
            "severity": severity,
            "snyk_status": snyk_status,
            "last_scan": self.last_real_scan or datetime.now().isoformat(),
            "project_name": project_name,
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
    return {"ok": True, "snyk_available": service.snyk_available}


@app.get("/api/summary")
def api_summary() -> dict[str, Any]:
    return service.summary()


@app.get("/api/vulnerabilities")
def api_vulnerabilities(severity: str | None = None) -> dict[str, Any]:
    data = service.vulnerabilities()
    if severity and severity != "all":
        data = [v for v in data if v["severity"] == severity]
    return {"items": data, "total": len(data)}


@app.get("/api/licenses")
def api_licenses() -> dict[str, Any]:
    return {"items": service.licenses()}


@app.get("/api/shiftleft")
def api_shiftleft() -> dict[str, Any]:
    return {"phases": service.shiftleft()}


@app.get("/api/trend")
def api_trend() -> dict[str, Any]:
    return {"series": service.trend()}


@app.get("/api/sbom")
def api_sbom() -> dict[str, Any]:
    return service.sbom()


# Frontend estático
app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
def root() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")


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
