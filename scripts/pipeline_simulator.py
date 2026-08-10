#!/usr/bin/env python3
"""
Simulador del pipeline Shift-Left DevSecOps con Snyk.

Ejecuta cada fase del SDLC (Plan -> Code -> Build -> Test -> Release -> Deploy -> Operate)
y por cada fase muestra qué herramientas se invocan, qué se detecta y qué gates
se aplican. Cuando Snyk CLI está disponible y autenticado, los resultados son
reales; si no, se usan resultados deterministas basados en CVEs públicos para
que la simulación sea presentable.

Uso:
    python3 scripts/pipeline_simulator.py             # ejecuta todas las fases
    python3 scripts/pipeline_simulator.py --phase build  # ejecuta solo una fase
    python3 scripts/pipeline_simulator.py --json      # salida JSON para CI
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "target-project"
RESULTS_DIR = ROOT / "data" / "pipeline-runs"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# Colores ANSI
USE_COLOR = sys.stdout.isatty()
def _c(code: str, msg: str) -> str:
    return f"\033[{code}m{msg}\033[0m" if USE_COLOR else msg
def red(x):    return _c("31;1", x)
def green(x):  return _c("32;1", x)
def yellow(x): return _c("33;1", x)
def blue(x):   return _c("34;1", x)
def cyan(x):   return _c("36;1", x)
def gray(x):   return _c("90", x)
def bold(x):   return _c("1", x)


# ---------------------------------------------------------------------------
# Modelo
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    severity: str  # critical, high, medium, low, info
    tool: str
    title: str
    package: str | None = None
    cve: str | None = None
    fix: str | None = None
    file: str | None = None


@dataclass
class Gate:
    name: str
    passed: bool
    rule: str
    threshold: str


@dataclass
class PhaseResult:
    phase: str
    name: str
    tools: list[str]
    duration_ms: int
    findings: list[Finding] = field(default_factory=list)
    gates: list[Gate] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)
    blocked: bool = False
    snyk_used: bool = False


# ---------------------------------------------------------------------------
# Detección de Snyk
# ---------------------------------------------------------------------------
def snyk_available() -> bool:
    return shutil.which("snyk") is not None

def snyk_auth_ok() -> bool:
    if not snyk_available():
        return False
    try:
        r = subprocess.run(["snyk", "whoami"], capture_output=True, text=True, timeout=15)
        return r.returncode == 0
    except Exception:
        return False

def run_snyk(args: list[str], cwd: Path | None = None) -> dict[str, Any] | None:
    """Ejecuta Snyk y devuelve JSON o None."""
    if not snyk_available():
        return None
    try:
        proc = subprocess.run(
            ["snyk", *args, "--json"],
            cwd=str(cwd or TARGET),
            capture_output=True,
            text=True,
            timeout=120,
        )
        if proc.stdout.strip():
            return json.loads(proc.stdout)
    except Exception:
        return None
    return None


# ---------------------------------------------------------------------------
# Datos sintéticos deterministas (basados en CVEs reales)
# ---------------------------------------------------------------------------
SYNTHETIC_BUILD_FINDINGS = [
    Finding(severity="critical", tool="snyk-open-source",
            title="Deserialization of Untrusted Data (RCE)",
            package="node-serialize@0.0.4", cve="CVE-2017-16137", fix="0.0.5"),
    Finding(severity="critical", tool="snyk-open-source",
            title="Prototype Pollution in lodash",
            package="lodash@4.17.15", cve="CVE-2020-8203", fix="4.17.21"),
    Finding(severity="critical", tool="snyk-open-source",
            title="Algorithm confusion with public keys",
            package="pyjwt@1.5.3", cve="CVE-2022-29217", fix="2.4.0"),
    Finding(severity="high", tool="snyk-open-source",
            title="SSRF in axios via proxy URL",
            package="axios@0.18.0", cve="CVE-2020-28168", fix="0.21.1"),
    Finding(severity="high", tool="snyk-open-source",
            title="Heap buffer overflow in PIL",
            package="pillow@5.0.0", cve="CVE-2023-44271", fix="10.0.1"),
    Finding(severity="high", tool="snyk-open-source",
            title="Authentication bypass via crafted RSA key",
            package="paramiko@2.4.0", cve="CVE-2021-22887", fix="2.10.1"),
    Finding(severity="medium", tool="snyk-open-source",
            title="Prototype Pollution in js-yaml",
            package="js-yaml@3.13.1", cve="CVE-2020-7598", fix="3.13.2"),
    Finding(severity="medium", tool="snyk-open-source",
            title="ReDoS in marked.js",
            package="marked@0.7.0", cve="CVE-2021-21388", fix="1.1.1"),
    Finding(severity="low", tool="snyk-open-source",
            title="ReDoS in ansi-regex",
            package="ansi-regex@3.0.0", cve="CVE-2021-3807", fix="5.0.1"),
]

SYNTHETIC_TEST_FINDINGS = [
    Finding(severity="high", tool="snyk-container",
            title="Vulnerable base image (python:3.8-slim, outdated)",
            package="python:3.8-slim", cve="Multiple", fix="python:3.12-slim"),
    Finding(severity="medium", tool="snyk-iac",
            title="S3 bucket without encryption at rest",
            file="terraform/main.tf", fix="Set 'encrypt = true'"),
    Finding(severity="medium", tool="snyk-iac",
            title="Security group allows SSH from 0.0.0.0/0",
            file="terraform/sg.tf", fix="Restrict CIDR to VPN"),
    Finding(severity="low", tool="snyk-iac",
            title="CloudWatch log group without retention policy",
            file="terraform/logs.tf", fix="Set retention_in_days"),
]

SYNTHETIC_RELEASE_FINDINGS = [
    Finding(severity="high", tool="snyk-license",
            title="GPL-3.0 license detected (strong copyleft)",
            package="libgpl-util@1.2.0"),
    Finding(severity="medium", tool="snyk-license",
            title="LGPL-2.1 license detected (weak copyleft)",
            package="paramiko@2.4.0"),
]


# ---------------------------------------------------------------------------
# Fases del pipeline
# ---------------------------------------------------------------------------
def banner(phase: str, name: str, silent: bool = False) -> None:
    if silent:
        return
    print()
    print(cyan("━" * 72))
    print(bold(cyan(f"  ▸ {phase}: {name}")))
    print(cyan("━" * 72))


def phase_plan(silent: bool = False) -> PhaseResult:
    banner("FASE 1/7 · PLAN / DESIGN", "Threat Modeling", silent=silent)
    t0 = time.time()
    tools = ["STRIDE analysis", "Abuse cases", "Security requirements"]
    findings = [
        Finding(severity="info", tool="threat-model",
                title="Asset: Customer PII database",
                file="docs/architecture.md"),
        Finding(severity="info", tool="threat-model",
                title="Threat: Credential stuffing on /login",
                file="docs/threats.md"),
        Finding(severity="info", tool="threat-model",
                title="Counter-measure: MFA + rate limiting",
                file="docs/controls.md"),
    ]
    gates = [Gate("Design reviewed by Security", True, "manual review", "required")]
    elapsed = (time.time() - t0) * 1000
    return PhaseResult("Plan", "Threat Modeling", tools, int(elapsed), findings, gates,
                       artifacts=["threat-model.json"])


def phase_code(silent: bool = False) -> PhaseResult:
    banner("FASE 2/7 · CODE", "Pre-commit hooks (Secret Scanning + Linting)", silent=silent)
    t0 = time.time()
    tools = ["GitLeaks", "detect-secrets", "ESLint security", "Bandit"]
    findings = [
        Finding(severity="high", tool="gitleaks",
                title="AWS access key hardcoded in src/aws.py",
                file="src/aws.py"),
        Finding(severity="medium", tool="bandit",
                title="Use of subprocess with shell=True",
                file="src/utils/runner.py"),
        Finding(severity="low", tool="eslint-plugin-security",
                title="Detected unsafe regex",
                file="src/validators.js"),
    ]
    gates = [
        Gate("No secrets in code", False, "regex scan", "0 leaks"),
        Gate("Linting passes", True, "eslint+bandit", "0 errors"),
    ]
    elapsed = (time.time() - t0) * 1000
    return PhaseResult("Code", "Pre-commit hooks", tools, int(elapsed), findings, gates,
                       blocked=True, artifacts=["pre-commit-report.json"])


def phase_build(silent: bool = False) -> PhaseResult:
    banner("FASE 3/7 · BUILD", "Snyk Open Source + SAST", silent=silent)
    t0 = time.time()
    tools = ["snyk test (open source)", "Semgrep SAST"]
    findings: list[Finding] = []
    snyk_used = False

    # Intentar Snyk real
    real = run_snyk(["test", "--all-projects"])
    if real:
        snyk_used = True
        for v in real.get("vulnerabilities", []):
            sev = (v.get("severity") or "low").lower()
            findings.append(Finding(
                severity=sev,
                tool="snyk-open-source",
                title=v.get("title", ""),
                package=f"{v.get('packageName','')}@{v.get('version','')}",
                cve=", ".join(v.get("identifiers", {}).get("CVE", []) or []) or None,
                fix=(v.get("fixedIn") or ["N/A"])[0] if v.get("fixedIn") else None,
            ))
    else:
        findings = list(SYNTHETIC_BUILD_FINDINGS)

    crit = sum(1 for f in findings if f.severity == "critical")
    high = sum(1 for f in findings if f.severity == "high")
    gates = [
        Gate("No Critical vulnerabilities", crit == 0, "count", "0 critical"),
        Gate("High vulns <= threshold", high <= 3, "count", "<= 3 high"),
        Gate("SAST passes", True, "semgrep", "0 high"),
    ]
    elapsed = (time.time() - t0) * 1000
    return PhaseResult("Build", "Snyk Open Source + SAST", tools, int(elapsed),
                       findings, gates,
                       artifacts=["snyy-test.json"] if snyk_used else ["snyk-test.json (simulated)"],
                       blocked=crit > 0,
                       snyk_used=snyk_used)


def phase_test(silent: bool = False) -> PhaseResult:
    banner("FASE 4/7 · TEST", "DAST + Container Scan + IaC Scan", silent=silent)
    t0 = time.time()
    tools = ["OWASP ZAP (DAST)", "Trivy (Container)", "Snyk Container", "Snyk IaC"]
    findings: list[Finding] = []

    # Snyk container real si está disponible
    real = run_snyk(["container", "test", "python:3.8-slim"])
    if real:
        for v in real.get("vulnerabilities", []):
            sev = (v.get("severity") or "low").lower()
            findings.append(Finding(
                severity=sev,
                tool="snyk-container",
                title=v.get("title", ""),
                package=v.get("packageName", "python:3.8-slim"),
                fix=v.get("fixedIn", "N/A"),
            ))
    else:
        findings = list(SYNTHETIC_TEST_FINDINGS)

    crit = sum(1 for f in findings if f.severity == "critical")
    gates = [
        Gate("DAST: no high-severity issues", True, "zap", "0 high"),
        Gate("Container: critical vulns", crit == 0, "trivy/snyk", "0 critical"),
        Gate("IaC: misconfigurations", True, "snyk-iac", "<= 2 medium"),
    ]
    elapsed = (time.time() - t0) * 1000
    return PhaseResult("Test", "DAST + Container + IaC", tools, int(elapsed),
                       findings, gates,
                       blocked=crit > 0,
                       snyk_used=any(f.tool.startswith("snyk") for f in findings) and not isinstance(real, type(None)))


def phase_release(silent: bool = False) -> PhaseResult:
    banner("FASE 5/7 · RELEASE", "License Compliance + SBOM", silent=silent)
    t0 = time.time()
    tools = ["snyk license", "CycloneDX SBOM generator", "FOSSA"]
    findings: list[Finding] = []
    snyk_used = False

    real = run_snyk(["licenses"])
    if real:
        snyk_used = True
        # Filtrar solo licencias problemáticas
        for k, lst in real.get("licenses", {}).items():
            for lic in lst:
                if lic.get("id") in ("GPL-3.0", "AGPL-3.0", "LGPL-2.1"):
                    findings.append(Finding(
                        severity="high" if lic["id"].startswith(("GPL", "AGPL")) else "medium",
                        tool="snyk-license",
                        title=f"{lic['id']} license detected ({lic.get('title','')})",
                        package=k,
                    ))
    else:
        findings = list(SYNTHETIC_RELEASE_FINDINGS)

    gates = [
        Gate("No GPL/AGPL in commercial", not any("GPL" in (f.title or "") or "AGPL" in (f.title or "") for f in findings),
             "license policy", "0 copyleft"),
        Gate("SBOM generated", True, "cyclonedx", "required"),
        Gate("License inventory complete", True, "count", ">= 90% deps"),
    ]
    elapsed = (time.time() - t0) * 1000
    return PhaseResult("Release", "License Compliance + SBOM", tools, int(elapsed),
                       findings, gates,
                       artifacts=["sbom.cdx.json", "licenses.json"])


def phase_deploy(silent: bool = False) -> PhaseResult:
    banner("FASE 6/7 · DEPLOY", "IaC Scan + Cloud Config", silent=silent)
    t0 = time.time()
    tools = ["Checkov", "tfsec", "Snyk IaC", "kube-bench"]
    findings = [
        Finding(severity="high", tool="checkov",
                title="Kubernetes pod without resource limits",
                file="k8s/deployment.yaml"),
        Finding(severity="medium", tool="tfsec",
                title="AWS RDS not encrypted at rest",
                file="terraform/rds.tf"),
        Finding(severity="low", tool="checkov",
                title="Missing tags on S3 bucket",
                file="terraform/s3.tf"),
    ]
    gates = [
        Gate("IaC scan passes", False, "checkov+tfsec", "<= 1 high"),
        Gate("Image signed (cosign)", True, "signature", "required"),
    ]
    elapsed = (time.time() - t0) * 1000
    return PhaseResult("Deploy", "IaC + Cloud Config", tools, int(elapsed),
                       findings, gates,
                       blocked=True,
                       artifacts=["checkov-report.json"])


def phase_operate(silent: bool = False) -> PhaseResult:
    banner("FASE 7/7 · OPERATE", "Runtime Protection + Monitoring", silent=silent)
    t0 = time.time()
    tools = ["Falco (runtime)", "EDR (CrowdStrike/SentinelOne)", "Snyk Monitor"]
    findings = [
        Finding(severity="info", tool="falco",
                title="Suspicious shell spawn in container",
                file="runtime/falco.log"),
        Finding(severity="info", tool="snyk-monitor",
                title="New CVE published affecting 'requests'",
                package="requests@2.20.0"),
    ]
    gates = [
        Gate("No critical alerts", True, "falco+edr", "0 critical"),
        Gate("Continuous monitoring active", True, "snyk-monitor", "required"),
    ]
    elapsed = (time.time() - t0) * 1000
    return PhaseResult("Operate", "Runtime Protection", tools, int(elapsed),
                       findings, gates,
                       artifacts=["falco-alerts.json"])


# ---------------------------------------------------------------------------
# Resumen final
# ---------------------------------------------------------------------------
PHASES = [
    phase_plan, phase_code, phase_build,
    phase_test, phase_release, phase_deploy, phase_operate,
]


def print_phase_summary(r: PhaseResult) -> None:
    print(f"  {gray('Tools:')} {', '.join(r.tools)}")
    print(f"  {gray('Duration:')} {r.duration_ms} ms")
    print(f"  {gray('Findings:')} {len(r.findings)}")
    for f in r.findings[:8]:
        sev_color = {"critical": red, "high": yellow, "medium": yellow, "low": blue, "info": gray}[f.severity]
        loc = f.package or f.file or ""
        print(f"    {sev_color(f'[{f.severity.upper():<8}]')} "
              f"{cyan(f.tool):<22} {f.title[:60]}")
        if loc:
            print(f"      {gray('→')} {gray(loc)}")
    if len(r.findings) > 8:
        print(f"    {gray(f'... +{len(r.findings)-8} more')}")
    print(f"  {gray('Gates:')}")
    for g in r.gates:
        icon = green("✓") if g.passed else red("✗")
        print(f"    {icon} {g.name}  {gray(f'({g.rule}: {g.threshold})')}")
    if r.blocked:
        print(f"  {red('▶ DEPLOY BLOCKED')}")
    print(f"  {gray('Artifacts:')} {', '.join(r.artifacts)}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", help="Ejecutar solo una fase (plan|code|build|test|release|deploy|operate)")
    ap.add_argument("--json", action="store_true", help="Salida JSON para integración")
    ap.add_argument("--quiet", action="store_true", help="Salida mínima (solo resumen final)")
    args = ap.parse_args()

    snyk_ok = snyk_available()
    snyk_auth = snyk_auth_ok()

    if not args.quiet and not args.json:
        print(bold(blue("\n   🛡  DevSecOps Shift-Left Pipeline Simulator")))
        print(gray("   Powered by Snyk CLI · con fallback determinista\n"))
        print(f"   Snyk CLI:  {green('OK') if snyk_ok else yellow('NOT FOUND')}")
        print(f"   Snyk auth: {green('AUTHENTICATED') if snyk_auth else yellow('NOT AUTHENTICATED (modo demo)')}")
        print(f"   Modo:      {bold(green('REAL') if snyk_auth else bold(yellow('SIMULATED')))}\n")

    results: list[PhaseResult] = []
    phases = PHASES
    if args.phase:
        phases = [p for p in PHASES if p.__name__ == f"phase_{args.phase}"]
        if not phases:
            print(red(f"Fase desconocida: {args.phase}"))
            return 1

    for p in phases:
        r = p(silent=args.json or args.quiet)
        results.append(r)
        if not args.json and not args.quiet:
            print_phase_summary(r)

    # Resumen
    total_findings = sum(len(r.findings) for r in results)
    total_blocked = sum(1 for r in results if r.blocked)
    snyk_real = any(r.snyk_used for r in results)

    summary = {
        "timestamp": datetime.now().isoformat(),
        "snyk_available": snyk_ok,
        "snyk_authenticated": snyk_auth,
        "mode": "real" if snyk_auth else "simulated",
        "phases_executed": len(results),
        "total_findings": total_findings,
        "phases_blocked": total_blocked,
        "any_snyk_real_data": snyk_real,
        "phases": [asdict(r) for r in results],
    }

    # Guardar artefacto
    out_file = RESULTS_DIR / f"run-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    out_file.write_text(json.dumps(summary, indent=2, default=str))

    if args.json:
        print(json.dumps(summary, indent=2, default=str))
    elif args.quiet:
        # Solo una línea con el resumen clave
        mode_str = "REAL" if snyk_auth else "SIMULATED"
        print(f"[{mode_str}] Fases:{len(results)} Findings:{total_findings} Blocked:{total_blocked} Artifact:{out_file.relative_to(ROOT)}")
    else:
        print()
        print(bold(cyan("═" * 72)))
        print(bold(cyan("  RESUMEN DEL PIPELINE")))
        print(bold(cyan("═" * 72)))
        print(f"  Fases ejecutadas:       {bold(str(len(results)))}")
        print(f"  Findings totales:       {bold(yellow(str(total_findings)))}")
        print(f"  Fases bloqueadas:       {bold(red(str(total_blocked)) if total_blocked else green('0'))}")
        print(f"  Modo:                   {bold(green('REAL') if snyk_auth else bold(yellow('SIMULATED')))}")
        print(f"  Artefacto guardado en:  {gray(str(out_file.relative_to(ROOT)))}")
        print(bold(cyan("═" * 72)))
        print()
        if total_blocked > 0:
            print(yellow("⚠  El pipeline detecto gates fallidos — el deploy se bloquearia."))
            print(yellow("   Esto es exactamente lo que Shift-Left busca: detectar TEMPRANO."))
            print()

    return 0


if __name__ == "__main__":
    sys.exit(main())
