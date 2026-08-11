/**
 * DevSecOps Dashboard - Frontend
 * Sin frameworks. Vanilla JS + Chart.js (CDN).
 */
'use strict';

const SEV_COLORS = {
    critical: '#ef4444',
    high: '#f97316',
    medium: '#eab308',
    low: '#06b6d4',
};

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1 };

// Estado global
const state = {
    summary: null,
    vulnerabilities: [],
    licenses: [],
    shiftleft: [],
    trend: [],
    sbom: null,
    severityFilter: 'all',
};

// Helpers
const $ = (sel) => document.querySelector(sel);
const fmt = (n) => new Intl.NumberFormat('es-ES').format(n);
const fmtDate = (iso) => {
    try {
        return new Date(iso).toLocaleString('es-ES', { dateStyle: 'medium', timeStyle: 'short' });
    } catch { return iso; }
};
const sevRank = (s) => SEV_RANK[s] || 0;

// ---------- Fetchers ----------
async function fetchJSON(path) {
    const r = await fetch(path);
    if (!r.ok) throw new Error(`HTTP ${r.status} en ${path}`);
    return r.json();
}

async function loadAll() {
    const [summary, vulns, licenses, shiftleft, trend, sbom] = await Promise.all([
        fetchJSON('/api/summary'),
        fetchJSON('/api/vulnerabilities'),
        fetchJSON('/api/licenses'),
        fetchJSON('/api/shiftleft'),
        fetchJSON('/api/trend'),
        fetchJSON('/api/sbom'),
    ]);
    state.summary = summary;
    state.vulnerabilities = vulns.items;
    state.licenses = licenses.items;
    state.shiftleft = shiftleft.phases;
    state.trend = trend.series;
    state.sbom = sbom;
}

// ---------- Render: Topbar ----------
function renderStatus() {
    const pill = $('#statusPill');
    const text = $('#statusText');
    const footer = $('#footerMode');
    if (!state.summary) return;
    const mode = state.summary.snyk_status;
    if (mode === 'real') {
        pill.classList.remove('synthetic');
        text.textContent = 'Snyk CLI · Datos en vivo';
        footer.textContent = `Modo: Snyk CLI real · proyecto "${state.summary.project_name}"`;
    } else {
        pill.classList.add('synthetic');
        text.textContent = 'Modo demo · Snyk CLI no autenticado';
        footer.textContent = 'Modo: datos sintéticos basados en CVEs públicos. Conecta Snyk para datos en vivo.';
    }
    $('#lastScan').textContent = fmtDate(state.summary.last_scan);
}

// ---------- Render: KPIs ----------
function renderKPIs() {
    const s = state.summary;
    if (!s) return;
    $('#kpiScore').textContent = s.security_score;
    $('#scoreFill').style.width = `${s.security_score}%`;

    $('#kpiVulns').textContent = fmt(s.total_vulnerabilities);
    $('#kpiVulnsSub').textContent = `${fmt(s.critical_open)} críticas · ${fmt(s.high_open)} altas`;

    $('#kpiDeps').textContent = fmt(s.dependencies_scanned);

    $('#kpiMttr').textContent = s.mtt_remediate_hours.toFixed(1);

    $('#kpiShift').textContent = `${s.shift_left_coverage}%`;

    $('#kpiLicenses').textContent = `${fmt(s.licenses_compliant)}/${fmt(s.licenses_total)}`;
    const nonCompliant = s.licenses_total - s.licenses_compliant;
    $('#kpiLicensesSub').textContent = nonCompliant > 0
        ? `${nonCompliant} restrictivas detectadas`
        : '100% conformes';
}

// ---------- Charts ----------
let charts = {};

function renderSeverityChart() {
    const ctx = $('#severityChart').getContext('2d');
    const s = state.summary.severity;
    charts.severity = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low'],
            datasets: [{
                data: [s.critical, s.high, s.medium, s.low],
                backgroundColor: [SEV_COLORS.critical, SEV_COLORS.high, SEV_COLORS.medium, SEV_COLORS.low],
                borderColor: 'rgba(15, 23, 42, 0.85)',
                borderWidth: 4,
                hoverOffset: 12,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '68%',
            plugins: {
                legend: { display: false },
                tooltip: {
                    backgroundColor: 'rgba(15, 23, 42, 0.95)',
                    titleColor: '#e2e8f0',
                    bodyColor: '#94a3b8',
                    borderColor: 'rgba(148, 163, 184, 0.2)',
                    borderWidth: 1,
                    padding: 12,
                    callbacks: { label: (c) => `${c.label}: ${c.parsed} CVEs` },
                },
            },
        },
    });

    const legend = $('#legendSeverity');
    legend.innerHTML = ['critical', 'high', 'medium', 'low'].map((sev) => `
        <div class="leg">
            <span class="leg-dot" style="background:${SEV_COLORS[sev]}"></span>
            <span style="text-transform:capitalize">${sev}</span>
            <strong>${s[sev]}</strong>
        </div>
    `).join('');
}

function renderTrendChart() {
    const ctx = $('#trendChart').getContext('2d');
    const labels = state.trend.map((t) => t.date);
    charts.trend = new Chart(ctx, {
        type: 'line',
        data: {
            labels,
            datasets: [
                { label: 'Critical', data: state.trend.map((t) => t.critical), borderColor: SEV_COLORS.critical, backgroundColor: 'rgba(239, 68, 68, 0.1)', tension: 0.35, fill: true, pointRadius: 4, pointBackgroundColor: SEV_COLORS.critical, borderWidth: 2 },
                { label: 'High',     data: state.trend.map((t) => t.high),     borderColor: SEV_COLORS.high,     backgroundColor: 'rgba(249, 115, 22, 0.1)', tension: 0.35, fill: true, pointRadius: 4, pointBackgroundColor: SEV_COLORS.high, borderWidth: 2 },
                { label: 'Medium',   data: state.trend.map((t) => t.medium),   borderColor: SEV_COLORS.medium,   backgroundColor: 'rgba(234, 179, 8, 0.08)', tension: 0.35, fill: true, pointRadius: 4, pointBackgroundColor: SEV_COLORS.medium, borderWidth: 2 },
                { label: 'Low',      data: state.trend.map((t) => t.low),      borderColor: SEV_COLORS.low,      backgroundColor: 'rgba(6, 182, 212, 0.06)', tension: 0.35, fill: true, pointRadius: 4, pointBackgroundColor: SEV_COLORS.low, borderWidth: 2 },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            plugins: {
                legend: {
                    position: 'top',
                    align: 'end',
                    labels: { color: '#94a3b8', usePointStyle: true, padding: 16, font: { size: 12 } },
                },
                tooltip: {
                    backgroundColor: 'rgba(15, 23, 42, 0.95)',
                    titleColor: '#e2e8f0',
                    bodyColor: '#94a3b8',
                    borderColor: 'rgba(148, 163, 184, 0.2)',
                    borderWidth: 1,
                    padding: 12,
                },
            },
            scales: {
                x: { grid: { color: 'rgba(148, 163, 184, 0.06)' }, ticks: { color: '#64748b' } },
                y: { beginAtZero: true, grid: { color: 'rgba(148, 163, 184, 0.06)' }, ticks: { color: '#64748b', precision: 0 } },
            },
        },
    });
}

function renderLicenseChart() {
    const ctx = $('#licenseChart').getContext('2d');
    const counts = { Permissive: 0, 'Weak Copyleft': 0, 'Strong Copyleft': 0, 'Network Copyleft': 0, Restrictive: 0 };
    state.licenses.forEach((l) => { counts[l.type] = (counts[l.type] || 0) + l.count; });
    charts.license = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: Object.keys(counts),
            datasets: [{
                data: Object.values(counts),
                backgroundColor: ['#10b981', '#eab308', '#ef4444', '#f97316', '#8b5cf6'],
                borderRadius: 8,
                borderSkipped: false,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { grid: { display: false }, ticks: { color: '#94a3b8', font: { size: 11 } } },
                y: { beginAtZero: true, grid: { color: 'rgba(148, 163, 184, 0.06)' }, ticks: { color: '#64748b', precision: 0 } },
            },
        },
    });
}

function renderLicenseList() {
    const list = $('#licenseList');
    // Ordenar por riesgo (alto primero)
    const order = { high: 0, medium: 1, low: 2 };
    const sorted = [...state.licenses].sort((a, b) => order[a.risk] - order[b.risk] || b.count - a.count);
    list.innerHTML = sorted.map((l) => `
        <div class="lic-row">
            <span class="lic-name">${l.name}</span>
            <span class="lic-count">${l.count} ${l.count === 1 ? 'paquete' : 'paquetes'}</span>
            <span class="lic-risk ${l.risk}">${l.risk === 'low' ? 'OK' : (l.risk === 'medium' ? 'REVISAR' : 'BLOQUEAR')}</span>
        </div>
    `).join('');
}

function renderSBOM() {
    const sbom = state.sbom;
    const items = [
        { label: 'Componentes totales', value: sbom.components_total, cls: '' },
        { label: 'Componentes vulnerables', value: sbom.vulnerable_components, cls: sbom.vulnerable_components > 5 ? 'alert' : 'warn' },
        { label: 'Licencias detectadas', value: sbom.licenses_seen, cls: '' },
        { label: 'Proveedores únicos', value: sbom.supplier_diversity, cls: 'ok' },
        { label: 'Paquetes desactualizados', value: sbom.outdated_packages, cls: sbom.outdated_packages > 5 ? 'warn' : 'ok' },
        { label: 'Formato', value: sbom.format, cls: 'ok', small: true },
    ];
    $('#sbomGrid').innerHTML = items.map((it) => `
        <div class="sbom-item ${it.cls}">
            <div class="sbom-label">${it.label}</div>
            <div class="sbom-value" style="${it.small ? 'font-size:16px;font-family:JetBrains Mono,monospace' : ''}">${it.value}</div>
        </div>
    `).join('');
}

// ---------- Pipeline Shift-Left ----------
function renderPipeline() {
    const total = state.shiftleft.reduce((acc, p) => acc + p.found, 0) || 1;
    const container = $('#pipeline');
    container.innerHTML = state.shiftleft.map((p) => {
        const pct = Math.round((p.found / total) * 100);
        return `
            <div class="pipe-stage" style="border-color:${p.color}33">
                <div class="pipe-phase">${p.phase}</div>
                <div class="pipe-name" style="color:${p.color}">${p.stage}</div>
                <div class="pipe-bar">
                    <div class="pipe-bar-fill" style="width:${pct}%; background:linear-gradient(90deg, ${p.color}, ${p.color}aa)"></div>
                </div>
                <div class="pipe-stats">
                    <div class="pipe-stat">
                        <span class="pipe-stat-label">Found</span>
                        <span class="pipe-stat-val" style="color:${p.color}">${p.found}</span>
                    </div>
                    <div class="pipe-stat">
                        <span class="pipe-stat-label">Blocked</span>
                        <span class="pipe-stat-val">${p.blocked}</span>
                    </div>
                </div>
                <div class="pipe-scans">
                    ${p.scans.map((s) => `<span class="pipe-scan-tag">${s}</span>`).join('')}
                </div>
            </div>
        `;
    }).join('');
}

// ---------- Vulnerability table ----------
function renderVulnTable() {
    const tbody = $('#vulnTbody');
    let data = [...state.vulnerabilities];
    if (state.severityFilter !== 'all') {
        data = data.filter((v) => v.severity === state.severityFilter);
    }
    data.sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || b.cvss - a.cvss);

    if (data.length === 0) {
        tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--text-3);padding:32px">No hay vulnerabilidades en este filtro</td></tr>`;
        return;
    }

    tbody.innerHTML = data.map((v) => `
        <tr>
            <td><span class="sev-badge ${v.severity}">${v.severity}</span></td>
            <td><span class="pkg-name">${v.package}</span></td>
            <td><span class="pkg-version">${v.version}</span></td>
            <td>${v.title}</td>
            <td>${(v.cve || []).map((c) => `<span class="cve-tag">${c}</span>`).join('')}</td>
            <td><span class="cvss-pill" style="color:${SEV_COLORS[v.severity]}">${v.cvss.toFixed(1)}</span></td>
            <td><span class="fix">${v.fixedIn}</span></td>
            <td><span class="phase-tag">${v.phase}</span></td>
        </tr>
    `).join('');
}

// ---------- Filter wiring ----------
function wireFilters() {
    document.querySelectorAll('#severityFilter .chip-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('#severityFilter .chip-btn').forEach((b) => b.classList.remove('active'));
            btn.classList.add('active');
            state.severityFilter = btn.dataset.sev;
            renderVulnTable();
        });
    });
}

function wireRefresh() {
    $('#refreshBtn').addEventListener('click', async () => {
        const btn = $('#refreshBtn');
        btn.classList.add('spinning');
        try {
            await loadAll();
            renderAll();
        } finally {
            setTimeout(() => btn.classList.remove('spinning'), 800);
        }
    });
}

// ---------- Master render ----------
function renderAll() {
    renderStatus();
    renderKPIs();
    renderSeverityChart();
    renderTrendChart();
    renderLicenseChart();
    renderLicenseList();
    renderSBOM();
    renderPipeline();
    renderVulnTable();
    renderSnykCategories();
}

// ---------- Las 5 categorías de Snyk ----------
const SNYK_CATEGORIES = [
    {
        num: '01',
        icon: '📦',
        iconBg: 'linear-gradient(135deg,#06b6d4,#3b82f6)',
        title: 'Dependencias (SCA)',
        subtitle: 'Software Composition Analysis',
        cmd: 'snyk test',
        detects: 'CVEs en librerías npm, pip, maven. CVSS, exploit maturity, fix disponible.',
        inDashboard: true,
    },
    {
        num: '02',
        icon: '⚖️',
        iconBg: 'linear-gradient(135deg,#10b981,#22c55e)',
        title: 'Licencias',
        subtitle: 'License Compliance',
        cmd: 'snyk test --include-licenses',
        detects: 'MIT, GPL, AGPL, Apache. Riesgo legal por tipo de licencia. (En el JSON)',
        inDashboard: true,
    },
    {
        num: '03',
        icon: '🐳',
        iconBg: 'linear-gradient(135deg,#8b5cf6,#a855f7)',
        title: 'Contenedores',
        subtitle: 'Container Security',
        cmd: 'snyk container test <image>',
        detects: 'CVEs en imágenes Docker, base images desactualizadas, paquetes del OS.',
        inDashboard: false,
    },
    {
        num: '04',
        icon: '🏗️',
        iconBg: 'linear-gradient(135deg,#f59e0b,#fbbf24)',
        title: 'Infraestructura (IaC)',
        subtitle: 'Infrastructure as Code',
        cmd: 'snyk iac test',
        detects: 'Terraform, Kubernetes, CloudFormation. Buckets públicos, SG abiertos.',
        inDashboard: false,
    },
    {
        num: '05',
        icon: '🔍',
        iconBg: 'linear-gradient(135deg,#ef4444,#f97316)',
        title: 'Código fuente (SAST)',
        subtitle: 'Static Application Security Testing',
        cmd: 'snyk code test',
        detects: 'SQL injection, XSS, secrets hardcoded, weak crypto en tu código.',
        inDashboard: false,
    },
];

function renderSnykCategories() {
    const container = $('#snykCategories');
    if (!container) return;
    container.innerHTML = SNYK_CATEGORIES.map((c) => `
        <div class="cat-card ${c.inDashboard ? 'active' : 'inactive'}">
            <span class="cat-status ${c.inDashboard ? 'in-dashboard' : 'cli-only'}">
                ${c.inDashboard ? '✓ En dashboard' : '⌨ Solo CLI'}
            </span>
            <div class="cat-num">${c.num}</div>
            <div class="cat-icon" style="background:${c.iconBg}">${c.icon}</div>
            <div class="cat-title">${c.title}</div>
            <div class="cat-subtitle">${c.subtitle}</div>
            <code class="cat-cmd">${c.cmd}</code>
            <div class="cat-detects"><strong>Detecta:</strong> ${c.detects}</div>
        </div>
    `).join('');
}

// ---------- Boot ----------
(async function main() {
    try {
        await loadAll();
        renderAll();
        wireFilters();
        wireRefresh();
    } catch (err) {
        console.error('Error cargando datos:', err);
        $('#statusText').textContent = 'Error cargando datos';
        $('#statusPill').classList.add('synthetic');
    }
})();
