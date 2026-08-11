#!/usr/bin/env bash
# ============================================================================
# escanear-todo.sh - Escanea un proyecto con TODAS las capacidades de Snyk
# ============================================================================
# Uso:
#   ./escanear-todo.sh                  # Escanea el directorio actual
#   ./escanear-todo.sh /ruta/proyecto   # Escanea una ruta específica
#
# Detecta automáticamente qué tiene el proyecto y aplica los análisis
# correspondientes. Genera un reporte completo en formato JSON.
# ============================================================================

set -uo pipefail

# Colores
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
GRAY='\033[0;90m'
BOLD='\033[1m'
NC='\033[0m'

# Args
TARGET_DIR="${1:-$(pwd)}"
TIMESTAMP=$(date +"%Y%m%d-%H%M%S")
REPORT_DIR="${TARGET_DIR}/snyk-report-${TIMESTAMP}"

# Verificar Snyk
if ! command -v snyk >/dev/null 2>&1; then
    echo -e "${RED}[ERROR]${NC} Snyk CLI no está instalado"
    echo "Instala con: npm install -g snyk"
    exit 1
fi

# Verificar auth
if ! snyk whoami >/dev/null 2>&1; then
    echo -e "${YELLOW}[AVISO]${NC} No estás autenticado en Snyk"
    echo "Ejecuta: snyk auth"
    echo ""
fi

mkdir -p "${REPORT_DIR}"

echo -e "${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║${NC}${BOLD}          ESCANEO COMPLETO DE SNYK                            ${NC}${CYAN}║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}"
echo -e "${GRAY}Proyecto:${NC} ${TARGET_DIR}"
echo -e "${GRAY}Reporte:${NC}  ${REPORT_DIR}"
echo ""

cd "${TARGET_DIR}" || exit 1

# ----------------------------------------------------------------------------
# ANÁLISIS 1: DEPENDENCIAS (SCA)
# ----------------------------------------------------------------------------
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${BOLD}  ANÁLISIS 1/5 · DEPENDENCIAS (SCA)${NC}"
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

if [ -f "package.json" ] || [ -f "requirements.txt" ] || [ -f "pom.xml" ] || [ -f "Gemfile" ] || [ -f "go.mod" ]; then
    snyk test --json > "${REPORT_DIR}/01-dependencies.json" 2>&1 || true
    echo -e "${GREEN}✓${NC} Escaneo de dependencias completado"
    echo -e "${GRAY}  → ${REPORT_DIR}/01-dependencies.json${NC}"
else
    echo -e "${YELLOW}⊘${NC} No se detectaron archivos de dependencias (package.json, requirements.txt, etc.)"
fi
echo ""

# ----------------------------------------------------------------------------
# ANÁLISIS 2: LICENCIAS (incluidas en snyk test --include-licenses)
# ----------------------------------------------------------------------------
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${BOLD}  ANÁLISIS 2/5 · LICENCIAS${NC}"
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

if [ -f "package.json" ] || [ -f "requirements.txt" ] || [ -f "pom.xml" ]; then
    # En Snyk CLI moderno, las licencias se incluyen con --include-licenses
    # y están dentro del JSON de snyk test
    snyk test --include-licenses --json > "${REPORT_DIR}/02-licenses.json" 2>&1 || true
    # Extraer solo la parte de licencias del JSON
    python3 -c "
import json
try:
    with open('${REPORT_DIR}/02-licenses.json') as f:
        data = json.load(f)
    licenses = data.get('licenses', [])
    with open('${REPORT_DIR}/02-licencias-resumen.json', 'w') as out:
        json.dump({'licenses': licenses, 'total_packages': sum(l.get('count', 0) for l in licenses)}, out, indent=2)
    if licenses:
        print('  Licencias detectadas:')
        for lic in licenses:
            print(f\"    • {lic.get('name')}: {lic.get('count')} paquetes ({lic.get('type')})\")
except Exception as e:
    print(f'  (No se pudieron procesar las licencias: {e})')
" 2>/dev/null
    echo -e "${GREEN}✓${NC} Escaneo de licencias completado"
    echo -e "${GRAY}  → ${REPORT_DIR}/02-licenses.json${NC}"
    echo -e "${GRAY}  → ${REPORT_DIR}/02-licencias-resumen.json (solo licencias)${NC}"
else
    echo -e "${YELLOW}⊘${NC} No hay manifiestos de dependencias para analizar licencias"
fi
echo ""

# ----------------------------------------------------------------------------
# ANÁLISIS 3: CONTENEDORES
# ----------------------------------------------------------------------------
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${BOLD}  ANÁLISIS 3/5 · CONTENEDORES DOCKER${NC}"
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

if [ -f "Dockerfile" ]; then
    # Intentar construir y escanear
    IMAGE_NAME="snyk-scan-${TIMESTAMP}"
    if command -v docker >/dev/null 2>&1; then
        echo -e "${GRAY}  Construyendo imagen Docker...${NC}"
        if docker build -t "${IMAGE_NAME}" . >/dev/null 2>&1; then
            snyk container test "${IMAGE_NAME}" --json > "${REPORT_DIR}/03-container.json" 2>&1 || true
            docker rmi "${IMAGE_NAME}" >/dev/null 2>&1 || true
            echo -e "${GREEN}✓${NC} Escaneo de contenedor completado"
            echo -e "${GRAY}  → ${REPORT_DIR}/03-container.json${NC}"
        else
            echo -e "${YELLOW}⊘${NC} No se pudo construir la imagen Docker"
        fi
    else
        echo -e "${YELLOW}�${NC} Docker no está instalado — saltando análisis de contenedor"
        echo -e "${GRAY}  Tip: instala Docker para analizar imágenes${NC}"
    fi
elif [ -f "docker-compose.yml" ] || [ -f "docker-compose.yaml" ]; then
    echo -e "${YELLOW}⊘${NC} Se detectó docker-compose — analiza cada servicio manualmente"
else
    echo -e "${YELLOW}⊘${NC} No se detectó Dockerfile"
fi
echo ""

# ----------------------------------------------------------------------------
# ANÁLISIS 4: INFRAESTRUCTURA COMO CÓDIGO (IaC)
# ----------------------------------------------------------------------------
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${BOLD}  ANÁLISIS 4/5 · INFRAESTRUCTURA (IaC)${NC}"
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

if ls *.tf 2>/dev/null | head -1 >/dev/null 2>&1; then
    echo -e "${GRAY}  Archivos Terraform detectados:${NC}"
    ls *.tf 2>/dev/null | head -5
    snyk iac test --json > "${REPORT_DIR}/04-iac.json" 2>&1 || true
    echo -e "${GREEN}✓${NC} Escaneo de IaC completado"
    echo -e "${GRAY}  → ${REPORT_DIR}/04-iac.json${NC}"
elif ls k8s/*.yaml 2>/dev/null | head -1 >/dev/null 2>&1; then
    echo -e "${GRAY}  Manifiestos Kubernetes detectados:${NC}"
    ls k8s/*.yaml 2>/dev/null | head -5
    snyk iac test --json > "${REPORT_DIR}/04-iac.json" 2>&1 || true
    echo -e "${GREEN}✓${NC} Escaneo de IaC completado"
    echo -e "${GRAY}  → ${REPORT_DIR}/04-iac.json${NC}"
elif find . -name "*.yaml" -path "*k8s*" 2>/dev/null | head -1 >/dev/null; then
    snyk iac test --json > "${REPORT_DIR}/04-iac.json" 2>&1 || true
    echo -e "${GREEN}✓${NC} Escaneo de IaC completado"
else
    echo -e "${YELLOW}⊘${NC} No se detectaron archivos de Terraform ni Kubernetes"
fi
echo ""

# ----------------------------------------------------------------------------
# ANÁLISIS 5: CÓDIGO FUENTE (SAST)
# ----------------------------------------------------------------------------
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${BOLD}  ANÁLISIS 5/5 · CÓDIGO FUENTE (SAST)${NC}"
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

# Detectar lenguajes
HAS_CODE=false
for ext in py js java rb go ts; do
    if find . -name "*.${ext}" -not -path "*/node_modules/*" -not -path "*/.venv/*" -not -path "*/dist/*" 2>/dev/null | head -1 >/dev/null; then
        HAS_CODE=true
        break
    fi
done

if [ "${HAS_CODE}" = true ]; then
    snyk code test --json > "${REPORT_DIR}/05-sast.json" 2>&1 || true
    echo -e "${GREEN}✓${NC} Escaneo de código fuente completado"
    echo -e "${GRAY}  → ${REPORT_DIR}/05-sast.json${NC}"
else
    echo -e "${YELLOW}⊘${NC} No se detectó código fuente para analizar"
fi
echo ""

# ----------------------------------------------------------------------------
# RESUMEN
# ----------------------------------------------------------------------------
echo -e "${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║${NC}${BOLD}                     RESUMEN                                   ${NC}${CYAN}║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${GRAY}Reportes generados:${NC}"
ls -la "${REPORT_DIR}/" 2>/dev/null | tail -n +2 | awk '{print "  • "$9" ("$5" bytes)"}' | grep -v "^  • $\|^  • \\."
echo ""
echo -e "${GRAY}Próximos pasos:${NC}"
echo "  1. Abre los archivos JSON para ver los detalles"
echo "  2. Visita https://app.snyk.io para ver el dashboard completo"
echo "  3. O ejecuta el dashboard local para visualizar:"
echo -e "     ${BLUE}cd /home/javs/Desktop/Javs/ProyectosPrograming/devsecops-dashboard && ./start.sh${NC}"
echo ""
