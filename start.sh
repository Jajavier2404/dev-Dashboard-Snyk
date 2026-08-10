#!/usr/bin/env bash
# Arranca el dashboard de DevSecOps.
# Uso: ./start.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "============================================================"
echo "  DevSecOps Dashboard"
echo "============================================================"

# 1. Detectar Snyk CLI (opcional)
if command -v snyk >/dev/null 2>&1; then
    echo "  [+] Snyk CLI detectado: $(snyk --version 2>&1 | head -1)"
else
    echo "  [i] Snyk CLI NO instalado -> se usarán datos sintéticos (CVEs públicos)"
    echo "      Para datos en vivo, instala Snyk:  npm i -g snyk && snyk auth"
fi

# 2. Crear venv si no existe
if [ ! -d ".venv" ]; then
    echo "  [+] Creando entorno virtual..."
    python3 -m venv .venv
fi

# 3. Instalar deps
echo "  [+] Instalando dependencias Python..."
# shellcheck disable=SC1091
source .venv/bin/activate
pip install --quiet --upgrade pip
pip install --quiet -r backend/requirements.txt

# 4. Arrancar
echo "  [+] Arrancando servidor..."
echo "      http://localhost:8000"
echo "============================================================"
exec python3 backend/main.py
