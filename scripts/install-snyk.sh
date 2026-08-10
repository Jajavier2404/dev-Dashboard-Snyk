#!/usr/bin/env bash
# Intenta instalar Snyk CLI automáticamente.
# Snyk es el corazón de este proyecto - instalarlo permite datos reales en el dashboard.
set -euo pipefail

echo "============================================================"
echo "  Instalador de Snyk CLI"
echo "============================================================"

if command -v snyk >/dev/null 2>&1; then
    echo "[✓] Snyk CLI ya está instalado: $(snyk --version 2>&1 | head -1)"
    echo ""
    echo "Estado de autenticación:"
    snyk whoami 2>&1 || {
        echo "  No autenticado. Para conectar:"
        echo "  snyk auth     # te pedirá el token (https://app.snyk.io/account)"
    }
    exit 0
fi

echo "[i] Snyk CLI no encontrado. Intentando instalar..."

# Detectar sistema operativo
OS="$(uname -s)"
case "$OS" in
    Linux*)  PLATFORM="linux" ;;
    Darwin*) PLATFORM="mac" ;;
    *)       echo "[✗] Sistema operativo no soportado: $OS"; exit 1 ;;
esac

# Intentar varias opciones de instalación
if command -v npm >/dev/null 2>&1; then
    echo "[1/3] Instalando vía npm (recomendado)..."
    if npm install -g snyk 2>/dev/null; then
        echo "[✓] Instalación vía npm exitosa"
    fi
elif command -v brew >/dev/null 2>&1 && [ "$PLATFORM" = "mac" ]; then
    echo "[1/3] Instalando vía Homebrew..."
    brew tap snyk/tap
    brew install snyk
elif command -v snap >/dev/null 2>&1 && [ "$PLATFORM" = "linux" ]; then
    echo "[1/3] Instalando vía snap..."
    sudo snap install snyk
else
    echo "[✗] No se encontró npm, brew ni snap. Instala Snyk manualmente:"
    echo "    https://docs.snyk.io/getting-started/install-the-snyk-cli"
    exit 1
fi

# Verificar instalación
if command -v snyk >/dev/null 2>&1; then
    echo ""
    echo "[✓] Snyk CLI instalado: $(snyk --version 2>&1 | head -1)"
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "  Para activar el modo de datos en vivo:"
    echo "    1. Crea una cuenta en https://snyk.io (gratis)"
    echo "    2. Obtén tu token en https://app.snyk.io/account"
    echo "    3. Ejecuta:  snyk auth"
    echo "    4. Reinicia el dashboard:  ./start.sh"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
else
    echo "[✗] La instalación no tuvo éxito. El dashboard funcionará en modo demo."
    exit 1
fi
