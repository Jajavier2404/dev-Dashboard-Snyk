# 📘 Guía: Cómo aplicar DevSecOps + Snyk a un software YA HECHO

> **Objetivo:** Tomar cualquier proyecto existente y aplicarle todo lo visto en clase: análisis de dependencias, licencias, contenedores, infraestructura y código fuente — todo con Snyk.

---

## 🎯 Resumen ejecutivo (TL;DR)

| Paso | Qué haces | Tiempo |
|---|---|---|
| 1 | Instalar Snyk CLI | 2 min |
| 2 | Autenticarse con Snyk.io | 2 min |
| 3 | Identificar el tipo de proyecto | 1 min |
| 4 | Ejecutar los 5 análisis de Snyk | 5 min |
| 5 | Visualizar resultados en el dashboard | 2 min |
| **Total** | | **~12 min** |

---

## 📋 ANTES DE EMPEZAR — Requisitos

| Requisito | Para qué |
|---|---|
| Node.js instalado | Para instalar Snyk CLI con `npm` |
| Python 3.8+ | Para correr el dashboard |
| Una carpeta con código | Tu proyecto a analizar |
| Conexión a internet | Para autenticarte y consultar la DB de Snyk |
| Navegador | Para crear cuenta gratuita en snyk.io |

---

## 🚀 PASO 1: Instalar Snyk CLI

Abre una terminal y ejecuta:

```bash
npm install -g snyk
```

**Verificar que se instaló:**
```bash
snyk --version
```

Debería mostrar algo como `1.1306.3`.

**Si no tienes npm**, alternativas:
- Mac: `brew tap snyk/tap && brew install snyk`
- Linux: descarga desde https://github.com/snyk/cli/releases
- Windows: igual descarga el `.exe`

---

## � PASO 2: Crear cuenta y autenticarse

### 2.1 Crear cuenta (gratis)

1. Abre https://snyk.io
2. Click en **"Sign Up"**
3. Regístrate con email o GitHub
4. Confirma el email

### 2.2 Obtener token

1. Una vez logueado, ve a https://app.snyk.io/account
2. Copia el **API Token** (es una cadena larga)

### 2.3 Autenticarse

En la terminal:

```bash
snyk auth
```

Esto te abre el navegador para vincular la cuenta. **O** configura el token directamente:

```bash
export SNYK_TOKEN="pegar-tu-token-aqui"
```

### 2.4 Verificar

```bash
snyk whoami
```

Debe mostrar tu email.

---

## 🔍 PASO 3: Identificar tu proyecto

Antes de escanear, necesitas saber qué tiene tu proyecto. Ve a la carpeta:

```bash
cd /ruta/a/tu/proyecto
ls -la
```

Busca estos archivos:

| Archivo | Qué significa | Qué escanea Snyk |
|---|---|---|
| `package.json` | Proyecto JavaScript/Node | `snyk test` lo detecta |
| `requirements.txt` | Proyecto Python | `snyk test` lo detecta |
| `pom.xml` | Proyecto Java/Maven | `snyk test` lo detecta |
| `Gemfile` | Proyecto Ruby | `snyk test` lo detecta |
| `go.mod` | Proyecto Go | `snyk test` lo detecta |
| `Dockerfile` | Tiene imagen Docker | `snyk container test` |
| `*.tf` | Terraform | `snyk iac test` |
| `*.yaml` (k8s) | Kubernetes | `snyk iac test` |
| `*.py`, `*.js` | Código fuente | `snyk code test` |

**Si encuentras alguno, anotalo.** Eso te dice qué análisis aplicar.

---

## 🔬 PASO 4: Ejecutar los 5 análisis de Snyk

### **Análisis 1 — Dependencias (SCA)** ⭐

```bash
snyk test
```

**Qué detecta:**
- ✅ Vulnerabilidades (CVEs) en librerías npm, pip, maven, etc.
- ✅ Licencias (MIT, GPL, Apache)
- ✅ Fix disponible para cada vulnerabilidad
- ✅ CVSS score de cada bug

**Output ejemplo:**
```
✗ Critical severity vulnerability found in lodash
  Description: Prototype Pollution
  CVE: CVE-2020-8203
  Fixed in: 4.17.21
  License: MIT
```

**Para automatizarlo (CI/CD):**
```bash
snyk test --json > reporte-vulns.json
snyk test --html > reporte-vulns.html
```

### **Análisis 2 — Licencias**

> ⚠️ **Nota importante:** El comando `snyk licenses` ya **no existe** en versiones nuevas de Snyk CLI. Las licencias ahora se incluyen dentro de `snyk test` con el flag `--include-licenses`.

```bash
# Forma 1: Incluir licencias en el escaneo de vulnerabilidades
snyk test --include-licenses

# Forma 2: Generar reporte JSON con TODO (vulns + licencias)
snyk test --include-licenses --json > reporte-completo.json

# Forma 3: Reporte HTML con licencias visualizadas
snyk test --include-licenses --html > reporte-completo.html
```

**Qué detecta:**
- ✅ Lista de todas las licencias en tu proyecto
- ✅ Conteo de paquetes por licencia
- ✅ Aviso de licencias problemáticas (GPL, AGPL)

**¿Por qué no se ven en la terminal?**

Aunque Snyk detecta las licencias, el modo "humano" de la terminal **NO las imprime** (solo muestra vulnerabilidades). Para verlas tienes 3 opciones:

```bash
# 1. Verlas en el JSON
snyk test --include-licenses --json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for lic in data.get('licenses', []):
    print(f\"  {lic['name']}: {lic['count']} paquetes ({lic['type']})\")
"

# 2. Verlas en la web (subir el proyecto)
snyk monitor
# Luego ir a https://app.snyk.io

# 3. Verlas en HTML
snyk test --include-licenses --html > reporte.html
# Abrir reporte.html en el navegador
```

### **Análisis 3 — Contenedores Docker**

Si tu proyecto tiene un `Dockerfile`:

```bash
# Construir imagen primero
docker build -t mi-app:test .

# Escanear
snyk container test mi-app:test
```

**Qué detecta:**
- ✅ CVEs en la imagen base (ej. `python:3.8-slim`)
- ✅ Paquetes del sistema operativo vulnerables
- ✅ Versiones desactualizadas de librerías del sistema
- ✅ Configuración insegura del Dockerfile

**También puedes escanear imágenes públicas:**
```bash
snyk container test python:3.8-slim
snyk container test node:14
```

### **Análisis 4 — Infraestructura como Código (IaC)**

Si tu proyecto tiene archivos Terraform o Kubernetes:

```bash
snyk iac test
```

**Qué detecta:**
- ✅ Buckets S3 sin encriptación o públicos
- ✅ Security groups abiertos a 0.0.0.0/0
- ✅ Bases de datos sin cifrar
- ✅ Pods de Kubernetes sin resource limits
- ✅ Secretos hardcoded en archivos de configuración

### **Análisis 5 — Código fuente (SAST)**

Para analizar bugs en tu propio código:

```bash
snyk code test
```

**Qué detecta:**
- ✅ SQL Injection
- ✅ Cross-Site Scripting (XSS)
- ✅ Command Injection
- ✅ Path Traversal
- ✅ Hardcoded secrets (API keys, passwords)
- ✅ Weak cryptography

---

## 📊 PASO 5: Ver los resultados en el dashboard

Una vez que tienes los análisis de Snyk, puedes ver los resultados en el dashboard que ya tienes.

### **5.1 Si ya tienes el dashboard corriendo:**

```bash
cd /ruta/al/devsecops-dashboard
./start.sh
```

Abre `http://localhost:8000`.

### **5.2 Para ver TUS datos (no los del demo):**

El dashboard actual usa datos del `target-project/` de demostración. Para ver los de **tu proyecto real**, necesitas:

**Opción A — Copiar los archivos de tu proyecto al dashboard:**

```bash
# Copia los archivos de tu proyecto
cp /ruta/a/tu/proyecto/package.json devsecops-dashboard/target-project/
cp /ruta/a/tu/proyecto/requirements.txt devsecops-dashboard/target-project/

# Instala las dependencias
cd devsecops-dashboard/target-project
npm install
pip install -r requirements.txt

# Reinicia el dashboard
cd ..
./start.sh
```

**Opción B — Escanear tu proyecto directamente y ver el JSON:**

```bash
# En tu proyecto real
snyk test --json > mi-reporte.json

# Abrir el JSON en cualquier editor o visor
```

---

## 📝 EJEMPLO COMPLETO — Paso a paso con un proyecto real

Supongamos que tienes un proyecto en `/mi-proyecto/`:

```bash
# 1. Ir al proyecto
cd /mi-proyecto

# 2. Ver qué tiene
ls
# package.json  requirements.txt  Dockerfile  main.py  ...

# 3. Análisis 1: Dependencias
snyk test
# → Output: 16 vulnerabilidades encontradas

# 4. Análisis 2: Licencias (incluido en el mismo comando)
snyk test --include-licenses
# → Las licencias NO se ven en la terminal, están en el JSON:
snyk test --include-licenses --json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for lic in data.get('licenses', []):
    print(f\"  {lic['name']}: {lic['count']} paquetes ({lic['type']})\")
"
# → Output: 9 MIT, 1 GPL-3.0 (problema)

# 5. Análisis 3: Contenedor (si tiene Dockerfile)
docker build -t mi-app .
snyk container test mi-app
# → Output: CVEs en python:3.8-slim base image

# 6. Análisis 4: IaC (si tiene Terraform)
snyk iac test
# → Output: S3 bucket público

# 7. Análisis 5: SAST
snyk code test
# → Output: SQL injection en main.py línea 42
```

---

## 🎤 PARA TU EXPOSICIÓN — Cómo demostrarlo

### **Opción A: Demostrar con tu propio proyecto**

1. Toma cualquier proyecto de los que tienes (`silver-proyecto-final`, etc.)
2. Sigue los pasos de esta guía
3. Muestra los resultados en la terminal

### **Opción B: Demostrar con el demo**

1. Usa `target-project/` (ya viene configurado)
2. Ejecuta los 5 análisis
3. Muestra el dashboard

### **Opción C: Demostrar ambos**

1. Primero el demo (rápido)
2. Después uno de tus proyectos reales (impactante)

---

## �️ COMANDO RÁPIDO — "Escanear todo de una vez"

Crea un archivo `escanear-todo.sh`:

```bash
#!/bin/bash
echo "===== ANÁLISIS 1: Dependencias (CVEs) ====="
snyk test
echo ""
echo "===== ANÁLISIS 2: Licencias (incluido en test) ====="
echo "Las licencias están dentro de snyk test. Para verlas:"
snyk test --include-licenses --json 2>/dev/null | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    licenses = data.get('licenses', [])
    if licenses:
        for lic in licenses:
            print(f\"  {lic['name']}: {lic['count']} paquetes ({lic['type']})\")
    else:
        print('  No se encontraron datos de licencias')
except:
    print('  (Requiere autenticación para ver licencias en JSON)')
" 2>/dev/null || echo "  (Requiere snyk auth)"
echo ""
echo "===== ANÁLISIS 3: Contenedor ====="
if [ -f Dockerfile ]; then
    docker build -t app:test .
    snyk container test app:test
else
    echo "No hay Dockerfile"
fi
echo ""
echo "===== ANÁLISIS 4: IaC ====="
if ls *.tf 2>/dev/null || ls k8s/*.yaml 2>/dev/null; then
    snyk iac test
else
    echo "No hay archivos IaC"
fi
echo ""
echo "===== ANÁLISIS 5: SAST ====="
snyk code test
```

Úsalo así:
```bash
chmod +x escanear-todo.sh
./escanear-todo.sh
```

---

## ❓ PREGUNTAS FRECUENTES

### **"¿Necesito pagar?"**
No. Snyk tiene plan gratuito. Para empresas grandes tiene planes pagos.

### **"¿Snyk es seguro?"**
Sí. Snyk cumple SOC2, ISO 27001, GDPR. Tu código se sube a sus servidores pero está cifrado.

### **"¿Y si no quiero subir mi código?"**
Usa `snyk test` local sin `snyk monitor`. El primero solo consulta la DB, el segundo sube el proyecto.

### **"¿Cuánto tarda?"**
Depende del tamaño del proyecto. Para uno pequeño: 30 segundos. Para uno grande: 5-10 minutos.

### **"¿Funciona sin internet?"**
No. Snyk necesita consultar su base de datos en la nube.

---

## 📚 Recursos adicionales

- Documentación oficial: https://docs.snyk.io
- Catálogo de errores: https://docs.snyk.io/scan-with-snyk/error-catalog
- Base de datos de CVEs: https://cve.mitre.org
- NVD (US gov): https://nvd.nist.gov

---

## ✅ Checklist final

- [ ] Snyk CLI instalado (`snyk --version` funciona)
- [ ] Autenticado (`snyk whoami` muestra tu email)
- [ ] Identifiqué qué tiene mi proyecto
- [ ] Ejecuté `snyk test` (vulnerabilidades + licencias)
- [ ] Si tiene Dockerfile: ejecuté `snyk container test`
- [ ] Si tiene Terraform/K8s: ejecuté `snyk iac test`
- [ ] Ejecuté `snyk code test`
- [ ] Puedo mostrar los resultados en el dashboard o terminal
