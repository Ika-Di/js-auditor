# JS Auditor v1.7

> Herramienta de auditoría de seguridad automatizada para proyectos JavaScript/TypeScript.
> Combina **8 herramientas especializadas** en un flujo de **4 fases** y genera un **informe HTML profesional** listo para entregar al cliente.

**Autor:** ZeroX Security Tools
**Versión:** 1.7
**Actualizado:** 2026-03-01
**Plataforma:** Linux (Kali recomendado)

---

## Contenido

- [¿Qué hace?](#qué-hace)
- [Herramientas integradas](#herramientas-integradas-8)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Instalación](#instalación)
- [Uso](#uso)
- [Fases de la auditoría](#fases-de-la-auditoría)
- [Reglas Semgrep personalizadas](#reglas-semgrep-personalizadas)
- [ESLint — Reglas de seguridad](#eslint--reglas-de-seguridad-whitelist)
- [Nuclei — Templates utilizados](#nuclei--templates-utilizados)
- [Cobertura](#cobertura)
- [Entrega al cliente](#entrega-al-cliente)
- [Historial de versiones](#historial-de-versiones)

---

## ¿Qué hace?

JS Auditor analiza proyectos JavaScript/TypeScript desde múltiples ángulos:

| Capa | Qué busca |
|---|---|
| **SAST** | Vulnerabilidades en el código fuente (SQL Injection, XSS, eval, hardcoded secrets) |
| **DAST** | Vulnerabilidades en la app en ejecución (CORS, JWT, headers, endpoints expuestos) |
| **SCA** | Dependencias con CVEs conocidos (directas y transitivas) |
| **Secretos** | API keys, tokens y contraseñas en el historial de Git |

Al terminar genera un informe HTML con resumen ejecutivo, recomendaciones priorizadas y tabla detallada de hallazgos.

---

## Herramientas integradas (8)

| # | Herramienta | Tipo | Qué detecta |
|---|---|---|---|
| 1 | **Semgrep** | SAST | SQL Injection, XSS, eval peligroso, hardcoded secrets, env vars sin validar |
| 2 | **ESLint** | SAST seguridad | no-eval, no-new-func, path traversal, prototype pollution, ReDoS (solo reglas de seguridad) |
| 3 | **njsscan** | SAST Node.js | Prototype pollution, command injection, path traversal, deserialización insegura (OWASP) |
| 4 | **npm audit** | SCA básico | Vulnerabilidades en dependencias directas |
| 5 | **Snyk** | SCA profundo | Dependencias transitivas + CVEs (requiere cuenta gratuita en snyk.io) |
| 6 | **retire.js** | JS embebido | Librerías JS vulnerables copiadas directamente (jQuery, lodash, Bootstrap) |
| 7 | **Nuclei** | DAST moderno | Next.js, React, JWT, CORS, headers de seguridad, APIs expuestas (requiere `--url`) |
| 8 | **Gitleaks** | Secretos en git | API keys, passwords y tokens expuestos en historial de commits |

---

## Estructura del proyecto

```
js-auditor/
├── auditor.py              → script principal (v1.7)
├── MANUAL.md               → este manual
├── eslint.config.js        → configuración ESLint flat config (v10)
├── package.json            → dependencias Node.js del proyecto
├── config/
│   └── rules.yaml          → reglas Semgrep personalizadas
├── samples/
│   └── sample_vulnerable.js  → archivo de prueba con vulnerabilidades reales
├── targets/                → repositorios a auditar (no se suben a git)
└── reports/                → informes HTML generados automáticamente (no se suben a git)
```

---

## Instalación

### Requisitos del sistema

- Kali Linux (recomendado) o cualquier Linux
- Python 3.8+
- Node.js + npm

### Instalar dependencias

```bash
# 1. Herramientas del sistema
sudo apt install -y gitleaks nuclei

# 2. Semgrep
pip install semgrep --break-system-packages

# 3. njsscan (SAST Node.js — OWASP)
pip install njsscan --break-system-packages

# 4. Snyk (requiere cuenta gratuita en snyk.io)
sudo npm install -g snyk
snyk config set api=TU_TOKEN_AQUI

# 5. Dependencias Node.js del proyecto (ESLint + retire.js)
cd /home/kali/js-auditor
npm install

# 6. Alias de conveniencia (añadir al ~/.zshrc o ~/.bashrc)
alias audit='python3 /home/kali/js-auditor/auditor.py'
```

### Verificar instalación

```bash
python3 auditor.py --version
# → JS Auditor v1.7 — ZeroX Security Tools
```

---

## Uso

### Flags disponibles

| Flag | Abreviatura | Descripción | Ejemplo |
|---|---|---|---|
| `--url` | — | URL de la app en producción para DAST con Nuclei | `--url https://app.com` |
| `--output` | `-o` | Nombre personalizado para el informe | `--output cliente-acme` |
| `--version` | — | Muestra la versión y sale | `--version` |
| `--help` | `-h` | Muestra la ayuda | `--help` |

### Auditoría básica (solo código)

```bash
python3 auditor.py /ruta/al/proyecto

# Con alias configurado:
audit /ruta/al/proyecto
```

### Auditoría completa (código + app en producción)

```bash
python3 auditor.py /ruta/al/proyecto --url https://app-del-cliente.com
```

### Auditoría con nombre de cliente personalizado

```bash
# El informe se guardará como: reports/cliente-acme_2026-03-01.html
python3 auditor.py /ruta/al/proyecto --output cliente-acme

# Forma corta con -o
audit targets/mi-proyecto -o cliente-acme
```

### Combinando todos los flags

```bash
audit targets/tx-indexer \
  --url https://dashboard.itx-indexer.com/ \
  --output cliente-tx-indexer
```

### Ejemplos reales

```bash
# Auditar archivo individual
audit samples/sample_vulnerable.js

# Auditar proyecto completo sin DAST
audit targets/tx-indexer

# Auditoría completa con nombre de cliente
audit targets/tx-indexer \
  --url https://dashboard.itx-indexer.com/ \
  --output cliente-tx-indexer

# Ver versión instalada
audit --version

# Copiar informe al escritorio de Windows (desde WSL)
scp mv-kali:/home/kali/js-auditor/reports/cliente-tx-indexer_FECHA.html \
    "/mnt/c/Users/ZeroX_Lab/Desktop/"
```

---

## Fases de la auditoría

### Fase 1 — Reconocimiento

Analiza la estructura del proyecto **sin ejecutar código**:

- Cuenta archivos `.js`, `.ts`, `.tsx`, `.jsx` (excluyendo `.d.ts` y `node_modules`)
- Cuenta el total de líneas de código real
- Detecta `package.json`, `.env`, `.gitignore`
- Detecta si es un repositorio Git
- Lee las dependencias del proyecto
- Verifica qué herramientas están disponibles antes de empezar

### Fase 2 — Análisis automático

Ejecuta las 8 herramientas en secuencia con spinner de progreso:

1. **Semgrep** — escanea el código con reglas personalizadas (`config/rules.yaml`)
2. **ESLint** — analiza solo reglas de seguridad, descartando 500+ avisos de calidad
3. **njsscan** — SAST específico para Node.js con reglas de OWASP
4. **npm audit** — consulta la base de datos de vulnerabilidades de npm
5. **Snyk** — análisis profundo de dependencias transitivas + CVEs
6. **retire.js** — detecta librerías JS vulnerables embebidas en el código
7. **Nuclei** — análisis dinámico de la app en ejecución (solo si se pasa `--url`)
8. **Gitleaks** — escanea **todo el historial de commits** en busca de secretos

### Fase 3 — Clasificación y deduplicación

Unifica todos los hallazgos, los clasifica por severidad y **deduplica automáticamente**:

- 🔴 **Alto** — vulnerabilidades críticas que deben corregirse inmediatamente
- 🟡 **Medio** — problemas de seguridad moderados
- 🟢 **Bajo** — avisos de buenas prácticas de seguridad

**Deduplicación inteligente:** si la misma regla se detecta varias veces en el mismo archivo (ej. `HELIUS_API_KEY` en 3 líneas), se agrupa en una sola fila mostrando todas las líneas afectadas. Gitleaks, Snyk y npm audit nunca se deduplicán porque cada hallazgo es un secreto o CVE independiente.

### Fase 4 — Informe HTML

Genera el informe en `reports/` con:

- **Resumen ejecutivo** — párrafo en lenguaje no técnico con nivel de riesgo global
- **Badges** de las 8 herramientas utilizadas
- **Tarjetas de resumen** con contadores por severidad
- **Recomendaciones priorizadas** — dinámicas según los hallazgos reales (acciones inmediatas, corto plazo, buenas prácticas)
- **Tabla detallada** con archivo, línea, regla, descripción y solución
- Info de commit y autor para hallazgos de Gitleaks

---

## Reglas Semgrep personalizadas

Ubicación: `config/rules.yaml`

| Regla | Severidad | Qué detecta |
|---|---|---|
| `sql-injection-inline` | ERROR | `db.query("..." + variable)` directo |
| `sql-injection-variable` | ERROR | `const query = "..." + variable` |
| `hardcoded-password` | ERROR | Variables con password/passwd/pwd con valor literal |
| `hardcoded-api-key` | ERROR | Variables con api_key/secret_key/token con valor literal |
| `xss-innerhtml` | ERROR | `element.innerHTML = variable` sin sanitizar |
| `xss-document-write` | ERROR | `document.write(variable)` |
| `eval-danger` | WARNING | `eval()` con strings o variables de entrada |
| `settimeout-danger` | WARNING | `setTimeout()` con string o variable de entrada |
| `new-function-danger` | WARNING | `new Function()` con dato peligroso |
| `console-log-secret` | WARNING | `console.log()` con variables que contienen secrets |
| `env-secret-without-validation` | INFO | `process.env.API_KEY` sin validar si existe |

> **Nota técnica:** Los regex en `metavariable-regex` usan `.*keyword.*` para matching parcial ya que Semgrep aplica full-string matching por defecto.

---

## ESLint — Reglas de seguridad (whitelist)

A partir de v1.6, ESLint **solo reporta reglas de seguridad reales**. Los avisos de calidad de código (indentación, punto y coma, variables no usadas, console.log) se descartan automáticamente — en proyectos reales esto elimina hasta 500+ avisos de ruido.

| Regla | Qué detecta |
|---|---|
| `no-eval` | Uso de eval() |
| `no-implied-eval` | eval implícito en setTimeout/setInterval con string |
| `no-new-func` | new Function() con código dinámico |
| `no-script-url` | javascript: en URLs |
| `security/detect-eval-with-expression` | eval con expresión dinámica |
| `security/detect-non-literal-fs-filename` | Path traversal en operaciones de ficheros |
| `security/detect-non-literal-regexp` | ReDoS con regex construida dinámicamente |
| `security/detect-non-literal-require` | require() con variable (posible supply chain) |
| `security/detect-object-injection` | Prototype pollution |
| `security/detect-child-process` | Ejecución de comandos del sistema |
| `security/detect-unsafe-regex` | Expresiones regulares vulnerables a ReDoS |
| `security/detect-pseudoRandomBytes` | Math.random() para criptografía |

---

## Nuclei — Templates utilizados

Nuclei se ejecuta solo cuando se proporciona `--url`:

| Tag | Qué detecta |
|---|---|
| `nextjs` | Configuraciones expuestas de Next.js, debug endpoints |
| `react` | React DevTools expuesto, builds de desarrollo en producción |
| `jwt` | JWT sin firma (algorithm: none), claves débiles |
| `cors` | CORS abierto a cualquier origen (`Access-Control-Allow-Origin: *`) |
| `headers` | Headers de seguridad faltantes (CSP, HSTS, X-Frame-Options) |
| `exposure` | Archivos sensibles expuestos (.env, config.js, etc.) |
| `misconfig` | Configuraciones incorrectas del servidor |

---

## Cobertura

| Capa | Estado | Herramienta |
|---|---|---|
| SAST estático | ✅ Cubierto | Semgrep + ESLint + njsscan |
| Secretos en git | ✅ Cubierto | Gitleaks |
| SCA básico | ✅ Cubierto | npm audit |
| SCA profundo | ✅ Cubierto | Snyk |
| JS embebido | ✅ Cubierto | retire.js |
| DAST moderno | ✅ Cubierto | Nuclei |
| DAST profundo manual | ⚠️ Parcial | OWASP ZAP, Burp Suite Pro |
| Lógica de negocio | ❌ No automatizable | Revisión humana |
| Autenticación/JWT profundo | ❌ Parcial | jwt_tool, revisión manual |
| Supply chain avanzado | ❌ Parcial | Socket.dev |
| Infraestructura/Cloud | ❌ No incluido | ScoutSuite, Prowler |

---

## Entrega al cliente

1. Generar el informe completo:
   ```bash
   audit /ruta/codigo --url https://app.com --output nombre-cliente
   ```

2. Copiar al escritorio de Windows:
   ```bash
   scp mv-kali:/home/kali/js-auditor/reports/nombre-cliente_FECHA.html \
       "/mnt/c/Users/ZeroX_Lab/Desktop/"
   ```

3. Comprimir con contraseña: **7-Zip → Añadir al archivo → AES-256**

4. Enviar el `.7z` por email

5. Enviar la contraseña por canal separado (WhatsApp o llamada)

6. Programar reunión de presentación de resultados

---

## Ejemplo de auditoría real — tx-indexer

Proyecto auditado: [`github.com/cxalem/tx-indexer`](https://github.com/cxalem/tx-indexer)
344 archivos JS/TS/TSX — 50.027 líneas de código

| Herramienta | Resultado |
|---|---|
| Semgrep | 8 hallazgos (env vars sin validar) → 4 tras deduplicación |
| ESLint | 0 hallazgos de seguridad (523 avisos de calidad descartados) |
| njsscan | 0 hallazgos (proyecto Next.js — no usa patrones Express clásico) |
| npm audit | 0 vulnerabilidades |
| Snyk | 0 vulnerabilidades |
| retire.js | 0 librerías vulnerables |
| Nuclei | 0 vulnerabilidades en producción (servidor bien configurado) |
| Gitleaks | **7 secretos reales en historial git** ← hallazgo crítico |

**Conclusión:** El historial de git era el vector de riesgo principal.
Las API keys de Helius, CoinGecko y Jupiter deben rotarse inmediatamente.

---

## Historial de versiones

| Versión | Cambios |
|---|---|
| v1.0 | Semgrep + ESLint + npm audit + informe HTML |
| v1.1 | + Gitleaks, detección de repo git, preview de secretos |
| v1.2 | + Snyk para dependencias transitivas |
| v1.3 | + retire.js para librerías JS embebidas |
| v1.4 | + DAST con parámetro `--url`, integración inicial Nikto |
| v1.5 | Nikto reemplazado por Nuclei (DAST moderno para Next.js/React/JWT) |
| v1.6 | + njsscan (SAST Node.js OWASP), ESLint filtrado a solo reglas de seguridad |
| v1.7 | Detección automática de herramientas con `shutil.which()`, soporte JS/TS/TSX/JSX, spinner de progreso, sección de recomendaciones dinámica, `--output` para nombrar informes por cliente, deduplicación inteligente de hallazgos, resumen ejecutivo en el informe, `--version` flag |
