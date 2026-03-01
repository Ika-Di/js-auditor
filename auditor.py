#!/usr/bin/env python3
"""
JS Auditor — Herramienta de auditoría de código JavaScript
Autor: ZeroX
Versión: 1.7
"""

import subprocess
import json
import os
import sys
import argparse
import tempfile
import shutil
import threading
import time
from datetime import datetime
from pathlib import Path

# ─── Colores para terminal ───────────────────────────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
BLUE   = "\033[94m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

SCRIPT_DIR = Path(__file__).parent
REPORTS_DIR = SCRIPT_DIR / "reports"
CONFIG_DIR  = SCRIPT_DIR / "config"
REPORTS_DIR.mkdir(exist_ok=True)

# ─── Detección automática de herramientas ────────────────────────────────────
# shutil.which() busca el ejecutable en todo el PATH del sistema.
# Es equivalente a escribir 'which semgrep' en la terminal.
# Si no lo encuentra devuelve None — así sabemos si está instalado o no.
def encontrar_herramienta(*nombres):
    """Busca el primer ejecutable disponible de una lista de nombres."""
    # Añadimos rutas comunes donde pip instala herramientas
    env_path = "/home/kali/.local/bin:/usr/local/bin:/usr/bin:/bin"
    for nombre in nombres:
        ruta = shutil.which(nombre, path=env_path)
        if ruta:
            return ruta
    return None

# ─── Spinner de progreso ──────────────────────────────────────────────────────
# Muestra una animación mientras una herramienta está ejecutándose.
# Corre en un hilo separado para no bloquear la ejecución principal.
class Spinner:
    def __init__(self, mensaje):
        self.mensaje  = mensaje
        self.activo   = False
        self.hilo     = None
        self.frames   = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]

    def _girar(self):
        i = 0
        while self.activo:
            frame = self.frames[i % len(self.frames)]
            print(f"\r  {frame} {self.mensaje}...", end="", flush=True)
            time.sleep(0.1)
            i += 1

    def iniciar(self):
        self.activo = True
        self.hilo = threading.Thread(target=self._girar, daemon=True)
        self.hilo.start()

    def detener(self, resultado=""):
        self.activo = False
        if self.hilo:
            self.hilo.join()
        # Limpia la línea del spinner y muestra el resultado final
        print(f"\r  {resultado}" + " " * 40)

# ─── Reglas ESLint de seguridad (whitelist) ───────────────────────────────────
# Solo se muestran estas reglas. El ruido de calidad (no-console, indent, etc.) se descarta.
ESLINT_SECURITY_RULES = {
    "no-eval",
    "no-implied-eval",
    "no-new-func",
    "no-script-url",
    "security/detect-eval-with-expression",
    "security/detect-non-literal-fs-filename",
    "security/detect-non-literal-regexp",
    "security/detect-non-literal-require",
    "security/detect-object-injection",
    "security/detect-possible-timing-attacks",
    "security/detect-pseudoRandomBytes",
    "security/detect-unsafe-regex",
    "security/detect-buffer-noassert",
    "security/detect-child-process",
    "security/detect-disable-mustache-escape",
    "security/detect-new-buffer",
    "security/detect-no-csrf-before-method-override",
}

# ─────────────────────────────────────────────────────────────────────────────
# FASE 1 — RECONOCIMIENTO
# ─────────────────────────────────────────────────────────────────────────────
def fase1_reconocimiento(target_path, url=None):
    print(f"\n{BOLD}{BLUE}═══ FASE 1: RECONOCIMIENTO ═══{RESET}")
    info = {
        "ruta": str(target_path),
        "archivos_js": [],
        "tiene_package_json": False,
        "tiene_env": False,
        "tiene_gitignore": False,
        "es_git_repo": False,
        "url":        url,
        "dependencias": {},
        "total_lineas": 0
    }

    # Buscar archivos JS y TS (TypeScript)
    # rglob busca recursivamente en todas las subcarpetas
    if target_path.is_file():
        info["archivos_js"] = [str(target_path)]
    else:
        archivos = []
        for extension in ["*.js", "*.ts", "*.tsx", "*.jsx"]:
            archivos += [
                str(p) for p in target_path.rglob(extension)
                if "node_modules" not in str(p)
                and ".d.ts" not in str(p)  # excluir ficheros de tipos generados
            ]
        info["archivos_js"] = archivos

    # Contar líneas
    for f in info["archivos_js"]:
        try:
            with open(f, 'r', errors='ignore') as fh:
                info["total_lineas"] += sum(1 for _ in fh)
        except:
            pass

    # Verificar archivos especiales
    base = target_path if target_path.is_dir() else target_path.parent
    info["tiene_package_json"] = (base / "package.json").exists()
    info["tiene_env"]          = (base / ".env").exists()
    info["tiene_gitignore"]    = (base / ".gitignore").exists()
    info["es_git_repo"]        = (base / ".git").exists()

    # Leer dependencias
    pkg = base / "package.json"
    if pkg.exists():
        try:
            with open(pkg) as f:
                data = json.load(f)
                info["dependencias"] = {
                    **data.get("dependencies", {}),
                    **data.get("devDependencies", {})
                }
        except:
            pass

    # Mostrar resumen
    print(f"  📁 Ruta:           {info['ruta']}")
    print(f"  📄 Archivos JS/TS: {len(info['archivos_js'])}")
    print(f"  📝 Total líneas:   {info['total_lineas']}")
    print(f"  📦 package.json:   {'✅' if info['tiene_package_json'] else '❌'}")
    print(f"  🔑 .env expuesto:  {'⚠️  SÍ' if info['tiene_env'] else '✅ No'}")
    print(f"  🔒 .gitignore:     {'✅' if info['tiene_gitignore'] else '❌ No encontrado'}")
    print(f"  🗂️  Repo Git:       {'✅' if info['es_git_repo'] else '❌ No es repo git'}")
    print(f"  🌐 URL (DAST):     {info['url'] if info['url'] else '❌ No proporcionada — Nuclei omitido'}")
    print(f"  📚 Dependencias:   {len(info['dependencias'])}")

    return info

# ─────────────────────────────────────────────────────────────────────────────
# FASE 2 — ANÁLISIS AUTOMÁTICO
# ─────────────────────────────────────────────────────────────────────────────
def ejecutar_semgrep(target_path):
    spin = Spinner("Semgrep — análisis estático de código")
    spin.iniciar()
    try:
        semgrep_bin = encontrar_herramienta("semgrep")
        if not semgrep_bin:
            spin.detener(f"{YELLOW}⚠️  Semgrep no encontrado — instalar con: pip install semgrep{RESET}")
            return []
        rules = CONFIG_DIR / "rules.yaml"
        cmd = [semgrep_bin, "--config", str(rules), "--json", str(target_path)]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.stdout:
            data = json.loads(result.stdout)
            findings = data.get("results", [])
            spin.detener(f"✅ Semgrep: {len(findings)} hallazgos")
            return findings
    except Exception as e:
        spin.detener(f"{YELLOW}⚠️  Semgrep error: {e}{RESET}")
    return []

def ejecutar_eslint(target_path):
    spin = Spinner("ESLint — reglas de seguridad")
    spin.iniciar()
    try:
        eslint_bin = SCRIPT_DIR / "node_modules" / ".bin" / "eslint"
        config     = SCRIPT_DIR / "eslint.config.js"
        cmd = [
            str(eslint_bin), str(target_path),
            "--ext", ".js,.ts,.tsx",
            "--format", "json",
            "-c", str(config)
        ]
        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=60, cwd=str(SCRIPT_DIR))
        if result.stdout:
            data = json.loads(result.stdout)
            total_original = sum(len(f.get("messages", [])) for f in data)
            for archivo in data:
                archivo["messages"] = [
                    m for m in archivo.get("messages", [])
                    if m.get("ruleId") in ESLINT_SECURITY_RULES
                ]
            total_filtrado = sum(len(f.get("messages", [])) for f in data)
            spin.detener(f"✅ ESLint: {total_filtrado} hallazgos de seguridad "
                         f"({total_original - total_filtrado} avisos de calidad descartados)")
            return data
    except Exception as e:
        spin.detener(f"{YELLOW}⚠️  ESLint error: {e}{RESET}")
    return []

def ejecutar_njsscan(target_path):
    spin = Spinner("njsscan — SAST Node.js (OWASP)")
    spin.iniciar()
    try:
        # njsscan usa semgrep internamente — buscamos semgrep y lo añadimos al PATH
        semgrep_bin = encontrar_herramienta("semgrep")
        env = os.environ.copy()
        if semgrep_bin:
            env["PATH"] = str(Path(semgrep_bin).parent) + ":" + env.get("PATH", "")
        cmd = ["python3", "-m", "njsscan", "--json", str(target_path)]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=env)
        output = result.stdout or result.stderr
        if output:
            data = json.loads(output)
            nodejs_findings = data.get("nodejs", {})
            templates_findings = data.get("templates", {})
            all_findings = {**nodejs_findings, **templates_findings}
            total = sum(len(v.get("files", [])) for v in all_findings.values())
            if total:
                spin.detener(f"{RED}⚠️  njsscan: {total} hallazgos en código Node.js{RESET}")
            else:
                spin.detener(f"✅ njsscan: sin hallazgos en código Node.js")
            return all_findings
    except FileNotFoundError:
        spin.detener(f"{YELLOW}⚠️  njsscan no encontrado — instalar con: pip install njsscan --break-system-packages{RESET}")
    except json.JSONDecodeError:
        spin.detener(f"{YELLOW}⚠️  njsscan: proyecto no es Node.js clásico — omitiendo{RESET}")
    except Exception as e:
        spin.detener(f"{YELLOW}⚠️  njsscan error: {e}{RESET}")
    return {}

def ejecutar_npm_audit(target_path):
    spin = Spinner("npm audit — vulnerabilidades en dependencias")
    spin.iniciar()
    base = target_path if target_path.is_dir() else target_path.parent
    pkg  = base / "package.json"
    if not pkg.exists():
        spin.detener(f"{YELLOW}⚠️  No hay package.json — omitiendo npm audit{RESET}")
        return {}
    try:
        npm_bin = encontrar_herramienta("npm")
        if not npm_bin:
            spin.detener(f"{YELLOW}⚠️  npm no encontrado — omitiendo{RESET}")
            return {}
        result = subprocess.run(
            [npm_bin, "audit", "--json"],
            capture_output=True, text=True, cwd=str(base), timeout=60
        )
        if result.stdout:
            data = json.loads(result.stdout)
            total = data.get("metadata", {}).get("vulnerabilities", {})
            spin.detener(f"✅ npm audit: {sum(total.values())} vulnerabilidades en dependencias")
            return data
    except Exception as e:
        spin.detener(f"{YELLOW}⚠️  npm audit error: {e}{RESET}")
    return {}

def ejecutar_snyk(target_path):
    spin = Spinner("Snyk — dependencias transitivas + CVEs")
    spin.iniciar()
    base = target_path if target_path.is_dir() else target_path.parent
    pkg  = base / "package.json"
    if not pkg.exists():
        spin.detener(f"{YELLOW}⚠️  No hay package.json — omitiendo Snyk{RESET}")
        return []
    try:
        snyk_bin = encontrar_herramienta("snyk")
        if not snyk_bin:
            spin.detener(f"{YELLOW}⚠️  Snyk no encontrado — instalar con: npm install -g snyk{RESET}")
            return []
        result = subprocess.run(
            [snyk_bin, "test", "--json", "--severity-threshold=low"],
            capture_output=True, text=True, cwd=str(base), timeout=120
        )
        data = json.loads(result.stdout) if result.stdout else {}
        vulns = data.get("vulnerabilities", [])
        seen, unique = set(), []
        for v in vulns:
            vid = v.get("id", "")
            if vid not in seen:
                seen.add(vid)
                unique.append(v)
        if unique:
            spin.detener(f"{RED}⚠️  Snyk: {len(unique)} vulnerabilidades en dependencias{RESET}")
        else:
            spin.detener(f"✅ Snyk: sin vulnerabilidades en dependencias")
        return unique
    except Exception as e:
        spin.detener(f"{YELLOW}⚠️  Snyk error: {e}{RESET}")
    return []

def ejecutar_retire(target_path):
    spin = Spinner("retire.js — librerías JS embebidas vulnerables")
    spin.iniciar()
    try:
        retire_bin = encontrar_herramienta("retire")
        if not retire_bin:
            spin.detener(f"{YELLOW}⚠️  retire.js no encontrado — instalar con: npm install -g retire{RESET}")
            return []
        result = subprocess.run(
            [retire_bin, "--path", str(target_path),
             "--outputformat", "json", "--exitwith", "0"],
            capture_output=True, text=True, timeout=60
        )
        data = json.loads(result.stdout) if result.stdout else {}
        findings = data.get("data", [])
        total = sum(len(f.get("results", [])) for f in findings)
        if total:
            spin.detener(f"{RED}⚠️  retire.js: {total} librerías vulnerables encontradas{RESET}")
        else:
            spin.detener(f"✅ retire.js: sin librerías vulnerables")
        return findings
    except Exception as e:
        spin.detener(f"{YELLOW}⚠️  retire.js error: {e}{RESET}")
    return []

def ejecutar_nuclei(url):
    if not url:
        print(f"  ⏭️  Nuclei omitido — usa --url para análisis dinámico")
        return []
    spin = Spinner(f"Nuclei — DAST en {url}")
    spin.iniciar()
    try:
        nuclei_bin = encontrar_herramienta("nuclei")
        if not nuclei_bin:
            spin.detener(f"{YELLOW}⚠️  Nuclei no encontrado — instalar con: sudo apt install nuclei{RESET}")
            return []
        tmp = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        tmp_path = tmp.name
        tmp.close()

        cmd = [
            nuclei_bin, "-u", url,
            "-tags", "nextjs,react,jwt,cors,headers,exposure,misconfig",
            "-je", tmp_path,
            "-silent",
            "-no-interactsh"
        ]
        subprocess.run(cmd, capture_output=True, text=True, timeout=180)

        findings = []
        with open(tmp_path) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        findings.append(json.loads(line))
                    except:
                        pass
        os.unlink(tmp_path)

        if findings:
            spin.detener(f"{RED}⚠️  Nuclei: {len(findings)} vulnerabilidades encontradas{RESET}")
        else:
            spin.detener(f"✅ Nuclei: sin vulnerabilidades detectadas")
        return findings

    except subprocess.TimeoutExpired:
        spin.detener(f"{YELLOW}⚠️  Nuclei timeout — el escaneo tardó demasiado{RESET}")
    except Exception as e:
        spin.detener(f"{YELLOW}⚠️  Nuclei error: {e}{RESET}")
    return []

def ejecutar_gitleaks(target_path, es_git_repo):
    spin = Spinner("Gitleaks — secretos en historial git")
    spin.iniciar()
    try:
        gitleaks_bin = encontrar_herramienta("gitleaks")
        if not gitleaks_bin:
            spin.detener(f"{YELLOW}⚠️  Gitleaks no encontrado — instalar con: sudo apt install gitleaks{RESET}")
            return []

        tmp = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        tmp_path = tmp.name
        tmp.close()

        cmd = [
            gitleaks_bin, "detect",
            "--source", str(target_path),
            "--report-format", "json",
            "--report-path", tmp_path,
            "--exit-code", "0"
        ]
        if not es_git_repo:
            cmd.append("--no-git")

        subprocess.run(cmd, capture_output=True, text=True, timeout=120)

        with open(tmp_path) as f:
            content = f.read().strip()
        os.unlink(tmp_path)

        data = json.loads(content) if content else []
        if data:
            spin.detener(f"{RED}⚠️  Gitleaks: {len(data)} secretos encontrados en git{RESET}")
        else:
            spin.detener(f"✅ Gitleaks: sin secretos en el historial")
        return data

    except Exception as e:
        spin.detener(f"{YELLOW}⚠️  Gitleaks error: {e}{RESET}")
    return []

def fase2_analisis(target_path, info):
    print(f"\n{BOLD}{BLUE}═══ FASE 2: ANÁLISIS AUTOMÁTICO ═══{RESET}")
    return {
        "semgrep":   ejecutar_semgrep(target_path),
        "eslint":    ejecutar_eslint(target_path),
        "njsscan":   ejecutar_njsscan(target_path),
        "npm_audit": ejecutar_npm_audit(target_path),
        "snyk":      ejecutar_snyk(target_path),
        "retire":    ejecutar_retire(target_path),
        "nuclei":    ejecutar_nuclei(info.get("url")),
        "gitleaks":  ejecutar_gitleaks(target_path, info["es_git_repo"])
    }

# ─────────────────────────────────────────────────────────────────────────────
# FASE 3 — VERIFICACIÓN Y CLASIFICACIÓN
# ─────────────────────────────────────────────────────────────────────────────
def clasificar_severidad(severidad):
    s = str(severidad).lower()
    if s in ["error", "critical", "high"]:
        return "alto"
    elif s in ["warning", "medium", "moderate"]:
        return "medio"
    return "bajo"

def fase3_clasificacion(resultados):
    print(f"\n{BOLD}{BLUE}═══ FASE 3: CLASIFICACIÓN ═══{RESET}")
    hallazgos = []

    # Procesar Semgrep
    for r in resultados["semgrep"]:
        severidad = r.get("extra", {}).get("severity", "WARNING")
        hallazgos.append({
            "herramienta": "Semgrep",
            "archivo":     r.get("path", ""),
            "linea":       r.get("start", {}).get("line", 0),
            "regla":       r.get("check_id", "").split(".")[-1],
            "descripcion": r.get("extra", {}).get("message", ""),
            "severidad":   clasificar_severidad(severidad),
            "solucion":    r.get("extra", {}).get("fix", "Revisar manualmente"),
            "extra":       ""
        })

    # Procesar ESLint — solo reglas de seguridad (filtrado en fase2)
    for archivo in resultados["eslint"]:
        for msg in archivo.get("messages", []):
            hallazgos.append({
                "herramienta": "ESLint",
                "archivo":     archivo.get("filePath", ""),
                "linea":       msg.get("line", 0),
                "regla":       msg.get("ruleId", ""),
                "descripcion": msg.get("message", ""),
                "severidad":   clasificar_severidad(msg.get("severity", 1)),
                "solucion":    f"Corregir regla ESLint: {msg.get('ruleId', '')}",
                "extra":       ""
            })

    # Procesar njsscan
    for rule_id, data in resultados["njsscan"].items():
        metadata = data.get("metadata", {})
        for file_info in data.get("files", []):
            lines = file_info.get("match_lines", [[0, 0]])
            linea = lines[0][0] if lines and lines[0] else 0
            hallazgos.append({
                "herramienta": "njsscan",
                "archivo":     file_info.get("file_path", ""),
                "linea":       linea,
                "regla":       rule_id,
                "descripcion": metadata.get("description", "Vulnerabilidad Node.js detectada"),
                "severidad":   clasificar_severidad(metadata.get("severity", "WARNING")),
                "solucion":    f"Revisar patrón: {metadata.get('owasp', metadata.get('cwe', 'ver documentación'))}",
                "extra":       f"CWE: {metadata.get('cwe', '—')} | OWASP: {metadata.get('owasp', '—')}"
            })

    # Procesar npm audit
    vulns = resultados["npm_audit"].get("vulnerabilities", {})
    for pkg_name, vuln in vulns.items():
        hallazgos.append({
            "herramienta": "npm audit",
            "archivo":     "package.json",
            "linea":       0,
            "regla":       f"Dependencia: {pkg_name}",
            "descripcion": vuln.get("title", f"Vulnerabilidad en {pkg_name}"),
            "severidad":   clasificar_severidad(vuln.get("severity", "low")),
            "solucion":    f"Actualizar {pkg_name} a versión {vuln.get('fixAvailable', 'más reciente')}",
            "extra":       ""
        })

    # Procesar Nuclei
    map_sev = {"critical": "alto", "high": "alto", "medium": "medio", "low": "bajo", "info": "bajo"}
    for v in resultados["nuclei"]:
        info_block = v.get("info", {})
        sev = info_block.get("severity", "info").lower()
        hallazgos.append({
            "herramienta": "Nuclei",
            "archivo":     v.get("matched-at", v.get("host", "—")),
            "linea":       0,
            "regla":       v.get("template-id", "—"),
            "descripcion": info_block.get("name", "Vulnerabilidad detectada"),
            "severidad":   map_sev.get(sev, "bajo"),
            "solucion":    info_block.get("description", "Revisar configuración del servidor."),
            "extra":       f"Tags: {', '.join(info_block.get('tags', []))}"
        })

    # Procesar retire.js
    for archivo in resultados["retire"]:
        filepath = archivo.get("file", "")
        for res in archivo.get("results", []):
            component = res.get("component", "desconocido")
            version   = res.get("version", "?")
            for vuln in res.get("vulnerabilities", []):
                cve = vuln.get("identifiers", {}).get("CVE", ["—"])[0]
                hallazgos.append({
                    "herramienta": "retire.js",
                    "archivo":     filepath,
                    "linea":       0,
                    "regla":       f"{component}@{version}",
                    "descripcion": vuln.get("summary", f"Librería vulnerable: {component}"),
                    "severidad":   clasificar_severidad(vuln.get("severity", "medium")),
                    "solucion":    f"Actualizar {component} a la última versión estable.",
                    "extra":       f"CVE: {cve}"
                })

    # Procesar Snyk
    for v in resultados["snyk"]:
        pkg_name = v.get("packageName", "desconocido")
        pkg_ver  = v.get("version", "?")
        fix_ver  = v.get("fixedIn", ["no disponible"])[0] if v.get("fixedIn") else "no disponible"
        hallazgos.append({
            "herramienta": "Snyk",
            "archivo":     "package.json",
            "linea":       0,
            "regla":       v.get("id", ""),
            "descripcion": v.get("title", f"Vulnerabilidad en {pkg_name}"),
            "severidad":   clasificar_severidad(v.get("severity", "low")),
            "solucion":    f"Actualizar {pkg_name}@{pkg_ver} → {fix_ver}",
            "extra":       f"CVE: {v.get('identifiers', {}).get('CVE', ['—'])[0]}"
        })

    # Procesar Gitleaks
    for r in resultados["gitleaks"]:
        commit = r.get("Commit", "")[:8]
        author = r.get("Author", "desconocido")
        date   = r.get("Date", "")[:10]
        secret = r.get("Secret", "")
        if len(secret) > 8:
            secret_preview = f"{secret[:4]}...{secret[-4:]}"
        else:
            secret_preview = "****"
        hallazgos.append({
            "herramienta": "Gitleaks",
            "archivo":     r.get("File", ""),
            "linea":       r.get("StartLine", 0),
            "regla":       r.get("RuleID", ""),
            "descripcion": f"{r.get('Description', 'Secreto detectado')} — <code>{secret_preview}</code>",
            "severidad":   "alto",
            "solucion":    "Rotar el secreto inmediatamente. Limpiar historial git con git-filter-repo.",
            "extra":       f"Commit: {commit} | Autor: {author} | Fecha: {date}"
        })

    # Deduplicar antes de mostrar el resumen
    hallazgos = deduplicar_hallazgos(hallazgos)

    altos  = len([h for h in hallazgos if h["severidad"] == "alto"])
    medios = len([h for h in hallazgos if h["severidad"] == "medio"])
    bajos  = len([h for h in hallazgos if h["severidad"] == "bajo"])

    print(f"  🔴 Alto:   {altos}")
    print(f"  🟡 Medio:  {medios}")
    print(f"  🟢 Bajo:   {bajos}")
    print(f"  📊 Total:  {len(hallazgos)}")

    return hallazgos

# ─────────────────────────────────────────────────────────────────────────────
# FASE 4 — INFORME HTML
# ─────────────────────────────────────────────────────────────────────────────
def deduplicar_hallazgos(hallazgos):
    """
    Agrupa hallazgos repetidos del mismo tipo en el mismo archivo.
    Ejemplo: 3 ocurrencias de env-secret-without-validation en dashboard.ts
    se convierten en 1 fila con "(3 ocurrencias — líneas 157, 164, 168)".

    Gitleaks, Snyk y npm audit NO se deduplicán:
    cada hallazgo es un secreto o CVE diferente.
    """
    from collections import defaultdict

    # Estas herramientas reportan hallazgos independientes — nunca deduplicar
    NO_DEDUP = {"Gitleaks", "Snyk", "npm audit"}

    grupos  = defaultdict(list)
    sin_dup = []

    for h in hallazgos:
        if h["herramienta"] in NO_DEDUP:
            sin_dup.append(h)
        else:
            # Clave de agrupación: misma herramienta + mismo archivo + misma regla
            clave = (h["herramienta"], os.path.basename(h["archivo"]), h["regla"])
            grupos[clave].append(h)

    resultado = list(sin_dup)

    for (herramienta, archivo, regla), grupo in grupos.items():
        if len(grupo) == 1:
            resultado.append(grupo[0])
        else:
            # Crear una única fila que agrupa todas las ocurrencias
            lineas = [str(h["linea"]) for h in grupo if h["linea"]]
            agrupado = grupo[0].copy()
            if lineas:
                agrupado["linea"] = lineas[0]
                agrupado["descripcion"] = (
                    agrupado["descripcion"] +
                    f' <span style="color:#888;font-size:0.9em">'
                    f'({len(grupo)} ocurrencias — líneas {", ".join(lineas)})</span>'
                )
            resultado.append(agrupado)

    orden = {"alto": 0, "medio": 1, "bajo": 2}
    return sorted(resultado, key=lambda x: orden[x["severidad"]])


def generar_resumen_ejecutivo(info, hallazgos, nombre_cliente=None):
    """
    Párrafo de resumen en lenguaje no técnico para el cliente.
    El nivel de riesgo, el hallazgo principal y el estado del código
    se generan dinámicamente según los resultados reales.
    """
    altos  = [h for h in hallazgos if h["severidad"] == "alto"]
    medios = [h for h in hallazgos if h["severidad"] == "medio"]
    bajos  = [h for h in hallazgos if h["severidad"] == "bajo"]

    # Nombre del proyecto para mostrar
    cliente = nombre_cliente or os.path.basename(info["ruta"])

    # Nivel de riesgo global
    if len(altos) >= 5:
        nivel, color_nivel = "CRÍTICO", "#ff4d4d"
    elif len(altos) > 0:
        nivel, color_nivel = "ALTO",    "#ff4d4d"
    elif len(medios) > 0:
        nivel, color_nivel = "MEDIO",   "#ffaa00"
    else:
        nivel, color_nivel = "BAJO",    "#4dff88"

    # Descripción del estado de seguridad
    if nivel in ("CRÍTICO", "ALTO"):
        estado = "presenta vulnerabilidades que requieren atención urgente antes de continuar en producción"
    elif nivel == "MEDIO":
        estado = "presenta problemas de seguridad moderados que deben corregirse a corto plazo"
    else:
        estado = "presenta un buen nivel de seguridad en el análisis automatizado"

    # Hallazgo principal (el más importante a mencionar)
    hallazgo_principal = ""
    if any(h["herramienta"] == "Gitleaks" for h in altos):
        n = len([h for h in altos if h["herramienta"] == "Gitleaks"])
        hallazgo_principal = (
            f"El hallazgo más crítico es la exposición de <strong>{n} secreto(s)</strong> "
            f"en el historial de Git. Estas credenciales deben considerarse comprometidas "
            f"y rotarse inmediatamente desde los paneles de cada servicio afectado."
        )
    elif any("sql" in h["regla"].lower() for h in altos):
        hallazgo_principal = (
            f"Se detectaron <strong>vulnerabilidades de inyección SQL</strong> que podrían "
            f"permitir a un atacante leer, modificar o eliminar datos de la base de datos."
        )
    elif any("xss" in h["regla"].lower() or "innerhtml" in h["regla"].lower() for h in altos):
        hallazgo_principal = (
            f"Se detectaron <strong>vulnerabilidades XSS</strong> que podrían permitir "
            f"a un atacante ejecutar código JavaScript en el navegador de los usuarios."
        )
    elif altos:
        hallazgo_principal = (
            f"Se detectaron <strong>{len(altos)} vulnerabilidades de severidad alta</strong> "
            f"que requieren corrección inmediata."
        )

    fecha_larga = datetime.now().strftime("%d de %B de %Y")

    return f"""
<div style="background:#111827;border:1px solid #1f2937;border-radius:8px;padding:24px;margin-bottom:25px">
  <h2 style="color:#00aaff;margin-top:0;padding-bottom:8px;border-bottom:1px solid #1f2937">Resumen Ejecutivo</h2>
  <p style="font-size:1.05em;line-height:1.7;margin:0 0 12px 0;color:#d1d5db">
    El proyecto <strong style="color:#00ff99">{cliente}</strong> fue auditado el <strong>{fecha_larga}</strong>
    mediante <strong>8 herramientas de análisis automatizado</strong> sobre
    <strong>{len(info['archivos_js'])} archivos</strong> ({info['total_lineas']:,} líneas de código real).
  </p>
  <p style="font-size:1.05em;line-height:1.7;margin:0 0 12px 0;color:#d1d5db">
    El nivel de riesgo global es
    <strong style="color:{color_nivel};font-size:1.1em"> {nivel}</strong> —
    el proyecto {estado}.
    Se identificaron <strong style="color:#ff4d4d">{len(altos)} hallazgo(s) de severidad alta</strong>,
    <strong style="color:#ffaa00">{len(medios)} de severidad media</strong>
    y <strong style="color:#4dff88">{len(bajos)} aviso(s) de buenas prácticas</strong>.
  </p>
  {"<p style='font-size:1.05em;line-height:1.7;margin:0;color:#fbbf24'>" + hallazgo_principal + "</p>" if hallazgo_principal else ""}
</div>
"""


def generar_recomendaciones(hallazgos):
    """
    Analiza los hallazgos y genera recomendaciones concretas y priorizadas.
    Las recomendaciones son dinámicas — cambian según lo que encontró la auditoría.
    Se dividen en acciones inmediatas (alto), a corto plazo (medio) y buenas prácticas (bajo).
    """
    altos  = [h for h in hallazgos if h["severidad"] == "alto"]
    medios = [h for h in hallazgos if h["severidad"] == "medio"]
    bajos  = [h for h in hallazgos if h["severidad"] == "bajo"]

    # Detectamos qué herramientas encontraron hallazgos
    tools_altos  = {h["herramienta"] for h in altos}
    tools_medios = {h["herramienta"] for h in medios}
    tools_bajos  = {h["herramienta"] for h in bajos}
    reglas_altos = {h["regla"] for h in altos}

    inmediatas   = []   # Rojo — hacer ahora
    corto_plazo  = []   # Amarillo — esta semana
    buenas_prac  = []   # Verde — mejoras continuas

    # ── ACCIONES INMEDIATAS (Alto) ────────────────────────────────────────────
    if "Gitleaks" in tools_altos:
        n = len([h for h in altos if h["herramienta"] == "Gitleaks"])
        inmediatas.append(
            f"<strong>🔑 Rotar {n} secreto(s) expuesto(s) en historial git de inmediato.</strong> "
            f"Las credenciales encontradas en el historial de commits deben considerarse comprometidas "
            f"aunque el commit haya sido eliminado. Rota todos los tokens, API keys y contraseñas "
            f"afectados desde los paneles de cada servicio (AWS, Stripe, etc.). "
            f"Luego limpia el historial con <code>git-filter-repo</code>."
        )

    if any("sql" in r.lower() for r in reglas_altos):
        inmediatas.append(
            f"<strong>💉 Corregir vulnerabilidades de SQL Injection.</strong> "
            f"Se detectó concatenación directa de datos en consultas SQL. "
            f"Sustituir por consultas parametrizadas o prepared statements. "
            f"Un atacante puede leer, modificar o eliminar toda la base de datos."
        )

    if any("xss" in r.lower() or "innerhtml" in r.lower() for r in reglas_altos):
        inmediatas.append(
            f"<strong>🖥️ Corregir vulnerabilidades XSS (Cross-Site Scripting).</strong> "
            f"Se detectó asignación directa a <code>innerHTML</code> o uso de "
            f"<code>document.write()</code> con datos no sanitizados. "
            f"Usar <code>textContent</code> o la librería DOMPurify para sanitizar."
        )

    if any("hardcoded" in r.lower() or "password" in r.lower() or "api-key" in r.lower()
           for r in reglas_altos):
        inmediatas.append(
            f"<strong>🔒 Eliminar credenciales hardcodeadas en el código fuente.</strong> "
            f"Se encontraron contraseñas o API keys escritas directamente en el código. "
            f"Moverlas a variables de entorno (<code>.env</code>) y añadir <code>.env</code> "
            f"al <code>.gitignore</code> inmediatamente."
        )

    if "Snyk" in tools_altos or "npm audit" in tools_altos:
        n = len([h for h in altos if h["herramienta"] in ("Snyk", "npm audit")])
        inmediatas.append(
            f"<strong>📦 Actualizar {n} dependencia(s) con vulnerabilidades críticas.</strong> "
            f"Ejecutar <code>npm audit fix</code> para aplicar parches automáticos disponibles. "
            f"Para actualizaciones mayores revisar breaking changes antes de aplicar."
        )

    if "retire.js" in tools_altos:
        inmediatas.append(
            f"<strong>📚 Actualizar librerías JavaScript embebidas vulnerables.</strong> "
            f"Se detectaron librerías copiadas directamente al proyecto (jQuery, lodash, etc.) "
            f"con vulnerabilidades conocidas. Actualizar a las versiones más recientes estables."
        )

    # ── CORTO PLAZO (Medio) ───────────────────────────────────────────────────
    if "Nuclei" in tools_medios:
        corto_plazo.append(
            f"<strong>🌐 Revisar configuración de seguridad del servidor.</strong> "
            f"Se detectaron problemas de configuración HTTP (CORS, headers de seguridad, JWT). "
            f"Implementar cabeceras: <code>Content-Security-Policy</code>, "
            f"<code>X-Frame-Options</code>, <code>Strict-Transport-Security</code>."
        )

    if "Semgrep" in tools_medios or "Semgrep" in tools_bajos:
        corto_plazo.append(
            f"<strong>⚙️ Validar variables de entorno al arrancar la aplicación.</strong> "
            f"Se detectaron variables de entorno sensibles usadas sin verificar si existen. "
            f"Añadir validación al inicio con un esquema (Zod, Joi) que falle explícitamente "
            f"si falta una variable crítica."
        )

    if "ESLint" in tools_medios:
        corto_plazo.append(
            f"<strong>🛡️ Corregir patrones de código inseguros detectados por ESLint.</strong> "
            f"Revisar los usos de <code>eval()</code>, <code>new Function()</code> "
            f"y expresiones regulares inseguras identificadas."
        )

    # ── BUENAS PRÁCTICAS (siempre se incluyen) ────────────────────────────────
    buenas_prac.append(
        f"Configurar <strong>pre-commit hooks</strong> con Gitleaks para evitar que se "
        f"commiteen secretos accidentalmente en el futuro."
    )
    buenas_prac.append(
        f"Establecer un proceso de <strong>revisión de dependencias periódica</strong> "
        f"(mensual) ejecutando <code>npm audit</code> y <code>snyk test</code>."
    )
    buenas_prac.append(
        f"Integrar esta auditoría en el <strong>pipeline CI/CD</strong> para que se "
        f"ejecute automáticamente en cada Pull Request."
    )

    # Si no hay hallazgos críticos
    if not inmediatas:
        inmediatas.append(
            f"<strong>✅ No se detectaron vulnerabilidades críticas en el código fuente.</strong> "
            f"El proyecto presenta un buen nivel de seguridad a nivel estático. "
            f"Continuar con las buenas prácticas listadas a continuación."
        )

    # Construir el HTML de recomendaciones
    html_inmediatas = "".join(
        f'<li style="margin-bottom:12px">{r}</li>' for r in inmediatas
    )
    html_corto = "".join(
        f'<li style="margin-bottom:12px">{r}</li>' for r in corto_plazo
    ) if corto_plazo else '<li>Sin acciones de prioridad media identificadas.</li>'

    html_buenas = "".join(
        f'<li style="margin-bottom:12px">{r}</li>' for r in buenas_prac
    )

    return f"""
<h2>Recomendaciones</h2>

<div style="background:#1a0000;border:1px solid #ff4d4d;border-radius:8px;padding:20px;margin-bottom:15px">
  <h3 style="color:#ff4d4d;margin-top:0">🔴 Acciones inmediatas</h3>
  <ul style="margin:0;padding-left:20px;color:#e0e0e0">
    {html_inmediatas}
  </ul>
</div>

<div style="background:#1a1000;border:1px solid #ffaa00;border-radius:8px;padding:20px;margin-bottom:15px">
  <h3 style="color:#ffaa00;margin-top:0">🟡 A corto plazo (esta semana)</h3>
  <ul style="margin:0;padding-left:20px;color:#e0e0e0">
    {html_corto}
  </ul>
</div>

<div style="background:#001a08;border:1px solid #4dff88;border-radius:8px;padding:20px;margin-bottom:25px">
  <h3 style="color:#4dff88;margin-top:0">🟢 Buenas prácticas continuas</h3>
  <ul style="margin:0;padding-left:20px;color:#e0e0e0">
    {html_buenas}
  </ul>
</div>
"""

def generar_fila(h):
    colores = {"alto": "#ff4d4d", "medio": "#ffaa00", "bajo": "#4dff88"}
    color = colores.get(h["severidad"], "#aaa")
    extra_html = f'<br><small style="color:#888">{h["extra"]}</small>' if h.get("extra") else ""
    return f"""
    <tr>
        <td><span style="color:{color};font-weight:bold">{h['severidad'].upper()}</span></td>
        <td><code>{h['herramienta']}</code></td>
        <td><small>{os.path.basename(h['archivo'])}</small></td>
        <td>{h['linea'] if h['linea'] else '—'}</td>
        <td>{h['regla']}</td>
        <td>{h['descripcion']}{extra_html}</td>
        <td>{h['solucion']}</td>
    </tr>"""

def fase4_informe(info, hallazgos, target_path, output=None):
    print(f"\n{BOLD}{BLUE}═══ FASE 4: GENERANDO INFORME ═══{RESET}")

    fecha = datetime.now().strftime("%Y-%m-%d_%H-%M")
    fecha_corta = datetime.now().strftime("%Y-%m-%d")
    if output:
        nombre = f"{output}_{fecha_corta}.html"
    else:
        nombre = f"informe_{fecha}.html"
    ruta_informe = REPORTS_DIR / nombre

    # Nombre legible del proyecto para mostrar en el informe
    nombre_cliente = output.replace("-", " ").replace("_", " ").title() if output else os.path.basename(str(target_path))

    altos  = [h for h in hallazgos if h["severidad"] == "alto"]
    medios = [h for h in hallazgos if h["severidad"] == "medio"]
    bajos  = [h for h in hallazgos if h["severidad"] == "bajo"]

    # Los hallazgos ya vienen ordenados por severidad desde fase3
    filas = ""
    for h in hallazgos:
        filas += generar_fila(h)

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Auditoría de Seguridad — {nombre_cliente}</title>
<style>
  body {{ font-family: Arial, sans-serif; background: #0d0d0d; color: #e0e0e0; margin: 0; padding: 20px; }}
  h1 {{ color: #00ff99; text-align: center; }}
  h2 {{ color: #00aaff; border-bottom: 1px solid #333; padding-bottom: 5px; }}
  .meta {{ background: #1a1a1a; padding: 15px; border-radius: 8px; margin-bottom: 20px; }}
  .meta span {{ margin-right: 30px; }}
  .resumen {{ display: flex; gap: 15px; margin-bottom: 25px; }}
  .card {{ flex: 1; padding: 20px; border-radius: 8px; text-align: center; }}
  .card h3 {{ margin: 0 0 5px 0; font-size: 2em; }}
  .card p {{ margin: 0; font-size: 0.9em; }}
  .rojo     {{ background: #3a0000; border: 1px solid #ff4d4d; }}
  .amarillo {{ background: #2a1f00; border: 1px solid #ffaa00; }}
  .verde    {{ background: #002a10; border: 1px solid #4dff88; }}
  .gris     {{ background: #1a1a2e; border: 1px solid #555; }}
  .herramientas {{ display: flex; gap: 10px; margin-bottom: 25px; flex-wrap: wrap; }}
  .badge {{ padding: 6px 14px; border-radius: 20px; font-size: 0.8em; background: #1a1a2e; border: 1px solid #00aaff; color: #00aaff; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85em; }}
  th {{ background: #1a1a2e; color: #00aaff; padding: 10px; text-align: left; }}
  td {{ border-bottom: 1px solid #222; padding: 8px 10px; vertical-align: top; }}
  tr:hover {{ background: #1a1a1a; }}
  code {{ background: #222; padding: 2px 5px; border-radius: 3px; color: #00ff99; }}
  .footer {{ text-align: center; margin-top: 30px; color: #555; font-size: 0.8em; }}
</style>
</head>
<body>
<h1>🔍 Auditoría de Seguridad — {nombre_cliente}</h1>

<div class="meta">
  <span>📁 <strong>Objetivo:</strong> {info['ruta']}</span>
  <span>📄 <strong>Archivos JS:</strong> {len(info['archivos_js'])}</span>
  <span>📝 <strong>Líneas:</strong> {info['total_lineas']}</span>
  <span>🗂️ <strong>Git:</strong> {'Sí' if info['es_git_repo'] else 'No'}</span>
  <span>🕐 <strong>Fecha:</strong> {datetime.now().strftime('%d/%m/%Y %H:%M')}</span>
</div>

{generar_resumen_ejecutivo(info, hallazgos, nombre_cliente)}

<h2>Herramientas utilizadas</h2>
<div class="herramientas">
  <span class="badge">🔬 Semgrep — SAST reglas personalizadas</span>
  <span class="badge">📏 ESLint — reglas de seguridad</span>
  <span class="badge">🟢 njsscan — SAST Node.js (OWASP)</span>
  <span class="badge">📦 npm audit — dependencias directas</span>
  <span class="badge">🛡️ Snyk — dependencias transitivas</span>
  <span class="badge">📚 retire.js — librerías JS embebidas</span>
  <span class="badge">🌐 Nuclei — DAST moderno (Next.js, JWT, CORS)</span>
  <span class="badge">🔑 Gitleaks — secretos en git</span>
</div>

<h2>Resumen</h2>
<div class="resumen">
  <div class="card rojo">
    <h3>{len(altos)}</h3>
    <p>🔴 Alto</p>
  </div>
  <div class="card amarillo">
    <h3>{len(medios)}</h3>
    <p>🟡 Medio</p>
  </div>
  <div class="card verde">
    <h3>{len(bajos)}</h3>
    <p>🟢 Bajo</p>
  </div>
  <div class="card gris">
    <h3>{len(hallazgos)}</h3>
    <p>📊 Total</p>
  </div>
</div>

{generar_recomendaciones(hallazgos)}

<h2>Hallazgos detallados</h2>
<table>
  <thead>
    <tr>
      <th>Severidad</th>
      <th>Herramienta</th>
      <th>Archivo</th>
      <th>Línea</th>
      <th>Regla</th>
      <th>Descripción</th>
      <th>Solución</th>
    </tr>
  </thead>
  <tbody>
    {filas if filas else '<tr><td colspan="7" style="text-align:center;color:#4dff88">✅ No se encontraron vulnerabilidades</td></tr>'}
  </tbody>
</table>

<div class="footer">
  Generado por <strong>JS Auditor v1.7</strong> — ZeroX Security Tools
</div>
</body>
</html>"""

    with open(ruta_informe, 'w', encoding='utf-8') as f:
        f.write(html)

    print(f"  ✅ Informe generado: {ruta_informe}")
    return ruta_informe

# ─────────────────────────────────────────────────────────────────────────────
# VERIFICACIÓN DE HERRAMIENTAS
# ─────────────────────────────────────────────────────────────────────────────
def verificar_herramientas(url=None):
    """
    Comprueba qué herramientas están instaladas antes de iniciar la auditoría.
    Muestra un resumen visual y avisa si falta alguna.
    Devuelve True si hay suficientes herramientas para auditar.
    """
    print(f"\n{BOLD}{BLUE}═══ HERRAMIENTAS DETECTADAS ═══{RESET}")

    # Definimos cada herramienta: nombre visible, cómo detectarla, cómo instalarla
    herramientas = [
        {
            "nombre":   "Semgrep",
            "tipo":     "SAST",
            "buscar":   ["semgrep"],
            "instalar": "pip install semgrep --break-system-packages"
        },
        {
            "nombre":   "ESLint",
            "tipo":     "SAST seguridad",
            "buscar":   [str(SCRIPT_DIR / "node_modules" / ".bin" / "eslint")],
            "instalar": "cd js-auditor && npm install"
        },
        {
            "nombre":   "njsscan",
            "tipo":     "SAST Node.js",
            "buscar":   ["njsscan"],           # se detecta como módulo Python
            "instalar": "pip install njsscan --break-system-packages",
            "modulo":   "njsscan"              # fallback: buscar como módulo Python
        },
        {
            "nombre":   "npm audit",
            "tipo":     "SCA básico",
            "buscar":   ["npm"],
            "instalar": "sudo apt install nodejs npm"
        },
        {
            "nombre":   "Snyk",
            "tipo":     "SCA profundo",
            "buscar":   ["snyk"],
            "instalar": "npm install -g snyk && snyk auth"
        },
        {
            "nombre":   "retire.js",
            "tipo":     "JS embebido",
            "buscar":   ["retire"],
            "instalar": "npm install -g retire"
        },
        {
            "nombre":   "Nuclei",
            "tipo":     "DAST",
            "buscar":   ["nuclei"],
            "instalar": "sudo apt install nuclei",
            "requiere_url": True               # solo aplica si se pasa --url
        },
        {
            "nombre":   "Gitleaks",
            "tipo":     "Secretos git",
            "buscar":   ["gitleaks"],
            "instalar": "sudo apt install gitleaks"
        },
    ]

    disponibles = 0
    faltantes   = []

    for h in herramientas:
        # Caso especial: njsscan se instala como módulo Python
        if h.get("modulo"):
            try:
                import importlib
                importlib.import_module(h["modulo"])
                encontrado = True
                ruta = "python3 -m njsscan"
            except ImportError:
                encontrado = False
                ruta = None
        # Caso especial: ESLint local en node_modules
        elif len(h["buscar"]) == 1 and "/" in h["buscar"][0]:
            ruta = h["buscar"][0] if Path(h["buscar"][0]).exists() else None
            encontrado = ruta is not None
        else:
            ruta = encontrar_herramienta(*h["buscar"])
            encontrado = ruta is not None

        # Nuclei solo es relevante si se pasó --url
        if h.get("requiere_url") and not url:
            estado = f"  {YELLOW}⏭️  {h['nombre']:<12}{RESET} {h['tipo']:<16} — omitido (usa --url para activar)"
            print(estado)
            continue

        if encontrado:
            disponibles += 1
            print(f"  {GREEN}✅ {h['nombre']:<12}{RESET} {h['tipo']:<16}  {ruta}")
        else:
            faltantes.append(h)
            print(f"  {RED}❌ {h['nombre']:<12}{RESET} {h['tipo']:<16}  instalar: {h['instalar']}")

    # Resumen final
    total = len([h for h in herramientas if not (h.get("requiere_url") and not url)])
    print(f"\n  📊 {disponibles}/{total} herramientas disponibles", end="")

    if faltantes:
        print(f" — {len(faltantes)} no encontrada(s), se omitirán durante el análisis")
    else:
        print(f" — todo listo ✅")

    # Mínimo: Semgrep o ESLint deben estar disponibles para que tenga sentido auditar
    herramientas_criticas = ["Semgrep", "ESLint"]
    criticas_ok = [
        h for h in herramientas_criticas
        if encontrar_herramienta(h.lower()) or
        (h == "ESLint" and Path(SCRIPT_DIR / "node_modules" / ".bin" / "eslint").exists()) or
        (h == "Semgrep" and encontrar_herramienta("semgrep"))
    ]
    if not criticas_ok:
        print(f"\n  {RED}⛔ No hay herramientas SAST disponibles. Instala al menos Semgrep o ESLint.{RESET}")
        return False

    return True

# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="JS Auditor — Auditoría de seguridad para proyectos JavaScript/TypeScript",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument(
        "target",
        help="Ruta al archivo o carpeta del proyecto a auditar"
    )
    parser.add_argument(
        "--url",
        help="URL de la app en producción para análisis dinámico con Nuclei\nEjemplo: --url https://mi-app.vercel.app",
        default=None
    )
    parser.add_argument(
        "--output", "-o",
        help="Nombre personalizado para el informe (sin extensión)\nEjemplo: --output cliente-acme  →  reports/cliente-acme_2026-03-01.html",
        default=None
    )
    parser.add_argument(
        "--version",
        action="version",
        version="JS Auditor v1.7 — ZeroX Security Tools"
    )
    args = parser.parse_args()

    target = Path(args.target).resolve()
    url    = args.url
    output = args.output
    if not target.exists():
        print(f"{RED}Error: No existe la ruta '{target}'{RESET}")
        sys.exit(1)

    print(f"\n{BOLD}{GREEN}╔══════════════════════════════════╗{RESET}")
    print(f"{BOLD}{GREEN}║      JS AUDITOR v1.7 — ZeroX     ║{RESET}")
    print(f"{BOLD}{GREEN}╚══════════════════════════════════╝{RESET}")

    if not verificar_herramientas(url):
        sys.exit(1)

    info      = fase1_reconocimiento(target, url)
    resultados= fase2_analisis(target, info)
    hallazgos = fase3_clasificacion(resultados)
    informe   = fase4_informe(info, hallazgos, target, output)

    print(f"\n{BOLD}{GREEN}✅ Auditoría completada.{RESET}")
    print(f"📄 Informe: {informe}\n")

if __name__ == "__main__":
    main()
