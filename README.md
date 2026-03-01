# JS Auditor

> Herramienta de auditoría de seguridad automatizada para proyectos JavaScript/TypeScript.
> Combina **8 herramientas especializadas** en un flujo de **4 fases** y genera un **informe HTML profesional** listo para entregar al cliente.

**Autor:** ZeroX Security Tools
**Versión:** 1.7
**Plataforma:** Linux (Kali recomendado)

---

## ¿Qué analiza?

| Capa | Qué busca | Herramientas |
|---|---|---|
| **SAST** | Vulnerabilidades en código fuente | Semgrep, ESLint, njsscan |
| **DAST** | Vulnerabilidades en la app en ejecución | Nuclei |
| **SCA** | Dependencias con CVEs conocidos | npm audit, Snyk, retire.js |
| **Secretos** | API keys y tokens en historial Git | Gitleaks |

---

## Instalación rápida

```bash
# 1. Herramientas del sistema
sudo apt install -y gitleaks nuclei

# 2. Herramientas Python
pip install semgrep njsscan --break-system-packages

# 3. Snyk (requiere cuenta gratuita en snyk.io)
sudo npm install -g snyk
snyk config set api=TU_TOKEN_AQUI

# 4. Dependencias Node.js (ESLint + retire.js)
npm install

# 5. Alias de conveniencia
alias audit='python3 /ruta/a/js-auditor/auditor.py'
```

---

## Uso

```bash
# Auditoría básica (solo código)
python3 auditor.py /ruta/al/proyecto

# Auditoría completa (código + DAST)
python3 auditor.py /ruta/al/proyecto --url https://app.com

# Con nombre de cliente en el informe
python3 auditor.py /ruta/al/proyecto --output nombre-cliente

# Todo junto
audit targets/mi-proyecto --url https://app.com --output cliente-acme
```

### Flags

| Flag | Descripción |
|---|---|
| `--url` | URL de la app para DAST con Nuclei |
| `--output / -o` | Nombre del cliente en el informe |
| `--version` | Muestra la versión y sale |

---

## Informe generado

El informe HTML incluye:
- Resumen ejecutivo en lenguaje no técnico
- Nivel de riesgo global
- Recomendaciones priorizadas (inmediatas / corto plazo / buenas prácticas)
- Tabla detallada de hallazgos con archivo, línea, descripción y solución

---

## Documentación completa

Ver [MANUAL.md](MANUAL.md) para documentación detallada: reglas Semgrep, configuración ESLint, templates Nuclei, ejemplos reales y historial de versiones.

---

## Licencia

MIT — ZeroX Security Tools
