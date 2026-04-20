"""
ARGOS v2.0 — Módulo de Análisis de Logs
Analiza logs automáticamente y detecta patrones de error
"""
import subprocess
import docker
import os
import re
from datetime import datetime, timedelta

try:
    docker_client = docker.from_env()
except:
    docker_client = None

CRITICAL_PATTERNS = [
    (r"fatal", "fatal", "high"),
    (r"exception", "exception", "medium"),
    (r"out of memory", "sin memoria", "high"),
    (r"disk full", "disco lleno", "high"),
    (r"permission denied", "permiso denegado", "medium"),
]

# Patrones a ignorar completamente (falsos positivos conocidos)
IGNORE_PATTERNS = [
    "moonraker",
    "xbox",
    "ssl/tls certificate",
    "tls.pem",
    "cannot connect to host",
    "failed to connect",
    "column_stats",
    "hist_type",
    "histogram",
    "connection error",
    "requestsdependencywarning",
    "networkerror",
    "connecterror",
    "httpx.",
    "urllib3",
    "all connection attempts failed",
    "watchtower",
    "insufficient_scope",
]

# Contenedores a excluir del analisis automatico (evitar feedback loops)
SKIP_CONTAINERS = ["argos"]

def analyze_container_logs(name: str, minutes: int = 30) -> dict:
    """Analiza logs de un contenedor buscando errores"""
    try:
        c = docker_client.containers.get(name)
        since = datetime.utcnow() - timedelta(minutes=minutes)
        logs = c.logs(since=since, timestamps=True).decode("utf-8", errors="ignore")

        if not logs.strip():
            return {"name": name, "status": "clean", "issues": []}

        issues = []
        for line in logs.split("\n"):
            line_lower = line.lower()
            # Saltar falsos positivos conocidos
            if any(ignore in line_lower for ignore in IGNORE_PATTERNS):
                continue
            for pattern, desc, severity in CRITICAL_PATTERNS:
                if re.search(pattern, line_lower):
                    issues.append({
                        "severity": severity,
                        "description": desc,
                        "line": line[-200:]
                    })
                    break

        return {
            "name": name,
            "status": "issues" if issues else "clean",
            "issues": issues[:5]
        }
    except Exception as e:
        return {"name": name, "status": "error", "issues": [str(e)]}

def analyze_all_containers(minutes: int = 30) -> str:
    """Analiza todos los contenedores"""
    try:
        containers = docker_client.containers.list()
        results = []
        critical = []

        for c in containers:
            if c.name in SKIP_CONTAINERS:
                continue
            result = analyze_container_logs(c.name, minutes)
            results.append(result)
            if result["status"] == "issues":
                high = [i for i in result["issues"] if i["severity"] == "high"]
                if high:
                    critical.append(result["name"])

        clean = sum(1 for r in results if r["status"] == "clean")
        with_issues = sum(1 for r in results if r["status"] == "issues")

        msg = f"🔍 *ANÁLISIS DE LOGS — Últimos {minutes} min*\n\n"
        msg += f"✅ Sin problemas: {clean}/{len(results)}\n"

        if with_issues > 0:
            msg += f"⚠️ Con advertencias: {with_issues}\n\n"
            for r in results:
                if r["status"] == "issues":
                    msg += f"*{r['name']}:*\n"
                    for issue in r["issues"][:3]:
                        icon = "🔴" if issue["severity"] == "high" else "🟡"
                        msg += f"  {icon} {issue['description']}\n"
        else:
            msg += "\n✅ Todo limpio. Sin errores detectados."

        return msg
    except Exception as e:
        return f"❌ Error al analizar logs: {str(e)}"

def analyze_fail2ban() -> str:
    """Analiza logs de Fail2ban"""
    try:
        result = subprocess.run(
            ["tail", "-50", "/var/log/fail2ban.log"],
            capture_output=True, text=True
        )
        logs = result.stdout
        bans = [l for l in logs.split("\n") if "Ban" in l]
        unbans = [l for l in logs.split("\n") if "Unban" in l]

        msg = f"🛡️ *FAIL2BAN — Últimas 50 líneas*\n\n"
        msg += f"🚫 Bans recientes: {len(bans)}\n"
        msg += f"✅ Unbans: {len(unbans)}\n"

        if bans:
            msg += "\n*IPs baneadas:*\n"
            for ban in bans[-5:]:
                msg += f"  • {ban[-80:]}\n"

        return msg
    except Exception as e:
        return f"❌ Error: {str(e)}"

def analyze_backup_log() -> str:
    """Analiza el log de backups"""
    try:
        log_path = os.path.join(os.environ.get("DATA_DIR", "/media/data"), "backups/backup.log")
        if not os.path.exists(log_path):
            return "❌ Log de backup no encontrado."

        with open(log_path) as f:
            lines = f.readlines()

        last_20 = lines[-20:]
        errors = [l for l in last_20 if "FALLO" in l or "ERROR" in l]
        ok = [l for l in last_20 if "OK" in l or "completado" in l.lower()]

        msg = "📦 *ANÁLISIS DE BACKUPS*\n\n"
        msg += f"✅ Operaciones exitosas: {len(ok)}\n"
        msg += f"❌ Errores: {len(errors)}\n"

        if errors:
            msg += "\n*Errores encontrados:*\n"
            for e in errors:
                msg += f"  • {e.strip()}\n"

        last_backup = ""
        for line in reversed(lines):
            if "finalizado" in line.lower():
                last_backup = line.strip()
                break

        if last_backup:
            msg += f"\n🕐 *Último backup:* {last_backup}"

        return msg
    except Exception as e:
        return f"❌ Error: {str(e)}"

def full_system_analysis() -> str:
    """Análisis completo del sistema"""
    msg = "🔬 *ANÁLISIS COMPLETO DEL SISTEMA*\n"
    msg += f"_{datetime.now().strftime('%d/%m/%Y %H:%M')}_\n\n"
    msg += analyze_all_containers(60) + "\n\n"
    msg += analyze_backup_log()
    return msg
