"""
ARGOS v2.0 — Módulo de Ejecución Controlada
"""
import subprocess
import docker
import os
import json
from datetime import datetime

COMPOSE_DIR  = os.environ.get("COMPOSE_DIR", "/opt/homelab")
COMPOSE_FILE = f"{COMPOSE_DIR}/docker-compose.yml"
DATA_DIR     = os.environ.get("DATA_DIR", "/media/data")
STATE_DIR    = "/app/state"

try:
    docker_client = docker.from_env()
except:
    docker_client = None

def restart_container(name: str) -> dict:
    try:
        c = docker_client.containers.get(name)
        c.restart()
        c.reload()
        return {"success": True, "message": f"✅ {name} reiniciado. Estado: {c.status}"}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def stop_container(name: str) -> dict:
    try:
        c = docker_client.containers.get(name)
        c.stop()
        return {"success": True, "message": f"✅ {name} detenido."}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def start_container(name: str) -> dict:
    try:
        c = docker_client.containers.get(name)
        c.start()
        return {"success": True, "message": f"✅ {name} iniciado."}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def get_logs(name: str, lines: int = 50) -> dict:
    try:
        c = docker_client.containers.get(name)
        logs = c.logs(tail=lines, timestamps=True).decode("utf-8")
        return {"success": True, "message": logs[-3000:] if len(logs) > 3000 else logs}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def pull_and_recreate(service: str) -> dict:
    try:
        r1 = subprocess.run(
            ["docker", "compose", "-f", COMPOSE_FILE, "pull", service],
            capture_output=True, text=True, timeout=120
        )
        r2 = subprocess.run(
            ["docker", "compose", "-f", COMPOSE_FILE, "up", "-d", service],
            capture_output=True, text=True, timeout=60
        )
        return {"success": True, "message": f"✅ {service} actualizado y recreado."}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def run_backup() -> dict:
    script = os.environ.get("BACKUP_SCRIPT", "/usr/local/bin/homelab-backup.sh")
    try:
        subprocess.Popen([script])
        return {"success": True, "message": "✅ Backup iniciado. Recibirás notificación en Telegram."}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def update_recovery() -> dict:
    script = os.environ.get("RECOVERY_SCRIPT", "/usr/local/bin/update-recovery.sh")
    try:
        subprocess.run([script], check=True, timeout=60)
        return {"success": True, "message": f"✅ Recovery actualizado en {DATA_DIR}/RECOVERY."}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def docker_prune() -> dict:
    try:
        r = subprocess.run(["docker", "system", "prune", "-f"], capture_output=True, text=True, timeout=60)
        return {"success": True, "message": f"✅ Limpieza completada.\n{r.stdout}"}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def run_occ(command: str) -> dict:
    ALLOWED_OCC = [
        "status", "upgrade", "maintenance:repair",
        "maintenance:mode --on", "maintenance:mode --off",
        "files:scan --all", "db:add-missing-indices",
        "db:convert-filecache-bigint", "app:list", "app:update --all",
        "config:list", "log:tail",
    ]
    if command not in ALLOWED_OCC:
        return {"success": False, "message": f"Comando occ no permitido: {command}"}
    try:
        r = subprocess.run(
            ["docker", "exec", "-u", "www-data", "nextcloud", "php", "occ"] + command.split(),
            capture_output=True, text=True, timeout=120
        )
        return {"success": r.returncode == 0, "message": r.stdout or r.stderr}
    except Exception as e:
        return {"success": False, "message": f"Error: {str(e)}"}
def update_pihole() -> dict:
    try:
        subprocess.run(["docker", "exec", "pihole", "pihole", "-g"], check=True, timeout=120)
        return {"success": True, "message": "✅ Listas Pi-hole actualizadas."}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def get_recovery_status() -> dict:
    try:
        recovery_dir = f"{DATA_DIR}/RECOVERY"
        files = os.listdir(recovery_dir)
        
        # Fecha última actualización
        sh_path = os.path.join(recovery_dir, "homelab-recovery.sh")
        env_path = os.path.join(recovery_dir, ".env.encrypted")
        compose_path = os.path.join(recovery_dir, "docker-compose.yml")
        argos_path = os.path.join(recovery_dir, "argos-v2.tar.gz")
        
        def get_date(path):
            if os.path.exists(path):
                ts = os.path.getmtime(path)
                return datetime.fromtimestamp(ts).strftime("%d/%m/%Y %H:%M")
            return "No encontrado"
        
        # Leer último recovery del log
        ultimo_recovery = "Sin registros"
        log_path = f"{DATA_DIR}/backups/backup.log"
        if os.path.exists(log_path):
            with open(log_path) as f:
                lines = f.readlines()
            for line in reversed(lines):
                if "Recovery actualizado" in line:
                    ultimo_recovery = line.strip()
                    break
        
        archivos_criticos = {
            "homelab-recovery.sh": os.path.exists(sh_path),
            ".env.encrypted": os.path.exists(env_path),
            "docker-compose.yml": os.path.exists(compose_path),
            "argos-v2.tar.gz": os.path.exists(argos_path),
        }
        
        todos_presentes = all(archivos_criticos.values())
        
        msg = f"""🔄 *ESTADO DEL RECOVERY*

📁 *Ubicación:* {recovery_dir}/
{'✅ Todos los archivos presentes' if todos_presentes else '⚠️ Faltan archivos críticos'}

📋 *Archivos:*
"""
        for archivo, existe in archivos_criticos.items():
            icon = "✅" if existe else "❌"
            fecha = get_date(os.path.join(recovery_dir, archivo))
            msg += f"{icon} {archivo} — {fecha}\n"
        
        msg += f"""
🕐 *Última actualización:* {ultimo_recovery}
📅 *Próxima actualización:* Domingos 3:00 AM (automática)

💡 *Para recuperar el sistema:*
`sudo bash {recovery_dir}/homelab-recovery.sh`"""
        
        return {"success": True, "message": msg}
    except Exception as e:
        return {"success": False, "message": f"❌ Error al leer recovery: {str(e)}"}

def log_execution(command: str, args: dict, result: dict):
    log_file = f"{STATE_DIR}/execution_log.json"
    try:
        logs = []
        if os.path.exists(log_file):
            with open(log_file) as f:
                logs = json.load(f)
        logs.append({
            "timestamp": datetime.now().isoformat(),
            "command": command,
            "args": args,
            "success": result.get("success", False)
        })
        logs = logs[-200:]
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(log_file, "w") as f:
            json.dump(logs, f, indent=2)
    except:
        pass
