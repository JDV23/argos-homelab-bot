"""
ARGOS v2.0 — Módulo de Gestión de Archivos
Modifica archivos de configuración de forma segura con backup previo
"""
import os
import shutil
import json
from datetime import datetime

_COMPOSE_DIR = os.environ.get("COMPOSE_DIR", "/opt/homelab")
_DATA_DIR    = os.environ.get("DATA_DIR", "/media/data")

BACKUP_DIR = f"{_DATA_DIR}/backups/file_backups"
ALLOWED_PATHS = [
    f"{_COMPOSE_DIR}/docker-compose.yml",
    f"{_COMPOSE_DIR}/.env",
    f"{_COMPOSE_DIR}/configs/Caddyfile",
    f"{_DATA_DIR}/nextcloud/config/config/config.php",
    "/usr/local/bin/homelab-backup.sh",
    "/usr/local/bin/homelab-weekly-report.sh",
]

def _is_allowed(path: str) -> bool:
    return any(path.startswith(p) or path == p for p in ALLOWED_PATHS)

def backup_file(path: str) -> str:
    """Crea backup antes de modificar"""
    os.makedirs(BACKUP_DIR, exist_ok=True)
    filename = os.path.basename(path)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_path = f"{BACKUP_DIR}/{filename}.{timestamp}.bak"
    shutil.copy2(path, backup_path)
    return backup_path

def read_file(path: str) -> dict:
    """Leer contenido de archivo"""
    if not _is_allowed(path):
        return {"success": False, "message": f"❌ Ruta no permitida: {path}"}
    try:
        with open(path, "r") as f:
            content = f.read()
        return {"success": True, "message": content[-3000:] if len(content) > 3000 else content}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def write_file(path: str, content: str) -> dict:
    """Escribir archivo con backup previo"""
    if not _is_allowed(path):
        return {"success": False, "message": f"❌ Ruta no permitida: {path}"}
    try:
        backup_path = backup_file(path)
        with open(path, "w") as f:
            f.write(content)
        return {"success": True, "message": f"✅ Archivo guardado.\nBackup en: {backup_path}"}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def replace_in_file(path: str, old: str, new: str) -> dict:
    """Reemplazar texto en archivo con backup"""
    if not _is_allowed(path):
        return {"success": False, "message": f"❌ Ruta no permitida: {path}"}
    try:
        with open(path, "r") as f:
            content = f.read()
        if old not in content:
            return {"success": False, "message": f"❌ Texto no encontrado en {path}"}
        backup_path = backup_file(path)
        new_content = content.replace(old, new)
        with open(path, "w") as f:
            f.write(new_content)
        return {"success": True, "message": f"✅ Reemplazo exitoso.\nBackup en: {backup_path}"}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def update_env_var(key: str, value: str) -> dict:
    """Actualizar variable en .env"""
    path = f"{_COMPOSE_DIR}/.env"
    try:
        with open(path, "r") as f:
            content = f.read()
        if key in content:
            import re
            backup_path = backup_file(path)
            new_content = re.sub(f"^{key}=.*$", f"{key}={value}", content, flags=re.MULTILINE)
            with open(path, "w") as f:
                f.write(new_content)
            os.chmod(path, 0o600)
            return {"success": True, "message": f"✅ {key} actualizado.\nBackup en: {backup_path}"}
        else:
            backup_path = backup_file(path)
            with open(path, "a") as f:
                f.write(f"\n{key}={value}")
            return {"success": True, "message": f"✅ {key} agregado al .env"}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}

def list_backups() -> str:
    """Listar backups de archivos"""
    try:
        if not os.path.exists(BACKUP_DIR):
            return "Sin backups de archivos todavía."
        files = sorted(os.listdir(BACKUP_DIR), reverse=True)[:20]
        if not files:
            return "Sin backups de archivos."
        msg = "📁 *BACKUPS DE ARCHIVOS:*\n\n"
        for f in files:
            path = os.path.join(BACKUP_DIR, f)
            size = os.path.getsize(path)
            msg += f"• {f} ({size} bytes)\n"
        return msg
    except Exception as e:
        return f"❌ Error: {str(e)}"

def restore_backup(backup_filename: str, target_path: str) -> dict:
    """Restaurar backup de archivo"""
    if not _is_allowed(target_path):
        return {"success": False, "message": "❌ Ruta destino no permitida"}
    backup_path = os.path.join(BACKUP_DIR, backup_filename)
    if not os.path.exists(backup_path):
        return {"success": False, "message": f"❌ Backup no encontrado: {backup_filename}"}
    try:
        shutil.copy2(backup_path, target_path)
        return {"success": True, "message": f"✅ Restaurado: {backup_filename} → {target_path}"}
    except Exception as e:
        return {"success": False, "message": f"❌ Error: {str(e)}"}
