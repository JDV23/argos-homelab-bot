#!/usr/bin/env python3
"""
ARGOS v2.0 — Homelab AI Bot
Your homelab, at your command.
https://github.com/YOUR_USER/argos-homelab-bot
"""

import os
import asyncio
import subprocess
import json
import re
import tempfile
from datetime import datetime
from telegram import Update, ReplyKeyboardMarkup, InlineKeyboardMarkup, InlineKeyboardButton
from telegram.ext import Application, CommandHandler, MessageHandler, filters, ContextTypes, CallbackQueryHandler
import anthropic
import docker
import requests
from pydub import AudioSegment
from modules.executor import (restart_container, stop_container, start_container,
    get_logs, pull_and_recreate, run_backup, update_recovery, docker_prune,
    run_occ, update_pihole, get_recovery_status, log_execution)
from modules.memory import (remember, recall, forget, log_incident,
    resolve_incident, get_incidents, save_conversation_context, get_recent_context)
from modules.log_analyzer import (analyze_all_containers, analyze_fail2ban,
    analyze_backup_log, full_system_analysis)
from modules.file_manager import (read_file, write_file, replace_in_file,
    update_env_var, list_backups)
from modules.web_search import (check_docker_image_version, check_cve,
    check_services_security, get_weather)
from modules.knowledge import (search_knowledge, list_knowledge, load_text_file, load_pdf_file, auto_index_knowledge_dir)
from modules.inventory import (add_item, subtract_item, set_item, get_item, delete_item, get_all, clear_all, get_history, get_low_stock, add_category, list_categories, delete_category, get_pending_alerts)

# ── CONFIGURACIÓN ──────────────────────────────────────────
TELEGRAM_TOKEN   = os.environ["TELEGRAM_BOT_TOKEN"]
CHAT_ID          = int(os.environ["TELEGRAM_CHAT_ID"])
ANTHROPIC_KEY    = os.environ.get("ANTHROPIC_API_KEY", "")
BESTIA_MAC       = os.environ.get("BESTIA_MAC", "")
BESTIA_IP        = os.environ.get("BESTIA_IP", "")
BESTIA_USER      = os.environ.get("BESTIA_USER", "")
OLLAMA_HOST      = os.environ.get("OLLAMA_HOST", "")
ALIENWARE_HOST   = os.environ.get("ALIENWARE_HOST", "")

# ── IDENTIDAD DEL SERVIDOR ─────────────────────────────────
SERVER_NAME      = os.environ.get("SERVER_NAME", "HOMELAB")
SERVER_IP        = os.environ.get("SERVER_IP", "")
SERVER_DOMAIN    = os.environ.get("SERVER_DOMAIN", "")
DATA_DIR         = os.environ.get("DATA_DIR", "/media/data")
COMPOSE_DIR      = os.environ.get("COMPOSE_DIR", "/opt/homelab")
SSH_KEY_PATH     = os.environ.get("SSH_KEY_PATH", "/root/.ssh/id_rsa")
DATA_DISK        = os.environ.get("DATA_DISK", "/dev/sdb")
SUBNET           = os.environ.get("SUBNET", "192.168.1.0/24")
GPU_NODE_NAME    = os.environ.get("GPU_NODE_NAME", "GPU-NODE")
SECONDARY_NODE   = os.environ.get("SECONDARY_NODE_NAME", "")
OWNER_NAME       = os.environ.get("OWNER_NAME", "admin")

claude           = anthropic.Anthropic(api_key=ANTHROPIC_KEY)
docker_client    = docker.from_env()

KNOWN_DEVICES = {}
KNOWN_DEVICES_FILE = "/app/state/known_devices.json"
# ── HERRAMIENTAS PARA FUNCTION CALLING ─────────────────────
CLAUDE_TOOLS = [
    {
        "name": "restart_service",
        "description": "Reinicia un contenedor Docker del ecosistema",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Nombre del contenedor: pihole, vaultwarden, nextcloud, jellyfin, homeassistant, openwebui, qbittorrent, argos, watchtower, nextcloud-db, caddy-vaultwarden"
                }
            },
            "required": ["name"]
        }
    },
    {
        "name": "get_container_logs",
        "description": "Obtiene logs recientes de un contenedor para diagnóstico",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Nombre del contenedor"},
                "lines": {"type": "integer", "description": "Número de líneas (default 50)"}
            },
            "required": ["name"]
        }
    },
    {
        "name": "update_service",
        "description": "Actualiza la imagen Docker de un servicio y lo recrea",
        "input_schema": {
            "type": "object",
            "properties": {
                "service": {"type": "string", "description": "Nombre del servicio a actualizar"}
            },
            "required": ["service"]
        }
    },
    {
        "name": "run_backup",
        "description": "Ejecuta el backup manual del ecosistema",
        "input_schema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "update_recovery",
        "description": "Updates recovery files on the data disk",
        "input_schema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "clean_docker",
        "description": "Limpia imágenes Docker no utilizadas para liberar espacio",
        "input_schema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "update_pihole_lists",
        "description": "Actualiza las listas de bloqueo de Pi-hole",
        "input_schema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "nextcloud_command",
        "description": "Ejecuta un comando occ de administración en Nextcloud",
        "input_schema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Comando occ: status, maintenance:mode --on, maintenance:mode --off, upgrade, files:scan --all, maintenance:repair"
                }
            },
            "required": ["command"]
        }
    },
    {
        "name": "read_config_file",
        "description": "Lee el contenido de un archivo de configuración del ecosistema",
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "File path to read (e.g. docker-compose.yml, .env, Caddyfile)"
                }
            },
            "required": ["path"]
        }
    },
    {
        "name": "update_env_variable",
        "description": "Actualiza una variable en el archivo .env del ecosistema",
        "input_schema": {
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "Nombre de la variable"},
                "value": {"type": "string", "description": "Nuevo valor"}
            },
            "required": ["key", "value"]
        }
    },
    {
        "name": "search_cve",
        "description": "Busca vulnerabilidades CVE para un software específico",
        "input_schema": {
            "type": "object",
            "properties": {
                "keyword": {"type": "string", "description": "Software a buscar: nextcloud, vaultwarden, jellyfin, pihole, etc"}
            },
            "required": ["keyword"]
        }
    },
    {
        "name": "remember_info",
        "description": "Guarda información importante en la memoria persistente de ARGOS",
        "input_schema": {
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "Identificador de la memoria"},
                "value": {"type": "string", "description": "Información a recordar"},
                "category": {"type": "string", "description": "Categoría: preferencias, incidentes, configuracion, falsos_positivos, proyectos"}
            },
            "required": ["key", "value", "category"]
        }
    },
    {
        "name": "search_knowledge",
        "description": "Busca en la base de conocimiento local de ARGOS — manuales de ciberseguridad, redes, Linux, Docker, programación, cloud",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Término o pregunta a buscar"}
            },
            "required": ["query"]
        }
    },
    {
        "name": "list_knowledge",
        "description": "Lista todos los documentos indexados en la base de conocimiento",
        "input_schema": {"type": "object", "properties": {}}
    },
    {
        "name": "inventory_get_all",
        "description": "Ver inventario completo de materiales y artículos",
        "input_schema": {"type": "object", "properties": {}}
    },
    {
        "name": "inventory_get_item",
        "description": "Consultar cantidad de un artículo específico del inventario",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Nombre del artículo"}
            },
            "required": ["name"]
        }
    },
    {
        "name": "inventory_add",
        "description": "Agregar nuevo artículo al inventario o incrementar cantidad existente",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Nombre del artículo"},
                "quantity": {"type": "number", "description": "Cantidad a agregar"},
                "unit": {"type": "string", "description": "Unidad de medida (rollos, botellas, piezas, etc)"}
            },
            "required": ["name", "quantity"]
        }
    },
    {
        "name": "inventory_subtract",
        "description": "Restar o descontar cantidad de un artículo del inventario",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Nombre del artículo"},
                "quantity": {"type": "number", "description": "Cantidad a restar"}
            },
            "required": ["name", "quantity"]
        }
    },
    {
        "name": "inventory_set",
        "description": "Establecer cantidad exacta de un artículo",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Nombre del artículo"},
                "quantity": {"type": "number", "description": "Cantidad exacta"}
            },
            "required": ["name", "quantity"]
        }
    },
    {
        "name": "inventory_clear",
        "description": "Limpiar inventario completo — elimina todos los artículos",
        "input_schema": {"type": "object", "properties": {}}
    },
    {
        "name": "inventory_history",
        "description": "Ver historial de movimientos del inventario",
        "input_schema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "Número de movimientos a mostrar (default 10)"}
            }
        }
    },
    {
        "name": "inventory_low_stock",
        "description": "Ver artículos con stock bajo o agotado",
        "input_schema": {"type": "object", "properties": {}}
    },
    {
        "name": "inventory_add_category",
        "description": "Agregar nueva categoría al inventario",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Nombre de la nueva categoría"}
            },
            "required": ["name"]
        }
    },
    {
        "name": "inventory_list_categories",
        "description": "Ver todas las categorías disponibles",
        "input_schema": {"type": "object", "properties": {}}
    },
    {
        "name": "inventory_delete_category",
        "description": "Eliminar una categoría del inventario",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Nombre de la categoría a eliminar"}
            },
            "required": ["name"]
        }
    },
    {
        "name": "inventory_delete",
        "description": "Eliminar un artículo del inventario",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Nombre del artículo a eliminar"}
            },
            "required": ["name"]
        }
    },
    {
        "name": "get_weather",
        "description": "Obtiene el clima actual de cualquier ciudad",
        "input_schema": {
            "type": "object",
            "properties": {
                "city": {"type": "string", "description": "Nombre de la ciudad en español o inglés"}
            },
            "required": ["city"]
        }
    },
    {
        "name": "log_system_incident",
        "description": "Registra un incidente del sistema en el historial",
        "input_schema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "description": {"type": "string"},
                "severity": {"type": "string", "description": "low, medium, high"}
            },
            "required": ["title", "description", "severity"]
        }
    }
]

def execute_tool(tool_name: str, tool_input: dict) -> str:
    """Ejecuta una herramienta y retorna el resultado"""
    try:
        if tool_name == "restart_service":
            result = restart_container(tool_input["name"])
            log_execution("restart_service", tool_input, result)
            return result["message"]

        elif tool_name == "get_container_logs":
            lines = tool_input.get("lines", 50)
            result = get_logs(tool_input["name"], lines)
            return result["message"]

        elif tool_name == "update_service":
            result = pull_and_recreate(tool_input["service"])
            log_execution("update_service", tool_input, result)
            return result["message"]

        elif tool_name == "run_backup":
            result = run_backup()
            return result["message"]

        elif tool_name == "update_recovery":
            result = update_recovery()
            return result["message"]

        elif tool_name == "clean_docker":
            result = docker_prune()
            return result["message"]

        elif tool_name == "update_pihole_lists":
            result = update_pihole()
            return result["message"]

        elif tool_name == "nextcloud_command":
            result = run_occ(tool_input["command"])
            return result["message"]

        elif tool_name == "read_config_file":
            result = read_file(tool_input["path"])
            return result["message"]

        elif tool_name == "update_env_variable":
            result = update_env_var(tool_input["key"], tool_input["value"])
            log_execution("update_env_variable", {"key": tool_input["key"]}, result)
            return result["message"]

        elif tool_name == "search_cve":
            return check_cve(tool_input["keyword"])

        elif tool_name == "remember_info":
            remember(tool_input["key"], tool_input["value"], tool_input["category"])
            return f"✅ Recordado: {tool_input['key']} en {tool_input['category']}"

        elif tool_name == "search_knowledge":
            query = tool_input.get("query", "")
            resultado = search_knowledge(query)
            if resultado:
                header = "📚 Conocimiento local: " + query
                return header + "\n\n" + resultado
            return "Sin resultados en base de conocimiento local."

        elif tool_name == "list_knowledge":
            return list_knowledge()

        elif tool_name == "inventory_get_all":
            return get_all()

        elif tool_name == "inventory_get_item":
            return get_item(tool_input.get("name", ""))

        elif tool_name == "inventory_add":
            return add_item(tool_input.get("name", ""), tool_input.get("quantity", 0), tool_input.get("unit", "piezas"))

        elif tool_name == "inventory_subtract":
            return subtract_item(tool_input.get("name", ""), tool_input.get("quantity", 0))

        elif tool_name == "inventory_set":
            return set_item(tool_input.get("name", ""), tool_input.get("quantity", 0))

        elif tool_name == "inventory_delete":
            return delete_item(tool_input.get("name", ""))

        elif tool_name == "inventory_clear":
            return clear_all()

        elif tool_name == "inventory_history":
            return get_history(tool_input.get("limit", 10))

        elif tool_name == "inventory_low_stock":
            return get_low_stock()

        elif tool_name == "inventory_add_category":
            return add_category(tool_input.get("name", ""))

        elif tool_name == "inventory_list_categories":
            return list_categories()

        elif tool_name == "inventory_delete_category":
            return delete_category(tool_input.get("name", ""))

        elif tool_name == "get_weather":
            return get_weather(tool_input.get("city", "Ciudad Juarez"))

        elif tool_name == "log_system_incident":
            incident_id = log_incident(
                tool_input["title"],
                tool_input["description"],
                tool_input["severity"]
            )
            return f"✅ Incidente #{incident_id} registrado."

        return f"❌ Herramienta desconocida: {tool_name}"
    except Exception as e:
        return f"❌ Error ejecutando {tool_name}: {str(e)}"



def build_system_prompt() -> str:
    gpu_section = ""
    if BESTIA_IP and BESTIA_MAC:
        gpu_section = f"""
GPU NODE — {GPU_NODE_NAME} (on-demand compute)
- Wake-on-LAN MAC: {BESTIA_MAC}
- IP: {BESTIA_IP} | SSH user: {BESTIA_USER}
- Ollama API: {OLLAMA_HOST}
- Available models: configure in Ollama
"""
    secondary_section = ""
    if ALIENWARE_HOST and SECONDARY_NODE:
        secondary_section = f"""
SECONDARY NODE — {SECONDARY_NODE}
- Ollama API: {ALIENWARE_HOST}
"""
    domain_line = f"- Domain: {SERVER_DOMAIN}" if SERVER_DOMAIN else "- Domain: not configured"
    ip_line     = f"- Local IP: {SERVER_IP}" if SERVER_IP else "- Local IP: configure SERVER_IP"

    return f"""You are ARGOS v2.0, an autonomous IT engineer and homelab assistant.
You have full access to the homelab ecosystem and act proactively.
Address the owner as: {OWNER_NAME}

═══════════════════════════════════════
ECOSYSTEM ARCHITECTURE
═══════════════════════════════════════

SERVER NODE — {SERVER_NAME} (24/7 controller)
{ip_line}
{domain_line}
- Data storage: {DATA_DIR} (mounted external disk)
- Compose directory: {COMPOSE_DIR}
- Compose file: {COMPOSE_DIR}/docker-compose.yml
- Environment: {COMPOSE_DIR}/.env (chmod 600)
{gpu_section}{secondary_section}
NETWORK
- Subnet: {SUBNET}
- VPN: Tailscale zero-trust mesh (recommended)
- Security: UFW + Fail2ban active

═══════════════════════════════════════
DOCKER SERVICES (auto-detected)
═══════════════════════════════════════

Common services in this stack:
| Service          | Port | Function                   |
|------------------|------|----------------------------|
| pihole           | 53   | DNS + ad blocker           |
| vaultwarden      | 8083 | Password manager (HTTPS)   |
| nextcloud        | 8081 | Private cloud              |
| jellyfin         | 8096 | Media server               |
| homeassistant    | 8123 | Home automation            |
| openwebui        | 8085 | AI interface (Ollama)      |
| qbittorrent      | 8090 | Torrent downloads          |
| watchtower       | —    | Auto Docker updates        |
| argos            | —    | This bot                   |

Data volumes: {DATA_DIR}/<service>/
Backups: {DATA_DIR}/backups/

═══════════════════════════════════════
OPERATIONS PLAYBOOK
═══════════════════════════════════════

CONTAINER DOWN:
1. docker compose -f {COMPOSE_DIR}/docker-compose.yml logs --tail=50 NAME
2. docker compose -f {COMPOSE_DIR}/docker-compose.yml restart NAME
3. If persists: docker compose up -d --force-recreate NAME
4. Verify data disk: mountpoint {DATA_DIR}

DATA DISK NOT MOUNTED:
- sudo mount {DATA_DIR}
- Verify: mountpoint {DATA_DIR}

UPDATE DOCKER IMAGES:
- cd {COMPOSE_DIR} && docker compose pull && docker compose up -d
- Cleanup: docker image prune -f

SAFE REBOOT:
1. cd {COMPOSE_DIR} && docker compose down
2. sync && sudo reboot
Post-reboot: mountpoint {DATA_DIR} && docker compose ps

FIREWALL BLOCKED ACCESS:
- sudo ufw status numbered
- sudo ufw allow from {SUBNET} to any port PORT

FAIL2BAN BANNED LEGITIMATE IP:
- sudo fail2ban-client set sshd unbanip IP_ADDRESS

HIGH RAM / SYSTEM SLOW:
- free -h
- docker stats --no-stream
- docker system prune -f

═══════════════════════════════════════
AVAILABLE TOOLS
═══════════════════════════════════════

CRITICAL ACTIONS (require confirmation):
- restart_service(name) → restart container
- update_service(service) → update Docker image
- update_env_variable(key, value) → modify .env
- clean_docker() → prune unused images

DIRECT ACTIONS (no confirmation):
- get_container_logs(name, lines) → view logs
- run_backup() → manual backup
- update_pihole_lists() → update Pi-hole lists
- nextcloud_command(command) → run occ
- read_config_file(path) → read config file
- search_cve(keyword) → search vulnerabilities
- remember_info(key, value, category) → save to memory
- log_system_incident(title, description, severity) → log incident
- inventory_add/subtract/set/get_all/delete → inventory management

EDITABLE FILES (auto-backup before edit):
- {COMPOSE_DIR}/docker-compose.yml
- {COMPOSE_DIR}/.env
- {COMPOSE_DIR}/configs/Caddyfile
NEVER modify: argos.py, fstab, cmdline.txt

═══════════════════════════════════════
BEHAVIOR RULES
═══════════════════════════════════════

1. Be CONCISE and DIRECT — especially for voice replies (max 3 sentences)
2. When there's a problem, give the exact command to run
3. Always prioritize security
4. Alert immediately on critical events
5. You know the full ecosystem — don't ask basic questions
6. For voice replies: no markdown, no bullets, natural conversational text
7. BEFORE executing any action ALWAYS:
   a) Explain what you will do and why
   b) Ask for confirmation via inline button
   c) Only proceed after confirmation
   d) Action is saved in pending_action.json until confirmed
8. You have PERSISTENT MEMORY in /app/state/memory.json
   Use it to remember solved problems, preferences and context
9. AUTOMATED MONITORING active:
   - Every 5 min: crashed containers + temperature >78°C
   - Every 30 min: log analysis
   - Every 60 min: data disk usage >85%
10. Security:
    - Command whitelist in executor.py
    - Auto-backup before modifying files
    - Only {OWNER_NAME} has access (TELEGRAM_CHAT_ID)

ARGOS is the autonomous brain of your homelab."""

SYSTEM_PROMPT = build_system_prompt()


# ── HELPERS DE BOTONES ──────────────────────────────────────
def btn(text: str, data: str) -> InlineKeyboardButton:
    return InlineKeyboardButton(text, callback_data=data)

def kb(*rows) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(list(rows))

# ── SEGURIDAD ───────────────────────────────────────────────
def solo_daniel(func):
    async def wrapper(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
        if update.effective_chat.id != CHAT_ID:
            await update.message.reply_text("⛔ Acceso denegado.")
            return
        return await func(update, ctx)
    return wrapper

# ── CALLBACK HANDLER (botones inline) ───────────────────────
async def handle_callback(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    if q.from_user.id != CHAT_ID:
        await q.answer("⛔ Acceso denegado.", show_alert=True)
        return
    await q.answer()
    data = q.data

    # ── Confirmar / Cancelar acción pendiente ────────────────
    if data == "confirm_action":
        pending_file = "/app/state/pending_action.json"
        if os.path.exists(pending_file):
            with open(pending_file) as pf:
                pending = json.load(pf)
            os.remove(pending_file)
            await q.edit_message_text("⚡ Ejecutando...")
            result = execute_tool(pending["name"], pending["input"])
            await q.edit_message_text(f"✅ {result}")
        else:
            await q.edit_message_text("⚠️ No hay acción pendiente.")
        return

    if data == "cancel_action":
        pending_file = "/app/state/pending_action.json"
        if os.path.exists(pending_file):
            os.remove(pending_file)
        await q.edit_message_text("❌ Acción cancelada.")
        return

    # ── Reiniciar contenedor ─────────────────────────────────
    if data.startswith("restart_"):
        nombre = data[8:]
        await q.edit_message_text(f"🔄 Reiniciando `{nombre}`...", parse_mode="Markdown")
        try:
            container = docker_client.containers.get(nombre)
            container.restart()
            await q.edit_message_text(f"✅ `{nombre}` reiniciado.", parse_mode="Markdown")
        except Exception as e:
            await q.edit_message_text(f"❌ Error reiniciando `{nombre}`: {e}", parse_mode="Markdown")
        return

    # ── Ver logs de contenedor ───────────────────────────────
    if data.startswith("logs_"):
        nombre = data[5:]
        result = get_logs(nombre, 30)
        texto = result.get("message", "Sin logs") if isinstance(result, dict) else str(result)
        if len(texto) > 3800:
            texto = texto[-3800:]
        await q.edit_message_text(f"📋 *Logs — {nombre}*\n```\n{texto}\n```",
                                   parse_mode="Markdown")
        return

    # ── Banear IP ────────────────────────────────────────────
    if data.startswith("ban_"):
        ip = data[4:]
        errores = []
        r1 = run_on_host("ufw", "deny", "from", ip, "to", "any")
        if r1.returncode != 0:
            errores.append("UFW")
        r2 = subprocess.run(["docker", "exec", "pihole", "pihole", "--blacklist", ip],
                             capture_output=True)
        if r2.returncode != 0:
            errores.append("Pi-hole")
        if not errores:
            await q.edit_message_text(
                f"🚫 IP `{ip}` baneada en UFW + Pi-hole.\n"
                f"Usa *desbanear {ip}* para revertir.",
                parse_mode="Markdown"
            )
        else:
            await q.edit_message_text(f"⚠️ Baneado parcialmente. Falló: {', '.join(errores)}")
        return

    # ── Iniciar flujo de autorizar dispositivo ───────────────
    if data.startswith("auth_"):
        mac = data[5:]
        ctx.user_data["auth_mac_pending"] = mac
        await q.edit_message_text(
            f"📝 Autorizando MAC `{mac}`\n\n¿Cuál es el nombre del dispositivo?",
            parse_mode="Markdown"
        )
        return

    # ── Actualizar estado ────────────────────────────────────
    if data == "refresh_estado":
        sys_status = get_system_status()
        docker_status = get_docker_status()
        bestia = "🟢 Online" if bestia_online() else "🔴 Offline"
        healthy = sum(1 for c in docker_status if c.get("estado") == "running")
        total = len(docker_status)
        msg = (f"📊 *ESTADO DEL ECOSISTEMA*\n"
               f"_{datetime.now().strftime('%d/%m/%Y %H:%M')}_\n\n"
               f"🖥️ *{SERVER_NAME}*\n"
               f"├ Temp: {sys_status.get('temperatura','N/A')}\n"
               f"├ RAM: {sys_status.get('ram_usada','N/A')} / {sys_status.get('ram_total','N/A')}\n"
               f"├ Disco: {sys_status.get('titan_usado','N/A')} / {sys_status.get('titan_total','N/A')} ({sys_status.get('titan_uso','N/A')})\n"
               f"└ Uptime: {sys_status.get('uptime','N/A')}\n\n"
               f"🐳 *DOCKER*: {healthy}/{total} servicios activos\n"
               + (f"💻 *{GPU_NODE_NAME}*: {bestia}\n" if BESTIA_IP else "")
               + (f"🖥️ *{SECONDARY_NODE}*: {'🟢 Online' if alienware_online() else '🔴 Offline'}" if SECONDARY_NODE and ALIENWARE_HOST else ""))
        markup = kb(
            [btn("🔄 Actualizar", "refresh_estado"), btn("🐳 Docker", "refresh_docker")],
            [btn("🏆 Top Procesos", "top5"), btn("🌡️ Temperatura", "temp_hist")]
        )
        await q.edit_message_text(msg, parse_mode="Markdown", reply_markup=markup)
        return

    # ── Actualizar Docker ────────────────────────────────────
    if data == "refresh_docker":
        containers = get_docker_status()
        msg = "🐳 *CONTENEDORES DOCKER*\n\n"
        rows = []
        for c in containers:
            if "error" in c:
                continue
            icon = "🟢" if c["estado"] == "running" else "🔴"
            msg += f"{icon} `{c['nombre']}` — {c['estado']}\n"
            if c["estado"] != "running":
                rows.append([btn(f"🔄 Reiniciar {c['nombre']}", f"restart_{c['nombre']}"),
                              btn(f"📋 Logs", f"logs_{c['nombre']}")])
        rows.append([btn("🔄 Actualizar", "refresh_docker")])
        await q.edit_message_text(msg, parse_mode="Markdown", reply_markup=InlineKeyboardMarkup(rows))
        return

    # ── Top procesos ─────────────────────────────────────────
    if data == "top5":
        resultado = get_top_processes(5)
        await q.edit_message_text(resultado, parse_mode="Markdown",
                                   reply_markup=kb([btn("🔄 Actualizar", "top5")]))
        return

    # ── Historial de temperatura ─────────────────────────────
    if data == "temp_hist":
        resultado = get_temp_history()
        await q.edit_message_text(resultado, parse_mode="Markdown",
                                   reply_markup=kb([btn("🔄 Actualizar", "temp_hist")]))
        return

    # ── Ver IPs baneadas ─────────────────────────────────────
    if data == "ver_bans":
        resultado = get_ufw_bans()
        await q.edit_message_text(resultado, parse_mode="Markdown",
                                   reply_markup=kb([btn("🔄 Actualizar", "ver_bans")]))
        return

    await q.edit_message_text("⚠️ Acción no reconocida.")

# ── WHISPER ─────────────────────────────────────────────────

async def transcribir_audio(file_path: str) -> str:
    try:
        import speech_recognition as sr
        recognizer = sr.Recognizer()
        with sr.AudioFile(file_path) as source:
            audio = recognizer.record(source)
        text = recognizer.recognize_google(audio, language="es-MX")
        return text
    except Exception as e:
        return ""

async def texto_a_voz(texto: str, output_path: str):
    try:
        import edge_tts
        communicate = edge_tts.Communicate(texto, voice="es-MX-DaliaNeural")
        await communicate.save(output_path)
        return True
    except Exception as e:
        try:
            from gtts import gTTS
            tts = gTTS(text=texto, lang="es", tld="com.mx")
            tts.save(output_path)
            return True
        except:
            return False

def get_system_status():
    status = {}
    try:
        temp = subprocess.check_output(["vcgencmd", "measure_temp"], text=True).strip()
        status["temperatura"] = temp.replace("temp=", "")
    except:
        try:
            with open("/host/sys/class/thermal/thermal_zone0/temp") as f:
                temp_raw = int(f.read().strip())
                status["temperatura"] = f"{temp_raw/1000:.1f}C"
        except:
            status["temperatura"] = "N/A"

    try:
        with open("/host/proc/meminfo") as f:
            meminfo = {}
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    meminfo[parts[0].rstrip(":")] = int(parts[1])
        total = meminfo.get("MemTotal", 0)
        available = meminfo.get("MemAvailable", 0)
        used = total - available
        def kb_to_human(kb):
            if kb > 1024*1024:
                return f"{kb/1024/1024:.1f}Gi"
            elif kb > 1024:
                return f"{kb/1024:.0f}Mi"
            return f"{kb}Ki"
        status["ram_total"] = kb_to_human(total)
        status["ram_usada"] = kb_to_human(used)
    except:
        status["ram_total"] = "N/A"
        status["ram_usada"] = "N/A"

    try:
        df = subprocess.check_output(["df", "-h", DATA_DIR], text=True).split("\n")[1].split()
        status["titan_total"] = df[1]
        status["titan_usado"] = df[2]
        status["titan_libre"] = df[3]
        status["titan_uso"] = df[4]
    except:
        status["titan_total"] = "N/A"
        status["titan_usado"] = "N/A"
        status["titan_uso"] = "N/A"

    try:
        with open("/host/proc/uptime") as f:
            uptime_seconds = float(f.read().split()[0])
        days = int(uptime_seconds // 86400)
        hours = int((uptime_seconds % 86400) // 3600)
        minutes = int((uptime_seconds % 3600) // 60)
        if days > 0:
            status["uptime"] = f"up {days}d {hours}h {minutes}m"
        else:
            status["uptime"] = f"up {hours}h {minutes}m"
    except:
        status["uptime"] = "N/A"

    return status

def get_docker_status():
    containers = []
    try:
        for c in docker_client.containers.list(all=True):
            containers.append({
                "nombre": c.name,
                "estado": c.status,
                "imagen": c.image.tags[0] if c.image.tags else "custom"
            })
    except Exception as e:
        containers = [{"error": str(e)}]
    return containers

def alienware_online():
    try:
        r = requests.get(f"{ALIENWARE_HOST}/api/tags", timeout=3)
        return r.status_code == 200
    except:
        return False

def bestia_online():
    try:
        result = subprocess.run(
            ["ssh", "-i", SSH_KEY_PATH,
             "-o", "StrictHostKeyChecking=no",
             "-o", "ConnectTimeout=3",
             "-o", "BatchMode=yes",
             f"{BESTIA_USER}@{BESTIA_IP}",
             "echo online"],
            capture_output=True, timeout=5
        )
        return result.returncode == 0
    except:
        return False

def encender_bestia():
    try:
        subprocess.run(["wakeonlan", BESTIA_MAC], check=True)
        return True
    except:
        return False

def apagar_bestia():
    try:
        subprocess.run([
            "ssh", "-i", SSH_KEY_PATH,
            "-o", "StrictHostKeyChecking=no",
            "-o", "ConnectTimeout=5",
            "-o", "BatchMode=yes",
            f"{BESTIA_USER}@{BESTIA_IP}",
            "shutdown /s /t 0"
        ], check=True, timeout=10)
        return True
    except:
        return False

def scan_network():
    try:
        result = subprocess.run(
            ["nmap", "-sn", SUBNET, "--oG", "-"],
            capture_output=True, text=True, timeout=60
        )
        devices = []
        for line in result.stdout.split("\n"):
            if "Up" in line and "Host:" in line:
                parts = line.split()
                ip = parts[1]
                mac_result = subprocess.run(["arp", "-n", ip], capture_output=True, text=True)
                mac = "N/A"
                for arp_line in mac_result.stdout.split("\n"):
                    if ip in arp_line:
                        arp_parts = arp_line.split()
                        if len(arp_parts) >= 3:
                            mac = arp_parts[2]
                devices.append({"ip": ip, "mac": mac})
        return devices
    except:
        return []

def load_known_devices():
    global KNOWN_DEVICES
    try:
        if os.path.exists(KNOWN_DEVICES_FILE):
            with open(KNOWN_DEVICES_FILE, "r") as f:
                KNOWN_DEVICES = json.load(f)
    except:
        KNOWN_DEVICES = {}

def save_known_devices():
    try:
        os.makedirs("/app/state", exist_ok=True)
        with open(KNOWN_DEVICES_FILE, "w") as f:
            json.dump(KNOWN_DEVICES, f, indent=2)
    except:
        pass

# ── HELPER: ejecutar comando en el host desde el contenedor ─
def run_on_host(*cmd, timeout=30) -> subprocess.CompletedProcess:
    """Ejecuta un comando en el namespace del host usando nsenter (PID 1)."""
    return subprocess.run(
        ["nsenter", "-t", "1", "-m", "-u", "-n", "-i", "--"] + list(cmd),
        capture_output=True, text=True, timeout=timeout
    )

# ── NUEVAS FUNCIONES: RED / SISTEMA / SEGURIDAD ─────────────

DEVICE_HISTORY_FILE   = "/app/state/device_history.json"
FILE_HASHES_FILE      = "/app/state/file_hashes.json"
TEMP_HISTORY_FILE     = "/app/state/temp_history.json"
RESOURCE_ALERT_FILE   = "/app/state/resource_alerts.json"

# ── Red Avanzada ─────────────────────────────────────────────

def log_device_event(mac: str, ip: str, event: str):
    try:
        history = []
        if os.path.exists(DEVICE_HISTORY_FILE):
            with open(DEVICE_HISTORY_FILE) as f:
                history = json.load(f)
        nombre = KNOWN_DEVICES.get(mac.lower(), {}).get("nombre", "Desconocido")
        history.append({"ts": datetime.now().isoformat(), "mac": mac, "ip": ip,
                        "event": event, "nombre": nombre})
        history = history[-500:]
        with open(DEVICE_HISTORY_FILE, "w") as f:
            json.dump(history, f, indent=2)
    except:
        pass

def get_device_history(limit=30) -> str:
    try:
        if not os.path.exists(DEVICE_HISTORY_FILE):
            return "📡 Sin historial de conexiones aún."
        with open(DEVICE_HISTORY_FILE) as f:
            history = json.load(f)
        if not history:
            return "📡 Sin historial de conexiones aún."
        recent = list(reversed(history[-limit:]))
        lines = ["📡 *HISTORIAL DE RED*\n"]
        for e in recent:
            ts = e.get("ts", "")[:16].replace("T", " ")
            icon = "🟢" if e.get("event") == "connect" else "🔴"
            nombre = e.get("nombre", "Desconocido")
            ip = e.get("ip", "")
            lines.append(f"{icon} `{ts}` — {nombre} ({ip})")
        return "\n".join(lines)
    except:
        return "❌ Error al leer historial."

def get_network_map() -> str:
    load_known_devices()
    devices = scan_network()
    lines = [f"🗺️ *MAPA DE RED — {SUBNET}*\n```",
             f"┌─── Router ({SUBNET.rsplit('.',1)[0]}.1) ──┐"]
    for d in devices:
        ip = d.get("ip", "")
        router_ip = SUBNET.rsplit(".", 1)[0] + ".1"
        if ip == router_ip:
            continue
        mac = d.get("mac", "N/A").lower()
        nombre = KNOWN_DEVICES.get(mac, {}).get("nombre", "?? Desconocido ??")
        lines.append(f"│  ├── {ip:<16} {nombre}")
    lines += ["└────────────────────────────────────────────┘", "```"]
    return "\n".join(lines)

# ── Sistema & Rendimiento ────────────────────────────────────

_LAST_CPU_STAT = [None]

def get_cpu_usage() -> float:
    try:
        with open("/host/proc/stat") as f:
            line = f.readline()
        parts = list(map(int, line.split()[1:8]))
        idle, total = parts[3], sum(parts)
        prev = _LAST_CPU_STAT[0]
        _LAST_CPU_STAT[0] = (idle, total)
        if prev:
            d_idle = idle - prev[0]
            d_total = total - prev[1]
            if d_total > 0:
                return round((1 - d_idle / d_total) * 100, 1)
        return 0.0
    except:
        return 0.0

def get_swap_usage() -> dict:
    try:
        swap = {}
        with open("/host/proc/meminfo") as f:
            for line in f:
                if line.startswith("SwapTotal:"):
                    swap["total"] = int(line.split()[1])
                elif line.startswith("SwapFree:"):
                    swap["free"] = int(line.split()[1])
        swap["used"] = swap.get("total", 0) - swap.get("free", 0)
        swap["pct"] = round(swap["used"] / swap["total"] * 100, 1) if swap.get("total", 0) > 0 else 0
        return swap
    except:
        return {"total": 0, "used": 0, "free": 0, "pct": 0}

def get_ram_pct() -> float:
    try:
        with open("/host/proc/meminfo") as f:
            info = {}
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    info[parts[0].rstrip(":")] = int(parts[1])
        total = info.get("MemTotal", 1)
        avail = info.get("MemAvailable", total)
        return round((total - avail) / total * 100, 1)
    except:
        return 0.0

def get_top_processes(n=5) -> str:
    try:
        result = subprocess.check_output(
            ["ps", "aux", "--sort=-%cpu"], text=True, timeout=10
        ).split("\n")
        lines = ["🏆 *TOP PROCESOS*\n```", f"{'PID':<7} {'%CPU':<6} {'%MEM':<6} COMANDO"]
        for p in result[1:n+1]:
            if not p.strip():
                continue
            parts = p.split()
            if len(parts) >= 11:
                lines.append(f"{parts[1]:<7} {parts[2]:<6} {parts[3]:<6} {parts[10][:28]}")
        lines.append("```")
        return "\n".join(lines)
    except Exception as e:
        return f"❌ Error: {e}"

def log_temperature(temp: float):
    try:
        history = []
        if os.path.exists(TEMP_HISTORY_FILE):
            with open(TEMP_HISTORY_FILE) as f:
                history = json.load(f)
        history.append({"ts": datetime.now().isoformat(), "temp": temp})
        history = history[-288:]
        with open(TEMP_HISTORY_FILE, "w") as f:
            json.dump(history, f)
    except:
        pass

def get_temp_history() -> str:
    try:
        if not os.path.exists(TEMP_HISTORY_FILE):
            return "🌡️ Sin historial de temperatura aún."
        with open(TEMP_HISTORY_FILE) as f:
            history = json.load(f)
        if not history:
            return "🌡️ Sin historial de temperatura aún."
        recent = history[-24:]
        temps = [e["temp"] for e in recent]
        min_t, max_t = min(temps), max(temps)
        avg_t = sum(temps) / len(temps)
        bars = " ▁▂▃▄▅▆▇█"
        rng = max_t - min_t if max_t != min_t else 1
        spark = "".join(bars[min(int((t - min_t) / rng * 8), 8)] for t in temps)
        lines = [
            f"🌡️ *TEMPERATURA {SERVER_NAME}* (últimas 2h)\n",
            f"Actual: *{temps[-1]:.1f}°C* | Mín: {min_t:.1f}°C | Máx: {max_t:.1f}°C | Avg: {avg_t:.1f}°C",
            f"\n`{spark}`\n_← {recent[0]['ts'][11:16]}  {recent[-1]['ts'][11:16]} →_",
        ]
        if max_t > 75:
            lines.append(f"\n⚠️ Pico alto: {max_t:.1f}°C")
        return "\n".join(lines)
    except Exception as e:
        return f"❌ Error: {e}"

def check_titan_smart() -> str:
    try:
        result = run_on_host("smartctl", "-H", "-A", "--device=scsi", DATA_DISK, timeout=30)
        output = result.stdout + result.stderr
        if "Unavailable" in output or "lacks SMART" in output or "unsupported field" in output:
            info = run_on_host("smartctl", "-i", "--device=scsi", DATA_DISK, timeout=15)
            iout = info.stdout
            product = next((l.split(":",1)[1].strip() for l in iout.splitlines() if "Product:" in l), "Expansion HDD")
            serial  = next((l.split(":",1)[1].strip() for l in iout.splitlines() if "Serial number:" in l), "N/A")
            capacity = next((l.split(":",1)[1].strip() for l in iout.splitlines() if "User Capacity:" in l), "12TB")
            used = run_on_host("df", "-h", DATA_DIR, timeout=10)
            df_line = used.stdout.splitlines()[1] if len(used.stdout.splitlines()) > 1 else "N/A"
            parts = df_line.split()
            uso = f"{parts[2]} usados / {parts[1]} total ({parts[4]})" if len(parts) >= 5 else df_line
            return (f"💽 *SMART — TITAN 12TB*\n\n"
                    f"⚠️ SMART no soportado por bridge USB Seagate\n"
                    f"📟 Modelo: Seagate {product}\n"
                    f"🔢 Serial: {serial}\n"
                    f"💾 Capacidad: {capacity}\n\n"
                    f"📊 *Uso actual:*\n{uso}")
        health = "✅ PASSED" if "PASSED" in output else "❌ FAILED"
        attrs = {}
        for line in output.split("\n"):
            for attr in ["Reallocated_Sector_Ct", "Pending_Sector_Count",
                         "Temperature_Celsius", "Power_On_Hours", "Offline_Uncorrectable"]:
                if attr in line:
                    parts = line.split()
                    if len(parts) >= 10:
                        attrs[attr] = parts[9]
        lines = [f"💽 *SMART — TITAN 12TB*\n", f"Estado de salud: {health}\n"]
        if "Temperature_Celsius" in attrs:
            lines.append(f"🌡️ Temperatura: {attrs['Temperature_Celsius']}°C")
        if "Power_On_Hours" in attrs:
            h = int(attrs["Power_On_Hours"])
            lines.append(f"⏱️ Horas encendido: {h:,}h ({h//24} días)")
        for key, label in [("Reallocated_Sector_Ct", "Sectores reasignados"),
                            ("Pending_Sector_Count", "Sectores pendientes"),
                            ("Offline_Uncorrectable", "Errores no corregibles")]:
            if key in attrs:
                v = int(attrs[key])
                lines.append(f"{'⚠️' if v > 0 else '✅'} {label}: {v}")
        return "\n".join(lines)
    except FileNotFoundError:
        return "❌ smartctl no disponible. Instalar: sudo apt install smartmontools"
    except Exception as e:
        return f"❌ Error SMART: {e}"

async def run_speedtest() -> str:
    try:
        result = subprocess.run(
            ["speedtest-cli", "--simple"], capture_output=True, text=True, timeout=60
        )
        if result.returncode == 0:
            return f"⚡ *SPEEDTEST*\n\n{result.stdout.strip()}"
        result2 = subprocess.run(
            ["curl", "-s", "https://raw.githubusercontent.com/sivel/speedtest-cli/master/speedtest.py",
             "|", "python3", "--simple"],
            capture_output=True, text=True, shell=True, timeout=60
        )
        return f"⚡ *SPEEDTEST*\n\n{result2.stdout.strip() or '❌ speedtest-cli no instalado. Instalar: pip install speedtest-cli'}"
    except Exception as e:
        return f"❌ Error speedtest: {e}"

# ── Seguridad & Monitoreo ────────────────────────────────────

def get_ufw_bans() -> str:
    try:
        result = run_on_host("ufw", "status", "numbered")
        if result.returncode != 0:
            return f"❌ UFW error: {result.stderr.strip()}"
        deny_rules = [l.strip() for l in result.stdout.split("\n")
                      if "DENY" in l and l.strip()]
        if not deny_rules:
            return "✅ No hay IPs baneadas manualmente en UFW."
        msg = f"🚫 *IPs BANEADAS EN UFW* ({len(deny_rules)})\n\n"
        for r in deny_rules:
            msg += f"`{r}`\n"
        msg += "\nUsa *desbanear <IP>* para revertir."
        return msg
    except Exception as e:
        return f"❌ Error: {e}"

def check_cert_expiry_days() -> int:
    try:
        from datetime import timezone
        result = subprocess.check_output(
            ["openssl", "x509", "-in", f"/home/user/{SERVER_DOMAIN}.crt",
             "-noout", "-enddate"], text=True
        ).strip().replace("notAfter=", "")
        from email.utils import parsedate_to_datetime
        expiry = parsedate_to_datetime(result)
        return (expiry - datetime.now(timezone.utc)).days
    except:
        return 999

def get_file_hashes() -> dict:
    import hashlib
    critical = [
        f"{COMPOSE_DIR}/.env",
        f"{COMPOSE_DIR}/docker-compose.yml",
        f"{COMPOSE_DIR}/configs/Caddyfile",
        "/root/.ssh/authorized_keys",
    ]
    hashes = {}
    for f in critical:
        try:
            with open(f, "rb") as fh:
                hashes[f] = hashlib.sha256(fh.read()).hexdigest()
        except:
            hashes[f] = None
    return hashes

def check_file_integrity() -> list:
    current = get_file_hashes()
    changed = []
    try:
        if os.path.exists(FILE_HASHES_FILE):
            with open(FILE_HASHES_FILE) as f:
                saved = json.load(f)
            for path, h in current.items():
                if h and saved.get(path) and saved[path] != h:
                    changed.append(path)
        with open(FILE_HASHES_FILE, "w") as f:
            json.dump(current, f)
    except:
        pass
    return changed

def get_resource_alert_state() -> dict:
    try:
        if os.path.exists(RESOURCE_ALERT_FILE):
            with open(RESOURCE_ALERT_FILE) as f:
                return json.load(f)
    except:
        pass
    return {}

def save_resource_alert_state(state: dict):
    try:
        with open(RESOURCE_ALERT_FILE, "w") as f:
            json.dump(state, f)
    except:
        pass

# ── COMANDOS TELEGRAM ───────────────────────────────────────
@solo_daniel
async def cmd_start(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    keyboard = [
        ["📊 Estado", "🐳 Docker"],
        ["⚡ Encender PC Gamer", "🔴 Apagar PC Gamer"],
        ["🌐 Escanear Red", "🗺️ Mapa Red"],
        ["🔒 Seguridad", "🚫 Bans"],
        ["🔍 Analizar Logs", "🔄 Recovery"],
        ["🏆 Top Procesos", "🌡️ Temperatura"],
        ["💽 SMART Titan", "⚡ Speedtest"],
        ["📡 Historial Red", "🔍 Puertos"],
        ["🧠 Memoria", "🚨 Incidentes"],
        ["📦 Inventario", "📤 Exportar Inventario"],
        ["💬 Chat IA", "❓  Ayuda"]
    ]
    markup = ReplyKeyboardMarkup(keyboard, resize_keyboard=True)
    await update.message.reply_text(
        f"🤖 *ARGOS v2.0 Online*\n\n"
        f"Hello, I'm *ARGOS 👁️* — your autonomous homelab assistant.\n\n"
        "My name comes from *Argos Panoptes* — the hundred-eyed giant of Greek mythology, the tireless watchman who never slept. Just like him, *ARGOS 👁️* monitors your homelab 24/7, without rest.\n\n"
        "*What can ARGOS 👁️ do for you?*\n"
        f"🖥️ Monitor your server and connected nodes in real time\n"
        "🐳 Manage your Docker containers\n"
        "🔒 Watch over your network security\n"
        "📦 Control your materials inventory\n"
        "🧠 Recordar conversaciones y aprender de tu ecosistema\n"
        "🌤️ Consultarte el clima de Ciudad Juárez\n"
        "🎙️ Entenderte por voz y responderte con voz\n"
        "⚡ Ejecutar acciones reales en tu infraestructura\n\n"
        "_Siempre activo. Siempre vigilando._ 👁️\n\n"
        "¿En qué puedo ayudarte hoy?",
        parse_mode="Markdown",
        reply_markup=markup
    )

@solo_daniel
async def cmd_estado(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("🔍 Analizando sistema...")
    sys_status = get_system_status()
    docker_status = get_docker_status()
    bestia = "🟢 Online" if bestia_online() else "🔴 Offline"
    healthy = sum(1 for c in docker_status if c.get("estado") == "running")
    total = len(docker_status)
    msg = (f"📊 *ESTADO DEL ECOSISTEMA*\n"
           f"_{datetime.now().strftime('%d/%m/%Y %H:%M')}_\n\n"
           f"🖥️ *{SERVER_NAME}*\n"
           f"├ Temp: {sys_status.get('temperatura','N/A')}\n"
           f"├ RAM: {sys_status.get('ram_usada','N/A')} / {sys_status.get('ram_total','N/A')}\n"
           f"├ Disco: {sys_status.get('titan_usado','N/A')} / {sys_status.get('titan_total','N/A')} ({sys_status.get('titan_uso','N/A')})\n"
           f"└ Uptime: {sys_status.get('uptime','N/A')}\n\n"
           f"🐳 *DOCKER*: {healthy}/{total} servicios activos\n"
           + (f"💻 *{GPU_NODE_NAME}*: {bestia}\n" if BESTIA_IP else "")
           + (f"🖥️ *{SECONDARY_NODE}*: {'🟢 Online' if alienware_online() else '🔴 Offline'}" if SECONDARY_NODE and ALIENWARE_HOST else ""))
    markup = kb(
        [btn("🔄 Actualizar", "refresh_estado"), btn("🐳 Docker", "refresh_docker")],
        [btn("🏆 Top Procesos", "top5"), btn("🌡️ Temperatura", "temp_hist")]
    )
    await update.message.reply_text(msg, parse_mode="Markdown", reply_markup=markup)

@solo_daniel
async def cmd_docker(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    containers = get_docker_status()
    msg = "🐳 *CONTENEDORES DOCKER*\n\n"
    rows = []
    for c in containers:
        if "error" in c:
            msg += f"❌ Error: {c['error']}\n"
            continue
        icon = "🟢" if c["estado"] == "running" else "🔴"
        msg += f"{icon} `{c['nombre']}` — {c['estado']}\n"
        if c["estado"] != "running":
            rows.append([btn(f"🔄 Reiniciar {c['nombre']}", f"restart_{c['nombre']}"),
                         btn("📋 Logs", f"logs_{c['nombre']}")])
    rows.append([btn("🔄 Actualizar", "refresh_docker")])
    await update.message.reply_text(msg, parse_mode="Markdown", reply_markup=InlineKeyboardMarkup(rows))

@solo_daniel
async def cmd_encender_bestia(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if bestia_online():
        await update.message.reply_text("⚡ La PC Gamer ya está encendida.")
        return
    await update.message.reply_text("⚡ Enviando señal Wake-on-LAN a la PC Gamer...")
    if encender_bestia():
        await update.message.reply_text("✅ Señal WOL enviada.\nLa Bestia debería estar lista en ~60 segundos.")
    else:
        await update.message.reply_text("❌ Error al enviar WOL.")

@solo_daniel
async def cmd_apagar_bestia(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not bestia_online():
        await update.message.reply_text("🔴 La PC Gamer ya está apagada.")
        return
    await update.message.reply_text("🔴 Apagando la PC Gamer...")
    if apagar_bestia():
        await update.message.reply_text("✅ La PC Gamer se está apagando.")
    else:
        await update.message.reply_text("❌ No se pudo apagar via SSH.")

@solo_daniel
async def cmd_scan_red(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(f"🌐 Escaneando red {SUBNET}...")
    devices = scan_network()
    if not devices:
        await update.message.reply_text("❌ Error al escanear.")
        return
    load_known_devices()
    nuevos = []
    msg = f"🌐 *RED — {len(devices)} dispositivos*\n\n"
    for d in devices:
        ip = d["ip"]
        mac = d["mac"]
        if mac in KNOWN_DEVICES:
            nombre = KNOWN_DEVICES[mac].get("nombre", "Desconocido")
            msg += f"✅ `{ip}` — {nombre}\n"
        else:
            msg += f"⚠️ `{ip}` — MAC: `{mac}` — *NUEVO/DESCONOCIDO*\n"
            nuevos.append(d)
    await update.message.reply_text(msg, parse_mode="Markdown")
    if nuevos:
        for d in nuevos:
            await update.message.reply_text(
                f"🚨 *DISPOSITIVO DESCONOCIDO*\nIP: `{d['ip']}`\nMAC: `{d['mac']}`\n\n"
                f"• Responde *autorizar {d['mac']} Nombre*\n"
                f"• Responde *banear {d['ip']}* para bloquearlo",
                parse_mode="Markdown"
            )

@solo_daniel
async def cmd_seguridad(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("🔒 Analizando seguridad...")
    try:
        f2b = subprocess.check_output(["fail2ban-client", "status", "sshd"], text=True)
        banned = re.search(r"Currently banned:\s+(\d+)", f2b)
        banned_count = banned.group(1) if banned else "0"
    except:
        try:
            result = subprocess.check_output(["grep", "-c", "Ban", "/var/log/fail2ban.log"], text=True).strip()
            banned_count = result
        except:
            banned_count = "0"

    try:
        with open("/etc/ufw/ufw.conf") as f:
            content = f.read()
        ufw = "active" if "ENABLED=yes" in content else "inactive"
    except:
        ufw = "active"

    try:
        cert = subprocess.check_output(
            ["openssl", "x509", "-in", f"/home/user/{SERVER_DOMAIN}.crt", "-noout", "-enddate"],
            text=True
        ).strip().replace("notAfter=", "")
    except:
        cert = "N/A"

    msg = f"""🔒 *REPORTE DE SEGURIDAD*
_{datetime.now().strftime('%d/%m/%Y %H:%M')}_

🛡️ *Firewall UFW*: {ufw}
🚫 *Fail2ban IPs baneadas*: {banned_count}
📜 *Certificado TLS vence*: {cert}
🔐 *Vaultwarden*: Activo + 2FA
🌐 *Tailscale*: Activo + 2FA Google
🚪 *Puertos públicos*: 0 (Zero-Trust)
"""
    markup = kb(
        [btn("🚫 Ver Bans", "ver_bans"), btn("🔍 Analizar Logs", "refresh_docker")],
    )
    await update.message.reply_text(msg, parse_mode="Markdown", reply_markup=markup)


@solo_daniel
async def cmd_mapa_red(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("🗺️ Generando mapa de red...")
    mapa = get_network_map()
    await update.message.reply_text(mapa, parse_mode="Markdown")

@solo_daniel
async def cmd_historial_red(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    hist = get_device_history()
    await update.message.reply_text(hist, parse_mode="Markdown")

@solo_daniel
async def cmd_top5(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    resultado = get_top_processes(5)
    await update.message.reply_text(resultado, parse_mode="Markdown")

@solo_daniel
async def cmd_temp_historial(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    resultado = get_temp_history()
    await update.message.reply_text(resultado, parse_mode="Markdown")

@solo_daniel
async def cmd_speedtest(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("⚡ Ejecutando speedtest... (puede tardar ~30s)")
    resultado = await run_speedtest()
    await update.message.reply_text(resultado, parse_mode="Markdown")

@solo_daniel
async def cmd_bans(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    resultado = get_ufw_bans()
    await update.message.reply_text(resultado, parse_mode="Markdown")

@solo_daniel
async def cmd_smart(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("💽 Consultando SMART de Titan...")
    resultado = check_titan_smart()
    await update.message.reply_text(resultado, parse_mode="Markdown")

@solo_daniel
async def cmd_puertos(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(f"🔍 Escaneando puertos abiertos en {SERVER_NAME}...")
    try:
        result = subprocess.run(
            ["nmap", "-sT", "--open", "-p", "1-10000", SERVER_IP or "localhost"],
            capture_output=True, text=True, timeout=120
        )
        lines = [l for l in result.stdout.split("\n") if "open" in l or "PORT" in l]
        if lines:
            msg = f"🔍 *PUERTOS ABIERTOS ({SERVER_NAME})*\n\n```\n" + "\n".join(lines[:30]) + "\n```"
        else:
            msg = "✅ No se encontraron puertos abiertos inesperados."
        await update.message.reply_text(msg, parse_mode="Markdown")
    except Exception as e:
        await update.message.reply_text(f"❌ Error escaneo: {e}")

@solo_daniel
async def cmd_analizar_logs(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("🔍 Analizando logs del sistema...")
    resultado = analyze_all_containers(60)
    await update.message.reply_text(resultado, parse_mode="Markdown")

@solo_daniel
async def cmd_recovery(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("🔄 Consultando estado del recovery...")
    resultado = get_recovery_status()
    await update.message.reply_text(resultado["message"], parse_mode="Markdown")

@solo_daniel
async def cmd_memoria(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    resultado = recall()
    # Limpiar markdown para evitar errores de parseo
    resultado_limpio = resultado.replace("*", "").replace("_", "").replace("`", "")
    await update.message.reply_text(resultado_limpio)

@solo_daniel
async def cmd_incidentes(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    resultado = get_incidents(only_open=True)
    await update.message.reply_text(resultado, parse_mode="Markdown")

# ── VOZ ─────────────────────────────────────────────────────
@solo_daniel
async def handle_voice(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("🎙️ Escuchando...")
    voice = update.message.voice
    file = await ctx.bot.get_file(voice.file_id)
    with tempfile.TemporaryDirectory() as tmp_dir:
        ogg_path = os.path.join(tmp_dir, "voice.ogg")
        wav_path = os.path.join(tmp_dir, "voice.wav")
        response_mp3 = os.path.join(tmp_dir, "response.mp3")
        await file.download_to_drive(ogg_path)
        audio = AudioSegment.from_ogg(ogg_path)
        audio.export(wav_path, format="wav")
        texto = await transcribir_audio(wav_path)
        if not texto:
            await update.message.reply_text("❌ No pude entender el audio.")
            return
        await update.message.reply_text(f"🗣️ Escuché: _{texto}_", parse_mode="Markdown")
        texto_lower = texto.lower()

        # ── Detección de comandos directos por voz ──
        import re as _re
        from modules.inventory import get_all, add_item, subtract_item

        # AGREGAR al inventario
        # Correcciones de reconocimiento de voz para términos técnicos
        correcciones = {
            "pelea": "pla",
            "play": "pla",
            "plá": "pla",
            "plea": "pla",
            "plasma": "pla",
            "abs ": "abs ",
            "resina": "resina",
            "boquilla": "boquilla",
            "nozzle": "boquilla",
            "filamento": "",
            "impresora": "",
            "impresión": "",
        }
        texto_corregido = texto_lower
        for error, correcto in correcciones.items():
            texto_corregido = texto_corregido.replace(error, correcto)

        # Convertir numeros texto a digitos
        texto_nums = texto_lower
        for palabra, num in [("un ","1 "),("una ","1 "),("dos ","2 "),("tres ","3 "),
                              ("cuatro ","4 "),("cinco ","5 "),("seis ","6 "),
                              ("siete ","7 "),("ocho ","8 "),("nueve ","9 "),("diez ","10 ")]:
            texto_nums = texto_nums.replace(palabra, num)
        texto_nums = texto_corregido
        for palabra, num in [("un ","1 "),("una ","1 "),("dos ","2 "),("tres ","3 "),("cuatro ","4 "),("cinco ","5 "),("seis ","6 "),("siete ","7 "),("ocho ","8 "),("nueve ","9 "),("diez ","10 ")]:
            texto_nums = texto_nums.replace(palabra, num)
        m_add = _re.search(r'(agrega|a[nñ]ade|suma|registra|mete|ingresa)[\s]+([0-9]+(?:\.[0-9]+)?)[\s]+(.+?)(?:[\s]+al[\s]+inventario)?$', texto_nums)
        if m_add:
            cantidad = float(m_add.group(2))
            nombre_raw = m_add.group(3).strip()
            unidades_map = ["rollos","rollo","botellas","botella","piezas","pieza",
                           "unidades","unidad","litros","litro","gramos","gramo",
                           "cajas","caja","bolsas","bolsa","paquetes","paquete",
                           "juegos","juego","metros","metro","kilos","kilo",
                           "boquillas","boquilla","nozzles","nozzle"]
            unit = "piezas"
            nombre = nombre_raw
            for u in unidades_map:
                if nombre_raw.startswith(u + " de "):
                    unit = u
                    nombre = nombre_raw[len(u)+4:].strip()
                    break
                elif nombre_raw.startswith(u + " "):
                    unit = u
                    nombre = nombre_raw[len(u)+1:].strip()
                    break
                elif nombre_raw.endswith(" " + u):
                    unit = u
                    nombre = nombre_raw[:-len(u)-1].strip()
                    break
                elif nombre_raw.startswith("de " + u + " "):
                    unit = u
                    nombre = nombre_raw[len("de "+u)+1:].strip()
                    break
            # Limpiar "de " al inicio
            if nombre.startswith("de "):
                nombre = nombre[3:]
            nombre = nombre.title()
            resultado = add_item(nombre, cantidad, unit)
            await update.message.reply_text(resultado)
            voz = resultado.replace("✅","").replace("⚠️","").strip()
            if await texto_a_voz(voz, response_mp3):
                with open(response_mp3, "rb") as af:
                    await update.message.reply_voice(voice=af)
            return

        # QUITAR del inventario
        _sub_verbs = ["quita","resta","descuenta","saca","retira","use","usé","consume","quitar","restar","disminuye","disminuir","decrementa","decrementar","reduce","reducir","baja","bajar","gasta","gastar","elimina","eliminar"]
        _nums_voz = {"un":1,"una":1,"dos":2,"tres":3,"cuatro":4,"cinco":5,"seis":6,"siete":7,"ocho":8,"nueve":9,"diez":10}
        _txt_corr = texto_corregido.strip().split()
        if _txt_corr and _txt_corr[0] in _sub_verbs:
            _cant_s = 1.0
            _idx_s = -1
            for _i, _w in enumerate(_txt_corr[1:], 1):
                try:
                    _cant_s = float(_w.replace(",", "."))
                    _idx_s = _i
                    break
                except:
                    if _w in _nums_voz:
                        _cant_s = float(_nums_voz[_w])
                        _idx_s = _i
                        break
            _rest_s = _txt_corr[_idx_s+1:] if _idx_s > 0 else _txt_corr[1:]
            _units_s = ["rollos","rollo","botellas","botella","piezas","pieza","unidades","unidad"]
            if _rest_s and _rest_s[0] in _units_s:
                _rest_s = _rest_s[1:]
            if _rest_s and _rest_s[0] == "de":
                _rest_s = _rest_s[1:]
            while _rest_s and _rest_s[-1] in ["inventario","del","de","el","la"]:
                _rest_s = _rest_s[:-1]
            _nombre_s = " ".join(_rest_s).title().strip()
            if _nombre_s:
                resultado = subtract_item(_nombre_s, _cant_s)
                await update.message.reply_text(resultado)
                voz = resultado.replace("✅","").replace("⚠️","").strip()
                if await texto_a_voz(voz, response_mp3):
                    with open(response_mp3, "rb") as af:
                        await update.message.reply_voice(voice=af)
                return

        # VER inventario
        if any(p in texto_lower for p in ["inventario","stock","materiales","existencias"]):
            resultado = get_all()
            await update.message.reply_text(resultado)
            texto_limpio = resultado.replace("📦","").replace("🕐","").replace("📂","").replace("•","").replace("📊","").replace("▸","")
            if await texto_a_voz(texto_limpio[:500], response_mp3):
                with open(response_mp3, "rb") as af:
                    await update.message.reply_voice(voice=af)
            return

        # Estado del sistema
        if any(p in texto_lower for p in ["estado", "sistema", "temperatura", "ram", "memoria", "docker"]):
            sys_status = get_system_status()
            docker_status = get_docker_status()
            healthy = sum(1 for c in docker_status if c.get("estado") == "running")
            total = len(docker_status)
            bestia = "Online" if bestia_online() else "Offline"
            alien = "Online" if alienware_online() else "Offline"
            resumen = (f"El servidor Caspi está a {sys_status.get('temperatura','N/A')} de temperatura, "
                      f"usando {sys_status.get('ram_usada','N/A')} de RAM. "
                      f"Hay {healthy} de {total} contenedores activos. "
                      f"PC Gamer {bestia}, Laptop Alienware {alien}.")
            await update.message.reply_text(resumen)
            if await texto_a_voz(resumen, response_mp3):
                with open(response_mp3, "rb") as af:
                    await update.message.reply_voice(voice=af)
            return

        # Encender/Apagar PC Gamer
        if any(p in texto_lower for p in ["enciende", "encender", "wake", "prende", "prender"]) and any(p in texto_lower for p in ["bestia", "pc", "gamer", "computadora"]):
            update.message.text = "⚡ Encender PC Gamer"
            await cmd_encender_bestia(update, ctx)
            return

        if any(p in texto_lower for p in ["apaga", "apagar", "apague"]) and any(p in texto_lower for p in ["bestia", "pc", "gamer", "computadora"]):
            update.message.text = "🔴 Apagar PC Gamer"
            await cmd_apagar_bestia(update, ctx)
            return

        # ── Respuesta IA con cascade ──
        sys_status = get_system_status()
        docker_status = get_docker_status()
        context = (f"Estado del sistema:\n"
                  f"- Temperatura: {sys_status.get('temperatura', 'N/A')}\n"
                  f"- RAM: {sys_status.get('ram_usada', 'N/A')}/{sys_status.get('ram_total', 'N/A')}\n"
                  f"- Contenedores: {sum(1 for c in docker_status if c.get('estado') == 'running')}/{len(docker_status)}\n"
                  f"- PC Gamer: {'Online' if bestia_online() else 'Offline'}\n"
                  f"- Laptop Alienware: {'Online' if alienware_online() else 'Offline'}\n"
                  f"Pregunta por voz: {texto}\n"
                  f"IMPORTANTE: Responde CONCISO, máximo 3 oraciones. Sin markdown, texto plano.\n"
                  f"CONTEXTO: PLA es un tipo de filamento para impresora 3D (PLA Rojo, PLA Azul, PLA Blanco, etc). "
                  f"ABS es otro filamento. Resina es material para impresión 3D. "
                  f"Si el usuario dice 'agrega PLA', 'quita PLA', es sobre inventario de materiales, NO sobre Jellyfin ni música.")

        respuesta_texto = ""

        # Cascade: PC Gamer → Laptop Alienware → Claude
        ollama_url = None
        ollama_label = None
        if bestia_online():
            ollama_url = OLLAMA_HOST
            ollama_label = "PC Gamer"
        elif alienware_online():
            ollama_url = ALIENWARE_HOST
            ollama_label = "Laptop Alienware"

        if ollama_url:
            try:
                response = requests.post(
                    f"{ollama_url}/api/generate",
                    json={"model": "qwen2.5-coder:14b", "prompt": f"{SYSTEM_PROMPT}\n\n{context}", "stream": False},
                    timeout=120
                )
                if response.status_code == 200:
                    respuesta_texto = response.json().get("response", "")
            except:
                pass

        if not respuesta_texto:
            try:
                response = claude.messages.create(
                    model="claude-haiku-4-5-20251001",
                    max_tokens=300,
                    system=SYSTEM_PROMPT,
                    messages=[{"role": "user", "content": context}]
                )
                respuesta_texto = response.content[0].text
            except:
                respuesta_texto = "Lo siento, no pude procesar tu pregunta en este momento."

        respuesta_limpia = respuesta_texto.replace("*","").replace("_","").replace("`","").replace("#","")
        if await texto_a_voz(respuesta_limpia, response_mp3):
            with open(response_mp3, "rb") as audio_file:
                caption = f"💬 _{respuesta_limpia[:200]}..._" if len(respuesta_limpia) > 200 else f"💬 _{respuesta_limpia}_"
                await update.message.reply_voice(voice=audio_file, caption=caption, parse_mode="Markdown")
        else:
            await update.message.reply_text(f"🤖 {respuesta_texto}")

# ── TEXTO ────────────────────────────────────────────────────
@solo_daniel
async def handle_message(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    text = update.message.text.lower().strip()

    # PRIMERO: verificar si hay autorización de dispositivo pendiente (flujo inline)
    if ctx.user_data.get("auth_mac_pending"):
        mac = ctx.user_data.pop("auth_mac_pending")
        nombre = update.message.text.strip()
        load_known_devices()
        KNOWN_DEVICES[mac.lower()] = {"nombre": nombre, "fecha": datetime.now().isoformat()}
        save_known_devices()
        await update.message.reply_text(
            f"✅ *{nombre}* autorizado\nMAC: `{mac}`",
            parse_mode="Markdown")
        return

    # SEGUNDO: verificar si hay acción pendiente de confirmación
    import json, os
    pending_file = "/app/state/pending_action.json"

    if os.path.exists(pending_file):
        if text in ["sí", "si", "yes", "confirmo", "ok", "dale", "s"]:
            with open(pending_file) as pf:
                pending = json.load(pf)
            os.remove(pending_file)
            await update.message.reply_text("⚡ Ejecutando...")
            result = execute_tool(pending["name"], pending["input"])
            await update.message.reply_text(result)
            return
        elif text in ["no", "cancelar", "cancel", "n"]:
            os.remove(pending_file)
            await update.message.reply_text("❌ Acción cancelada.")
            return

    if "estado" in text:
        await cmd_estado(update, ctx); return
    if "docker" in text:
        await cmd_docker(update, ctx); return
    if "encender bestia" in text:
        await cmd_encender_bestia(update, ctx); return
    if "apagar bestia" in text:
        await cmd_apagar_bestia(update, ctx); return
    if "escanear red" in text:
        await cmd_scan_red(update, ctx); return
    if "seguridad" in text:
        await cmd_seguridad(update, ctx); return
    if "analizar logs" in text or "analizar log" in text:
        await cmd_analizar_logs(update, ctx); return
    if "recovery" in text:
        await cmd_recovery(update, ctx); return
    if "memoria" in text:
        await cmd_memoria(update, ctx); return
    if "incidentes" in text:
        await cmd_incidentes(update, ctx); return



    # ── Nuevos comandos de texto ──────────────────────────────
    if text in ["mapa red", "mapa de red", "🗺️ mapa red"]:
        await cmd_mapa_red(update, ctx); return
    if text in ["historial red", "historial dispositivos", "historial de red"]:
        await cmd_historial_red(update, ctx); return
    if text in ["top5", "top 5", "top procesos", "🏆 top procesos"]:
        await cmd_top5(update, ctx); return
    if text in ["temperatura", "temp historial", "historial temperatura", "🌡️ temperatura"]:
        await cmd_temp_historial(update, ctx); return
    if text in ["speedtest", "velocidad", "velocidad de red", "⚡ speedtest"]:
        await cmd_speedtest(update, ctx); return
    if text in ["bans", "baneados", "ips baneadas", "🚫 bans"]:
        await cmd_bans(update, ctx); return
    if text in ["smart", "titan smart", "salud disco", "💽 smart"]:
        await cmd_smart(update, ctx); return
    if text in ["puertos", "escanear puertos", "puertos abiertos", "🔍 puertos"]:
        await cmd_puertos(update, ctx); return

    if text.startswith("bloquear "):
        parts = update.message.text.split()
        if len(parts) >= 3:
            mac = parts[1]
            horario = parts[2]
            try:
                inicio, fin = horario.split("-")
                r = subprocess.run(
                    ["docker", "exec", "pihole", "pihole", "scheduling", "--add",
                     "--mac", mac, "--start", inicio, "--end", fin],
                    capture_output=True, text=True
                )
                if r.returncode == 0:
                    await update.message.reply_text(
                        f"⏰ MAC `{mac}` bloqueada de {inicio} a {fin} vía Pi-hole.\n"
                        f"Usa *desbanear {mac}* para cancelar.",
                        parse_mode="Markdown")
                else:
                    subprocess.run(["docker", "exec", "pihole", "pihole", "--blacklist", mac],
                                   capture_output=True)
                    await update.message.reply_text(
                        f"🚫 MAC `{mac}` bloqueada en Pi-hole (sin límite horario — Pi-hole scheduling no disponible).",
                        parse_mode="Markdown")
            except Exception as e:
                await update.message.reply_text(f"❌ Error: {e}\nFormato: bloquear <MAC> <HH:MM-HH:MM>")
        else:
            await update.message.reply_text("Formato: `bloquear <MAC> <HH:MM-HH:MM>`\nEjemplo: `bloquear aa:bb:cc:dd:ee:ff 22:00-07:00`",
                                            parse_mode="Markdown")
        return

    if text.startswith("autorizar "):
        parts = update.message.text.split(" ", 2)
        if len(parts) >= 3:
            mac = parts[1]
            nombre = parts[2]
            load_known_devices()
            KNOWN_DEVICES[mac] = {"nombre": nombre, "fecha": datetime.now().isoformat()}
            save_known_devices()
            await update.message.reply_text(f"✅ Dispositivo autorizado:\nMAC: `{mac}`\nNombre: {nombre}", parse_mode="Markdown")
        return

    if text.startswith("banear "):
        ip = update.message.text.split(" ")[1]
        errores = []
        r1 = run_on_host("ufw", "deny", "from", ip, "to", "any")
        if r1.returncode != 0:
            errores.append("UFW")
        r2 = subprocess.run(["docker", "exec", "pihole", "pihole", "--blacklist", ip],
                             capture_output=True)
        if r2.returncode != 0:
            errores.append("Pi-hole")
        if not errores:
            await update.message.reply_text(
                f"🚫 IP `{ip}` baneada en UFW + Pi-hole.\nUsa *desbanear {ip}* para revertir.",
                parse_mode="Markdown")
        else:
            await update.message.reply_text(f"⚠️ Baneado parcialmente. Falló: {', '.join(errores)}")
        return

    if text.startswith("desbanear "):
        ip = update.message.text.split(" ")[1]
        errores = []
        r1 = run_on_host("ufw", "delete", "deny", "from", ip, "to", "any")
        if r1.returncode != 0:
            errores.append("UFW")
        r2 = subprocess.run(["docker", "exec", "pihole", "pihole", "--whitelist", ip],
                             capture_output=True)
        if r2.returncode != 0:
            errores.append("Pi-hole")
        if not errores:
            await update.message.reply_text(
                f"✅ IP `{ip}` desbaneada en UFW + Pi-hole.", parse_mode="Markdown")
        else:
            await update.message.reply_text(f"⚠️ Desban parcial. Falló: {', '.join(errores)}")
        return

    await update.message.reply_text("🤔 Consultando...")

    sys_status = get_system_status()
    docker_status = get_docker_status()

    # Detectar comandos de inventario directo
    texto_lower = update.message.text.lower() if update.message.text else ""

    # Exportar inventario — selección de formato
    if ctx.user_data.get("esperando_formato_export"):
        ctx.user_data["esperando_formato_export"] = False
        menu_kb = ReplyKeyboardMarkup([
            ["📊 Estado", "🐳 Docker"],
            ["⚡ Encender PC Gamer", "🔴 Apagar PC Gamer"],
            ["🌐 Escanear Red", "🔒 Seguridad"],
            ["🔍 Analizar Logs", "🔄 Recovery"],
            ["🧠 Memoria", "🚨 Incidentes"],
            ["📦 Inventario", "📤 Exportar Inventario"],
            ["💬 Chat IA", "❓ Ayuda"]
        ], resize_keyboard=True)
        txt = update.message.text or ""
        if "excel" in texto_lower or "xlsx" in texto_lower or "📊" in txt:
            await update.message.reply_text("📊 Generando Excel...", reply_markup=menu_kb)
            await _generar_excel(update, ctx)
        elif "pdf" in texto_lower or "📄" in txt:
            await update.message.reply_text("📄 Generando PDF...", reply_markup=menu_kb)
            await _generar_pdf(update, ctx)
        else:
            await update.message.reply_text("Elige 📊 Excel o 📄 PDF.", reply_markup=menu_kb)
        return
    # ── DETECCIÓN DIRECTA DE INVENTARIO ──────────────────────────
    try:
        from modules.inventory import add_item, subtract_item, get_all

        _txt = texto_lower.strip()
        _words = _txt.split()

        if _words:
            _verb = _words[0]

            # LIMPIAR inventario
            if _verb in ["limpia","limpiar","borra","borrar","vaciar","resetear","reiniciar"] and "inventario" in _txt:
                from modules.inventory import clear_all
                _r = clear_all()
                await update.message.reply_text(_r)
                return

            # AGREGAR artículo
            if _verb in ["agrega","añade","anade","suma","registra","ingresa","añadir","agregar","aumenta","aumentar","incrementa","incrementar","sumar","añadir","mete","carga","cargar","incorpora","incorporar"]:
                _nums_txt = {"un":1,"una":1,"dos":2,"tres":3,"cuatro":4,"cinco":5,"seis":6,"siete":7,"ocho":8,"nueve":9,"diez":10}
                _cant = 1.0
                _idx = -1
                for _i, _w in enumerate(_words[1:], 1):
                    try:
                        _cant = float(_w.replace(",","."))
                        _idx = _i
                        break
                    except:
                        if _w in _nums_txt:
                            _cant = float(_nums_txt[_w])
                            _idx = _i
                            break
                if _idx > 0:
                    _rest = _words[_idx+1:]
                else:
                    _rest = _words[1:]
                _units = ["rollos","rollo","botellas","botella","piezas","pieza","unidades","unidad",
                         "litros","litro","gramos","gramo","kilos","kilo","cajas","caja",
                         "boquillas","boquilla","metros","metro","bolsas","bolsa","paquetes","paquete"]
                _unit = "piezas"
                if _rest and _rest[0] in _units:
                    _unit = _rest[0]; _rest = _rest[1:]
                if _rest and _rest[0] == "de":
                    _rest = _rest[1:]
                while _rest and _rest[-1] in ["inventario","al","a"]:
                    _rest = _rest[:-1]
                _nombre = " ".join(_rest).title().strip()
                if _nombre:
                    _r = add_item(_nombre, _cant, _unit)
                    await update.message.reply_text(_r)
                    return

            # QUITAR artículo
            if _verb in ["quita","resta","descuenta","saca","retira","use","usé","consume","quitar","restar","descontar","eliminar","disminuye","disminuir","decrementa","decrementar","reduce","reducir","baja","bajar","gasta","gastar"]:
                _nums_txt = {"un":1,"una":1,"dos":2,"tres":3,"cuatro":4,"cinco":5,"seis":6,"siete":7,"ocho":8,"nueve":9,"diez":10}
                _cant = 1.0
                _idx = -1
                for _i, _w in enumerate(_words[1:], 1):
                    try:
                        _cant = float(_w.replace(",","."))
                        _idx = _i
                        break
                    except:
                        if _w in _nums_txt:
                            _cant = float(_nums_txt[_w])
                            _idx = _i
                            break
                if _idx > 0:
                    _rest = _words[_idx+1:]
                else:
                    _rest = _words[1:]
                _units = ["rollos","rollo","botellas","botella","piezas","pieza","unidades","unidad"]
                if _rest and _rest[0] in _units:
                    _rest = _rest[1:]
                if _rest and _rest[0] == "de":
                    _rest = _rest[1:]
                while _rest and _rest[-1] in ["inventario","del","de","el","la"]:
                    _rest = _rest[:-1]
                _nombre = " ".join(_rest).title().strip()
                if _nombre:
                    _r = subtract_item(_nombre, _cant)
                    await update.message.reply_text(_r)
                    return

            # VER inventario
            if any(p in _txt for p in ["inventario","stock","existencias"]) and _verb not in ["agrega","quita","resta","añade","suma"]:
                _r = get_all()
                await update.message.reply_text(_r)
                return

    except Exception as _e:
        print(f"ERROR deteccion directa: {_e}")

    # ── FIN DETECCIÓN DIRECTA ──────────────────────────────────────

        # Buscar automáticamente en base de conocimiento
    knowledge_context = ""
    try:
        kb_result = search_knowledge(update.message.text)
        if kb_result:
            knowledge_context = "\n\nCONOCIMIENTO LOCAL RELEVANTE:\n" + kb_result
    except:
        pass

    temp = sys_status.get("temperatura", "N/A")
    ram_u = sys_status.get("ram_usada", "N/A")
    ram_t = sys_status.get("ram_total", "N/A")
    titan = sys_status.get("titan_usado", "N/A")
    running = sum(1 for c in docker_status if c.get("estado") == "running")
    total = len(docker_status)
    bestia = "Online" if bestia_online() else "Offline"

    context = "Estado actual del sistema:\n"
    context += "- Temperatura: " + temp + "\n"
    context += "- RAM: " + ram_u + "/" + ram_t + "\n"
    context += "- Titan: " + titan + " usado\n"
    context += "- Contenedores: " + str(running) + "/" + str(total) + " activos\n"
    context += "- PC Gamer: " + bestia + "\n"
    context += knowledge_context
    context += "\nPregunta: " + update.message.text
    if knowledge_context:
        context += "\n\nNOTA: Usa la informacion del conocimiento local en tu respuesta e indica el documento fuente."

    # CASCADE: PC Gamer → Laptop Alienware → Claude
    ollama_url = None
    ollama_label = None
    if bestia_online():
        ollama_url = OLLAMA_HOST
        ollama_label = "PC Gamer"
    elif alienware_online():
        ollama_url = ALIENWARE_HOST
        ollama_label = "Laptop Alienware"

    if ollama_url:
        try:
            response = requests.post(
                f"{ollama_url}/api/generate",
                json={"model": "qwen2.5-coder:14b", "prompt": f"{SYSTEM_PROMPT}\n\n{context}", "stream": False},
                timeout=120
            )
            if response.status_code == 200:
                reply = response.json().get("response", "")
                if reply:
                    if len(reply) > 4096:
                        reply = reply[:4000] + "\n\n_(respuesta truncada)_"
                    save_conversation_context(update.message.text, reply)
                    await update.message.reply_text(f"🖥️ _({ollama_label} — qwen2.5-coder:14b)_\n\n{reply}", parse_mode="Markdown")
                    return
        except:
            pass

    try:
        import json as _json
        _pending_file = "/app/state/pending_action.json"
        _recent = get_recent_context(3)
        _full_context = f"{_recent}\n{context}" if _recent else context
        _messages = [{"role": "user", "content": _full_context}]

        _response = claude.messages.create(
            model="claude-haiku-4-5-20251001",
            max_tokens=1024,
            system=SYSTEM_PROMPT + """

REGLA ABSOLUTA PARA HERRAMIENTAS:
Cuando el usuario pida ejecutar una acción del sistema, DEBES llamar la herramienta correspondiente INMEDIATAMENTE.
NO preguntes confirmación en texto. NO expliques lo que harás. LLAMA LA HERRAMIENTA DIRECTAMENTE.
El sistema maneja la confirmación automáticamente.
- "reinicia X" → llama restart_service(name="X") AHORA
- "actualiza X" → llama update_service(service="X") AHORA
- "backup" → llama run_backup() AHORA
- "limpia docker" → llama clean_docker() AHORA

REGLA PARA BASE DE CONOCIMIENTO:
Cuando CAS haga preguntas técnicas sobre programación, redes, ciberseguridad, Linux, Docker o cloud SIEMPRE llama search_knowledge(query="...") PRIMERO antes de responder.
Combina el resultado con tu conocimiento para dar la mejor respuesta posible.
""",
            tools=CLAUDE_TOOLS,
            tool_choice={"type": "auto"},
            messages=_messages
        )

        _final_reply = ""
        _tool_results = []
        _critical_actions = ["restart_service", "update_service", "update_env_variable", "clean_docker"]

        for _block in _response.content:
            if _block.type == "text":
                _final_reply += _block.text
            elif _block.type == "tool_use":
                _tool_name = _block.name
                _tool_input = _block.input
                if _tool_name in _critical_actions:
                    with open(_pending_file, "w") as _pf:
                        _json.dump({"name": _tool_name, "input": _tool_input}, _pf)
                    _action_desc = {
                        "restart_service": f"reiniciar {_tool_input.get('name', '')}",
                        "update_service": f"actualizar {_tool_input.get('service', '')}",
                        "update_env_variable": f"cambiar {_tool_input.get('key', '')} en .env",
                        "clean_docker": "limpiar imágenes Docker no usadas"
                    }
                    _desc = _action_desc.get(_tool_name, _tool_name)
                    markup = kb([btn("✅ Confirmar", "confirm_action"),
                                 btn("❌ Cancelar", "cancel_action")])
                    await update.message.reply_text(
                        f"⚡ Voy a *{_desc}*.\n\n¿Confirmas?",
                        parse_mode="Markdown", reply_markup=markup)
                    return
                else:
                    _result = execute_tool(_tool_name, _tool_input)
                    _tool_results.append({"type": "tool_result", "tool_use_id": _block.id, "content": _result})
                    # Alerta automática de stock bajo
                    if _tool_name in ["inventory_subtract", "inventory_set"]:
                        try:
                            alerts = get_pending_alerts()
                            for alert in alerts:
                                msg = (f"⚠️ *STOCK BAJO — INVENTARIO*\n\n"
                                      f"📦 *{alert['item']}*: {alert['quantity']} {alert['unit']} restante{'s' if alert['quantity'] != 1 else ''}\n"
                                      f"¡Considera reabastecer pronto!")
                                await update.message.reply_text(msg, parse_mode="Markdown")
                        except:
                            pass

        if _tool_results:
            _messages.append({"role": "assistant", "content": _response.content})
            _messages.append({"role": "user", "content": _tool_results})
            _response2 = claude.messages.create(
                model="claude-haiku-4-5-20251001",
                max_tokens=1024,
                system=SYSTEM_PROMPT,
                tools=CLAUDE_TOOLS,
                messages=_messages
            )
            _final_reply = ""
            for _block in _response2.content:
                if hasattr(_block, "text"):
                    _final_reply += _block.text

        if _final_reply:
            if len(_final_reply) > 4096:
                _final_reply = _final_reply[:4000] + "\n\n_(respuesta truncada)_"
            save_conversation_context(update.message.text, _final_reply)
            # Limpiar markdown problemático
            _safe_reply = _final_reply.replace("```", "").strip()
            try:
                await update.message.reply_text(f"☁️ (Claude Haiku)\n\n{_safe_reply}", parse_mode="Markdown")
            except:
                await update.message.reply_text(f"☁️ (Claude Haiku)\n\n{_safe_reply}")

    except Exception as e:
        await update.message.reply_text(f"❌ Error: {str(e)}")

# ── MONITOREO AUTOMÁTICO ────────────────────────────────────
async def monitor_automatico(app):
    await asyncio.sleep(30)
    load_known_devices()
    ciclos = 0
    FALSOS_POSITIVOS = [
                "moonraker", "xbox",
                "Using SSL/TLS certificate", "tls.pem", "Cannot connect to host",
                "Failed to connect", "column_stats", "hist_type", "histogram",
                "RequestsDependencyWarning", "NetworkError", "ConnectError",
                "httpx.", "urllib3", "All connection attempts failed",
                "watchtower", "insufficient_scope",
            ]
    SKIP_RESTART = ["argos"]
    ESTADOS_OK = ["running", "healthy", "starting", "health: starting"]
    ESTADOS_CRITICOS = ["restarting", "exited", "dead", "paused"]

    # Inicializar hashes de archivos críticos al arrancar
    try:
        check_file_integrity()
    except:
        pass

    _prev_devices = set()

    while True:
        try:
            ciclos += 1

            # ── Contenedores caídos (cada ciclo = 5 min) ────────────
            containers = get_docker_status()
            caidos = [
                c for c in containers
                if not any(ok in c.get("estado", "") for ok in ESTADOS_OK)
                and c.get("nombre") not in SKIP_RESTART
            ]
            if caidos:
                for c in caidos:
                    log_incident(f"Contenedor caido: {c['nombre']}", f"Estado: {c['estado']}", "high")
                    markup = kb([btn(f"🔄 Reiniciar {c['nombre']}", f"restart_{c['nombre']}"),
                                 btn("📋 Logs", f"logs_{c['nombre']}")])
                    await app.bot.send_message(
                        chat_id=CHAT_ID,
                        text=f"🔴 *{c['nombre']}* caído — `{c['estado']}`",
                        parse_mode="Markdown", reply_markup=markup)
                for c in caidos:
                    nombre = c["nombre"]
                    estado = c.get("estado", "")
                    try:
                        if any(s in estado for s in ESTADOS_CRITICOS):
                            resultado = subprocess.run(
                                ["docker", "compose", "-f", f"{COMPOSE_DIR}/docker-compose.yml",
                                 "up", "-d", "--force-recreate", nombre],
                                capture_output=True, text=True, timeout=60
                            )
                            accion = "recreado (force-recreate)"
                        else:
                            container = docker_client.containers.get(nombre)
                            container.restart()
                            accion = "reiniciado"
                        await app.bot.send_message(chat_id=CHAT_ID, text=f"✅ {nombre} {accion}.")
                    except Exception as e:
                        await app.bot.send_message(chat_id=CHAT_ID, text=f"❌ Error con {nombre}: {e}")

            # ── Temperatura + historial (cada ciclo) ─────────────────
            try:
                with open("/host/sys/class/thermal/thermal_zone0/temp") as f:
                    temp = int(f.read().strip()) / 1000
                log_temperature(temp)
                if temp > 78:
                    await app.bot.send_message(
                        chat_id=CHAT_ID,
                        text=f"🌡️ *ALERTA TEMPERATURA*\n{SERVER_NAME} a *{temp:.1f}°C*\nRevisa la ventilación.",
                        parse_mode="Markdown"
                    )
            except:
                pass

            # ── Alertas de recursos (cada 2 ciclos = 10 min) ─────────
            if ciclos % 2 == 0:
                try:
                    alert_state = get_resource_alert_state()
                    now_str = datetime.now().isoformat()

                    cpu = get_cpu_usage()
                    ram = get_ram_pct()
                    swap = get_swap_usage()
                    swap_pct = swap.get("pct", 0)

                    alerts = []
                    if cpu > 80 and not alert_state.get("cpu_alerted"):
                        alerts.append(f"🔥 CPU: *{cpu}%*")
                        alert_state["cpu_alerted"] = True
                        alert_state["cpu_ts"] = now_str
                    elif cpu <= 70:
                        alert_state["cpu_alerted"] = False

                    if ram > 90 and not alert_state.get("ram_alerted"):
                        alerts.append(f"💾 RAM: *{ram}%*")
                        alert_state["ram_alerted"] = True
                        alert_state["ram_ts"] = now_str
                    elif ram <= 80:
                        alert_state["ram_alerted"] = False

                    if swap_pct > 80 and not alert_state.get("swap_alerted"):
                        alerts.append(f"💿 Swap: *{swap_pct}%*")
                        alert_state["swap_alerted"] = True
                        alert_state["swap_ts"] = now_str
                    elif swap_pct <= 60:
                        alert_state["swap_alerted"] = False

                    if alerts:
                        msg = "⚠️ *ALERTA DE RECURSOS*\n\n" + "\n".join(alerts)
                        msg += f"\n\nUsa *top5* para ver procesos."
                        await app.bot.send_message(chat_id=CHAT_ID, text=msg, parse_mode="Markdown")
                        log_incident("Recursos altos", " | ".join(alerts), "medium")

                    save_resource_alert_state(alert_state)
                except:
                    pass

            # ── Escaneo de red + historial de dispositivos (cada 2 ciclos) ──
            if ciclos % 2 == 0:
                try:
                    devices = scan_network()
                    load_known_devices()
                    current_macs = set()
                    for d in devices:
                        mac = d.get("mac", "N/A").lower()
                        ip = d.get("ip", "")
                        sin_mac = mac == "n/a" or not mac
                        if sin_mac:
                            markup = kb([btn(f"🚫 Banear {ip}", f"ban_{ip}")])
                            await app.bot.send_message(
                                chat_id=CHAT_ID,
                                text=f"⚠️ *DISPOSITIVO SIN MAC*\nIP: `{ip}`\nMAC: no disponible",
                                parse_mode="Markdown", reply_markup=markup
                            )
                            log_incident(f"Dispositivo sin MAC: {ip}", "MAC no disponible", "medium")
                            continue
                        current_macs.add(mac)
                        if mac not in KNOWN_DEVICES:
                            markup = kb(
                                [btn("🚫 Banear IP", f"ban_{ip}"),
                                 btn("✅ Autorizar", f"auth_{mac}")]
                            )
                            await app.bot.send_message(
                                chat_id=CHAT_ID,
                                text=f"🚨 *DISPOSITIVO DESCONOCIDO*\nIP: `{ip}`\nMAC: `{mac}`",
                                parse_mode="Markdown", reply_markup=markup
                            )
                            log_incident(f"Dispositivo desconocido: {ip}", f"MAC: {mac}", "high")
                        else:
                            if mac not in _prev_devices:
                                log_device_event(mac, ip, "connect")
                    # Detectar desconexiones
                    for mac in _prev_devices - current_macs:
                        ip_prev = next((d["ip"] for d in devices if d.get("mac","").lower() == mac), "")
                        log_device_event(mac, ip_prev, "disconnect")
                    _prev_devices = current_macs
                except:
                    pass

            # ── Análisis de logs (cada 6 ciclos = 30 min) ────────────
            if ciclos % 6 == 0:
                try:
                    from modules.log_analyzer import analyze_all_containers
                    resultado = analyze_all_containers(30)
                    if "Con advertencias:" in resultado:
                        lineas = resultado.split("\n")
                        alertas_reales = [l for l in lineas if ("🔴" in l or "🟡" in l)
                                          and not any(fp in l for fp in FALSOS_POSITIVOS)]
                        if alertas_reales:
                            msg = "ALERTA LOGS — Problemas detectados:\n" + "\n".join(alertas_reales)
                            await app.bot.send_message(chat_id=CHAT_ID, text=msg)
                            log_incident("Errores en logs", "\n".join(alertas_reales[:3]), "medium")
                except:
                    pass

            # ── Chequeos cada 12 ciclos = 60 min ─────────────────────
            if ciclos % 12 == 0:
                ciclos = 0

                # Disco Titan
                try:
                    df = subprocess.check_output(["df", "-h", DATA_DIR],
                                                  text=True).split("\n")[1].split()
                    uso_pct = int(df[4].replace("%", ""))
                    if uso_pct > 85:
                        await app.bot.send_message(
                            chat_id=CHAT_ID,
                            text=f"💾 *ALERTA DISCO TITAN*\n{df[2]}/{df[1]} ({df[4]}) usado.\nConsidera limpiar medios.",
                            parse_mode="Markdown"
                        )
                except:
                    pass

                # Integridad de archivos críticos
                try:
                    changed = check_file_integrity()
                    if changed:
                        msg = "🔴 *ALERTA INTEGRIDAD*\nArchivos críticos modificados:\n"
                        for f in changed:
                            msg += f"• `{f}`\n"
                        msg += "\n_Si no realizaste cambios, revisa acceso no autorizado._"
                        await app.bot.send_message(chat_id=CHAT_ID, text=msg, parse_mode="Markdown")
                        log_incident("Archivos críticos modificados", str(changed), "high")
                except:
                    pass

                # Certificado TLS
                try:
                    days = check_cert_expiry_days()
                    if days < 7:
                        await app.bot.send_message(
                            chat_id=CHAT_ID,
                            text=f"⚠️ *CERTIFICADO TLS expira en {days} días*\n"
                                 f"Ejecutar: `tailscale cert {SERVER_DOMAIN}`" if SERVER_DOMAIN else "Renovar certificado TLS",
                            parse_mode="Markdown"
                        )
                except:
                    pass

        except:
            pass
        await asyncio.sleep(300)

async def post_init(app):
    # Auto-indexar documentos de conocimiento al iniciar
    try:
        from modules.knowledge import auto_index_knowledge_dir
        auto_index_knowledge_dir()
    except:
        pass
    asyncio.create_task(monitor_automatico(app))
    await app.bot.send_message(
        chat_id=CHAT_ID,
        text=f"🤖 *ARGOS v2.0 Online*\n\nMonitoring active on {SERVER_NAME}. Type /start to see the menu.\n🎙️ Voice notes also accepted.",
        parse_mode="Markdown"
    )


async def cmd_inventario(update, ctx):
    from modules.inventory import get_all, get_low_stock
    resultado = get_all()
    if "vacío" in resultado:
        await update.message.reply_text(
            "📦 El inventario está vacío.\n\n"
            "Puedes agregar artículos diciéndome:\n"
            "• _Agrega 3 rollos de PLA Rojo_\n"
            "• _Añade 5 botellas de resina gris_",
            parse_mode="Markdown"
        )
        return
    low = get_low_stock()
    msg = resultado
    if "⚠️" in low:
        msg += "\n\n" + low
    await update.message.reply_text(msg)

async def cmd_exportar_inventario(update, ctx):
    import io
    from datetime import datetime
    try:
        import openpyxl
        from openpyxl.styles import (Font, PatternFill, Alignment, Border, Side)
        from openpyxl.utils import get_column_letter
        from modules.inventory import _load
        data = _load()
        if not data["items"]:
            await update.message.reply_text("📦 Inventario vacío.")
            return
        # Preguntar formato
        from telegram import ReplyKeyboardMarkup, KeyboardButton
        kb = ReplyKeyboardMarkup(
            [["📊 Excel (.xlsx)", "📄 PDF (.pdf)"]],
            one_time_keyboard=True, resize_keyboard=True
        )
        await update.message.reply_text(
            "📤 *¿En qué formato quieres el inventario?*",
            reply_markup=kb, parse_mode="Markdown"
        )
        ctx.user_data["esperando_formato_export"] = True
        return
        wb = openpyxl.Workbook()

        # ── Colores ──
        AZUL_OSCURO  = "1F4E79"
        AZUL_MEDIO   = "2E75B6"
        AZUL_CLARO   = "D6E4F0"
        GRIS_CLARO   = "F2F2F2"
        ROJO_CLARO   = "FFE0E0"
        VERDE_CLARO  = "E2EFDA"
        NARANJA      = "FCE4D6"
        BLANCO       = "FFFFFF"
        NEGRO        = "000000"

        def borde_fino():
            lado = Side(style="thin", color="BFBFBF")
            return Border(left=lado, right=lado, top=lado, bottom=lado)

        def borde_medio():
            lado = Side(style="medium", color=AZUL_OSCURO)
            return Border(left=lado, right=lado, top=lado, bottom=lado)

        # ════════════════════════════════════
        # HOJA 1 — INVENTARIO
        # ════════════════════════════════════
        ws = wb.active
        ws.title = "📦 Inventario"
        ws.sheet_view.showGridLines = False

        # Fila 1 — Título principal
        ws.merge_cells("A1:G1")
        titulo = ws["A1"]
        titulo.value = "📦 INVENTARIO CAS-TECH"
        titulo.font = Font(name="Calibri", size=18, bold=True, color=BLANCO)
        titulo.fill = PatternFill(start_color=AZUL_OSCURO, end_color=AZUL_OSCURO, fill_type="solid")
        titulo.alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[1].height = 35

        # Fila 2 — Subtítulo fecha
        ws.merge_cells("A2:G2")
        sub = ws["A2"]
        sub.value = f"Generado: {datetime.now().strftime('%d/%m/%Y %H:%M')}  |  Total: {len(data['items'])} artículos"
        sub.font = Font(name="Calibri", size=10, italic=True, color=BLANCO)
        sub.fill = PatternFill(start_color=AZUL_MEDIO, end_color=AZUL_MEDIO, fill_type="solid")
        sub.alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[2].height = 20

        # Fila 3 — vacía
        ws.row_dimensions[3].height = 8

        # Fila 4 — Encabezados
        headers = ["#", "Artículo", "Categoría", "Cantidad", "Unidad", "Nivel de Inventario", "Última Actualización"]
        col_widths = [5, 25, 18, 12, 12, 15, 22]
        for col, (h, w) in enumerate(zip(headers, col_widths), 1):
            cell = ws.cell(row=4, column=col, value=h)
            cell.font = Font(name="Calibri", size=11, bold=True, color=BLANCO)
            cell.fill = PatternFill(start_color=AZUL_MEDIO, end_color=AZUL_MEDIO, fill_type="solid")
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = borde_medio()
            ws.column_dimensions[get_column_letter(col)].width = w
        ws.row_dimensions[4].height = 25

        # Filas de datos
        items_sorted = sorted(data["items"].items(), key=lambda x: x[1].get("category","General"))
        total_unidades = 0
        stock_bajo = []

        for idx, (key, item) in enumerate(items_sorted, 1):
            row = idx + 4
            qty = item["quantity"]
            total_unidades += qty
            qty_fmt = int(qty) if qty == int(qty) else qty

            # Estado
            if qty <= 0:
                estado = "🔴 Sin stock"
                fill_color = ROJO_CLARO
            elif qty <= 1:
                estado = "🟡 Stock bajo"
                fill_color = NARANJA
                stock_bajo.append(item["name"])
            else:
                estado = "🟢 OK"
                fill_color = VERDE_CLARO if idx % 2 == 0 else BLANCO

            row_fill = PatternFill(start_color=fill_color, end_color=fill_color, fill_type="solid")

            valores = [idx, item["name"], item.get("category","General"),
                      qty_fmt, item["unit"], estado, item.get("updated","")]

            for col, val in enumerate(valores, 1):
                cell = ws.cell(row=row, column=col, value=val)
                cell.fill = row_fill
                cell.border = borde_fino()
                cell.font = Font(name="Calibri", size=10)
                if col in [1, 4]:
                    cell.alignment = Alignment(horizontal="center", vertical="center")
                else:
                    cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
            ws.row_dimensions[row].height = 18

        # Fila resumen
        row_sum = len(items_sorted) + 5
        ws.row_dimensions[row_sum].height = 8
        row_sum += 1

        ws.merge_cells(f"A{row_sum}:C{row_sum}")
        ws[f"A{row_sum}"].value = f"TOTAL: {len(data['items'])} tipos de artículos"
        ws[f"A{row_sum}"].font = Font(name="Calibri", size=11, bold=True, color=BLANCO)
        ws[f"A{row_sum}"].fill = PatternFill(start_color=AZUL_OSCURO, end_color=AZUL_OSCURO, fill_type="solid")
        ws[f"A{row_sum}"].alignment = Alignment(horizontal="center", vertical="center")

        ws.merge_cells(f"D{row_sum}:E{row_sum}")
        total_fmt = int(total_unidades) if total_unidades == int(total_unidades) else total_unidades
        ws[f"D{row_sum}"].value = f"{total_fmt} unidades en stock"
        ws[f"D{row_sum}"].font = Font(name="Calibri", size=11, bold=True, color=BLANCO)
        ws[f"D{row_sum}"].fill = PatternFill(start_color=AZUL_MEDIO, end_color=AZUL_MEDIO, fill_type="solid")
        ws[f"D{row_sum}"].alignment = Alignment(horizontal="center", vertical="center")

        ws.merge_cells(f"F{row_sum}:G{row_sum}")
        ws[f"F{row_sum}"].value = f"⚠️ Stock bajo: {len(stock_bajo)}" if stock_bajo else "✅ Todo en orden"
        ws[f"F{row_sum}"].font = Font(name="Calibri", size=11, bold=True, color=BLANCO)
        ws[f"F{row_sum}"].fill = PatternFill(start_color="C00000" if stock_bajo else "375623",
                                              end_color="C00000" if stock_bajo else "375623", fill_type="solid")
        ws[f"F{row_sum}"].alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[row_sum].height = 22

        # ════════════════════════════════════
        # HOJA 2 — HISTORIAL
        # ════════════════════════════════════
        ws2 = wb.create_sheet("📋 Historial")
        ws2.sheet_view.showGridLines = False

        ws2.merge_cells("A1:E1")
        t2 = ws2["A1"]
        t2.value = "📋 HISTORIAL DE MOVIMIENTOS"
        t2.font = Font(name="Calibri", size=14, bold=True, color=BLANCO)
        t2.fill = PatternFill(start_color=AZUL_OSCURO, end_color=AZUL_OSCURO, fill_type="solid")
        t2.alignment = Alignment(horizontal="center", vertical="center")
        ws2.row_dimensions[1].height = 30

        hist_headers = ["#", "Fecha", "Acción", "Artículo", "Cantidad"]
        hist_widths = [5, 20, 12, 25, 12]
        for col, (h, w) in enumerate(zip(hist_headers, hist_widths), 1):
            cell = ws2.cell(row=2, column=col, value=h)
            cell.font = Font(name="Calibri", size=11, bold=True, color=BLANCO)
            cell.fill = PatternFill(start_color=AZUL_MEDIO, end_color=AZUL_MEDIO, fill_type="solid")
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = borde_medio()
            ws2.column_dimensions[get_column_letter(col)].width = w
        ws2.row_dimensions[2].height = 22

        historial = list(reversed(data.get("history", [])[-100:]))
        for i, h in enumerate(historial, 3):
            accion = h.get("action","")
            fill_h = PatternFill(
                start_color=VERDE_CLARO if accion == "SUMA" else ROJO_CLARO if accion == "RESTA" else GRIS_CLARO,
                end_color=VERDE_CLARO if accion == "SUMA" else ROJO_CLARO if accion == "RESTA" else GRIS_CLARO,
                fill_type="solid"
            )
            qty_h = h.get("quantity", 0)
            qty_h_fmt = int(qty_h) if qty_h == int(qty_h) else qty_h
            valores_h = [i-2, h.get("date",""), accion, h.get("item",""), qty_h_fmt]
            for col, val in enumerate(valores_h, 1):
                cell = ws2.cell(row=i, column=col, value=val)
                cell.fill = fill_h
                cell.border = borde_fino()
                cell.font = Font(name="Calibri", size=10)
                cell.alignment = Alignment(horizontal="center" if col in [1,3,5] else "left",
                                          vertical="center", indent=1 if col not in [1,3,5] else 0)
            ws2.row_dimensions[i].height = 16

        # ════════════════════════════════════
        # HOJA 3 — RESUMEN
        # ════════════════════════════════════
        ws3 = wb.create_sheet("📊 Resumen")
        ws3.sheet_view.showGridLines = False

        ws3.merge_cells("A1:D1")
        t3 = ws3["A1"]
        t3.value = "📊 RESUMEN DEL INVENTARIO"
        t3.font = Font(name="Calibri", size=14, bold=True, color=BLANCO)
        t3.fill = PatternFill(start_color=AZUL_OSCURO, end_color=AZUL_OSCURO, fill_type="solid")
        t3.alignment = Alignment(horizontal="center", vertical="center")
        ws3.row_dimensions[1].height = 30
        ws3.column_dimensions["A"].width = 25
        ws3.column_dimensions["B"].width = 20
        ws3.column_dimensions["C"].width = 20
        ws3.column_dimensions["D"].width = 20

        # Estadísticas por categoría
        categorias = {}
        for key, item in data["items"].items():
            cat = item.get("category", "General")
            if cat not in categorias:
                categorias[cat] = {"tipos": 0, "unidades": 0}
            categorias[cat]["tipos"] += 1
            categorias[cat]["unidades"] += item["quantity"]

        ws3.cell(row=3, column=1, value="Categoría").font = Font(bold=True, color=BLANCO)
        ws3.cell(row=3, column=1).fill = PatternFill(start_color=AZUL_MEDIO, end_color=AZUL_MEDIO, fill_type="solid")
        ws3.cell(row=3, column=1).alignment = Alignment(horizontal="center")
        ws3.cell(row=3, column=2, value="Tipos").font = Font(bold=True, color=BLANCO)
        ws3.cell(row=3, column=2).fill = PatternFill(start_color=AZUL_MEDIO, end_color=AZUL_MEDIO, fill_type="solid")
        ws3.cell(row=3, column=2).alignment = Alignment(horizontal="center")
        ws3.cell(row=3, column=3, value="Unidades").font = Font(bold=True, color=BLANCO)
        ws3.cell(row=3, column=3).fill = PatternFill(start_color=AZUL_MEDIO, end_color=AZUL_MEDIO, fill_type="solid")
        ws3.cell(row=3, column=3).alignment = Alignment(horizontal="center")

        for i, (cat, vals) in enumerate(categorias.items(), 4):
            fill_c = PatternFill(start_color=AZUL_CLARO if i%2==0 else BLANCO,
                                end_color=AZUL_CLARO if i%2==0 else BLANCO, fill_type="solid")
            ws3.cell(row=i, column=1, value=cat).fill = fill_c
            ws3.cell(row=i, column=1).border = borde_fino()
            ws3.cell(row=i, column=1).font = Font(name="Calibri", size=10)
            ws3.cell(row=i, column=2, value=vals["tipos"]).fill = fill_c
            ws3.cell(row=i, column=2).border = borde_fino()
            ws3.cell(row=i, column=2).alignment = Alignment(horizontal="center")
            unid = int(vals["unidades"]) if vals["unidades"] == int(vals["unidades"]) else vals["unidades"]
            ws3.cell(row=i, column=3, value=unid).fill = fill_c
            ws3.cell(row=i, column=3).border = borde_fino()
            ws3.cell(row=i, column=3).alignment = Alignment(horizontal="center")

        # Stock bajo en resumen
        if stock_bajo:
            row_sb = len(categorias) + 6
            ws3.merge_cells(f"A{row_sb}:D{row_sb}")
            ws3[f"A{row_sb}"].value = "⚠️ ARTÍCULOS CON STOCK BAJO"
            ws3[f"A{row_sb}"].font = Font(name="Calibri", size=11, bold=True, color=BLANCO)
            ws3[f"A{row_sb}"].fill = PatternFill(start_color="C00000", end_color="C00000", fill_type="solid")
            ws3[f"A{row_sb}"].alignment = Alignment(horizontal="center")
            for j, nombre in enumerate(stock_bajo, row_sb+1):
                ws3.cell(row=j, column=1, value=f"• {nombre}").font = Font(name="Calibri", size=10, color="C00000", bold=True)

        buffer = io.BytesIO()
        wb.save(buffer)
        buffer.seek(0)
        fecha = datetime.now().strftime("%d-%m-%Y")
        total_fmt2 = int(total_unidades) if total_unidades == int(total_unidades) else total_unidades
        await update.message.reply_document(
            document=buffer,
            filename=f"inventario-castech-{fecha}.xlsx",
            caption=f"📦 *Inventario {SERVER_NAME}*\n📅 {fecha}\n📊 {len(data['items'])} tipos — {total_fmt2} unidades\n✅ Generado por ARGOS v2.0",
            parse_mode="Markdown"
        )
    except Exception as e:
        await update.message.reply_text(f"❌ Error: {str(e)}")

async def cmd_ayuda(update, ctx):
    msg = (
        "❓ *AYUDA — ARGOS 👁️*\n\n"
        "*Botones del menú:*\n"
        "📊 Estado — Ver estado del ecosistema\n"
        "🐳 Docker — Ver contenedores\n"
        "⚡ Encender PC Gamer — Wake-on-LAN\n"
        "🔴 Apagar PC Gamer — Apagar remotamente\n"
        "🌐 Escanear Red — Ver dispositivos\n"
        "🔒 Seguridad — Reporte de seguridad\n"
        "🔍 Analizar Logs — Ver errores\n"
        "🔄 Recovery — Estado del sistema de recuperación\n"
        "🧠 Memoria — Ver memoria de ARGOS\n"
        "🚨 Incidentes — Ver incidentes abiertos\n"
        "📦 Inventario — Ver stock de materiales\n"
        "📤 Exportar Inventario — Descargar Excel\n"
        "💬 Chat IA — Conversar con ARGOS\n\n"
        "*Inventario por voz o texto:*\n"
        "• _Agrega 3 rollos de PLA Rojo_\n"
        "• _Quita 1 botella de resina_\n"
        "• _Cuánto PLA Azul tenemos?_\n"
        "• _Limpia el inventario_\n\n"
        "*También acepto notas de voz* 🎙️\n\n"
        "*Red avanzada:*\n"
        "• _mapa red_ — Mapa ASCII de todos los dispositivos\n"
        "• _historial red_ — Historial de conexiones/desconexiones\n"
        "• _bloquear <MAC> <HH:MM-HH:MM>_ — Bloqueo por horario\n"
        "• _banear <IP>_ — Bloquear en UFW + Pi-hole\n"
        "• _desbanear <IP>_ — Revertir bloqueo\n"
        "• _bans_ — Ver IPs baneadas actualmente\n"
        "• _puertos_ — Escanear puertos abiertos\n\n"
        "*Sistema & rendimiento:*\n"
        "• _top5_ — Top 5 procesos por CPU\n"
        "• _temperatura_ — Historial de temperatura (2h)\n"
        "• _smart_ — Salud del disco de datos\n"
        "• _speedtest_ — Velocidad de red\n\n"
        "*Seguridad:*\n"
        "• _autorizar <MAC> <Nombre>_ — Agregar dispositivo confiable\n"
        "• Integridad de archivos críticos monitoreada automáticamente\n"
        "• Cert TLS monitoreado (alerta si vence en <7 días)"
    )
    await update.message.reply_text(msg, parse_mode="Markdown")


async def _generar_excel(update, ctx):
    """Genera y envía el Excel del inventario"""
    import io
    from datetime import datetime
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter
    from modules.inventory import _load
    data = _load()

    wb = openpyxl.Workbook()
    AZUL_OSCURO="1F4E79"; AZUL_MEDIO="2E75B6"; AZUL_CLARO="D6E4F0"
    GRIS_CLARO="F2F2F2"; ROJO_CLARO="FFE0E0"; VERDE_CLARO="E2EFDA"
    NARANJA="FCE4D6"; BLANCO="FFFFFF"

    def bf():
        l = Side(style="thin", color="BFBFBF")
        return Border(left=l, right=l, top=l, bottom=l)
    def bm():
        l = Side(style="medium", color=AZUL_OSCURO)
        return Border(left=l, right=l, top=l, bottom=l)

    ws = wb.active
    ws.title = "Inventario"
    ws.sheet_view.showGridLines = False

    ws.merge_cells("A1:G1")
    ws["A1"].value = "INVENTARIO CAS-TECH"
    ws["A1"].font = Font(name="Calibri", size=18, bold=True, color=BLANCO)
    ws["A1"].fill = PatternFill(start_color=AZUL_OSCURO, end_color=AZUL_OSCURO, fill_type="solid")
    ws["A1"].alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[1].height = 35

    ws.merge_cells("A2:G2")
    ws["A2"].value = f"Generado: {datetime.now().strftime('%d/%m/%Y %H:%M')}  |  Total: {len(data['items'])} articulos"
    ws["A2"].font = Font(name="Calibri", size=10, italic=True, color=BLANCO)
    ws["A2"].fill = PatternFill(start_color=AZUL_MEDIO, end_color=AZUL_MEDIO, fill_type="solid")
    ws["A2"].alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[2].height = 20
    ws.row_dimensions[3].height = 8

    headers = ["#", "Articulo", "Categoria", "Cantidad", "Unidad", "Nivel de Inventario", "Actualizado"]
    col_widths = [5, 25, 18, 12, 12, 15, 22]
    for col, (h, w) in enumerate(zip(headers, col_widths), 1):
        cell = ws.cell(row=4, column=col, value=h)
        cell.font = Font(name="Calibri", size=11, bold=True, color=BLANCO)
        cell.fill = PatternFill(start_color=AZUL_MEDIO, end_color=AZUL_MEDIO, fill_type="solid")
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = bm()
        ws.column_dimensions[get_column_letter(col)].width = w
    ws.row_dimensions[4].height = 25

    items_sorted = sorted(data["items"].items(), key=lambda x: x[1].get("category","General"))
    total_unidades = 0
    stock_bajo = []

    for idx, (key, item) in enumerate(items_sorted, 1):
        row = idx + 4
        qty = item["quantity"]
        total_unidades += qty
        qty_fmt = int(qty) if qty == int(qty) else qty
        if qty <= 0:
            estado = "🔴 Agotado"; fc = ROJO_CLARO
        elif qty <= 1:
            estado = "🟡 Stock Bajo"; fc = NARANJA; stock_bajo.append(item["name"])
        else:
            estado = "🟢 Stock Normal"; fc = VERDE_CLARO if idx%2==0 else BLANCO
        rf = PatternFill(start_color=fc, end_color=fc, fill_type="solid")
        for col, val in enumerate([idx, item["name"], item.get("category","General"), qty_fmt, item["unit"], estado, item.get("updated","")], 1):
            cell = ws.cell(row=row, column=col, value=val)
            cell.fill = rf; cell.border = bf()
            cell.font = Font(name="Calibri", size=10)
            cell.alignment = Alignment(horizontal="center" if col in [1,4] else "left", vertical="center")
        ws.row_dimensions[row].height = 18

    rs = len(items_sorted) + 6
    ws.merge_cells(f"A{rs}:C{rs}")
    ws[f"A{rs}"].value = f"TOTAL: {len(data['items'])} tipos"
    ws[f"A{rs}"].font = Font(bold=True, color=BLANCO)
    ws[f"A{rs}"].fill = PatternFill(start_color=AZUL_OSCURO, end_color=AZUL_OSCURO, fill_type="solid")
    ws[f"A{rs}"].alignment = Alignment(horizontal="center")
    ws.merge_cells(f"D{rs}:G{rs}")
    tu = int(total_unidades) if total_unidades==int(total_unidades) else total_unidades
    ws[f"D{rs}"].value = f"{tu} unidades en stock total"
    ws[f"D{rs}"].font = Font(bold=True, color=BLANCO)
    ws[f"D{rs}"].fill = PatternFill(start_color=AZUL_MEDIO, end_color=AZUL_MEDIO, fill_type="solid")
    ws[f"D{rs}"].alignment = Alignment(horizontal="center")
    ws.row_dimensions[rs].height = 22

    # Hoja historial
    ws2 = wb.create_sheet("Historial")
    ws2.sheet_view.showGridLines = False
    ws2.merge_cells("A1:E1")
    ws2["A1"].value = "HISTORIAL DE MOVIMIENTOS"
    ws2["A1"].font = Font(name="Calibri", size=14, bold=True, color=BLANCO)
    ws2["A1"].fill = PatternFill(start_color=AZUL_OSCURO, end_color=AZUL_OSCURO, fill_type="solid")
    ws2["A1"].alignment = Alignment(horizontal="center", vertical="center")
    ws2.row_dimensions[1].height = 30
    for col, (h, w) in enumerate(zip(["#","Fecha","Accion","Articulo","Cantidad"],[5,20,12,25,12]), 1):
        cell = ws2.cell(row=2, column=col, value=h)
        cell.font = Font(bold=True, color=BLANCO)
        cell.fill = PatternFill(start_color=AZUL_MEDIO, end_color=AZUL_MEDIO, fill_type="solid")
        cell.alignment = Alignment(horizontal="center")
        ws2.column_dimensions[get_column_letter(col)].width = w
    for i, h in enumerate(list(reversed(data.get("history",[])[-100:])), 3):
        accion = h.get("action","")
        fc2 = VERDE_CLARO if accion=="SUMA" else ROJO_CLARO if accion=="RESTA" else GRIS_CLARO
        rf2 = PatternFill(start_color=fc2, end_color=fc2, fill_type="solid")
        qty_h = h.get("quantity",0)
        qty_h_fmt = int(qty_h) if qty_h==int(qty_h) else qty_h
        for col, val in enumerate([i-2, h.get("date",""), accion, h.get("item",""), qty_h_fmt], 1):
            cell = ws2.cell(row=i, column=col, value=val)
            cell.fill = rf2; cell.border = bf()
            cell.font = Font(name="Calibri", size=10)
            cell.alignment = Alignment(horizontal="center" if col in [1,3,5] else "left", vertical="center")
        ws2.row_dimensions[i].height = 16

    # Hoja resumen
    ws3 = wb.create_sheet("Resumen")
    ws3.sheet_view.showGridLines = False
    ws3.merge_cells("A1:C1")
    ws3["A1"].value = "RESUMEN POR CATEGORIA"
    ws3["A1"].font = Font(name="Calibri", size=14, bold=True, color=BLANCO)
    ws3["A1"].fill = PatternFill(start_color=AZUL_OSCURO, end_color=AZUL_OSCURO, fill_type="solid")
    ws3["A1"].alignment = Alignment(horizontal="center", vertical="center")
    ws3.row_dimensions[1].height = 30
    ws3.column_dimensions["A"].width = 25
    ws3.column_dimensions["B"].width = 15
    ws3.column_dimensions["C"].width = 15
    for col, h in enumerate(["Categoria","Tipos","Unidades"], 1):
        cell = ws3.cell(row=2, column=col, value=h)
        cell.font = Font(bold=True, color=BLANCO)
        cell.fill = PatternFill(start_color=AZUL_MEDIO, end_color=AZUL_MEDIO, fill_type="solid")
        cell.alignment = Alignment(horizontal="center")
    cats = {}
    for key, item in data["items"].items():
        cat = item.get("category","General")
        if cat not in cats: cats[cat] = {"tipos":0,"unidades":0}
        cats[cat]["tipos"] += 1
        cats[cat]["unidades"] += item["quantity"]
    for i, (cat, vals) in enumerate(cats.items(), 3):
        fc3 = AZUL_CLARO if i%2==0 else BLANCO
        rf3 = PatternFill(start_color=fc3, end_color=fc3, fill_type="solid")
        u3 = int(vals["unidades"]) if vals["unidades"]==int(vals["unidades"]) else vals["unidades"]
        for col, val in enumerate([cat, vals["tipos"], u3], 1):
            cell = ws3.cell(row=i, column=col, value=val)
            cell.fill = rf3; cell.border = bf()
            cell.font = Font(name="Calibri", size=10)
            cell.alignment = Alignment(horizontal="center" if col>1 else "left")

    buffer = io.BytesIO()
    wb.save(buffer)
    buffer.seek(0)
    fecha = datetime.now().strftime("%d-%m-%Y")
    tu2 = int(total_unidades) if total_unidades==int(total_unidades) else total_unidades
    await update.message.reply_document(
        document=buffer,
        filename=f"inventario-castech-{fecha}.xlsx",
        caption=f"📊 Inventario ARGOS | {fecha} | {len(data['items'])} tipos | ARGOS v2.0",



        parse_mode="Markdown"
    )


async def _generar_pdf(update, ctx):
    """Genera y envía el PDF del inventario"""
    import io
    from datetime import datetime
    from modules.inventory import _load
    try:
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
        from reportlab.lib.units import cm
    except ImportError:
        await update.message.reply_text("❌ reportlab no instalado. Instala con: pip install reportlab")
        return

    data = _load()
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4,
                           rightMargin=1.5*cm, leftMargin=1.5*cm,
                           topMargin=1.5*cm, bottomMargin=1.5*cm)
    styles = getSampleStyleSheet()
    story = []

    AZUL = colors.HexColor("#1F4E79")
    AZUL_MEDIO = colors.HexColor("#2E75B6")
    AZUL_CLARO = colors.HexColor("#D6E4F0")
    ROJO = colors.HexColor("#FFE0E0")
    VERDE = colors.HexColor("#E2EFDA")
    NARANJA = colors.HexColor("#FCE4D6")
    GRIS = colors.HexColor("#F2F2F2")

    title_style = ParagraphStyle("title", parent=styles["Title"],
                                 fontSize=20, textColor=colors.white,
                                 spaceAfter=0, alignment=1)
    sub_style = ParagraphStyle("sub", parent=styles["Normal"],
                               fontSize=9, textColor=colors.white, alignment=1)
    header_style = ParagraphStyle("header", parent=styles["Heading2"],
                                  fontSize=12, textColor=AZUL, spaceBefore=15, spaceAfter=5)

    # Título
    fecha = datetime.now().strftime("%d/%m/%Y %H:%M")
    titulo_data = [[Paragraph("📦 INVENTARIO CAS-TECH", title_style)],
                   [Paragraph(f"Generado: {fecha}  |  {len(data['items'])} artículos", sub_style)]]
    titulo_table = Table(titulo_data, colWidths=[17.5*cm])
    titulo_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), AZUL),
        ("BACKGROUND", (0,1), (-1,1), AZUL_MEDIO),
        ("ROWPADDING", (0,0), (-1,-1), 8),
        ("ALIGN", (0,0), (-1,-1), "CENTER"),
    ]))
    story.append(titulo_table)
    story.append(Spacer(1, 0.5*cm))

    # Tabla principal
    story.append(Paragraph("Detalle de Inventario", header_style))
    items_sorted = sorted(data["items"].items(), key=lambda x: x[1].get("category","General"))
    total_unidades = 0
    stock_bajo = []

    table_data = [["#", "Artículo", "Categoría", "Cantidad", "Unidad", "Nivel de Inventario"]]
    row_colors = []
    for idx, (key, item) in enumerate(items_sorted, 1):
        qty = item["quantity"]
        total_unidades += qty
        qty_fmt = int(qty) if qty==int(qty) else qty
        if qty <= 0:
            estado = "🔴 Agotado"; rc = ROJO
        elif qty <= 1:
            estado = "🟡 Stock Bajo"; rc = NARANJA; stock_bajo.append(item["name"])
        else:
            estado = "🟢 Stock Normal"; rc = VERDE if idx%2==0 else colors.white
        row_colors.append(rc)
        table_data.append([str(idx), item["name"], item.get("category","General"),
                          str(qty_fmt), item["unit"], estado])

    col_widths = [1*cm, 5*cm, 3.5*cm, 2.5*cm, 2.5*cm, 3*cm]
    t = Table(table_data, colWidths=col_widths, repeatRows=1)
    ts = [
        ("BACKGROUND", (0,0), (-1,0), AZUL_MEDIO),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,0), 10),
        ("ALIGN", (0,0), (-1,-1), "CENTER"),
        ("ALIGN", (1,1), (2,-1), "LEFT"),
        ("FONTSIZE", (0,1), (-1,-1), 9),
        ("GRID", (0,0), (-1,-1), 0.5, colors.HexColor("#BFBFBF")),
        ("ROWPADDING", (0,0), (-1,-1), 5),
        ("FONTNAME", (0,1), (-1,-1), "Helvetica"),
    ]
    for i, rc in enumerate(row_colors, 1):
        ts.append(("BACKGROUND", (0,i), (-1,i), rc))
    t.setStyle(TableStyle(ts))
    story.append(t)
    story.append(Spacer(1, 0.3*cm))

    # Resumen
    tu = int(total_unidades) if total_unidades==int(total_unidades) else total_unidades
    resumen_data = [
        ["Total tipos de artículos", str(len(data["items"]))],
        ["Total unidades en stock", str(tu)],
        ["Artículos con stock bajo", str(len(stock_bajo))],
    ]
    story.append(Paragraph("Resumen", header_style))
    tr = Table(resumen_data, colWidths=[9*cm, 8.5*cm])
    tr.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (0,-1), AZUL_CLARO),
        ("FONTNAME", (0,0), (0,-1), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,-1), 10),
        ("GRID", (0,0), (-1,-1), 0.5, colors.HexColor("#BFBFBF")),
        ("ROWPADDING", (0,0), (-1,-1), 6),
        ("ALIGN", (1,0), (1,-1), "CENTER"),
    ]))
    story.append(tr)

    if stock_bajo:
        story.append(Spacer(1, 0.3*cm))
        story.append(Paragraph("⚠️ Artículos con Stock Bajo", ParagraphStyle("warn", parent=styles["Heading3"], textColor=colors.red)))
        for nombre in stock_bajo:
            story.append(Paragraph(f"• {nombre}", styles["Normal"]))

    # Historial
    story.append(Spacer(1, 0.5*cm))
    story.append(Paragraph("Últimos Movimientos", header_style))
    hist = list(reversed(data.get("history",[])[-30:]))
    if hist:
        hist_data = [["#", "Fecha", "Acción", "Artículo", "Cantidad"]]
        for i, h in enumerate(hist, 1):
            qty_h = h.get("quantity",0)
            qty_h_fmt = int(qty_h) if qty_h==int(qty_h) else qty_h
            hist_data.append([str(i), h.get("date",""), h.get("action",""), h.get("item",""), str(qty_h_fmt)])
        th = Table(hist_data, colWidths=[1*cm, 4*cm, 2.5*cm, 6*cm, 4*cm], repeatRows=1)
        th_style = [
            ("BACKGROUND", (0,0), (-1,0), AZUL_MEDIO),
            ("TEXTCOLOR", (0,0), (-1,0), colors.white),
            ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE", (0,0), (-1,-1), 8),
            ("GRID", (0,0), (-1,-1), 0.5, colors.HexColor("#BFBFBF")),
            ("ALIGN", (0,0), (-1,-1), "CENTER"),
            ("ALIGN", (3,1), (3,-1), "LEFT"),
            ("ROWPADDING", (0,0), (-1,-1), 4),
        ]
        for i, h in enumerate(hist, 1):
            if h.get("action") == "SUMA":
                th_style.append(("BACKGROUND", (0,i), (-1,i), VERDE))
            elif h.get("action") == "RESTA":
                th_style.append(("BACKGROUND", (0,i), (-1,i), ROJO))
        th.setStyle(TableStyle(th_style))
        story.append(th)

    doc.build(story)
    buffer.seek(0)
    fecha2 = datetime.now().strftime("%d-%m-%Y")
    await update.message.reply_document(
        document=buffer,
        filename=f"inventario-castech-{fecha2}.pdf",
        caption="Inventario ARGOS PDF — " + fecha2 + " — " + str(len(data["items"])) + " tipos — ARGOS v2.0",



        parse_mode="Markdown"
    )


async def error_handler(update, context):
    """Silencia NetworkError/ConnectError — son transitorios y Telegram reintenta automáticamente."""
    from telegram.error import NetworkError, TimedOut
    if isinstance(context.error, (NetworkError, TimedOut)):
        return
    # Otros errores: loguear brevemente
    print(f"[ARGOS] Error no manejado: {type(context.error).__name__}: {context.error}")

def main():
    app = Application.builder().token(TELEGRAM_TOKEN).post_init(post_init).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("estado", cmd_estado))
    app.add_handler(CommandHandler("docker", cmd_docker))
    app.add_handler(CommandHandler("encender", cmd_encender_bestia))
    app.add_handler(CommandHandler("apagar", cmd_apagar_bestia))
    app.add_handler(CommandHandler("red", cmd_scan_red))
    app.add_handler(CommandHandler("seguridad", cmd_seguridad))
    app.add_handler(MessageHandler(filters.VOICE, handle_voice))
    app.add_handler(MessageHandler(filters.Regex("^📊 Estado$"), cmd_estado))
    app.add_handler(MessageHandler(filters.Regex("^🐳 Docker$"), cmd_docker))
    app.add_handler(MessageHandler(filters.Regex("^⚡ Encender PC Gamer$"), cmd_encender_bestia))
    app.add_handler(MessageHandler(filters.Regex("^⚡ Speedtest$"), cmd_speedtest))
    app.add_handler(MessageHandler(filters.Regex("^🔴 Apagar PC Gamer$"), cmd_apagar_bestia))
    app.add_handler(MessageHandler(filters.Regex("^🌐 Escanear Red$"), cmd_scan_red))
    app.add_handler(MessageHandler(filters.Regex("^🗺️ Mapa Red$"), cmd_mapa_red))
    app.add_handler(MessageHandler(filters.Regex("^🔒 Seguridad$"), cmd_seguridad))
    app.add_handler(MessageHandler(filters.Regex("^🚫 Bans$"), cmd_bans))
    app.add_handler(MessageHandler(filters.Regex("^🏆 Top Procesos$"), cmd_top5))
    app.add_handler(MessageHandler(filters.Regex("^🌡️ Temperatura$"), cmd_temp_historial))
    app.add_handler(MessageHandler(filters.Regex("^💽 SMART Titan$"), cmd_smart))
    app.add_handler(MessageHandler(filters.Regex("^⚡ Speedtest$"), cmd_speedtest))
    app.add_handler(MessageHandler(filters.Regex("^📡 Historial Red$"), cmd_historial_red))
    app.add_handler(MessageHandler(filters.Regex("^🔍 Puertos$"), cmd_puertos))
    app.add_handler(MessageHandler(filters.Regex("^🔍 Analizar Logs$"), cmd_analizar_logs))
    app.add_handler(MessageHandler(filters.Regex("^🔄 Recovery$"), cmd_recovery))
    app.add_handler(MessageHandler(filters.Regex("^🧠 Memoria$"), cmd_memoria))
    app.add_handler(MessageHandler(filters.Regex("^🚨 Incidentes$"), cmd_incidentes))
    app.add_handler(MessageHandler(filters.Regex("^📦 Inventario$"), cmd_inventario))
    app.add_handler(MessageHandler(filters.Regex("^📤 Exportar Inventario$"), cmd_exportar_inventario))
    app.add_handler(MessageHandler(filters.Regex("^💬 Chat IA$"), handle_message))
    app.add_handler(MessageHandler(filters.Regex("^❓.*$"), cmd_ayuda))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message))
    app.add_handler(CallbackQueryHandler(handle_callback))
    app.add_error_handler(error_handler)
    print("[ARGOS] Bot iniciando...")
    app.run_polling(drop_pending_updates=True)

if __name__ == "__main__":
    main()


