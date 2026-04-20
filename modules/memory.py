"""
ARGOS v2.0 — Módulo de Memoria Persistente
Recuerda conversaciones, incidentes y preferencias de CAS
"""
import json
import os
from datetime import datetime

STATE_DIR = "/app/state"
MEMORY_FILE = f"{STATE_DIR}/memory.json"
INCIDENTS_FILE = f"{STATE_DIR}/incidents.json"

def _load(file: str) -> dict:
    try:
        if os.path.exists(file):
            with open(file) as f:
                return json.load(f)
    except:
        pass
    return {}

def _save(file: str, data: dict):
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(file, "w") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except:
        pass

def remember(key: str, value: str, category: str = "general"):
    """Guardar algo en memoria"""
    memory = _load(MEMORY_FILE)
    if category not in memory:
        memory[category] = {}
    memory[category][key] = {
        "value": value,
        "timestamp": datetime.now().isoformat()
    }
    _save(MEMORY_FILE, memory)

def recall(key: str = None, category: str = None) -> str:
    """Recuperar algo de memoria"""
    memory = _load(MEMORY_FILE)
    if not memory:
        return "Sin memorias guardadas."

    if key and category:
        val = memory.get(category, {}).get(key)
        return val["value"] if val else f"No recuerdo '{key}' en '{category}'"

    if category:
        cat_data = memory.get(category, {})
        if not cat_data:
            return f"Sin memorias en categoría '{category}'"
        result = f"📝 *Memorias — {category}:*\n"
        for k, v in cat_data.items():
            result += f"• {k}: {v['value']}\n"
        return result

    # Mostrar todo
    result = "MEMORIA COMPLETA DE ARGOS\n\n"
    for cat, items in memory.items():
        result += f"{cat.upper()}:\n"
        if isinstance(items, dict):
            for k, v in items.items():
                if isinstance(v, dict):
                    fecha = v.get("timestamp", "")[:10]
                    valor = v.get("value", str(v))
                else:
                    fecha = ""
                    valor = str(v)
                result += f"  • {k}: {valor} {fecha}\n"
        elif isinstance(items, list):
            for item in items[-3:]:
                if isinstance(item, dict):
                    fecha = item.get("timestamp", "")[:16].replace("T", " ")
                    result += f"  • [{fecha}] {str(item)[:80]}\n"
        result += "\n"
    return result

def forget(key: str, category: str = "general"):
    """Eliminar algo de memoria"""
    memory = _load(MEMORY_FILE)
    if category in memory and key in memory[category]:
        del memory[category][key]
        _save(MEMORY_FILE, memory)
        return f"✅ Olvidé '{key}' de '{category}'"
    return f"No encontré '{key}' en '{category}'"

def log_incident(title: str, description: str, severity: str = "medium", resolved: bool = False):
    """Registrar incidente"""
    incidents = _load(INCIDENTS_FILE)
    if "incidents" not in incidents:
        incidents["incidents"] = []

    incident = {
        "id": len(incidents["incidents"]) + 1,
        "title": title,
        "description": description,
        "severity": severity,
        "resolved": resolved,
        "timestamp": datetime.now().isoformat()
    }
    incidents["incidents"].append(incident)
    incidents["incidents"] = incidents["incidents"][-50:]
    _save(INCIDENTS_FILE, incidents)
    return incident["id"]

def resolve_incident(incident_id: int):
    """Marcar incidente como resuelto"""
    incidents = _load(INCIDENTS_FILE)
    for inc in incidents.get("incidents", []):
        if inc["id"] == incident_id:
            inc["resolved"] = True
            inc["resolved_at"] = datetime.now().isoformat()
            _save(INCIDENTS_FILE, incidents)
            return f"✅ Incidente #{incident_id} marcado como resuelto."
    return f"❌ Incidente #{incident_id} no encontrado."

def get_incidents(only_open: bool = True) -> str:
    """Ver historial de incidentes"""
    incidents = _load(INCIDENTS_FILE)
    all_inc = incidents.get("incidents", [])

    if only_open:
        all_inc = [i for i in all_inc if not i.get("resolved")]

    if not all_inc:
        return "✅ Sin incidentes abiertos." if only_open else "Sin incidentes registrados."

    result = f"🚨 *INCIDENTES {'ABIERTOS' if only_open else 'HISTORIAL'}:*\n\n"
    for inc in reversed(all_inc[-10:]):
        icon = "🔴" if inc["severity"] == "high" else "🟡" if inc["severity"] == "medium" else "🟢"
        estado = "✅ Resuelto" if inc.get("resolved") else "⏳ Abierto"
        fecha = inc["timestamp"][:16].replace("T", " ")
        result += f"{icon} *#{inc['id']} {inc['title']}*\n"
        result += f"   {inc['description']}\n"
        result += f"   {estado} — {fecha}\n\n"
    return result

def save_conversation_context(user_msg: str, argos_response: str):
    """Guardar contexto de conversación reciente"""
    memory = _load(MEMORY_FILE)
    if "conversaciones" not in memory:
        memory["conversaciones"] = []

    memory["conversaciones"].append({
        "timestamp": datetime.now().isoformat(),
        "cas": user_msg[:200],
        "argos": argos_response[:200]
    })
    memory["conversaciones"] = memory["conversaciones"][-20:]
    _save(MEMORY_FILE, memory)

def get_recent_context(n: int = 5) -> str:
    """Obtener contexto de conversaciones recientes"""
    memory = _load(MEMORY_FILE)
    convs = memory.get("conversaciones", [])[-n:]
    if not convs:
        return ""
    context = "Conversaciones recientes:\n"
    for c in convs:
        fecha = c["timestamp"][:16].replace("T", " ")
        context += f"[{fecha}] CAS: {c['cas']} → ARGOS: {c['argos']}\n"
    return context
