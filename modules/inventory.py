"""
ARGOS v2.0 — Sistema de Inventario Inteligente Pro
- Categorías personalizables
- Historial de movimientos
- Alertas de stock bajo
- Exportación
"""
import json
import os
from datetime import datetime

INVENTORY_FILE = "/app/state/inventory.json"

def _fmt(n) -> str:
    """Formatea número: sin decimal si es entero"""
    try:
        return str(int(n)) if float(n) == int(float(n)) else str(n)
    except:
        return str(n)

def _load() -> dict:
    try:
        if os.path.exists(INVENTORY_FILE):
            with open(INVENTORY_FILE) as f:
                return json.load(f)
    except:
        pass
    return {"items": {}, "categories": ["Filamentos", "Resinas", "Quimicos", "Herramientas", "General"], "history": [], "updated": ""}

def _save(data: dict):
    os.makedirs("/app/state", exist_ok=True)
    data["updated"] = datetime.now().strftime("%d/%m/%Y %H:%M")
    # Mantener historial máximo 200 entradas
    if len(data.get("history", [])) > 200:
        data["history"] = data["history"][-200:]
    with open(INVENTORY_FILE, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

def _log(data: dict, action: str, item: str, qty: float, unit: str):
    data.setdefault("history", []).append({
        "date": datetime.now().strftime("%d/%m/%Y %H:%M"),
        "action": action,
        "item": item,
        "quantity": qty,
        "unit": unit
    })

def _normalizar(texto: str) -> str:
    """Normaliza texto eliminando plurales en español"""
    texto = texto.lower().strip()
    # Quitar plurales comunes
    if texto.endswith("es"):
        return texto[:-2]
    if texto.endswith("s"):
        return texto[:-1]
    return texto

def _find(data: dict, name: str) -> str:
    name_key = name.lower().strip()

    # 1. Exacto
    if name_key in data["items"]:
        return name_key

    # 2. Contiene
    for key in data["items"]:
        if name_key in key or key in name_key:
            return key

    # 3. Normalizar cada palabra (singular/plural)
    name_words = [_normalizar(w) for w in name_key.split()]
    for key in data["items"]:
        key_words = [_normalizar(w) for w in key.split()]
        # Comparar palabras normalizadas
        matches = sum(1 for nw in name_words if any(nw == kw or nw in kw or kw in nw for kw in key_words))
        if matches >= len(name_words):
            return key

    # 4. Primera palabra normalizada
    if name_words:
        first = name_words[0]
        for key in data["items"]:
            key_words_norm = [_normalizar(w) for w in key.split()]
            if any(first == kw or first in kw for kw in key_words_norm):
                return key

    return None

def add_category(name: str) -> str:
    """Agregar nueva categoría"""
    data = _load()
    data.setdefault("categories", [])
    if name in data["categories"]:
        return f"⚠️ La categoría '{name}' ya existe"
    data["categories"].append(name)
    _save(data)
    return f"✅ Categoría '{name}' agregada\nCategorías disponibles: {', '.join(data['categories'])}"

def list_categories() -> str:
    """Ver todas las categorías"""
    data = _load()
    cats = data.get("categories", [])
    result = "📂 CATEGORÍAS DISPONIBLES:\n\n"
    for cat in cats:
        count = sum(1 for i in data["items"].values() if i.get("category") == cat)
        result += f"  • {cat} ({count} artículos)\n"
    return result

def delete_category(name: str) -> str:
    """Eliminar categoría"""
    data = _load()
    if name not in data.get("categories", []):
        return f"❌ Categoría '{name}' no encontrada"
    # Mover artículos a General
    for key in data["items"]:
        if data["items"][key].get("category") == name:
            data["items"][key]["category"] = "General"
    data["categories"].remove(name)
    _save(data)
    return f"✅ Categoría '{name}' eliminada. Artículos movidos a General"

def add_item(name: str, quantity: float, unit: str = "piezas", category: str = "General") -> str:
    """Agregar nuevo artículo o incrementar cantidad"""
    data = _load()
    key = name.lower().strip()
    # Validar categoría
    cats = data.get("categories", ["General"])
    if category not in cats:
        category = "General"
    if key in data["items"]:
        old = data["items"][key]["quantity"]
        data["items"][key]["quantity"] = old + quantity
        data["items"][key]["updated"] = datetime.now().strftime("%d/%m/%Y %H:%M")
        _log(data, "SUMA", name, quantity, unit)
        _save(data)
        _old_f = int(old) if old == int(old) else old
        _qty_f = int(quantity) if quantity == int(quantity) else quantity
        _total_f = int(old + quantity) if (old + quantity) == int(old + quantity) else (old + quantity)
        return f"✅ {name}: {_old_f} + {_qty_f} = {_total_f} {data['items'][key]['unit']}"
    else:
        data["items"][key] = {
            "name": name, "quantity": quantity, "unit": unit,
            "category": category,
            "created": datetime.now().strftime("%d/%m/%Y %H:%M"),
            "updated": datetime.now().strftime("%d/%m/%Y %H:%M")
        }
        _log(data, "NUEVO", name, quantity, unit)
        _save(data)
        return f"✅ Nuevo artículo: {name} — {quantity} {unit} [{category}]"

def subtract_item(name: str, quantity: float) -> str:
    """Restar cantidad"""
    data = _load()
    found = _find(data, name)
    if not found:
        return f"❌ Artículo no encontrado: {name}"
    old_qty = data["items"][found]["quantity"]
    new_qty = max(0, old_qty - quantity)
    data["items"][found]["quantity"] = new_qty
    data["items"][found]["updated"] = datetime.now().strftime("%d/%m/%Y %H:%M")
    unit = data["items"][found]["unit"]
    item_name = data["items"][found]["name"]
    _log(data, "RESTA", item_name, quantity, unit)
    # Guardar alerta pendiente si stock bajo
    if new_qty <= 1:
        data.setdefault("pending_alerts", []).append({
            "type": "stock_bajo",
            "item": item_name,
            "quantity": new_qty,
            "unit": unit,
            "date": datetime.now().strftime("%d/%m/%Y %H:%M")
        })
    _save(data)
    alert = " ⚠️ Stock bajo!" if new_qty <= 1 else ""
    _old_fmt = int(old_qty) if old_qty == int(old_qty) else old_qty
    _qty_fmt = int(quantity) if quantity == int(quantity) else quantity
    _new_fmt = int(new_qty) if new_qty == int(new_qty) else new_qty
    return f"✅ {item_name}: {_old_fmt} - {_qty_fmt} = {_new_fmt} {unit}{alert}"

def get_pending_alerts() -> list:
    """Obtener alertas pendientes de stock bajo"""
    data = _load()
    alerts = data.get("pending_alerts", [])
    data["pending_alerts"] = []
    _save(data)
    return alerts

def set_item(name: str, quantity: float) -> str:
    """Establecer cantidad exacta"""
    data = _load()
    found = _find(data, name)
    if not found:
        return add_item(name, quantity)
    old = data["items"][found]["quantity"]
    data["items"][found]["quantity"] = quantity
    data["items"][found]["updated"] = datetime.now().strftime("%d/%m/%Y %H:%M")
    unit = data["items"][found]["unit"]
    _log(data, "AJUSTE", data["items"][found]["name"], quantity, unit)
    _save(data)
    return f"✅ {data['items'][found]['name']}: {old} → {quantity} {unit}"

def get_item(name: str) -> str:
    """Consultar artículo específico"""
    data = _load()
    found = _find(data, name)
    if not found:
        return f"❌ No encontrado: {name}"
    item = data["items"][found]
    alert = " ⚠️ Stock bajo!" if item["quantity"] <= 1 else ""
    return f"📦 {item['name']}\nCantidad: {_fmt(item['quantity'])} {item['unit']}{alert}\nCategoría: {item.get('category','General')}\nActualizado: {item['updated']}"

def delete_item(name: str) -> str:
    """Eliminar artículo"""
    data = _load()
    found = _find(data, name)
    if not found:
        return f"❌ No encontrado: {name}"
    item_name = data["items"][found]["name"]
    _log(data, "ELIMINAR", item_name, 0, "")
    del data["items"][found]
    _save(data)
    return f"✅ {item_name} eliminado del inventario"

def clear_all() -> str:
    """Limpiar inventario completo"""
    data = _load()
    count = len(data["items"])
    data["items"] = {}
    _log(data, "LIMPIEZA", "TODO", 0, "")
    _save(data)
    return f"✅ Inventario limpiado — {count} artículos eliminados"

def get_all(category: str = None) -> str:
    """Ver inventario completo o por categoría"""
    data = _load()
    if not data["items"]:
        return "📦 Inventario vacío."

    items = data["items"]
    if category:
        items = {k: v for k, v in items.items() if v.get("category", "General").lower() == category.lower()}
        if not items:
            return f"📦 No hay artículos en categoría: {category}"

    from datetime import datetime as _dt
    hora_consulta = _dt.now().strftime("%d/%m/%Y %H:%M")
    result = f"📦 INVENTARIO CAS-TECH\n🕐 Consultado: {hora_consulta}\n\n"

    # Agrupar por categoría
    cats = {}
    for key, item in items.items():
        cat = item.get("category", "General")
        cats.setdefault(cat, []).append(item)

    low_stock = []
    for cat in sorted(cats.keys()):
        result += f"📂 Inventario {cat}\n"
        for item in cats[cat]:
            alert = " ⚠️" if item["quantity"] <= 1 else ""
            result += f"  • {item['name']}: {_fmt(item['quantity'])} {item['unit']}{alert}\n"
            if item["quantity"] <= 1:
                low_stock.append(item["name"])
        result += "\n"

    total_tipos = len(items)
    total_unidades = sum(item["quantity"] for item in items.values())
    result += f"📊 Total: {total_tipos} {'tipo' if total_tipos == 1 else 'tipos'} — {_fmt(total_unidades)} {'unidad' if total_unidades == 1 else 'unidades'} en stock"
    if low_stock:
        result += f"\n⚠️ Stock bajo: {', '.join(low_stock)}"
    return result

def get_history(limit: int = 10) -> str:
    """Ver historial de movimientos"""
    data = _load()
    history = data.get("history", [])
    if not history:
        return "📋 Sin movimientos registrados"
    recent = history[-limit:][::-1]
    result = f"📋 HISTORIAL DE MOVIMIENTOS (últimos {len(recent)})\n\n"
    icons = {"NUEVO": "🆕", "SUMA": "➕", "RESTA": "➖", "AJUSTE": "✏️", "ELIMINAR": "🗑️", "LIMPIEZA": "🧹"}
    for h in recent:
        icon = icons.get(h["action"], "•")
        result += f"{icon} {h['date']} — {h['action']} {h['item']}: {h['quantity']} {h['unit']}\n"
    return result

def get_low_stock() -> str:
    """Ver artículos con stock bajo (≤1)"""
    data = _load()
    low = [item for item in data["items"].values() if item["quantity"] <= 1]
    if not low:
        return "✅ Todo el inventario tiene stock suficiente"
    result = "⚠️ ARTÍCULOS CON STOCK BAJO:\n\n"
    for item in low:
        result += f"  • {item['name']}: {_fmt(item['quantity'])} {item['unit']}\n"
    return result
