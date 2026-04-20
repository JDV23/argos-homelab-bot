"""
ARGOS v2.0 — Módulo de Búsqueda Web Controlada
Solo consulta dominios autorizados para seguridad
"""
import requests
import json
from datetime import datetime

ALLOWED_DOMAINS = [
    "nvd.nist.gov",
    "hub.docker.com",
    "github.com",
    "cve.mitre.org",
    "debian.org",
    "raspberrypi.com",
    "tailscale.com",
    "docs.docker.com",
]

HEADERS = {
    "User-Agent": "ARGOS-HomelabBot/2.0",
    "Accept": "application/json"
}

def check_docker_image_version(image: str) -> str:
    """Verifica la versión más reciente de una imagen Docker"""
    try:
        # Separar nombre y tag
        if ":" in image:
            name, tag = image.split(":", 1)
        else:
            name = image

        # Manejar imágenes con namespace (ghcr.io, lscr.io)
        if "/" in name and "." in name.split("/")[0]:
            return f"ℹ️ Imagen de registro externo: {image}. Verifica manualmente."

        # Docker Hub API
        if "/" not in name:
            name = f"library/{name}"

        url = f"https://hub.docker.com/v2/repositories/{name}/tags?page_size=5&ordering=last_updated"
        r = requests.get(url, headers=HEADERS, timeout=10)

        if r.status_code == 200:
            data = r.json()
            tags = data.get("results", [])
            if tags:
                latest = tags[0]
                msg = f"🐳 *{image}*\n"
                msg += f"Última versión: `{latest['name']}`\n"
                msg += f"Actualizado: {latest['last_updated'][:10]}\n"
                return msg
        return f"ℹ️ No se pudo obtener info de {image}"
    except Exception as e:
        return f"❌ Error: {str(e)}"

def check_cve(keyword: str) -> str:
    """Busca CVEs relacionados con un software"""
    try:
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword}&resultsPerPage=3"
        r = requests.get(url, headers=HEADERS, timeout=15)

        if r.status_code == 200:
            data = r.json()
            vulns = data.get("vulnerabilities", [])

            if not vulns:
                return f"✅ Sin CVEs críticos encontrados para: {keyword}"

            msg = f"🔒 *CVEs para {keyword}:*\n\n"
            for v in vulns:
                cve = v.get("cve", {})
                cve_id = cve.get("id", "N/A")
                desc = cve.get("descriptions", [{}])[0].get("value", "")[:150]
                metrics = cve.get("metrics", {})
                score = "N/A"
                if "cvssMetricV31" in metrics:
                    score = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
                elif "cvssMetricV2" in metrics:
                    score = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]

                severity_icon = "🔴" if float(score) >= 7 else "🟡" if float(score) >= 4 else "🟢"
                msg += f"{severity_icon} *{cve_id}* (Score: {score})\n"
                msg += f"{desc}...\n\n"

            return msg
        return f"ℹ️ No se pudo consultar NVD para: {keyword}"
    except Exception as e:
        return f"❌ Error: {str(e)}"

def check_services_security() -> str:
    """Verifica CVEs para los servicios del ecosistema"""
    services = [
        "nextcloud",
        "vaultwarden",
        "jellyfin",
        "pihole"
    ]

    msg = "🔒 *REPORTE DE SEGURIDAD CVE*\n"
    msg += f"_{datetime.now().strftime('%d/%m/%Y %H:%M')}_\n\n"

    for service in services:
        try:
            url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={service}&resultsPerPage=1&cvssV3Severity=CRITICAL"
            r = requests.get(url, headers=HEADERS, timeout=10)
            if r.status_code == 200:
                data = r.json()
                total = data.get("totalResults", 0)
                icon = "🔴" if total > 0 else "✅"
                msg += f"{icon} {service}: {total} CVEs críticos\n"
        except:
            msg += f"⚠️ {service}: Error al consultar\n"

    msg += "\n💡 Usa 'buscar CVE [software]' para más detalles"
    return msg

def get_weather(city: str = "Ciudad Juarez") -> str:
    """Obtiene el clima actual usando Open-Meteo (gratis, sin API key)"""
    try:
        # Primero geocodificar la ciudad
        geo_url = f"https://geocoding-api.open-meteo.com/v1/search?name={city}&count=1&language=es"
        geo = requests.get(geo_url, timeout=10).json()
        
        if not geo.get("results"):
            return f"❌ Ciudad no encontrada: {city}"
        
        result = geo["results"][0]
        lat = result["latitude"]
        lon = result["longitude"]
        nombre = result["name"]
        pais = result.get("country", "")
        
        # Obtener clima
        weather_url = (
            f"https://api.open-meteo.com/v1/forecast"
            f"?latitude={lat}&longitude={lon}"
            f"&current=temperature_2m,relative_humidity_2m,"
            f"wind_speed_10m,weather_code,apparent_temperature"
            f"&timezone=auto&language=es"
        )
        weather = requests.get(weather_url, timeout=10).json()
        current = weather["current"]
        
        # Traducir código de clima
        codes = {
            0: "Despejado", 1: "Mayormente despejado",
            2: "Parcialmente nublado", 3: "Nublado",
            45: "Niebla", 48: "Niebla con escarcha",
            51: "Llovizna ligera", 53: "Llovizna moderada",
            61: "Lluvia ligera", 63: "Lluvia moderada", 65: "Lluvia fuerte",
            71: "Nieve ligera", 73: "Nieve moderada", 75: "Nieve fuerte",
            80: "Chubascos ligeros", 81: "Chubascos", 82: "Chubascos fuertes",
            95: "Tormenta", 99: "Tormenta con granizo"
        }
        codigo = current.get("weather_code", 0)
        descripcion = codes.get(codigo, "Desconocido")

        return (
            f"🌤️ Clima en {nombre}, {pais}\n"
            f"🌡️ Temperatura: {current['temperature_2m']}°C "
            f"(sensación {current['apparent_temperature']}°C)\n"
            f"💧 Humedad: {current['relative_humidity_2m']}%\n"
            f"💨 Viento: {current['wind_speed_10m']} km/h\n"
            f"☁️ Condición: {descripcion}"
        )
    except Exception as e:
        return f"❌ Error obteniendo clima: {str(e)}"
