<div align="center">

# 👁️ ARGOS — Homelab AI Bot

**Your homelab, at your command.**

Control your entire self-hosted infrastructure from Telegram using AI.  
Works with Claude API, local Ollama models, or both — **100% self-hosted option, no cloud required.**

[![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python)](https://python.org)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker)](https://docker.com)
[![Telegram](https://img.shields.io/badge/Telegram-Bot-26A5E4?logo=telegram)](https://core.telegram.org/bots)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Raspberry%20Pi%20%7C%20x86%20%7C%20ARM-orange)](https://github.com)

</div>

---

## What is ARGOS?

ARGOS is a Telegram bot that gives you a natural language interface to manage your homelab. Ask it questions, give it commands, receive automatic alerts — all from your phone, wherever you are.

Named after **Argos Panoptes** — the hundred-eyed giant of Greek mythology who never slept — ARGOS monitors your infrastructure 24/7 and acts as your always-on IT engineer.

```
You: "Jellyfin is slow, what's happening?"
ARGOS: Checking logs...
       ⚠️ jellyfin: High memory usage (94%)
       Docker shows 3.1GB / 3.5GB limit.
       Suggest: restart container to clear cache.
       [✅ Restart] [📋 Full logs]

You: [tap ✅ Restart]
ARGOS: ✅ jellyfin restarted. Status: running (0.3s)
```

---

## Features

### 🐳 Docker Management
- Start, stop, restart any container
- Real-time status with inline action buttons
- Auto-restart crashed containers with Telegram alert
- Pull & recreate with latest image
- Log viewer per container

### 📊 System Monitoring
- CPU, RAM, Swap usage with alerts
- Temperature history with ASCII sparkline graph `▁▂▃▄▅▆▇█`
- Top processes by CPU/RAM
- Disk usage for your data volume
- Uptime tracking

### 🌐 Network Security
- Automatic network scan every ~10 min
- Alert on unknown devices with **[🚫 Ban | ✅ Authorize]** buttons
- `banear <IP>` — blocks via UFW + Pi-hole DNS
- `desbanear <IP>` — unblocks
- `autorizar <MAC> <Name>` — registers trusted device
- Open port scanner
- Network map with known device names
- Fail2ban log analysis

### 🔒 Security Monitoring
- UFW rules viewer
- File integrity checks (SHA256 of critical config files)
- TLS certificate expiration alerts
- Fail2ban ban/unban activity

### 🤖 AI Integration
| Provider | Setup | Cost | Privacy |
|----------|-------|------|---------|
| **Claude API** | `ANTHROPIC_API_KEY` in .env | Pay per use | Anthropic servers |
| **Ollama (local)** | `OLLAMA_HOST` in .env | Free | Your hardware |
| **Both** | Set both env vars | Fallback chain | Best of both |

With Ollama, ARGOS runs **completely air-gapped** — no data leaves your network.

### 🎙️ Voice Support
- Send voice messages → ARGOS transcribes and responds
- Text-to-speech responses via edge-tts / gTTS
- Hands-free homelab management

### 📦 Other Skills
- **Inventory management** — track hardware parts, cables, supplies
- **Knowledge base** — index local docs/PDFs, query with natural language
- **CVE search** — check vulnerabilities for your running services
- **Weather** — via Open-Meteo (no API key)
- **Speedtest** — network speed from your server
- **Persistent memory** — ARGOS remembers past issues and context
- **Incident log** — track open incidents with severity levels
- **PDF / Excel export** — inventory and reports

---

## Quick Start

### Requirements
- Linux server (Raspberry Pi 4/5, x86, ARM — anything running Docker)
- Telegram account
- Docker + Docker Compose

### 1. Get your Telegram credentials

1. Message `@BotFather` → `/newbot` → save the token
2. Message `@userinfobot` → save your chat ID

### 2. One-command install

```bash
curl -fsSL https://raw.githubusercontent.com/JDV23/argos-homelab-bot/main/scripts/install.sh | bash
```

The installer will ask for your credentials and configure everything.

### 3. Manual install

```bash
git clone https://github.com/JDV23/argos-homelab-bot
cd argos-homelab-bot
cp .env.example .env
nano .env          # fill in your values
mkdir -p state
docker compose up -d --build
```

### 4. Verify

```bash
docker logs argos -f
# Should show: [ARGOS] Bot iniciando...
```

Send `/start` to your bot on Telegram. Done.

---

## Configuration

All configuration is done via environment variables in `.env`. See [`.env.example`](.env.example) for the full list with descriptions.

### Minimum required

```env
TELEGRAM_BOT_TOKEN=your_token
TELEGRAM_CHAT_ID=your_chat_id

# At least one AI provider:
ANTHROPIC_API_KEY=sk-ant-...      # Claude (paid)
OLLAMA_HOST=http://192.168.1.x:11434  # Local Ollama (free)
```

### Server identity (recommended)

```env
SERVER_NAME=HOMELAB          # shown in all status messages
SERVER_IP=192.168.1.10       # for port scanning
DATA_DIR=/media/data         # your external disk / NAS mount
COMPOSE_DIR=/opt/homelab     # where your docker-compose.yml lives
SUBNET=192.168.1.0/24        # for network scanning
```

### Wake-on-LAN / GPU node (optional)

```env
GPU_NODE_NAME=GAMING-PC
BESTIA_MAC=AA:BB:CC:DD:EE:FF
BESTIA_IP=192.168.1.100
BESTIA_USER=myuser
SSH_KEY_PATH=/root/.ssh/id_rsa
```

---

## Architecture

```
argos-homelab-bot/
├── argos.py              # Main bot — handlers, AI, monitoring loop
├── modules/
│   ├── executor.py       # Docker actions (whitelisted commands)
│   ├── file_manager.py   # Safe file editing with auto-backup
│   ├── log_analyzer.py   # Log pattern analysis
│   ├── memory.py         # Persistent memory between conversations
│   ├── web_search.py     # CVE lookup, Docker Hub versions
│   ├── knowledge.py      # Local document search (PDF, TXT, MD)
│   └── inventory.py      # Hardware/parts inventory tracker
├── state/                # Runtime JSON state (mounted volume)
├── docker-compose.yml
├── Dockerfile
└── .env.example
```

### Why `privileged: true`?

ARGOS runs with `privileged: true` + `network_mode: host` + `pid: host` to execute commands on the **host namespace** via `nsenter`. This is required for:
- Reading UFW firewall rules
- Running smartctl on host block devices
- Accurate network/process monitoring

This is a deliberate trade-off — ARGOS is your admin interface, not a multi-tenant app. Review [`modules/executor.py`](modules/executor.py) for the full command whitelist.

---

## Automated Monitoring

ARGOS runs a background monitoring loop with no configuration needed:

| Interval | What it checks |
|----------|---------------|
| Every ~10 min | Container health, CPU temp >78°C |
| Every ~20 min | Network scan — unknown devices |
| Every ~20 min | RAM/CPU/Swap resource alerts |
| Every ~2 hours | File integrity (SHA256), TLS cert expiry |

All alerts come with inline action buttons — no need to type commands.

---

## Security

- **Single-user**: only `TELEGRAM_CHAT_ID` can interact with ARGOS
- **Command whitelist**: `executor.py` only allows specific Docker and Nextcloud (`occ`) commands
- **File whitelist**: `file_manager.py` only edits files in `ALLOWED_PATHS`
- **Confirmation required** for destructive actions (restart, update, firewall changes)
- **Auto-backup** before any file modification

---

## Requirements

See [`requirements.txt`](requirements.txt). Key dependencies:

```
python-telegram-bot==20.7
anthropic==0.49.0
docker==7.0.0
requests==2.31.0    # ⚠️ Do NOT upgrade to >=2.32 — breaks docker SDK
```

> **Note:** A `RequestsDependencyWarning` about urllib3 will appear in logs. This is cosmetic and harmless — it's a known issue with `requests==2.31.0` + `urllib3 2.x`. ARGOS works perfectly.

---

## Tested On

| Hardware | OS | Status |
|----------|----|--------|
| Raspberry Pi 5 8GB | Debian 13 Trixie | ✅ Primary target |
| Raspberry Pi 4 4GB | Raspberry Pi OS | ✅ Works |
| x86 Ubuntu Server | Ubuntu 24.04 | ✅ Works |

---

## Roadmap

- [ ] Multi-language support (English UI)
- [ ] Web dashboard (optional, FastAPI + HTMX)
- [ ] Plugin system for custom skills
- [ ] Prometheus metrics export
- [ ] Multi-server support

---

## Contributing

Issues and PRs welcome. Please use the issue templates.

For new skills, check how existing handlers work in `argos.py` — the pattern is straightforward.

---

## License

MIT — use it, fork it, build on it.

---

<div align="center">

Built by a homelab enthusiast, for homelab enthusiasts.  
*"The all-seeing guardian that never sleeps."*

⭐ Star this repo if ARGOS is useful to you!

</div>
