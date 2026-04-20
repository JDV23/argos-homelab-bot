#!/bin/bash
# ARGOS — One-command installer
set -e

BOLD="\033[1m"
GREEN="\033[0;32m"
YELLOW="\033[0;33m"
CYAN="\033[0;36m"
RESET="\033[0m"

echo -e "${BOLD}${CYAN}"
echo "  ╔═══════════════════════════════════╗"
echo "  ║   ARGOS — Homelab AI Bot v1.0     ║"
echo "  ║   Your homelab, at your command   ║"
echo "  ╚═══════════════════════════════════╝"
echo -e "${RESET}"

# Check Docker
if ! command -v docker &>/dev/null; then
    echo -e "${YELLOW}Docker not found. Installing...${RESET}"
    curl -fsSL https://get.docker.com | sh
    sudo usermod -aG docker $USER
fi

# Clone repo
INSTALL_DIR="$HOME/argos-homelab-bot"
if [ ! -d "$INSTALL_DIR" ]; then
    git clone https://github.com/JDV23/argos-homelab-bot "$INSTALL_DIR"
fi
cd "$INSTALL_DIR"

# Setup .env interactively
if [ ! -f .env ]; then
    echo -e "\n${BOLD}Let's configure ARGOS:${RESET}"
    cp .env.example .env

    read -p "Telegram Bot Token: " BOT_TOKEN
    read -p "Your Telegram Chat ID: " CHAT_ID
    read -p "Anthropic API Key (leave empty to use Ollama only): " ANTHROPIC_KEY
    read -p "Ollama Host URL (e.g. http://192.168.1.100:11434, or empty): " OLLAMA_URL
    read -p "Timezone (e.g. America/Mexico_City): " TZ_VAL

    sed -i "s|your_bot_token_here|$BOT_TOKEN|" .env
    sed -i "s|your_chat_id_here|$CHAT_ID|" .env
    [ -n "$ANTHROPIC_KEY" ] && sed -i "s|your_anthropic_key_here|$ANTHROPIC_KEY|" .env
    [ -n "$OLLAMA_URL" ]    && sed -i "s|http://192.168.1.100:11434|$OLLAMA_URL|" .env
    [ -n "$TZ_VAL" ]        && sed -i "s|America/Mexico_City|$TZ_VAL|" .env

    chmod 600 .env
fi

mkdir -p state

echo -e "\n${GREEN}Building and starting ARGOS...${RESET}"
docker compose up -d --build

echo -e "\n${GREEN}${BOLD}ARGOS is running!${RESET}"
echo -e "Check logs with: ${CYAN}docker logs argos -f${RESET}"
echo -e "Send a message to your bot on Telegram to get started.\n"
