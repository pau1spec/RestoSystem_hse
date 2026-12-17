#!/usr/bin/env bash
# Справочный скрипт первичной подготовки Ubuntu VPS (Infra p1).
set -euo pipefail

echo "1) Обновление пакетов"
sudo apt-get update && sudo apt-get upgrade -y

echo "2) Настройка фаервола UFW (только SSH, HTTP, HTTPS) и fail2ban"
sudo apt-get install -y ufw fail2ban
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw --force enable

echo "3) После установки Docker выполните: cp .env.example .env && docker compose up -d --build"
echo "4) Проверка здоровья: curl -fsS http://127.0.0.1:8080/health"
