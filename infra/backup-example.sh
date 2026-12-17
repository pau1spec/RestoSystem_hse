#!/usr/bin/env bash
# Пример cron-скрипта резервного копирования (Infra p2).
# Cron (ежедневно в 03:00): 0 3 * * * /opt/aura-erp/infra/backup-example.sh
set -euo pipefail

BACKUP_DIR="/var/backups/aura-erp"
RETENTION_DAYS=14
STAMP="$(date +%Y-%m-%d_%H-%M)"

mkdir -p "$BACKUP_DIR"

# Бэкап конфигов (а при подключении PostgreSQL — pg_dump):
# docker exec aura-postgres pg_dump -U aura aura_db | gzip > "$BACKUP_DIR/db_${STAMP}.sql.gz"
tar -czf "$BACKUP_DIR/config_${STAMP}.tar.gz" docker-compose.yml nginx.conf .env 2>/dev/null || true

find "$BACKUP_DIR" -type f -mtime +"$RETENTION_DAYS" -delete
echo "Backup completed: $STAMP"
