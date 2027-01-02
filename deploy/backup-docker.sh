#!/usr/bin/env bash
set -euo pipefail

# Cria e verifica um backup consistente do Kloud via Docker Compose.
# Variáveis configuráveis:
#   BACKUP_DIR      Diretório local onde os arquivos .tar.zst serão salvos (padrão: ./backups)
#   RETENTION_DAYS  Quantos dias manter backups antigos localmente (padrão: 14; 0 = não remover)
#   SKIP_BLOBS      Se "true", exporta apenas metadados PostgreSQL (--skip-blobs)
#   COMPOSE_CMD     Comando do Docker Compose (padrão: "docker compose")

BACKUP_DIR="${BACKUP_DIR:-./backups}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
SKIP_BLOBS="${SKIP_BLOBS:-false}"
COMPOSE_CMD="${COMPOSE_CMD:-docker compose}"

mkdir -p "${BACKUP_DIR}"
ABS_BACKUP_DIR="$(cd "${BACKUP_DIR}" && pwd)"
STAMP="$(date -u +%Y%m%d-%H%M%SZ)"
FILENAME="kloud-backup-${STAMP}.tar.zst"

EXTRA_ARGS=()
if [[ "${SKIP_BLOBS}" == "true" ]]; then
  EXTRA_ARGS+=("--skip-blobs")
fi

echo "[kloud-backup] Iniciando backup em ${ABS_BACKUP_DIR}/${FILENAME} ..."
${COMPOSE_CMD} run --rm --no-deps \
  -v "${ABS_BACKUP_DIR}:/backups" \
  kloud admin backup --output "/backups/${FILENAME}" "${EXTRA_ARGS[@]}"

echo "[kloud-backup] Verificando integridade offline de ${FILENAME} ..."
${COMPOSE_CMD} run --rm --no-deps \
  -v "${ABS_BACKUP_DIR}:/backups:ro" \
  kloud admin verify-backup --input "/backups/${FILENAME}"

if [[ "${RETENTION_DAYS}" =~ ^[0-9]+$ ]] && (( RETENTION_DAYS > 0 )); then
  echo "[kloud-backup] Removendo backups locais com mais de ${RETENTION_DAYS} dias ..."
  find "${ABS_BACKUP_DIR}" -maxdepth 1 -type f -name 'kloud-backup-*.tar.zst' -mtime "+${RETENTION_DAYS}" -delete
fi

echo "[kloud-backup] Concluído com sucesso: ${ABS_BACKUP_DIR}/${FILENAME}"
