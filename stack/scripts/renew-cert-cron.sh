#!/usr/bin/env bash
# Renova o certificado Let's Encrypt do host IMAP e recarrega o Dovecot somente se o
# certificado mudou. Usa o token salvo pelo acme.sh em certs/acme-home/account.conf.
# Agende semanalmente (cron do host / tarefa do TrueNAS), ex.:
#   30 3 * * 1  /caminho/para/stack/scripts/renew-cert-cron.sh
set -uo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

STACK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -f "$STACK_DIR/.env" ]] && { set -a; source "$STACK_DIR/.env"; set +a; }

MAIL_BASE="${MAIL_BASE:-$(cd "$STACK_DIR/.." && pwd)}"
DOMAIN="${PUBLIC_IMAP_HOST:?defina PUBLIC_IMAP_HOST no .env}"
ACME_HOME="$MAIL_BASE/certs/acme-home"
LIVE="$MAIL_BASE/certs/live"
CHAIN="$LIVE/$DOMAIN/fullchain.pem"
LOG="$MAIL_BASE/certs/renew.log"
CONTAINER=mailarchive_dovecot

ts() { date "+%Y-%m-%d %H:%M:%S"; }
log() { echo "[$(ts)] $*" >> "$LOG"; }

log "renew start"
FP_BEFORE=$(openssl x509 -in "$CHAIN" -noout -fingerprint -sha256 2>/dev/null || echo none)

docker run --rm -v "$ACME_HOME:/acme.sh" -v "$LIVE:/certs" \
  neilpang/acme.sh:latest --cron >> "$LOG" 2>&1

FP_AFTER=$(openssl x509 -in "$CHAIN" -noout -fingerprint -sha256 2>/dev/null || echo none)
if [ "$FP_BEFORE" != "$FP_AFTER" ]; then
  log "cert mudou -> recarregando Dovecot"
  docker exec "$CONTAINER" doveadm reload >> "$LOG" 2>&1 && log "doveadm reload OK" || log "doveadm reload FALHOU"
  log "novo cert valido ate: $(openssl x509 -in "$CHAIN" -noout -enddate 2>/dev/null)"
else
  log "sem renovacao (cert inalterado)"
fi
log "renew done"
