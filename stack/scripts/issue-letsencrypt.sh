#!/usr/bin/env bash
# Emite o certificado Let's Encrypt do host IMAP/SMTP (ex.: imap.seudominio.com) por
# DNS-01 na Cloudflare: funciona mesmo sem a porta 80 aberta e com IP residencial.
#
# Uso:  CF_API_TOKEN=... ./scripts/issue-letsencrypt.sh [host] [email-da-conta-acme]
# O token precisa de Zone:DNS:Edit + Zone:Zone:Read na zona do host.
# O acme.sh guarda o token em certs/acme-home e renova sozinho (veja renew-cert-cron.sh).
set -euo pipefail

STACK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -f "$STACK_DIR/.env" ]] && { set -a; source "$STACK_DIR/.env"; set +a; }

DOMAIN="${1:-${PUBLIC_IMAP_HOST:?defina PUBLIC_IMAP_HOST no .env ou passe o host}}"
EMAIL="${2:-}"
MAIL_BASE="${MAIL_BASE:-$(cd "$STACK_DIR/.." && pwd)}"
ACME_HOME="$MAIL_BASE/certs/acme-home"
LIVE_DIR="$MAIL_BASE/certs/live/$DOMAIN"
CONTAINER="mailarchive_dovecot"

if [[ -z "${CF_API_TOKEN:-}" ]]; then
  echo "ERRO: defina CF_API_TOKEN (token da Cloudflare com Zone DNS Edit + Zone Read)." >&2
  exit 1
fi
SUDO=""; [[ "$(id -u)" -ne 0 ]] && SUDO="sudo"

mkdir -p "$ACME_HOME" "$LIVE_DIR"
DOCKER_ENV=( -e CF_Token="$CF_API_TOKEN" )
[[ -n "${CF_ZONE_ID:-}" ]] && DOCKER_ENV+=( -e CF_Zone_ID="$CF_ZONE_ID" )

if [[ -n "$EMAIL" ]]; then
  $SUDO docker run --rm "${DOCKER_ENV[@]}" -v "$ACME_HOME:/acme.sh" \
    neilpang/acme.sh:latest --register-account -m "$EMAIL" || true
fi

$SUDO docker run --rm "${DOCKER_ENV[@]}" -v "$ACME_HOME:/acme.sh" \
  neilpang/acme.sh:latest \
  --issue --server letsencrypt --dns dns_cf -d "$DOMAIN" --keylength ec-256 --force

# Instala no diretório montado pelo Dovecot (certs/live/<host>); as renovações reinstalam aqui.
$SUDO docker run --rm "${DOCKER_ENV[@]}" -v "$ACME_HOME:/acme.sh" -v "$MAIL_BASE/certs/live:/certs" \
  neilpang/acme.sh:latest \
  --install-cert -d "$DOMAIN" --ecc \
  --fullchain-file "/certs/$DOMAIN/fullchain.pem" \
  --key-file "/certs/$DOMAIN/privkey.pem"

$SUDO chmod 644 "$LIVE_DIR/fullchain.pem"
$SUDO chmod 600 "$LIVE_DIR/privkey.pem"
$SUDO docker exec "$CONTAINER" doveadm reload

echo "Pronto: certificado Let's Encrypt de $DOMAIN instalado e Dovecot recarregado."
