import os, re, smtplib, logging, threading
from aiosmtpd.controller import Controller
from aiosmtpd.smtp import SMTP, AuthResult

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("mailout")

ENV_DOMAINS = {
    d.strip().lower()
    for d in os.environ.get("LOCAL_DOMAINS", os.environ.get("LOCAL_DOMAIN", "")).split(",")
    if d.strip()
}
# Gerado pelo painel imap-admin (cadastro de dominios); relido a cada mensagem.
LOCAL_DOMAINS_FILE = os.environ.get("LOCAL_DOMAINS_FILE", "/data/dovecot-users/local-domains")


def local_domains():
    doms = set(ENV_DOMAINS)
    try:
        for line in open(LOCAL_DOMAINS_FILE):
            line = line.strip().lower()
            if line and not line.startswith("#"):
                doms.add(line)
    except FileNotFoundError:
        pass
    return doms
# Relay SMTP para destinatarios externos. Padrao: Resend (smtp.resend.com:465, usuario
# "resend", senha = API key). Qualquer provedor com SMTP autenticado serve (Amazon SES,
# SMTP2GO, Brevo, Postmark...): basta trocar RELAY_HOST/PORT/USER/PASSWORD.
# RELAY_SSL=1 usa TLS implicito (465); RELAY_SSL=0 usa STARTTLS (587).
RELAY_HOST = os.environ.get("RELAY_HOST", os.environ.get("RESEND_HOST", "smtp.resend.com"))
RELAY_PORT = int(os.environ.get("RELAY_PORT", os.environ.get("RESEND_PORT", "465")))
RELAY_USER = os.environ.get("RELAY_USER", os.environ.get("RESEND_USER", "resend"))
RELAY_PASS = os.environ.get("RELAY_PASSWORD") or os.environ.get("RESEND_API_KEY", "")
if not RELAY_PASS:
    raise SystemExit("Defina RELAY_PASSWORD (para o Resend, a API key re_...) no .env")
RELAY_SSL = os.environ.get("RELAY_SSL", "1" if RELAY_PORT == 465 else "0") == "1"
LMTP_HOST = os.environ.get("DOVECOT_LMTP_HOST", "mailarchive_dovecot")
LMTP_PORT = int(os.environ.get("DOVECOT_LMTP_PORT", "31023"))
USERS_FILE = os.environ.get("USERS_FILE", "/data/users")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "10025"))


def known_users():
    u = set()
    try:
        for line in open(USERS_FILE):
            line = line.strip()
            if line and not line.startswith("#") and ":" in line:
                u.add(line.split(":", 1)[0].lower())
    except FileNotFoundError:
        pass
    return u


class Handler:
    async def handle_DATA(self, server, session, envelope):
        mail_from = envelope.mail_from
        rcpts = [r.lower() for r in envelope.rcpt_tos]
        data = envelope.content
        if not isinstance(data, bytes):
            data = data.encode()
        doms = local_domains()
        local = [r for r in rcpts if r.rsplit("@", 1)[-1] in doms]
        ext = [r for r in rcpts if r.rsplit("@", 1)[-1] not in doms]

        # entrega local (mesmo dominio) via LMTP direto no Dovecot
        if local:
            users = known_users()
            unknown = [r for r in local if r not in users]
            if unknown:
                return "550 unknown local recipient(s): " + ", ".join(unknown)
            try:
                l = smtplib.LMTP(LMTP_HOST, LMTP_PORT, timeout=30)
                try:
                    l.sendmail(mail_from, local, data)
                finally:
                    try:
                        l.quit()
                    except Exception:
                        pass
                log.info("LOCAL entregue: from=%s -> %s", mail_from, local)
            except Exception as e:
                log.exception("falha LMTP local")
                return "451 local delivery failed: %s" % e

        # destinatarios externos via relay (Resend por padrao)
        if ext:
            try:
                if RELAY_SSL:
                    s = smtplib.SMTP_SSL(RELAY_HOST, RELAY_PORT, timeout=60)
                else:
                    s = smtplib.SMTP(RELAY_HOST, RELAY_PORT, timeout=60)
                    s.starttls()
                try:
                    s.login(RELAY_USER, RELAY_PASS)
                    s.sendmail(mail_from, ext, data)
                finally:
                    try:
                        s.quit()
                    except Exception:
                        pass
                log.info("EXTERNO via %s: from=%s -> %s", RELAY_HOST, mail_from, ext)
            except smtplib.SMTPResponseException as e:
                err = e.smtp_error.decode() if isinstance(e.smtp_error, bytes) else str(e.smtp_error)
                return "%s %s" % (e.smtp_code, err)
            except Exception as e:
                log.exception("falha no relay %s", RELAY_HOST)
                return "451 relay failed: %s" % e

        return "250 OK"


def authenticator(server, session, envelope, mechanism, auth_data):
    # AUTH permissivo (rede interna): aceita qualquer login (Roundcube usa cred do IMAP)
    return AuthResult(success=True)


class PermissiveSMTP(SMTP):
    # Ignora o parametro AUTH=<...> no MAIL FROM (RFC 4954) que o Dovecot submission
    # repassa; o aiosmtpd nao o reconhece e devolveria 555 (quebra o Thunderbird).
    async def smtp_MAIL(self, arg):
        if arg:
            arg = re.sub(r"\s+AUTH=\S+", "", arg, flags=re.IGNORECASE)
        await super().smtp_MAIL(arg)


class MailoutController(Controller):
    def factory(self):
        return PermissiveSMTP(
            self.handler,
            authenticator=authenticator,
            auth_required=False,
            auth_require_tls=False,
        )


if __name__ == "__main__":
    c = MailoutController(Handler(), hostname="0.0.0.0", port=LISTEN_PORT)
    c.start()
    log.info("mailout ouvindo em %s | dominios locais=%s", LISTEN_PORT, ",".join(sorted(local_domains())))
    threading.Event().wait()
