import email
import email.parser
import email.policy
import hashlib
import hmac
import imaplib
import json
import os
import re
import secrets
import shlex
import sqlite3
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from functools import wraps
from pathlib import Path
from typing import Optional
from urllib.parse import urlencode, urlparse

import dns.resolver

import docker
from docker.errors import APIError, NotFound
from apscheduler.jobstores.sqlalchemy import SQLAlchemyJobStore
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, Response, abort, flash, g, redirect, render_template, request, session, url_for
from passlib.hash import sha512_crypt
from werkzeug.security import check_password_hash, generate_password_hash

DATABASE = Path(os.environ.get("IMAP_ADMIN_DB", "/data/imap_admin.db"))
RUN_TIMEOUT = int(os.environ.get("IMAP_ADMIN_RUN_TIMEOUT", "7200"))
SYNC_ATTEMPTS = int(os.environ.get("IMAP_ADMIN_SYNC_ATTEMPTS", "4"))
SYNC_RETRY_DELAY = int(os.environ.get("IMAP_ADMIN_SYNC_RETRY_DELAY", "60"))
MASTER_KEY = os.environ.get("MASTER_KEY", "")
FLASK_SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
ROUND_CUBE_TEST_URL = os.environ.get("ROUNDCUBE_TEST_URL", "http://<NAS_IP>:8080")
ROUND_CUBE_PROD_URL = os.environ.get("ROUNDCUBE_PROD_URL", "https://webmail.example.com")
ROUND_CUBE_AUTOLOGIN_TTL_SECONDS = int(os.environ.get("ROUNDCUBE_AUTOLOGIN_TTL_SECONDS", "120"))

DOVECOT_USERS_FILE = Path(os.environ.get("DOVECOT_USERS_FILE", "/data/dovecot-users/users"))
USERS_FILE_MODE = int(os.environ.get("DOVECOT_USERS_FILE_MODE", "644"), 8)
MAIL_ROOT = Path(os.environ.get("MAIL_ROOT", "/data/mail"))
# Lista de domínios locais lida pelo mailout (entrega local sem passar pelo Resend).
LOCAL_DOMAINS_FILE = Path(os.environ.get("LOCAL_DOMAINS_FILE", str(DOVECOT_USERS_FILE.parent / "local-domains")))
PUBLIC_IMAP_HOST = os.environ.get("PUBLIC_IMAP_HOST", "imap.example.com")
# Identidade visual do painel (troque pelo seu nome/logo sem mexer no código).
BRAND_NAME = os.environ.get("BRAND_NAME", "Central de E-mail")
BRAND_OWNER = os.environ.get("BRAND_OWNER", "")
# Arquivo em static/ (ex.: minha-logo.png) ou URL absoluta.
BRAND_LOGO = os.environ.get("BRAND_LOGO", "logo.svg")
PUBLIC_IMAP_PORT = os.environ.get("PUBLIC_IMAP_PORT", "9993")
PUBLIC_SMTP_PORT = os.environ.get("PUBLIC_SMTP_PORT", "9465")
MAILBOX_PAGE_SIZE = 50
MAILDIR_SIZE_CACHE_TTL = int(os.environ.get("MAILDIR_SIZE_CACHE_TTL", "300"))
IMAPSYNC_LOG_ROOT = Path(os.environ.get("IMAPSYNC_LOG_ROOT", "/data/imapsync-logs"))
IMAPSYNC_CONTAINER = os.environ.get("IMAPSYNC_CONTAINER", "mailarchive_imapsync")
DOVECOT_IMAP_HOST = os.environ.get("DOVECOT_IMAP_HOST", "mailarchive_dovecot")
DOVECOT_IMAP_PORT = int(os.environ.get("DOVECOT_IMAP_PORT", "31143"))
MAIL_UID = int(os.environ.get("MAIL_UID", "1000"))
MAIL_GID = int(os.environ.get("MAIL_GID", "1000"))

FORBIDDEN_OPTION_ROOTS = {
    "delete",
    "delete1",
    "delete2",
    "expunge",
    "expunge1",
    "expunge2",
    "deletefolders",
    "delete2folders",
}
FORBIDDEN_EXACT = {"fast"}

app = Flask(__name__)
app.secret_key = FLASK_SECRET_KEY or os.urandom(32)


def _duration_fmt(started: Optional[str], finished: Optional[str]) -> str:
    """Return human-readable duration like '2m 34s'."""
    if not started or not finished:
        return "—"
    try:
        fmt = "%Y-%m-%dT%H:%M:%S"
        s = datetime.strptime(started[:19], fmt)
        f = datetime.strptime(finished[:19], fmt)
        secs = max(0, int((f - s).total_seconds()))
        if secs < 60:
            return f"{secs}s"
        m, s = divmod(secs, 60)
        return f"{m}m {s}s"
    except (ValueError, TypeError):
        return "—"


app.jinja_env.globals["duration_fmt"] = _duration_fmt
app.jinja_env.filters["bytes_fmt"] = lambda v: _format_bytes(v)


BRT = timezone(timedelta(hours=-4))  # America/Cuiaba (UTC-4)


def _fmt_brt(iso_str: Optional[str]) -> Optional[str]:
    """Convert UTC ISO string to Brazilian Portuguese date/time in BRT (UTC-4)."""
    if not iso_str:
        return None
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_brt = dt.astimezone(BRT)
        return dt_brt.strftime("%d/%m/%Y %H:%M")
    except (ValueError, TypeError):
        # fallback: just crop the raw string
        return iso_str[:16].replace("T", " ")

db_lock = threading.Lock()
users_file_lock = threading.Lock()
bootstrap_lock = threading.Lock()
scheduler_boot_lock = threading.Lock()
executor = ThreadPoolExecutor(max_workers=4)
running_sources = set()
running_sources_lock = threading.Lock()
maildir_size_cache = {}
maildir_size_pending = set()
maildir_size_cache_lock = threading.Lock()

scheduler = BackgroundScheduler(
    jobstores={"default": SQLAlchemyJobStore(url=f"sqlite:///{DATABASE}")},
    job_defaults={"coalesce": True, "max_instances": 1, "misfire_grace_time": 86400},
    timezone="UTC",
)
scheduler_started = False
bootstrapped = False


def utcnow_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def db_connect():
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DATABASE, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def get_db():
    if "db" not in g:
        g.db = db_connect()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with db_lock:
        conn = db_connect()
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS local_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                password_encrypted TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_password_reset_at TEXT
            );

            CREATE TABLE IF NOT EXISTS source_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                local_account_id INTEGER NOT NULL,
                source_name TEXT NOT NULL,
                host1 TEXT NOT NULL,
                port1 INTEGER NOT NULL DEFAULT 993,
                security1 TEXT NOT NULL DEFAULT 'ssl',
                user1 TEXT NOT NULL,
                password1_encrypted TEXT NOT NULL,
                include_folders TEXT NOT NULL DEFAULT '',
                exclude_folders TEXT NOT NULL DEFAULT '',
                extra_args TEXT NOT NULL DEFAULT '',
                schedule_enabled INTEGER NOT NULL DEFAULT 0,
                schedule_mode TEXT NOT NULL DEFAULT 'interval',
                schedule_value TEXT NOT NULL DEFAULT '360',
                last_sync_at TEXT,
                FOREIGN KEY(local_account_id) REFERENCES local_accounts(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS source_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_id INTEGER NOT NULL,
                local_account_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                trigger_type TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                duration_seconds INTEGER,
                exit_code INTEGER,
                log_path TEXT NOT NULL,
                log_size_bytes INTEGER,
                error_message TEXT,
                command_redacted TEXT NOT NULL,
                FOREIGN KEY(source_id) REFERENCES source_accounts(id) ON DELETE CASCADE,
                FOREIGN KEY(local_account_id) REFERENCES local_accounts(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_source_runs_source_id ON source_runs(source_id);
            CREATE INDEX IF NOT EXISTS idx_source_runs_started_at ON source_runs(started_at);

            CREATE TABLE IF NOT EXISTS roundcube_autologin_tokens (
                token_hash TEXT PRIMARY KEY,
                local_account_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used_at TEXT,
                FOREIGN KEY(local_account_id) REFERENCES local_accounts(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_roundcube_autologin_expires_at
            ON roundcube_autologin_tokens(expires_at);

            CREATE TABLE IF NOT EXISTS domains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                label TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )
        ensure_text_columns(conn)
        seed_domains(conn)
        conn.commit()
        write_local_domains_file(conn)
        conn.close()


def ensure_text_columns(conn):
    migrations = [
        ("local_accounts", "password_hash"),
        ("local_accounts", "password_encrypted"),
        ("source_accounts", "password1_encrypted"),
    ]
    for table_name, column_name in migrations:
        row = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        col = next((c for c in row if c["name"] == column_name), None)
        if col is None:
            continue
        col_type = (col["type"] or "").upper()
        if "TEXT" in col_type:
            continue
        if table_name == "local_accounts":
            conn.executescript(
                """
                ALTER TABLE local_accounts RENAME TO local_accounts_old;
                CREATE TABLE local_accounts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    password_encrypted TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_password_reset_at TEXT
                );
                INSERT INTO local_accounts
                (id, email, password_hash, password_encrypted, enabled, created_at, updated_at, last_password_reset_at)
                SELECT id, email, password_hash, password_encrypted, enabled, created_at, updated_at, last_password_reset_at
                FROM local_accounts_old;
                DROP TABLE local_accounts_old;
                """
            )
        if table_name == "source_accounts":
            conn.executescript(
                """
                ALTER TABLE source_accounts RENAME TO source_accounts_old;
                CREATE TABLE source_accounts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    local_account_id INTEGER NOT NULL,
                    source_name TEXT NOT NULL,
                    host1 TEXT NOT NULL,
                    port1 INTEGER NOT NULL DEFAULT 993,
                    security1 TEXT NOT NULL DEFAULT 'ssl',
                    user1 TEXT NOT NULL,
                    password1_encrypted TEXT NOT NULL,
                    include_folders TEXT NOT NULL DEFAULT '',
                    exclude_folders TEXT NOT NULL DEFAULT '',
                    extra_args TEXT NOT NULL DEFAULT '',
                    schedule_enabled INTEGER NOT NULL DEFAULT 0,
                    schedule_mode TEXT NOT NULL DEFAULT 'interval',
                    schedule_value TEXT NOT NULL DEFAULT '360',
                    last_sync_at TEXT,
                    FOREIGN KEY(local_account_id) REFERENCES local_accounts(id) ON DELETE CASCADE
                );
                INSERT INTO source_accounts
                (id, local_account_id, source_name, host1, port1, security1, user1, password1_encrypted,
                 include_folders, exclude_folders, extra_args, schedule_enabled, schedule_mode, schedule_value, last_sync_at)
                SELECT id, local_account_id, source_name, host1, port1, security1, user1, password1_encrypted,
                       include_folders, exclude_folders, extra_args, schedule_enabled, schedule_mode, schedule_value, last_sync_at
                FROM source_accounts_old;
                DROP TABLE source_accounts_old;
                """
            )


def ensure_admin():
    if not ADMIN_PASSWORD:
        raise RuntimeError("ADMIN_PASSWORD env var is required")
    conn = db_connect()
    row = conn.execute("SELECT id FROM admins LIMIT 1").fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO admins (username, password_hash, created_at) VALUES (?, ?, ?)",
            (ADMIN_USER, generate_password_hash(ADMIN_PASSWORD), utcnow_iso()),
        )
        conn.commit()
    conn.close()


def get_fernet():
    if not MASTER_KEY:
        raise RuntimeError("MASTER_KEY env var is required")
    try:
        return Fernet(MASTER_KEY.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise RuntimeError("MASTER_KEY must be a valid Fernet key") from exc


def encrypt_secret(value):
    if value is None:
        return ""
    return get_fernet().encrypt(value.encode("utf-8")).decode("utf-8")


def decrypt_secret(value):
    try:
        return get_fernet().decrypt(value.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError) as exc:
        raise RuntimeError("Unable to decrypt stored secret. Check MASTER_KEY.") from exc


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_roundcube_autologin_token(conn, account_id):
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    expires = now + timedelta(seconds=ROUND_CUBE_AUTOLOGIN_TTL_SECONDS)
    conn.execute(
        "DELETE FROM roundcube_autologin_tokens WHERE expires_at < ? OR used_at IS NOT NULL",
        (now.isoformat(timespec="seconds"),),
    )
    conn.execute(
        """
        INSERT INTO roundcube_autologin_tokens
        (token_hash, local_account_id, created_at, expires_at)
        VALUES (?, ?, ?, ?)
        """,
        (
            token_hash(token),
            account_id,
            now.isoformat(timespec="seconds"),
            expires.isoformat(timespec="seconds"),
        ),
    )
    conn.commit()
    return token


def roundcube_autologin_signature(token):
    if not MASTER_KEY:
        return ""
    return hmac.new(MASTER_KEY.encode("utf-8"), token.encode("utf-8"), hashlib.sha256).hexdigest()


def json_response(payload, status=200):
    return Response(
        json.dumps(payload),
        status=status,
        mimetype="application/json",
    )


def generate_password():
    # Avoid symbols that are commonly misread when manually typing.
    return Fernet.generate_key().decode("utf-8").replace("-", "A").replace("_", "b")[:24]


def validate_local_password(password):
    if password != (password or "").strip():
        raise ValueError("A senha da conta local não pode iniciar/terminar com espaços")
    if "\n" in password or "\r" in password:
        raise ValueError("A senha da conta local não pode conter quebra de linha")
    if len(password or "") < 12:
        raise ValueError("A senha da conta local deve ter no mínimo 12 caracteres")


def validate_sha512_crypt_hash(password_hash):
    if not password_hash.startswith("$6$"):
        raise ValueError("Hash inválido: hash SHA512-CRYPT deve iniciar com $6$")
    if len(password_hash) < 90:
        raise ValueError("Hash inválido: hash SHA512-CRYPT muito curto")


def generate_sha512_crypt_hash(password):
    # Prefer generating hash using Dovecot itself to avoid any cross-implementation edge case.
    try:
        client = docker.from_env()
        container = get_running_container(client, DOVECOT_IMAP_HOST, wait_timeout=25)
        code, out = exec_text(
            container,
            ["doveadm", "pw", "-s", "SHA512-CRYPT", "-p", password],
        )
        if code == 0 and out:
            hashed = out.strip()
            prefix = "{SHA512-CRYPT}"
            if hashed.startswith(prefix):
                hashed = hashed[len(prefix) :]
            validate_sha512_crypt_hash(hashed)
            return hashed
    except Exception:
        pass

    hashed = sha512_crypt.hash(password)
    validate_sha512_crypt_hash(hashed)
    return hashed


def normalize_option(token):
    return token.strip().lower().lstrip("-")


def is_forbidden_option(token):
    normalized = normalize_option(token)
    if not normalized:
        return False
    if normalized in FORBIDDEN_EXACT:
        return True
    for root in FORBIDDEN_OPTION_ROOTS:
        if normalized.startswith(root):
            return True
    return False


def validate_extra_args(extra_args):
    tokens = shlex.split(extra_args or "")
    for token in tokens:
        if is_forbidden_option(token):
            raise ValueError(f"Forbidden imapsync option detected: {token}")
    return tokens


def parse_folder_lines(raw):
    if not raw:
        return []
    chunks = []
    for line in raw.replace(",", "\n").splitlines():
        item = line.strip()
        if item:
            chunks.append(item)
    return chunks


def redact_text(text, secrets):
    sanitized = text
    for secret in secrets:
        if secret:
            sanitized = sanitized.replace(secret, "***")
    return sanitized


def redact_command_parts(parts, password1, password2):
    redacted = list(parts)
    for idx, value in enumerate(redacted):
        if value in {"--password1", "--password2"} and idx + 1 < len(redacted):
            redacted[idx + 1] = "***"
    rendered = " ".join(shlex.quote(p) for p in redacted)
    return redact_text(rendered, [password1, password2])


def exec_text(container, cmd):
    retries = 8
    wait_seconds = 2
    for attempt in range(1, retries + 1):
        try:
            result = container.exec_run(cmd=cmd)
            output = (result.output or b"").decode("utf-8", errors="replace").strip()
            return result.exit_code, output
        except APIError as exc:
            msg = str(exc)
            if "is restarting" in msg.lower() and attempt < retries:
                time.sleep(wait_seconds)
                try:
                    container.reload()
                except Exception:
                    pass
                continue
            raise


def get_running_container(client, name, wait_timeout=30):
    deadline = time.time() + wait_timeout
    container = client.containers.get(name)
    while True:
        try:
            container.reload()
        except Exception:
            pass
        status = getattr(container, "status", "") or ""
        if status == "running":
            return container
        if status == "restarting" and time.time() < deadline:
            time.sleep(2)
            continue
        tail = ""
        try:
            tail = (container.logs(tail=20) or b"").decode("utf-8", errors="replace")
        except Exception:
            tail = ""
        details = f"Container {name} não está running (status={status})."
        if tail:
            details = f"{details} Últimas linhas do container: {tail[-280:]}"
        raise RuntimeError(details)


def validate_email(email):
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        raise ValueError("Email inválido")


DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
LOCAL_PART_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?$")


def email_domain(address):
    return (address or "").rsplit("@", 1)[-1].lower()


def validate_domain_name(name):
    if not DOMAIN_RE.match(name or ""):
        raise ValueError(f"Domínio inválido: {name}")


def seed_domains(conn):
    """Cadastra os domínios que já têm contas (instalações anteriores ao cadastro de domínios)."""
    rows = conn.execute("SELECT DISTINCT email FROM local_accounts").fetchall()
    now = utcnow_iso()
    for name in sorted({email_domain(r["email"]) for r in rows}):
        if DOMAIN_RE.match(name):
            conn.execute("INSERT OR IGNORE INTO domains (name, created_at) VALUES (?, ?)", (name, now))


def write_local_domains_file(conn):
    names = [r["name"] for r in conn.execute("SELECT name FROM domains ORDER BY name").fetchall()]
    LOCAL_DOMAINS_FILE.parent.mkdir(parents=True, exist_ok=True)
    content = "# gerado pelo imap-admin: dominios entregues localmente pelo mailout\n" + "".join(f"{n}\n" for n in names)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", delete=False, dir=str(LOCAL_DOMAINS_FILE.parent), prefix="local-domains.", suffix=".tmp"
    ) as tmp:
        tmp.write(content)
        tmp_path = Path(tmp.name)
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, LOCAL_DOMAINS_FILE)


def _format_bytes(total) -> str:
    if total is None:
        return "calculando"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if total < 1024:
            return f"{total:.1f} {unit}" if unit != "B" else f"{total} {unit}"
        total /= 1024
    return f"{total:.1f} PB"


def _calculate_maildir_size(user_root: Path) -> int:
    total = 0
    pending = [user_root]
    while pending:
        current = pending.pop()
        with os.scandir(current) as entries:
            for entry in entries:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(Path(entry.path))
                    elif entry.is_file(follow_symlinks=False):
                        total += entry.stat(follow_symlinks=False).st_size
                except OSError:
                    continue
    return total


def _refresh_maildir_size(cache_key: str, user_root: Path, root_mtime_ns: int) -> None:
    try:
        value = _calculate_maildir_size(user_root)
    except OSError:
        value = None
    now = time.monotonic()
    with maildir_size_cache_lock:
        maildir_size_cache[cache_key] = {
            "root_mtime_ns": root_mtime_ns,
            "checked_at": now,
            "value": value,
        }
        maildir_size_pending.discard(cache_key)


def maildir_size_fmt(email: str) -> str:
    return _format_bytes(maildir_size_bytes(email))


def maildir_size_bytes(email: str):
    """Tamanho do Maildir em bytes (cache); None enquanto o primeiro cálculo roda em segundo plano."""
    user_root = MAIL_ROOT / email
    if not user_root.exists():
        return 0

    now = time.monotonic()
    cache_key = str(user_root)
    try:
        root_mtime_ns = user_root.stat().st_mtime_ns
    except OSError:
        return None

    with maildir_size_cache_lock:
        cached = maildir_size_cache.get(cache_key)
        if cached and cached["root_mtime_ns"] == root_mtime_ns:
            if now - cached["checked_at"] < MAILDIR_SIZE_CACHE_TTL:
                return cached["value"]
            stale_value = cached["value"]
        else:
            stale_value = None

        if cache_key not in maildir_size_pending:
            maildir_size_pending.add(cache_key)
            executor.submit(_refresh_maildir_size, cache_key, user_root, root_mtime_ns)

    return stale_value


def ensure_maildir(email):
    user_root = MAIL_ROOT / email
    maildir = user_root / "Maildir"
    for path in (maildir, maildir / "cur", maildir / "new", maildir / "tmp"):
        path.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(user_root):
        os.chown(root, MAIL_UID, MAIL_GID)
        for dirname in dirs:
            os.chown(Path(root) / dirname, MAIL_UID, MAIL_GID)
        for filename in files:
            os.chown(Path(root) / filename, MAIL_UID, MAIL_GID)


def rebuild_dovecot_users_file(conn):
    DOVECOT_USERS_FILE.parent.mkdir(parents=True, exist_ok=True)
    lock_path = DOVECOT_USERS_FILE.with_suffix(".lock")
    managed_accounts = conn.execute(
        "SELECT email, password_hash, enabled FROM local_accounts ORDER BY email"
    ).fetchall()
    for row in managed_accounts:
        if row["enabled"]:
            validate_sha512_crypt_hash(row["password_hash"])
    managed_emails = {row["email"] for row in managed_accounts}

    with users_file_lock:
        with open(lock_path, "w", encoding="utf-8") as lock_file:
            import fcntl

            fcntl.flock(lock_file, fcntl.LOCK_EX)
            existing_lines = []
            if DOVECOT_USERS_FILE.exists():
                existing_lines = DOVECOT_USERS_FILE.read_text(encoding="utf-8").splitlines()

            kept = []
            seen_users = set()
            for line in existing_lines:
                stripped = line.strip()
                if not stripped:
                    kept.append(line)
                    continue
                if stripped.startswith("# managed-by-imap-admin"):
                    continue
                if stripped.startswith("# managed-disabled:"):
                    continue
                if stripped.startswith("#"):
                    kept.append(line)
                    continue
                if ":" not in stripped:
                    kept.append(line)
                    continue
                user = stripped.split(":", 1)[0].strip()
                # Drop legacy wildcard entries that can hijack auth with user=%u.
                if user in {"*", "*@*"} or stripped.startswith("*:") or "user=%u" in stripped:
                    continue
                if user in managed_emails:
                    continue
                if user in seen_users:
                    continue
                seen_users.add(user)
                kept.append(line)

            output = kept[:]
            if output and output[-1].strip():
                output.append("")
            output.append("# managed-by-imap-admin")
            for row in managed_accounts:
                if row["enabled"]:
                    line = f'{row["email"]}:{{SHA512-CRYPT}}{row["password_hash"]}'
                    if "\n" in line or "\r" in line:
                        raise ValueError("Linha inválida no passwd-file (quebra detectada)")
                    output.append(line)
                else:
                    output.append(f'# managed-disabled: {row["email"]}')

            content = "\n".join(output).rstrip() + "\n"
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                delete=False,
                dir=str(DOVECOT_USERS_FILE.parent),
                prefix="users.",
                suffix=".tmp",
            ) as temp_file:
                temp_file.write(content)
                temp_path = Path(temp_file.name)
            os.chmod(temp_path, USERS_FILE_MODE)
            os.replace(temp_path, DOVECOT_USERS_FILE)
            os.chmod(DOVECOT_USERS_FILE, USERS_FILE_MODE)
            fcntl.flock(lock_file, fcntl.LOCK_UN)


def _dovecot_reload(container):
    """Make the auth worker see the freshly written passwd-file.

    Não usa `doveadm reload`: com shutdown_clients=yes ele derruba todas as sessões
    IMAP abertas, inclusive sincronizações do imapsync em andamento. O passwd-file é
    relido sozinho quando o mtime muda; aqui só limpamos o cache de auth por garantia.
    """
    exec_text(container, ["doveadm", "auth", "cache", "flush"])
    time.sleep(0.5)


def verify_dovecot_auth(email, password):
    client = docker.from_env()
    container = get_running_container(client, DOVECOT_IMAP_HOST, wait_timeout=45)
    # Reload so the auth worker picks up the freshly written passwd-file before testing.
    _dovecot_reload(container)
    # Retry a few times in case the auth worker needs a moment to finalize.
    last_output = ""
    for attempt in range(1, 4):
        auth_code, last_output = exec_text(container, ["doveadm", "auth", "test", email, password])
        if auth_code == 0:
            return
        if attempt < 3:
            time.sleep(1)
    raise RuntimeError(
        f"Dovecot não confirmou a senha recém-definida para {email}. "
        f"Saída: {last_output[:220]}"
    )


def sync_dovecot_users_file_or_rollback(conn, email=None, password=None):
    try:
        rebuild_dovecot_users_file(conn)
        if email is not None and password is not None:
            verify_dovecot_auth(email, password)
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def back(fallback="index"):
    """Volta para a página de onde a ação partiu (mesmo host), senão para o fallback."""
    ref = request.referrer or ""
    parsed = urlparse(ref)
    if ref and parsed.netloc == request.host and not parsed.path.startswith("/login"):
        return redirect(ref)
    return redirect(url_for(fallback))


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_id"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)

    return wrapper


def scheduler_job_id(source_id):
    return f"source-sync-{source_id}"


def sync_scheduler_for_source(source_id):
    conn = db_connect()
    source = conn.execute("SELECT * FROM source_accounts WHERE id = ?", (source_id,)).fetchone()
    conn.close()
    job_id = scheduler_job_id(source_id)
    existing = scheduler.get_job(job_id)

    if source is None or not source["schedule_enabled"]:
        if existing:
            scheduler.remove_job(job_id)
        return

    mode = source["schedule_mode"]
    value = (source["schedule_value"] or "").strip()
    trigger = None
    if mode == "cron":
        trigger = CronTrigger.from_crontab(value)
    else:
        minutes = int(value or "360")
        if minutes < 1:
            minutes = 1
        from apscheduler.triggers.interval import IntervalTrigger

        trigger = IntervalTrigger(minutes=minutes)

    if existing:
        scheduler.reschedule_job(job_id, trigger=trigger)
    else:
        scheduler.add_job(
            func=scheduled_import_runner,
            trigger=trigger,
            args=[source_id],
            id=job_id,
            replace_existing=True,
        )


def start_scheduler_once():
    global scheduler_started
    if scheduler_started:
        return
    scheduler.start()
    scheduler_started = True
    conn = db_connect()
    source_ids = conn.execute("SELECT id FROM source_accounts").fetchall()
    conn.close()
    for row in source_ids:
        try:
            sync_scheduler_for_source(row["id"])
        except Exception:
            continue


def schedule_import_async(source_id, trigger_type):
    with running_sources_lock:
        if source_id in running_sources:
            return False
        running_sources.add(source_id)
    executor.submit(run_imapsync_job, source_id, trigger_type)
    return True


def scheduled_import_runner(source_id):
    schedule_import_async(source_id, "scheduler")


def run_imapsync_job(source_id, trigger_type):
    start_ts = time.time()
    conn = db_connect()
    run_id = None
    log_file_path = ""
    try:
        source = conn.execute("SELECT * FROM source_accounts WHERE id = ?", (source_id,)).fetchone()
        if source is None:
            return
        account = conn.execute(
            "SELECT * FROM local_accounts WHERE id = ?", (source["local_account_id"],)
        ).fetchone()
        if account is None:
            return
        if not account["enabled"]:
            raise RuntimeError("Conta local desativada")

        password1 = decrypt_secret(source["password1_encrypted"])
        password2 = decrypt_secret(account["password_encrypted"])

        ensure_maildir(account["email"])

        cmd = [
            "imapsync",
            "--host1",
            source["host1"],
            "--port1",
            str(source["port1"] or 993),
            "--user1",
            source["user1"],
            "--password1",
            password1,
            "--host2",
            DOVECOT_IMAP_HOST,
            "--port2",
            str(DOVECOT_IMAP_PORT),
            "--user2",
            account["email"],
            "--password2",
            password2,
            "--nossl2",
            "--notls2",
            "--syncinternaldates",
            "--subscribeall",
            "--nofoldersizes",
            "--reconnectretry1",
            "20",
            "--reconnectretry2",
            "20",
        ]

        security1 = (source["security1"] or "ssl").lower()
        if security1 == "ssl":
            cmd.append("--ssl1")
        elif security1 == "tls":
            cmd.append("--tls1")

        for folder in parse_folder_lines(source["include_folders"]):
            cmd.extend(["--folder", folder])
        for excluded in parse_folder_lines(source["exclude_folders"]):
            cmd.extend(["--exclude", excluded])

        extra_tokens = validate_extra_args(source["extra_args"] or "")
        cmd.extend(extra_tokens)

        for token in cmd:
            if is_forbidden_option(token):
                raise RuntimeError(f"Blocked dangerous imapsync option: {token}")

        cmd_redacted = redact_command_parts(cmd, password1, password2)

        ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        log_dir = IMAPSYNC_LOG_ROOT / account["email"]
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file_path = str(log_dir / f"{ts}.log")

        conn.execute(
            """
            INSERT INTO source_runs
            (source_id, local_account_id, status, trigger_type, started_at, log_path, command_redacted)
            VALUES (?, ?, 'running', ?, ?, ?, ?)
            """,
            (source_id, account["id"], trigger_type, utcnow_iso(), log_file_path, cmd_redacted),
        )
        run_id = conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
        conn.commit()

        client = docker.from_env()
        with open(log_file_path, "w", encoding="utf-8") as log_file:
            for attempt in range(1, SYNC_ATTEMPTS + 1):
                container = get_running_container(client, IMAPSYNC_CONTAINER, wait_timeout=45)
                exec_id = client.api.exec_create(container.id, cmd=cmd)["Id"]
                log_file.write(f"# {utcnow_iso()} tentativa {attempt}/{SYNC_ATTEMPTS}: {cmd_redacted}\n")
                stream = client.api.exec_start(exec_id, stream=True, demux=True)
                for stdout_chunk, stderr_chunk in stream:
                    if stdout_chunk:
                        piece = stdout_chunk.decode("utf-8", errors="replace")
                        log_file.write(redact_text(piece, [password1, password2]))
                        log_file.flush()
                    if stderr_chunk:
                        piece = stderr_chunk.decode("utf-8", errors="replace")
                        log_file.write(redact_text(piece, [password1, password2]))
                        log_file.flush()

                inspect = client.api.exec_inspect(exec_id)
                exit_code = int(inspect.get("ExitCode", 1))
                # Login recusado na origem (16) não melhora tentando de novo; o resto
                # (queda de conexão, Dovecot reiniciando, APPEND falhando) retoma de onde
                # parou, porque o imapsync pula o que já foi copiado.
                if exit_code in (0, 16) or attempt == SYNC_ATTEMPTS:
                    break
                log_file.write(f"\n# {utcnow_iso()} saiu com código {exit_code}; nova tentativa em {SYNC_RETRY_DELAY}s\n")
                log_file.flush()
                time.sleep(SYNC_RETRY_DELAY)
        duration = int(time.time() - start_ts)
        status = "success" if exit_code == 0 else "fail"
        log_size = Path(log_file_path).stat().st_size if Path(log_file_path).exists() else 0

        now = utcnow_iso()
        conn.execute(
            """
            UPDATE source_runs
            SET status = ?, finished_at = ?, duration_seconds = ?, exit_code = ?, log_size_bytes = ?
            WHERE id = ?
            """,
            (status, now, duration, exit_code, log_size, run_id),
        )
        conn.execute(
            "UPDATE source_accounts SET last_sync_at = ? WHERE id = ?",
            (now, source_id),
        )
        conn.commit()
    except Exception as exc:
        duration = int(time.time() - start_ts)
        err_text = str(exc)
        if run_id is None:
            source = conn.execute("SELECT * FROM source_accounts WHERE id = ?", (source_id,)).fetchone()
            local_account_id = source["local_account_id"] if source else 0
            conn.execute(
                """
                INSERT INTO source_runs
                (source_id, local_account_id, status, trigger_type, started_at, finished_at, duration_seconds, exit_code, log_path, error_message, command_redacted)
                VALUES (?, ?, 'fail', ?, ?, ?, ?, 1, ?, ?, '')
                """,
                (
                    source_id,
                    local_account_id,
                    trigger_type,
                    utcnow_iso(),
                    utcnow_iso(),
                    duration,
                    log_file_path,
                    err_text,
                ),
            )
        else:
            conn.execute(
                """
                UPDATE source_runs
                SET status = 'fail', finished_at = ?, duration_seconds = ?, exit_code = 1, error_message = ?
                WHERE id = ?
                """,
                (utcnow_iso(), duration, err_text, run_id),
            )
        conn.commit()
    finally:
        conn.close()
        with running_sources_lock:
            running_sources.discard(source_id)


def bootstrap_once():
    global bootstrapped
    if bootstrapped:
        return
    with bootstrap_lock:
        if bootstrapped:
            return
        init_db()
        ensure_admin()
        mark_orphan_runs()
        bootstrapped = True


def mark_orphan_runs():
    """Execuções 'running' de um processo anterior do painel nunca vão terminar."""
    conn = db_connect()
    conn.execute(
        """
        UPDATE source_runs
        SET status = 'fail', finished_at = ?, error_message = 'Interrompida: o painel reiniciou durante a execução'
        WHERE status = 'running'
        """,
        (utcnow_iso(),),
    )
    conn.commit()
    conn.close()


def start_scheduler_safe():
    """Sobe o scheduler fora do import do modulo.

    Se scheduler.start() roda durante o import de app.py, a thread do APScheduler
    tenta reconstituir os jobs (cujo func_ref aponta para "app:...") e trava no
    lock de import, enquanto a MainThread trava esperando o jobstore -> deadlock
    e o gunicorn nunca termina de carregar a app.
    """
    with scheduler_boot_lock:
        if scheduler_started:
            return
        try:
            start_scheduler_once()
        except Exception:
            app.logger.exception("falha ao iniciar o scheduler")


@app.before_request
def bootstrap():
    bootstrap_once()
    if not scheduler_started:
        start_scheduler_safe()


bootstrap_once()
threading.Timer(5, start_scheduler_safe).start()


@app.get("/login")
def login():
    if session.get("admin_id"):
        return redirect(url_for("index"))
    return render_template("login.html")


@app.post("/login")
def login_submit():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    conn = get_db()
    user = conn.execute("SELECT * FROM admins WHERE username = ?", (username,)).fetchone()
    if user and check_password_hash(user["password_hash"], password):
        session["admin_id"] = user["id"]
        session["admin_user"] = user["username"]
        return redirect(url_for("index"))
    flash("Credenciais inválidas", "error")
    return redirect(url_for("login"))


@app.post("/admin/password")
@login_required
def change_admin_password():
    db = get_db()
    admin = db.execute("SELECT * FROM admins WHERE id = ?", (session["admin_id"],)).fetchone()
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    if admin is None or not check_password_hash(admin["password_hash"], current):
        flash("Senha atual incorreta", "error")
        return back()
    if new != request.form.get("confirm_password", ""):
        flash("A confirmação não confere com a nova senha", "error")
        return back()
    if len(new) < 12:
        flash("A nova senha deve ter no mínimo 12 caracteres", "error")
        return back()
    db.execute("UPDATE admins SET password_hash = ? WHERE id = ?", (generate_password_hash(new), admin["id"]))
    db.commit()
    flash("Senha do painel alterada", "success")
    return back()


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.errorhandler(ValueError)
def handle_value_error(exc):
    flash(str(exc), "error")
    if session.get("admin_id"):
        return back()
    return redirect(url_for("login"))


@app.errorhandler(RuntimeError)
def handle_runtime_error(exc):
    flash(str(exc), "error")
    if session.get("admin_id"):
        return back()
    return redirect(url_for("login"))


@app.errorhandler(sqlite3.IntegrityError)
def handle_db_integrity_error(_exc):
    flash("Registro duplicado ou inválido para esta operação", "error")
    if session.get("admin_id"):
        return back()
    return redirect(url_for("login"))


def load_domains(db):
    rows = db.execute("SELECT * FROM domains ORDER BY name").fetchall()
    return [dict(r) for r in rows]


def build_overview(db):
    accounts_raw = db.execute(
        """
        SELECT a.*,
          (SELECT COUNT(*) FROM source_accounts s WHERE s.local_account_id = a.id) AS source_count
        FROM local_accounts a
        ORDER BY a.email
        """
    ).fetchall()
    last_sync_rows = db.execute(
        """
        SELECT s.local_account_id, MAX(r.finished_at) AS last_sync
        FROM source_runs r
        JOIN source_accounts s ON s.id = r.source_id
        WHERE r.finished_at IS NOT NULL
        GROUP BY s.local_account_id
        """
    ).fetchall()
    last_sync_map = {row["local_account_id"]: row["last_sync"] for row in last_sync_rows}

    accounts = []
    for row in accounts_raw:
        a = dict(row)
        a.pop("password_hash", None)
        a.pop("password_encrypted", None)  # nunca vai para o frontend
        a["local_part"], _, a["domain"] = a["email"].partition("@")
        a["domain"] = a["domain"].lower()
        a["maildir_bytes"] = maildir_size_bytes(a["email"])
        a["maildir_size"] = _format_bytes(a["maildir_bytes"])
        raw_sync = last_sync_map.get(a["id"])
        a["last_sync"] = _fmt_brt(raw_sync) if raw_sync else None
        a["created_at_fmt"] = _fmt_brt(a.get("created_at"))
        accounts.append(a)

    domains = load_domains(db)
    known = {d["name"] for d in domains}
    # contas de domínios não cadastrados continuam aparecendo
    for extra in sorted({a["domain"] for a in accounts} - known):
        domains.append({"id": None, "name": extra, "label": "", "notes": "", "created_at": None})
    for d in domains:
        d["accounts"] = [a for a in accounts if a["domain"] == d["name"]]
        d["count"] = len(d["accounts"])
        d["active"] = sum(1 for a in d["accounts"] if a["enabled"])
        sizes = [a["maildir_bytes"] for a in d["accounts"]]
        d["size_bytes"] = sum(v for v in sizes if v) if sizes else 0
        d["size_partial"] = any(v is None for v in sizes)
    return accounts, domains


def load_sources(db):
    sources_raw = db.execute(
        """
        SELECT s.*, a.email AS local_email,
          (
            SELECT status FROM source_runs r
            WHERE r.source_id = s.id
            ORDER BY r.started_at DESC
            LIMIT 1
          ) AS last_status
        FROM source_accounts s
        JOIN local_accounts a ON a.id = s.local_account_id
        ORDER BY s.id DESC
        """
    ).fetchall()
    sources = []
    for row in sources_raw:
        src = dict(row)
        src.pop("password1_encrypted", None)  # never send to frontend
        if src.get("last_sync_at"):
            src["last_sync_at"] = _fmt_brt(src["last_sync_at"])
        job = scheduler.get_job(scheduler_job_id(src["id"]))
        src["next_run"] = _fmt_brt(job.next_run_time.isoformat()) if job and job.next_run_time else None
        sources.append(src)
    return sources


@app.context_processor
def inject_brand():
    """Nome e logo do painel (também na tela de login)."""
    logo = BRAND_LOGO
    if not logo.startswith(("http://", "https://", "/")):
        logo = url_for("static", filename=logo)
    return {"brand": {"name": BRAND_NAME, "owner": BRAND_OWNER, "logo": logo}}


@app.context_processor
def inject_nav():
    """Domínios na barra lateral de todas as páginas logadas."""
    if not session.get("admin_id"):
        return {}
    db = get_db()
    rows = db.execute(
        """
        SELECT d.name, d.label,
          (SELECT COUNT(*) FROM local_accounts a WHERE lower(substr(a.email, instr(a.email, '@') + 1)) = d.name) AS n
        FROM domains d ORDER BY d.name
        """
    ).fetchall()
    return {
        "nav_domains": [dict(r) for r in rows],
        "public_imap": {"host": PUBLIC_IMAP_HOST, "imap": PUBLIC_IMAP_PORT, "smtp": PUBLIC_SMTP_PORT},
    }


@app.get("/")
@login_required
def index():
    return render_overview(None)


@app.get("/dominio/<name>")
@login_required
def domain_page(name):
    return render_overview(name.lower())


def render_overview(selected):
    db = get_db()
    accounts, domains = build_overview(db)
    if selected and selected not in {d["name"] for d in domains}:
        abort(404)
    shown = [d for d in domains if d["name"] == selected] if selected else domains
    totals = {
        "domains": len(domains),
        "accounts": len(accounts),
        "active": sum(1 for a in accounts if a["enabled"]),
        "size_bytes": sum(d["size_bytes"] for d in domains),
        "sources": sum(a["source_count"] for a in accounts),
    }
    return render_template(
        "index.html",
        accounts=accounts,
        domains=domains,
        shown=shown,
        selected=selected,
        totals=totals,
        sources=load_sources(db),
        active="domain" if selected else "overview",
        active_domain=selected,
    )


@app.get("/logs")
@login_required
def logs_page():
    db = get_db()
    runs_raw = db.execute(
        """
        SELECT r.*, s.source_name, s.host1, a.email AS local_email
        FROM source_runs r
        JOIN source_accounts s ON s.id = r.source_id
        JOIN local_accounts a ON a.id = r.local_account_id
        ORDER BY r.started_at DESC
        LIMIT 200
        """
    ).fetchall()
    runs = [dict(row) for row in runs_raw]
    for r in runs:
        if r.get("started_at"):
            r["started_at_fmt"] = _fmt_brt(r["started_at"])
        else:
            r["started_at_fmt"] = "—"
    return render_template("logs.html", runs=runs, active="logs")


@app.post("/accounts")
@login_required
def create_account():
    email = request.form.get("email", "").strip().lower()
    if not email:
        local_part = request.form.get("local_part", "").strip().lower()
        domain = request.form.get("domain", "").strip().lower()
        if not LOCAL_PART_RE.match(local_part):
            raise ValueError("Nome da caixa inválido: use letras, números, ponto, hífen ou sublinhado")
        email = f"{local_part}@{domain}"
    validate_email(email)
    db = get_db()
    if db.execute("SELECT 1 FROM domains WHERE name = ?", (email_domain(email),)).fetchone() is None:
        raise ValueError(f"O domínio {email_domain(email)} não está cadastrado. Cadastre-o em Domínios primeiro.")
    password = generate_password()
    password_hash = generate_sha512_crypt_hash(password)
    password_encrypted = encrypt_secret(password)

    ensure_maildir(email)

    now = utcnow_iso()
    db.execute(
        """
        INSERT INTO local_accounts (email, password_hash, password_encrypted, enabled, created_at, updated_at, last_password_reset_at)
        VALUES (?, ?, ?, 1, ?, ?, ?)
        """,
        (email, password_hash, password_encrypted, now, now, now),
    )
    sync_dovecot_users_file_or_rollback(db, email=email, password=password)
    flash(f"Conta criada: {email}. Senha (mostrar 1x): {password}", "success")
    return back()


@app.post("/accounts/<int:account_id>/reset-password")
@login_required
def reset_account_password(account_id):
    db = get_db()
    account = db.execute("SELECT * FROM local_accounts WHERE id = ?", (account_id,)).fetchone()
    if account is None:
        flash("Conta não encontrada", "error")
        return back()
    password = generate_password()
    password_hash = generate_sha512_crypt_hash(password)
    password_encrypted = encrypt_secret(password)
    now = utcnow_iso()
    db.execute(
        """
        UPDATE local_accounts
        SET password_hash = ?, password_encrypted = ?, updated_at = ?, last_password_reset_at = ?
        WHERE id = ?
        """,
        (password_hash, password_encrypted, now, now, account_id),
    )
    sync_dovecot_users_file_or_rollback(db, email=account["email"], password=password)
    flash(f"Senha resetada para {account['email']}. Senha (mostrar 1x): {password}", "success")
    return back()


@app.post("/accounts/<int:account_id>/set-password")
@login_required
def set_account_password(account_id):
    db = get_db()
    account = db.execute("SELECT * FROM local_accounts WHERE id = ?", (account_id,)).fetchone()
    if account is None:
        flash("Conta não encontrada", "error")
        return back()
    password = request.form.get("new_password", "")
    validate_local_password(password)
    password_hash = generate_sha512_crypt_hash(password)
    password_encrypted = encrypt_secret(password)
    now = utcnow_iso()
    db.execute(
        """
        UPDATE local_accounts
        SET password_hash = ?, password_encrypted = ?, updated_at = ?, last_password_reset_at = ?
        WHERE id = ?
        """,
        (password_hash, password_encrypted, now, now, account_id),
    )
    sync_dovecot_users_file_or_rollback(db, email=account["email"], password=password)
    flash(f"Senha alterada manualmente para {account['email']}", "success")
    return back()


@app.post("/accounts/<int:account_id>/toggle")
@login_required
def toggle_account(account_id):
    db = get_db()
    account = db.execute("SELECT * FROM local_accounts WHERE id = ?", (account_id,)).fetchone()
    if account is None:
        flash("Conta não encontrada", "error")
        return back()
    new_enabled = 0 if account["enabled"] else 1
    db.execute(
        "UPDATE local_accounts SET enabled = ?, updated_at = ? WHERE id = ?",
        (new_enabled, utcnow_iso(), account_id),
    )
    sync_dovecot_users_file_or_rollback(db)
    state = "ativada" if new_enabled else "desativada"
    flash(f"Conta {account['email']} {state}", "success")
    return back()


@app.post("/accounts/<int:account_id>/delete")
@login_required
def delete_account(account_id):
    db = get_db()
    account = db.execute("SELECT * FROM local_accounts WHERE id = ?", (account_id,)).fetchone()
    if account is None:
        flash("Conta não encontrada", "error")
        return back()
    db.execute("DELETE FROM local_accounts WHERE id = ?", (account_id,))
    sync_dovecot_users_file_or_rollback(db)
    flash(f"Conta removida do painel: {account['email']} (Maildir preservado)", "success")
    return back()


@app.post("/sources")
@login_required
def create_source():
    db = get_db()
    local_account_id = int(request.form.get("local_account_id"))
    source_name = request.form.get("source_name", "").strip() or "source"
    host1 = request.form.get("host1", "").strip()
    port1 = int(request.form.get("port1", "993") or "993")
    security1 = request.form.get("security1", "ssl").strip().lower()
    user1 = request.form.get("user1", "").strip()
    password1 = request.form.get("password1", "")
    include_folders = request.form.get("include_folders", "")
    exclude_folders = request.form.get("exclude_folders", "")
    extra_args = request.form.get("extra_args", "")
    schedule_enabled = 1 if request.form.get("schedule_enabled") == "on" else 0
    schedule_mode = request.form.get("schedule_mode", "interval").strip().lower()
    schedule_value = request.form.get("schedule_value", "360").strip()

    validate_extra_args(extra_args)
    if schedule_mode == "cron":
        CronTrigger.from_crontab(schedule_value)
    else:
        if int(schedule_value or "360") < 1:
            raise ValueError("Intervalo em minutos deve ser >= 1")

    db.execute(
        """
        INSERT INTO source_accounts
        (local_account_id, source_name, host1, port1, security1, user1, password1_encrypted,
         include_folders, exclude_folders, extra_args, schedule_enabled, schedule_mode, schedule_value)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            local_account_id,
            source_name,
            host1,
            port1,
            security1,
            user1,
            encrypt_secret(password1),
            include_folders,
            exclude_folders,
            extra_args,
            schedule_enabled,
            schedule_mode,
            schedule_value,
        ),
    )
    db.commit()
    source_id = db.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
    sync_scheduler_for_source(source_id)
    flash("Source IMAP criada", "success")
    return back()


@app.post("/sources/<int:source_id>/update")
@login_required
def update_source(source_id):
    db = get_db()
    source = db.execute("SELECT * FROM source_accounts WHERE id = ?", (source_id,)).fetchone()
    if source is None:
        flash("Source não encontrada", "error")
        return back()

    source_name = request.form.get("source_name", "").strip() or source["source_name"]
    host1 = request.form.get("host1", "").strip()
    port1 = int(request.form.get("port1", "993") or "993")
    security1 = request.form.get("security1", "ssl").strip().lower()
    user1 = request.form.get("user1", "").strip()
    include_folders = request.form.get("include_folders", "")
    exclude_folders = request.form.get("exclude_folders", "")
    extra_args = request.form.get("extra_args", "")
    schedule_enabled = 1 if request.form.get("schedule_enabled") == "on" else 0
    schedule_mode = request.form.get("schedule_mode", "interval").strip().lower()
    schedule_value = request.form.get("schedule_value", "360").strip()

    validate_extra_args(extra_args)
    if schedule_mode == "cron":
        CronTrigger.from_crontab(schedule_value)
    else:
        if int(schedule_value or "360") < 1:
            raise ValueError("Intervalo em minutos deve ser >= 1")

    password1 = request.form.get("password1", "")
    password_enc = source["password1_encrypted"] if not password1 else encrypt_secret(password1)

    db.execute(
        """
        UPDATE source_accounts
        SET source_name = ?, host1 = ?, port1 = ?, security1 = ?, user1 = ?, password1_encrypted = ?,
            include_folders = ?, exclude_folders = ?, extra_args = ?, schedule_enabled = ?, schedule_mode = ?, schedule_value = ?
        WHERE id = ?
        """,
        (
            source_name,
            host1,
            port1,
            security1,
            user1,
            password_enc,
            include_folders,
            exclude_folders,
            extra_args,
            schedule_enabled,
            schedule_mode,
            schedule_value,
            source_id,
        ),
    )
    db.commit()
    sync_scheduler_for_source(source_id)
    flash("Source atualizada", "success")
    return back()


@app.post("/sources/<int:source_id>/toggle-schedule")
@login_required
def toggle_source_schedule(source_id):
    db = get_db()
    source = db.execute("SELECT * FROM source_accounts WHERE id = ?", (source_id,)).fetchone()
    if source is None:
        flash("Source não encontrada", "error")
        return back()
    new_enabled = 0 if source["schedule_enabled"] else 1
    db.execute(
        "UPDATE source_accounts SET schedule_enabled = ? WHERE id = ?",
        (new_enabled, source_id),
    )
    db.commit()
    sync_scheduler_for_source(source_id)
    flash("Schedule atualizado", "success")
    return back()


@app.post("/sources/<int:source_id>/import-now")
@login_required
def import_now(source_id):
    queued = schedule_import_async(source_id, "manual")
    if queued:
        flash("Importação iniciada", "success")
    else:
        flash("Já existe uma importação em execução para essa source", "error")
    return back()


@app.post("/sources/<int:source_id>/delete")
@login_required
def delete_source(source_id):
    db = get_db()
    source = db.execute("SELECT * FROM source_accounts WHERE id = ?", (source_id,)).fetchone()
    if source is None:
        flash("Source não encontrada", "error")
        return back()
    db.execute("DELETE FROM source_accounts WHERE id = ?", (source_id,))
    db.commit()
    job = scheduler.get_job(scheduler_job_id(source_id))
    if job:
        scheduler.remove_job(job.id)
    flash("Source removida", "success")
    return back()


@app.get("/runs/<int:run_id>/log")
@login_required
def run_log(run_id):
    db = get_db()
    run = db.execute("SELECT * FROM source_runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        return Response("run not found\n", mimetype="text/plain", status=404)
    log_path = Path(run["log_path"])
    if not log_path.exists():
        return Response("log file not found\n", mimetype="text/plain", status=404)
    content = log_path.read_text(encoding="utf-8", errors="replace")
    return Response(content, mimetype="text/plain")


@app.post("/accounts/<int:account_id>/validate-credentials")
@login_required
def validate_credentials(account_id):
    db = get_db()
    account = db.execute("SELECT * FROM local_accounts WHERE id = ?", (account_id,)).fetchone()
    if account is None:
        flash("Conta não encontrada", "error")
        return back()
    password = request.form.get("validate_password", "")
    if not password:
        flash("Informe a senha para validação", "error")
        return back()
    try:
        # Always rebuild users file before testing to avoid stale/truncated legacy lines.
        rebuild_dovecot_users_file(db)

        validate_sha512_crypt_hash(account["password_hash"])
        local_hash_matches = sha512_crypt.verify(password, account["password_hash"])
        if not local_hash_matches:
            flash(
                "Senha informada não confere com o hash salvo no painel (DB). "
                "Use Alterar senha/Reset e tente novamente.",
                "error",
            )
            return back()

        client = docker.from_env()
        container = get_running_container(client, DOVECOT_IMAP_HOST, wait_timeout=45)
        auth_code, output = exec_text(
            container, ["doveadm", "auth", "test", account["email"], password]
        )
        output = output.replace(password, "***")
        if auth_code == 0:
            flash(f"Credenciais válidas para {account['email']}. {output[:220]}", "success")
        else:
            pw_code, pw_output = exec_text(
                container,
                [
                    "doveadm",
                    "pw",
                    "-t",
                    f"{{SHA512-CRYPT}}{account['password_hash']}",
                    "-p",
                    password,
                ],
            )
            # Read the mounted users file from the panel container instead of relying on grep in dovecot image.
            users_line_found = False
            users_line_preview = ""
            users_hash_match = False
            users_hash_len = 0
            if DOVECOT_USERS_FILE.exists():
                for line in DOVECOT_USERS_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith(f"{account['email']}:"):
                        users_line_found = True
                        users_line_preview = line[:120]
                        stored = line.split(":", 1)[1].strip() if ":" in line else ""
                        prefix = "{SHA512-CRYPT}"
                        if stored.startswith(prefix):
                            file_hash = stored[len(prefix) :]
                            users_hash_len = len(file_hash)
                            users_hash_match = file_hash == account["password_hash"]
                        break

            conf_code, conf_output = exec_text(container, ["doveconf", "-n"])
            passdb_hint = ""
            if conf_output:
                for line in conf_output.splitlines():
                    stripped = line.strip()
                    if "passdb" in stripped or "passwd_file_path" in stripped:
                        passdb_hint = f"{passdb_hint} {stripped}".strip()
            diagnostics = []
            diagnostics.append(
                "hash-test-ok" if pw_code == 0 else f"hash-test-fail({pw_code})"
            )
            diagnostics.append(
                "user-line-found" if users_line_found else "user-line-missing"
            )
            if users_line_found:
                diagnostics.append(
                    "users-hash-match" if users_hash_match else "users-hash-mismatch"
                )
                if users_hash_len:
                    diagnostics.append(f"users-hash-len={users_hash_len}")
            if users_line_preview:
                diagnostics.append(f"users-hit={users_line_preview}")
            if pw_output:
                diagnostics.append(f"pw-test={pw_output[:120]}")
            if conf_code == 0 and passdb_hint:
                diagnostics.append(f"passdb={passdb_hint[:180]}")
            if "passdb static {" in conf_output:
                diagnostics.append("passdb-static-detected")
            flash(
                f"Falha no Dovecot para {account['email']} mesmo com hash local válido. "
                f"Verifique montagem de /etc/dovecot/users e config passdb. "
                f"{output[:180]} | {'; '.join(diagnostics)}",
                "error",
            )
    except (APIError, NotFound, Exception) as exc:
        flash(f"Erro ao validar credenciais: {exc}", "error")
    return back()


@app.post("/accounts/<int:account_id>/webmail-login")
@login_required
def webmail_login(account_id):
    db = get_db()
    account = db.execute("SELECT * FROM local_accounts WHERE id = ?", (account_id,)).fetchone()
    if account is None:
        flash("Conta não encontrada", "error")
        return back()
    if not account["enabled"]:
        flash("Ative a conta antes de abrir o webmail", "error")
        return back()
    token = issue_roundcube_autologin_token(db, account_id)
    base_url = ROUND_CUBE_PROD_URL.rstrip("/") or ROUND_CUBE_TEST_URL.rstrip("/")
    return redirect(f"{base_url}/?{urlencode({'_autologin': token})}")


@app.post("/internal/roundcube/autologin")
def roundcube_autologin_exchange():
    token = request.form.get("token", "")
    signature = request.headers.get("X-Autologin-Signature", "")
    if not token or not MASTER_KEY:
        return json_response({"ok": False, "error": "missing token"}, status=400)
    expected = roundcube_autologin_signature(token)
    if not hmac.compare_digest(signature, expected):
        return json_response({"ok": False, "error": "invalid signature"}, status=403)

    db = get_db()
    now = datetime.now(timezone.utc)
    row = db.execute(
        """
        SELECT t.*, a.email, a.password_encrypted, a.enabled
        FROM roundcube_autologin_tokens t
        JOIN local_accounts a ON a.id = t.local_account_id
        WHERE t.token_hash = ?
        """,
        (token_hash(token),),
    ).fetchone()
    if row is None or row["used_at"] is not None or not row["enabled"]:
        return json_response({"ok": False, "error": "invalid token"}, status=404)
    expires = datetime.fromisoformat(row["expires_at"])
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires < now:
        return json_response({"ok": False, "error": "expired token"}, status=410)

    db.execute(
        "UPDATE roundcube_autologin_tokens SET used_at = ? WHERE token_hash = ?",
        (now.isoformat(timespec="seconds"), row["token_hash"]),
    )
    db.commit()
    return json_response(
        {
            "ok": True,
            "email": row["email"],
            "password": decrypt_secret(row["password_encrypted"]),
        }
    )


# ══════════════════════════════════════════════════════════════ Domínios


@app.get("/dominios")
@login_required
def domains_page():
    db = get_db()
    _accounts, domains = build_overview(db)
    return render_template("domains.html", domains=domains, active="domains")


@app.post("/dominios")
@login_required
def create_domain():
    name = request.form.get("name", "").strip().lower().rstrip(".")
    if name.startswith("@"):
        name = name[1:]
    validate_domain_name(name)
    db = get_db()
    db.execute(
        "INSERT INTO domains (name, label, notes, created_at) VALUES (?, ?, ?, ?)",
        (name, request.form.get("label", "").strip(), request.form.get("notes", "").strip(), utcnow_iso()),
    )
    db.commit()
    write_local_domains_file(db)
    flash(f"Domínio {name} cadastrado. Confira o DNS antes de criar as caixas.", "success")
    return redirect(url_for("domains_page"))


@app.post("/dominios/<int:domain_id>/update")
@login_required
def update_domain(domain_id):
    db = get_db()
    db.execute(
        "UPDATE domains SET label = ?, notes = ? WHERE id = ?",
        (request.form.get("label", "").strip(), request.form.get("notes", "").strip(), domain_id),
    )
    db.commit()
    flash("Domínio atualizado", "success")
    return back("domains_page")


@app.post("/dominios/<int:domain_id>/delete")
@login_required
def delete_domain(domain_id):
    db = get_db()
    row = db.execute("SELECT * FROM domains WHERE id = ?", (domain_id,)).fetchone()
    if row is None:
        abort(404)
    in_use = db.execute(
        "SELECT COUNT(*) AS n FROM local_accounts WHERE lower(email) LIKE ?", (f"%@{row['name']}",)
    ).fetchone()["n"]
    if in_use:
        raise ValueError(f"{row['name']} ainda tem {in_use} conta(s). Remova as contas antes de excluir o domínio.")
    db.execute("DELETE FROM domains WHERE id = ?", (domain_id,))
    db.commit()
    write_local_domains_file(db)
    flash(f"Domínio {row['name']} removido", "success")
    return redirect(url_for("domains_page"))


def _dns_query(resolver, name, rtype):
    try:
        return [r.to_text() for r in resolver.resolve(name, rtype)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except Exception:
        return None


def _txt_join(record):
    # "parte1" "parte2" -> parte1parte2
    return "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', record)) or record


@app.get("/dominios/<int:domain_id>/dns")
@login_required
def domain_dns(domain_id):
    db = get_db()
    row = db.execute("SELECT * FROM domains WHERE id = ?", (domain_id,)).fetchone()
    if row is None:
        abort(404)
    name = row["name"]
    resolver = dns.resolver.Resolver()
    resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    resolver.timeout = 3
    resolver.lifetime = 6

    checks = []

    def add(key, label, status, detail, hint=""):
        checks.append({"key": key, "label": label, "status": status, "detail": detail, "hint": hint})

    mx = _dns_query(resolver, name, "MX")
    if mx is None:
        add("mx", "Recebimento (MX)", "warn", "Falha ao consultar o DNS")
    elif not mx:
        add("mx", "Recebimento (MX)", "missing", "Sem registro MX", "Ative o Email Routing na Cloudflare e aponte o catch-all para o Worker mailin-inbound.")
    else:
        hosts = sorted(m.split()[-1].rstrip(".") for m in mx)
        cf = all(h.endswith("mx.cloudflare.net") for h in hosts)
        add("mx", "Recebimento (MX)", "ok" if cf else "warn", ", ".join(hosts),
            "" if cf else "O MX não aponta para a Cloudflare: o e-mail não chega a este servidor.")

    txt = _dns_query(resolver, name, "TXT") or []
    spf = [_txt_join(t) for t in txt if _txt_join(t).lower().startswith("v=spf1")]
    if len(spf) > 1:
        add("spf", "SPF", "warn", " | ".join(spf), "Há mais de um SPF: junte-os num registro só.")
    elif spf:
        add("spf", "SPF", "ok", spf[0])
    else:
        add("spf", "SPF", "missing", "Sem SPF na raiz do domínio")

    dmarc = [_txt_join(t) for t in (_dns_query(resolver, f"_dmarc.{name}", "TXT") or [])]
    dmarc = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
    add("dmarc", "DMARC", "ok" if dmarc else "missing", dmarc[0] if dmarc else "Sem _dmarc",
        "" if dmarc else 'Crie TXT _dmarc com "v=DMARC1; p=none".')

    dkim = _dns_query(resolver, f"resend._domainkey.{name}", "TXT") or []
    add("dkim", "Assinatura de envio (DKIM Resend)", "ok" if dkim else "missing",
        "resend._domainkey publicado" if dkim else "Sem resend._domainkey",
        "" if dkim else "Adicione o domínio no Resend e publique os registros que ele pedir.")

    bounce = _dns_query(resolver, f"send.{name}", "MX") or []
    add("bounce", "Retorno de envio (send.)", "ok" if bounce else "missing",
        ", ".join(b.split()[-1].rstrip(".") for b in bounce) if bounce else "Sem MX em send.",
        "" if bounce else "Registro MX do subdomínio send, pedido pelo Resend.")

    summary = "ok" if all(c["status"] == "ok" for c in checks) else (
        "missing" if any(c["status"] == "missing" and c["key"] in {"mx", "dkim"} for c in checks) else "warn")
    return json_response({"domain": name, "summary": summary, "checks": checks})


# ══════════════════════════════════════════════════════════════ Caixa de e-mail (somente leitura)


def _imap_utf7_decode(name):
    """Nome de pasta IMAP (UTF-7 modificado, RFC 3501) -> texto."""
    out, i = [], 0
    while i < len(name):
        if name[i] == "&":
            j = name.find("-", i)
            if j == -1:
                out.append(name[i:])
                break
            chunk = name[i + 1 : j]
            if not chunk:
                out.append("&")
            else:
                import base64

                b64 = chunk.replace(",", "/")
                b64 += "=" * (-len(b64) % 4)
                try:
                    out.append(base64.b64decode(b64).decode("utf-16-be"))
                except Exception:
                    out.append(name[i : j + 1])
            i = j + 1
        else:
            out.append(name[i])
            i += 1
    return "".join(out)


def _imap_quote(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


FOLDER_LABELS = {
    "inbox": "Caixa de entrada", "sent": "Enviados", "sent items": "Enviados", "sent messages": "Enviados",
    "drafts": "Rascunhos", "trash": "Lixeira", "deleted items": "Lixeira", "junk": "Spam", "spam": "Spam",
    "archive": "Arquivo", "outbox": "Caixa de saída",
}
FOLDER_ORDER = ["inbox", "drafts", "sent", "archive", "junk", "trash"]


def _folder_kind(raw, flags):
    f = flags.lower()
    for flag, kind in (("\\sent", "sent"), ("\\drafts", "drafts"), ("\\trash", "trash"), ("\\junk", "junk"), ("\\archive", "archive")):
        if flag in f:
            return kind
    leaf = raw.split("/")[-1].split(".")[-1].lower()
    if raw.upper() == "INBOX":
        return "inbox"
    return {"sent items": "sent", "sent messages": "sent", "deleted items": "trash", "spam": "junk"}.get(leaf, leaf if leaf in FOLDER_ORDER else "folder")


class MailboxSession:
    def __init__(self, account):
        self.account = account
        self.conn = imaplib.IMAP4(DOVECOT_IMAP_HOST, DOVECOT_IMAP_PORT, timeout=25)

    def __enter__(self):
        try:
            self.conn.login(self.account["email"], decrypt_secret(self.account["password_encrypted"]))
        except imaplib.IMAP4.error as exc:
            self._close()
            raise RuntimeError(f"O Dovecot recusou o login de {self.account['email']}: {exc}") from exc
        return self

    def __exit__(self, *_exc):
        self._close()

    def _close(self):
        try:
            self.conn.logout()
        except Exception:
            pass

    def folders(self):
        typ, data = self.conn.list()
        folders = []
        for line in data or []:
            if not line:
                continue
            text = line.decode("utf-8", errors="replace") if isinstance(line, bytes) else str(line)
            m = re.match(r'\((?P<flags>[^)]*)\) (?P<delim>"[^"]*"|NIL) (?P<name>.+)$', text)
            if not m:
                continue
            raw = m.group("name").strip()
            if raw.startswith('"') and raw.endswith('"'):
                raw = raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
            if "\\noselect" in m.group("flags").lower():
                continue
            kind = _folder_kind(raw, m.group("flags"))
            display = _imap_utf7_decode(raw)
            label = "Caixa de entrada" if raw.upper() == "INBOX" else FOLDER_LABELS.get(display.lower(), display)
            folders.append({"raw": raw, "label": label, "kind": kind})
        folders.sort(key=lambda f: (FOLDER_ORDER.index(f["kind"]) if f["kind"] in FOLDER_ORDER else 99, f["label"].lower()))
        return folders

    def select(self, folder):
        typ, data = self.conn.select(_imap_quote(folder), readonly=True)
        if typ != "OK":
            raise RuntimeError(f"Pasta indisponível: {_imap_utf7_decode(folder)}")
        return int((data or [b"0"])[0] or 0)

    def search(self, query):
        if not query:
            typ, data = self.conn.uid("SEARCH", None, "ALL")
        elif query.isascii():
            q = _imap_quote(query)
            typ, data = self.conn.uid("SEARCH", None, "OR", "FROM", q, "SUBJECT", q)
        else:
            self.conn.literal = query.encode("utf-8")
            typ, data = self.conn.uid("SEARCH", "CHARSET", "UTF-8", "SUBJECT")
        if typ != "OK":
            return []
        return [int(u) for u in (data[0] or b"").split()]

    def headers(self, uids):
        if not uids:
            return []
        typ, data = self.conn.uid(
            "FETCH", ",".join(str(u) for u in uids),
            "(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE CONTENT-TYPE)])",
        )
        parser = email.parser.BytesHeaderParser(policy=email.policy.default)
        out = {}
        for item in data or []:
            if not isinstance(item, tuple):
                continue
            meta = item[0].decode("utf-8", errors="replace")
            uid = re.search(r"UID (\d+)", meta)
            if not uid:
                continue
            size = re.search(r"RFC822\.SIZE (\d+)", meta)
            flags = re.search(r"FLAGS \(([^)]*)\)", meta)
            h = parser.parsebytes(item[1] or b"")
            out[int(uid.group(1))] = {
                "uid": int(uid.group(1)),
                "from": _addr_display(h.get("from")),
                "to": _addr_display(h.get("to")),
                "subject": _safe_header(h.get("subject")) or "(sem assunto)",
                "date": _date_display(h.get("date")),
                "size": int(size.group(1)) if size else 0,
                "seen": bool(flags and "\\Seen" in flags.group(1)),
                "flagged": bool(flags and "\\Flagged" in flags.group(1)),
                "multipart": "multipart/mixed" in str(h.get("content-type", "")).lower(),
            }
        return [out[u] for u in uids if u in out]

    def raw_message(self, uid):
        typ, data = self.conn.uid("FETCH", str(uid), "(BODY.PEEK[])")
        for item in data or []:
            if isinstance(item, tuple):
                return item[1]
        raise RuntimeError("Mensagem não encontrada")


def _safe_header(value):
    try:
        return str(value or "").strip()
    except Exception:
        return ""


def _addr_display(value):
    if value is None:
        return ""
    try:
        addrs = value.addresses
        parts = [a.display_name or a.addr_spec for a in addrs]
        return ", ".join(p for p in parts if p)
    except Exception:
        return _safe_header(value)


def _date_display(value):
    try:
        dt = value.datetime
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        local = dt.astimezone(BRT)
        today = datetime.now(BRT).date()
        if local.date() == today:
            return local.strftime("%H:%M")
        if local.year == today.year:
            return local.strftime("%d/%m %H:%M")
        return local.strftime("%d/%m/%Y")
    except Exception:
        return _safe_header(value)[:16]


def _get_account_or_404(account_id):
    account = get_db().execute("SELECT * FROM local_accounts WHERE id = ?", (account_id,)).fetchone()
    if account is None:
        abort(404)
    return account


def _render_message(raw, allow_remote):
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    body = msg.get_body(preferencelist=("html", "plain"))
    html_doc, text = None, None
    if body is not None:
        try:
            content = body.get_content()
        except Exception:
            content = (body.get_payload(decode=True) or b"").decode("utf-8", errors="replace")
        if body.get_content_type() == "text/html":
            # imagens embutidas (cid:) viram data: URI
            import base64

            for part in msg.walk():
                cid = (part.get("Content-ID") or "").strip("<> ")
                if cid and part.get_content_maintype() == "image":
                    payload = part.get_payload(decode=True) or b""
                    if len(payload) <= 3 * 1024 * 1024:
                        uri = f"data:{part.get_content_type()};base64,{base64.b64encode(payload).decode()}"
                        content = content.replace(f"cid:{cid}", uri)
            img_src = "data: https: http:" if allow_remote else "data:"
            csp = f"default-src 'none'; img-src {img_src}; style-src 'unsafe-inline'; font-src data:"
            html_doc = (
                f'<!doctype html><html><head><meta charset="utf-8">'
                f'<meta http-equiv="Content-Security-Policy" content="{csp}">'
                '<base target="_blank"><style>body{font:14px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;'
                'margin:0;padding:20px;color:#07111f;background:#fff;word-wrap:break-word}img{max-width:100%;height:auto}'
                'pre{white-space:pre-wrap}</style></head><body>' + content + "</body></html>"
            )
        else:
            text = content
    remote_images = bool(html_doc and re.search(r'<img[^>]+src=["\']?https?://', html_doc, re.I))
    attachments = []
    for idx, part in enumerate(msg.iter_attachments()):
        payload = part.get_payload(decode=True) or b""
        attachments.append({
            "index": idx,
            "filename": part.get_filename() or f"anexo-{idx + 1}",
            "type": part.get_content_type(),
            "size": len(payload),
        })
    return {
        "subject": _safe_header(msg.get("subject")) or "(sem assunto)",
        "from": _safe_header(msg.get("from")),
        "to": _safe_header(msg.get("to")),
        "cc": _safe_header(msg.get("cc")),
        "date": _date_display(msg.get("date")) if msg.get("date") else "",
        "date_full": _safe_header(msg.get("date")),
        "html": html_doc,
        "text": text,
        "remote_images": remote_images,
        "attachments": attachments,
    }


@app.get("/contas/<int:account_id>/caixa")
@login_required
def mailbox(account_id):
    account = _get_account_or_404(account_id)
    if not account["enabled"]:
        raise ValueError("Ative a conta antes de abrir a caixa")
    folder = request.args.get("pasta") or "INBOX"
    query = (request.args.get("q") or "").strip()
    page = max(1, int(request.args.get("p", "1") or 1))
    uid = request.args.get("uid", type=int)
    allow_remote = request.args.get("imagens") == "1"
    with MailboxSession(account) as mb:
        folders = mb.folders()
        total_folder = mb.select(folder)
        uids = sorted(mb.search(query), reverse=True)
        pages = max(1, (len(uids) + MAILBOX_PAGE_SIZE - 1) // MAILBOX_PAGE_SIZE)
        page = min(page, pages)
        chunk = uids[(page - 1) * MAILBOX_PAGE_SIZE : page * MAILBOX_PAGE_SIZE]
        messages = mb.headers(chunk)
        message = _render_message(mb.raw_message(uid), allow_remote) if uid else None
    current = next((f for f in folders if f["raw"] == folder), {"raw": folder, "label": _imap_utf7_decode(folder), "kind": "folder"})
    return render_template(
        "mailbox.html",
        account=dict(account, domain=email_domain(account["email"])),
        folders=folders,
        folder=current,
        total_folder=total_folder,
        query=query,
        page=page,
        pages=pages,
        found=len(uids),
        messages=messages,
        uid=uid,
        message=message,
        allow_remote=allow_remote,
        active_domain=email_domain(account["email"]),
    )


@app.get("/contas/<int:account_id>/caixa/eml")
@login_required
def mailbox_eml(account_id):
    account = _get_account_or_404(account_id)
    folder = request.args.get("pasta") or "INBOX"
    uid = request.args.get("uid", type=int) or abort(400)
    with MailboxSession(account) as mb:
        mb.select(folder)
        raw = mb.raw_message(uid)
    return Response(raw, mimetype="message/rfc822",
                    headers={"Content-Disposition": f'attachment; filename="mensagem-{uid}.eml"'})


@app.get("/contas/<int:account_id>/caixa/anexo")
@login_required
def mailbox_attachment(account_id):
    account = _get_account_or_404(account_id)
    folder = request.args.get("pasta") or "INBOX"
    uid = request.args.get("uid", type=int) or abort(400)
    n = request.args.get("n", type=int)
    with MailboxSession(account) as mb:
        mb.select(folder)
        raw = mb.raw_message(uid)
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    for idx, part in enumerate(msg.iter_attachments()):
        if idx == n:
            filename = (part.get_filename() or f"anexo-{idx + 1}").replace('"', "")
            from urllib.parse import quote

            return Response(
                part.get_payload(decode=True) or b"",
                mimetype="application/octet-stream",
                headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}"},
            )
    abort(404)


@app.post("/dovecot/reload")
@login_required
def dovecot_reload():
    try:
        client = docker.from_env()
        container = get_running_container(client, DOVECOT_IMAP_HOST, wait_timeout=45)
        result = container.exec_run(cmd=["doveadm", "reload"])
        if result.exit_code == 0:
            flash("Dovecot recarregado com sucesso", "success")
        else:
            output = (result.output or b"").decode("utf-8", errors="replace")
            flash(f"Falha no reload dovecot: {output[:300]}", "error")
    except Exception as exc:
        flash(f"Falha no reload dovecot: {exc}", "error")
    return back()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
