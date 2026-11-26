import os, smtplib
from flask import Flask, request, abort

app = Flask(__name__)
TOKEN = os.environ["INBOUND_TOKEN"]
DOVECOT_HOST = os.environ.get("DOVECOT_LMTP_HOST", "mailarchive_dovecot")
DOVECOT_PORT = int(os.environ.get("DOVECOT_LMTP_PORT", "31023"))
USERS_FILE = os.environ.get("USERS_FILE", "/data/users")


def known_users():
    users = set()
    try:
        with open(USERS_FILE) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or ":" not in line:
                    continue
                users.add(line.split(":", 1)[0].lower())
    except FileNotFoundError:
        pass
    return users


@app.get("/health")
def health():
    return {"ok": True, "known_users": len(known_users())}


@app.post("/inbound")
def inbound():
    if request.headers.get("Authorization", "") != f"Bearer {TOKEN}":
        abort(401)
    rcpt = (request.headers.get("X-Recipient") or request.args.get("to") or "").strip().lower()
    if not rcpt:
        return {"error": "missing recipient"}, 400
    if rcpt not in known_users():
        return {"error": f"unknown recipient: {rcpt}"}, 550
    raw = request.get_data()
    if not raw:
        return {"error": "empty body"}, 400
    try:
        client = smtplib.LMTP(DOVECOT_HOST, DOVECOT_PORT, timeout=30)
        try:
            refused = client.sendmail("", [rcpt], raw)
        finally:
            try:
                client.quit()
            except Exception:
                pass
    except Exception as e:
        return {"error": f"lmtp delivery failed: {e}"}, 502
    if refused:
        return {"error": "recipient refused", "detail": str(refused)}, 502
    return {"ok": True, "delivered_to": rcpt, "bytes": len(raw)}, 200
