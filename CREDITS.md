# Créditos

Este projeto só existe porque estas pessoas e comunidades publicaram o trabalho delas. O código aqui é basicamente a **cola** (painel, receptor, relay e configurações) entre essas peças. Todo o crédito do trabalho pesado é delas.

## Servidores e aplicações (imagens Docker)

| Projeto | Papel aqui | Licença | Imagem |
|---|---|---|---|
| [Dovecot](https://github.com/dovecot/core), da Open-Xchange / Dovecot Oy | IMAP, submission, LMTP e armazenamento Maildir | MIT / LGPL-2.1 | `dovecot/dovecot` |
| [Roundcube Webmail](https://github.com/roundcube/roundcubemail) | Webmail | GPL-3.0+ | `roundcube/roundcubemail` |
| [imapsync](https://github.com/imapsync/imapsync), de Gilles Lamiral | Cópia IMAP → IMAP (o coração do backup) | NOLIMIT Public License | `gilleslamiral/imapsync` |
| [PostgreSQL](https://www.postgresql.org/) | Banco do Roundcube | PostgreSQL License | `postgres:16-alpine` |
| [cloudflared](https://github.com/cloudflare/cloudflared) | Cloudflare Tunnel | Apache-2.0 | `cloudflare/cloudflared` |
| [acme.sh](https://github.com/acmesh-official/acme.sh) | Emissão e renovação Let's Encrypt via DNS | GPL-3.0 | `neilpang/acme.sh` |

O imapsync é software livre mantido por uma pessoa só há mais de 20 anos. Se ele salvou seus e-mails, considere [apoiar o autor](https://imapsync.lamiral.info/).

## Bibliotecas Python

| Projeto | Usado em | Licença |
|---|---|---|
| [Flask](https://github.com/pallets/flask) (Pallets) | painel, inbound | BSD-3-Clause |
| [Gunicorn](https://github.com/benoitc/gunicorn) | painel, inbound | MIT |
| [aiosmtpd](https://github.com/aio-libs/aiosmtpd) (aio-libs) | mailout | Apache-2.0 |
| [APScheduler](https://github.com/agronholm/apscheduler) | agendamento das sincronizações | MIT |
| [SQLAlchemy](https://github.com/sqlalchemy/sqlalchemy) | jobstore do APScheduler | MIT |
| [cryptography](https://github.com/pyca/cryptography) (PyCA) | cifragem Fernet das senhas | Apache-2.0 / BSD |
| [passlib](https://foss.heptapod.net/python-libs/passlib) | hash SHA512-CRYPT | BSD |
| [Docker SDK for Python](https://github.com/docker/docker-py) | painel → imapsync e Dovecot | Apache-2.0 |
| [dnspython](https://github.com/rthalley/dnspython) | checagem de DNS dos domínios | ISC |

## Serviços

- [Cloudflare Email Routing e Workers](https://developers.cloudflare.com/email-routing/): recebimento sem porta 25.
- [Resend](https://resend.com/): relay de envio padrão.
- [Let's Encrypt](https://letsencrypt.org/) (ISRG): certificados TLS gratuitos.

## Inspiração visual

Os ícones do painel são SVGs inline desenhados no estilo traço de 24px popularizado pelo [Feather](https://github.com/feathericons/feather) e pelo [Lucide](https://github.com/lucide-icons/lucide), ambos sob licença MIT / ISC.

---

O código próprio deste repositório é MIT ([LICENSE](LICENSE)); cada projeto acima segue a sua licença.

Esqueci alguém? Abra uma issue ou um PR.
