# Mail Archive Stack

**Backup de e-mails e servidor de e-mail caseiro, num só `docker compose`.**

Roda em qualquer máquina com Docker: um NAS (TrueNAS, Unraid, Synology), um mini PC ou um servidor velho. Os e-mails ficam no **seu** disco, em Maildir, e são acessados por IMAP, por webmail ou por um painel próprio que administra caixas, domínios e sincronizações.

<p align="center"><img src="docs/arquitetura.svg" alt="Arquitetura" width="760"></p>

---

## ✦ Dois jeitos de usar

<table>
<tr>
<td width="50%" valign="top">

### 🗄️ 1. Backup de e-mails

Puxe as caixas do provedor atual (HostGator, Locaweb, Gmail, Outlook, Zoho, qualquer IMAP) para casa e mantenha uma cópia sincronizada.

- **imapsync** agendado por caixa, com intervalo em minutos ou cron.
- Opções destrutivas **bloqueadas**: o painel nunca apaga nada na origem.
- Cópia completa: pastas, datas originais e flags.
- Leitura pelo **Roundcube**, pelo leitor do painel ou por qualquer cliente IMAP.
- Útil antes de cancelar um provedor, para liberar a cota da hospedagem ou só para dormir tranquilo.

**Precisa de:** Docker. Nada de DNS, domínio ou porta aberta.

</td>
<td width="50%" valign="top">

### 📬 2. Servidor de e-mail caseiro

Seu domínio (`voce@suaempresa.com`) hospedado em casa, **mesmo com IP residencial e porta 25 bloqueada**.

- **Recebe** pela Cloudflare Email Routing e um Worker, que repassam o e-mail por HTTPS ao seu servidor. Não precisa de porta 25.
- **Envia** por um relay SMTP (Resend por padrão; também SES, SMTP2GO, Brevo...). Os e-mails saem com SPF, DKIM e DMARC válidos e não caem no spam por causa de IP residencial.
- Entre caixas dos seus domínios, a **entrega é local** e a mensagem não sai para a internet.
- **Vários domínios** no mesmo servidor, com checagem de DNS no painel.
- IMAP e SMTP com TLS (Let's Encrypt via DNS) para celular, Outlook e Thunderbird.

**Precisa de:** domínio na Cloudflare (plano grátis), conta num relay SMTP e duas portas encaminhadas no roteador.

</td>
</tr>
</table>

Os dois modos convivem: um servidor de e-mail caseiro também pode puxar o histórico das caixas antigas.

---

## Componentes

| Container | O que faz | Modo |
|---|---|---|
| `dovecot` | Servidor IMAP e de envio (submission), guarda tudo em Maildir | ambos |
| `roundcube` + `db` | Webmail (com PostgreSQL) | ambos |
| `imapsync` | Copia e-mails de outros servidores IMAP | ambos |
| `imap_admin` | Painel web: caixas, domínios, senhas, sincronizações, leitor de e-mails | ambos |
| `inbound` | Recebe o POST do Worker da Cloudflare e entrega no Dovecot (LMTP) | servidor |
| `mailout` | Decide o caminho do envio: domínio local vai por LMTP; externo, pelo relay SMTP | servidor |
| `cloudflared` | Cloudflare Tunnel: publica webmail e `/inbound` sem abrir portas HTTP | servidor |
| `cloudflare-worker/` | Email Worker que roda na Cloudflare (não é um container) | servidor |

### O painel ("Central de E-mail")

- Visão geral e páginas **por domínio**: caixas, espaço usado e status das sincronizações.
- **Cadastro de domínios** com checagem de DNS ao vivo (MX, SPF, DMARC, DKIM).
- Criar caixa, trocar ou resetar a senha e desativar. A senha gerada é mostrada uma única vez.
- **Leitor de e-mails embutido**, só leitura: nada é marcado como lido. HTML isolado em sandbox, imagens externas bloqueadas, download de anexos e do `.eml`.
- Login de um clique no webmail.
- Tema **claro e escuro**. Nome e logo configuráveis pelo `.env` (`BRAND_NAME`, `BRAND_OWNER`, `BRAND_LOGO`).

---

## Início rápido

```bash
git clone https://github.com/pharaujojr/backup_emails.git mail
cd mail/stack
./setup.sh
```

O `setup.sh` pergunta o modo (backup ou servidor), gera as chaves, cria as pastas de dados e um certificado provisório, e sobe tudo. Depois:

| Endereço | O quê |
|---|---|
| `http://IP-DO-SERVIDOR:8081` | Painel (usuário e senha definidos no setup) |
| `http://IP-DO-SERVIDOR:8080` | Webmail Roundcube |
| `IP-DO-SERVIDOR:9993` / `:9465` | IMAP com TLS / SMTP de envio com TLS |

Prefere configurar à mão? Copie `stack/.env.example` para `stack/.env`, preencha e rode `docker compose up -d --build`.

### Usar como backup

1. No painel, cadastre um domínio local qualquer (ex.: `arquivo.local`) e crie uma caixa.
2. Na engrenagem da caixa, aba **Sincronização**, adicione a origem: host IMAP, usuário e senha do provedor atual.
3. Clique em **Sincronizar agora** e, se quiser, ligue o agendamento.

### Usar como servidor de e-mail

O passo a passo completo (Cloudflare, Worker, relay, DNS, portas e certificado) está em **[docs/SERVIDOR-DE-EMAIL.md](docs/SERVIDOR-DE-EMAIL.md)**.

---

## Estrutura

```
stack/
├── docker-compose.yml        # perfis: (padrão) backup · mailserver · tunnel
├── .env.example              # todas as variáveis, comentadas
├── setup.sh                  # configuração interativa
├── imap-admin/               # painel Flask
├── inbound/                  # receptor HTTP → LMTP
├── mailout/                  # relay de envio (local x externo)
├── cloudflare-worker/        # Email Worker para colar na Cloudflare
├── dovecot-conf/             # overrides do Dovecot 2.4
├── roundcube-admin-autologin/# plugin de login de um clique
└── scripts/                  # emissão e renovação do Let's Encrypt
docs/
├── SERVIDOR-DE-EMAIL.md      # guia do modo servidor
└── OPERACAO.md               # funcionamento interno e solução de problemas
```

Os dados ficam **fora** do repositório, na pasta pai de `stack/` (`MAIL_BASE`): `mail/`, `dovecot-users/`, `imap-admin-data/`, `imapsync-logs/`, `roundcube-db/` e `certs/`. Faça snapshot ou backup dessa pasta.

---

## Segurança, leia antes de expor

- O painel monta `docker.sock` para disparar o imapsync e recarregar o Dovecot. **Quem acessa o painel controla o Docker do host.** Não publique a porta 8081 na internet: use a rede local, VPN ou Cloudflare Access.
- As senhas das caixas e das origens são guardadas cifradas (Fernet, `MASTER_KEY`). Perder a `MASTER_KEY` significa recadastrar as senhas.
- Todas as caixas enviam pela **mesma conta do relay**. Uma caixa invadida que dispare spam pode suspender o envio de todas. Use senhas fortes.
- Nunca versione o `.env`.

---

## Licença

O código deste repositório (painel, `inbound`, `mailout`, Worker, scripts e configurações) é distribuído sob a **[licença MIT](LICENSE)**. Pode usar, modificar, vender e hospedar para clientes; só mantenha o aviso de copyright. É fornecido sem garantia nenhuma.

Os componentes de terceiros que o stack baixa e executa (Dovecot, Roundcube, imapsync, PostgreSQL, acme.sh etc.) **continuam sob as licenças próprias**, listadas em [CREDITS.md](CREDITS.md). O MIT vale só para o que está aqui.

---

## Créditos

Este projeto é uma cola entre ferramentas excelentes, mantidas por outras pessoas. Obrigado a todas elas. A lista completa, com links e licenças, está em **[CREDITS.md](CREDITS.md)**.

[Dovecot](https://github.com/dovecot/core) ·
[Roundcube](https://github.com/roundcube/roundcubemail) ·
[imapsync](https://github.com/imapsync/imapsync) ·
[PostgreSQL](https://www.postgresql.org/) ·
[Flask](https://github.com/pallets/flask) ·
[aiosmtpd](https://github.com/aio-libs/aiosmtpd) ·
[APScheduler](https://github.com/agronholm/apscheduler) ·
[cryptography](https://github.com/pyca/cryptography) ·
[dnspython](https://github.com/rthalley/dnspython) ·
[acme.sh](https://github.com/acmesh-official/acme.sh) ·
[cloudflared](https://github.com/cloudflare/cloudflared) ·
[Let's Encrypt](https://letsencrypt.org/) ·
[Resend](https://resend.com/)
