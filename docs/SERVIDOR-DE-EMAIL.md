# Servidor de e-mail caseiro: passo a passo

Objetivo: `voce@seudominio.com` funcionando em casa, com recebimento, envio, celular e webmail, **sem precisar da porta 25** e sem cair no spam por causa de IP residencial.

```
Recebimento: remetente → MX Cloudflare → Email Worker → (HTTPS, Tunnel) → inbound → Dovecot
Envio:       cliente → Dovecot :9465 → mailout ─┬─ domínio local → Dovecot (LMTP)
                                                └─ externo → relay SMTP (Resend/SES/...)
```

## Pré-requisitos

- Um domínio com o **DNS na Cloudflare** (o plano grátis basta).
- Uma conta num **relay SMTP**. O padrão é o [Resend](https://resend.com), que tem plano grátis de 3.000 e-mails por mês e 100 por dia. Alternativas: Amazon SES (o mais barato em volume), SMTP2GO, Brevo, Postmark.
- Acesso ao **roteador** para encaminhar duas portas.
- O stack rodando com `COMPOSE_PROFILES=mailserver,tunnel` (o `setup.sh`, opção 2, já faz isso).

---

## 1. Cloudflare Tunnel (expõe o `/inbound` sem abrir porta HTTP)

1. Na Cloudflare: **Zero Trust → Networks → Tunnels → Create tunnel** (tipo *Cloudflared*). Copie o token para `CLOUDFLARE_TUNNEL_TOKEN` no `.env`.
2. Em **Public Hostnames** do túnel, crie:
   - `mailin.seudominio.com` → `http://mailarchive_inbound:5000`
   - (opcional) `webmail.seudominio.com` → `http://mailarchive_roundcube:80`
3. `docker compose up -d cloudflared` e confirme que o túnel aparece como **Healthy**.

Teste: `curl https://mailin.seudominio.com/health` deve responder `{"ok": true, ...}`.

## 2. Email Worker

1. **Workers & Pages → Create → Worker**, com o nome `mailin-inbound` (o nome é livre).
2. Cole o conteúdo de [`stack/cloudflare-worker/worker.js`](../stack/cloudflare-worker/worker.js) e publique.
3. Em **Settings → Variables and Secrets**:
   - `INBOUND_ENDPOINT` = `https://mailin.seudominio.com/inbound`
   - `INBOUND_TOKEN` = o mesmo valor do `.env`, marcado como **Secret**.

O mesmo Worker atende **todos** os seus domínios: ele repassa o destinatário no cabeçalho `X-Recipient`.

## 3. Email Routing (MX)

Para **cada domínio**:

1. **Email → Email Routing → Enable**. A Cloudflare cria os registros MX e o SPF de recebimento.
2. Em **Routing rules → Catch-all address**: ação **Send to a Worker** → `mailin-inbound` → ativar.

Endereços que não existem no servidor são recusados na hora: o `inbound` responde 550 e o remetente recebe o aviso.

## 4. Relay de envio

### Resend (padrão)

1. **Domains → Add domain** → `seudominio.com` (região `sa-east-1` para o Brasil).
2. Publique na Cloudflare os registros que ele mostrar: DKIM `resend._domainkey` (TXT), além de MX e TXT no subdomínio `send`.
3. Crie uma **API key** com permissão de envio e coloque em `RELAY_PASSWORD`.

### Outro provedor

Troque `RELAY_HOST`, `RELAY_PORT`, `RELAY_USER` e `RELAY_PASSWORD` no `.env` e publique o DKIM e o SPF que o provedor pedir. A porta 465 usa TLS implícito; a 587 usa STARTTLS (ajuste `RELAY_SSL` se precisar).

### SPF e DMARC

Cada nome só pode ter **um** registro SPF. Com Cloudflare + Resend fica assim:

```
seudominio.com.         TXT  "v=spf1 include:_spf.mx.cloudflare.net ~all"    ← criado pelo Email Routing
send.seudominio.com.    TXT  "v=spf1 include:amazonses.com ~all"             ← pedido pelo Resend
_dmarc.seudominio.com.  TXT  "v=DMARC1; p=none; rua=mailto:voce@seudominio.com"
```

Com outro relay que envie com o próprio domínio no envelope, junte os dois `include:` num único SPF na raiz.

Depois de algumas semanas sem problemas, endureça para `p=quarantine`.

## 5. Portas e certificado (celular, Outlook, Thunderbird)

1. DNS: `imap.seudominio.com` → **A** para o seu IP público, **sem proxy** (nuvem cinza).
2. No roteador, encaminhe para o servidor:
   - `9993/tcp` → IMAP com TLS
   - `9465/tcp` → SMTP de envio com TLS

   São portas altas de propósito: provedores residenciais costumam bloquear 993, 465 e 587.
3. Certificado Let's Encrypt por DNS (não precisa da porta 80):
   ```bash
   CF_API_TOKEN=xxxx ./stack/scripts/issue-letsencrypt.sh imap.seudominio.com voce@seudominio.com
   ```
   O token precisa de *Zone → DNS → Edit* e *Zone → Zone → Read*.
4. Agende a renovação toda semana: `stack/scripts/renew-cert-cron.sh` (no TrueNAS: *System → Advanced → Cron Jobs*).

> **NAT hairpin:** se dentro de casa o cliente não conecta em `imap.seudominio.com` mas fora conecta, crie no DNS da sua rede (roteador ou Pi-hole) um registro estático `imap.seudominio.com → IP-local-do-servidor`.

## 6. Cadastrar no painel

1. **Domínios → Novo domínio** → `seudominio.com`. O card mostra a checagem de MX, SPF, DMARC e DKIM; tudo precisa ficar verde.
2. **+ Caixa** → `voce`. Copie a senha, que só aparece uma vez.
3. No cliente de e-mail:

| | Servidor | Porta | Segurança | Usuário |
|---|---|---|---|---|
| Entrada (IMAP) | `imap.seudominio.com` | 9993 | SSL/TLS | `voce@seudominio.com` |
| Saída (SMTP) | `imap.seudominio.com` | 9465 | SSL/TLS | `voce@seudominio.com` |

## 7. Testes

- **Gmail → você:** deve chegar em segundos. Veja `docker logs mailarchive_inbound`.
- **Você → Gmail:** no Gmail, *Mostrar original* precisa mostrar `SPF: PASS`, `DKIM: PASS` e `DMARC: PASS`.
- **Você → outra caixa sua:** não passa pelo relay. Os logs do `mailout` mostram `LOCAL entregue`.

> Evite testar mandando para endereços que ainda não existem: o relay registra o *bounce* e passa a **suprimir** aquele destinatário. Aí é preciso removê-lo da lista de supressão no painel do provedor.

## Limites e cuidados

- **Disponibilidade:** se o servidor cair, o Worker recebe erro e o remetente é avisado de que a mensagem foi recusada. Não há fila na Cloudflare. Para uso profissional, pense em nobreak e em monitoramento.
- **Reputação compartilhada:** todas as caixas saem pela mesma conta do relay. Uma senha vazada que dispare spam pode suspender o envio de todos.
- **Custo do relay:** no Resend, o plano grátis aguenta uso pessoal (atenção ao limite de 100 por dia). O Pro (50 mil por mês) atende dezenas de caixas comerciais. Em volume alto, o Amazon SES sai bem mais barato.
