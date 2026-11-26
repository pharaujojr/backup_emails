# Operação e solução de problemas

> Detalhes internos do stack. Para instalar, veja o [README](../README.md). Para o modo servidor, veja [SERVIDOR-DE-EMAIL.md](SERVIDOR-DE-EMAIL.md).

## Como as peças conversam

- O **Dovecot** autentica pelo `passwd-file` em `$MAIL_BASE/dovecot-users/users` e guarda as mensagens em `$MAIL_BASE/mail/<email>/Maildir`.
- O **painel** (`imap_admin`) é o dono desse arquivo:
  - cria e remove caixas, gera o hash `SHA512-CRYPT` e cria o Maildir com `chown` para o UID e o GID do vmail (1000:1000);
  - grava `dovecot-users/local-domains` com os domínios cadastrados, e o `mailout` relê esse arquivo a cada mensagem.
- O **Roundcube** e o leitor do painel entram por IMAP interno (`dovecot:31143`).
- O **imapsync** roda num container ocioso (`sleep infinity`). O painel executa cada sincronização nele via Docker SDK, sem shell. A saída vai para `$MAIL_BASE/imapsync-logs/<caixa>/<timestamp>.log`.
- **Envio:**
  1. O Dovecot submission (porta 9465) repassa a mensagem ao `mailout:10025`.
  2. Destinatário de domínio local: entrega por LMTP em `dovecot:31023`.
  3. Destinatário externo: envia pelo relay SMTP.
- **Recebimento:**
  1. O Worker da Cloudflare faz `POST /inbound` no container `inbound`, com Bearer `INBOUND_TOKEN` e o cabeçalho `X-Recipient`.
  2. O `inbound` entrega por LMTP.
  3. Se a caixa não existir, responde 550 e o remetente recebe a recusa.

## Dia a dia

```bash
docker compose ps
docker logs -f mailarchive_imap_admin      # painel e sincronizações
docker logs -f mailarchive_mailout         # envio: LOCAL entregue / EXTERNO via ...
docker logs -f mailarchive_inbound         # recebimento
docker logs -f mailarchive_dovecot
```

**Mudou o código de um container?** É preciso rebuild, porque o código é copiado para a imagem:

```bash
docker compose build imap_admin && docker compose up -d imap_admin
```

> `docker compose up -d --build <serviço>` às vezes não recria o container. `build` seguido de `up -d` é o caminho garantido.

## Armadilhas conhecidas

| Sintoma | Causa e solução |
|---|---|
| Caixa nova recebe `550 unknown local recipient` no envio ou no recebimento | O `users` foi montado como **arquivo**. O painel regrava o arquivo com `os.replace`, que troca o inode, e quem monta o arquivo avulso fica vendo a versão velha. **Sempre monte a pasta** `dovecot-users/`, como no compose. |
| Criar caixa ou trocar senha derruba sincronizações em andamento | `doveadm reload` com `shutdown_clients=yes` mata as sessões IMAP. O painel usa `doveadm auth cache flush`; use `reload` só quando mexer na configuração. |
| Thunderbird recebe `555` ao enviar | O Dovecot repassa `AUTH=<...>` no `MAIL FROM` e o aiosmtpd não aceita. O `mailout` remove esse parâmetro (`PermissiveSMTP`). |
| Outlook falha no envio com espaço no `MAIL FROM` | `submission_client_workarounds = whitespace-before-path` (o `whitespace-after-path` saiu no Dovecot 2.4). |
| Painel aceita conexão mas não responde depois de um boot | Corrida entre o APScheduler e o import do app. O scheduler sobe com atraso (`start_scheduler_safe`). Para diagnosticar: `pip install py-spy` no container e `py-spy dump --pid <worker>`. |
| Envio externo recusado pelo relay | O remetente precisa ser de um domínio verificado no relay, e o Resend exige assunto não vazio. |
| Um destinatário nunca recebe pelo relay | Um *bounce* anterior colocou o endereço na lista de supressão do provedor. Remova-o no painel do relay. |
| Dentro de casa o cliente não conecta em `imap.seudominio.com` | NAT hairpin. Crie um DNS local apontando o host para o IP da LAN. |
| Dovecot não sobe e reclama de `ssl-le/fullchain.pem` | Falta o certificado em `$MAIL_BASE/certs/live/<PUBLIC_IMAP_HOST>/`. Rode o `setup.sh` (gera um autoassinado) ou `scripts/issue-letsencrypt.sh`. |
| `dovecot/dovecot:latest` atualizou e quebrou | A imagem usa a tag `latest`. Fixe uma versão no compose se quiser estabilidade. |

## Sincronização (imapsync)

### Proteções aplicadas pelo painel

**Opções sempre proibidas** (o painel recusa, inclusive as variações):
- `--delete`, `--delete1`, `--delete2`
- `--expunge*`
- `--deletefolders`, `--delete2folders`
- `--fast`

**Opções sempre aplicadas:**
- `--syncinternaldates --subscribeall --nofoldersizes`
- `--nossl2 --notls2` no destino interno

**Repetição e recuperação:**
- cada sincronização tenta até 4 vezes, com 60 s entre as tentativas;
- `--reconnectretry1/2 20` segura quedas de conexão no meio da cópia;
- execuções que estavam `running` quando o painel reiniciou são marcadas como falha.

**Senhas:**
- as senhas das origens e das caixas ficam cifradas com Fernet (`MASTER_KEY`);
- os logs mascaram as senhas.

### Erros de autenticação

```
Host1 failure ... AUTHENTICATIONFAILED        → a origem recusou usuário ou senha
Host2 failure ... AUTHENTICATIONFAILED        → a caixa local recusou
Exiting with return value 161                 → falha de login (o log mostra qual lado)
```

Checklist:
1. Teste o login no webmail com a caixa local. Se falhar, troque a senha pela engrenagem da caixa.
2. Confirme host, porta e SSL da origem (normalmente 993 com SSL) e atualize a senha da origem.
3. Teste a autenticação manualmente:
   ```bash
   docker exec mailarchive_dovecot doveadm auth test 'voce@seudominio.com' 'SENHA'
   ```
4. Verifique se a caixa está ativa no `users` (caixas desativadas viram `# managed-disabled:`).

`No log file because of option --nolog` é normal dentro do Docker: o painel salva a saída por conta própria e o log abre em **Sincronizações → Ver log**.

### Limpar a origem depois do backup

O painel nunca apaga nada na origem. Para liberar a cota do provedor antigo, apague lá mesmo, mas só depois de conferir que o backup está completo. Uma sincronização com `--addheader` nos argumentos extras ajuda a identificar mensagens sem `Message-ID`.

## Gestão das caixas (`passwd-file`)

**Formato do arquivo:**
- uma linha por caixa: `<email>:{SHA512-CRYPT}<hash>`;
- cabeçalho `# managed-by-imap-admin`, sem duplicatas;
- entradas curinga legadas (`*:`) são removidas.

**Gravação:**
- o painel grava com lock e de forma atômica (arquivo temporário seguido de `os.replace`);
- o modo do arquivo vem de `DOVECOT_USERS_FILE_MODE`, padrão `0644`.

**Senhas:**
- a senha gerada aparece **uma única vez**;
- a troca manual exige no mínimo 12 caracteres;
- desativar uma caixa preserva o Maildir.

> Nunca edite o `users` com o padrão "lê, abre com `w` e regrava" enquanto outra coisa escreve nele: se algo falhar no meio, o arquivo fica vazio e **todo mundo perde o login**. Faça backup antes.

## Agendamento

Cada origem pode ter intervalo em minutos ou expressão cron (ex.: `0 */6 * * *`). O APScheduler guarda os jobs no SQLite do painel (`imap-admin-data/imap_admin.db`).

## Produção

- **Não** publique a porta 8081 (painel) na internet: ele controla o Docker do host via `docker.sock`.
- Para webmail externo, use o Cloudflare Tunnel e remova o publish `8080:80`. Se quiser, proteja-o com Cloudflare Access.
- Faça backup de `$MAIL_BASE` (snapshots ZFS são ideais) e guarde o `.env` em local seguro. Sem a `MASTER_KEY`, as senhas cifradas não podem ser recuperadas.
