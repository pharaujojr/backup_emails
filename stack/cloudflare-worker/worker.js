// Cloudflare Email Worker: recebe o e-mail do Email Routing e repassa ao container
// `inbound` (que entrega no Dovecot via LMTP). Serve para qualquer domínio da conta.
// Variáveis necessárias (Settings -> Variables and Secrets):
//   INBOUND_ENDPOINT = https://mailin.seudominio.com/inbound   (exposto pelo Cloudflare Tunnel)
//   INBOUND_TOKEN    = o mesmo INBOUND_TOKEN do .env           (marcar como Secret)
// Se o backend recusar (conta inexistente, servidor fora), o remetente recebe a rejeição.
export default {
  async email(message, env, ctx) {
    const raw = await new Response(message.raw).arrayBuffer();
    const resp = await fetch(env.INBOUND_ENDPOINT, {
      method: "POST",
      headers: {
        "Authorization": "Bearer " + env.INBOUND_TOKEN,
        "X-Recipient": message.to,
        "Content-Type": "message/rfc822",
      },
      body: raw,
    });
    if (!resp.ok) {
      const txt = await resp.text().catch(() => "");
      message.setReject("Backend " + resp.status + ": " + txt.slice(0, 120));
    }
  },
};
