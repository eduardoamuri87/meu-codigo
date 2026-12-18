# nossa-iugu

Conector MCP do **iugu da escola Nossa**, com leitura e escrita. É irmão do
`amuri-money` e segue o mesmo desenho: Fly.io em `gru`, segredo na URL
(`/api/mcp/<MCP_TOKEN>`) e token do iugu em secret do servidor. Mas é **separado**:
outro app no Fly, outro token iugu, outra URL. Nada é compartilhado com o amuri-money.

## Ferramentas

As mesmas 20 ferramentas do conector do DSM no amuri-money (`mcp/register-iugu-tools.ts`),
com nomes `_nossa_` para não confundir quando os dois conectores estiverem ligados.

- **Faturas:** `list_nossa_invoices` (qualquer status, incluindo `vencida`, filtro por cliente e
  por data de criação, pagamento ou vencimento), `get_nossa_invoice`, `create_nossa_invoice`,
  `update_nossa_invoice` (só rascunho), `duplicate_nossa_invoice` (segunda via: o iugu cancela a
  original), `cancel_nossa_invoice`, `send_nossa_invoice_email`. Onde se pede uma fatura, vale o
  id, a URL da fatura ou o `order_id`.
- **Assinaturas:** `list_nossa_subscriptions`, `get_nossa_subscription` (com a forma de pagamento
  padrão do cliente), `list_nossa_plans`, `create_nossa_subscription`, `update_nossa_subscription`
  (inclui troca de plano), `cancel_nossa_subscription` (suspende, reversível),
  `activate_nossa_subscription`.
- **Clientes:** `list_nossa_customers`, `get_nossa_customer` (com cartões salvos),
  `create_nossa_customer`, `update_nossa_customer`, `set_nossa_default_payment_method`,
  `add_nossa_payment_method` (só por token gerado pelo iugu, nunca número de cartão).

Valores entram e saem em reais. Reembolso e exclusão definitiva ficaram de fora de propósito.

Lições do DSM e da própria escola:

- A listagem `/v1/subscriptions` do iugu devolve só parte das assinaturas, e o `status_filter`
  não é confiável. Na escola (dez/2026) a listagem trouxe 49, contra 284 assinaturas citadas nas
  faturas de 13 meses. `list_nossa_subscriptions` junta a listagem com as citadas nas faturas.
- **Limite de taxa do iugu:** ler ~240 assinaturas pelo id de uma vez fez o iugu bloquear
  `/v1/subscriptions/:id` por 51 minutos (HTTP 429, `Retry-After: 3070`); as listagens seguiram
  respondendo. Por isso o conector lê pelo id no máximo `max_reads` (padrão 40) por chamada,
  uma por vez, guarda 12h em cache, e no primeiro 429 para de ler até o iugu liberar. As
  assinaturas ainda não lidas voltam com `inferida: true`, montadas a partir da última fatura
  ("provavelmente ativa" se ela vence há até 45 dias ou no futuro). Chamar de novo completa o cache.
- Em `/v1/customers` o `totalItems` é o tamanho da página, não o total; o conector não confia nele.
- Cartão salvo só existe se o cliente marcar "Usar este cartão de crédito em cobranças futuras"
  ao pagar uma fatura.

## Segredos (nunca no código)

| Secret | O que é |
|---|---|
| `IUGU_API_TOKEN` | Token de API **live** do iugu da escola Nossa (iugu → Administração → Configurações de conta → Integração via API) |
| `MCP_TOKEN` | Segredo longo que vai na URL do conector. Sem ele correto, tudo responde 404 |

## Deploy (primeira vez)

```bash
cd nossa-iugu
fly apps create nossa-iugu            # se o nome estiver ocupado, troque aqui e no fly.toml

# Gere o segredo da URL e GUARDE (o Fly não mostra secrets depois):
openssl rand -hex 32

fly secrets set -a nossa-iugu \
  MCP_TOKEN=<o valor gerado acima> \
  IUGU_API_TOKEN=<token da API do iugu da escola>

fly deploy
curl https://nossa-iugu.fly.dev/health   # → {"ok":true}
```

Atualizações depois: `fly deploy` de dentro da pasta. Trocar o token do iugu:
`fly secrets set -a nossa-iugu IUGU_API_TOKEN=<novo>` (reinicia sozinho).

A URL do conector fica:

```
https://nossa-iugu.fly.dev/api/mcp/<MCP_TOKEN>
```

Trate essa URL como senha: quem tiver ela pode criar e cancelar cobranças.
Se vazar, troque o `MCP_TOKEN` (`fly secrets set`) e atualize o conector no Claude.

## Adicionar como conector personalizado no Claude

1. Em claude.ai (ou no app), vá em **Configurações → Conectores**.
2. Clique em **Adicionar conector personalizado**.
3. Nome: `Nossa iugu`. URL: `https://nossa-iugu.fly.dev/api/mcp/<MCP_TOKEN>`.
   Deixe os campos de OAuth em branco.
4. Clique em **Adicionar**. Numa conversa, ative-o no menu de ferramentas (ícone de controles / “+”).
5. Em **Configurações → Conectores → Nossa iugu**, deixe as ferramentas de escrita
   (`create_*`, `update_*`, `cancel_*`, `duplicate_invoice`, `reactivate_subscription`)
   como **“Pedir permissão”**, para o Claude sempre confirmar antes de mexer em cobrança.

Em plano Team/Enterprise, quem adiciona conectores personalizados é o dono da organização
(Configurações da organização → Conectores); depois cada pessoa conecta.

## Rodar localmente

```bash
cp .env.example .env   # preencha
npm install
npm run dev            # http://localhost:3000/api/mcp/<MCP_TOKEN>
```
