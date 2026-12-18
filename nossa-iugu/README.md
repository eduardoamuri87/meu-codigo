# nossa-iugu

Conector MCP do **iugu da escola Nossa**, com leitura e escrita. É irmão do
`amuri-money` e segue o mesmo desenho: Fly.io em `gru`, segredo na URL
(`/api/mcp/<MCP_TOKEN>`) e token do iugu em secret do servidor. Mas é **separado**:
outro app no Fly, outro token iugu, outra URL. Nada é compartilhado com o amuri-money.

## Ferramentas

| Ferramenta | O que faz |
|---|---|
| `list_invoices` | Lista faturas (filtros: status, cliente, criação, vencimento, pagamento, busca livre) |
| `get_invoice` | Busca fatura pelo código: id, URL da fatura colada ou order_id |
| `create_invoice` | Cria fatura (preços em reais) |
| `update_invoice` | Altera fatura em **rascunho** (limite do próprio iugu) |
| `duplicate_invoice` | Segunda via com novo vencimento/itens: o iugu cancela a original e cria outra |
| `cancel_invoice` | Cancela fatura pendente |
| `list_subscriptions` / `get_subscription` | Consulta assinaturas |
| `list_plans` | Lista planos (para criar/trocar plano) |
| `create_subscription` | Cria assinatura para um cliente |
| `update_subscription` | Altera data de cobrança, subitens, forma de pagamento ou troca o plano |
| `cancel_subscription` | Cancela (suspende) a assinatura: para de gerar cobranças; reversível |
| `reactivate_subscription` | Reativa assinatura suspensa |
| `list_customers` / `get_customer` | Consulta clientes |
| `create_customer` | Cria cliente |

Fora de propósito: reembolso de fatura paga e exclusão definitiva de assinatura/cliente.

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
