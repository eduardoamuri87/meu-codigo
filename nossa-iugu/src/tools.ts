import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { iugu, IuguError, toCents } from "./iugu.js";

const date = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "formato YYYY-MM-DD");

function textResult(data: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }] };
}

function errorResult(e: unknown) {
  const msg = e instanceof Error ? e.message : String(e);
  return { isError: true, content: [{ type: "text" as const, text: msg }] };
}

/** Envolve o handler para que erros do iugu voltem como texto legível para o Claude. */
function safe<A>(fn: (args: A) => Promise<unknown>) {
  return async (args: A) => {
    try {
      return textResult(await fn(args));
    } catch (e) {
      return errorResult(e);
    }
  };
}

const READ = { readOnlyHint: true, openWorldHint: true } as const;
const WRITE = { readOnlyHint: false, destructiveHint: false, openWorldHint: true } as const;
const DESTRUCTIVE = { readOnlyHint: false, destructiveHint: true, openWorldHint: true } as const;

// ---------- resumos para listas (as respostas cruas do iugu são enormes) ----------

type Obj = Record<string, any>;
type ListResp = { totalItems?: number; items?: Obj[] };

const reais = (cents: unknown) => (typeof cents === "number" ? cents / 100 : null);

function invoiceSummary(i: Obj) {
  return {
    id: i.id,
    status: i.status,
    vencimento: i.due_date,
    valor: reais(i.total_cents),
    pago: reais(i.total_paid_cents),
    pago_em: i.paid_at ?? null,
    metodo: i.payable_with,
    cliente: i.payer_name || i.customer_name || null,
    email: i.email,
    customer_id: i.customer_id ?? null,
    subscription_id: i.subscription_id ?? null,
    order_id: i.order_id ?? null,
    url: i.secure_url,
    criada_em: i.created_at_iso ?? i.created_at,
  };
}

function subscriptionSummary(s: Obj) {
  return {
    id: s.id,
    ativa: s.active,
    suspensa: s.suspended,
    plano: s.plan_identifier ?? s.plan_name ?? null,
    valor: reais(s.price_cents),
    vence_em: s.expires_at,
    cliente: s.customer_name,
    email: s.customer_email,
    customer_id: s.customer_id,
    metodo: s.payable_with,
    criada_em: s.created_at,
  };
}

function customerSummary(c: Obj) {
  return {
    id: c.id,
    nome: c.name,
    email: c.email,
    cpf_cnpj: c.cpf_cnpj ?? null,
    telefone: c.phone ? `${c.phone_prefix ?? ""} ${c.phone}`.trim() : null,
    criado_em: c.created_at,
  };
}

function listResult(resp: ListResp, map: (o: Obj) => unknown, start: number) {
  const items = resp.items ?? [];
  return {
    total: resp.totalItems ?? items.length,
    start,
    retornados: items.length,
    items: items.map(map),
  };
}

// ---------- schemas reutilizados ----------

const payableWith = z
  .array(z.enum(["all", "credit_card", "bank_slip", "pix"]))
  .optional()
  .describe("Formas de pagamento aceitas. Omitido = padrão da conta iugu.");

const invoiceItem = z.object({
  description: z.string().min(1),
  quantity: z.number().int().positive().default(1),
  price: z.number().positive().describe("Preço unitário em reais (ex.: 450.00)"),
});

const address = z
  .object({
    zip_code: z.string(),
    street: z.string(),
    number: z.string(),
    district: z.string().optional(),
    city: z.string().optional(),
    state: z.string().optional(),
    complement: z.string().optional(),
    country: z.string().optional(),
  })
  .optional();

const payer = z
  .object({
    name: z.string(),
    cpf_cnpj: z.string(),
    email: z.string().email().optional(),
    phone_prefix: z.string().optional(),
    phone: z.string().optional(),
    address,
  })
  .optional()
  .describe("Dados do pagador. Necessário para boleto registrado/Pix quando não há customer_id com CPF.");

const customVariables = z
  .array(z.object({ name: z.string(), value: z.string() }))
  .optional();

const subitem = z.object({
  description: z.string().min(1),
  quantity: z.number().int().positive().default(1),
  price: z.number().describe("Preço unitário em reais"),
  recurrent: z.boolean().default(true).describe("true = cobra em todo ciclo; false = só na próxima fatura"),
});

const mapItems = (items: z.infer<typeof invoiceItem>[]) =>
  items.map((it) => ({ description: it.description, quantity: it.quantity, price_cents: toCents(it.price) }));

const mapSubitems = (items: z.infer<typeof subitem>[]) =>
  items.map((it) => ({
    description: it.description,
    quantity: it.quantity,
    price_cents: toCents(it.price),
    recurrent: it.recurrent,
  }));

const paging = {
  limit: z.number().int().min(1).max(100).default(50),
  start: z.number().int().min(0).default(0).describe("Offset para paginar"),
};

export function registerTools(server: McpServer) {
  // =====================================================================
  // FATURAS — leitura
  // =====================================================================

  server.registerTool(
    "list_invoices",
    {
      title: "Listar faturas",
      description:
        "Lista faturas do iugu da escola Nossa, mais recentes primeiro. Filtros opcionais por status, cliente, período de criação, vencimento ou pagamento, e busca livre (`query`: nome, e-mail, etc.). Valores em reais.",
      inputSchema: {
        ...paging,
        status: z
          .enum(["pending", "paid", "canceled", "draft", "partially_paid", "refunded", "expired", "in_protest", "chargeback", "in_analysis", "externally_paid"])
          .optional(),
        customer_id: z.string().optional(),
        query: z.string().optional().describe("Busca livre (nome, e-mail, id)"),
        created_from: date.optional(),
        created_to: date.optional(),
        due_from: date.optional(),
        due_to: date.optional(),
        paid_from: date.optional(),
        paid_to: date.optional(),
      },
      annotations: READ,
    },
    safe(async (a) => {
      const resp = await iugu<ListResp>("GET", "/v1/invoices", {
        query: {
          limit: a.limit,
          start: a.start,
          status_filter: a.status,
          customer_id: a.customer_id,
          query: a.query,
          created_at_from: a.created_from,
          created_at_to: a.created_to,
          due_date_from: a.due_from,
          due_date_to: a.due_to,
          paid_at_from: a.paid_from,
          paid_at_to: a.paid_to,
          "sortBy[created_at]": "desc",
        },
      });
      return listResult(resp, invoiceSummary, a.start);
    }),
  );

  server.registerTool(
    "get_invoice",
    {
      title: "Buscar fatura pelo código",
      description:
        "Busca uma fatura pelo código. Aceita o id da fatura (32 caracteres hex, o que aparece na URL faturas.iugu.com/<código>), a URL completa da fatura, ou o order_id/referência; se não achar pelo id, procura pela busca livre. Retorna a fatura completa (itens, pagador, histórico, Pix/boleto).",
      inputSchema: {
        code: z.string().min(1).describe("Id da fatura, URL da fatura, ou order_id"),
      },
      annotations: READ,
    },
    safe(async ({ code }) => {
      // Aceita URL colada (https://faturas.iugu.com/<id>-<suffix>)
      let id = code.trim();
      const m = id.match(/([0-9A-Fa-f]{32})/);
      if (m) id = m[1].toUpperCase();

      try {
        return await iugu("GET", `/v1/invoices/${encodeURIComponent(id)}`);
      } catch (e) {
        if (!(e instanceof IuguError) || e.status !== 404) throw e;
      }
      const resp = await iugu<ListResp>("GET", "/v1/invoices", { query: { query: code.trim(), limit: 20 } });
      const items = resp.items ?? [];
      if (items.length === 0) return { encontrada: false, mensagem: `Nenhuma fatura encontrada para "${code}".` };
      if (items.length === 1) return iugu("GET", `/v1/invoices/${items[0].id}`);
      return { encontrada: true, multiplas: true, items: items.map(invoiceSummary) };
    }),
  );

  // =====================================================================
  // FATURAS — escrita
  // =====================================================================

  server.registerTool(
    "create_invoice",
    {
      title: "Criar fatura",
      description:
        "Cria uma fatura no iugu da escola Nossa. O iugu envia o e-mail de cobrança ao cliente (a menos que `ignore_due_email`). Preços em reais. Confirme os dados com o usuário antes de chamar.",
      inputSchema: {
        email: z.string().email(),
        due_date: date,
        items: z.array(invoiceItem).min(1),
        customer_id: z.string().optional().describe("Vincula a um cliente iugu existente"),
        payable_with: payableWith,
        payer,
        order_id: z.string().optional().describe("Referência interna (única)"),
        discount: z.number().nonnegative().optional().describe("Desconto em reais"),
        fines: z.boolean().optional().describe("Cobrar multa por atraso"),
        late_payment_fine: z.number().optional().describe("Multa por atraso em % (ex.: 2)"),
        per_day_interest: z.boolean().optional().describe("Juros de 1% a.m. pro rata"),
        max_installments: z.number().int().min(1).max(12).optional().describe("Máximo de parcelas no cartão"),
        ignore_due_email: z.boolean().optional(),
        custom_variables: customVariables,
      },
      annotations: WRITE,
    },
    safe(async (a) =>
      iugu("POST", "/v1/invoices", {
        body: {
          email: a.email,
          due_date: a.due_date,
          items: mapItems(a.items),
          customer_id: a.customer_id,
          payable_with: a.payable_with,
          payer: a.payer,
          order_id: a.order_id,
          discount_cents: a.discount === undefined ? undefined : toCents(a.discount),
          fines: a.fines,
          late_payment_fine: a.late_payment_fine,
          per_day_interest: a.per_day_interest,
          max_installments_value: a.max_installments,
          ignore_due_email: a.ignore_due_email,
          custom_variables: a.custom_variables,
        },
      }),
    ),
  );

  server.registerTool(
    "update_invoice",
    {
      title: "Alterar fatura (rascunho)",
      description:
        "Altera uma fatura. O iugu só permite alterar faturas em rascunho (draft). Para mudar vencimento ou valor de uma fatura já emitida (pending), use `duplicate_invoice` (segunda via). Campos omitidos ficam como estão. Se `items` for enviado, substitui os itens.",
      inputSchema: {
        id: z.string().min(1),
        email: z.string().email().optional(),
        due_date: date.optional(),
        items: z.array(invoiceItem).optional(),
        payable_with: payableWith,
        payer,
        discount: z.number().nonnegative().optional(),
        custom_variables: customVariables,
      },
      annotations: WRITE,
    },
    safe(async (a) =>
      iugu("PUT", `/v1/invoices/${encodeURIComponent(a.id)}`, {
        body: {
          email: a.email,
          due_date: a.due_date,
          items: a.items ? mapItems(a.items) : undefined,
          payable_with: a.payable_with,
          payer: a.payer,
          discount_cents: a.discount === undefined ? undefined : toCents(a.discount),
          custom_variables: a.custom_variables,
        },
      }),
    ),
  );

  server.registerTool(
    "duplicate_invoice",
    {
      title: "Gerar segunda via de fatura",
      description:
        "Gera a segunda via de uma fatura pendente ou expirada com novo vencimento (e, opcionalmente, novos itens). O iugu CANCELA a fatura original e cria uma nova — o id muda. É assim que se 'altera' vencimento/valor de fatura já emitida. Confirme com o usuário antes.",
      inputSchema: {
        id: z.string().min(1),
        due_date: date,
        items: z
          .array(invoiceItem)
          .optional()
          .describe("Itens a ADICIONAR na nova fatura (os originais são mantidos)"),
        ignore_due_email: z.boolean().optional(),
        current_fines_option: z.boolean().optional().describe("Incluir multa/juros já devidos"),
        keep_early_payment_discount: z.boolean().optional(),
      },
      annotations: DESTRUCTIVE,
    },
    safe(async (a) =>
      iugu("POST", `/v1/invoices/${encodeURIComponent(a.id)}/duplicate`, {
        body: {
          due_date: a.due_date,
          items: a.items ? mapItems(a.items) : undefined,
          ignore_due_email: a.ignore_due_email,
          current_fines_option: a.current_fines_option,
          keep_early_payment_discount: a.keep_early_payment_discount,
        },
      }),
    ),
  );

  server.registerTool(
    "cancel_invoice",
    {
      title: "Cancelar fatura",
      description:
        "Cancela uma fatura pendente. Não dá para desfazer. Faturas pagas não são canceladas (seria reembolso, que este conector não faz). Confirme com o usuário antes.",
      inputSchema: { id: z.string().min(1) },
      annotations: DESTRUCTIVE,
    },
    safe(async ({ id }) => iugu("PUT", `/v1/invoices/${encodeURIComponent(id)}/cancel`)),
  );

  // =====================================================================
  // ASSINATURAS
  // =====================================================================

  server.registerTool(
    "list_subscriptions",
    {
      title: "Listar assinaturas",
      description: "Lista assinaturas do iugu da escola Nossa. Filtros por status, cliente, plano e busca livre.",
      inputSchema: {
        ...paging,
        status: z.enum(["active", "suspended"]).optional(),
        customer_id: z.string().optional(),
        plan_identifier: z.string().optional(),
        query: z.string().optional(),
      },
      annotations: READ,
    },
    safe(async (a) => {
      const resp = await iugu<ListResp>("GET", "/v1/subscriptions", {
        query: {
          limit: a.limit,
          start: a.start,
          status_filter: a.status,
          customer_id: a.customer_id,
          plan_identifier: a.plan_identifier,
          query: a.query,
          "sortBy[created_at]": "desc",
        },
      });
      return listResult(resp, subscriptionSummary, a.start);
    }),
  );

  server.registerTool(
    "get_subscription",
    {
      title: "Consultar assinatura",
      description: "Retorna uma assinatura completa (plano, subitens, faturas recentes, logs).",
      inputSchema: { id: z.string().min(1) },
      annotations: READ,
    },
    safe(async ({ id }) => iugu("GET", `/v1/subscriptions/${encodeURIComponent(id)}`)),
  );

  server.registerTool(
    "list_plans",
    {
      title: "Listar planos",
      description: "Lista os planos cadastrados no iugu (identificador, valor, intervalo). Útil antes de criar ou trocar o plano de uma assinatura.",
      inputSchema: { ...paging, query: z.string().optional() },
      annotations: READ,
    },
    safe(async (a) => {
      const resp = await iugu<ListResp>("GET", "/v1/plans", {
        query: { limit: a.limit, start: a.start, query: a.query },
      });
      return listResult(
        resp,
        (p) => ({
          id: p.id,
          identificador: p.identifier,
          nome: p.name,
          intervalo: `${p.interval} ${p.interval_type}`,
          valores: (p.prices ?? []).map((pr: Obj) => ({ moeda: pr.currency, valor: reais(pr.value_cents) })),
          metodo: p.payable_with,
        }),
        a.start,
      );
    }),
  );

  server.registerTool(
    "create_subscription",
    {
      title: "Criar assinatura",
      description:
        "Cria uma assinatura para um cliente iugu existente (use `create_customer` antes se precisar). Informe `plan_identifier` (veja `list_plans`) e/ou `subitems`. Gera cobrança conforme o plano. Confirme com o usuário antes.",
      inputSchema: {
        customer_id: z.string().min(1),
        plan_identifier: z.string().optional(),
        expires_at: date.optional().describe("Data da primeira cobrança"),
        subitems: z.array(subitem).optional(),
        payable_with: z.enum(["all", "credit_card", "bank_slip", "pix"]).optional(),
        only_on_charge_success: z.boolean().optional().describe("Só cria se a primeira cobrança no cartão passar"),
        ignore_due_email: z.boolean().optional(),
        suspend_on_invoice_expired: z.boolean().optional(),
        custom_variables: customVariables,
      },
      annotations: WRITE,
    },
    safe(async (a) => {
      if (!a.plan_identifier && !a.subitems?.length) {
        throw new Error("Informe plan_identifier ou subitems.");
      }
      return iugu("POST", "/v1/subscriptions", {
        body: {
          customer_id: a.customer_id,
          plan_identifier: a.plan_identifier,
          expires_at: a.expires_at,
          subitems: a.subitems ? mapSubitems(a.subitems) : undefined,
          payable_with: a.payable_with,
          only_on_charge_success: a.only_on_charge_success,
          ignore_due_email: a.ignore_due_email,
          suspend_on_invoice_expired: a.suspend_on_invoice_expired,
          custom_variables: a.custom_variables,
        },
      });
    }),
  );

  server.registerTool(
    "update_subscription",
    {
      title: "Alterar assinatura",
      description:
        "Altera uma assinatura: próxima data de cobrança, subitens, forma de pagamento, variáveis. Para trocar de plano use `plan_identifier` (aplica a troca imediatamente via change_plan). Campos omitidos ficam como estão. Confirme com o usuário antes.",
      inputSchema: {
        id: z.string().min(1),
        plan_identifier: z.string().optional().describe("Novo plano (troca imediata)"),
        expires_at: date.optional().describe("Nova data da próxima cobrança"),
        subitems: z.array(subitem).optional().describe("Substitui os subitens"),
        payable_with: z.enum(["all", "credit_card", "bank_slip", "pix"]).optional(),
        ignore_due_email: z.boolean().optional(),
        suspend_on_invoice_expired: z.boolean().optional(),
        custom_variables: customVariables,
      },
      annotations: WRITE,
    },
    safe(async (a) => {
      const id = encodeURIComponent(a.id);
      if (a.plan_identifier) {
        await iugu("POST", `/v1/subscriptions/${id}/change_plan/${encodeURIComponent(a.plan_identifier)}`);
      }
      const body = {
        expires_at: a.expires_at,
        subitems: a.subitems ? mapSubitems(a.subitems) : undefined,
        payable_with: a.payable_with,
        ignore_due_email: a.ignore_due_email,
        suspend_on_invoice_expired: a.suspend_on_invoice_expired,
        custom_variables: a.custom_variables,
      };
      const hasFields = Object.values(body).some((v) => v !== undefined);
      return hasFields
        ? iugu("PUT", `/v1/subscriptions/${id}`, { body })
        : iugu("GET", `/v1/subscriptions/${id}`);
    }),
  );

  server.registerTool(
    "cancel_subscription",
    {
      title: "Cancelar assinatura",
      description:
        "Cancela (suspende) uma assinatura: o iugu para de gerar novas cobranças. Faturas já emitidas continuam valendo — cancele-as com `cancel_invoice` se for o caso. Pode ser revertido com `reactivate_subscription`. Confirme com o usuário antes.",
      inputSchema: { id: z.string().min(1) },
      annotations: DESTRUCTIVE,
    },
    safe(async ({ id }) => iugu("POST", `/v1/subscriptions/${encodeURIComponent(id)}/suspend`)),
  );

  server.registerTool(
    "reactivate_subscription",
    {
      title: "Reativar assinatura",
      description: "Reativa uma assinatura suspensa/cancelada. Pode gerar cobrança imediata se a data já passou.",
      inputSchema: { id: z.string().min(1) },
      annotations: WRITE,
    },
    safe(async ({ id }) => iugu("POST", `/v1/subscriptions/${encodeURIComponent(id)}/activate`)),
  );

  // =====================================================================
  // CLIENTES
  // =====================================================================

  server.registerTool(
    "list_customers",
    {
      title: "Listar clientes",
      description: "Lista clientes do iugu da escola Nossa. `query` busca por nome, e-mail ou CPF/CNPJ.",
      inputSchema: { ...paging, query: z.string().optional() },
      annotations: READ,
    },
    safe(async (a) => {
      const resp = await iugu<ListResp>("GET", "/v1/customers", {
        query: { limit: a.limit, start: a.start, query: a.query, "sortBy[created_at]": "desc" },
      });
      return listResult(resp, customerSummary, a.start);
    }),
  );

  server.registerTool(
    "get_customer",
    {
      title: "Consultar cliente",
      description: "Retorna um cliente completo (dados, endereço, formas de pagamento salvas).",
      inputSchema: { id: z.string().min(1) },
      annotations: READ,
    },
    safe(async ({ id }) => iugu("GET", `/v1/customers/${encodeURIComponent(id)}`)),
  );

  server.registerTool(
    "create_customer",
    {
      title: "Criar cliente",
      description:
        "Cria um cliente no iugu da escola Nossa. Antes, use `list_customers` com o e-mail para não duplicar.",
      inputSchema: {
        email: z.string().email(),
        name: z.string().min(1),
        cpf_cnpj: z.string().optional(),
        phone_prefix: z.string().optional().describe("DDD, ex.: 11"),
        phone: z.string().optional(),
        cc_emails: z.string().optional().describe("E-mails em cópia, separados por vírgula"),
        zip_code: z.string().optional(),
        street: z.string().optional(),
        number: z.string().optional(),
        district: z.string().optional(),
        city: z.string().optional(),
        state: z.string().optional(),
        complement: z.string().optional(),
        notes: z.string().optional(),
        custom_variables: customVariables,
      },
      annotations: WRITE,
    },
    safe(async (a) => iugu("POST", "/v1/customers", { body: a })),
  );
}
