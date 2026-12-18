import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import {
  IuguRateLimitError,
  iuguList,
  iuguSweepByCreatedAt,
  iuguRequest,
  mapLimit,
  parseInvoiceRef,
  toCents,
  toReais,
} from "./iugu-api.js";
import { cached, invalidate, HOUR, MIN } from "./cache.js";

/**
 * Ferramentas de acesso total ao iugu da ESCOLA NOSSA: faturas, assinaturas, planos,
 * clientes e formas de pagamento. Mesmas ferramentas do conector do DSM no amuri-money, com nomes _nossa_:
 * valores em reais, fatura aceita id/URL/order_id, "cancelar assinatura"
 * suspende (reversível), e não há reembolso nem exclusão definitiva.
 */

// ---------- tipos da API (só o que usamos) ----------

type IuguItem = { id?: string; description?: string; quantity?: number; price_cents?: number };

type IuguInvoice = {
  id: string;
  status?: string;
  due_date?: string;
  created_at_iso?: string;
  created_at?: string;
  paid_at?: string | null;
  total_cents?: number;
  total_paid_cents?: number;
  email?: string;
  customer_id?: string | null;
  customer_name?: string | null;
  payer_name?: string | null;
  secure_url?: string;
  payable_with?: string | string[];
  order_id?: string | null;
  subscription_id?: string | null;
  installments?: number | null;
  paid?: string;
  items?: IuguItem[];
  bank_slip?: { digitable_line?: string } | null;
  pix?: { qrcode_text?: string } | null;
  financial_return_dates?: IuguReturnDate[] | null;
};

/**
 * Parcela da liberação financeira (quando o dinheiro cai na conta). Campos
 * conferidos na conta da escola: status "pending" ou "done", advanced indica
 * antecipação, executed_date é quando foi liberada.
 */
type IuguReturnDate = {
  installment?: number;
  return_date?: string;
  status?: string;
  amount_cents?: number;
  taxes_cents?: number;
  advanced?: boolean;
  advance_fee_cents?: number | null;
  executed_date?: string | null;
  executed_date_iso?: string | null;
};

type IuguSubitem = { id?: string; description?: string; price_cents?: number; quantity?: number; recurrent?: boolean };

type IuguSubscription = {
  id: string;
  suspended?: boolean;
  active?: boolean;
  in_trial?: boolean | null;
  plan_identifier?: string | null;
  plan_name?: string | null;
  price_cents?: number;
  expires_at?: string | null;
  cycled_at?: string | null;
  created_at?: string;
  customer_id?: string;
  customer_name?: string;
  customer_email?: string;
  payable_with?: string | string[];
  credits_based?: boolean;
  subitems?: IuguSubitem[];
  recent_invoices?: { id: string; due_date?: string; status?: string; total?: string }[] | null;
};

type IuguPaymentMethod = {
  id: string;
  description?: string;
  item_type?: string;
  data?: { brand?: string; display_number?: string; holder_name?: string; month?: number; year?: number };
};

type IuguCustomer = {
  id: string;
  name?: string;
  email?: string;
  cpf_cnpj?: string | null;
  phone_prefix?: string | null;
  phone?: string | null;
  notes?: string | null;
  cc_emails?: string | null;
  created_at?: string;
  default_payment_method_id?: string | null;
  payment_methods?: IuguPaymentMethod[];
  zip_code?: string | null;
  street?: string | null;
  number?: string | null;
  district?: string | null;
  city?: string | null;
  state?: string | null;
  complement?: string | null;
};

type IuguPlan = {
  id: string;
  name?: string;
  identifier?: string;
  interval?: number;
  interval_type?: string;
  payable_with?: string | string[];
  prices?: { currency?: string; value_cents?: number }[];
};

// ---------- formatação ----------

const today = () => new Date().toISOString().slice(0, 10);

function textResult(data: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }] };
}

function releasesOut(inv: IuguInvoice) {
  const parcels = inv.financial_return_dates ?? [];
  return parcels.map((p) => ({
    parcela: p.installment ?? null,
    de: parcels.length,
    previstaPara: p.return_date ?? null,
    valorLiquido: toReais(p.amount_cents),
    taxas: toReais(p.taxes_cents),
    liberada: p.status === "done",
    liberadaEm: (p.executed_date_iso ?? p.executed_date ?? null)?.slice(0, 10) ?? null,
    antecipada: !!p.advanced,
    taxaAntecipacao: toReais(p.advance_fee_cents ?? null),
  }));
}

function releaseSummary(inv: IuguInvoice) {
  const parcels = inv.financial_return_dates ?? [];
  if (!parcels.length) return null;
  const pend = parcels.filter((p) => p.status !== "done");
  const proxima = pend.map((p) => p.return_date ?? "").filter(Boolean).sort()[0] ?? null;
  return {
    parcelas: parcels.length,
    liberadas: parcels.length - pend.length,
    aLiberar: toReais(pend.reduce((a, p) => a + (p.amount_cents ?? 0), 0)),
    proximaLiberacao: proxima,
    antecipada: parcels.some((p) => p.advanced),
  };
}

function invoiceOut(inv: IuguInvoice, full = false) {
  const vencida = inv.status === "pending" && !!inv.due_date && inv.due_date < today();
  const base = {
    id: inv.id,
    status: inv.status,
    vencida,
    vencimento: inv.due_date,
    criadaEm: inv.created_at_iso ?? inv.created_at,
    pagaEm: inv.paid_at ?? null,
    valor: toReais(inv.total_cents),
    valorPago: toReais(inv.total_paid_cents),
    cliente: inv.customer_name || inv.payer_name || null,
    email: inv.email,
    customer_id: inv.customer_id ?? null,
    subscription_id: inv.subscription_id ?? null,
    order_id: inv.order_id ?? null,
    formasAceitas: inv.payable_with,
    pagaCom: inv.paid ?? null,
    url: inv.secure_url,
    liberacao: releaseSummary(inv),
  };
  if (!full) return base;
  return {
    ...base,
    parcelas: inv.installments ?? null,
    itens: (inv.items ?? []).map((i) => ({
      id: i.id,
      descricao: i.description,
      quantidade: i.quantity,
      preco: toReais(i.price_cents),
    })),
    linhaDigitavel: inv.bank_slip?.digitable_line ?? null,
    pixCopiaECola: inv.pix?.qrcode_text ?? null,
    liberacoes: releasesOut(inv),
  };
}

function paymentMethodOut(pm: IuguPaymentMethod, defaultId?: string | null) {
  return {
    id: pm.id,
    descricao: pm.description,
    tipo: pm.item_type,
    bandeira: pm.data?.brand ?? null,
    final: pm.data?.display_number ?? null,
    titular: pm.data?.holder_name ?? null,
    validade: pm.data?.month && pm.data?.year ? `${String(pm.data.month).padStart(2, "0")}/${pm.data.year}` : null,
    padrao: !!defaultId && pm.id === defaultId,
  };
}

function customerOut(c: IuguCustomer, methods?: IuguPaymentMethod[]) {
  const pms = methods ?? c.payment_methods ?? [];
  return {
    id: c.id,
    nome: c.name,
    email: c.email,
    cpfCnpj: c.cpf_cnpj ?? null,
    telefone: c.phone ? `${c.phone_prefix ?? ""}${c.phone}` : null,
    criadoEm: c.created_at,
    endereco: c.zip_code
      ? { cep: c.zip_code, rua: c.street, numero: c.number, bairro: c.district, cidade: c.city, uf: c.state, complemento: c.complement }
      : null,
    emailsEmCopia: c.cc_emails ?? null,
    observacoes: c.notes ?? null,
    formaPagamentoPadraoId: c.default_payment_method_id ?? null,
    temFormaPagamentoPadrao: !!c.default_payment_method_id,
    formasPagamento: pms.map((pm) => paymentMethodOut(pm, c.default_payment_method_id)),
  };
}

function paymentSummary(c: IuguCustomer | null) {
  if (!c) return null;
  const def = (c.payment_methods ?? []).find((pm) => pm.id === c.default_payment_method_id);
  return {
    temFormaPagamentoPadrao: !!c.default_payment_method_id,
    temCartao: (c.payment_methods ?? []).some((pm) => pm.item_type === "credit_card"),
    formaPadrao: def ? paymentMethodOut(def, c.default_payment_method_id) : null,
  };
}

/**
 * Na escola (dez/2026), 12 das 200 assinaturas não suspensas tinham a próxima
 * cobrança vencida há mais de 90 dias (9 há mais de um ano): pararam de cobrar
 * sem ser suspensas. Elas viram "parada", para "ativa" querer dizer cobrando.
 */
const STALE_DAYS = 45;

function subscriptionStatus(s: IuguSubscription): "suspensa" | "parada" | "ativa" | "inativa" {
  if (s.suspended) return "suspensa";
  if (s.active === false) return "inativa";
  const limit = new Date(Date.now() - STALE_DAYS * 864e5).toISOString().slice(0, 10);
  if (s.expires_at && s.expires_at.slice(0, 10) < limit) return "parada";
  return "ativa";
}

function subscriptionOut(s: IuguSubscription, full = false) {
  const status = subscriptionStatus(s);
  const valorCents =
    s.price_cents ??
    (s.subitems ?? []).filter((i) => i.recurrent !== false).reduce((acc, i) => acc + (i.price_cents ?? 0) * (i.quantity ?? 1), 0);
  const base = {
    id: s.id,
    status,
    emTrial: s.in_trial ?? false,
    plano: s.plan_name ?? null,
    planoIdentificador: s.plan_identifier ?? null,
    valor: toReais(valorCents),
    proximaCobranca: s.expires_at ?? null,
    ultimoCiclo: s.cycled_at ?? null,
    formasAceitas: s.payable_with,
    cliente: s.customer_name,
    email: s.customer_email,
    customer_id: s.customer_id,
  };
  if (!full) return base;
  return {
    ...base,
    criadaEm: s.created_at,
    baseadaEmCreditos: s.credits_based ?? false,
    subitens: (s.subitems ?? []).map((i) => ({
      id: i.id,
      descricao: i.description,
      preco: toReais(i.price_cents),
      quantidade: i.quantity,
      recorrente: i.recurrent,
    })),
    faturasRecentes: s.recent_invoices ?? [],
  };
}

// ---------- schemas de entrada compartilhados ----------

const payableWith = z
  .array(z.enum(["all", "credit_card", "bank_slip", "pix"]))
  .min(1)
  .describe("Formas aceitas: all, credit_card, bank_slip (boleto), pix.");

const isoDate = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Use AAAA-MM-DD");

const invoiceItem = z.object({
  description: z.string().min(1),
  quantity: z.number().int().min(1).default(1),
  price: z.number().positive().describe("Preço unitário em reais, ex. 199.90"),
});

const payer = z
  .object({
    name: z.string().optional(),
    cpf_cnpj: z.string().optional(),
    email: z.string().optional(),
    phone_prefix: z.string().optional(),
    phone: z.string().optional(),
    address: z
      .object({
        zip_code: z.string().optional(),
        street: z.string().optional(),
        number: z.string().optional(),
        district: z.string().optional(),
        city: z.string().optional(),
        state: z.string().optional(),
        country: z.string().optional(),
        complement: z.string().optional(),
      })
      .optional(),
  })
  .describe("Dados do pagador (obrigatórios para boleto registrado: nome, CPF/CNPJ e endereço).");

const invoiceFields = {
  email: z.string().email().optional(),
  due_date: isoDate.optional().describe("Vencimento, AAAA-MM-DD"),
  items: z.array(invoiceItem).min(1).optional(),
  customer_id: z.string().optional(),
  payable_with: payableWith.optional(),
  order_id: z.string().optional().describe("Identificador próprio, para achar a fatura depois"),
  payer: payer.optional(),
  discount: z.number().min(0).optional().describe("Desconto em reais"),
  max_installments_value: z.number().int().min(1).max(12).optional().describe("Máximo de parcelas no cartão"),
  fines: z.boolean().optional().describe("Cobrar multa e juros após o vencimento"),
  late_payment_fine: z.number().min(0).optional().describe("Multa por atraso, em %"),
  per_day_interest: z.boolean().optional().describe("Juros de 1% ao mês pro rata"),
  ensure_workday_due_date: z.boolean().optional(),
  ignore_due_email: z.boolean().optional().describe("true = não envia e-mail de cobrança"),
  notes: z.string().optional(),
};

type InvoiceArgs = {
  email?: string;
  due_date?: string;
  items?: { description: string; quantity: number; price: number }[];
  customer_id?: string;
  payable_with?: string[];
  order_id?: string;
  payer?: Record<string, unknown>;
  discount?: number;
  max_installments_value?: number;
  fines?: boolean;
  late_payment_fine?: number;
  per_day_interest?: boolean;
  ensure_workday_due_date?: boolean;
  ignore_due_email?: boolean;
  notes?: string;
};

function invoiceBody(a: InvoiceArgs) {
  return {
    email: a.email,
    due_date: a.due_date,
    items: a.items?.map((i) => ({ description: i.description, quantity: i.quantity, price_cents: toCents(i.price) })),
    customer_id: a.customer_id,
    payable_with: a.payable_with,
    order_id: a.order_id,
    payer: a.payer,
    discount_cents: a.discount === undefined ? undefined : toCents(a.discount),
    max_installments_value: a.max_installments_value,
    fines: a.fines,
    late_payment_fine: a.late_payment_fine,
    per_day_interest: a.per_day_interest,
    ensure_workday_due_date: a.ensure_workday_due_date,
    ignore_due_email: a.ignore_due_email,
    notes: a.notes,
  };
}

const customerFields = {
  name: z.string().optional(),
  email: z.string().email().optional(),
  cpf_cnpj: z.string().optional(),
  phone_prefix: z.string().optional().describe("DDD"),
  phone: z.string().optional(),
  cc_emails: z.string().optional().describe("E-mails em cópia, separados por vírgula"),
  notes: z.string().optional(),
  zip_code: z.string().optional(),
  street: z.string().optional(),
  number: z.string().optional(),
  district: z.string().optional(),
  city: z.string().optional(),
  state: z.string().optional(),
  complement: z.string().optional(),
};

const subitem = z.object({
  id: z.string().optional().describe("Id de um subitem existente (só ao alterar)"),
  description: z.string().optional(),
  price: z.number().min(0).optional().describe("Preço em reais"),
  quantity: z.number().int().min(1).optional(),
  recurrent: z.boolean().optional().describe("true = cobra em todo ciclo; false = só na próxima fatura"),
  remove: z.boolean().optional().describe("true = remove o subitem com este id"),
});

function subitemsBody(items?: z.infer<typeof subitem>[]) {
  return items?.map((i) => ({
    id: i.id,
    description: i.description,
    price_cents: i.price === undefined ? undefined : toCents(i.price),
    quantity: i.quantity,
    recurrent: i.recurrent,
    _destroy: i.remove ? true : undefined,
  }));
}

const listPaging = {
  max: z.number().int().min(1).max(1000).default(100).describe("Quantos trazer (até 1000)"),
  start: z.number().int().min(0).default(0).describe("Deslocamento, para paginar"),
};

const READ = { readOnlyHint: true, openWorldHint: true } as const;
const WRITE = { readOnlyHint: false, destructiveHint: false, openWorldHint: true } as const;
const DESTRUCTIVE = { readOnlyHint: false, destructiveHint: true, openWorldHint: true } as const;

// ---------- helpers de busca ----------

async function findInvoice(ref: string): Promise<IuguInvoice> {
  const id = parseInvoiceRef(ref);
  if (id) return iuguRequest<IuguInvoice>("GET", `/v1/invoices/${id}`);
  // Não parece id nem URL: tenta como order_id.
  const { items } = await iuguList<IuguInvoice>("/v1/invoices", { query: ref }, { max: 100 });
  const hit = items.filter((i) => i.order_id === ref.trim());
  if (hit.length === 1) return iuguRequest<IuguInvoice>("GET", `/v1/invoices/${hit[0].id}`);
  if (hit.length > 1) {
    throw new Error(`Mais de uma fatura com order_id "${ref}": ${hit.map((h) => h.id).join(", ")}. Use o id.`);
  }
  throw new Error(`Fatura "${ref}" não encontrada (aceito id, URL da fatura ou order_id).`);
}

/**
 * Assinaturas lidas pelo id ficam 12 horas em memória. Na escola, a listagem do
 * iugu omite ~240 assinaturas, e lê-las todas pelo id de uma vez fez o iugu
 * bloquear /v1/subscriptions/:id por 51 minutos. Então: cache longo, leitura
 * uma a uma, e no primeiro 429 o conector para de ler até o iugu liberar.
 * Alterar, suspender ou reativar por aqui invalida a assinatura no cache.
 */
const SUB_CACHE_MS = 12 * 60 * 60_000;
const subCache = new Map<string, { at: number; sub: IuguSubscription }>();
let subReadBlockedUntil = 0;

function cachedSubscription(id: string): IuguSubscription | null {
  const hit = subCache.get(id);
  return hit && Date.now() - hit.at < SUB_CACHE_MS ? hit.sub : null;
}

async function readSubscription(id: string): Promise<IuguSubscription> {
  const wait = subReadBlockedUntil - Date.now();
  if (wait > 0) throw new IuguRateLimitError(wait / 1000, "/v1/subscriptions/:id");
  try {
    const sub = await iuguRequest<IuguSubscription>("GET", `/v1/subscriptions/${encodeURIComponent(id)}`);
    subCache.set(id, { at: Date.now(), sub });
    return sub;
  } catch (e) {
    if (e instanceof IuguRateLimitError) subReadBlockedUntil = Date.now() + e.retryAfterSec * 1000;
    throw e;
  }
}

async function getCustomerWithMethods(id: string): Promise<IuguCustomer> {
  const [c, pms] = await Promise.all([
    iuguRequest<IuguCustomer>("GET", `/v1/customers/${id}`),
    iuguRequest<IuguPaymentMethod[]>("GET", `/v1/customers/${id}/payment_methods`).catch(() => null),
  ]);
  if (pms) c.payment_methods = pms;
  return c;
}

// ---------- caches (ver cache.ts) ----------

const SWEEP_TTL = { freshMs: 10 * MIN, staleMs: 6 * HOUR };

/** Todas as assinaturas da escola, varridas uma vez e filtradas em memória. */
function allSubscriptions() {
  return cached("subs:all", SWEEP_TTL, () => iuguSweepByCreatedAt<IuguSubscription>("/v1/subscriptions", {}));
}

/** Todos os clientes da escola, idem. */
function allCustomers() {
  return cached("cust:all", SWEEP_TTL, () => iuguSweepByCreatedAt<IuguCustomer>("/v1/customers", {}));
}

/** Faturas pagas numa janela de pagamento (base do get_nossa_month). */
function paidInvoices(from: string, to: string) {
  return cached(`paid:${from}|${to}`, { freshMs: 15 * MIN, staleMs: 6 * HOUR }, () =>
    iuguList<IuguInvoice>(
      "/v1/invoices",
      { status_filter: "paid", paid_at_from: from, paid_at_to: to, "sortBy[paid_at]": "asc" },
      { max: 10000 },
    ),
  );
}

function monthWindow(year: number, month: number) {
  const pad = (n: number) => String(n).padStart(2, "0");
  const prefix = `${year}-${pad(month)}`;
  const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  const from = new Date(Date.UTC(year, month - 1 - 13, 1)).toISOString().slice(0, 10);
  return { prefix, from, to: `${prefix}-${pad(lastDay)}` };
}

/** Aquece os caches ao subir e periodicamente, para ninguém esperar a varredura. */
export async function warmCaches() {
  const t0 = Date.now();
  const now = new Date();
  const w = monthWindow(now.getUTCFullYear(), now.getUTCMonth() + 1);
  const results = await Promise.allSettled([allSubscriptions(), allCustomers(), paidInvoices(w.from, w.to)]);
  const falhas = results.filter((r) => r.status === "rejected").length;
  console.log(`[cache] aquecido em ${Date.now() - t0}ms${falhas ? `, ${falhas} falha(s)` : ""}`);
}

/**
 * Todas as assinaturas, pela varredura por data de criação (ver
 * iuguSweepByCreatedAt): a listagem simples do iugu corta em 49 na escola, e
 * nenhuma consulta passa de 200. Opcionalmente confere com as assinaturas
 * citadas nas faturas dos últimos `months` meses; as que faltarem são lidas
 * pelo id (no máximo `maxReads`, com o freio de readSubscription).
 */
async function discoverSubscriptions({
  customer_id,
  checkInvoices,
  months,
  maxReads,
}: {
  customer_id?: string;
  checkInvoices: boolean;
  months: number;
  maxReads: number;
}) {
  const sweep = await allSubscriptions();
  const items = customer_id ? sweep.value.items.filter((s) => s.customer_id === customer_id) : sweep.value.items;
  const byId = new Map(items.map((s) => [s.id, s]));
  const fontes: Record<string, unknown> = {
    varreduraPorDataDeCriacao: sweep.value.items.length,
    cacheIdadeSeg: sweep.fromCache ? sweep.ageSec : 0,
  };
  if (!checkInvoices) return { items: [...byId.values()], fontes };

  const since = new Date();
  since.setUTCMonth(since.getUTCMonth() - months);
  const sinceIso = since.toISOString().slice(0, 10);
  const { items: invoices } = await iuguList<IuguInvoice>(
    "/v1/invoices",
    { customer_id, created_at_from: sinceIso },
    { max: 5000 },
  );
  const cited = [...new Set(invoices.map((i) => i.subscription_id).filter((x): x is string => !!x))];
  const missing = cited.filter((id) => !byId.has(id));
  const naoLidas: string[] = [];
  let bloqueio: string | null = null;
  let lidas = 0;
  for (const id of missing) {
    const hit = cachedSubscription(id);
    if (hit) {
      byId.set(id, hit);
      continue;
    }
    if (bloqueio || lidas >= maxReads) {
      naoLidas.push(id);
      continue;
    }
    try {
      byId.set(id, await readSubscription(id));
      lidas++;
    } catch (e) {
      if (e instanceof IuguRateLimitError) bloqueio = e.message;
      naoLidas.push(id);
    }
  }
  Object.assign(fontes, {
    faturasVarridas: invoices.length,
    desdeData: sinceIso,
    citadasNasFaturas: cited.length,
    citadasForaDaVarredura: missing.length,
    lidasPeloId: lidas,
    naoLidas,
    bloqueioIugu: bloqueio,
  });
  return { items: [...byId.values()], fontes };
}

// ---------- registro ----------

export function registerTools(server: McpServer) {
  // ===== Faturas =====

  server.registerTool(
    "list_nossa_invoices",
    {
      title: "Listar faturas (Nossa)",
      description:
        "Lista faturas da iugu da escola Nossa em qualquer status, com filtro por cliente e por data. status 'vencida' = pendente com vencimento já passado. date_field escolhe qual data o intervalo from/to filtra: criação (padrão), pagamento ou vencimento. Valores em reais. A API da Iugu é lenta (10 a 25s por página de 100).",
      inputSchema: {
        status: z
          .enum([
            "pending",
            "vencida",
            "paid",
            "canceled",
            "partially_paid",
            "refunded",
            "expired",
            "authorized",
            "in_protest",
            "chargeback",
            "draft",
            "externally_paid",
          ])
          .optional()
          .describe("pending=pendente, vencida, paid=paga, canceled=cancelada, draft=rascunho etc."),
        customer_id: z.string().optional(),
        query: z.string().optional().describe("Busca livre (nome, e-mail, id)"),
        date_field: z.enum(["created", "paid", "due"]).default("created"),
        from: isoDate.optional(),
        to: isoDate.optional(),
        ...listPaging,
      },
      annotations: READ,
    },
    async ({ status, customer_id, query, date_field, from, to, max, start }) => {
      const q: Record<string, string | undefined> = {
        status_filter: status === "vencida" ? "pending" : status,
        customer_id,
        query,
      };
      if (date_field === "created") {
        q.created_at_from = from;
        q.created_at_to = to;
        q["sortBy[created_at]"] = "desc";
      } else if (date_field === "paid") {
        q.paid_at_from = from;
        q.paid_at_to = to;
        q["sortBy[paid_at]"] = "desc";
      } else {
        q["sortBy[due_date]"] = "desc";
      }

      // Vencimento e "vencida" a API não filtra: varremos mais e filtramos aqui.
      const localFilter = date_field === "due" || status === "vencida";
      const scan = localFilter ? Math.max(max, 1000) : max;
      const res = await iuguList<IuguInvoice>("/v1/invoices", q, { max: scan, start });
      let items = res.items;
      if (status === "vencida") items = items.filter((i) => !!i.due_date && i.due_date < today());
      if (date_field === "due") {
        items = items.filter((i) => (!from || (i.due_date ?? "") >= from) && (!to || (i.due_date ?? "") <= to));
      }
      const out = items.slice(0, max).map((i) => invoiceOut(i));
      const totalValor = out.reduce((acc, i) => acc + (i.valor ?? 0), 0);
      return textResult({
        count: out.length,
        totalValor: +totalValor.toFixed(2),
        totalNaIugu: localFilter ? undefined : res.totalItems,
        varridas: localFilter ? res.items.length : undefined,
        haMais: res.truncated || items.length > max,
        invoices: out,
      });
    },
  );

  server.registerTool(
    "get_nossa_invoice",
    {
      title: "Ler fatura (Nossa)",
      description:
        "Lê uma fatura completa (itens, linha digitável, PIX copia-e-cola, URL) e, se paga, a liberação financeira por parcela: data prevista em que o dinheiro cai na conta, valor líquido, taxas, se já foi liberada (e quando) e se foi antecipada. Aceita o id, a URL da fatura ou o order_id.",
      inputSchema: { ref: z.string().min(1).describe("Id, URL da fatura ou order_id") },
      annotations: READ,
    },
    async ({ ref }) => textResult(invoiceOut(await findInvoice(ref), true)),
  );

  server.registerTool(
    "create_nossa_invoice",
    {
      title: "Criar fatura (Nossa)",
      description:
        "Cria uma fatura na iugu da escola Nossa. Obrigatórios: email, due_date e items (preços em reais). Para vincular a um cliente existente, passe customer_id. Por padrão a Iugu envia o e-mail de cobrança; ignore_due_email=true evita.",
      inputSchema: {
        ...invoiceFields,
        email: z.string().email(),
        due_date: isoDate.describe("Vencimento, AAAA-MM-DD"),
        items: z.array(invoiceItem).min(1),
      },
      annotations: WRITE,
    },
    async (args) => {
      const inv = await iuguRequest<IuguInvoice>("POST", "/v1/invoices", { body: invoiceBody(args) });
      return textResult({ criada: true, invoice: invoiceOut(inv, true) });
    },
  );

  server.registerTool(
    "update_nossa_invoice",
    {
      title: "Alterar fatura (Nossa, rascunho)",
      description:
        "Altera uma fatura em rascunho (status draft). A Iugu não deixa alterar fatura já emitida: para mudar o vencimento de uma pendente use duplicate_nossa_invoice (segunda via); para mudar o valor, cancele e crie outra. Passar items substitui os itens.",
      inputSchema: { ref: z.string().min(1).describe("Id, URL ou order_id"), ...invoiceFields },
      annotations: WRITE,
    },
    async ({ ref, ...args }) => {
      const cur = await findInvoice(ref);
      if (cur.status !== "draft") {
        throw new Error(
          `A fatura ${cur.id} está "${cur.status}"; só rascunho pode ser alterado. Use duplicate_nossa_invoice para novo vencimento, ou cancele e crie outra.`,
        );
      }
      const body: Record<string, unknown> = invoiceBody(args);
      if (args.items && cur.items?.length) {
        // Substitui: remove os itens antigos e põe os novos.
        body.items = [
          ...cur.items.map((i) => ({ id: i.id, _destroy: true })),
          ...(body.items as unknown[]),
        ];
      }
      const inv = await iuguRequest<IuguInvoice>("PUT", `/v1/invoices/${cur.id}`, { body });
      return textResult({ alterada: true, invoice: invoiceOut(inv, true) });
    },
  );

  server.registerTool(
    "duplicate_nossa_invoice",
    {
      title: "Gerar segunda via de fatura (Nossa)",
      description:
        "Gera a segunda via de uma fatura pendente ou vencida com novo vencimento. A Iugu CANCELA a fatura original e cria outra, com id e URL novos.",
      inputSchema: {
        ref: z.string().min(1).describe("Id, URL ou order_id"),
        due_date: isoDate.describe("Novo vencimento, AAAA-MM-DD"),
        ignore_due_email: z.boolean().optional(),
        current_fines_option: z.boolean().optional().describe("true = inclui multa e juros já acumulados"),
        keep_early_payment_discount: z.boolean().optional(),
      },
      annotations: DESTRUCTIVE,
    },
    async ({ ref, ...rest }) => {
      const cur = await findInvoice(ref);
      const inv = await iuguRequest<IuguInvoice>("POST", `/v1/invoices/${cur.id}/duplicate`, { body: rest });
      return textResult({ original: cur.id, originalCancelada: true, novaFatura: invoiceOut(inv, true) });
    },
  );

  server.registerTool(
    "cancel_nossa_invoice",
    {
      title: "Cancelar fatura (Nossa)",
      description: "Cancela uma fatura pendente. Não reembolsa fatura paga (isso fica de fora deste conector).",
      inputSchema: { ref: z.string().min(1).describe("Id, URL ou order_id") },
      annotations: DESTRUCTIVE,
    },
    async ({ ref }) => {
      const cur = await findInvoice(ref);
      const inv = await iuguRequest<IuguInvoice>("PUT", `/v1/invoices/${cur.id}/cancel`);
      return textResult({ cancelada: inv.status === "canceled", invoice: invoiceOut(inv) });
    },
  );

  server.registerTool(
    "send_nossa_invoice_email",
    {
      title: "Reenviar e-mail da fatura (Nossa)",
      description: "Reenvia ao cliente o e-mail de cobrança da fatura.",
      inputSchema: { ref: z.string().min(1).describe("Id, URL ou order_id") },
      annotations: WRITE,
    },
    async ({ ref }) => {
      const cur = await findInvoice(ref);
      await iuguRequest("POST", `/v1/invoices/${cur.id}/send_email`);
      return textResult({ enviado: true, id: cur.id, email: cur.email });
    },
  );

  server.registerTool(
    "get_nossa_month",
    {
      title: "Recebido e a receber no mês (Nossa)",
      description:
        "Liberações financeiras do iugu da escola Nossa no mês: quanto já caiu na conta (liberado) e quanto ainda vai cair (a liberar), parcela por parcela, a partir das faturas pagas nos 13 meses anteriores. Mostra cliente, data do pagamento, data prevista de liberação, parcela, valor líquido e se foi antecipada. Como o get_iugu_month do DSM. Lento: 20 a 60s.",
      inputSchema: {
        month: z.number().int().min(1).max(12),
        year: z.number().int().min(2021).max(2100),
        include_items: z.boolean().default(true).describe("false = só os totais"),
      },
      annotations: READ,
    },
    async ({ month, year, include_items }) => {
      const { prefix, from } = monthWindow(year, month);
      const w = monthWindow(year, month);
      const paid = await paidInvoices(w.from, w.to);
      const { items: invoices, truncated } = paid.value;
      const today = new Date().toISOString().slice(0, 10);
      type Row = {
        cliente: string;
        fatura: string;
        pagaEm: string | null;
        liberaEm: string;
        parcela: string;
        valorLiquido: number;
        antecipada: boolean;
        metodo: string | null;
      };
      const liberado: Row[] = [];
      const aLiberar: Row[] = [];
      let liberadoCents = 0;
      let aLiberarCents = 0;
      let pendentesComDataPassada = 0;
      for (const inv of invoices) {
        const parcels = inv.financial_return_dates ?? [];
        for (const p of parcels) {
          const rd = (p.return_date ?? "").slice(0, 10);
          if (!rd.startsWith(prefix)) continue;
          const cents = p.amount_cents ?? 0;
          const row: Row = {
            cliente: inv.customer_name || inv.payer_name || inv.email || "(sem nome)",
            fatura: inv.id,
            pagaEm: (inv.paid_at ?? "").slice(0, 10) || null,
            liberaEm: rd,
            parcela: `${p.installment ?? 1}/${parcels.length}`,
            valorLiquido: toReais(cents) ?? 0,
            antecipada: !!p.advanced,
            metodo: inv.paid ?? (Array.isArray(inv.payable_with) ? inv.payable_with.join(",") : inv.payable_with ?? null),
          };
          if (p.status === "done") {
            liberadoCents += cents;
            liberado.push(row);
          } else {
            if (rd < today) pendentesComDataPassada++;
            aLiberarCents += cents;
            aLiberar.push(row);
          }
        }
      }
      const byDate = (a: Row, b: Row) => a.liberaEm.localeCompare(b.liberaEm);
      liberado.sort(byDate);
      aLiberar.sort(byDate);
      return textResult({
        month,
        year,
        liberado: { total: toReais(liberadoCents), parcelas: liberado.length, ...(include_items ? { items: liberado } : {}) },
        aLiberar: { total: toReais(aLiberarCents), parcelas: aLiberar.length, ...(include_items ? { items: aLiberar } : {}) },
        pendentesComDataPassada,
        faturasPagasVarridas: invoices.length,
        pagasDesde: from,
        truncado: truncated,
        cacheIdadeSeg: paid.fromCache ? paid.ageSec : 0,
      });
    },
  );

  // ===== Assinaturas e planos =====

  server.registerTool(
    "list_nossa_subscriptions",
    {
      title: "Listar assinaturas (Nossa)",
      description:
        "Lista TODAS as assinaturas do iugu da escola Nossa: status (ativa = cobrando; parada = não suspensa, mas sem cobrar há mais de 45 dias; suspensa; inativa), plano, valor, próxima cobrança, cliente. A listagem simples do iugu devolve só uma parte (corta em 49 e nunca passa de 200), então o conector varre por janelas de data de criação desde 2021 e filtra status, plano e busca do lado dele. Leva de 20 a 60s. check_invoices=true confere também com as assinaturas citadas nas faturas dos últimos `months` meses (mais lento). Com include_payment_method=true consulta também o cliente de cada assinatura devolvida, para dizer se há cartão/forma padrão (mais lento).",
      inputSchema: {
        status: z
          .enum(["ativa", "parada", "suspensa", "inativa"])
          .optional()
          .describe("ativa = cobrando; parada = não suspensa mas próxima cobrança vencida há mais de 45 dias; suspensa; inativa"),
        customer_id: z.string().optional(),
        plan_identifier: z.string().optional(),
        query: z.string().optional().describe("Busca livre (nome, e-mail, plano, id)"),
        include_payment_method: z.boolean().default(false),
        check_invoices: z.boolean().default(false),
        months: z.number().int().min(1).max(36).default(13).describe("Só com check_invoices"),
        max_reads: z
          .number()
          .int()
          .min(0)
          .max(100)
          .default(20)
          .describe("Só com check_invoices: quantas ausentes ler pelo id"),
        ...listPaging,
      },
      annotations: READ,
    },
    async ({ status, customer_id, plan_identifier, query, include_payment_method, check_invoices, months, max_reads, max, start }) => {
      const found = await discoverSubscriptions({ customer_id, checkInvoices: check_invoices, months, maxReads: max_reads });
      let subs = found.items;
      if (query) {
        const q = query.toLowerCase();
        subs = subs.filter((s) =>
          [s.customer_name, s.customer_email, s.plan_name, s.plan_identifier, s.id].some((f) =>
            (f ?? "").toLowerCase().includes(q),
          ),
        );
      }
      if (plan_identifier) subs = subs.filter((s) => s.plan_identifier === plan_identifier);
      if (status) subs = subs.filter((s) => subscriptionStatus(s) === status);
      subs.sort((x, y) => (x.expires_at ?? "9999").localeCompare(y.expires_at ?? "9999"));
      const filtradas = subs.length;
      subs = subs.slice(start, start + max);

      let customers = new Map<string, IuguCustomer | null>();
      if (include_payment_method) {
        const ids = [...new Set(subs.map((s) => s.customer_id).filter((x): x is string => !!x))];
        const got = await mapLimit(ids, 4, (id) => getCustomerWithMethods(id).catch(() => null));
        customers = new Map(ids.map((id, i) => [id, got[i]]));
      }
      const out = subs.map((s) => ({
        ...subscriptionOut(s),
        ...(include_payment_method
          ? { pagamento: paymentSummary(customers.get(s.customer_id ?? "") ?? null) }
          : {}),
      }));
      return textResult({
        count: out.length,
        totalFiltradas: filtradas,
        haMais: start + max < filtradas,
        fontes: found.fontes,
        subscriptions: out,
      });
    },
  );

  server.registerTool(
    "get_nossa_subscription",
    {
      title: "Ler assinatura (Nossa)",
      description:
        "Lê uma assinatura completa: status, plano, valor, próxima cobrança, subitens, faturas recentes, e a forma de pagamento padrão do cliente (se tem cartão vinculado).",
      inputSchema: { id: z.string().min(1) },
      annotations: READ,
    },
    async ({ id }) => {
      const s = await readSubscription(id);
      const c = s.customer_id ? await getCustomerWithMethods(s.customer_id).catch(() => null) : null;
      return textResult({ ...subscriptionOut(s, true), pagamento: paymentSummary(c) });
    },
  );

  server.registerTool(
    "list_nossa_plans",
    {
      title: "Listar planos (Nossa)",
      description: "Lista os planos de assinatura do iugu da escola Nossa (identificador, nome, intervalo, preço em reais).",
      inputSchema: { query: z.string().optional(), ...listPaging },
      annotations: READ,
    },
    async ({ query, max, start }) => {
      const res = await iuguList<IuguPlan>("/v1/plans", { query }, { max, start });
      return textResult({
        count: res.items.length,
        plans: res.items.map((p) => ({
          id: p.id,
          identificador: p.identifier,
          nome: p.name,
          intervalo: `${p.interval} ${p.interval_type}`,
          preco: toReais(p.prices?.find((x) => (x.currency ?? "BRL") === "BRL")?.value_cents),
          formasAceitas: p.payable_with,
        })),
      });
    },
  );

  const subscriptionFields = {
    expires_at: isoDate.optional().describe("Data da próxima cobrança, AAAA-MM-DD"),
    payable_with: payableWith.optional(),
    subitems: z.array(subitem).optional(),
    ignore_due_email: z.boolean().optional(),
    only_on_charge_success: z.boolean().optional().describe("Só cria/renova se a cobrança no cartão passar"),
    suspend_on_invoice_expired: z.boolean().optional(),
    only_charge_on_due_date: z.boolean().optional(),
  };

  server.registerTool(
    "create_nossa_subscription",
    {
      title: "Criar assinatura (Nossa)",
      description:
        "Cria uma assinatura para um cliente existente num plano (use list_nossa_plans e list_nossa_customers). Para cobrar no cartão, o cliente precisa de forma de pagamento padrão (set_nossa_default_payment_method) e payable_with deve incluir credit_card. Cartão só fica salvo se o cliente marcou \"Usar este cartão de crédito em cobranças futuras\" numa fatura.",
      inputSchema: {
        customer_id: z.string().min(1),
        plan_identifier: z.string().min(1),
        ...subscriptionFields,
      },
      annotations: WRITE,
    },
    async ({ subitems, ...rest }) => {
      const s = await iuguRequest<IuguSubscription>("POST", "/v1/subscriptions", {
        body: { ...rest, subitems: subitemsBody(subitems) },
      });
      invalidate("subs:");
      return textResult({ criada: true, subscription: subscriptionOut(s, true) });
    },
  );

  server.registerTool(
    "update_nossa_subscription",
    {
      title: "Alterar assinatura (Nossa)",
      description:
        "Altera uma assinatura: próxima cobrança, formas de pagamento, subitens (adicionar, alterar com id, remover com remove=true) e plano. Trocar o plano (plan_identifier) usa o change_plan da Iugu, que vale na hora e pode gerar fatura proporcional.",
      inputSchema: {
        id: z.string().min(1),
        plan_identifier: z.string().optional().describe("Novo plano"),
        ...subscriptionFields,
      },
      annotations: WRITE,
    },
    async ({ id, plan_identifier, subitems, ...rest }) => {
      const body = { ...rest, subitems: subitemsBody(subitems) };
      const hasBody = Object.values(body).some((v) => v !== undefined);
      let s: IuguSubscription | null = null;
      if (hasBody) s = await iuguRequest<IuguSubscription>("PUT", `/v1/subscriptions/${id}`, { body });
      if (plan_identifier) {
        s = await iuguRequest<IuguSubscription>(
          "POST",
          `/v1/subscriptions/${id}/change_plan/${encodeURIComponent(plan_identifier)}`,
        );
      }
      if (!s) throw new Error("Nada para alterar.");
      subCache.delete(id);
      invalidate("subs:");
      return textResult({ alterada: true, subscription: subscriptionOut(s, true) });
    },
  );

  server.registerTool(
    "cancel_nossa_subscription",
    {
      title: "Cancelar (suspender) assinatura (Nossa)",
      description:
        "Cancela uma assinatura suspendendo-a: para de gerar cobranças e pode ser reativada com activate_nossa_subscription. Faturas já emitidas continuam valendo (cancele-as com cancel_nossa_invoice se for o caso).",
      inputSchema: { id: z.string().min(1) },
      annotations: DESTRUCTIVE,
    },
    async ({ id }) => {
      const s = await iuguRequest<IuguSubscription>("POST", `/v1/subscriptions/${id}/suspend`);
      subCache.delete(id);
      invalidate("subs:");
      return textResult({ suspensa: !!s.suspended, subscription: subscriptionOut(s) });
    },
  );

  server.registerTool(
    "activate_nossa_subscription",
    {
      title: "Reativar assinatura (Nossa)",
      description: "Reativa uma assinatura suspensa. Pode gerar cobrança imediata se a próxima cobrança já passou.",
      inputSchema: { id: z.string().min(1) },
      annotations: WRITE,
    },
    async ({ id }) => {
      const s = await iuguRequest<IuguSubscription>("POST", `/v1/subscriptions/${id}/activate`);
      subCache.delete(id);
      invalidate("subs:");
      return textResult({ ativa: !s.suspended, subscription: subscriptionOut(s) });
    },
  );

  // ===== Clientes e formas de pagamento =====

  server.registerTool(
    "list_nossa_customers",
    {
      title: "Listar clientes (Nossa)",
      description:
        "Lista os clientes do iugu da escola Nossa, com busca por nome, e-mail ou CPF/CNPJ. Varre por janelas de data de criação desde 2021, porque a listagem simples do iugu não passa de 200 resultados.",
      inputSchema: { query: z.string().optional(), ...listPaging },
      annotations: READ,
    },
    async ({ query, max, start }) => {
      const res = await allCustomers();
      let all = [...res.value.items].sort((a, b) => (b.created_at ?? "").localeCompare(a.created_at ?? ""));
      if (query) {
        const q = query.trim().toLowerCase();
        const digits = q.replace(/\D/g, "");
        all = all.filter(
          (c) =>
            [c.name, c.email, c.id].some((f) => (f ?? "").toLowerCase().includes(q)) ||
            (digits.length >= 3 && (c.cpf_cnpj ?? "").replace(/\D/g, "").includes(digits)),
        );
      }
      return textResult({
        count: Math.min(max, Math.max(all.length - start, 0)),
        total: all.length,
        cacheIdadeSeg: res.fromCache ? res.ageSec : 0,
        haMais: start + max < all.length,
        customers: all.slice(start, start + max).map((c) => {
          const { formasPagamento, endereco, ...rest } = customerOut(c);
          void formasPagamento;
          void endereco;
          return rest;
        }),
      });
    },
  );

  server.registerTool(
    "get_nossa_customer",
    {
      title: "Ler cliente (Nossa)",
      description:
        "Lê um cliente da escola Nossa com dados cadastrais e formas de pagamento (cartões: bandeira, final, validade) e qual é a padrão. Cartão salvo só existe se o cliente marcou \"Usar este cartão de crédito em cobranças futuras\" ao pagar uma fatura.",
      inputSchema: { id: z.string().min(1) },
      annotations: READ,
    },
    async ({ id }) => textResult(customerOut(await getCustomerWithMethods(id))),
  );

  server.registerTool(
    "create_nossa_customer",
    {
      title: "Criar cliente (Nossa)",
      description: "Cria um cliente no iugu da escola Nossa. Obrigatórios: email e name. Antes, procure com list_nossa_customers pelo e-mail para não duplicar.",
      inputSchema: { ...customerFields, name: z.string().min(1), email: z.string().email() },
      annotations: WRITE,
    },
    async (args) => {
      const c = await iuguRequest<IuguCustomer>("POST", "/v1/customers", { body: args });
      invalidate("cust:");
      return textResult({ criado: true, customer: customerOut(c) });
    },
  );

  server.registerTool(
    "update_nossa_customer",
    {
      title: "Alterar cliente (Nossa)",
      description: "Altera dados cadastrais de um cliente. Só os campos passados mudam.",
      inputSchema: { id: z.string().min(1), ...customerFields },
      annotations: WRITE,
    },
    async ({ id, ...args }) => {
      const c = await iuguRequest<IuguCustomer>("PUT", `/v1/customers/${id}`, { body: args });
      invalidate("cust:");
      return textResult({ alterado: true, customer: customerOut(c) });
    },
  );

  server.registerTool(
    "set_nossa_default_payment_method",
    {
      title: "Definir forma de pagamento padrão (Nossa)",
      description:
        "Define qual forma de pagamento já salva no cliente é a padrão. As assinaturas com cartão são cobradas nela. Veja os ids com get_nossa_customer.",
      inputSchema: { customer_id: z.string().min(1), payment_method_id: z.string().min(1) },
      annotations: WRITE,
    },
    async ({ customer_id, payment_method_id }) => {
      await iuguRequest("PUT", `/v1/customers/${customer_id}`, {
        body: { default_payment_method_id: payment_method_id },
      });
      invalidate("cust:");
      return textResult(customerOut(await getCustomerWithMethods(customer_id)));
    },
  );

  server.registerTool(
    "add_nossa_payment_method",
    {
      title: "Vincular forma de pagamento ao cliente (Nossa)",
      description:
        "Vincula um cartão ao cliente a partir de um token gerado pela Iugu (iugu.js / checkout da Iugu). Este conector nunca recebe número de cartão. O caminho normal é o cliente pagar uma fatura com cartão marcando \"Usar este cartão de crédito em cobranças futuras\": aí o cartão fica salvo e pode virar padrão.",
      inputSchema: {
        customer_id: z.string().min(1),
        token: z.string().min(1).describe("Token de pagamento gerado pela Iugu"),
        description: z.string().default("Cartão de crédito"),
        set_as_default: z.boolean().default(true),
      },
      annotations: WRITE,
    },
    async ({ customer_id, token, description, set_as_default }) => {
      const pm = await iuguRequest<IuguPaymentMethod>("POST", `/v1/customers/${customer_id}/payment_methods`, {
        body: { token, description, set_as_default },
      });
      invalidate("cust:");
      return textResult({ vinculado: true, paymentMethod: paymentMethodOut(pm, set_as_default ? pm.id : null) });
    },
  );
}
