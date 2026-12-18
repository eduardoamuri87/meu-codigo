import { Deadline, MAX_PAGES, REQUEST_TIMEOUT_MS } from "./http.js";

/**
 * Acesso à API do iugu da ESCOLA NOSSA, usado pelas ferramentas MCP de faturas,
 * assinaturas e clientes. Copiado do amuri-money (Iugu do DSM), mas é outra
 * conta iugu, com outro token e outro app no Fly.
 *
 * O token vem só de `IUGU_API_TOKEN`, um secret da hospedagem (Fly). Ele nunca
 * aparece no código nem nas respostas das ferramentas.
 *
 * Valores entram e saem em reais; a conversão para centavos fica aqui.
 */

// IUGU_BASE_URL só existe para testes locais com um iugu falso.
const IUGU_BASE = process.env.IUGU_BASE_URL ?? "https://api.iugu.com";

/**
 * O iugu respondeu 429 e não dá para esperar dentro desta chamada. Medido na
 * escola: depois de ~240 leituras de /v1/subscriptions/:id, Retry-After de
 * 3070s (51 min) só nesse endpoint; as listagens continuaram respondendo.
 */
export class IuguRateLimitError extends Error {
  constructor(
    readonly retryAfterSec: number,
    path: string,
  ) {
    super(
      `Iugu: limite de requests atingido em ${path}. O iugu libera em ~${Math.ceil(retryAfterSec / 60)} min.`,
    );
  }
}

/** Tentativas extras de uma leitura que levou 429 (espera 2, 4, 8, 16s). */
const RATE_LIMIT_RETRIES = 4;

type Method = "GET" | "POST" | "PUT" | "DELETE";
type Query = Record<string, string | number | boolean | undefined>;

function authHeader(): string {
  const token = process.env.IUGU_API_TOKEN;
  if (!token) throw new Error("IUGU_API_TOKEN não configurado na hospedagem.");
  return "Basic " + Buffer.from(token + ":").toString("base64");
}

export async function iuguRequest<T>(
  method: Method,
  path: string,
  { query, body, deadline }: { query?: Query; body?: unknown; deadline?: Deadline } = {},
): Promise<T> {
  const url = new URL(path, IUGU_BASE);
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
  }
  const budget = deadline?.remainingMs() ?? REQUEST_TIMEOUT_MS;
  if (budget <= 0) throw new Error("Iugu: orçamento de tempo esgotado.");

  const headers: Record<string, string> = {
    Authorization: authHeader(),
    Accept: "application/json",
  };
  if (body !== undefined) headers["Content-Type"] = "application/json";

  // O iugu limita a taxa de requests (HTTP 429, código 0006). Na escola, com
  // ~240 assinaturas citadas nas faturas, ler todas pelo id estourou o limite.
  // Leituras esperam e tentam de novo; escritas não, para nunca duplicar nada.
  const started = Date.now();
  let resp: Response;
  for (let attempt = 0; ; attempt++) {
    const left = Math.min(REQUEST_TIMEOUT_MS, budget - (Date.now() - started));
    if (left <= 0) throw new Error("Iugu: orçamento de tempo esgotado.");
    try {
      resp = await fetch(url, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(left),
      });
    } catch (e) {
      if (e instanceof Error && e.name === "TimeoutError") {
        // Numa escrita, o timeout não garante que a Iugu não aplicou a mudança.
        const aviso =
          method === "GET"
            ? ""
            : " A operação pode ter sido aplicada mesmo assim: confira antes de repetir.";
        throw new Error(`Iugu: não respondeu em ${REQUEST_TIMEOUT_MS / 1000}s.${aviso}`);
      }
      throw e;
    }
    if (resp.status !== 429 || method !== "GET" || attempt >= RATE_LIMIT_RETRIES) break;
    const retryAfter = Number(resp.headers.get("retry-after"));
    const waitMs = Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : 2000 * 2 ** attempt;
    await resp.body?.cancel();
    if (waitMs >= budget - (Date.now() - started)) break;
    await new Promise((r) => setTimeout(r, waitMs));
  }

  if (resp.status === 429) {
    const ra = Number(resp.headers.get("retry-after"));
    throw new IuguRateLimitError(Number.isFinite(ra) && ra > 0 ? ra : 60, url.pathname);
  }

  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`Iugu HTTP ${resp.status} em ${method} ${url.pathname}: ${text.slice(0, 1000)}`);
  }
  return (text ? JSON.parse(text) : {}) as T;
}

type ListResponse<T> = { totalItems?: number; items?: T[] };

/**
 * Lista paginada. A Iugu devolve no máximo 100 por página e leva de 11 a 25s
 * por request (ver http.ts), então as páginas depois da primeira saem em
 * paralelo.
 */
export async function iuguList<T>(
  path: string,
  query: Query,
  { max, start = 0 }: { max: number; start?: number },
): Promise<{ totalItems: number; items: T[]; truncated: boolean }> {
  const pageSize = 100;
  const deadline = new Deadline();
  const page = (offset: number, limit: number) =>
    iuguRequest<ListResponse<T>>("GET", path, {
      query: { ...query, start: offset, limit },
      deadline,
    });

  const first = await page(start, Math.min(pageSize, max));
  const items = [...(first.items ?? [])];

  // Em /v1/customers o iugu devolve em totalItems o tamanho da página, não o
  // total (limit=1 → totalItems 1). Página cheia com totalItems que não passa
  // dela = total não confiável: vai página a página como se não houvesse.
  const firstFull = items.length === Math.min(pageSize, max);
  const totalUnreliable = first.totalItems != null && firstFull && first.totalItems <= items.length;

  if (first.totalItems == null || totalUnreliable) {
    // Sem totalItems não dá para paralelizar: segue página a página até vir
    // uma incompleta (antes, isso parava na primeira e perdia o resto).
    let last = first.items ?? [];
    let pages = 1;
    while (last.length === pageSize && items.length < max && pages < MAX_PAGES) {
      const r = await page(start + items.length, Math.min(pageSize, max - items.length));
      last = r.items ?? [];
      items.push(...last);
      pages++;
    }
    const truncated = last.length === pageSize;
    return { totalItems: items.length, items: items.slice(0, max), truncated };
  }

  const totalItems = first.totalItems;
  const wanted = Math.min(max, Math.max(totalItems - start, 0));
  const offsets: number[] = [];
  for (let off = start + pageSize; off < start + wanted && offsets.length < MAX_PAGES - 1; off += pageSize) {
    offsets.push(off);
  }
  const rest = await Promise.all(
    offsets.map((off) => page(off, Math.min(pageSize, start + wanted - off))),
  );
  for (const r of rest) items.push(...(r.items ?? []));
  return { totalItems, items: items.slice(0, max), truncated: start + items.length < totalItems };
}

/**
 * Varredura completa por data de criação. Medido na escola (dez/2026): as
 * listagens do iugu não passam de 200 resultados por consulta (start=200 dá
 * HTTP 400), sem filtro de data /v1/subscriptions corta em 49, e a ordenação
 * só muda qual fatia de 200 vem. Por isso consultamos janelas anuais de
 * created_at desde `fromYear` e dividimos ao meio a janela que bater em 200.
 * Assim vieram as 361 assinaturas da escola em 12 chamadas, cobrindo todas as
 * 284 citadas nas faturas de 13 meses.
 */
export const SWEEP_CAP = 200;

export async function iuguSweepByCreatedAt<T extends { id: string }>(
  path: string,
  query: Query,
  { fromYear = 2021 }: { fromYear?: number } = {},
): Promise<{ items: T[]; calls: number; janelasDivididas: number }> {
  const deadline = new Deadline();
  const iso = (d: Date) => d.toISOString().slice(0, 10);
  const byId = new Map<string, T>();
  let calls = 0;
  let janelasDivididas = 0;

  const window = async (from: string, to: string): Promise<void> => {
    const got: T[] = [];
    for (let start = 0; start < SWEEP_CAP; start += 100) {
      calls++;
      const r = await iuguRequest<ListResponse<T>>("GET", path, {
        query: { ...query, created_at_from: from, created_at_to: to, limit: 100, start },
        deadline,
      });
      const items = r.items ?? [];
      got.push(...items);
      if (items.length < 100) break;
    }
    const a = Date.parse(from);
    const b = Date.parse(to);
    if (got.length >= SWEEP_CAP && b > a) {
      janelasDivididas++;
      const mid = new Date(Math.floor((a + b) / 2 / 864e5) * 864e5);
      await window(from, iso(mid));
      await window(iso(new Date(mid.getTime() + 864e5)), to);
      return;
    }
    if (got.length >= SWEEP_CAP) {
      console.warn(`[iugu] ${path}: mais de ${SWEEP_CAP} itens criados em ${from}; alguns podem faltar.`);
    }
    for (const it of got) byId.set(it.id, it);
  };

  const now = new Date();
  const end = iso(new Date(now.getTime() + 864e5));
  for (let y = fromYear; y <= now.getUTCFullYear(); y++) {
    const to = `${y}-12-31` < end ? `${y}-12-31` : end;
    await window(`${y}-01-01`, to);
  }
  return { items: [...byId.values()], calls, janelasDivididas };
}

/** Roda `fn` sobre `items` com no máximo `limit` requests simultâneas. */
export async function mapLimit<A, B>(items: A[], limit: number, fn: (a: A) => Promise<B>): Promise<B[]> {
  const out: B[] = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

export const toCents = (reais: number) => Math.round(reais * 100);
export const toReais = (cents: number | null | undefined) =>
  cents == null ? null : +(cents / 100).toFixed(2);

/**
 * Aceita o id da fatura, a URL da fatura (faturas.iugu.com/<secure_id>) ou o
 * secure_id, e devolve o id. Retorna null quando não parece nenhum dos três
 * (aí o chamador tenta como order_id).
 */
export function parseInvoiceRef(ref: string): string | null {
  let s = ref.trim();
  try {
    const u = new URL(s);
    s = u.pathname.split("/").filter(Boolean).pop() ?? "";
  } catch {
    // não é URL
  }
  if (/^[0-9A-Fa-f]{32}$/.test(s)) return s.toUpperCase();
  // secure_id: uuid com hífens + sufixo curto, ex. c8d4b5e0-8f2a-4b1d-9f6a-1e2d3c4b5a69-1a2b
  const m = s.match(/^([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{12})(-[0-9a-z]+)?$/i);
  if (m) return (m[1] + m[2] + m[3] + m[4] + m[5]).toUpperCase();
  return null;
}
