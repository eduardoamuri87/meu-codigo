import "server-only";
import { Deadline, MAX_PAGES, REQUEST_TIMEOUT_MS } from "./http";

/**
 * Acesso geral à API da Iugu (DSM), usado pelas ferramentas MCP de faturas,
 * assinaturas e clientes. As consultas agregadas do painel (faturas pagas,
 * parcelamentos) continuam em `iugu.ts`, com cache próprio. O conector da
 * escola (nossa-iugu/src/iugu-api.ts) tem uma cópia deste arquivo.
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
        cache: "no-store",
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
