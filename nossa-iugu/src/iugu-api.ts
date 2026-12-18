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

  let resp: Response;
  try {
    resp = await fetch(url, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(Math.min(REQUEST_TIMEOUT_MS, budget)),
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

  if (first.totalItems == null) {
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
