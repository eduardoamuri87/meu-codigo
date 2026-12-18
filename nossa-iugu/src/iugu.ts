/**
 * Cliente HTTP do iugu da escola Nossa.
 *
 * O token vem de IUGU_API_TOKEN, configurado como secret no Fly
 * (`fly secrets set`), nunca no código. É um token diferente do usado
 * pelo amuri-money: são contas iugu diferentes.
 */

// IUGU_BASE_URL só existe para testes locais com um iugu falso.
const IUGU_BASE = process.env.IUGU_BASE_URL ?? "https://api.iugu.com";

/**
 * Mesma lógica do amuri-money (lib/gateways/http.ts): o /v1/invoices do iugu
 * chega a levar 25s por página. O timeout é teto contra socket pendurado, não
 * expectativa de tempo de resposta.
 */
const REQUEST_TIMEOUT_MS = 60_000;

export class IuguError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
  }
}

function authHeader(): string {
  const token = process.env.IUGU_API_TOKEN;
  if (!token) throw new IuguError("IUGU_API_TOKEN não configurado no servidor.");
  return "Basic " + Buffer.from(token + ":").toString("base64");
}

type Method = "GET" | "POST" | "PUT" | "DELETE";
type Query = Record<string, string | number | boolean | undefined | null>;

export async function iugu<T = unknown>(
  method: Method,
  path: string,
  { query, body }: { query?: Query; body?: unknown } = {},
): Promise<T> {
  const url = new URL(path, IUGU_BASE);
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, String(v));
  }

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
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch (e) {
    if (e instanceof Error && e.name === "TimeoutError") {
      throw new IuguError(`iugu não respondeu em ${REQUEST_TIMEOUT_MS / 1000}s (${method} ${path}).`);
    }
    throw e;
  }

  const text = await resp.text();
  let data: unknown = text;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    // resposta não-JSON: devolve o texto cru na mensagem de erro
  }

  if (!resp.ok) {
    const detail =
      data && typeof data === "object" && "errors" in data
        ? JSON.stringify((data as { errors: unknown }).errors)
        : text.slice(0, 500);
    throw new IuguError(`iugu HTTP ${resp.status} em ${method} ${path}: ${detail}`, resp.status);
  }
  return data as T;
}

/** Reais → centavos, sem erro de ponto flutuante (19.9 → 1990). */
export const toCents = (reais: number) => Math.round(reais * 100);
