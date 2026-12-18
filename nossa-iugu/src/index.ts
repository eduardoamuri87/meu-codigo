import crypto from "node:crypto";
import express, { type Request, type Response } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { registerTools, warmCaches } from "./tools.js";

/**
 * Conector MCP do iugu da escola Nossa.
 *
 * Mesmo desenho do amuri-money (app/api/mcp/[token]/route.ts): o segredo vai no
 * caminho da URL (/api/mcp/<MCP_TOKEN>) e qualquer outro caminho dá 404, porque
 * o conector personalizado do Claude não manda header de autenticação.
 * Stateless: um McpServer novo por request, resposta em JSON.
 */

const PORT = Number(process.env.PORT ?? 3000);

function tokenMatches(given: string): boolean {
  const expected = process.env.MCP_TOKEN;
  if (!expected) return false;
  const a = Buffer.from(given);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const app = express();
app.use(express.json({ limit: "1mb" }));

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

app.all("/api/mcp/:token", async (req: Request, res: Response) => {
  if (!tokenMatches(String(req.params.token))) {
    res.status(404).send("Not Found");
    return;
  }

  const server = new McpServer({ name: "nossa-iugu", version: "0.1.0" });
  registerTools(server);

  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });
  res.on("close", () => {
    void transport.close();
    void server.close();
  });

  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (e) {
    console.error("[mcp] erro:", e);
    if (!res.headersSent) res.status(500).json({ error: "internal" });
  }
});

app.use((_req, res) => {
  res.status(404).send("Not Found");
});

if (!process.env.MCP_TOKEN) console.warn("[nossa-iugu] MCP_TOKEN não configurado: todas as requests darão 404.");
if (!process.env.IUGU_API_TOKEN) console.warn("[nossa-iugu] IUGU_API_TOKEN não configurado.");

app.listen(PORT, "0.0.0.0", () => {
  console.log(`[nossa-iugu] ouvindo na porta ${PORT}`);
  // Varreduras do iugu levam de 20 a 60s: aquece ao subir e a cada 20 min,
  // para as ferramentas responderem do cache (ver cache.ts).
  if (process.env.IUGU_API_TOKEN) {
    void warmCaches();
    setInterval(() => void warmCaches(), 20 * 60_000).unref();
  }
});
