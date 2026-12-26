/**
 * ⚠️ DO NOT DEPLOY — THROWAWAY TEST SCAFFOLDING (SYS-11, deployed 2026-12-26, deleted after validation).
 *
 * This Worker intentionally performs NO authentication of its own: it relies
 * entirely on the Cloudflare Access application in front of it, uses wildcard
 * CORS, and /whoami echoes the Access identity header if present. Never expose
 * it outside an Access-protected, policy-restricted test environment.
 *
 * SYS-11 probe origin: minimal StreamableHTTP MCP server for validating
 * Cloudflare Access Managed OAuth behavior (RFC 8707, DCR, confidential clients).
 *
 * Deployed as an isolated test Worker behind an Access application with
 * Managed OAuth enabled. Temporary; removed after validation.
 *
 * Endpoints:
 *   GET  /          – liveness JSON
 *   GET  /whoami    – echoes Cf-Access-Authenticated-User-Email + JWT presence
 *   POST /mcp       – minimal MCP StreamableHTTP (initialize, tools/list, tools/call echo, ping)
 *   DELETE /mcp     – session teardown
 */

const PROTOCOL_VERSION = "2025-06-18";
const SESSION_HEADER = "mcp-session-id";

const jsonRpc = (id, result) => ({ jsonrpc: "2.0", id, result });
const jsonRpcError = (id, code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const corsHeaders = {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
      "access-control-allow-headers": "*",
      "access-control-expose-headers": SESSION_HEADER,
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (url.pathname === "/" || url.pathname === "/health") {
      return new Response(JSON.stringify({ ok: true, service: "sys11-mcp-probe" }), {
        status: 200,
        headers: { "content-type": "application/json", ...corsHeaders },
      });
    }

    if (url.pathname === "/whoami") {
      const email = request.headers.get("Cf-Access-Authenticated-User-Email");
      const jwt = request.headers.get("Cf-Access-Jwt-Assertion");
      return new Response(
        JSON.stringify({ email: email ?? null, has_access_jwt: Boolean(jwt) }),
        { status: 200, headers: { "content-type": "application/json", ...corsHeaders } },
      );
    }

    if (url.pathname === "/mcp") {
      if (request.method === "GET") {
        // SSE streaming not needed for OAuth probes.
        return new Response(null, { status: 405, headers: { ...corsHeaders, allow: "POST, DELETE" } });
      }
      if (request.method === "DELETE") {
        return new Response(null, { status: 200, headers: corsHeaders });
      }
      if (request.method !== "POST") {
        return new Response("method not allowed", { status: 405, headers: corsHeaders });
      }

      let payload;
      try {
        payload = await request.json();
      } catch {
        return new Response(JSON.stringify(jsonRpcError(null, -32700, "parse error")), {
          status: 400,
          headers: { "content-type": "application/json", ...corsHeaders },
        });
      }

      const messages = Array.isArray(payload) ? payload : [payload];
      const responses = [];
      let sessionId = request.headers.get(SESSION_HEADER);

      for (const msg of messages) {
        const { method, id, params } = msg ?? {};
        if (method === "initialize") {
          sessionId = sessionId ?? crypto.randomUUID();
          responses.push(
            jsonRpc(id, {
              protocolVersion: PROTOCOL_VERSION,
              capabilities: { tools: {} },
              serverInfo: { name: "sys11-mcp-probe", version: "0.1.0" },
            }),
          );
        } else if (typeof method === "string" && method.startsWith("notifications/")) {
          // notifications are accepted silently
        } else if (method === "ping") {
          responses.push(jsonRpc(id, {}));
        } else if (method === "tools/list") {
          responses.push(
            jsonRpc(id, {
              tools: [
                {
                  name: "echo",
                  description: "Echo input back (SYS-11 probe tool).",
                  inputSchema: { type: "object", properties: { text: { type: "string" } } },
                },
              ],
            }),
          );
        } else if (method === "tools/call") {
          const text = params?.arguments?.text ?? "";
          responses.push(jsonRpc(id, { content: [{ type: "text", text: "echo: " + text }], isError: false }));
        } else if (id !== undefined && id !== null) {
          responses.push(jsonRpcError(id, -32601, "method not found: " + method));
        }
      }

      if (responses.length === 0) {
        return new Response(null, { status: 202, headers: { ...corsHeaders, [SESSION_HEADER]: sessionId ?? "" } });
      }
      return new Response(JSON.stringify(responses), {
        status: 200,
        headers: { "content-type": "application/json", ...corsHeaders, [SESSION_HEADER]: sessionId ?? "" },
      });
    }

    return new Response("not found", { status: 404, headers: corsHeaders });
  },
};