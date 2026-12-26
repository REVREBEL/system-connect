// SYS-11: temporary localhost listener that captures the OAuth authorization
// code redirect (client A redirect URI http://localhost:33418/callback).
// Appends each captured request as a JSON line to $SECRETS_DIR/captured-codes.jsonl
// and serves a plain "captured" page. Temporary; not part of the product.
import { createServer } from "node:http";
import { appendFileSync, writeFileSync } from "node:fs";

const SECRETS_DIR = process.env.SECRETS_DIR;
if (!SECRETS_DIR) {
  console.error("SECRETS_DIR required");
  process.exit(1);
}
// Guard: refuse to write captured codes inside the repository working tree.
// Never log the env-derived path itself (CodeQL: clear-text logging of env data).
if (SECRETS_DIR.includes("/test/") || SECRETS_DIR.includes("/src/")) {
  console.error("Refusing SECRETS_DIR inside the repo tree (path not logged)");
  process.exit(1);
}
const OUT = `${SECRETS_DIR}/captured-codes.jsonl`;
writeFileSync(OUT, ""); // start fresh

const server = createServer((req, res) => {
  let url;
  try {
    url = new URL(req.url, "http://localhost:33418");
  } catch {
    res.writeHead(400, { "content-type": "text/plain" });
    res.end("bad request target");
    return;
  }
  const entry = {
    captured_at: new Date().toISOString(),
    method: req.method,
    path: url.pathname,
    query: Object.fromEntries(url.searchParams.entries()),
  };
  appendFileSync(OUT, JSON.stringify(entry) + "\n");
  // Log only the request shape — never code material, not even prefixes.
  console.log(`captured: ${url.pathname} code=${entry.query.code ? "(present, redacted)" : "(none)"} state=${entry.query.state ?? ""}`);
  res.writeHead(200, { "content-type": "text/html" });
  res.end("<html><body><h2>SYS-11 probe: authorization code captured.</h2><p>You can close this tab and return to the agent.</p></body></html>");
});

server.listen(33418, "127.0.0.1", () => {
  console.log("listening on http://localhost:33418");
});