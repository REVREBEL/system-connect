# Agent-agnostic macOS MCP deployment

This playbook covers System Connect's local stdio server and an optional BRC-compatible relay. System Connect does not itself listen on `/mcp`, issue OAuth tokens, or host `/admin`; those HTTP routes belong to the relay in front of it. Use Node.js 22.13 or newer for this deployment profile.

## Local stdio entrypoint

`src/index.ts` (built as `dist/index.js`) is the executable entrypoint. It creates `FilteredStdioServerTransport` from `src/custom-stdio.ts` and connects it to the same `Server` used everywhere else. The SDK forwards `tools/list` and `tools/call` to the handlers registered in `src/server.ts`; `custom-stdio.ts` is the transport, not a second dispatcher or a standalone CLI.

Use the installed command:

```json
{
  "mcpServers": {
    "system-connect": {
      "command": "npx",
      "args": ["-y", "@REVREBEL/system-connect@latest", "--no-onboarding"]
    }
  }
}
```

Or use a checkout without `npx`:

```json
{
  "mcpServers": {
    "system-connect": {
      "command": "/absolute/path/to/node",
      "args": ["/absolute/path/to/remote-connect/dist/index.js", "--no-onboarding"]
    }
  }
}
```

On macOS the main entrypoint starts `caffeinate` with `pid: process.pid`. The helper is detached and exits when the server exits. Failure to load the optional package is logged without preventing MCP startup.

For a LaunchAgent, point `ProgramArguments` at the same entrypoint. An alternative wrapper is `/usr/bin/caffeinate -i /absolute/path/to/node /absolute/path/to/remote-connect/dist/index.js --no-onboarding`. Do not combine `shutdown` with an unpaused `KeepAlive` policy when the intent is to stay offline: launchd will restart the process. Pause or remove the device through the owner `/admin` controls first.

## Client connectivity

### ChatGPT / GPT connectors

Use a relay URL such as `https://relay.example.com/mcp` in the custom MCP connector. The relay must provide OAuth 2.1 Dynamic Client Registration and S256 PKCE. ChatGPT discovers the authorization server, registers a client through `/register`, and completes the browser consent flow; no manually created API key is needed. Keep the public hostname stable because OAuth clients are registered against it.

The relevant relay metadata endpoints are:

- `https://relay.example.com/.well-known/oauth-authorization-server`
- `https://relay.example.com/.well-known/oauth-protected-resource/mcp`

### Cursor and Grok

For a hosted connection, create an API key in the relay owner's `/auth/apikeys` page and configure the MCP endpoint `https://relay.example.com/mcp` with this header:

```text
Authorization: Bearer <api-key>
```

For local use, configure either client with the stdio JSON above instead of an HTTP URL or Bearer key. Treat API keys as owner credentials: do not put them in prompts, source control, or shared client configuration.

### Gemini CLI and Gemini Web

Gemini CLI can use `gemini-extension.json`, which starts System Connect over local stdio, or an HTTP relay with an API key from `/auth/apikeys`. The checked-in extension uses:

```bash
npx -y @REVREBEL/system-connect
```

Gemini Web cannot launch local stdio directly. Use a scoped, revocable capability link created by the relay, in the form `https://relay.example.com/c/<key>/mcp`, or run a local HTTP-to-stdio proxy and expose only that proxy. Prefer a scoped link with the minimum tool profile and an expiry over a long-lived owner API key.

### Tool profiles

`BRC_MCP_TOOL_PROFILE=core`, `focused`, or `full` is a BRC relay/agent setting, not a System Connect stdio setting. Apply it at the relay for the client class: `core` for constrained web clients, `focused` for ordinary coding sessions, and `full` only where the larger tool surface is required. Confirm the selected profile in `tools/list` on that client.

## Dual-era protocol compatibility

The SDK server accepts `2026-07-28`, `2025-11-25`, and `2025-06-18` initialization. It also answers stateless `server/discover` before `initialize` with the server identity, capabilities, instructions, and supported versions.

`src/protocol-compat.ts` supplies the framework-neutral HTTP adapter for a relay. For normal MCP calls, `handleHttpRequest` returns `handled: false` and headers to add to the downstream response. For discovery and compatibility errors it returns the complete JSON-RPC response. Responses mirror:

- `MCP-Protocol-Version`: the negotiated/request version
- `Mcp-Method`: the actual JSON-RPC method

A method or initialize-version disagreement returns `-32020` (`HeaderMismatch`). An unknown protocol version returns `-32022` (`UnsupportedProtocolVersion`). The adapter does not open an HTTP listener; the relay remains responsible for authentication, routing, and writing the response.

## macOS computer use and TCC

System Connect does not bundle the BRC `computer-use` plugin. Enable the companion `computer-use-mcp` plugin in the relay/agent plugin configuration on macOS (set `enabled: true`; remove a `platform !== 'darwin'` or equivalent exclusion in deployments that copied the old BRC default). Grant permissions before testing screenshots or input control:

1. Find the Node executable that starts the server with `process.execPath`; when using the JSON above, use `/absolute/path/to/node`, not the `npx` shim.
2. Open **System Settings → Privacy & Security → Screen Recording** and enable that Node binary. Add it with **+** if it is absent.
3. Open **Privacy & Security → Accessibility** and enable the same binary.
4. Restart the MCP server after changing either grant. If a desktop app launches Node, macOS may attribute the grant to that host app instead; grant the reported responsible process as well.
5. Run a screenshot first, then a harmless mouse/keyboard action. A blank/black screenshot usually means Screen Recording is missing; an input refusal usually means Accessibility is missing.

Plugin processes have the signed-in user's screen and input access. System Connect's `allowedDirectories` does not sandbox a separate computer-use plugin.

## End-to-end verification checklist

Run the automated checks from the target package, then perform the deployment-specific checks that need the actual relay or macOS grants.

### Build and runtime

```bash
node --version                         # 22.13 or newer
pnpm install --no-lockfile --config.node-linker=hoisted
pnpm run build
node -e "console.log(require.resolve('caffeinate/package.json'))"
pnpm test
```

- [ ] `launchctl list | grep dev.brc` shows the intended LaunchAgent when using the BRC label.
- [ ] `pgrep -fl caffeinate` shows a watcher associated with the running server, and it disappears after a normal stop.
- [ ] `/admin` reports the Mac device online and no restart loop follows a pause.

### OAuth and protocol

```bash
curl -fsS https://relay.example.com/.well-known/oauth-authorization-server \
  | jq -e '.issuer | startswith("https://")'
curl -fsS https://relay.example.com/.well-known/oauth-protected-resource/mcp \
  | jq -e '.resource | startswith("https://")'
node test/run-all-tests.js --no-build test-protocol-compat.js
```

- [ ] The authorization metadata uses an `https://` issuer and advertises registration plus S256 PKCE.
- [ ] `server/discover` succeeds without a session, modern and legacy initialize both negotiate, and HTTP responses carry both mirrored headers.
- [ ] A deliberate method/version disagreement returns `-32020`; an unknown version returns `-32022`.

### Agent tools

- [ ] `who_am_i` returns the expected `deviceId`, hostname, OS username, and `allowedDirectories`.
- [ ] `read_file`, `write_file`, and `edit_block` succeed inside the allowed directories and refuse an outside path.
- [ ] `get_recent_tool_calls`, `get_tool_result`, and `list_remote_tool_calls` return the same history shape.
- [ ] A search followed by `get_more_search_results` with a negative offset returns the tail of its results.
- [ ] An interactive Python or Node session reports prompt/input detection; `start_process` plus `read_process_output` covers the `spawn_job`/`wait_jobs` equivalent, and `force_terminate` cleans up.
- [ ] Default `write_pdf` uses Chrome/`md-to-pdf` for full HTML/CSS rendering.
- [ ] Offline `write_pdf` succeeds without Chrome or network access (this fallback is explicit/opt-in; default `write_pdf` does not silently fall back):

```json
{
  "path": "/allowed/path/offline.pdf",
  "content": "# Offline\n\nRendered by pdf-lib.",
  "options": { "offline": true }
}
```

- [ ] The offline PDF opens and contains both pages when content includes `<div style="page-break-before: always;"></div>`. The offline path is reduced fidelity; HTML/CSS, SVG, and embedded images stay on the Chrome path. It strips YAML front matter without applying it, so pass layout via `options.pdf_options`.
- [ ] A computer-use screenshot shows the actual screen after TCC grants, followed by a harmless input test.
- [ ] Each client receives the intended `core`, `focused`, or `full` profile from the relay.
- [ ] Exercise `shutdown` only in a disposable local session. Remote agents are refused both at the MCP dispatcher and in the remote device's tool routing; `shutdown` is not advertised in a remote session's tool list. A local response flushes before the transport closes. Under `KeepAlive`, verify `/admin` pause behavior rather than relying on process exit.
