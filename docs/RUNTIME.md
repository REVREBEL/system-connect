# Runtime configuration

System Connect runs a read-only MCP relay and a paired local host agent on IPv4 loopback. The public hostname is served by Cloudflare Access Managed OAuth and Tunnel; no client bearer token is decoded or forwarded by the origin. The signed Access application JWT is validated against the configured team JWKS, application audience, expiry, not-before, issue time and user identity. Grants are keyed by the verified Access subject, not by caller headers or email. Only explicitly granted list_devices and read_file are exposed. No command execution, writes, remote enrollment or NotebookLM dispatch is enabled.

## Development

Use Node 26.13.0 and npm ci. Run npm test or npm run test:runtime. Package exports expose the separately reviewed source modules without enabling them. The package is private and can be packed for reviewed internal release installation.

## Configuration

Use config/system-connect.example.json as a template. Supply the actual Cloudflare Access team URL, app AUD tag, public HTTPS MCP URL, a fixed local port, and an explicitly approved absolute workspace. Configure the verified Access user subject and exact per-user tool grants; no default grant exists. Browser Origin values, if needed, must be exact HTTPS origins. Do not place secrets in the configuration; the runtime generates a separate ephemeral pairing secret. Set SYSTEM_CONNECT_CONFIG to the absolute configuration path and use npm start. The packaged unit requires a separate operator approval marker and service state configuration. Configure Cloudflare Tunnel to forward only /mcp and required resource metadata paths to loopback preserving the public Host header, and enable Protect with Access. Never expose /agent through the tunnel. Cloudflare handles OAuth login/registration/token refresh at the edge; this runtime validates origin assertions and does not mint OAuth credentials.

The candidate unit runs only the read-only runtime under a dedicated service principal; the approved workspace must be readable by that principal and not reside under a protected home. Executor modules remain independent and require separate OS sandbox and capability wiring. No production host or Cloudflare resources are provisioned by this development change.

## Dependency change

The original extraction pinned ws 8.21.0. npm audit identified a high-severity denial-of-service advisory (GHSA-37g9-w4hg-h9qr); the dependency was updated to 8.23.4. jose 6.3.1 supplies verification and rotating remote JWKS.
