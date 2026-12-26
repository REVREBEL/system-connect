import { createRemoteJWKSet, jwtVerify } from 'jose';

const SUBJECT = /^[A-Za-z0-9@._:-]{1,256}$/;
const DEVICE = /^[A-Za-z0-9_-]{1,64}$/;
const TOOLS = new Set(['list_devices', 'read_file']);
const deny = code => ({ ok: false, code });

function publicUrl(value) {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash ||
      url.search || url.pathname !== '/mcp' || url.port)
    throw TypeError('Expected an explicit HTTPS MCP resource URL');
  return url;
}

export function createCloudflareAccessAuthorizer({
  teamDomain, applicationAudience, resource, deviceId, grants,
  allowedOrigins = [], keySet, now = () => new Date(),
}) {
  if (!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(teamDomain ?? '') ||
      !/^[a-f0-9]{64}$/.test(applicationAudience ?? '') || !DEVICE.test(deviceId ?? ''))
    throw TypeError('Invalid Cloudflare Access application settings');
  const url = publicUrl(resource);
  if (!grants || typeof grants !== 'object' || Array.isArray(grants))
    throw TypeError('Explicit identity grants required');
  const subjects = new Map();
  for (const [subject, tools] of Object.entries(grants)) {
    if (!SUBJECT.test(subject) || !Array.isArray(tools) || !tools.length ||
        tools.some(tool => !TOOLS.has(tool)) || new Set(tools).size !== tools.length)
      throw TypeError('Invalid read-only Access grant');
    subjects.set(subject, new Set(tools));
  }
  if (!subjects.size) throw TypeError('At least one identity grant is required');
  if (!Array.isArray(allowedOrigins) || allowedOrigins.some(origin => {
    try {
      const o = new URL(origin);
      return o.protocol !== 'https:' || o.origin !== origin;
    } catch { return true; }
  })) throw TypeError('Expected exact HTTPS browser origins');
  const origins = new Set(allowedOrigins);
  const jwks = keySet ?? createRemoteJWKSet(new URL('/cdn-cgi/access/certs', teamDomain),
    { timeoutDuration: 3000, cooldownDuration: 30000, cacheMaxAge: 300000 });

  function allowsRequest(req) {
    return ['127.0.0.1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress) &&
      req.headers.host === url.host &&
      (!req.headers.origin || origins.has(req.headers.origin));
  }
  async function validateRequest(req, { tool = null, deviceId: requiredDevice = null } = {}) {
    const header = req.headers['cf-access-jwt-assertion'];
    if (typeof header !== 'string' || header.length > 18000 ||
        !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(header))
      return deny('INVALID_TOKEN');
    if (req.headersDistinct?.['cf-access-jwt-assertion']?.length > 1)
      return deny('INVALID_TOKEN');
    let payload;
    try {
      ({ payload } = await jwtVerify(header, jwks, {
        algorithms: ['RS256'], issuer: teamDomain, audience: applicationAudience,
        requiredClaims: ['exp', 'iat', 'nbf', 'sub', 'email', 'type'], currentDate: now(),
      }));
    } catch { return deny('INVALID_TOKEN'); }
    if (payload.type !== 'app' || !SUBJECT.test(payload.sub ?? '') ||
        typeof payload.email !== 'string' || !payload.email || payload.iat > Math.floor(now().getTime()/1000))
      return deny('INVALID_TOKEN');
    const authorized = subjects.get(payload.sub);
    if (!authorized) return deny('PRINCIPAL_NOT_AUTHORIZED');
    if (requiredDevice !== null && requiredDevice !== deviceId) return deny('DEVICE_NOT_AUTHORIZED');
    if (tool !== null && !authorized.has(tool)) return deny('INSUFFICIENT_SCOPE');
    return { ok: true, subject: payload.sub, tools: new Set(authorized),
      scopes: new Set(['mcp:discover', ...(authorized.has('read_file') ? ['mcp:read'] : [])]),
      devices: new Set([deviceId]) };
  }
  return Object.freeze({ allowsRequest, validateRequest,
    audience: url.href, issuer: teamDomain,
    protectedMetadata: () => ({ resource: url.href, authorization_servers: [teamDomain],
      bearer_methods_supported: ['header'] }) });
}
