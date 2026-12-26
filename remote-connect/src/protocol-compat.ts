import type { Server } from '@modelcontextprotocol/sdk/server/index.js';
import {
  LATEST_PROTOCOL_VERSION,
  SUPPORTED_PROTOCOL_VERSIONS,
  RequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod/v4';

export const MODERN_PROTOCOL_VERSION = '2026-07-28';
export const LEGACY_PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18'] as const;
export const COMPATIBLE_PROTOCOL_VERSIONS = [
  MODERN_PROTOCOL_VERSION,
  ...SUPPORTED_PROTOCOL_VERSIONS,
  ...LEGACY_PROTOCOL_VERSIONS,
].filter((version, index, versions) => versions.indexOf(version) === index);

export const PROTOCOL_VERSION_HEADER = 'MCP-Protocol-Version';
export const METHOD_HEADER = 'Mcp-Method';
export const HEADER_MISMATCH = -32020;
export const UNSUPPORTED_PROTOCOL_VERSION = -32022;

export type ProtocolHeaders = Record<string, string | string[] | undefined>;
export type MirroredProtocolHeaders = Record<string, string>;

export interface DiscoveryDocument {
  protocolVersion: string;
  protocolVersions: string[];
  capabilities: Record<string, unknown>;
  serverInfo: { name: string; version: string };
  instructions?: string;
}

export interface ProtocolRequest {
  jsonrpc?: '2.0';
  id?: string | number | null;
  method: string;
  params?: { protocolVersion?: string; [key: string]: unknown };
}

export interface ProtocolHttpOutcome {
  /** True for discovery and compatibility errors; false means dispatch to MCP normally. */
  handled: boolean;
  status?: number;
  headers: MirroredProtocolHeaders;
  body?: Record<string, unknown>;
}

const ServerDiscoverRequestSchema = RequestSchema.extend({
  method: z.literal('server/discover'),
  params: z.object({}).optional(),
});

function header(headers: ProtocolHeaders, name: string): string | undefined {
  const key = Object.keys(headers).find((candidate) => candidate.toLowerCase() === name.toLowerCase());
  const value = key ? headers[key] : undefined;
  return Array.isArray(value) ? value[0] : value;
}

function isSupported(version: string): boolean {
  return COMPATIBLE_PROTOCOL_VERSIONS.includes(version);
}

/** Preserve the SDK's legacy initialize fallback while recognizing the new era. */
export function negotiateInitializeProtocolVersion(requestedVersion?: string): string {
  return requestedVersion && isSupported(requestedVersion) ? requestedVersion : LATEST_PROTOCOL_VERSION;
}

function compatibilityError(
  request: ProtocolRequest,
  code: number,
  name: 'HeaderMismatch' | 'UnsupportedProtocolVersion',
  version: string,
  data: Record<string, unknown> = {},
): ProtocolHttpOutcome {
  return {
    handled: true,
    status: 400,
    headers: { [PROTOCOL_VERSION_HEADER]: version, [METHOD_HEADER]: request.method },
    body: {
      jsonrpc: '2.0',
      id: request.id ?? null,
      error: { code, message: name, data: { name, ...data } },
    },
  };
}

/**
 * Validate the dual-era HTTP envelope and return the two response headers a
 * relay must mirror onto the downstream MCP response.
 */
export function mirroredProtocolHeaders(request: ProtocolRequest, headers: ProtocolHeaders = {}): MirroredProtocolHeaders {
  const givenVersion = header(headers, PROTOCOL_VERSION_HEADER);
  const requestedVersion = request.method === 'initialize' ? request.params?.protocolVersion : undefined;

  // Only an explicit header is an unsupported-version error. Legacy initialize
  // negotiation (no header) responds with a supported fallback version.
  if (givenVersion !== undefined && !isSupported(givenVersion)) {
    throw compatibilityError(request, UNSUPPORTED_PROTOCOL_VERSION, 'UnsupportedProtocolVersion', givenVersion, {
      supportedProtocolVersions: COMPATIBLE_PROTOCOL_VERSIONS,
    });
  }
  const version = givenVersion
    ?? (request.method === 'server/discover' ? MODERN_PROTOCOL_VERSION : negotiateInitializeProtocolVersion(requestedVersion));

  if (givenVersion && requestedVersion && givenVersion !== requestedVersion) {
    throw compatibilityError(request, HEADER_MISMATCH, 'HeaderMismatch', version, {
      expected: givenVersion,
      actual: requestedVersion,
      field: 'params.protocolVersion',
    });
  }

  const givenMethod = header(headers, METHOD_HEADER);
  if (givenMethod && givenMethod !== request.method) {
    throw compatibilityError(request, HEADER_MISMATCH, 'HeaderMismatch', version, {
      expected: request.method,
      actual: givenMethod,
      field: METHOD_HEADER,
    });
  }
  if (request.method === 'server/discover' && version !== MODERN_PROTOCOL_VERSION) {
    throw compatibilityError(request, HEADER_MISMATCH, 'HeaderMismatch', version, {
      expected: MODERN_PROTOCOL_VERSION,
      actual: version,
      field: PROTOCOL_VERSION_HEADER,
    });
  }

  return { [PROTOCOL_VERSION_HEADER]: version, [METHOD_HEADER]: request.method };
}

/** Framework-neutral adapter for an HTTP relay or a direct Streamable HTTP transport. */
export class ProtocolCompatibility {
  constructor(readonly discovery: DiscoveryDocument) {}

  handleHttpRequest(request: ProtocolRequest, headers: ProtocolHeaders = {}): ProtocolHttpOutcome {
    let mirrored: MirroredProtocolHeaders;
    try {
      mirrored = mirroredProtocolHeaders(request, headers);
    } catch (outcome) {
      if (outcome && typeof outcome === 'object' && 'handled' in outcome) return outcome as ProtocolHttpOutcome;
      throw outcome;
    }

    if (request.method !== 'server/discover') return { handled: false, headers: mirrored };
    return {
      handled: true,
      status: 200,
      headers: mirrored,
      body: {
        jsonrpc: '2.0',
        id: request.id ?? null,
        result: { ...this.discovery, protocolVersion: MODERN_PROTOCOL_VERSION },
      },
    };
  }
}

/** Register stateless discovery directly on an MCP SDK Server (including stdio). */
export function registerProtocolCompatibility(server: Server, compatibility: ProtocolCompatibility): void {
  server.setRequestHandler(ServerDiscoverRequestSchema, async () => ({
    ...compatibility.discovery,
    protocolVersion: MODERN_PROTOCOL_VERSION,
  }));
}
