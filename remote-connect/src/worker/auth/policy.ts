/**
 * Route policy enforcement (SYS-13).
 *
 * Principal allowlists (exact email or `@domain`) and tool policies
 * (allowlist and/or denylist with `*` / `prefix_*` patterns). Deny by
 * default: anything not explicitly allowed is rejected.
 */
import type { Principal, RoutePolicy } from './types.js';

/** True when `principal` matches any entry of the route's allowlist. */
export function principalAllowed(principal: Principal, allowedPrincipals: string[]): boolean {
  if (!principal || !Array.isArray(allowedPrincipals) || allowedPrincipals.length === 0) {
    return false;
  }
  const email = principal.email?.toLowerCase();
  for (const entry of allowedPrincipals) {
    if (entry.startsWith('@')) {
      if (email && email.endsWith(entry.toLowerCase())) return true;
      continue;
    }
    if (email && email === entry.toLowerCase()) return true;
  }
  return false;
}

/** Match one tool name against a policy pattern (`*`, `prefix_*`, exact). */
export function toolPatternMatches(pattern: string, toolName: string): boolean {
  if (pattern === '*') return true;
  if (pattern.endsWith('*')) {
    return toolName.startsWith(pattern.slice(0, -1));
  }
  return toolName === pattern;
}

function anyPatternMatches(patterns: string[] | undefined, toolName: string): boolean {
  if (!patterns) return false;
  return patterns.some((pattern) => toolPatternMatches(pattern, toolName));
}

/**
 * True when the route policy permits `toolName`. The denylist wins over the
 * allowlist; a route with neither list permits every tool it can reach.
 */
export function toolAllowed(route: RoutePolicy, toolName: string): boolean {
  if (typeof toolName !== 'string' || toolName.length === 0) return false;
  if (anyPatternMatches(route.deniedTools, toolName)) return false;
  if (route.allowedTools) return anyPatternMatches(route.allowedTools, toolName);
  return true;
}