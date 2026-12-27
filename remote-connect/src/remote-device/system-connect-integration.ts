/**
 * Recovery shim for `system-connect-integration.ts`.
 *
 * The original module was lost from the repository (it is absent from the
 * entire git history; `device.ts` has imported from this path since before
 * the last clean build, breaking `tsc` and every test that loads
 * `dist/remote-device/device.js`). The implementation it referenced
 * survives as `desktop-commander-integration.ts`: the class
 * `DesktopCommanderIntegration` there exposes exactly the surface
 * `device.ts` consumes (`ready`, `onDisconnect`, `initialize`,
 * `ensureReady`, `msUntilRestartAllowed`, `callClientTool`, `shutdown`),
 * and its own shutdown logging identifies it as the "System Connect
 * integration".
 *
 * This file re-exports that implementation under the historical module
 * name so imports resolve again. If the owner recovers the original
 * source, replace this shim with it and drop the re-export.
 */
export { DesktopCommanderIntegration } from './desktop-commander-integration.js';