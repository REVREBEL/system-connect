// Linear's group is currently named agent-location. The GitHub canonical
// label is agent-location:mac, while the existing Linear child is "Macos".
const MAC_NAMES = new Set(["mac", "macos", "agent-location:mac"]);
const SERVER_NAMES = new Set(["bridge-server", "bridge server", "agent-location:bridge-server"]);

export function chooseExecutionHost(routing) {
  const label = routing?.agentLocation;
  if (label == null || label === "") return { ok: true, host: "bridge-server", source: "default" };
  if (typeof label !== "string") return { ok: false, error: "Invalid Agent Location label" };
  const normalized = label.trim().toLowerCase();
  if (MAC_NAMES.has(normalized)) return { ok: true, host: "macos", source: "linear-label" };
  if (SERVER_NAMES.has(normalized)) return { ok: true, host: "bridge-server", source: "linear-label" };
  return { ok: false, error: "Unrecognized Agent Location: " + label };
}
