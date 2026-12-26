# System Connect Grok Build Plugin

System Connect gives Grok Build agents access to a local MCP server for terminal sessions, filesystem work, structured documents, search, process management, and SSH workflows — plus skills and a rule that steer the agent toward those capabilities.

## Components

- MCP server: `system-connect`, installed with `npx -y @REVREBEL/system-connect@latest`.
- Rule: `rules/system-connect-default.mdc` — always-on guidance for when to prefer System Connect's tools.
- Skill: `system-connect-overview` — explains when to use System Connect MCP tools and how common workflows compose.
- Skill: `terminal` — persistent shells/REPLs, SSH, Windows PowerShell, process/port inspection, and saving recurring workflows as scripts.
- Skill: `computer-health-check` — read-only system health check (CPU, memory, disk, battery, startup) with safe, opt-in cleanups.
- Skill: `ai-tools-setup` — install, configure, and repair Claude Desktop, MCP servers, and local AI tooling (mcp.json / claude_desktop_config.json).
- Skill: `knowledge-base` — build and maintain a Markdown knowledge base any AI agent can navigate without a vector database.
- Skill: `obsidian-vault` — organize Obsidian vaults: MOCs, wikilinks, properties, Dataview/Bases dashboards, and orphan/link cleanup.

## Usage

Install the plugin in Grok Build, then ask the agent to use System Connect when it needs persistent shells, long-running processes, local files outside the workspace, Excel/DOCX/PDF handling, large CSV analysis, remote SSH sessions, a system health check, AI-tooling setup, or knowledge-base/Obsidian organization.

For full project documentation, see the repository README.
