# Modern agent compatibility assessment

Baseline: commit `59020eb` (2026-03-20). Assessment: 2026-10-07.

## Priorities

1. **Real remote transports.** The original schema accepted `sse` and `http`, but the proxy always spawned `command`. Use the current MCP TypeScript SDK transports for stdio, Streamable HTTP, and legacy SSE. Keep stdio on the agent side so existing clients can launch AgentWall.
2. **Protocol integrity and enforcement.** Validate JSON-RPC, enforce calls before forwarding (including task-augmented tool calls), reject unsupported execution methods by default, redact structured content and errors without changing IDs, audit errors, and clean up on disconnect. Do not expose experimental task capabilities until task-result authorization is implemented.
3. **Modern client setup.** Import Claude Code, Cursor, Codex TOML, Copilot, VS Code JSON, and Claude Desktop configurations. Preserve environment/cwd/header settings, use unique upstream names, avoid wrapping AgentWall again, patch only the selected source entries, and back up files before modification. Never silently overwrite an existing AgentWall configuration.
4. **Runtime and release checks.** Refresh protocol, SQLite, parser, and development dependencies; test on maintained Node LTS versions; verify the installed package, not only TypeScript source.

## Scope and limits

AgentWall protects MCP traffic routed through it. It does not sandbox built-in agent shell/file/network tools. `clientInfo` is self-reported routing metadata, not authenticated identity. Tool names and read-only annotations are not proof of safety: review explicit allowlists, especially SQL tools.

Remote authentication supports static headers and environment-backed bearer tokens. Interactive OAuth credentials from clients cannot simply be copied into a proxy; such entries must be configured manually. Experimental task workflows are rejected until their lifecycle and result authorization are implemented. Binary image/audio/blob contents are not scanned by text redaction.

## Sources

- [MCP transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
- [MCP tasks](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/tasks)
- [MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk)
- [Claude Code MCP configuration](https://code.claude.com/docs/en/mcp)
- [Codex MCP configuration](https://developers.openai.com/codex/mcp)
- [Cursor MCP configuration](https://docs.cursor.com/context/model-context-protocol)
- [Copilot MCP configuration](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference)
- [VS Code MCP configuration](https://code.visualstudio.com/docs/agent-customization/mcp-servers)

## Validation

The regression suite covers policy enforcement, modern configuration imports, structured/error redaction, secret formats, and protocol routing. Integration tests connect a real MCP client through the proxy to stdio, authenticated Streamable HTTP, and legacy SSE servers. The package smoke test extracts an npm tarball and checks bundled presets, CLI startup, overwrite protection, enforcement, redaction, SQLite auditing, and stdin-disconnect cleanup. CI repeats the checks on Node 22 and 24.
