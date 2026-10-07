# 🛡️ AgentWall

An open-source policy and redaction proxy for Model Context Protocol (MCP) servers.

Route MCP traffic from Claude Code, Codex, Cursor, Copilot, VS Code, or another stdio-capable MCP client through AgentWall. It checks tool calls against your policy, redacts text in responses, and records decisions in a local SQLite audit log.

## What's new in 0.2

- Local **stdio**, remote **Streamable HTTP**, and legacy **SSE** upstream connections through the MCP TypeScript SDK.
- Setup imports Claude Code, Codex TOML, Cursor, Copilot, VS Code JSON with comments, and Claude Desktop configurations.
- Setup preserves server credentials and working directories, backs up client files, avoids duplicate names, and patches only selected source entries.
- Structured tool results, JSON-RPC errors, and data-bearing server messages receive text redaction. JSON-RPC IDs remain unchanged.
- Denied tools are hidden from discovery. Unsupported experimental tasks are rejected before execution.
- Updated credential patterns, maintained Node runtimes, integration tests, and package smoke tests.

See the [assessment and implementation priorities](docs/modernization.md) and [changelog](CHANGELOG.md).

## Quick start

Requires **Node.js 22.12 or newer**. CI checks Node 22 and 24.

```sh
# Build the current GitHub version (0.2 has not been published to npm yet).
git clone https://github.com/sanelo/agentwall.git
cd agentwall
npm ci
npm run build
npm install -g .

agentwall init
agentwall monitor
```

The wizard reads known MCP configurations in your home directory and current project. It lets you select servers and a security preset, then optionally routes those client entries through AgentWall. Run it from the project whose MCP servers you want to import.

An existing AgentWall config is never overwritten. Use `--config /absolute/path/to/new.yaml` for another setup. Client backups are saved beside the originals with `.agentwall-<timestamp>.bak` names and restricted file permissions. TOML rewriting preserves settings but reformats the file and removes comments; the backup retains the original text.

Already wrapped, disabled, SDK-only, interactive-input, and explicit OAuth-provider entries are skipped with a message. Client-managed OAuth login sessions are not transferred: configure upstream authentication manually using headers or an environment-backed bearer token.

## Configure a server manually

Create `~/.agentwall/config.yaml`:

```yaml
version: 1

global:
  default_action: deny
  audit: true
  request_timeout_ms: 120000

servers:
  filesystem:
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"]
    cwd: /path/to/project
    env:
      EXAMPLE_SETTING: "value"

  remote:
    transport: http
    url: https://mcp.example.com/mcp
    bearer_token_env_var: MCP_TOKEN
    headers:
      X-Region: us-east-1
    # For legacy SSE servers, use transport: sse and their SSE endpoint.
    # env_headers: { X-API-Key: MCP_API_KEY }

policies:
  - name: Filesystem reads
    server: filesystem
    rules:
      - action: allow
        tools: [read_file, read_text_file, list_directory, search_files]
      - action: deny
        tool_patterns: ["*"]

  - name: Remote reads
    server: remote
    rules:
      - action: allow
        tools: [search_docs, get_document]

redaction:
  builtin: ["secrets.*", pii.ssn, pii.credit_cards]
  custom:
    - name: Internal references
      pattern: 'INTERNAL-[0-9]{6}'
      replacement: "[REDACTED]"
```

Keep credentials in environment variables when possible. `${VAR}`, `${VAR:-fallback}`, and `${env:VAR}` in server settings expand at runtime; missing variables fail startup. HTTP/SSE requires `url`; stdio requires `command`. Mixing process and remote transport settings is rejected.

Policies use **upstream tool names**, before the client adds a server prefix. Resources use `resource:<uri>`; prompts use `prompt:<name>`; completions use `completion/complete`. Explicitly allow the operations you need.

## Connect your agent

AgentWall always presents a stdio server to the agent, even when its upstream is remote.

### Claude Code

```sh
claude mcp add --transport stdio --scope user guarded -- \
  agentwall proxy --server filesystem --config /absolute/path/to/config.yaml
```

Or put the following entry in a project `.mcp.json`. Cursor uses the same shape in `.cursor/mcp.json` or `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "guarded": {
      "command": "agentwall",
      "args": ["proxy", "--server", "filesystem", "--config", "/absolute/path/to/config.yaml"]
    }
  }
}
```

### Codex

```sh
codex mcp add guarded -- \
  agentwall proxy --server filesystem --config /absolute/path/to/config.yaml
```

Or add to `~/.codex/config.toml`:

```toml
[mcp_servers.guarded]
command = "agentwall"
args = ["proxy", "--server", "filesystem", "--config", "/absolute/path/to/config.yaml"]
# Forward environment-backed upstream credentials when needed:
env_vars = ["MCP_TOKEN"]
```

### Copilot and VS Code

Copilot can launch the same wrapper:

```sh
copilot mcp add guarded -- \
  agentwall proxy --server filesystem --config /absolute/path/to/config.yaml
```

The wizard also detects `~/.copilot/mcp-config.json` and project `.github/mcp.json`. Portable `.mcp.json` works across compatible clients.

Use `.vscode/mcp.json`, whose top-level key is `servers`:

```json
{
  "servers": {
    "guarded": {
      "type": "stdio",
      "command": "agentwall",
      "args": ["proxy", "--server", "filesystem", "--config", "/absolute/path/to/config.yaml"]
    }
  }
}
```

Remove direct entries for upstream servers if you intend all their MCP traffic to pass through AgentWall. Restart or reconnect the client after changing configuration.

Configuration references: [Claude Code](https://code.claude.com/docs/en/mcp), [Codex](https://developers.openai.com/codex/mcp), [Cursor](https://docs.cursor.com/context/model-context-protocol), [Copilot](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference), and [VS Code](https://code.visualstudio.com/docs/copilot/customization/mcp-servers).

## Policies and presets

Matching policies are evaluated from most specific to least specific: agent + server, server only, agent only, then global. The first matching rule wins; otherwise `global.default_action` applies. Rules support exact `tools` names and `tool_patterns` globs (`*`, `?`).

| Preset | Default | Behavior |
| --- | --- | --- |
| paranoid | deny | No execution allowed until you add rules; all built-in PII and secret patterns enabled. |
| balanced | deny | Common read-named tools allowed; secrets, SSNs, and credit cards redacted. |
| permissive | allow | Supported operations allowed; secrets redacted. |

**Review allowlists.** A tool named `read_*` or annotated as read-only can still have side effects. The balanced preset no longer automatically allows a generic SQL `query` tool, because it may execute writes. Path, SQL, and rate-limit `conditions` are not implemented and now fail validation instead of silently doing nothing.

Agent matching uses self-reported MCP `clientInfo.name`. The legacy `process_name` field checks a substring of that same name; it does not inspect the operating system process. Specific definitions take priority over wildcard fallbacks. These labels can help route policy but must not establish privileged access to an untrusted client.

## Redaction and protocol boundaries

Redaction scans string values in tool results (including `structuredContent`), resource and prompt responses, error payloads, and data-bearing server requests/notifications. Image/audio base64 and resource blobs are preserved without scanning. Regex detection can miss encoded, split, or unfamiliar secrets and can produce false positives; it is not a complete data-loss prevention system.

Built-ins include OpenAI project/service-account keys, Anthropic and Google API keys, AWS access IDs, GitHub classic/fine-grained tokens, Slack tokens, private keys, JWTs, connection strings, passwords, and common PII. Use `secrets.*`, `pii.*`, specific pattern IDs, or `*`; unknown IDs and invalid custom regexes fail validation.

The proxy preserves initialization, negotiated protocol versions, tool metadata, pagination, progress, cancellation, and server-initiated sampling/elicitation/roots exchanges. Experimental task capabilities are removed; task methods, task-augmented calls, and task-only tools are blocked until their lifecycle and result authorization are implemented. Arbitrary extension execution methods are rejected. Protocol support follows the installed MCP SDK; unreleased protocol drafts are not promised.

AgentWall protects **only MCP connections routed through it**. It does not sandbox an agent's built-in shell, file, browser, or network tools. A client that can launch the raw upstream server or directly reach its endpoint can bypass this proxy. Use OS/container restrictions and upstream least-privilege credentials where stronger isolation is required.

## CLI

```sh
agentwall init --preset balanced --config /path/to/config.yaml
agentwall proxy --server filesystem --config /path/to/config.yaml
agentwall start                    # Show client connection instructions
agentwall config validate
agentwall monitor
agentwall status
agentwall log --last 50
agentwall log --action deny
agentwall log --server filesystem --format json
```

Each command accepts `--config`. The default is `$XDG_CONFIG_HOME/config.yaml` when set, otherwise `~/.agentwall/config.yaml`. Audit storage defaults to `~/.agentwall/audit.db`; set `global.audit_path` to customize it. `global.audit: false` or `proxy --no-audit` disables persistent audit logging.

Policy and redaction changes reload during an active proxy session. Changing an upstream command, URL, environment, or authentication settings requires reconnecting the client. Request timeouts produce an error and cancel upstream work; late responses are dropped. Diagnostics use stderr, leaving stdout exclusively for MCP traffic.

## Development

```sh
npm ci
npm run check         # Typecheck, unit/integration tests, build
npm run test:package  # Exercise the packed CLI, presets, MCP, and SQLite
npm audit
```

See [contributing](docs/CONTRIBUTING.md). MIT © [Architop](https://architop.co).
