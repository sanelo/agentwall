# 🛡️ AgentWall

**The open-source security proxy for AI agents.**

Control what your AI agents can see, do, and leak.  
Works with Claude Code, Cursor, Codex, and any MCP client.

<!-- DEMO GIF PLACEHOLDER -->
> 📹 *Demo GIF coming soon — shows install → init → monitor with live requests, denials, and redactions*

[![npm version](https://img.shields.io/npm/v/agentwall)](https://www.npmjs.com/package/agentwall)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Built by Architop](https://img.shields.io/badge/Built%20by-Architop-6366f1)](https://architop.co)

---

## The Problem

You gave Claude Code access to your email. Now it can:

- ✅ Search your inbox *(you wanted this)*
- ❌ Send emails as you *(you didn't want this)*
- ❌ Read your salary negotiations *(definitely didn't want this)*
- ❌ Access your `.ssh` keys *(oh no)*

AI agents are powerful. But **power without guardrails is a liability.**

Every developer running Claude Code, Cursor, or Codex is one bad prompt away from an agent that:
- Exfiltrates API keys from file responses
- Sends emails it shouldn't
- Deletes files you didn't ask it to

---

## The Solution

AgentWall sits between your AI agents and your data.  
**One config file. Full control. Zero agent changes.**

```bash
npm install -g agentwall
agentwall init    # 60-second interactive setup
agentwall monitor # Watch everything in real-time
```

Every request gets evaluated against your policy before it reaches the data source. Sensitive data gets redacted before it reaches the agent. Everything gets logged.

---

## How It Works

```
┌─────────────┐     ┌──────────────────────────────┐     ┌──────────────┐
│             │     │         AgentWall             │     │              │
│  AI Agent   │────▶│  Policy Engine → Redaction    │────▶│  MCP Server  │
│ (MCP stdio) │     │                               │     │  (email, fs, │
│             │◀────│  Audit Log ← Every request    │◀────│   database)  │
└─────────────┘     └──────────────────────────────┘     └──────────────┘
```

**AgentWall works as an MCP stdio proxy.** Your AI agent connects to AgentWall, which wraps your real MCP servers. The agent never knows it's there — it just sees an MCP server.

**One line change** to your MCP client config:

```json
// Before
{
  "mcpServers": {
    "email": { "command": "mcp-email-server", "args": ["--imap", "mail.example.com"] }
  }
}

// After — route through AgentWall
{
  "mcpServers": {
    "email": {
      "command": "agentwall",
      "args": ["proxy", "--server", "email"]
    }
  }
}
```

`agentwall init` makes this change automatically.

---

## Quick Start

**1. Install**
```bash
npm install -g agentwall
```

**2. Run the setup wizard**
```bash
agentwall init
```
The wizard detects your MCP servers, lets you pick a security preset, generates a config, and optionally patches your MCP client configs.

**3. Watch the monitor**
```bash
agentwall monitor
```

**4. Query the audit log**
```bash
agentwall log --last 50
agentwall log --action deny
agentwall log --agent claude-code
```

---

## Policy Examples

### Email: Read-Only

```yaml
policies:
  - name: "Email: read-only"
    server: email
    rules:
      - action: allow
        tools: ["search_emails", "read_email", "list_folders"]
      - action: deny
        tools: ["send_email", "delete_email", "move_email"]
        message: "Email modification is not permitted"
```

### Filesystem: Pattern-Based Access

```yaml
policies:
  - name: "Filesystem: allow reads, deny writes"
    server: filesystem
    rules:
      - action: allow
        tool_patterns: ["read_*", "list_*", "search_*"]
      - action: deny
        tool_patterns: ["*"]
```

### Per-Agent Access Tiers

```yaml
agents:
  claude-code:
    match:
      process_name: "claude"
    trust_level: high
  cursor:
    match:
      process_name: "cursor"
    trust_level: medium

policies:
  - name: "High trust: read + write"
    agent: claude-code
    rules:
      - action: allow
        tool_patterns: ["read_*", "write_*", "create_*"]

  - name: "Medium trust: read only"
    agent: cursor
    rules:
      - action: allow
        tool_patterns: ["read_*", "list_*", "search_*"]
      - action: deny
        tool_patterns: ["*"]
```

### PII & Secret Redaction

```yaml
redaction:
  builtin:
    - pii.email_addresses    # → [EMAIL]
    - pii.phone_numbers      # → [PHONE]
    - pii.ssn                # → [SSN]
    - pii.credit_cards       # → [CREDIT_CARD]
    - secrets.api_keys.openai   # → [API_KEY]
    - secrets.api_keys.aws      # → [API_KEY]
    - secrets.private_keys      # → [PRIVATE_KEY]
    - secrets.jwt               # → [JWT]
    - secrets.passwords         # → password: [REDACTED]
  custom:
    - name: "Salary info"
      pattern: "\\$[\\d,]+(/yr|annually)"
      replacement: "[SALARY REDACTED]"
```

---

## Security Presets

Pick a preset with `agentwall init` or reference it in your config:

| Preset | Default Action | What It Does |
|--------|---------------|--------------|
| 🔴 **paranoid** | `deny` | Everything blocked unless explicitly allowed. Redacts all PII + secrets. |
| 🟡 **balanced** | `deny` | Read operations (`read_*`, `list_*`, etc.) allowed. Writes blocked. Redacts secrets. |
| 🟢 **permissive** | `allow` | Everything allowed. Just logs and redacts secrets. |

---

## CLI Reference

```
agentwall

Commands:
  init                    Interactive setup wizard
  proxy --server <name>   Start proxy for a specific MCP server
  start                   Show setup instructions for all servers
  monitor                 Live terminal UI — real-time request visualization
  log [options]           Query audit log
  status                  Show config and stats
  config validate         Validate config file

Flags:
  --config, -c <path>     Config file path (default: ~/.agentwall/config.yaml)
```

### `agentwall log` flags

```bash
agentwall log --last 50          # Last 50 events
agentwall log --agent claude-code  # Filter by agent
agentwall log --action deny       # Show denials only
agentwall log --server email      # Filter by server
agentwall log --since 2026-03-01  # Since a date
agentwall log --format json       # JSON output
```

---

## Architecture

```
agentwall/
├── src/
│   ├── core/
│   │   ├── proxy/
│   │   │   └── mcp-stdio.ts    # MCP stdio proxy engine
│   │   ├── policy/
│   │   │   ├── engine.ts       # Rule evaluation
│   │   │   ├── parser.ts       # YAML config parsing (Zod validation)
│   │   │   └── matcher.ts      # Glob/exact tool name matching
│   │   ├── redact/
│   │   │   ├── patterns.ts     # Built-in PII + secret patterns
│   │   │   └── engine.ts       # Redaction pipeline
│   │   ├── audit/
│   │   │   ├── store.ts        # SQLite audit store
│   │   │   └── logger.ts       # Event emitter + structured logging
│   │   └── identity/
│   │       └── fingerprint.ts  # Agent identification
│   ├── cli/
│   │   ├── commands/           # CLI commands (init, proxy, monitor, log...)
│   │   └── tui/
│   │       └── Monitor.tsx     # Ink-based live dashboard
│   └── presets/                # paranoid.yaml, balanced.yaml, permissive.yaml
├── tests/                      # Vitest unit tests
└── examples/                   # Sample configs
```

**Policy evaluation order:**
1. Agent identification (from MCP `initialize` handshake)
2. Find matching policies (agent + server filter)
3. Most specific policy first (agent+server > server-only > global)
4. First matching rule within a policy wins
5. Default action if no rule matches
6. Redaction runs on responses (never on requests)
7. Audit log written regardless of outcome

---

## Built-in Redaction Patterns

| Pattern ID | Matches | Replacement |
|------------|---------|-------------|
| `pii.email_addresses` | `user@example.com` | `[EMAIL]` |
| `pii.phone_numbers` | `(555) 123-4567` | `[PHONE]` |
| `pii.ssn` | `123-45-6789` | `[SSN]` |
| `pii.credit_cards` | `4111-1111-1111-1111` | `[CREDIT_CARD]` |
| `pii.ip_addresses` | `192.168.1.100` | `[IP_ADDR]` |
| `secrets.api_keys.openai` | `sk-abc123...` | `[API_KEY]` |
| `secrets.api_keys.aws` | `AKIA...` | `[API_KEY]` |
| `secrets.api_keys.github` | `ghp_...` | `[TOKEN]` |
| `secrets.api_keys.slack` | `xoxb-...` | `[TOKEN]` |
| `secrets.private_keys` | `-----BEGIN RSA PRIVATE KEY...` | `[PRIVATE_KEY]` |
| `secrets.jwt` | `eyJhbGci...` | `[JWT]` |
| `secrets.connection_strings` | `postgresql://user:pass@host/db` | `[CONN_STRING]` |
| `secrets.passwords` | `password: hunter2` | `password: [REDACTED]` |

---

## Config Reference

Config file location: `~/.agentwall/config.yaml`

```yaml
version: 1

global:
  default_action: deny    # deny | allow
  log_level: info         # debug | info | warn | error
  audit: true
  audit_path: ~/.agentwall/audit.db

agents:
  my-agent:
    match:
      process_name: "claude"     # Match by process name
      client_info_name: "claude" # Or by MCP clientInfo.name
    trust_level: high            # high | medium | low | untrusted

servers:
  my-server:
    command: "mcp-server-binary"
    args: ["--arg1", "value"]
    transport: stdio             # stdio | sse | http
    env:
      MY_ENV_VAR: "value"

policies:
  - name: "My policy"
    server: my-server            # Optional: target specific server
    agent: my-agent              # Optional: target specific agent (or list)
    rules:
      - action: allow            # allow | deny
        tools: ["specific_tool"] # Exact tool names
        tool_patterns: ["read_*"] # Glob patterns
        message: "Custom message shown on deny"

redaction:
  builtin:
    - pii.email_addresses
    - secrets.api_keys.openai
  custom:
    - name: "Custom pattern"
      pattern: "regex here"
      replacement: "[REDACTED]"
```

---

## FAQ

**Q: Can agents bypass AgentWall?**  
A: Only if they know the raw MCP server command and have access to run it directly. Don't give agents that information. Use AgentWall's command in your MCP client config, not the raw server command.

**Q: Does AgentWall add latency?**  
A: Policy evaluation is < 1ms. Redaction is < 5ms per KB. Total overhead is under 10ms — well within network/IO noise.

**Q: Does AgentWall see my credentials?**  
A: AgentWall spawns your MCP server (which has credentials) but doesn't store credentials itself. Your credentials stay in your MCP server's config or environment variables.

**Q: What happens if AgentWall crashes?**  
A: The proxy process exits, and the MCP session fails gracefully. Your data sources remain unaffected.

**Q: Can I run multiple servers simultaneously?**  
A: Yes — configure each server separately in your MCP client config, each pointing to `agentwall proxy --server <name>`.

---

## Contributing

Contributions welcome! See [CONTRIBUTING.md](docs/CONTRIBUTING.md).

```bash
git clone https://github.com/sanelo/agentwall
cd agentwall
npm install
npm run dev
npm test
```

Good first issues are labeled [`good-first-issue`](https://github.com/sanelo/agentwall/labels/good-first-issue).

---

## License

MIT © [Architop](https://architop.co)

---

## Built by [Architop](https://architop.co)

We help companies build secure AI-powered software.  
AgentWall is our open-source contribution to the developer community.

**Need custom AI security solutions?** [Let's talk →](https://architop.co/contact)

*"You wouldn't run a server without a firewall. Why are you running AI agents without AgentWall?"*
