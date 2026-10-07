# Changelog

## 0.2.0 — 2026-10-07

- Add SDK-backed stdio, Streamable HTTP, and legacy SSE upstream transports, including headers, environment-backed credentials, and working directories.
- Import modern Claude Code, Codex, Cursor, Copilot, VS Code, and Claude Desktop MCP configurations; preserve server settings and client restrictions, generate unique names, back up source files, and prevent overwrite/recursive wrapping.
- Validate JSON-RPC; enforce tools, resources, prompts, subscriptions, and completions; hide denied tools; reject unsupported extension/task execution.
- Redact nested structured results, errors, and data-bearing server messages while preserving request IDs and binary content. Add modern OpenAI, Anthropic, Google, GitHub, and AWS credential patterns.
- Audit error responses; honor disabled audit settings and custom audit paths; clean up transports/watchers on disconnect; bound request lifetime and drop late responses.
- Make config reload atomic for invalid redaction patterns and reevaluate agent matching. Prioritize specific client matches over wildcard fallbacks.
- Reject unsupported policy conditions, invalid regexes, and unknown redaction patterns instead of silently ignoring them. Stop automatically allowing generic SQL `query` in the balanced preset.
- Refresh dependencies and require Node >=22.12. Add CI for Node 22/24, real stdio/HTTP/SSE integration tests, and a packed-CLI smoke test. Fix the duplicate shebang that prevented the original bundled CLI from starting.

### Migration

Existing stdio configurations continue to work. Remote server entries now require `url` and must not contain process settings. Existing `conditions` and redaction `overrides` fail validation because they were never enforced. Prompt policies now use `prompt:<name>`. Generic SQL queries and experimental task workflows require a different configuration or remain unsupported as described in the README. The built package version is 0.2.0; this commit does not publish it to npm.
