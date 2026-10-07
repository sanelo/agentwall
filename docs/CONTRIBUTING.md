# Contributing

Use Node 22.12+ and npm. Install with `npm ci`, then run `npm run check` and `npm run test:package` before submitting changes. Integration tests bind ephemeral loopback ports and require local networking permission.

Add regression tests for changes to enforcement, redaction, transport behavior, or configuration migration. Avoid logging request arguments, response contents, or authentication values. Keep protocol traffic on stdout and diagnostics on stderr. Do not assume self-reported agent identity or MCP tool annotations establish trust.

Examples and documentation should state actual enforcement and limitations. Proposed task or OAuth support needs lifecycle, authorization, credential handling, and transport tests before it is advertised.
