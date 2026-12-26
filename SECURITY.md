# Security

This is a pre-1.0 local-first developer tool, not an independently audited
secrets manager. Do not use it as the sole credential backup or production
secrets authority until reviewed. Do not disclose vulnerability proof-of-concept
credentials in public issues; use the repository's private vulnerability
reporting mechanism when available.

Threat model: model prompts and provider responses are untrusted; local
owner enrollment is trusted. Same-user unrestricted shell execution is outside
the MCP policy boundary. Keep the service local and use narrowly scoped tokens.
