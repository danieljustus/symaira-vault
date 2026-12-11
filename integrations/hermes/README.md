# Hermes integrations

Optional adapters that let a stock Hermes installation use Symaira Vault. They
are **not** part of the Rust core, the CLI or the MCP server, and nothing here is
a dependency of Symaira Vault: the repository stays buildable, testable and
runnable without Hermes installed
([`docs/product-boundaries.md`](../../docs/product-boundaries.md), standalone-first).

| Adapter | What it does | Docs |
|---|---|---|
| [`symvault-login-backend/`](symvault-login-backend/README.md) | Default-off Hermes plugin that registers a `browser_vault` login backend: fills a stored password and mints the TOTP step through `symvault access`, so neither value enters the agent's context. | [Plugin README](symvault-login-backend/README.md), [agent integration](../../docs/agent-integration.md#browser-website-login-browser_vault-backend), [safe adoption](../../docs/hermes-safe-adoption.md#browser-login-backend-a-default-off-least-privilege-opt-in) |
