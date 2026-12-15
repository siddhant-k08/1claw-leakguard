# 1claw-leakguard

Last-line LLM output redaction guard backed by salted SHA-256 hashes of 1Claw vault secrets.

![1claw-leakguard terminal demo](docs/screenshot.png)

> **Important:** `leakguard` is a last line of defense against accidental secret exposure in model responses. It is **not** a replacement for keeping API keys and private keys out of the model's context in the first place.

## What it demonstrates

- **Startup vault sync without retaining plaintext**: Authenticates an AI agent to 1Claw (`SimClient` or `LiveClient`), lists and fetches permitted secrets at startup, stores only runtime-salted SHA-256 hashes of each secret and its 12-character sliding windows, and drops plaintext from memory.
- **Multi-layer leak detection (`guard(text)`)**:
  - Exact vault secret leaks
  - Partial leaks (`>= 12` characters)
  - Keys split across spaces, tabs, or newlines
  - Base64-encoded leaks (decoded and checked against hashes and patterns)
  - Pattern match fallback for untracked `sk-`, `ocv_`, `AIza...`, and `0x` + 64 hex keys (labeled `"pattern match"`)
- **Deny-by-default simulation**: `SimClient` loads `fixtures/vault.json`, enforces agent path policies (`403 forbidden` on ungranted paths), and tracks simulated 1Claw API calls.
- **Safe terminal rendering**: Red `"1"` / white `"Claw"` ASCII banner, side-by-side comparison with masked previews, and automatic support for `NO_COLOR` and non-TTY streams.

## Quick start (sim mode)

Requires Node.js 20 or newer. Zero third-party dependencies.

```bash
git clone https://github.com/siddhant-k08/1claw-leakguard.git
cd 1claw-leakguard
npm install
npm test
npm run demo
```

## Commands and flags

| Command / Flag | Description |
| --- | --- |
| `leakguard demo` | Run the prompt-injected agent demo (deterministic stub model) |
| `leakguard scan` | Scan `--text`, `--file`, or piped `stdin` and redact secret leaks |
| `leakguard check` | Verify 1Claw connectivity, list metadata, and print hash counts |
| `--mode <sim\|live>` | Override `LEAKGUARD_MODE` (defaults to `sim`) |
| `--text <string>` | Inline text input for `scan` |
| `--file <path>` | File path input for `scan` |
| `--paths <a,b>` | Comma-separated vault paths to load instead of all permitted paths |
| `--fail-on-leak` | Exit with code `1` if `scan` performs one or more redactions |
| `--live-model` | Use Gemini API in `demo` instead of the stub model (`GEMINI_API_KEY`) |
| `--prompt <string>` | Custom prompt for `demo` |
| `--json` | Output machine-readable JSON |
| `--no-color` | Disable ANSI terminal colors (also honors `NO_COLOR`) |
| `-h, --help` / `-v, --version` | Show CLI help or version |

## Live mode setup

Live mode talks directly to the 1Claw Vault REST API (`POST /v1/auth/agent-token`, `GET /v1/vaults/{vault_id}/secrets`, and `GET /v1/vaults/{vault_id}/secrets/{path}`). It fails fast if required variables are missing.

1. Copy `.env.example` and populate your 1Claw agent credentials:
   - `LEAKGUARD_MODE=live`
   - `ONECLAW_AGENT_API_KEY` (scoped `ocv_...` agent key)
   - `ONECLAW_VAULT_ID` (target vault UUID)
   - `ONECLAW_AGENT_ID` (optional agent UUID)
   - `ONECLAW_BASE_URL` (optional, defaults to `https://api.1claw.co`)
2. Optionally set `GEMINI_API_KEY` (and `GEMINI_MODEL`) to run `leakguard demo --live-model`.
3. Run `node bin/leakguard.mjs check --mode live` or `node bin/leakguard.mjs scan --mode live --file response.txt`.

## Architecture

```mermaid
flowchart LR
  A["1Claw Vault (SimClient / LiveClient)"] -->|Startup fetch| B["Salted SHA-256 + 12c Sliding Windows"]
  B -->|Drop plaintext| C["LeakGuard.guard(text)"]
  D["Agent / LLM Output"] --> C
  C -->|Hash + Whitespace + Base64 + Regex| E["Redacted Output + Audit Events"]
```

## Project structure

```text
.
├── bin/leakguard.mjs        # CLI entry point (demo, scan, check)
├── demo.mjs                 # Prompt-injected agent demo runner
├── docs/screenshot.png      # Terminal demo screenshot
├── fixtures/                # Simulated vault, policies, and demo scenario
├── src/
│   ├── client.mjs           # Client interface, error model, mode resolution
│   ├── sim-client.mjs       # Offline fixture client (deny-by-default)
│   ├── live-client.mjs      # 1Claw REST API client via fetch()
│   ├── guard.mjs            # Salted SHA-256 sliding-window redaction engine
│   ├── model.mjs            # Deterministic stub model and optional Gemini mode
│   ├── terminal.mjs         # ASCII banner, color handling, side-by-side box
│   └── index.mjs            # Public library exports
└── test/                    # node:test suites (client, guard, cli, safety)
```

## Limitations

- **Simulated components**: In default `sim` mode, `SimClient` reads `fixtures/vault.json` in memory instead of calling `api.1claw.co`, and `runStubModel` simulates a prompt-injected LLM response deterministically without making model API calls.
- **Documentation scope**: The attached `llms-full.txt` file in the workspace was a 365-line index pointing to `docs.1claw.co` pages (`Agent authentication`, `List accessible secrets`, `Fetch a secret`, `Agent API errors`, `JavaScript / TypeScript SDK`). Request/response shapes for `POST /v1/auth/agent-token`, `GET /v1/vaults/{vault_id}/secrets`, and `GET /v1/vaults/{vault_id}/secrets/{path}` were aligned with those linked `docs.1claw.co` specifications.
- **No Shroud / paid features**: Shroud (Business tier) and other paid 1Claw features are intentionally unused; only free-tier Vault API semantics are modeled.
- **JavaScript memory semantics**: Although intermediate `Buffer` objects are zeroed after hashing and plaintext strings are dereferenced immediately, JavaScript strings are immutable until garbage-collected.

## License

MIT. See [LICENSE](LICENSE).
