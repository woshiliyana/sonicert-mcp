# `@sonicert/mcp` — Sonicert AI Music Detector MCP Server

Thin, open-source local `stdio` Model Context Protocol (MCP) server for [Sonicert](https://sonicert.com/developers) — codec-resilient AI music screening (`v2.4`), tamper-evident HMAC receipt verification, and our public 211-entry open-source detector benchmark.

> **Security & privacy by design**:
> - **Pinned official endpoints**: All API and receipt verification requests are strictly pinned to `https://sonicert.com` (no environment variable can redirect requests), all R2 presigned PUTs are restricted to `https://*.r2.cloudflarestorage.com/**/api-v1/**`, and HTTP redirects are rejected (`redirect: "error"`).
> - **Directory allowlist**: Only reads files whose resolved real path lives inside `SONICERT_MCP_ALLOWED_DIRS` (blocks `..` traversal and symlink escapes).
> - **Real host-side human confirmation**: `detect_ai_music` (`readOnlyHint: false`) NEVER trusts an LLM-supplied boolean flag. On elicitation-capable MCP hosts it prompts the user via MCP `elicitation/create` bound to the exact file SHA-256, destination, and 1-credit cost; on non-elicitation hosts it requires an explicit out-of-band human approval (`sonicert-mcp approve <file>` or `SONICERT_MCP_APPROVED_SHA256=<sha256>`).
> - **Zero audio upload during verification**: `verify_sonicert_receipt` hashes local files on disk and sends ONLY the receipt token to `https://sonicert.com/api/receipt/verify` for HMAC verification (explicitly returning `signature_verified: "unverified_offline"` when offline or unreachable).
> - **Safe retry & cancellation**: Propagates MCP cancellation (`AbortSignal`) and recovers from network/5xx errors by polling `GET /api/v1/detect?idempotency_key=<SAME_KEY>` first — never silently switching to a new key unless the server explicitly confirms `410` released.
> - **Paid-credit-only API (invite-only pilot)**: Consumes 1 paid credit per conclusive check up to 10 minutes; inconclusive calls release the credit automatically.

## Quickstart (Claude Code)

```bash
# Export SONICERT_API_KEY in your shell profile or secret manager first
claude mcp add sonicert \
  -e SONICERT_API_KEY="$SONICERT_API_KEY" \
  -e SONICERT_MCP_ALLOWED_DIRS="$HOME/Music,$HOME/Downloads" \
  -- npx -y @sonicert/mcp
```

Request pilot access / manage keys at [sonicert.com/dashboard#developer-api](https://sonicert.com/dashboard#developer-api).

## Approving Uploads on Hosts Without MCP Elicitation

If your MCP client does not yet advertise the `elicitation` capability, `detect_ai_music` returns the exact local `file_sha256`, `destination`, and `cost_credits: 1` without uploading. Approve the exact file in your terminal:

```bash
SONICERT_MCP_ALLOWED_DIRS="$HOME/Music" npx -y @sonicert/mcp approve "$HOME/Music/track.mp3"
```

This creates a 10-minute atomic single-use grant bound to that exact SHA-256, `Idempotency-Key`, `https://sonicert.com`, and 1 credit (`~/.config/sonicert-mcp/approvals/`, mode `0700`/`0600`). Alternate `idempotency_key` values require fresh confirmation (`--idempotency-key <key>`).

## Tools

| Tool | `readOnlyHint` | Requires API Key | Description |
|---|---:|---:|---|
| `detect_ai_music` | `false` | Yes (pilot paid credits) | Screens an allowlisted local audio file (`.mp3`, `.wav`, `.m4a`, `.flac`, `.ogg`, `.aac` up to 50 MiB). Automatically uses direct multipart upload (`<= 4 MiB`) or a private one-time R2 upload ticket (`4–50 MiB`) with deterministic `Idempotency-Key`. |
| `verify_sonicert_receipt` | `true` | No | Verifies a signed Sonicert receipt token / URL against `POST https://sonicert.com/api/receipt/verify` and optionally confirms an allowlisted local file's SHA-256 hash matches without uploading audio. |
| `get_benchmark_summary` | `true` | No | Returns Sonicert v2.4's public 211-entry (206 unique SHA-256) benchmark summary and dataset links. |

## Links

- Developer API & MCP docs: https://sonicert.com/developers
- Open 211-entry benchmark write-up: https://sonicert.com/research/open-source-benchmark-2026-12
- HuggingFace Dataset (CC-BY-4.0 benchmark tables): https://huggingface.co/datasets/woshiliyana/ai-music-detector-benchmark-2026-12
- Free web detector: https://sonicert.com/is-this-song-ai
