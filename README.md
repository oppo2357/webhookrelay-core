# webhookrelay-core

[![CI](https://github.com/oppo2357/webhookrelay-core/actions/workflows/ci.yml/badge.svg)](https://github.com/oppo2357/webhookrelay-core/actions/workflows/ci.yml)

Zero-dependency TypeScript core library for **RFC 9421 HTTP Message Signatures** (`ed25519` & `hmac-sha256`) and **RFC 9530 `Content-Digest`** webhook verification.

- **Interactive Browser Studio (Try Live):** [WebhookRelay Interactive Studio](https://oppo2357.github.io/neon-forge-arcade/webhookrelay/?ref=github-webhookrelay-core)
- **Zero Runtime Dependencies:** Pure Node.js 20+ TypeScript (`node:crypto` only)
- **License:** MIT

## Quick Start (1 Command)
```bash
npm install
npm test
npm run demo
```

## Need the Full Production Outbound Webhook Engine? (`WebhookRelay Pro` — $49 Indie / $129 Team)
- Full RFC 8941 Structured Fields parser/serializer with multi-label rotation & duplicate-label rejection
- **Connection-pinned global-unicast IPv4/IPv6 + DNS-rebinding SSRF guard** (asserts connected peer IP, blocks 3xx redirects, cancels response streams)
- Durable transactional outbox with collision-free idempotency (`409 Conflict` on mismatch), fair per-endpoint circuit breakers, DLQ replay & exclusive-lock disk persistence
- 16-vector security eval harness, `Dockerfile` / `docker-compose.yml`, and white-label Browser Studio

👉 **[Try the Live Studio & Buy WebhookRelay Pro Instantly with Base USDC ($49)](https://oppo2357.github.io/neon-forge-arcade/webhookrelay/?ref=github-webhookrelay-core#pricing)**
