# TEYGU Connectors & OpenAPI 3.1 Contract

Zero-dependency client connectors, Nginx Shadow Mode configuration, and the public OpenAPI 3.1 specification for integrating backend services with **TEYGU Shield** (`/v1/evaluate`) and **TEYGU Enforcer** (`/enforcer/v1/*`).

All connectors default to **fail-closed** behavior: if the sidecar is unreachable, returns a non-`ALLOW` decision, emits a `shadow_only` response, or fails cryptographic signature verification, the guarded operation is rejected before execution.

## Contents

| Path | Language / Target | Purpose |
| --- | --- | --- |
| [`banking/enforcer_iso20022_ha_gateway.json`](./banking/enforcer_iso20022_ha_gateway.json) | Zero-Code Reverse Proxy (`teygu-enforcer gateway`) | Declarative REST JSON + `ISO 20022 XML (pain.001 & pacs.008)` financial reverse-proxy config with exact minor-unit decimal math, batch `CtrlSum` anti-smuggling, active-active HA cluster sync (`teygu-enforcer coordinator`), and offline 4-Eyes `Ed25519 + ML-DSA-65` holds (verified live against open-source `TigerBeetle v0.18.1` double-entry accounting). |
| [`nginx/nginx_shadow_pilot.conf`](./nginx/nginx_shadow_pilot.conf) | Nginx | Level 1 zero-code Shadow Mode traffic mirror (`/v1/shadow/mirror`) with zero latency impact on live traffic. |
| [`rust/rust_axum_shield.rs`](./rust/rust_axum_shield.rs) | Rust (`#![forbid(unsafe_code)]`) | Axum/Reqwest HMAC-SHA256 (`X-Teygu-Client-Mac`) fail-closed authorization gate. |
| [`rust/robotics_teleop_enforcer.rs`](./rust/robotics_teleop_enforcer.rs) | Rust (`#![forbid(unsafe_code)]`) | Fail-closed edge connector for `robotics.teleop_actuate`: binds multi-agent `trace_id`, enforces physical torque caps (`<= 40 Nm`), and requires a co-signed single-use permit before actuation. |
| [`node/nodejs_express_shield.js`](./node/nodejs_express_shield.js) | Node.js 18+ (`node:crypto`) | Zero-dependency Express middleware with built-in single-chunk BLAKE3, Ed25519 Shield + Detached Witness dual-signature verification, audience/intent/expiry binding, and in-process replay rejection. |
| [`java/TeyguShieldGuard.java`](./java/TeyguShieldGuard.java) | Java 17+ / Spring Boot | Zero-dependency `javax.crypto.Mac` (`HmacSHA256`) fail-closed permit requester. |
| [`openapi/shield-test-api.openapi.json`](./openapi/shield-test-api.openapi.json) | OpenAPI 3.1 | Public 20-route contract for the 14-scenario synthetic sandbox API, customer portal lifecycle, KVKK erasure/contact endpoints, and signed Enforcer downloads. |
| [`examples/verify_live_sandbox.sh`](./examples/verify_live_sandbox.sh) | POSIX `sh` + `curl` | End-to-end live test against `https://api.teygu.com/api/trial/*` covering `robotics` teleop, `transaction` caps, multi-agent `trace_id` taint, and `custom` sector step-up rules (`201` -> `ALLOW` / `BLOCK` -> `204` -> `401`). |

## Quickstart: Test the Live Sandbox in 5 Seconds

No account or API key registration is required for synthetic sandbox tests:

```bash
chmod +x examples/verify_live_sandbox.sh
./examples/verify_live_sandbox.sh
```

You can also test all 13 built-in controls (including autonomous & robotic teleoperation, transitive multi-agent taint, and edge firmware sealing) plus custom rules interactively in the browser at [teygu.com/en/trial](https://teygu.com/en/trial).

## Production Multi-Worker Note

Client middleware (such as `nodejs_express_shield.js`) validates Ed25519 signatures, expiry, audience, and in-process permit reuse. In clustered, multi-worker, or strict post-quantum deployments, route the actual outbound payment, HTTP egress, MCP tool call, or vault signing call through `teygu-enforcer` (`/enforcer/v1/http`, `/enforcer/v1/mcp`, or `/enforcer/v1/sign`) so single-use permit consumption and conjunctive `Ed25519 + NIST FIPS 204 ML-DSA-65` verification across both `teygu-shield` and `teygu-witness` (`verify_and_consume_once_hybrid`) are enforced atomically across workers and raw secrets never enter application memory.

## Documentation & Links

- Developer Guide: [teygu.com/en/integration](https://teygu.com/en/integration)
- Full API Reference: [teygu.com/en/api-docs](https://teygu.com/en/api-docs)
- Signed Enforcer Binaries: [api.teygu.com/api/customer/enforcer/portal?lang=en](https://api.teygu.com/api/customer/enforcer/portal?lang=en)

## License

MIT License (see [`LICENSE`](./LICENSE)).
