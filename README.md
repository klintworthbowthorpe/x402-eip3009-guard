# x402 / EIP-3009 Pre-Sign Guard

> Zero-dependency pre-sign validator for **x402 / EIP-3009 `TransferWithAuthorization`** payloads — catches raw decimal blind-sign mismatches using exact `BigInt` math, enforces payee/cap/idempotent-refund policies, blocks expired or replayed nonces, and alerts on underfunded Paymasters.

## 3 Deterministic Rules (Node.js >= 22, Zero Dependencies)

1. **`RAW_DECIMAL_BLIND_RISK` (`CRITICAL`)** — verifies atomic `message.value` against `humanAmount` and token `decimals` using exact `BigInt` math (prevents `$0.01` vs `$10.00` magnitude blind-sign bugs).
2. **`PAYEE_AND_CAP_POLICY` (`HIGH`)** — validates `domain.chainId`, `verifyingContract`, allowlisted `message.to`, single & daily spend caps with idempotent refund rollback (`idempotentRefundKey` + `refundedRefusedAtomic`).
3. **`AUTH_WINDOW_AND_REPLAY_GUARD` (`HIGH`)** — enforces `validAfter <= now < validBefore`, `maxTtlSeconds` cap, `bytes32` `nonce` replay rejection, and optional `paymasterBalanceWei` low-balance alert.

## Quickstart

```bash
# Run fixtures, determinism & hygiene suite
npm test

# Validate any payment payload (exit 0 = ALLOW, exit 1 = BLOCK)
node src/guard.mjs fixtures/clean-payment.json
node src/guard.mjs fixtures/unsafe-payment.json
```

## Included Fixtures

| Fixture | Decision | Purpose |
| --- | --- | --- |
| `fixtures/clean-payment.json` | `ALLOW` (exit `0`) | Valid Base `8453` USDC payload within TTL, cap, allowlist & healthy Paymaster balance |
| `fixtures/unsafe-payment.json` | `BLOCK` (exit `1`) | Triggers all 3 rules (magnitude mismatch, wrong chain/contract/payee, over-cap, replayed nonce, low Paymaster balance) |

## Fixed-Scope Integration Service

Hardened x402 / EIP-3009 signing guardrails wired directly into your wallet, SDK, or CI pipeline:

- **Pricing:** **`$1,500–$4,000 USDC`** fixed-scope x402 / EIP-3009 display check + cap/replay guardrail + CI rules
- **Delivery:** **48 hours – 5 days** via reviewable PRs
- **Settlement:** **USDC multisig** (milestone-based; zero private key handling)
- **Contact:** [https://klintworthbowthorpe.xyz](https://klintworthbowthorpe.xyz) · `hello@klintworthbowthorpe.cv`

## Limitations

Offline policy check only — pair with live on-chain balance/nonce reads, EIP-712 signature verification, and facilitator settlement before releasing goods or API data.
