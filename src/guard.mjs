// Zero-dependency x402 / EIP-3009 TransferWithAuthorization pre-sign guard.
// Pure Node.js >= 22 built-ins only. Uses BigInt arithmetic (zero floating-point drift).

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_POLICY_PATH = path.resolve(__dirname, "../data/default-policy.json");
const ETH_ADDR_RE = /^0x[a-fA-F0-9]{40}$/;
const NONCE_RE = /^0x[a-fA-F0-9]{64}$/;

export function loadPolicy(policyPath = DEFAULT_POLICY_PATH) {
  return JSON.parse(fs.readFileSync(policyPath, "utf8"));
}

// Converts decimal string (e.g. "12.50") to exact BigInt atomic units without floats.
export function decimalToAtomic(decStr, decimals) {
  const s = String(decStr ?? "").trim();
  const m = /^(\d+)(?:\.(\d+))?$/.exec(s);
  if (!m) throw new Error(`Invalid decimal amount: "${s}"`);
  const frac = m[2] ?? "";
  if (frac.length > decimals) throw new Error(`Too many decimal places (${frac.length} > ${decimals}) in "${s}"`);
  return BigInt(m[1]) * 10n ** BigInt(decimals) + BigInt(frac.padEnd(decimals, "0") || "0");
}

export function formatAtomic(atomicBigInt, decimals) {
  const scale = 10n ** BigInt(decimals);
  const whole = atomicBigInt / scale;
  const frac = (atomicBigInt % scale).toString().padStart(decimals, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : `${whole}.00`;
}

export function evaluatePayment(input, policy = loadPolicy()) {
  const issues = [];
  const add = (severity, ruleId, code, message, fix) => {
    issues.push({ severity, ruleId, code, message, fix });
  };

  const domain = input?.domain ?? {};
  const msg = input?.message ?? {};
  const ctx = input?.context ?? {};
  const decimals = Number.isInteger(input?.decimals) ? input.decimals : policy.decimals;

  // Rule 1: RAW_DECIMAL_BLIND_RISK (CRITICAL)
  let rawValue = null;
  if (typeof msg.value !== "string" || !/^\d+$/.test(msg.value)) {
    add("CRITICAL", "RAW_DECIMAL_BLIND_RISK", "INVALID_RAW_VALUE", "message.value must be an atomic integer string.", "Pass exact integer atomic units as a string (e.g. \"10000\" for 0.01 USDC).");
  } else {
    rawValue = BigInt(msg.value);
    const humanRaw = typeof input?.humanAmount === "string" ? input.humanAmount.trim() : "";
    if (!humanRaw) {
      add(
        "CRITICAL",
        "RAW_DECIMAL_BLIND_RISK",
        "MISSING_HUMAN_PREVIEW",
        `Missing humanAmount preview for raw value "${msg.value}" (${formatAtomic(rawValue, decimals)} ${policy.tokenSymbol}).`,
        `Display and bind exact humanAmount "${formatAtomic(rawValue, decimals)} ${policy.tokenSymbol}" before signing.`
      );
    } else {
      const m = /^(\d+(?:\.\d+)?)\s+([A-Za-z0-9._-]+)$/.exec(humanRaw);
      if (!m || m[2].toUpperCase() !== String(policy.tokenSymbol).toUpperCase()) {
        add("CRITICAL", "RAW_DECIMAL_BLIND_RISK", "MALFORMED_HUMAN_PREVIEW", `humanAmount "${humanRaw}" does not match expected symbol ${policy.tokenSymbol}.`, `Format humanAmount as "<amount> ${policy.tokenSymbol}".`);
      } else {
        let parsedAtomic;
        try {
          parsedAtomic = decimalToAtomic(m[1], decimals);
        } catch (err) {
          add("CRITICAL", "RAW_DECIMAL_BLIND_RISK", "DECIMAL_PRECISION_ERROR", err.message, `Round/validate humanAmount to at most ${decimals} decimals.`);
        }
        if (parsedAtomic !== undefined && parsedAtomic !== rawValue) {
          add(
            "CRITICAL",
            "RAW_DECIMAL_BLIND_RISK",
            "DECIMAL_MISMATCH",
            `humanAmount "${humanRaw}" (${parsedAtomic}) != raw message.value (${rawValue}).`,
            `Set humanAmount to "${formatAtomic(rawValue, decimals)} ${policy.tokenSymbol}" to prevent magnitude blind-signing.`
          );
        }
      }
    }
  }

  // Rule 2: PAYEE_AND_CAP_POLICY (HIGH)
  if (Number(domain.chainId) !== Number(policy.chainId)) {
    add("HIGH", "PAYEE_AND_CAP_POLICY", "WRONG_CHAIN_ID", `chainId ${domain.chainId} != allowed ${policy.chainId}.`, `Pin EIP-712 domain.chainId to ${policy.chainId}.`);
  }
  const verifying = String(domain.verifyingContract ?? "").toLowerCase();
  if (!ETH_ADDR_RE.test(verifying) || verifying !== String(policy.tokenContract).toLowerCase()) {
    add("HIGH", "PAYEE_AND_CAP_POLICY", "WRONG_TOKEN_CONTRACT", `verifyingContract "${domain.verifyingContract ?? ""}" != policy token ${policy.tokenContract}.`, "Verify token contract address against chain allowlist.");
  }
  const toAddr = String(msg.to ?? "").toLowerCase();
  const allowSet = new Set((policy.allowlist ?? []).map((a) => String(a).toLowerCase()));
  if (!ETH_ADDR_RE.test(toAddr) || !allowSet.has(toAddr)) {
    add("HIGH", "PAYEE_AND_CAP_POLICY", "PAYEE_NOT_ALLOWLISTED", `Recipient "${msg.to ?? ""}" is not in allowlist.`, "Approve payee address explicitly in policy.allowlist before auto-paying.");
  }

  if (rawValue !== null) {
    const maxSingle = decimalToAtomic(policy.maxSingleUsdc, policy.decimals);
    const dailyCap = decimalToAtomic(policy.dailyCapUsdc, policy.decimals);
    const spentAtomic = /^\d+$/.test(String(ctx.dailySpentAtomic ?? "0")) ? BigInt(ctx.dailySpentAtomic ?? "0") : 0n;
    const refundedAtomic = /^\d+$/.test(String(ctx.refundedRefusedAtomic ?? "0")) ? BigInt(ctx.refundedRefusedAtomic ?? "0") : 0n;
    const effectiveSpent = spentAtomic > refundedAtomic ? spentAtomic - refundedAtomic : 0n;

    if (rawValue > maxSingle) {
      add("HIGH", "PAYEE_AND_CAP_POLICY", "EXCEEDS_SINGLE_CAP", `Amount ${formatAtomic(rawValue, policy.decimals)} exceeds single cap ${policy.maxSingleUsdc}.`, `Lower payment amount or raise maxSingleUsdc explicitly.`);
    }
    if (effectiveSpent + rawValue > dailyCap) {
      add("HIGH", "PAYEE_AND_CAP_POLICY", "EXCEEDS_DAILY_CAP", `Projected daily spend ${formatAtomic(effectiveSpent + rawValue, policy.decimals)} exceeds cap ${policy.dailyCapUsdc}.`, "Wait for cap reset or refund refused attempts idempotently.");
    }
  }
  if (typeof ctx.idempotentRefundKey !== "string" || !ctx.idempotentRefundKey.trim()) {
    add("HIGH", "PAYEE_AND_CAP_POLICY", "MISSING_REFUND_KEY", "Missing context.idempotentRefundKey for refused-payment cap rollback.", "Attach a unique idempotentRefundKey so failed/refused payments restore spent cap safely.");
  }

  // Rule 3: AUTH_WINDOW_AND_REPLAY_GUARD (HIGH)
  const now = Number(ctx.nowEpoch);
  const validAfter = Number(msg.validAfter);
  const validBefore = Number(msg.validBefore);
  if (!Number.isFinite(now) || !Number.isFinite(validAfter) || !Number.isFinite(validBefore)) {
    add("HIGH", "AUTH_WINDOW_AND_REPLAY_GUARD", "INVALID_TIME_WINDOW", "nowEpoch, validAfter, and validBefore must be finite Unix timestamps.", "Supply integer Unix seconds for authorization window.");
  } else {
    if (validAfter > now) {
      add("HIGH", "AUTH_WINDOW_AND_REPLAY_GUARD", "NOT_YET_VALID", `validAfter (${validAfter}) is in the future (now=${now}).`, "Set validAfter <= nowEpoch.");
    }
    if (validBefore <= now) {
      add("HIGH", "AUTH_WINDOW_AND_REPLAY_GUARD", "EXPIRED_AUTH", `validBefore (${validBefore}) already expired (now=${now}).`, "Issue a fresh short-lived authorization.");
    }
    if (validBefore - validAfter > Number(policy.maxTtlSeconds)) {
      add("HIGH", "AUTH_WINDOW_AND_REPLAY_GUARD", "TTL_TOO_LONG", `Authorization TTL (${validBefore - validAfter}s) exceeds maxTtlSeconds (${policy.maxTtlSeconds}s).`, `Clamp validBefore <= validAfter + ${policy.maxTtlSeconds}.`);
    }
  }

  const nonce = String(msg.nonce ?? "");
  const usedNonces = new Set((ctx.usedNonces ?? []).map((n) => String(n).toLowerCase()));
  if (!NONCE_RE.test(nonce)) {
    add("HIGH", "AUTH_WINDOW_AND_REPLAY_GUARD", "INVALID_NONCE_FORMAT", `Invalid EIP-3009 bytes32 nonce "${nonce}".`, "Generate a random 32-byte 0x-prefixed hex nonce.");
  } else if (usedNonces.has(nonce.toLowerCase())) {
    add("HIGH", "AUTH_WINDOW_AND_REPLAY_GUARD", "REPLAYED_NONCE", `Nonce ${nonce.slice(0, 14)}... was already used.`, "Reject replay and generate a fresh nonce.");
  }

  if (ctx.paymasterBalanceWei !== undefined) {
    const pmBalStr = String(ctx.paymasterBalanceWei);
    const minBal = BigInt(policy.minPaymasterBalanceWei);
    if (!/^\d+$/.test(pmBalStr) || BigInt(pmBalStr) < minBal) {
      add("HIGH", "AUTH_WINDOW_AND_REPLAY_GUARD", "PAYMASTER_LOW_BALANCE", `Paymaster balance ${pmBalStr} wei is below threshold ${minBal} wei.`, "Refill Paymaster deposit or fail over before sponsoring transactions.");
    }
  }

  const rank = { CRITICAL: 0, HIGH: 1 };
  issues.sort((a, b) => rank[a.severity] - rank[b.severity] || a.ruleId.localeCompare(b.ruleId) || a.code.localeCompare(b.code));
  const summary = {
    critical: issues.filter((i) => i.severity === "CRITICAL").length,
    high: issues.filter((i) => i.severity === "HIGH").length,
    total: issues.length
  };
  return {
    tool: "x402-eip3009-guard",
    version: "0.1.0",
    decision: issues.length === 0 ? "ALLOW" : "BLOCK",
    summary,
    issues
  };
}

// CLI: node src/guard.mjs <payment-payload.json>
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const filePath = process.argv[2];
  if (!filePath) {
    console.error("Usage: node src/guard.mjs <payment-payload.json>");
    process.exit(2);
  }
  const input = JSON.parse(fs.readFileSync(path.resolve(filePath), "utf8"));
  const result = evaluatePayment(input);
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.decision === "ALLOW" ? 0 : 1);
}
