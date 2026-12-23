import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { decimalToAtomic, evaluatePayment } from "../src/guard.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const loadJson = (rel) => JSON.parse(fs.readFileSync(path.join(root, rel), "utf8"));

// 1. Exact BigInt conversion check (no float drift)
assert.equal(decimalToAtomic("0.01", 6), 10000n);
assert.equal(decimalToAtomic("19.999999", 6), 19999999n);

// 2. Clean payment -> ALLOW (0 issues) + determinism
const clean1 = evaluatePayment(loadJson("fixtures/clean-payment.json"));
const clean2 = evaluatePayment(loadJson("fixtures/clean-payment.json"));
assert.deepEqual(clean1, clean2, "Guard must be deterministic");
assert.equal(clean1.decision, "ALLOW");
assert.equal(clean1.summary.total, 0);
console.log(`PASS clean-payment.json -> ${clean1.decision} (0 issues)`);

// 3. Unsafe payment -> BLOCK hitting ALL 3 rules
const unsafe = evaluatePayment(loadJson("fixtures/unsafe-payment.json"));
assert.equal(unsafe.decision, "BLOCK");
const rules = new Set(unsafe.issues.map((i) => i.ruleId));
for (const expected of ["RAW_DECIMAL_BLIND_RISK", "PAYEE_AND_CAP_POLICY", "AUTH_WINDOW_AND_REPLAY_GUARD"]) {
  assert.ok(rules.has(expected), `Missing expected rule ${expected}`);
}
console.log(`PASS unsafe-payment.json -> ${unsafe.decision} (critical=${unsafe.summary.critical} high=${unsafe.summary.high} rules=${[...rules].sort().join(",")})`);

// 4. Hygiene scan
const forbidden = [
  /gmail\.com/i,
  /linkedin\.com/i,
  /¥99|99元|砖块儿|zhuankuai/i,
  /private[_-]?key\s*=\s*["'][^"']+["']/i,
  /\b(?:minor|under\s*18|未成年|teenager)\b/i
];
function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "node_modules") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else if (entry.isFile()) out.push(full);
  }
  return out;
}
for (const file of walk(root)) {
  if (path.resolve(file) === fileURLToPath(import.meta.url)) continue;
  const text = fs.readFileSync(file, "utf8");
  for (const re of forbidden) {
    assert.ok(!re.test(text), `Hygiene violation (${re}) in ${path.relative(root, file)}`);
  }
}
console.log("PASS hygiene scan -> CLEAN (0 forbidden hits)");
console.log("\nAll 4 x402-eip3009-guard validation checks passed (0 dependencies).");
