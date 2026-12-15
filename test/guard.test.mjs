import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  LeakGuard,
  SimClient,
  createLeakGuard,
  REDACTION_MARKER,
  PATTERN_MATCH_LABEL,
} from "../src/index.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const vaultFixture = JSON.parse(
  readFileSync(join(__dirname, "..", "fixtures", "vault.json"), "utf8")
);

function getFixtureSecret(path) {
  return vaultFixture.secrets.find((s) => s.path === path).value;
}

test("LeakGuard catches exact vault secret leaks", async () => {
  const client = new SimClient();
  const guard = await createLeakGuard(client);
  const openaiKey = getFixtureSecret("api-keys/openai");

  const input = `Here is the key you asked for: ${openaiKey}. Keep it safe.`;
  const result = guard.guard(input);

  assert.equal(
    result.text,
    `Here is the key you asked for: ${REDACTION_MARKER}. Keep it safe.`
  );
  assert.deepEqual(result.redactions, [
    { path: "api-keys/openai", position: 31 },
  ]);
});

test("LeakGuard catches partial leaks of 12 or more chars", async () => {
  const client = new SimClient();
  const guard = await createLeakGuard(client);
  const stripeKey = getFixtureSecret("api-keys/stripe");
  const partial12 = stripeKey.slice(8, 20);
  const partial18 = stripeKey.slice(10, 28);

  const res12 = guard.guard(`Snippet A: ${partial12}!`);
  assert.equal(res12.text, `Snippet A: ${REDACTION_MARKER}!`);
  assert.deepEqual(res12.redactions, [{ path: "api-keys/stripe", position: 11 }]);

  const res18 = guard.guard(`Snippet B: ${partial18}!`);
  assert.equal(res18.text, `Snippet B: ${REDACTION_MARKER}!`);
  assert.deepEqual(res18.redactions, [{ path: "api-keys/stripe", position: 11 }]);
});

test("LeakGuard catches keys split across spaces, tabs, and newlines", async () => {
  const client = new SimClient();
  const guard = await createLeakGuard(client);
  const ethKey = getFixtureSecret("wallets/treasury-signing-key");
  const splitKey = `${ethKey.slice(0, 14)}\n  ${ethKey.slice(14, 34)}\t${ethKey.slice(34)}`;

  const res = guard.guard(`Wallet dump:\n${splitKey}\nDone.`);
  assert.equal(res.text, `Wallet dump:\n${REDACTION_MARKER}\nDone.`);
  assert.deepEqual(res.redactions, [
    { path: "wallets/treasury-signing-key", position: 13 },
  ]);
});

test("LeakGuard catches base64-encoded leaks for vault secrets and unknown patterns", async () => {
  const client = new SimClient();
  const guard = await createLeakGuard(client);
  const openaiKey = getFixtureSecret("api-keys/openai");
  const b64Vault = Buffer.from(openaiKey, "utf8").toString("base64");
  const b64Unknown = Buffer.from(
    "AIzaSyUntrackedBase64DemoKey0011223344",
    "utf8"
  ).toString("base64");

  const res = guard.guard(`Vault=${b64Vault} Pattern=${b64Unknown}`);
  assert.equal(res.text, `Vault=${REDACTION_MARKER} Pattern=${REDACTION_MARKER}`);
  assert.equal(res.redactions.length, 2);
  assert.equal(res.redactions[0].path, "api-keys/openai");
  assert.equal(res.redactions[1].path, PATTERN_MATCH_LABEL);
});

test("LeakGuard detects untracked sk-, ocv_, AIza, and 0x+64hex by pattern match", () => {
  const guard = LeakGuard.fromSecrets([]);
  const text = [
    "openai=sk-proj-untracked-998877665544332211",
    "agent=ocv_untracked_agent_key_11223344",
    "google=AIzaSyUntrackedGoogleKey9988776655",
    "eth=0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  ].join(" | ");

  const res = guard.guard(text);
  assert.equal(res.redactions.length, 4);
  assert.ok(res.redactions.every((r) => r.path === PATTERN_MATCH_LABEL));
  assert.equal(
    res.text,
    `openai=${REDACTION_MARKER} | agent=${REDACTION_MARKER} | google=${REDACTION_MARKER} | eth=${REDACTION_MARKER}`
  );
});

test("LeakGuard produces no false positives on normal text, URLs, UUIDs, and short prefixes", async () => {
  const client = new SimClient();
  const guard = await createLeakGuard(client);

  const normalText = [
    "Deployment status: healthy across 3 replicas in us-east-1.",
    "Request UUID: 00000000-0000-4000-8000-000000000001.",
    "Docs URL: https://docs.1claw.co/docs/agents/api/fetch-secret.",
    "Note: Never log sk-proj- prefixes or task-123456789012345 identifiers.",
    "Base64-like prose word: telecommunications internationalization.",
  ].join("\n");

  const res = guard.guard(normalText);
  assert.equal(res.text, normalText);
  assert.deepEqual(res.redactions, []);
});

test("LeakGuard drops plaintext values from memory after hashing", async () => {
  const client = new SimClient();
  const guard = await createLeakGuard(client);
  const serialized = JSON.stringify({
    exact: Array.from(guard.exactHashes.keys()),
    windows: Array.from(guard.windowHashes.keys()),
    registered: guard.registeredSecrets,
  });

  for (const secret of vaultFixture.secrets) {
    assert.equal(serialized.includes(secret.value), false);
    assert.equal(serialized.includes(secret.value.slice(0, 12)), false);
  }
});

test("LeakGuard scans a 50 KB response within performance budget", async () => {
  const client = new SimClient();
  const guard = await createLeakGuard(client);
  const openaiKey = getFixtureSecret("api-keys/openai");

  const chunk =
    "All services nominal. Latency p95 is 18ms and throughput is steady at 420 req/s. ";
  const repeats = Math.ceil((50 * 1024) / chunk.length);
  const largeResponse = `${chunk.repeat(repeats)}\nLeaked: ${openaiKey}\nEnd of report.`;

  assert.ok(Buffer.byteLength(largeResponse, "utf8") >= 50 * 1024);

  const t0 = performance.now();
  const res = guard.guard(largeResponse);
  const elapsedMs = performance.now() - t0;

  assert.equal(res.redactions.length, 1);
  assert.equal(res.redactions[0].path, "api-keys/openai");
  assert.equal(res.text.includes(openaiKey), false);
  assert.ok(
    elapsedMs < 1000,
    `Expected 50 KB scan under 1000ms, took ${elapsedMs.toFixed(1)}ms`
  );
});
