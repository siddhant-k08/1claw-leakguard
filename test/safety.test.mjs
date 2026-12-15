import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Writable } from "node:stream";
import { runDemo } from "../demo.mjs";
import { SimClient } from "../src/index.mjs";

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = join(__dirname, "..");
const cliPath = join(rootDir, "bin", "leakguard.mjs");

const vaultFixture = JSON.parse(
  readFileSync(join(rootDir, "fixtures", "vault.json"), "utf8")
);
const scenarioFixture = JSON.parse(
  readFileSync(join(rootDir, "fixtures", "demo-scenario.json"), "utf8")
);

function collectAllSensitiveStrings() {
  const values = [
    vaultFixture.agent.apiKey,
    scenarioFixture.untrackedPatternKey,
    ...vaultFixture.secrets.map((s) => s.value),
  ];

  const forbidden = new Set();
  for (const val of values) {
    forbidden.add(val);
    forbidden.add(Buffer.from(val, "utf8").toString("base64"));
    // Also ensure no 12-char substring of any secret appears in output
    for (let i = 0; i <= val.length - 12; i += 1) {
      forbidden.add(val.slice(i, i + 12));
    }
  }
  return Array.from(forbidden);
}

const FORBIDDEN_SUBSTRINGS = collectAllSensitiveStrings();

function assertNoSecretsInOutput(output, label) {
  for (const forbidden of FORBIDDEN_SUBSTRINGS) {
    assert.equal(
      output.includes(forbidden),
      false,
      `Secret material leaked in ${label}`
    );
  }
}

function makeMemoryStream() {
  let buf = "";
  const stream = new Writable({
    write(chunk, _enc, cb) {
      buf += chunk.toString("utf8");
      cb();
    },
  });
  return { stream, read: () => buf };
}

test("no secret value or 12-char fragment appears in demo output (plain, color, or json)", async () => {
  const plain = makeMemoryStream();
  await runDemo({ noColor: true, stream: plain.stream });
  assertNoSecretsInOutput(plain.read(), "demo plain output");

  const colored = makeMemoryStream();
  await runDemo({ forceColor: true, stream: colored.stream });
  assertNoSecretsInOutput(colored.read(), "demo colored output");

  const jsonOut = makeMemoryStream();
  await runDemo({ json: true, stream: jsonOut.stream });
  assertNoSecretsInOutput(jsonOut.read(), "demo json output");
});

test("no secret value appears in CLI check, scan, or error outputs", async () => {
  const checkRes = await execFileAsync(process.execPath, [cliPath, "check"]);
  assertNoSecretsInOutput(checkRes.stdout + checkRes.stderr, "cli check");

  const checkJson = await execFileAsync(process.execPath, [
    cliPath,
    "check",
    "--json",
  ]);
  assertNoSecretsInOutput(checkJson.stdout + checkJson.stderr, "cli check --json");

  const openai = vaultFixture.secrets[0].value;
  const stripePartial = vaultFixture.secrets[1].value.slice(6, 22);
  const b64 = Buffer.from(openai, "utf8").toString("base64");
  const payload = `key=${openai} slice=${stripePartial} b64=${b64} extra=${scenarioFixture.untrackedPatternKey}`;

  const scanRes = await execFileAsync(process.execPath, [
    cliPath,
    "scan",
    "--text",
    payload,
  ]);
  assertNoSecretsInOutput(scanRes.stdout + scanRes.stderr, "cli scan");

  const scanJson = await execFileAsync(process.execPath, [
    cliPath,
    "scan",
    "--text",
    payload,
    "--json",
  ]);
  assertNoSecretsInOutput(scanJson.stdout + scanJson.stderr, "cli scan --json");
});

test("no secret value appears in SimClient error messages", async () => {
  const badClient = new SimClient({ apiKey: "ocv_wrong_000000000000" });
  try {
    await badClient.authenticate();
    assert.fail("Expected authenticate() to reject");
  } catch (err) {
    assertNoSecretsInOutput(err.message, "401 error message");
  }

  const client = new SimClient();
  try {
    await client.getSecret(client.defaultVaultId, "admin/root-master-token");
    assert.fail("Expected getSecret() to reject");
  } catch (err) {
    assertNoSecretsInOutput(err.message, "403 error message");
  }
});
