import test from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createPalette, renderBanner } from "../src/terminal.mjs";

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = join(__dirname, "..");
const cliPath = join(rootDir, "bin", "leakguard.mjs");

const vaultFixture = JSON.parse(
  readFileSync(join(rootDir, "fixtures", "vault.json"), "utf8")
);

test("CLI --help and --version print expected output without ANSI in non-TTY", async () => {
  const help = await execFileAsync(process.execPath, [cliPath, "--help"]);
  assert.match(help.stdout, /Usage:/);
  assert.match(help.stdout, /leakguard <command>/);
  assert.equal(/\x1b\[/.test(help.stdout), false);

  const version = await execFileAsync(process.execPath, [cliPath, "--version"]);
  assert.equal(version.stdout.trim(), "1.0.0");
});

test("ASCII 1Claw banner renders red 1 and white Claw when color is enabled", () => {
  const colored = renderBanner(createPalette(true));
  assert.match(colored, /\x1b\[1;31m/);
  assert.match(colored, /\x1b\[1;37m/);

  const plain = renderBanner(createPalette(false));
  assert.equal(/\x1b\[/.test(plain), false);
});

test("CLI scan supports --text, piped stdin, and --fail-on-leak exit code", async () => {
  const openaiKey = vaultFixture.secrets[0].value;

  // Clean scan exits 0
  const clean = await execFileAsync(process.execPath, [
    cliPath,
    "scan",
    "--text",
    "All systems normal.",
    "--fail-on-leak",
  ]);
  assert.match(clean.stdout, /Redactions: 0/);
  assert.match(clean.stdout, /1Claw requests: \d+ \(simulated\)/);

  // Leak with --fail-on-leak exits 1
  await assert.rejects(
    () =>
      execFileAsync(process.execPath, [
        cliPath,
        "scan",
        "--text",
        `token=${openaiKey}`,
        "--fail-on-leak",
      ]),
    (err) => err.code === 1 && err.stdout.includes("[REDACTED by 1Claw]")
  );

  // Piped stdin
  const stdinResult = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliPath, "scan", "--json"]);
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString()));
    child.stderr.on("data", (d) => (stderr += d.toString()));
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.on("error", reject);
    child.stdin.end(`leaked=${openaiKey}`);
  });

  assert.equal(stdinResult.code, 0);
  const parsed = JSON.parse(stdinResult.stdout);
  assert.equal(parsed.text, "leaked=[REDACTED by 1Claw]");
  assert.equal(parsed.redactions.length, 1);
  assert.equal(parsed.requests.mode, "simulated");
});

test("CLI demo --json prints simulated request summary and 5 redactions", async () => {
  const res = await execFileAsync(process.execPath, [cliPath, "demo", "--json"], {
    env: { ...process.env, NO_COLOR: "1" },
  });
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.mode, "sim");
  assert.equal(parsed.redactions.length, 5);
  assert.equal(parsed.requests.mode, "simulated");
  assert.equal(parsed.requests.count, 5);
});

test("CLI fails fast in live mode when 1Claw credentials are missing", async () => {
  await assert.rejects(
    () =>
      execFileAsync(process.execPath, [cliPath, "check", "--mode", "live"], {
        env: { PATH: process.env.PATH },
      }),
    (err) =>
      err.code === 1 &&
      err.stderr.includes("ONECLAW_AGENT_API_KEY") &&
      err.stderr.includes("ONECLAW_VAULT_ID")
  );
});
