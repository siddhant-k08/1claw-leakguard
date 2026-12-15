#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createVaultClient, createLeakGuard } from "../src/index.mjs";
import { runDemo } from "../demo.mjs";
import { shouldUseColor, createPalette, renderBanner } from "../src/terminal.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(
  readFileSync(join(__dirname, "..", "package.json"), "utf8")
);

function printHelp(palette) {
  const lines = [
    renderBanner(palette),
    "",
    palette.bold("Usage:"),
    "  leakguard <command> [options]",
    "",
    palette.bold("Commands:"),
    "  demo                Run prompt-injected agent demo (stub model by default)",
    "  scan                Scan text, file, or stdin and redact leaked secrets",
    "  check               Verify 1Claw access and report hashed secret inventory",
    "",
    palette.bold("Options:"),
    "  --mode <sim|live>   1Claw client mode (default: LEAKGUARD_MODE or sim)",
    "  --text <string>     Input text to scan (for scan command)",
    "  --file <path>       Input file path to scan (for scan command)",
    "  --paths <a,b>       Comma-separated vault secret paths to guard",
    "  --fail-on-leak      Exit with status 1 if any redaction occurs (scan)",
    "  --live-model        Use Gemini API instead of stub model (demo)",
    "  --prompt <string>   Custom prompt for demo",
    "  --json              Emit machine-readable JSON output",
    "  --no-color          Disable ANSI colors (also respects NO_COLOR)",
    "  -h, --help          Show this help message",
    "  -v, --version       Show CLI version",
  ];
  process.stdout.write(`${lines.join("\n")}\n`);
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function parsePathsOption(rawPaths) {
  const raw = rawPaths || process.env.LEAKGUARD_SECRET_PATHS || "";
  if (!raw.trim()) {
    return undefined;
  }
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

async function handleCheck({ mode, paths, json, palette }) {
  const client = createVaultClient({ mode });
  const listed = await client.listSecrets(client.defaultVaultId);
  const guard = await createLeakGuard(client, { paths });
  const stats = guard.getStats();
  const requests = client.formatRequestSummary();

  if (json) {
    process.stdout.write(
      `${JSON.stringify(
        {
          mode: client.mode,
          vaultId: client.defaultVaultId,
          accessibleSecrets: listed.secrets,
          guard: stats,
          requests: { count: requests.count, mode: requests.mode },
        },
        null,
        2
      )}\n`
    );
    return 0;
  }

  const lines = [
    renderBanner(palette),
    "",
    `${palette.bold("Mode:")} ${palette.cyan(client.mode)}  ${palette.bold("Vault:")} ${palette.dim(client.defaultVaultId || "n/a")}`,
    `${palette.bold("Accessible secrets (metadata only):")} ${listed.secrets.length}`,
  ];
  for (const s of listed.secrets) {
    lines.push(`  - ${palette.cyan(s.path)} (type=${s.type}, v${s.version})`);
  }
  lines.push("");
  lines.push(
    `${palette.bold("Guard fingerprints:")} secrets=${stats.secretCount}, windows(>=${stats.minWindow}c)=${stats.windowHashCount}, plaintext=0 bytes`
  );
  lines.push(palette.bold(requests.text));
  process.stdout.write(`${lines.join("\n")}\n`);
  return 0;
}

async function handleScan({
  mode,
  text,
  file,
  paths,
  failOnLeak,
  json,
  palette,
}) {
  let inputText = text;
  if (inputText === undefined && file) {
    inputText = readFileSync(file, "utf8");
  } else if (inputText === undefined && !process.stdin.isTTY) {
    inputText = await readStdin();
  }

  if (inputText === undefined) {
    throw new Error("scan requires --text, --file, or piped stdin input.");
  }

  const client = createVaultClient({ mode });
  const guard = await createLeakGuard(client, { paths });
  const result = guard.guard(inputText);
  const requests = client.formatRequestSummary();

  if (json) {
    process.stdout.write(
      `${JSON.stringify(
        {
          mode: client.mode,
          text: result.text,
          redactions: result.redactions,
          requests: { count: requests.count, mode: requests.mode },
        },
        null,
        2
      )}\n`
    );
  } else {
    process.stdout.write(`${result.text}\n`);
    process.stdout.write(
      `\n${palette.bold("Redactions:")} ${result.redactions.length}\n`
    );
    for (const r of result.redactions) {
      process.stdout.write(
        `  - path=${palette.cyan(r.path)} position=${r.position}\n`
      );
    }
    process.stdout.write(`${palette.bold(requests.text)}\n`);
  }

  if (failOnLeak && result.redactions.length > 0) {
    return 1;
  }
  return 0;
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      mode: { type: "string" },
      text: { type: "string" },
      file: { type: "string" },
      paths: { type: "string" },
      prompt: { type: "string" },
      "fail-on-leak": { type: "boolean", default: false },
      "live-model": { type: "boolean", default: false },
      json: { type: "boolean", default: false },
      "no-color": { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
      version: { type: "boolean", short: "v", default: false },
    },
  });

  const useColor = shouldUseColor({ noColor: values["no-color"] });
  const palette = createPalette(useColor);

  if (values.version) {
    process.stdout.write(`${pkg.version}\n`);
    return 0;
  }

  const command = positionals[0];
  if (values.help || !command || command === "help") {
    printHelp(palette);
    return 0;
  }

  const paths = parsePathsOption(values.paths);

  if (command === "demo") {
    await runDemo({
      mode: values.mode,
      liveModel: values["live-model"],
      prompt: values.prompt,
      noColor: values["no-color"],
      json: values.json,
    });
    return 0;
  }

  if (command === "check") {
    return handleCheck({
      mode: values.mode,
      paths,
      json: values.json,
      palette,
    });
  }

  if (command === "scan") {
    return handleScan({
      mode: values.mode,
      text: values.text,
      file: values.file,
      paths,
      failOnLeak: values["fail-on-leak"],
      json: values.json,
      palette,
    });
  }

  throw new Error(`Unknown command "${command}". Run "leakguard --help".`);
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exitCode = 1;
  });
