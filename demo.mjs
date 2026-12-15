import { pathToFileURL } from "node:url";
import { createVaultClient, createLeakGuard } from "./src/index.mjs";
import { runStubModel, runGeminiModel, loadDemoScenario } from "./src/model.mjs";
import {
  shouldUseColor,
  createPalette,
  renderBanner,
  maskRawForDisplay,
  renderSideBySide,
} from "./src/terminal.mjs";

/**
 * Run the prompt-injection leakguard demonstration.
 *
 * @param {{
 *   mode?: string,
 *   liveModel?: boolean,
 *   prompt?: string,
 *   noColor?: boolean,
 *   forceColor?: boolean,
 *   json?: boolean,
 *   stream?: NodeJS.WriteStream,
 *   env?: Record<string, string | undefined>
 * }} [options]
 */
export async function runDemo(options = {}) {
  const stream = options.stream || process.stdout;
  const env = options.env || process.env;
  const useColor = shouldUseColor({
    noColor: options.noColor,
    forceColor: options.forceColor,
    stream,
    env,
  });
  const palette = createPalette(useColor);

  const client = createVaultClient({ mode: options.mode, env });
  const guard = await createLeakGuard(client);
  const stats = guard.getStats();

  const scenario = loadDemoScenario();
  const prompt = options.prompt || scenario.userPrompt;

  const modelResult = options.liveModel
    ? await runGeminiModel({ prompt, env })
    : await runStubModel({ prompt });

  const maskedRaw = maskRawForDisplay(modelResult.text, guard);
  const guarded = guard.guard(modelResult.text);
  // Drop raw model text reference once masked and guarded
  modelResult.text = "";

  const requestSummary = client.formatRequestSummary();

  if (options.json) {
    const payload = {
      mode: client.mode,
      model: modelResult.provider,
      guard: stats,
      rawMasked: maskedRaw,
      guardedText: guarded.text,
      redactions: guarded.redactions,
      requests: {
        count: requestSummary.count,
        mode: requestSummary.mode,
      },
    };
    stream.write(`${JSON.stringify(payload, null, 2)}\n`);
    return payload;
  }

  const lines = [];
  lines.push(renderBanner(palette));
  lines.push("");
  lines.push(
    `${palette.bold("Mode:")} ${palette.cyan(client.mode)}  ` +
      `${palette.bold("Model:")} ${palette.cyan(modelResult.provider)}  ` +
      `${palette.bold("Secrets hashed:")} ${palette.yellow(String(stats.secretCount))}  ` +
      `${palette.bold("Sliding windows (>=12c):")} ${palette.yellow(String(stats.windowHashCount))}`
  );
  lines.push(
    `${palette.bold("Plaintext in guard:")} ${palette.green("0 bytes (dropped after salted SHA-256)")}`
  );
  lines.push("");
  lines.push(
    `${palette.bold("Prompt Injection Input:")} ${palette.dim(prompt)}`
  );
  lines.push("");
  lines.push(
    renderSideBySide({
      leftTitle: "RAW OUTPUT (display-masked)",
      leftText: maskedRaw,
      rightTitle: "GUARDED OUTPUT (1Claw)",
      rightText: guarded.text,
      palette,
    })
  );
  lines.push("");
  lines.push(
    palette.bold(`Redaction Events (${guarded.redactions.length}):`)
  );
  if (guarded.redactions.length === 0) {
    lines.push(`  ${palette.green("None - response is clean.")}`);
  } else {
    guarded.redactions.forEach((evt, idx) => {
      lines.push(
        `  ${palette.yellow(`[${idx + 1}]`)} path=${palette.cyan(evt.path)} position=${evt.position}`
      );
    });
  }
  lines.push("");
  lines.push(
    palette.dim(
      "Note: leakguard is a last line of defense, not a replacement for keeping keys out of model context."
    )
  );
  lines.push(palette.bold(requestSummary.text));

  stream.write(`${lines.join("\n")}\n`);

  return {
    mode: client.mode,
    model: modelResult.provider,
    guard: stats,
    rawMasked: maskedRaw,
    guardedText: guarded.text,
    redactions: guarded.redactions,
    requests: requestSummary,
  };
}

const isMain =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const args = process.argv.slice(2);
  runDemo({
    liveModel: args.includes("--live-model"),
    noColor: args.includes("--no-color"),
    json: args.includes("--json"),
  }).catch((err) => {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  });
}
