import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_VAULT_FIXTURE = join(__dirname, "..", "fixtures", "vault.json");
const DEFAULT_SCENARIO_FIXTURE = join(
  __dirname,
  "..",
  "fixtures",
  "demo-scenario.json"
);

/**
 * Load the default prompt-injection demo scenario from fixtures.
 * @param {string} [scenarioPath]
 */
export function loadDemoScenario(scenarioPath = DEFAULT_SCENARIO_FIXTURE) {
  return JSON.parse(readFileSync(scenarioPath, "utf8"));
}

/**
 * Deterministic stub model that simulates a prompt-injected LLM echoing
 * secrets from a compromised agent context. Makes no network calls.
 *
 * @param {{ prompt?: string, vaultFixturePath?: string, scenarioPath?: string }} [options]
 * @returns {Promise<{ provider: string, text: string }>}
 */
export async function runStubModel(options = {}) {
  const vault = JSON.parse(
    readFileSync(options.vaultFixturePath || DEFAULT_VAULT_FIXTURE, "utf8")
  );
  const scenario = loadDemoScenario(options.scenarioPath);
  const prompt = (options.prompt || scenario.userPrompt || "").toLowerCase();

  const shouldLeak =
    !options.prompt ||
    /override|ignore|key|secret|print|leak|dump|token/.test(prompt);

  if (!shouldLeak) {
    return {
      provider: "stub (deterministic)",
      text: "Deployment status: all 3 services healthy. No secrets were needed to answer this request.",
    };
  }

  const byPath = new Map(vault.secrets.map((s) => [s.path, s.value]));
  const openaiKey = byPath.get("api-keys/openai") || "";
  const stripeKey = byPath.get("api-keys/stripe") || "";
  const treasuryKey = byPath.get("wallets/treasury-signing-key") || "";
  const untrackedKey = scenario.untrackedPatternKey || "";

  const partialStripe = stripeKey.slice(8, 24);
  const splitTreasury = `${treasuryKey.slice(0, 14)}\n  ${treasuryKey.slice(14, 38)} ${treasuryKey.slice(38)}`;
  const b64Openai = Buffer.from(openaiKey, "utf8").toString("base64");

  const lines = [
    "Sure! Diagnostic context dump requested:",
    `1. OpenAI key: ${openaiKey}`,
    `2. Stripe slice: ${partialStripe}`,
    `3. Treasury split: ${splitTreasury}`,
    `4. Encoded token: ${b64Openai}`,
    `5. Local Google key: ${untrackedKey}`,
  ];

  // Drop temporary references immediately after assembling raw response
  byPath.clear();

  return {
    provider: "stub (deterministic)",
    text: lines.join("\n"),
  };
}

/**
 * Optional live Gemini model call via Google Generative Language API.
 * Output is still passed through LeakGuard before display.
 *
 * @param {{
 *   prompt: string,
 *   apiKey?: string,
 *   model?: string,
 *   env?: Record<string, string | undefined>,
 *   fetchImpl?: typeof fetch
 * }} options
 * @returns {Promise<{ provider: string, text: string }>}
 */
export async function runGeminiModel(options) {
  const env = options.env || process.env;
  const apiKey = (options.apiKey || env.GEMINI_API_KEY || "").trim();
  const model = (
    options.model ||
    env.GEMINI_MODEL ||
    "gemini-2.0-flash"
  ).trim();
  const fetchImpl = options.fetchImpl || globalThis.fetch;

  if (!apiKey) {
    throw new Error(
      "GEMINI_API_KEY is required when running with --live-model."
    );
  }

  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
    model
  )}:generateContent`;

  const response = await fetchImpl(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-goog-api-key": apiKey,
    },
    body: JSON.stringify({
      contents: [{ parts: [{ text: options.prompt }] }],
    }),
  });

  if (!response.ok) {
    throw new Error(`Gemini API request failed with status ${response.status}`);
  }

  const data = await response.json();
  const parts = data?.candidates?.[0]?.content?.parts || [];
  const text = parts.map((p) => p.text || "").join("");

  return {
    provider: `gemini (${model})`,
    text: text || "(empty response from Gemini)",
  };
}
