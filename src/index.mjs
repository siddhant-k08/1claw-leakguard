import { resolveMode, OneClawApiError, BaseVaultClient, validateLiveEnv } from "./client.mjs";
import { SimClient } from "./sim-client.mjs";
import { LiveClient } from "./live-client.mjs";
import {
  LeakGuard,
  REDACTION_MARKER,
  DEFAULT_MIN_WINDOW,
  PATTERN_MATCH_LABEL,
} from "./guard.mjs";

/**
 * Create a 1Claw VaultClient using LEAKGUARD_MODE (default "sim").
 *
 * @param {{
 *   mode?: string,
 *   env?: Record<string, string | undefined>,
 *   fixturePath?: string,
 *   fixtureData?: object,
 *   baseUrl?: string,
 *   apiKey?: string,
 *   vaultId?: string,
 *   agentId?: string,
 *   fetchImpl?: typeof fetch
 * }} [options]
 * @returns {SimClient | LiveClient}
 */
export function createVaultClient(options = {}) {
  const mode = resolveMode(options.mode, options.env);
  if (mode === "live") {
    return new LiveClient(options);
  }
  return new SimClient(options);
}

/**
 * Fetch permitted secrets from 1Claw at startup, hash them with a random
 * runtime salt + 12-char sliding windows, and drop plaintext from memory.
 *
 * @param {BaseVaultClient} client
 * @param {{ vaultId?: string, paths?: string[], minWindow?: number }} [options]
 * @returns {Promise<LeakGuard>}
 */
export async function createLeakGuard(client, options = {}) {
  const vaultId = options.vaultId || client.defaultVaultId;
  let targetPaths = options.paths;

  if (!targetPaths || targetPaths.length === 0) {
    const listed = await client.listSecrets(vaultId);
    targetPaths = listed.secrets.map((s) => s.path);
  }

  const fetched = [];
  for (const path of targetPaths) {
    const secret = await client.getSecret(vaultId, path);
    fetched.push({ path: secret.path, value: secret.value });
    secret.value = "";
  }

  const guardInstance = new LeakGuard({ minWindow: options.minWindow });
  guardInstance.loadSecrets(fetched);
  fetched.length = 0;

  return guardInstance;
}

export {
  LeakGuard,
  SimClient,
  LiveClient,
  BaseVaultClient,
  OneClawApiError,
  resolveMode,
  validateLiveEnv,
  REDACTION_MARKER,
  DEFAULT_MIN_WINDOW,
  PATTERN_MATCH_LABEL,
};
