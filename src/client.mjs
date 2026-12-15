/**
 * Shared 1Claw Vault API client interface, error model, and mode resolution.
 * Supports two modes: "sim" (default, offline fixtures) and "live" (1Claw REST API).
 */

export const VALID_MODES = new Set(["sim", "live"]);

export class OneClawApiError extends Error {
  /**
   * @param {number} status HTTP status code (e.g. 401, 403, 404)
   * @param {string} code 1Claw error code (e.g. "unauthorized", "forbidden", "not_found")
   * @param {string} message Human-readable error message (never contains secret values)
   */
  constructor(status, code, message) {
    super(message);
    this.name = "OneClawApiError";
    this.status = status;
    this.code = code;
  }

  toJSON() {
    return {
      error: {
        code: this.code,
        message: this.message,
      },
    };
  }
}

/**
 * Resolve execution mode from explicit option or LEAKGUARD_MODE env var.
 * Defaults to "sim" so no credentials are required out of the box.
 *
 * @param {string} [explicitMode]
 * @param {Record<string, string | undefined>} [env]
 * @returns {"sim" | "live"}
 */
export function resolveMode(explicitMode, env = process.env) {
  const raw = (explicitMode || env.LEAKGUARD_MODE || "sim").trim().toLowerCase();
  if (!VALID_MODES.has(raw)) {
    throw new Error(
      `Invalid LEAKGUARD_MODE "${raw}". Expected "sim" or "live".`
    );
  }
  return /** @type {"sim" | "live"} */ (raw);
}

/**
 * Validate required environment variables for live 1Claw mode.
 * Fails fast before any network call is attempted.
 *
 * @param {Record<string, string | undefined>} [env]
 * @returns {{ baseUrl: string, apiKey: string, vaultId: string, agentId?: string }}
 */
export function validateLiveEnv(env = process.env) {
  const required = ["ONECLAW_AGENT_API_KEY", "ONECLAW_VAULT_ID"];
  const missing = required.filter((name) => !env[name] || !env[name].trim());

  if (missing.length > 0) {
    throw new Error(
      `Live mode requires environment variable(s): ${missing.join(", ")}. ` +
        "Set LEAKGUARD_MODE=sim (default) to run without credentials."
    );
  }

  const baseUrl = (env.ONECLAW_BASE_URL || "https://api.1claw.co")
    .trim()
    .replace(/\/+$/, "");

  const result = {
    baseUrl,
    apiKey: env.ONECLAW_AGENT_API_KEY.trim(),
    vaultId: env.ONECLAW_VAULT_ID.trim(),
  };

  if (env.ONECLAW_AGENT_ID && env.ONECLAW_AGENT_ID.trim()) {
    result.agentId = env.ONECLAW_AGENT_ID.trim();
  }

  return result;
}

/**
 * Base class defining the 1Claw VaultClient interface and request counter.
 */
export class BaseVaultClient {
  /**
   * @param {"sim" | "live"} mode
   * @param {string | null} [defaultVaultId]
   */
  constructor(mode, defaultVaultId = null) {
    if (new.target === BaseVaultClient) {
      throw new Error("BaseVaultClient is abstract; use SimClient or LiveClient.");
    }
    this.mode = mode;
    this.defaultVaultId = defaultVaultId;
    this.requestCount = 0;
  }

  recordRequest() {
    this.requestCount += 1;
  }

  getRequestCount() {
    return this.requestCount;
  }

  formatRequestSummary() {
    const label = this.mode === "sim" ? "simulated" : "live";
    return {
      count: this.requestCount,
      mode: label,
      text: `1Claw requests: ${this.requestCount} (${label})`,
    };
  }

  /**
   * Exchange an agent API key for a short-lived JWT session token.
   * POST /v1/auth/agent-token
   * @returns {Promise<{ access_token: string, expires_in: number, agent_id: string, vault_ids: string[] }>}
   */
  async authenticate() {
    throw new Error("authenticate() not implemented");
  }

  /**
   * List accessible secret metadata in a vault (never returns plaintext values).
   * GET /v1/vaults/{vault_id}/secrets
   * @param {string} [vaultId]
   * @returns {Promise<{ secrets: Array<{ path: string, type: string, version: number, metadata: Record<string, unknown>, created_at: string }> }>}
   */
  async listSecrets(vaultId) {
    void vaultId;
    throw new Error("listSecrets() not implemented");
  }

  /**
   * Fetch a single secret by path (subject to agent policy, deny-by-default).
   * GET /v1/vaults/{vault_id}/secrets/{path}
   * @param {string} vaultId
   * @param {string} path
   * @returns {Promise<{ path: string, type: string, value: string, version: number, metadata: Record<string, unknown>, created_at: string }>}
   */
  async getSecret(vaultId, path) {
    void vaultId;
    void path;
    throw new Error("getSecret() not implemented");
  }
}
