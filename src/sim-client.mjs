import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { BaseVaultClient, OneClawApiError } from "./client.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_FIXTURE_PATH = join(__dirname, "..", "fixtures", "vault.json");

/**
 * Check whether a secret path matches an allowed policy pattern.
 * Supports exact paths and trailing wildcard globs (e.g. "api-keys/*").
 *
 * @param {string} path
 * @param {string[]} allowedPaths
 * @returns {boolean}
 */
function isPathAllowed(path, allowedPaths) {
  for (const pattern of allowedPaths) {
    if (pattern === "*" || pattern === path) {
      return true;
    }
    if (pattern.endsWith("/*")) {
      const prefix = pattern.slice(0, -1);
      if (path.startsWith(prefix)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Simulated 1Claw Vault API client backed by local JSON fixtures.
 * Enforces deny-by-default policy semantics and returns documented shapes/errors.
 */
export class SimClient extends BaseVaultClient {
  /**
   * @param {{ fixturePath?: string, fixtureData?: object, apiKey?: string }} [options]
   */
  constructor(options = {}) {
    const fixture =
      options.fixtureData ??
      JSON.parse(readFileSync(options.fixturePath || DEFAULT_FIXTURE_PATH, "utf8"));

    super("sim", fixture.vaultId);

    this.fixture = fixture;
    this.apiKey = options.apiKey ?? fixture.agent?.apiKey ?? "";
    this.sessionToken = null;
    this.tokenExpiresAt = 0;

    /** @type {Map<string, Set<string>>} */
    this.policyByVault = new Map();
    for (const policy of fixture.policies || []) {
      const existing = this.policyByVault.get(policy.vaultId) || new Set();
      for (const p of policy.allowedPaths || []) {
        existing.add(p);
      }
      this.policyByVault.set(policy.vaultId, existing);
    }
  }

  /**
   * Simulated POST /v1/auth/agent-token
   */
  async authenticate() {
    this.recordRequest();

    const expectedKey = this.fixture.agent?.apiKey;
    if (!this.apiKey || this.apiKey !== expectedKey) {
      throw new OneClawApiError(
        401,
        "unauthorized",
        "Invalid or missing agent API key"
      );
    }

    const expiresIn = 3600;
    this.sessionToken = `sim_jwt_${this.fixture.agent.id}`;
    this.tokenExpiresAt = Date.now() + expiresIn * 1000;

    return {
      access_token: this.sessionToken,
      expires_in: expiresIn,
      agent_id: this.fixture.agent.id,
      vault_ids: [this.fixture.vaultId],
    };
  }

  async ensureAuthenticated() {
    if (!this.sessionToken || Date.now() >= this.tokenExpiresAt - 30_000) {
      await this.authenticate();
    }
  }

  /**
   * Simulated GET /v1/vaults/{vault_id}/secrets
   * Returns metadata only (never secret values), filtered by agent policy.
   *
   * @param {string} [vaultId]
   */
  async listSecrets(vaultId = this.defaultVaultId) {
    await this.ensureAuthenticated();
    this.recordRequest();

    if (!vaultId || vaultId !== this.fixture.vaultId) {
      throw new OneClawApiError(
        404,
        "not_found",
        `Vault '${vaultId || ""}' not found`
      );
    }

    const allowed = Array.from(this.policyByVault.get(vaultId) || []);
    const secrets = (this.fixture.secrets || [])
      .filter((secret) => isPathAllowed(secret.path, allowed))
      .map((secret) => ({
        path: secret.path,
        type: secret.type,
        version: secret.version,
        metadata: { ...(secret.metadata || {}) },
        created_at: secret.created_at,
      }));

    return { secrets };
  }

  /**
   * Simulated GET /v1/vaults/{vault_id}/secrets/{path}
   * Deny-by-default: rejects paths not explicitly granted by policy with 403.
   *
   * @param {string} [vaultId]
   * @param {string} [path]
   */
  async getSecret(vaultId = this.defaultVaultId, path = "") {
    await this.ensureAuthenticated();
    this.recordRequest();

    if (!vaultId || vaultId !== this.fixture.vaultId) {
      throw new OneClawApiError(
        404,
        "not_found",
        `Vault '${vaultId || ""}' not found`
      );
    }

    const allowed = Array.from(this.policyByVault.get(vaultId) || []);
    if (!isPathAllowed(path, allowed)) {
      throw new OneClawApiError(
        403,
        "forbidden",
        `Access to secret path '${path}' denied by policy`
      );
    }

    const secret = (this.fixture.secrets || []).find((s) => s.path === path);
    if (!secret) {
      throw new OneClawApiError(
        404,
        "not_found",
        `Secret path '${path}' not found`
      );
    }

    return {
      path: secret.path,
      type: secret.type,
      value: secret.value,
      version: secret.version,
      metadata: { ...(secret.metadata || {}) },
      created_at: secret.created_at,
    };
  }
}
