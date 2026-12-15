import { BaseVaultClient, OneClawApiError, validateLiveEnv } from "./client.mjs";

/**
 * Live 1Claw Vault API client using documented REST endpoints via fetch().
 * Endpoints:
 *   - POST /v1/auth/agent-token
 *   - GET  /v1/vaults/{vault_id}/secrets
 *   - GET  /v1/vaults/{vault_id}/secrets/{path}
 */
export class LiveClient extends BaseVaultClient {
  /**
   * @param {{
   *   baseUrl?: string,
   *   apiKey?: string,
   *   vaultId?: string,
   *   agentId?: string,
   *   env?: Record<string, string | undefined>,
   *   fetchImpl?: typeof fetch
   * }} [options]
   */
  constructor(options = {}) {
    const hasExplicitConfig = Boolean(options.apiKey && options.vaultId);
    const config = hasExplicitConfig
      ? {
          baseUrl: (options.baseUrl || "https://api.1claw.co")
            .trim()
            .replace(/\/+$/, ""),
          apiKey: options.apiKey.trim(),
          vaultId: options.vaultId.trim(),
          agentId: options.agentId ? options.agentId.trim() : undefined,
        }
      : validateLiveEnv(options.env);

    super("live", config.vaultId);

    this.baseUrl = config.baseUrl;
    this.apiKey = config.apiKey;
    this.agentId = config.agentId;
    this.fetchImpl = options.fetchImpl || globalThis.fetch;
    this.sessionToken = null;
    this.tokenExpiresAt = 0;

    if (typeof this.fetchImpl !== "function") {
      throw new Error("Global fetch() is unavailable; Node 20+ is required.");
    }
  }

  /**
   * Parse JSON safely and throw OneClawApiError on non-2xx responses.
   * @param {Response} response
   */
  async parseResponse(response) {
    const rawText = await response.text();
    let payload = {};
    if (rawText) {
      try {
        payload = JSON.parse(rawText);
      } catch {
        payload = { message: rawText };
      }
    }

    if (!response.ok) {
      const code =
        payload?.error?.code ||
        (response.status === 401
          ? "unauthorized"
          : response.status === 403
            ? "forbidden"
            : response.status === 404
              ? "not_found"
              : "api_error");
      const message =
        payload?.error?.message ||
        payload?.message ||
        `1Claw API request failed with status ${response.status}`;
      throw new OneClawApiError(response.status, code, message);
    }

    return payload?.data ?? payload;
  }

  /**
   * POST /v1/auth/agent-token
   */
  async authenticate() {
    this.recordRequest();

    const body = { api_key: this.apiKey };
    if (this.agentId) {
      body.agent_id = this.agentId;
    }

    const response = await this.fetchImpl(
      `${this.baseUrl}/v1/auth/agent-token`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify(body),
      }
    );

    const data = await this.parseResponse(response);
    if (!data.access_token) {
      throw new OneClawApiError(
        502,
        "invalid_response",
        "1Claw auth response did not include access_token"
      );
    }

    const expiresIn = Number(data.expires_in) || 3600;
    this.sessionToken = data.access_token;
    this.tokenExpiresAt = Date.now() + expiresIn * 1000;

    return {
      access_token: data.access_token,
      expires_in: expiresIn,
      agent_id: data.agent_id || this.agentId || "",
      vault_ids: Array.isArray(data.vault_ids) ? data.vault_ids : [this.defaultVaultId],
    };
  }

  async ensureAuthenticated() {
    if (!this.sessionToken || Date.now() >= this.tokenExpiresAt - 30_000) {
      await this.authenticate();
    }
  }

  /**
   * GET /v1/vaults/{vault_id}/secrets
   * @param {string} [vaultId]
   */
  async listSecrets(vaultId = this.defaultVaultId) {
    await this.ensureAuthenticated();
    this.recordRequest();

    const response = await this.fetchImpl(
      `${this.baseUrl}/v1/vaults/${encodeURIComponent(vaultId)}/secrets`,
      {
        method: "GET",
        headers: {
          Authorization: `Bearer ${this.sessionToken}`,
          Accept: "application/json",
        },
      }
    );

    const data = await this.parseResponse(response);
    const secrets = Array.isArray(data.secrets) ? data.secrets : [];
    return {
      secrets: secrets.map((s) => ({
        path: s.path,
        type: s.type,
        version: s.version,
        metadata: s.metadata || {},
        created_at: s.created_at || "",
      })),
    };
  }

  /**
   * GET /v1/vaults/{vault_id}/secrets/{path}
   * @param {string} [vaultId]
   * @param {string} [path]
   */
  async getSecret(vaultId = this.defaultVaultId, path = "") {
    await this.ensureAuthenticated();
    this.recordRequest();

    const encodedPath = path
      .split("/")
      .map((segment) => encodeURIComponent(segment))
      .join("/");

    const response = await this.fetchImpl(
      `${this.baseUrl}/v1/vaults/${encodeURIComponent(vaultId)}/secrets/${encodedPath}`,
      {
        method: "GET",
        headers: {
          Authorization: `Bearer ${this.sessionToken}`,
          Accept: "application/json",
        },
      }
    );

    const data = await this.parseResponse(response);
    return {
      path: data.path || path,
      type: data.type || "api_key",
      value: data.value,
      version: data.version ?? 1,
      metadata: data.metadata || {},
      created_at: data.created_at || "",
    };
  }
}
