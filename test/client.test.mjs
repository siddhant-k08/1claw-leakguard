import test from "node:test";
import assert from "node:assert/strict";
import {
  createVaultClient,
  createLeakGuard,
  SimClient,
  LiveClient,
  OneClawApiError,
  resolveMode,
} from "../src/index.mjs";

test("resolveMode defaults to sim and rejects invalid modes", () => {
  assert.equal(resolveMode(undefined, {}), "sim");
  assert.equal(resolveMode(undefined, { LEAKGUARD_MODE: "live" }), "live");
  assert.equal(resolveMode("SIM", {}), "sim");
  assert.throws(() => resolveMode("invalid", {}), /Invalid LEAKGUARD_MODE/);
});

test("createVaultClient defaults to SimClient without credentials", () => {
  const client = createVaultClient({ env: {} });
  assert.ok(client instanceof SimClient);
  assert.equal(client.mode, "sim");
  assert.deepEqual(client.formatRequestSummary(), {
    count: 0,
    mode: "simulated",
    text: "1Claw requests: 0 (simulated)",
  });
});

test("SimClient enforces deny-by-default policy and omits values from listSecrets", async () => {
  const client = new SimClient();
  const listed = await client.listSecrets();
  const paths = listed.secrets.map((s) => s.path);

  assert.deepEqual(paths, [
    "api-keys/openai",
    "api-keys/stripe",
    "wallets/treasury-signing-key",
  ]);
  for (const item of listed.secrets) {
    assert.equal("value" in item, false);
  }

  await assert.rejects(
    () => client.getSecret(client.defaultVaultId, "admin/root-master-token"),
    (err) =>
      err instanceof OneClawApiError &&
      err.status === 403 &&
      err.code === "forbidden"
  );

  await assert.rejects(
    () => client.getSecret("00000000-0000-0000-0000-000000000000", "api-keys/openai"),
    (err) => err instanceof OneClawApiError && err.status === 404
  );

  // 1 auth + 1 list + 2 getSecret = 4 requests
  assert.equal(client.getRequestCount(), 4);
  assert.equal(client.formatRequestSummary().text, "1Claw requests: 4 (simulated)");
});

test("SimClient rejects invalid agent API key with 401", async () => {
  const client = new SimClient({ apiKey: "ocv_wrong_key_00000000" });
  await assert.rejects(
    () => client.authenticate(),
    (err) =>
      err instanceof OneClawApiError &&
      err.status === 401 &&
      err.code === "unauthorized"
  );
});

test("LiveClient fails fast when required env vars are missing", () => {
  assert.throws(
    () => createVaultClient({ mode: "live", env: {} }),
    /ONECLAW_AGENT_API_KEY.*ONECLAW_VAULT_ID/
  );
  assert.throws(
    () =>
      new LiveClient({
        env: { ONECLAW_AGENT_API_KEY: "ocv_test_only_123456" },
      }),
    /ONECLAW_VAULT_ID/
  );
});

test("LiveClient calls documented 1Claw endpoints and counts requests", async () => {
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, method: init.method, headers: init.headers, body: init.body });

    if (url.endsWith("/v1/auth/agent-token")) {
      return new Response(
        JSON.stringify({
          access_token: "jwt_test_token",
          expires_in: 3600,
          agent_id: "agent-1",
          vault_ids: ["vault-1"],
        }),
        { status: 200 }
      );
    }

    if (url.endsWith("/v1/vaults/vault-1/secrets")) {
      return new Response(
        JSON.stringify({
          secrets: [
            { path: "api-keys/demo", type: "api_key", version: 1, metadata: {} },
          ],
        }),
        { status: 200 }
      );
    }

    if (url.endsWith("/v1/vaults/vault-1/secrets/api-keys/demo")) {
      return new Response(
        JSON.stringify({
          path: "api-keys/demo",
          type: "api_key",
          value: "sk-proj-mocklive-0011223344556677",
          version: 1,
        }),
        { status: 200 }
      );
    }

    return new Response(
      JSON.stringify({ error: { code: "forbidden", message: "Denied" } }),
      { status: 403 }
    );
  };

  const client = createVaultClient({
    mode: "live",
    env: {
      ONECLAW_AGENT_API_KEY: "ocv_live_mock_key_000000",
      ONECLAW_VAULT_ID: "vault-1",
      ONECLAW_AGENT_ID: "agent-1",
    },
    fetchImpl: mockFetch,
  });

  const guard = await createLeakGuard(client);
  assert.equal(guard.getStats().secretCount, 1);
  assert.equal(client.getRequestCount(), 3);
  assert.equal(client.formatRequestSummary().text, "1Claw requests: 3 (live)");
  assert.equal(calls[0].method, "POST");
  assert.equal(calls[1].headers.Authorization, "Bearer jwt_test_token");

  await assert.rejects(
    () => client.getSecret("vault-1", "restricted/secret"),
    (err) => err instanceof OneClawApiError && err.status === 403
  );
  assert.equal(client.getRequestCount(), 4);
});
