/*
 * The contents of this file are subject to the terms of the Common Development and
 * Distribution License (the License). You may not use this file except in compliance with the
 * License.
 *
 * You can obtain a copy of the License at legal/CDDLv1.0.txt. See the License for the
 * specific language governing permission and limitations under the License.
 *
 * When distributing Covered Software, include this CDDL Header Notice in each file and include
 * the License file at legal/CDDLv1.0.txt. If applicable, add the following below the CDDL
 * Header, with the fields enclosed by brackets [] replaced by your own identifying
 * information: "Portions copyright [year] [name of copyright owner]".
 *
 * Copyright 2026 3A Systems, LLC.
 */

/*
 * Shared OAuth2/OIDC/UMA fixtures for the e2e specs. Every helper is idempotent and safe when several spec files
 * call it in parallel -- Playwright runs spec FILES in parallel, so "create if absent, widen if present" is
 * the only safe shape here.
 */

import { createHmac, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { MessageChannel, Worker } from "node:worker_threads";
import { ADMIN_USER, getAdminToken, getAuthToken, OPENAM_BASE, PASSWORD, USERNAME } from "./openam-commons.mjs";

export const REALM = "root";
export const SCOPE = "profile";
export const REDIRECT_URI = "http://app.invalid/cb";

/*
 * The post-logout redirect URIs registered on the OIDC client. endSession accepts a post_logout_redirect_uri
 * only when the client's registered set contains it exactly, so the variant with a query is registered on its own.
 */
export const POST_LOGOUT_REDIRECT_URI = "http://app.invalid/logout";
export const POST_LOGOUT_REDIRECT_URI_WITH_QUERY = "http://app.invalid/logout?ui=1";

/*
 * The clientSessionURI registered on the OIDC client: the origin the checkSession page accepts postMessage
 * calls from. For a client without one the page gets an empty origin and accepts no message.
 */
export const CLIENT_SESSION_URI = "http://rp.invalid";

/*
 * Client ids are PER SPEC FILE, not shared. Playwright runs spec files in parallel, and rewriting a client
 * invalidates the tokens already issued against it -- so two files sharing one client flake as soon as their
 * beforeAll hooks interleave. Each file owning its own clients removes the coupling entirely.
 *
 * The secrets are deliberately long. OpenAM signs id_tokens with HS256 (the default
 * idTokenSignedResponseAlg) using the client secret, and HMAC-SHA256 needs a >=256-bit key -- a short secret
 * makes the token endpoint fail with a bare `server_error` that says nothing about the cause.
 */
export const OIDC_CLIENT_SECRET = "oidc-secret-0123456789-0123456789-0123456789";
export const RS_CLIENT_SECRET = "rs-secret-0123456789-0123456789-0123456789";

/** Scopes the specs need the provider to issue. */
const REQUIRED_SCOPES = ["openid", "profile", "uma_protection", "uma_authorization"];

/** Keep the root test provider's save-consent control enabled. */
const SAVED_CONSENT_ATTRIBUTE = "description";

const CONFIG_VERSION = { "Accept-API-Version": "protocol=1.0,resource=1.0" };
const AGENT_VERSION = { "Accept-API-Version": "protocol=2.0,resource=1.0" };

function adminHeaders(adminToken, version) {
  return { iPlanetDirectoryPro: adminToken, "Content-Type": "application/json", ...version };
}

/**
 * Creates the realm service if it is absent, and returns the response holding its configuration.
 *
 * Only a 404 means "absent". Falling through on a 401 or a 500 would report the same failure one call later as
 * a failed create, pointing the reader at creation instead of the real cause.
 *
 * A concurrent spec file may create the service between our GET and our POST, and that is success, not failure.
 * The losing create gets a 409 from the exists() check. When both creates pass that check before either writes
 * (SmsSingletonProvider checks, then creates), the answer depends on the configuration store: the embedded one
 * ignores the duplicate add and both answer 201, an external one answers 500. So the outcome is judged on a
 * re-read, not on the create's status.
 */
async function ensureRealmService(
  adminToken, request, service, data, configUrl = `${OPENAM_BASE}/json/realms/${REALM}`,
) {
  const url = `${configUrl}/realm-config/services/${service}`;
  const headers = adminHeaders(adminToken, CONFIG_VERSION);
  const existing = await request.get(url, { headers });
  if (existing.ok()) {
    return existing;
  }
  if (existing.status() !== 404) {
    throw new Error(`${service} service not readable: ${existing.status()} ${await existing.text()}`);
  }
  const created = await request.post(`${url}?_action=create`, { headers, data });
  const reread = await request.get(url, { headers });
  if (!reread.ok()) {
    throw new Error(`Failed to create the ${service} service: ${created.status()} ${await created.text()}`
      + ` (re-read: ${reread.status()})`);
  }
  console.log(created.ok() ? `${service} service created` : `${service} service created by a concurrent spec file`);
  return reread;
}

/**
 * Ensures the realm has an OAuth2 provider, and returns the response holding its configuration.
 *
 * This lives here rather than in a single spec file because Playwright runs spec FILES in parallel: if the
 * only creator were one spec's `beforeAll`, every other spec racing it on a cold container would read a 404.
 *
 * The payload holds the three settings that oauth2-test.spec.mjs and device-flow-test.spec.mjs create the
 * provider with, so the provider ends up the same whichever spec file creates it first.
 */
export async function ensureOAuth2Provider(adminToken, request) {
  return ensureRealmService(adminToken, request, "oauth-oidc", {
    advancedOAuth2Config: { clientsCanSkipConsent: true, supportedScopes: [SCOPE], defaultScopes: [SCOPE] },
  });
}

/**
 * Brings the realm's OAuth2 provider up to what the specs need -- creating it first if absent -- and does
 * nothing at all once it is already there. Two invariants, checked independently:
 *
 *   1. every scope of `REQUIRED_SCOPES` is issuable (only ever ADDS scopes).
 *   2. `coreOAuth2Config.savedConsentAttribute` is non-empty. The realm-config endpoint answers
 *      `501 Patch not supported`, so a full-object PUT is the only way to change one field, and that PUT
 *      stores a read-back `""` as absent. That would silently turn the consent page's save-consent control
 *      off for every spec on the server.
 *
 * They are checked separately on purpose: coupling (2) to (1) would mean a container that has the scopes but
 * lost the attribute could never be healed.
 *
 * Safe when several spec files call it in parallel: identical writers computing the same target state from
 * the same base, and a loser re-reads rather than failing.
 */
export async function ensureProviderConfig(adminToken, request) {
  const url = `${OPENAM_BASE}/json/realms/${REALM}/realm-config/services/oauth-oidc`;
  const current = await ensureOAuth2Provider(adminToken, request);
  const config = await current.json();
  const supported = config.advancedOAuth2Config?.supportedScopes ?? [];
  const missingScopes = REQUIRED_SCOPES.filter((scope) => !supported.includes(scope));
  const savedConsent = config.coreOAuth2Config?.savedConsentAttribute || SAVED_CONSENT_ATTRIBUTE;
  const needsSavedConsent = !config.coreOAuth2Config?.savedConsentAttribute;
  if (missingScopes.length === 0 && !needsSavedConsent) {
    console.log(`OAuth2 provider already supports ${REQUIRED_SCOPES.join(", ")}`);
    return;
  }
  const updated = await request.put(url, {
    headers: adminHeaders(adminToken, CONFIG_VERSION),
    data: {
      ...config,
      coreOAuth2Config: { ...config.coreOAuth2Config, savedConsentAttribute: savedConsent },
      advancedOAuth2Config: {
        ...config.advancedOAuth2Config,
        supportedScopes: [...new Set([...supported, ...REQUIRED_SCOPES])],
      },
    },
  });
  if (!updated.ok()) {
    // A concurrent spec file writing the same target state is success, not failure -- so re-read and judge
    // on the state, not on our own write's status.
    await assertProviderConfig(adminToken, request, `${updated.status()} ${await updated.text()}`);
    return;
  }
  console.log(`OAuth2 provider updated (scopes: ${missingScopes.join(", ") || "none"},`
    + ` savedConsentAttribute: ${needsSavedConsent ? savedConsent : "already set"})`);
}

/** Re-reads the provider and fails with the original write error unless someone else got us there. */
async function assertProviderConfig(adminToken, request, writeError) {
  const url = `${OPENAM_BASE}/json/realms/${REALM}/realm-config/services/oauth-oidc`;
  const reread = await request.get(url, { headers: adminHeaders(adminToken, CONFIG_VERSION) });
  const config = reread.ok() ? await reread.json() : {};
  const supported = config.advancedOAuth2Config?.supportedScopes ?? [];
  if (REQUIRED_SCOPES.every((scope) => supported.includes(scope))
      && config.coreOAuth2Config?.savedConsentAttribute) {
    console.log("OAuth2 provider already brought up to date by a concurrent spec file");
    return;
  }
  throw new Error(`Failed to update the OAuth2 provider: ${writeError}`);
}

/**
 * Ensures the realm has a UMA provider. Without it every /uma protocol endpoint answers
 * `404 No UMA provider for realm /`, and the resource_set registration endpoint has nothing to point at.
 */
export async function ensureUmaProvider(adminToken, request, configUrl) {
  await ensureRealmService(adminToken, request, "uma", {}, configUrl);
}

/**
 * Writes an OAuth2 client. `data` is the full agent representation and the PUT is a full replace, so this
 * runs unconditionally rather than create-if-absent: a client left over from an earlier revision of these
 * fixtures (different secret, missing scope) would otherwise survive and fail the specs in confusing ways.
 * Repeating the same PUT concurrently from two spec files is harmless.
 */
export async function ensureClient(adminToken, request, clientId, data,
  collectionUrl = `${OPENAM_BASE}/json/realms/${REALM}/realm-config/agents/OAuth2Client`) {
  const url = `${collectionUrl}/${encodeURIComponent(clientId)}`;
  const written = await request.put(url, { headers: adminHeaders(adminToken, AGENT_VERSION), data });
  if (!written.ok()) {
    throw new Error(`Failed to write client ${clientId}: ${written.status()} ${await written.text()}`);
  }
  console.log(`OAuth2 client "${clientId}" written (${written.status()})`);
  return written;
}

export async function ensureOidcClient(adminToken, request, clientId) {
  await ensureClient(adminToken, request, clientId, {
    "userpassword": OIDC_CLIENT_SECRET,
    "com.forgerock.openam.oauth2provider.clientType": "Confidential",
    "com.forgerock.openam.oauth2provider.redirectionURIs": [`[0]=${REDIRECT_URI}`],
    "com.forgerock.openam.oauth2provider.postLogoutRedirectURI": [
      `[0]=${POST_LOGOUT_REDIRECT_URI}`, `[1]=${POST_LOGOUT_REDIRECT_URI_WITH_QUERY}`,
    ],
    "com.forgerock.openam.oauth2provider.clientSessionURI": CLIENT_SESSION_URI,
    "com.forgerock.openam.oauth2provider.scopes": ["[0]=openid", "[1]=profile"],
    "com.forgerock.openam.oauth2provider.defaultScopes": ["[0]=openid"],
    "com.forgerock.openam.oauth2provider.grantTypes": [
      "[0]=authorization_code", "[1]=implicit", "[2]=refresh_token",
      "[3]=urn:ietf:params:oauth:grant-type:device_code",
    ],
    "com.forgerock.openam.oauth2provider.responseTypes": [
      "[0]=code", "[1]=token", "[2]=id_token", "[3]=code token", "[4]=token id_token",
    ],
    "com.forgerock.openam.oauth2provider.tokenEndPointAuthMethod": "client_secret_basic",
    // HS256 signs the id_token with the client secret, so idtokeninfo can verify it without a client JWKS.
    // With RS256 idtokeninfo verifies with the CLIENT's registered public key; this client registers none,
    // so idtokeninfo rejects the id_token with 400 "invalid id_token".
    "com.forgerock.openam.oauth2provider.idTokenSignedResponseAlg": "HS256",
    "isConsentImplied": true,
    "sunIdentityServerDeviceStatus": "Active",
  });
}

/**
 * A confidential OIDC client without a clientSessionURI, as the admin API creates one by default. It shares
 * OIDC_CLIENT_SECRET, so a test can sign an HS256 id_token for it that passes checkSession's signature check.
 */
export async function ensureNoSessionUriOidcClient(adminToken, request, clientId) {
  await ensureClient(adminToken, request, clientId, {
    "userpassword": OIDC_CLIENT_SECRET,
    "com.forgerock.openam.oauth2provider.clientType": "Confidential",
    "com.forgerock.openam.oauth2provider.redirectionURIs": [`[0]=${REDIRECT_URI}`],
    "com.forgerock.openam.oauth2provider.scopes": ["[0]=openid", "[1]=profile"],
    "com.forgerock.openam.oauth2provider.defaultScopes": ["[0]=openid"],
    "com.forgerock.openam.oauth2provider.idTokenSignedResponseAlg": "HS256",
    "sunIdentityServerDeviceStatus": "Active",
  });
}

/**
 * Give each worker/run its own provider. No root-realm provider GET/PUT is performed,
 * so this setup cannot overwrite settings being changed by the other OAuth/UMA specs.
 */
export async function createDevicePkceRealm(adminToken, request, realm, clientId, owner) {
  const realmUrl = `${OPENAM_BASE}/json/realms/root/realms/${realm}`;
  const oauthUrl = `${OPENAM_BASE}/oauth2/realms/root/realms/${realm}`;
  const headers = adminHeaders(adminToken, CONFIG_VERSION);
  async function requireSuccess(response, operation) {
    if (!response.ok()) throw new Error(`${operation}: ${response.status()} ${await response.text()}`);
  }
  await requireSuccess(await request.post(`${OPENAM_BASE}/json/global-config/realms?_action=create`, {
    headers, data: { name: realm, parentPath: "/", active: true, aliases: [] },
  }), "create PKCE realm");
  await requireSuccess(await request.post(`${realmUrl}/realm-config/services/oauth-oidc?_action=create`, {
    headers,
    data: {
      advancedOAuth2Config: { clientsCanSkipConsent: true, supportedScopes: [SCOPE], defaultScopes: [SCOPE] },
      advancedOIDCConfig: { allowDynamicRegistration: true },
    },
  }), "create PKCE provider");
  // A new realm has no AgentService container. Dynamic registration creates it through
  // the product's supported registration path before the admin API writes our client.
  await requireSuccess(await request.post(`${oauthUrl}/connect/register`, {
    data: { redirect_uris: [REDIRECT_URI], client_name: "PKCE realm bootstrap" },
  }), "bootstrap PKCE AgentService");
  await requireSuccess(await request.put(`${realmUrl}/realm-config/agents/OAuth2Client/${clientId}`, {
    headers: adminHeaders(adminToken, AGENT_VERSION),
    data: {
      "com.forgerock.openam.oauth2provider.clientType": "Public",
      "com.forgerock.openam.oauth2provider.scopes": [`[0]=${SCOPE}`],
      "com.forgerock.openam.oauth2provider.defaultScopes": [`[0]=${SCOPE}`],
      "com.forgerock.openam.oauth2provider.grantTypes": ["[0]=urn:ietf:params:oauth:grant-type:device_code"],
      "com.forgerock.openam.oauth2provider.responseTypes": ["[0]=device_code"],
      "com.forgerock.openam.oauth2provider.tokenEndPointAuthMethod": "none",
      isConsentImplied: true,
      sunIdentityServerDeviceStatus: "Active",
    },
  }), "create PKCE client");
  // A fresh realm must provision its resource owner rather than rely on a root demo account.
  await requireSuccess(await request.post(`${realmUrl}/users?_action=create`, {
    headers: adminHeaders(adminToken, { "Accept-API-Version": "resource=3.0,protocol=2.1" }),
    data: {
      username: owner.username, userpassword: owner.password,
      sn: "PKCE", cn: "PKCE Test User", givenName: "PKCE",
    },
  }), "create PKCE resource owner");
  return { realmUrl, oauthUrl };
}

export async function deleteDevicePkceRealm(adminToken, request, realm, username) {
  // Realm deletion does not remove entries from its shared LDAP identity store.
  if (username) {
    const user = await request.delete(`${OPENAM_BASE}/json/realms/root/realms/${realm}/users/${encodeURIComponent(username)}`, {
      headers: adminHeaders(adminToken, { "Accept-API-Version": "resource=3.0,protocol=2.1" }),
    });
    if (!user.ok() && user.status() !== 404) {
      throw new Error(`delete PKCE resource owner: ${user.status()} ${await user.text()}`);
    }
  }
  const id = Buffer.from(`/${realm}`).toString("base64url");
  const response = await request.delete(`${OPENAM_BASE}/json/global-config/realms/${id}`, {
    headers: adminHeaders(adminToken, CONFIG_VERSION),
  });
  if (!response.ok() && response.status() !== 404) {
    throw new Error(`delete PKCE realm: ${response.status()} ${await response.text()}`);
  }
}

export async function ensureResourceServerClient(adminToken, request, clientId) {
  await ensureClient(adminToken, request, clientId, {
    "userpassword": RS_CLIENT_SECRET,
    "com.forgerock.openam.oauth2provider.clientType": "Confidential",
    "com.forgerock.openam.oauth2provider.redirectionURIs": [`[0]=${REDIRECT_URI}`],
    // uma_authorization is what an AAT carries -- /uma/authz_request refuses anything else with a 403.
    "com.forgerock.openam.oauth2provider.scopes": [
      "[0]=uma_protection", "[1]=openid", "[2]=uma_authorization",
    ],
    "com.forgerock.openam.oauth2provider.defaultScopes": ["[0]=uma_protection"],
    "com.forgerock.openam.oauth2provider.grantTypes": [
      "[0]=password", "[1]=authorization_code", "[2]=client_credentials",
    ],
    "com.forgerock.openam.oauth2provider.responseTypes": ["[0]=code", "[1]=token"],
    "com.forgerock.openam.oauth2provider.tokenEndPointAuthMethod": "client_secret_basic",
    "isConsentImplied": true,
    "sunIdentityServerDeviceStatus": "Active",
  });
}

export function basicAuth(clientId, secret) {
  return `Basic ${Buffer.from(`${clientId}:${secret}`).toString("base64")}`;
}

/**
 * A name no earlier run can have taken. Resource-set names are unique per resource owner -- registering a
 * duplicate answers `400 A shared item with the name '...' already exists` -- so a fixed name works exactly
 * once against a given container and then fails forever.
 */
export function uniqueName(prefix) {
  return `${prefix} ${Math.random().toString(36).slice(2, 10)}`;
}

/**
 * Registers a resource set. Returns `{response, name}` -- the name matters because a retry uses a different
 * one, so callers that assert on the stored name must use what was actually sent.
 *
 * Retries a `server_error` a couple of times. On a container where the UMA provider service has only just
 * been created, the first registration can fail while the realm's UMA policy model initialises lazily; a
 * second attempt succeeds. Note the retry keys on the BODY, not the status: Restlet maps `ServerException`
 * to HTTP 400 with `{"error":"server_error","error_description":"Internal Server Error (500) - ..."}`, so a
 * status-only check never fires. Every other 4xx is a real answer and is returned untouched.
 */
export async function registerResourceSet(request, pat, name, extra = {}) {
  let response;
  let used = name;
  for (let attempt = 0; attempt < 3; attempt++) {
    // A distinct name per attempt: a failed registration can still have taken the name, and names are
    // unique per resource owner, so reusing it turns the retry into "already exists".
    used = attempt === 0 ? name : `${name} r${attempt}`;
    response = await request.post(`${OPENAM_BASE}/oauth2/resource_set`, {
      headers: { Authorization: `Bearer ${pat}`, "Content-Type": "application/json" },
      data: { name: used, scopes: ["read", "write"], ...extra },
    });
    if (response.status() === 201 || !(await isServerError(response))) {
      break;
    }
    if (attempt < 2) {
      console.log(`[fixtures] resource_set registration attempt ${attempt + 1} -> server_error, retrying`);
      await new Promise((resolve) => setTimeout(resolve, 750));
    }
  }
  return { response, name: used };
}

async function isServerError(response) {
  if (response.status() >= 500) {
    return true;
  }
  try {
    return (await response.json()).error === "server_error";
  } catch (notJson) {
    return false;
  }
}

/**
 * Blocks until resource-set registration actually works, then cleans up after itself.
 *
 * Creating the UMA provider service kicks off asynchronous provisioning of the realm's UMA policy model
 * (watch the `/internal/policySet` notifications in the Entitlement debug log). Until that settles, every
 * registration answers `server_error` -- for well over a second, so a per-request retry is not enough. Doing
 * the waiting once in setup keeps it out of the tests, and on a warm container the first attempt succeeds and
 * this returns immediately. A run-specific name prefix also identifies failed attempts during teardown.
 */
export async function warmUpResourceSetStore(
  request, pat, cleanup = (id) => deleteResourceSet(request, pat, id), namePrefix = "warmup",
  collectionUrl = `${OPENAM_BASE}/oauth2/resource_set`,
) {
  const deadline = Date.now() + 30_000;
  for (let attempt = 1; ; attempt++) {
    const response = await request.post(collectionUrl, {
      headers: { Authorization: `Bearer ${pat}`, "Content-Type": "application/json" },
      data: { name: uniqueName(namePrefix), scopes: ["read"] },
    });
    if (response.status() === 201) {
      if (attempt > 1) {
        console.log(`[fixtures] resource-set store ready after ${attempt} attempts`);
      }
      await cleanup((await response.json())._id);
      return;
    }
    if (!(await isServerError(response))) {
      // Not a warm-up problem: registration reached a real decision (bad token, missing UMA provider...).
      // Let the tests report it against their own assertions rather than masking it here.
      console.log(`[fixtures] resource-set warm-up got HTTP ${response.status()} on attempt ${attempt}`);
      return;
    }
    if (Date.now() > deadline) {
      // Failing here rather than returning: the whole point of this helper is to absorb the wait in setup,
      // so exhausting the deadline is a setup failure, not something to rediscover one assertion at a time.
      throw new Error(`Resource-set store never became ready after ${attempt} attempts (HTTP ${response.status()})`);
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
}

/** Best-effort cleanup so a container survives many runs; failures here must not fail a test. */
export async function deleteResourceSet(request, pat, id) {
  try {
    await request.delete(`${OPENAM_BASE}/oauth2/resource_set/${id}`, {
      headers: { Authorization: `Bearer ${pat}`, "If-Match": "*" },
    });
  } catch (ignored) {
    // The suite already reported whatever went wrong; leaking one resource set is not worth a red run.
  }
}

/**
 * A value the templates interpolate into the `pageData` object literal, scraped out of the rendered page.
 *
 * Anchored on a preceding delimiter: unanchored, `isplayName` would also match inside `displayName`, and the touch
 * tests could no longer tell the two keys apart.
 */
export function pageDataValue(html, key) {
  const match = new RegExp(`(?:^|[{,\\s])${key}:\\s*"([^"]*)"`).exec(html);
  return match && match[1];
}

/** ESAPI HTML-encodes the name before FreeMarker interpolates it; decode once as inert text, never markup. */
export async function userNameValue(page, html) {
  return page.evaluate((encoded) => {
    if (encoded === null) return null;
    const text = document.createElement("textarea");
    text.innerHTML = encoded;
    return text.value;
  }, pageDataValue(html, "userName"));
}

/** Reads the resource owner's display name from the default provider attribute, cn. */
export async function readUserCommonName(adminToken, request, username) {
  const response = await request.get(`${OPENAM_BASE}/json/realms/${REALM}/users/${username}`, {
    headers: { iPlanetDirectoryPro: adminToken, "Accept-API-Version": "resource=3.0, protocol=2.1" },
  });
  if (!response.ok()) {
    throw new Error(`Failed to read ${username}: ${response.status()} ${response.statusText()} ${await response.text()}`);
  }
  const commonName = (await response.json()).cn?.[0];
  if (!commonName) {
    throw new Error(`${username} has no cn`);
  }
  return commonName;
}

/**
 * An S256 PKCE pair with a fixed default verifier. `authorizationCodeTokens` always sends the challenge, so it works whether or
 * not the provider enforces PKCE. The provider's `codeVerifierEnforced` defaults to true and no fixture
 * changes it, so an authorization request without a challenge is rejected.
 */
export async function pkce(verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~") {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return { verifier, challenge: Buffer.from(digest).toString("base64url") };
}

/**
 * Playwright includes outgoing headers in API call errors, even with tracing disabled. Create credentialed
 * request contexts in a worker without the test runner's reporter instrumentation.
 */
export const unreportedRequest = {
  newContext(options) {
    const source = `
      import { parentPort, workerData } from "node:worker_threads";
      const { request } = await import(workerData.playwright);
      const context = await request.newContext(workerData.options);

      parentPort.on("message", async ({ url, options, reply }) => {
        try {
          const response = await context.fetch(url, options);
          let result;
          try {
            result = {
              status: response.status(),
              statusText: response.statusText(),
              headers: response.headers(),
              headersArray: response.headersArray(),
              text: await response.text(),
            };
          } finally {
            await response.dispose();
          }
          reply.postMessage(result);
        } catch {
          reply.postMessage(null);
        } finally {
          reply.close();
        }
      });
    `;
    const worker = new Worker(new URL("data:text/javascript," + encodeURIComponent(source)), {
      workerData: { playwright: import.meta.resolve("playwright"), options },
      stdout: true,
      stderr: true,
    });
    worker.stdout.resume();
    worker.stderr.resume();
    const stopped = new Promise((resolve) => {
      worker.on("error", () => resolve(null));
      worker.once("exit", () => resolve(null));
    });

    async function fetch(url, requestOptions) {
      const { port1, port2 } = new MessageChannel();
      try {
        const result = await Promise.race([
          new Promise((resolve) => {
            port1.once("message", resolve);
            worker.postMessage({ url, options: requestOptions, reply: port2 }, [port2]);
          }),
          stopped,
        ]);
        if (result === null) {
          throw new Error("OpenAM request failed");
        }
        return {
          ok: () => result.status >= 200 && result.status < 300,
          status: () => result.status,
          statusText: () => result.statusText,
          headers: () => result.headers,
          headersArray: () => result.headersArray,
          text: async () => result.text,
          json: async () => {
            try {
              return JSON.parse(result.text);
            } catch {
              throw new Error(`OpenAM returned invalid JSON (status ${result.status})`);
            }
          },
        };
      } finally {
        port1.close();
      }
    }

    return {
      get: (url, options) => fetch(url, { ...options, method: "GET" }),
      delete: (url, options) => fetch(url, { ...options, method: "DELETE" }),
      head: (url, options) => fetch(url, { ...options, method: "HEAD" }),
      post: (url, options) => fetch(url, { ...options, method: "POST" }),
      put: (url, options) => fetch(url, { ...options, method: "PUT" }),
      dispose: () => worker.terminate(),
    };
  },
};

const INTROSPECTION_OAUTH2 = OPENAM_BASE + "/oauth2";
const OAUTH2_CLIENTS = OPENAM_BASE + "/json/realms/" + REALM + "/realm-config/agents/OAuth2Client";
const CTS_OAUTH2_TOKENS = OPENAM_BASE + "/frrest/oauth2/token";
const CLIENT_ATTR = "com.forgerock.openam.oauth2provider.";
const CLIENT_NAME = CLIENT_ATTR + "clientName";
const ID_TOKEN_ALGORITHM = CLIENT_ATTR + "idTokenSignedResponseAlg";

function nonemptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function isJsonObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isCompleteCollection(page) {
  const rows = page?.result;
  return Array.isArray(rows) && !page.pagedResultsCookie && !(page.remainingPagedResults > 0)
    && !(page.totalPagedResults > rows.length)
    && (page.resultCount === undefined || page.resultCount === rows.length);
}

export function isInactiveIntrospection(body) {
  return isJsonObject(body) && body.active === false && Object.keys(body).length === 1;
}

function clientNames(record) {
  return [record?.[CLIENT_NAME]].flat().filter(nonemptyString).map((name) => name.replace(/^\[\d+\]=/, ""));
}

export function hasStoredRegistrationAccessToken(record) {
  return [record?.[CLIENT_ATTR + "accessToken"]].flat().some((value) =>
    value !== undefined && value !== null && value !== "");
}

function isTransientFailure(response) {
  const status = response?.status();
  return !response || status === 408 || status === 429 || status >= 500;
}

function requireStatus(response, expected, operation) {
  if (response.status() !== expected) {
    throw new Error(`${operation}: expected HTTP ${expected}, received ${response.status()}`);
  }
}

function requireJsonMediaType(response, operation) {
  const mediaType = response.headers()["content-type"]?.split(";")[0].trim().toLowerCase();
  if (mediaType !== "application/json") {
    throw new Error(`${operation}: expected application/json (HTTP ${response.status()})`);
  }
}

// The shared setup helpers can include response bodies in errors.
async function runClientSetup(request, operation, run) {
  const statuses = [];
  const safeRequest = Object.fromEntries(["get", "post", "put"].map((method) => [
    method, async (url, options) => {
      const response = await request[method](url, options);
      statuses.push(response.status());
      return {
        ...response,
        text: async () => "",
        json: async () => {
          if (!response.ok()) throw new Error("Setup request failed");
          return response.json();
        },
      };
    },
  ]));
  try {
    return await run(safeRequest);
  } catch {
    const status = statuses.length ? " (HTTP " + statuses.join(", ") + ")" : "";
    throw new Error(operation + " failed" + status);
  }
}

async function fixtureJson(response, operation) {
  try { return await response.json(); }
  catch { throw new Error(operation + " returned invalid JSON"); }
}

function captureAuthorizationCodesInUrl(value, trackCode) {
  function captureParameters(parameters) {
    for (const code of new URLSearchParams(parameters).getAll("code")) trackCode(code);
  }

  let target;
  try {
    target = new URL(value, OPENAM_BASE);
  } catch {
    // Preserve observable codes even when the URL itself is malformed.
    const hash = value.indexOf("#");
    const pathAndQuery = hash === -1 ? value : value.slice(0, hash);
    const query = pathAndQuery.indexOf("?");
    if (query !== -1) captureParameters(pathAndQuery.slice(query));
    if (hash !== -1) captureParameters(value.slice(hash + 1));
    return false;
  }
  captureParameters(target.search);
  captureParameters(target.hash.slice(1));
  return true;
}

async function captureAuthorizationResponseCodes(response, trackCode) {
  let validUrls = true;
  for (const { name, value } of response.headersArray()) {
    if (name.toLowerCase() === "location" && !captureAuthorizationCodesInUrl(value, trackCode)) validUrls = false;
  }
  const text = await response.text();
  try {
    const body = JSON.parse(text);
    for (const code of [body?.code].flat()) trackCode(code);
  } catch {
    // The response may carry a redirect or an HTML consent form instead of JSON.
  }
  return { text, validUrls };
}

function ownsAuthorizationCode(record, code, { clientId, ownerName, realmPath }) {
  return isJsonObject(record)
    && (record._id === undefined || record._id === code)
    && [
      ["id", code], ["clientID", clientId], ["userName", ownerName],
      ["realm", realmPath], ["tokenName", "access_code"],
    ].every(([key, value]) =>
      Array.isArray(record[key]) && record[key].length === 1 && record[key][0] === value);
}

async function readFixtureRecord(request, url, options) {
  let response = await request.get(url, options).catch(() => undefined);
  if (isTransientFailure(response)) {
    response = await request.get(url, options).catch(() => { throw new Error("Ownership read failed"); });
  }
  return response;
}

async function eraseAuthorizationCode(admin, headers, code, owner) {
  const url = CTS_OAUTH2_TOKENS + "/" + encodeURIComponent(code);
  const options = { headers };
  let current = await readFixtureRecord(admin, url, options);
  requireStatus(current, 200, "Read returned authorization code before cleanup");
  if (!ownsAuthorizationCode(await fixtureJson(current, "Read returned authorization code"), code, owner)) {
    throw new Error("Returned authorization code ownership mismatch");
  }

  for (let index = 0; index < 2; index++) {
    const deletion = await admin.delete(url, options).catch(() => undefined);
    current = await readFixtureRecord(admin, url, options);
    if (current.status() === 404) {
      if (deletion && !deletion.ok() && !isTransientFailure(deletion)) {
        throw new Error("Authorization-code deletion was rejected");
      }
      return true;
    }
    requireStatus(current, 200, "Read authorization code after cleanup");
    if (!ownsAuthorizationCode(await fixtureJson(current, "Read authorization code after cleanup"), code, owner)) {
      throw new Error("Authorization code changed ownership");
    }
    if (index === 1 || !isTransientFailure(deletion)) {
      throw new Error("Authorization-code deletion could not be verified");
    }
    // A matching record is fresh evidence for the one permitted retry.
  }
}

/** Own a child realm and any clients, users, or sessions explicitly requested by its test. */
export async function withRealmProvider({ ignoreHTTPSErrors, providerConfig = {}, configureProvider = true }, run) {
  const name = "s7j1-" + randomUUID();
  const ownershipAlias = "s7j1-owner-" + randomUUID() + ".invalid";
  const realmId = Buffer.from("/" + name).toString("base64url");
  const realmsUrl = OPENAM_BASE + "/json/global-config/realms";
  const configUrl = OPENAM_BASE + "/json/realms/root/realms/" + name;
  const oauthUrl = OPENAM_BASE + "/oauth2/realms/root/realms/" + name;
  const providerUrl = configUrl + "/realm-config/services/oauth-oidc";
  const registrationClientsUrl = configUrl + "/realm-config/agents/OAuth2Client";
  const options = { ignoreHTTPSErrors, maxRedirects: 0 };
  const admin = unreportedRequest.newContext(options);
  const adminSession = { username: ADMIN_USER, realm: "/" };
  const sessions = [], users = [], failures = [], pendingClients = new Set();
  const userCleanupBlockers = new Map();
  const bootstrapName = "s7j1-bootstrap-" + randomUUID();
  let bootstrapAttempted = false, bootstrapId, bootstrapConfirmed = false, clientAttempted = false;
  let configHeaders, userHeaders, primaryError, registrationAttempt, bootstrapped = false;
  const realmRecord = {
    label: "realm", url: realmsUrl + "/" + realmId, collection: realmsUrl,
    params: { _queryFilter: "true" }, attempted: false, confirmed: false,
    matches: (r) => r?._id === realmId || r?.name === name ||
      (Array.isArray(r?.aliases) && r.aliases.includes(ownershipAlias)),
    owns: (r) => r?._id === realmId && r?.name === name && r?.parentPath === "/" &&
      Array.isArray(r.aliases) && r.aliases.includes(ownershipAlias),
  };
  async function read(action) {
    let response = await action().catch(() => undefined);
    if (isTransientFailure(response)) response = await action();
    if (!response) throw new Error("Cleanup read failed");
    return response;
  }
  async function listRecords(record, operation) {
    const response = await read(() => admin.get(record.collection, { headers: record.headers, params: record.params }));
    requireStatus(response, 200, operation);
    requireJsonMediaType(response, operation);
    const page = await fixtureJson(response, operation);
    if (!Array.isArray(page?.result)) throw new Error("Invalid " + record.label + " collection");
    const rows = page.result;
    const complete = isCompleteCollection(page)
      && rows.every((row) => isJsonObject(row) && nonemptyString(row._id));
    if (!complete) failures.push("Invalid " + record.label + " collection");
    return { rows, complete };
  }
  async function state(record) {
    let direct, matches = null, collectionComplete = false;
    try {
      const response = await read(() => admin.get(record.url, { headers: record.headers }));
      if (response.status() === 404) {
        direct = null;
      } else {
        requireStatus(response, 200, "Read " + record.label);
        requireJsonMediaType(response, "Read " + record.label);
        direct = await fixtureJson(response, "Read fixture response");
        if (!isJsonObject(direct)) throw new Error("Invalid " + record.label + " record");
      }
    } catch (error) {
      failures.push(error.message);
      direct = undefined;
    }
    if (direct && !record.owns(direct)) throw new Error("Foreign " + record.label + " was preserved");
    try {
      const page = record.list ? await record.list() : await listRecords(record, "List " + record.label);
      matches = page.rows.filter((r) => isJsonObject(r) && record.matches(r));
      collectionComplete = page.complete;
    } catch (error) {
      failures.push(error.message);
    }
    if (matches && !matches.every(record.owns)) throw new Error("Foreign " + record.label + " was preserved");
    if ((direct === null && matches?.length) || (direct && collectionComplete && matches.length === 0)) {
      failures.push("Inconsistent direct and collection reads for " + record.label);
    }
    const present = Boolean(direct || matches?.length);
    return {
      present, canDelete: present || record.confirmed,
      absent: direct === null && collectionComplete && matches.length === 0,
    };
  }
  async function remove(record) {
    if (!record.attempted) return true;
    try {
      const before = await state(record);
      if (before.absent) {
        if (record.confirmed) throw new Error("Previously confirmed " + record.label + " disappeared before cleanup");
        return true;
      }
      if (!before.canDelete) throw new Error("Ownership of " + record.label + " could not be verified");
      for (let attempt = 0; attempt < 2; attempt++) {
        const response = await admin.delete(record.url, { headers: record.headers }).catch(() => undefined);
        const after = await state(record);
        if (after.absent) {
          if (response && !response.ok() && !isTransientFailure(response)) {
            failures.push("Delete " + record.label + " returned HTTP " + response.status());
          }
          return true;
        }
        if (attempt === 0 && isTransientFailure(response) && after.present) continue;
        throw new Error(record.label + " remains or its deletion could not be verified");
      }
    } catch (error) {
      failures.push(error.message);
      return false;
    }
  }

  const sessionsUrl = OPENAM_BASE + "/json/sessions/";
  function sessionHeaders(token) {
    // Override the administrator cookie jar because OpenAM prefers the SSO cookie to the named header.
    return {
      Cookie: `iPlanetDirectoryPro=${token}`, iPlanetDirectoryPro: token,
      "Content-Type": "application/json", "Accept-API-Version": "resource=1.2,protocol=1.0",
    };
  }
  async function sessionInfo(record) {
    const response = await read(() => admin.post(sessionsUrl + "?_action=validate", {
      headers: sessionHeaders(record.token), data: {},
    }));
    requireStatus(response, 200, "Validate fixture session");
    requireJsonMediaType(response, "Validate fixture session");
    const body = await fixtureJson(response, "Read fixture response");
    if (!isJsonObject(body) || typeof body.valid !== "boolean") throw new Error("Invalid session validation result");
    return body;
  }
  function ownsSession(record, info) {
    return info.uid === record.username && (record.realm === undefined || info.realm === record.realm);
  }
  async function closeSession(record) {
    try {
      const before = await sessionInfo(record);
      if (before.valid === false) return true;
      if (!ownsSession(record, before)) throw new Error("Foreign session was preserved");
      for (let attempt = 0; attempt < 2; attempt++) {
        const response = await admin.post(sessionsUrl + "?_action=logout", {
          headers: sessionHeaders(record.token), data: {},
        }).catch(() => undefined);
        const after = await sessionInfo(record);
        if (after.valid === false) {
          if (response && !response.ok() && !isTransientFailure(response)) failures.push("Logout returned HTTP " + response.status());
          return true;
        }
        if (!ownsSession(record, after)) throw new Error("Foreign session was preserved");
        if (attempt === 0 && isTransientFailure(response)) continue;
        throw new Error("Fixture session remains active after logout");
      }
    } catch (error) {
      failures.push(error.message);
      return false;
    }
  }

  async function removeBootstrapClients() {
    if (!bootstrapAttempted && !clientAttempted) return true;
    const collection = configUrl + "/realm-config/agents/OAuth2Client";
    const initialFailureCount = failures.length;
    const marked = (row) => bootstrapAttempted && clientNames(row).includes(bootstrapName);
    let id = bootstrapId;
    let foreignClient = false, conflictingIdentity = false;
    const record = {
      label: "bootstrap client", collection, headers: adminHeaders(adminSession.token, AGENT_VERSION),
      params: { _queryFilter: "true" }, attempted: true, confirmed: bootstrapConfirmed, list: inventory,
      matches: (row) => (id !== undefined && row?._id === id) || marked(row),
      owns: (row) => id !== undefined && row?._id === id && marked(row),
    };
    async function inventory(recoverMissingId = false) {
      try {
        const page = await listRecords(record, "Inventory realm clients");
        if (recoverMissingId && !id && page.complete) {
          const candidates = page.rows.filter(marked);
          if (candidates.length === 1) id = candidates[0]._id;
        }
        for (const row of page.rows) {
          if (record.owns(row)) {
            record.confirmed = true;
          } else {
            foreignClient = true;
            if (record.matches(row)) conflictingIdentity = true;
          }
        }
        return page;
      } catch (error) {
        failures.push(error.message);
        return { rows: [], complete: false };
      }
    }
    const initial = await inventory(true);
    if (bootstrapConfirmed && initial.complete && !initial.rows.some(record.owns)) {
      failures.push("Inventory omitted the confirmed bootstrap client");
    }
    if (id && !conflictingIdentity) {
      record.url = collection + "/" + encodeURIComponent(id);
      await remove(record);
    }
    const final = await inventory();
    if (foreignClient) failures.push("Foreign or unresolved realm client was preserved");
    return final.complete && final.rows.length === 0 && failures.length === initialFailureCount;
  }
  function registrationClientUrl(id) {
    if (id === "." || id === "..") throw new Error("Registration client ID is not an item path segment");
    return registrationClientsUrl + "/" + encodeURIComponent(id);
  }

  async function readRegistrationClient(id, get = admin.get) {
    const operation = "Read realm registration client";
    const response = await get(registrationClientUrl(id), {
      headers: adminHeaders(adminSession.token, AGENT_VERSION),
    });
    if (response.status() === 404) return null;
    requireStatus(response, 200, operation);
    requireJsonMediaType(response, operation);
    const record = await fixtureJson(response, operation);
    if (!isJsonObject(record)) throw new Error("Invalid realm registration client record");
    rememberRegistrationClient(record, id);
    return record;
  }

  function rememberRegistrationClient(record, id = record._id) {
    const { candidateIds, ownedIds, marker, foreignIds, storedTokenIds } = registrationAttempt;
    const names = clientNames(record);
    const ownsName = names.length === 1 && names[0] === marker;
    if (record._id !== id || !ownsName) {
      foreignIds.add(id);
      if (!ownsName && nonemptyString(record._id)) foreignIds.add(record._id);
      return;
    }
    candidateIds.add(id);
    ownedIds.add(id);
    if (hasStoredRegistrationAccessToken(record)) storedTokenIds.add(id);
  }

  async function listRegistrationClients({ allowUninitialized = false } = {}, get = admin.get) {
    const operation = "List realm registration clients";
    const response = await get(registrationClientsUrl, {
      headers: adminHeaders(adminSession.token, AGENT_VERSION), params: { _queryFilter: "true" },
    });
    if (allowUninitialized && response.status() === 404) {
      requireJsonMediaType(response, operation);
      const error = await fixtureJson(response, operation);
      if (error?.code === 404 && error.reason === "Not Found" && error.message === "Parent service does not exist.") {
        return [];
      }
    }
    requireStatus(response, 200, operation);
    requireJsonMediaType(response, operation);
    const page = await fixtureJson(response, operation);
    const rows = Array.isArray(page?.result) ? page.result : [];
    const validRows = rows.filter((row) => isJsonObject(row) && nonemptyString(row._id));
    // Cleanup must account for IDs the test already saw even if later inventories omit them.
    for (const row of validRows) rememberRegistrationClient(row);
    if (!isCompleteCollection(page) || validRows.length !== rows.length) {
      throw new Error("Realm registration client collection is invalid or incomplete");
    }
    return rows;
  }

  async function removeRegistrationClients() {
    if (!registrationAttempt) return true;
    const { candidateIds, ownedIds, foreignIds, storedTokenIds, responseTokens, denied } = registrationAttempt;
    const issues = new Set();
    const cleanupGet = (url, options) => read(() => admin.get(url, options));
    async function inventory() {
      try {
        const rows = await listRegistrationClients({ allowUninitialized: true }, cleanupGet);
        return new Set(rows.map((row) => row._id));
      } catch (error) {
        issues.add(error.message);
      }
    }
    async function item(id) {
      try {
        return await readRegistrationClient(id, cleanupGet);
      } catch (error) {
        issues.add(error.message);
      }
    }

    const deletions = new Map();
    const absentItems = new Set();
    let listedIds = await inventory();
    // Subsequent inventories can reveal clients missed by the first pass or a transient DELETE failure.
    for (let pass = 0; pass < 3; pass++) {
      for (const id of candidateIds) {
        const listed = listedIds?.has(id);
        if (foreignIds.has(id) || (absentItems.has(id) && !listed)) continue;
        absentItems.delete(id);
        const before = await item(id);
        if (foreignIds.has(id)) continue;

        const previous = deletions.get(id);
        if (before === null && !listed) {
          if (previous?.canVerifyAbsence || !ownedIds.has(id)) {
            absentItems.add(id);
          } else if (listedIds) {
            issues.add("Previously verified registration client is missing without confirmed deletion");
          }
          continue;
        }
        if (before === null) issues.add("Registration client GET returned HTTP 404 for a listed client");
        if (before && listed === false) issues.add("Registration client collection omitted a directly readable client");
        if (!before && !listed) continue;
        if (previous) {
          // An owned client seen after DELETE supersedes any earlier absence evidence.
          previous.canVerifyAbsence = false;
          if (previous.count >= 2 || !previous.retryable) continue;
        }
        if (responseTokens.size || storedTokenIds.has(id)) continue;

        let deleted;
        try {
          deleted = await admin.delete(registrationClientUrl(id), { headers: adminHeaders(adminSession.token, AGENT_VERSION) });
        } catch {
          // Verify the result even when the DELETE response was lost.
        }
        const retryable = isTransientFailure(deleted);
        const acknowledged = deleted?.ok() === true;
        const rejected = !retryable && !acknowledged;
        if (rejected) {
          issues.add("Delete realm registration client returned HTTP " + deleted.status());
        }
        const after = await item(id);
        const absentAfterDelete = !rejected && after === null;
        deletions.set(id, {
          count: (previous?.count ?? 0) + 1, retryable,
          canVerifyAbsence: absentAfterDelete || (acknowledged && after === undefined),
        });
        if (absentAfterDelete) absentItems.add(id);
        if (after && !retryable) issues.add("Registration client is still readable after DELETE");
      }
      listedIds = await inventory();
      if (listedIds?.size === 0 && absentItems.size === candidateIds.size) break;
    }

    const ambiguousIssuance = !denied && ownedIds.size === 0;
    const unresolvedTokens = responseTokens.size > 0 || storedTokenIds.size > 0 || ambiguousIssuance;
    if (responseTokens.size || storedTokenIds.size) {
      issues.add("Unexpected registration access token; verify and remove it before deleting the client or realm");
    } else if (ambiguousIssuance) {
      issues.add("Registration access token issuance could not be ruled out; inspect the token store before deleting the realm");
    }
    if (foreignIds.size) issues.add("Foreign realm registration client was preserved");
    if (listedIds?.size) issues.add("Realm registration client collection is not empty after cleanup");
    failures.push(...issues);
    return listedIds?.size === 0 && absentItems.size === candidateIds.size && !foreignIds.size && !unresolvedTokens;
  }

  const realm = {
    name, configUrl, oauthUrl, providerUrl,
    getAdminToken() { return adminSession.token; },
    async readProviderConfig() {
      const operation = "Read realm provider settings";
      const response = await admin.get(providerUrl, { headers: configHeaders });
      requireStatus(response, 200, operation);
      requireJsonMediaType(response, operation);
      return fixtureJson(response, operation);
    },
    trackRegistration(id, marker) {
      if (registrationAttempt) throw new Error("The realm already has a tracked registration attempt");
      const candidateIds = new Set([id]);
      const responseTokens = new Set();
      registrationAttempt = { id, marker, candidateIds, responseTokens, ownedIds: new Set(),
        foreignIds: new Set(), storedTokenIds: new Set(), denied: false };
      return {
        captureResponse(body) {
          if (!isJsonObject(body)) return;
          if (nonemptyString(body.client_id)) candidateIds.add(body.client_id);
          if (Object.hasOwn(body, "registration_access_token")) responseTokens.add(body.registration_access_token);
        },
        confirmDenial() { registrationAttempt.denied = true; },
        readClient: readRegistrationClient,
        listClients: listRegistrationClients,
      };
    },
    trackClient(id) { clientAttempted = true; pendingClients.add(id); },
    releaseClient(id) { pendingClients.delete(id); },
    retainUser(username) {
      userCleanupBlockers.set(username, "Retained resource owner " + username + " for dependent cleanup");
    },
    retainAuthorizationCodeOwner(username) {
      userCleanupBlockers.set(username, "Retained resource owner because authorization-code cleanup was not verified");
    },
    endpoint(spelling, path, params = new URLSearchParams()) {
      const prefixes = {
        nested: oauthUrl,
        legacy: OPENAM_BASE + "/oauth2/" + name,
        flat: OPENAM_BASE + "/oauth2/realms/" + name,
        query: OPENAM_BASE + "/oauth2",
      };
      if (!Object.hasOwn(prefixes, spelling)) throw new Error("Unknown realm spelling");
      const url = new URL(prefixes[spelling] + path);
      for (const [key, value] of new URLSearchParams(params)) url.searchParams.append(key, value);
      if (spelling === "query") url.searchParams.append("realm", name);
      return url.href;
    },
    async bootstrapAgentService() {
      if (bootstrapped) return;
      const current = await admin.get(providerUrl, { headers: configHeaders });
      requireStatus(current, 200, "Read realm provider");
      const config = await fixtureJson(current, "Read realm provider");
      config.advancedOIDCConfig = {
        ...config.advancedOIDCConfig, allowDynamicRegistration: true,
        generateRegistrationAccessTokens: false,
      };
      const enabled = await admin.put(providerUrl, { headers: configHeaders, data: config });
      if (!enabled.ok()) throw new Error("Enable bootstrap registration failed");
      const verified = await admin.get(providerUrl, { headers: configHeaders });
      requireStatus(verified, 200, "Verify bootstrap provider settings");
      const settings = await fixtureJson(verified, "Verify bootstrap provider settings");
      if (settings?.advancedOIDCConfig?.allowDynamicRegistration !== true ||
          settings?.advancedOIDCConfig?.generateRegistrationAccessTokens !== false) {
        throw new Error("Bootstrap provider settings were not persisted");
      }
      bootstrapAttempted = true;
      const response = await admin.post(oauthUrl + "/connect/register", {
        data: { redirect_uris: [REDIRECT_URI], client_name: bootstrapName },
      });
      const body = await response.json().catch(() => undefined);
      bootstrapId = nonemptyString(body?.client_id) ? body.client_id : undefined;
      bootstrapConfirmed = response.status() === 201 && bootstrapId !== undefined && body.client_name === bootstrapName;
      requireStatus(response, 201, "Bootstrap AgentService");
      if (!bootstrapId) throw new Error("Bootstrap client ID is missing");
      if (body.registration_access_token !== undefined) throw new Error("Bootstrap unexpectedly issued a registration access token");
      bootstrapped = true;
    },
    async createUser({ commonName } = {}) {
      const username = name + "-user-" + randomUUID().slice(0, 8);
      const password = "S7j1!" + randomUUID();
      // The default embedded identity repository preserves mail on user records.
      const marker = "s7j1-owner-" + randomUUID() + "@fixture.invalid";
      const collection = OPENAM_BASE + "/json/realms/root/users";
      const record = {
        label: "resource owner", username, url: collection + "/" + encodeURIComponent(username), collection,
        headers: userHeaders, params: {
          _queryFilter: 'uid eq "' + username + '" or mail eq "' + marker + '"',
          _fields: "_id,username,mail",
        }, attempted: true, confirmed: false,
        matches: (r) => r?._id === username || r?.username === username || [r?.mail].flat().includes(marker),
        owns: (r) => r?._id === username && [r?.mail].flat().includes(marker),
      };
      users.push(record);
      const response = await admin.post(configUrl + "/users?_action=create", {
        headers: userHeaders,
        data: {
          username, userpassword: password, mail: [marker],
          sn: "Realm", givenName: "Realm", cn: commonName ?? username,
        },
      });
      requireStatus(response, 201, "Create realm resource owner");
      record.confirmed = record.owns(await fixtureJson(response, "Create resource owner"));
      if (!record.confirmed) throw new Error("Resource owner creation returned an unexpected identity");
      return { username, password };
    },
    async createSession(owner) {
      const login = unreportedRequest.newContext(options);
      let record;
      try {
        const response = await login.post(configUrl + "/authenticate", {
          headers: {
            "X-OpenAM-Username": owner.username, "X-OpenAM-Password": owner.password,
            "Accept-API-Version": "resource=2.0,protocol=1.0", "Content-Type": "application/json",
          },
        });
        const body = await response.json().catch(() => undefined);
        if (nonemptyString(body?.tokenId)) {
          record = { token: body.tokenId, username: owner.username };
          sessions.push(record);
        }
        requireStatus(response, 200, "Authenticate realm resource owner");
        if (!record) throw new Error("Resource owner session is missing");
        const info = await sessionInfo(record);
        if (body.realm !== "/" + name || info.valid !== true ||
            info.uid !== owner.username || info.realm !== "/" + name) {
          throw new Error("Resource owner session has an unexpected identity or realm");
        }
      } finally {
        try { await login.dispose(); } catch { failures.push("Dispose login context failed"); }
      }
      const context = unreportedRequest.newContext({
        ...options,
        storageState: {
          cookies: [{
            name: "iPlanetDirectoryPro", value: record.token, domain: new URL(OPENAM_BASE).hostname,
            path: "/", expires: -1, httpOnly: false,
            secure: new URL(OPENAM_BASE).protocol === "https:", sameSite: "Lax",
          }],
          origins: [],
        },
      });
      record.context = context;
      return context;
    },
  };
  try {
    const token = await runClientSetup(admin, "Get realm administrator token", (request) => getAdminToken(request));
    adminSession.token = token;
    if (!nonemptyString(token)) throw new Error("Administrator session is missing");
    const verifiedAdmin = await sessionInfo(adminSession);
    if (!verifiedAdmin.valid) throw new Error("Administrator session is inactive");
    if (!ownsSession(adminSession, verifiedAdmin)) {
      adminSession.token = undefined;
      throw new Error("Foreign administrator session was preserved");
    }
    configHeaders = adminHeaders(token, CONFIG_VERSION);
    userHeaders = adminHeaders(token, { "Accept-API-Version": "resource=3.0,protocol=2.1" });
    realmRecord.headers = configHeaders;
    realmRecord.attempted = true;
    const created = await admin.post(realmsUrl + "?_action=create", {
      headers: configHeaders, data: { name, parentPath: "/", active: true, aliases: [ownershipAlias] },
    });
    requireStatus(created, 201, "Create test realm");
    realmRecord.confirmed = realmRecord.owns(await fixtureJson(created, "Create test realm"));
    if (!realmRecord.confirmed) throw new Error("Realm creation returned an unexpected identity");
    if (configureProvider) {
      const provider = await admin.post(providerUrl + "?_action=create", {
        headers: configHeaders,
        data: {
          ...providerConfig,
          coreOAuth2Config: {
            savedConsentAttribute: "description", issueRefreshToken: true,
            ...providerConfig.coreOAuth2Config,
          },
          advancedOAuth2Config: {
            clientsCanSkipConsent: true, codeVerifierEnforced: false,
            supportedScopes: [SCOPE, "openid"], defaultScopes: [SCOPE],
            ...providerConfig.advancedOAuth2Config,
          },
        },
      });
      requireStatus(provider, 201, "Create test realm provider");
    }
    return await run(realm);
  } catch (error) {
    primaryError = error;
    throw error;
  } finally {
    for (const session of sessions) {
      if (!(await closeSession(session))) {
        userCleanupBlockers.set(session.username, "Retained resource owner because session logout was not verified");
      }
      try { await session.context?.dispose(); } catch { failures.push("Dispose resource owner context failed"); }
    }
    let usersGone = true;
    for (const record of users.reverse()) {
      const blocker = userCleanupBlockers.get(record.username);
      if (blocker) {
        usersGone = false;
        failures.push(blocker);
      } else {
        usersGone = (await remove(record)) && usersGone;
      }
    }
    const bootstrapGone = await removeBootstrapClients();
    const registrationsGone = await removeRegistrationClients();
    if (usersGone && bootstrapGone && registrationsGone && pendingClients.size === 0) {
      await remove(realmRecord);
    } else {
      failures.push("Retained test realm because dependent cleanup was not verified" +
        (registrationAttempt ? `: ${name} (submitted client ID ${registrationAttempt.id}, marker ${registrationAttempt.marker})` : ""));
    }
    if (nonemptyString(adminSession.token)) await closeSession(adminSession);
    try { await admin.dispose(); } catch { failures.push("Dispose administrator context failed"); }
    if (failures.length) throw new Error("Realm fixture cleanup failed:\n" + failures.join("\n"), { cause: primaryError });
  }
}

function createClientAssertion(clientId, secret, algorithm) {
  if (algorithm !== "RS256" && algorithm !== "HS256") {
    throw new Error("Unsupported fixture client assertion algorithm");
  }

  const keyPair = algorithm === "RS256" ? generateKeyPairSync("rsa", { modulusLength: 2048 }) : undefined;
  const header = { alg: algorithm, typ: "JWT" };
  let registration = {};
  if (keyPair) {
    header.kid = randomUUID();
    const key = { ...keyPair.publicKey.export({ format: "jwk" }), kid: header.kid, use: "sig", alg: algorithm };
    registration = {
      [CLIENT_ATTR + "publicKeyLocation"]: "jwks",
      [CLIENT_ATTR + "jwks"]: JSON.stringify({ keys: [key] }),
    };
  }

  const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");

  function form(audience, { issuer = clientId } = {}) {
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: issuer,
      sub: clientId,
      // Restlet's shared-secret verifier also expects the client ID in aud.
      aud: keyPair ? [audience] : [audience, clientId],
      iat: now,
      exp: now + 120,
      jti: randomUUID(),
    };
    const input = `${encode(header)}.${encode(claims)}`;
    const signature = keyPair
      ? sign("RSA-SHA256", Buffer.from(input), keyPair.privateKey)
      : createHmac("sha256", secret).update(input).digest();
    return {
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: `${input}.${signature.toString("base64url")}`,
    };
  }

  return { registration, form };
}

function rootAdministrator(admin) {
  let token;

  async function authenticate() {
    await runClientSetup(admin, "Authenticate administrator", async (safeRequest) => {
      const authenticated = await getAdminToken(safeRequest);
      if (!nonemptyString(authenticated)) throw new Error("Administrator session is missing");
      token = authenticated;
    });
    if (!(await sessionActive())) throw new Error("Administrator session is inactive");
    return token;
  }

  function sessionRequest(action) {
    // Target the captured session explicitly because OpenAM prefers the SSO cookie to the named header.
    return admin.post(OPENAM_BASE + "/json/sessions/?_action=" + action, {
      headers: {
        Cookie: `iPlanetDirectoryPro=${token}`, iPlanetDirectoryPro: token,
        "Content-Type": "application/json", "Accept-API-Version": "resource=1.2,protocol=1.0",
      },
      data: {},
    });
  }

  async function sessionActive() {
    let response = await sessionRequest("validate").catch(() => undefined);
    if (isTransientFailure(response)) response = await sessionRequest("validate");
    requireStatus(response, 200, "Validate fixture administrator session");
    requireJsonMediaType(response, "Validate fixture administrator session");
    const info = await fixtureJson(response, "Validate fixture administrator session");
    if (info?.valid === false) return false;
    if (info?.valid !== true) throw new Error("Invalid administrator session validation result");
    if (info.uid !== ADMIN_USER || info.realm !== "/") {
      token = undefined;
      throw new Error("Foreign administrator session was preserved");
    }
    return true;
  }

  async function logout() {
    if (!token || !(await sessionActive())) return;
    for (let retry = 0; retry < 2; retry++) {
      const response = await sessionRequest("logout").catch(() => undefined);
      const active = await sessionActive();
      if (response && !response.ok() && !isTransientFailure(response)) {
        throw new Error("Logout returned HTTP " + response.status());
      }
      if (!active) return;
      if (!isTransientFailure(response)) break;
    }
    throw new Error("Administrator session remains active after logout");
  }

  return { authenticate, logout };
}

export async function ensureRootOAuth2Provider({ ignoreHTTPSErrors }) {
  const admin = unreportedRequest.newContext({ ignoreHTTPSErrors, maxRedirects: 0 });
  const administrator = rootAdministrator(admin);
  const failures = [];
  let primaryError;
  try {
    const adminToken = await administrator.authenticate();
    await runClientSetup(admin, "Ensure root OAuth2 provider", (safeRequest) => ensureOAuth2Provider(adminToken, safeRequest));
  } catch (error) {
    primaryError = error;
    throw error;
  } finally {
    try {
      await administrator.logout();
    } catch (error) {
      failures.push("Logout fixture administrator: " + error.message);
    }
    try {
      await admin.dispose();
    } catch (error) {
      failures.push("Dispose administrator request context: " + error.message);
    }
    if (failures.length) {
      throw new Error("OAuth2 provider fixture cleanup failed:\n" + failures.join("\n"), { cause: primaryError });
    }
  }
}

/** Own one introspection client and any tokens issued during the test. */
export async function withIntrospectionClient({
  ignoreHTTPSErrors,
  grantType,
  requireRefreshToken = true,
  requireRefreshRotation = false,
  prefix = "s7a",
  additionalGrantTypes = [],
  allowInactiveBeforeCleanup = false,
  cleanupWithBasicRevocation = false,
  realm,
  resourceOwner = { username: USERNAME, password: PASSWORD },
  clientData = {},
  tokenEndpointAuthMethod = "client_secret_basic",
  allowedScopes = [SCOPE],
  clientAssertionAlgorithm,
  expectedIdTokenInfoClientAuthentication,
}, run) {
  const id = prefix + "-" + randomUUID();
  const name = id + "-owner-" + randomUUID();
  const secret = randomUUID();
  const assertion = clientAssertionAlgorithm === undefined
    ? undefined
    : createClientAssertion(id, secret, clientAssertionAlgorithm);
  const clientSecretPost = () => ({ client_id: id, client_secret: secret });
  const clientsUrl = realm ? realm.configUrl + "/realm-config/agents/OAuth2Client" : OAUTH2_CLIENTS;
  const oauthUrl = realm?.oauthUrl ?? INTROSPECTION_OAUTH2;
  const url = clientsUrl + "/" + encodeURIComponent(id);
  const credentials = { Authorization: basicAuth(id, secret) };
  const options = { ignoreHTTPSErrors, maxRedirects: 0 };
  const failures = [];
  const grantTypes = [grantType ?? "client_credentials", ...additionalGrantTypes];
  const issuedTokens = { refresh_token: new Set(), access_token: new Set() };
  const retainedTokens = new Set();
  const authorizationCodes = new Set();
  let issuanceCount = 0;
  let admin, oauth, headers, administrator;
  let attemptedWrite = false;
  let authorizationAttempted = false;
  let retainedForCleanup = false;
  let confirmedOwnership = false;
  let absentBeforeWriteCleanup = false, deletionVerified = false;
  let primaryError;

  async function attempt(operation, action) {
    try {
      return await action();
    } catch (error) {
      failures.push(operation + ": " + error.message);
    }
  }

  function retainForCleanup(username = resourceOwner.username, tokens = []) {
    retainedForCleanup = true;
    realm?.retainUser(username);
    for (const token of tokens) retainedTokens.add(token);
  }

  function adoptTokens(body) {
    const accessToken = nonemptyString(body?.access_token) ? body.access_token : undefined;
    const refreshToken = nonemptyString(body?.refresh_token) ? body.refresh_token : undefined;
    if (accessToken) issuedTokens.access_token.add(accessToken);
    if (refreshToken) issuedTokens.refresh_token.add(refreshToken);
    return { accessToken, refreshToken };
  }

  async function authorizeCode(session, params) {
    authorizationAttempted = true;
    const response = await session.get(oauthUrl + "/authorize", { params });
    await captureAuthorizationResponseCodes(response, (code) => {
      if (nonemptyString(code)) authorizationCodes.add(code);
    });
    return response;
  }

  async function cleanupAuthorizationCodes() {
    const ownerName = resourceOwner.username;
    const realmPath = realm ? "/" + realm.name : "/";
    const owner = { clientId: id, ownerName, realmPath };
    const tokenHeaders = { iPlanetDirectoryPro: headers.iPlanetDirectoryPro };
    let removed = true;
    for (const code of authorizationCodes) {
      const erased = await attempt("Remove authorization code",
        () => eraseAuthorizationCode(admin, tokenHeaders, code, owner));
      if (erased !== true) removed = false;
    }
    // The OAuth2 token collection can only confirm absence here. Rendering a code
    // in a nonempty result attempts to load its missing refresh token.
    const empty = await attempt("Verify authorization-code collection empty", async () => {
      const response = await readFixtureRecord(admin, CTS_OAUTH2_TOKENS, {
        headers: tokenHeaders,
        params: { _queryId: `userName=${ownerName},clientID=${id},realm=${realmPath},tokenName=access_code` },
      });
      requireStatus(response, 200, "Read authorization-code collection");
      const page = await fixtureJson(response, "Read authorization-code collection");
      if (!isCompleteCollection(page)) throw new Error("Authorization-code collection must be complete");
      if (page.result.length) throw new Error("Authorization-code collection is not empty");
      return true;
    });
    return removed && empty === true;
  }

  async function requestToken(type, { priorRefreshToken, authentication = { headers: credentials } } = {}) {
    const form = { ...authentication.form, grant_type: type, scope: SCOPE };
    if (type === "password") {
      Object.assign(form, { username: resourceOwner.username, password: resourceOwner.password });
    } else if (type === "refresh_token") {
      form.refresh_token = priorRefreshToken;
    }
    const response = await oauth.post(oauthUrl + "/access_token", { headers: authentication.headers, form });
    const body = await response.json().catch(() => undefined);
    return { response, body, ...adoptTokens(body) };
  }

  async function issueTokens(type, priorRefreshToken) {
    const operation = `Issue ${type} grant tokens (#${++issuanceCount})`;
    const { response, body, accessToken, refreshToken } = await requestToken(type, { priorRefreshToken });
    requireStatus(response, 200, operation);
    requireJsonMediaType(response, operation);
    if (!accessToken) throw new Error(operation + ": access_token must be a nonempty string");
    if (type === "password" && (requireRefreshToken || Object.hasOwn(body, "refresh_token"))) {
      if (!refreshToken) throw new Error(operation + ": refresh_token must be a nonempty string");
      if (refreshToken === accessToken) throw new Error(operation + ": access_token and refresh_token must differ");
    }
    return { accessToken, refreshToken };
  }

  async function introspect(token, hint, method = "POST", operation = "Introspection", endpoint = oauthUrl + "/introspect") {
    const fields = { token };
    if (hint !== undefined) fields.token_type_hint = hint;
    const response = method === "GET"
      ? await oauth.get(endpoint, { headers: credentials, params: fields })
      : await oauth.post(endpoint, { headers: credentials, form: fields });
    requireStatus(response, 200, operation);
    requireJsonMediaType(response, operation);
    return fixtureJson(response, operation);
  }

  const matchesClient = (record) => record?._id === id || clientNames(record).includes(name);
  const ownsClient = (record) => record?._id === id && clientNames(record).includes(name);

  async function listClients() {
    const read = () => admin.get(clientsUrl, { headers, params: { _queryFilter: "true" } });
    let response = await read().catch(() => undefined);
    if (isTransientFailure(response)) response = await read();
    requireStatus(response, 200, "List OAuth2 clients");
    requireJsonMediaType(response, "List OAuth2 clients");
    const rows = (await fixtureJson(response, "List OAuth2 clients"))?.result;
    if (!Array.isArray(rows)) throw new Error("OAuth2 client collection must contain a result array");
    const matches = rows.filter(matchesClient);
    const complete = rows.every((record) => isJsonObject(record) && nonemptyString(record._id));
    if (!complete) failures.push("OAuth2 client collection contains a record without a client ID");
    return { matches, complete };
  }

  async function readClientBeforeCleanup() {
    const read = () => admin.get(url, { headers });
    let response = await read().catch(() => undefined);
    if (isTransientFailure(response) || (response.status() === 404 && confirmedOwnership)) {
      response = await read();
    }
    if (response.status() === 404) return null;
    requireStatus(response, 200, "Read OAuth2 client before cleanup");
    requireJsonMediaType(response, "Read OAuth2 client before cleanup");
    const record = await fixtureJson(response, "Read OAuth2 client before cleanup");
    if (!isJsonObject(record)) throw new Error("OAuth2 client read must return a JSON object");
    return record;
  }

  async function readClientState() {
    const direct = await attempt("Verify OAuth2 client ownership", readClientBeforeCleanup);
    const collection = await attempt("Find OAuth2 client in collection", listClients);
    const matches = collection?.matches;
    if (direct && !ownsClient(direct)) {
      failures.push("Cleanup found an OAuth2 client with an unexpected ID or name");
      return {};
    }
    if (matches && !matches.every(ownsClient)) {
      failures.push("Cleanup found a collection entry with an unexpected OAuth2 client ID or name");
      return {};
    }
    const present = Boolean(direct || matches?.length);
    const absent = direct === null && collection?.complete && matches.length === 0;
    if (direct === null && matches?.length) {
      failures.push("Cleanup GET returned HTTP 404 for a client still present in the OAuth2 client collection");
    }
    if (direct && collection?.complete && matches.length === 0) {
      failures.push("Cleanup collection omitted a directly readable OAuth2 client");
    }
    if (present) confirmedOwnership = true;
    return { present, absent, owned: confirmedOwnership };
  }

  async function confirmClientOwnership() {
    const { absent, owned } = await readClientState();
    if (absent) {
      if (owned) failures.push("Previously verified OAuth2 client disappeared before cleanup");
      else absentBeforeWriteCleanup = true;
      return owned;
    }
    if (!owned) failures.push("OAuth2 client ownership could not be verified");
    return owned;
  }

  async function readTokenState(token, type) {
    const body = await introspect(token, type, "POST", "Inspect " + type + " during cleanup");
    if (isInactiveIntrospection(body)) return false;
    if (body?.active === true && body.client_id === id && body.token_type === type) return true;
    throw new Error("Expected an inactive token or an active token issued to the test client");
  }

  async function checkTokenBeforeRevocation(token, type) {
    await attempt("Read " + type + " before cleanup", async () => {
      if (!(await readTokenState(token, type)) && !allowInactiveBeforeCleanup) {
        throw new Error("Issued token is already inactive");
      }
    });
  }

  function postRevocation(token, endpoint = oauthUrl + "/token/revoke") {
    return oauth.post(endpoint, {
      form: { token, client_id: id, client_secret: secret },
    });
  }

  function getRevocation(token, endpoint = oauthUrl + "/token/revoke") {
    return oauth.get(endpoint, { headers: credentials, params: { token } });
  }

  async function revokeAndVerify(token, type) {
    for (let retry = 0; retry < 2; retry++) {
      let response, revocationError;
      try {
        response = cleanupWithBasicRevocation
          ? await oauth.post(oauthUrl + "/token/revoke", { headers: credentials, form: { token } })
          : await postRevocation(token);
        requireStatus(response, 200, "Revoke token");
        requireJsonMediaType(response, "Revoke token");
        const body = await fixtureJson(response, "Revoke token");
        if (!isJsonObject(body) || Object.keys(body).length !== 0) {
          throw new Error("Revocation must return an empty JSON object");
        }
      } catch (error) {
        revocationError = error;
      }
      const active = await attempt("Verify " + type + " cleanup", () => readTokenState(token, type));
      if (retry === 0 && revocationError && isTransientFailure(response) && active === true) continue;
      if (revocationError && !(isTransientFailure(response) && active === false)) {
        failures.push("Revoke " + type + ": " + revocationError.message);
      }
      if (active === true) failures.push("Verify " + type + " cleanup: Token is still active");
      return active === false;
    }
  }

  try {
    admin = unreportedRequest.newContext(options);
    oauth = unreportedRequest.newContext(options);
    if (!realm) administrator = rootAdministrator(admin);
    const adminToken = realm ? realm.getAdminToken() : await administrator.authenticate();
    headers = adminHeaders(adminToken, AGENT_VERSION);
    const provider = await runClientSetup(admin, realm ? "Read realm OAuth2 provider" : "Ensure root OAuth2 provider",
      (safeRequest) => realm
        ? safeRequest.get(realm.providerUrl, { headers: adminHeaders(adminToken, CONFIG_VERSION) })
        : ensureOAuth2Provider(adminToken, safeRequest));
    if (realm) {
      requireStatus(provider, 200, "Read realm OAuth2 provider");
      requireJsonMediaType(provider, "Read realm OAuth2 provider");
    }
    const requiresRefreshIssuance = grantTypes.includes("password") && requireRefreshToken;
    if (requiresRefreshIssuance || requireRefreshRotation) {
      const config = (await fixtureJson(provider, "Read OAuth2 provider"))?.coreOAuth2Config;
      if (config?.issueRefreshToken !== true) {
        throw new Error(`Provider must enable issueRefreshToken for the password grant fixture (HTTP ${provider.status()})`);
      }
      if (requireRefreshRotation && config.issueRefreshTokenOnRefreshedToken !== true) {
        throw new Error(`Provider must enable issueRefreshTokenOnRefreshedToken for the refresh grant fixture (HTTP ${provider.status()})`);
      }
    }
    if (expectedIdTokenInfoClientAuthentication !== undefined) {
      const config = await fixtureJson(provider, "Read OAuth2 provider");
      if (config?.advancedOIDCConfig?.idTokenInfoClientAuthenticationEnabled !== expectedIdTokenInfoClientAuthentication ||
          config?.advancedOIDCConfig?.storeOpsTokens !== false || config?.coreOAuth2Config?.issueRefreshToken !== true) {
        throw new Error("Unexpected ID token info provider settings (HTTP " + provider.status() + ")");
      }
    }
    requireStatus(await admin.get(url, { headers }), 404, "Verify test client ID is unused");
    attemptedWrite = true;
    realm?.trackClient(id);
    const writeClient = (operation, data) => runClientSetup(admin, operation,
      (safeRequest) => ensureClient(adminToken, safeRequest, id, data, clientsUrl));
    const registration = {
      [CLIENT_ATTR + "clientType"]: "Confidential",
      [CLIENT_ATTR + "grantTypes"]: grantTypes.map((type, index) => `[${index}]=${type}`),
      [CLIENT_ATTR + "tokenEndPointAuthMethod"]: tokenEndpointAuthMethod,
      [CLIENT_ATTR + "scopes"]: allowedScopes.map((scope, index) => `[${index}]=${scope}`),
      sunIdentityServerDeviceStatus: "Active",
      ...clientData,
      ...assertion?.registration,
      userpassword: secret,
      [CLIENT_NAME]: ["[0]=" + name],
    };
    const written = await writeClient("Write OAuth2 client", registration);
    confirmedOwnership = ownsClient(await fixtureJson(written, "Write OAuth2 client"));
    if (!confirmedOwnership) throw new Error("OAuth2 client write did not confirm the test ID and name");
    async function readOwnedClient(operation) {
      const response = await admin.get(url, { headers });
      requireStatus(response, 200, operation);
      requireJsonMediaType(response, operation);
      const record = await fixtureJson(response, operation);
      if (!ownsClient(record)) throw new Error(operation + ": unexpected OAuth2 client ID or name");
      return record;
    }
    async function verifyIdTokenSignedResponseAlgorithm(algorithm) {
      // The realm-config read includes schema defaults. The agent identity read exposes stored attributes.
      const operation = "Read persisted ID token algorithm";
      const configUrl = realm?.configUrl ?? OPENAM_BASE + "/json/realms/" + REALM;
      const response = await admin.get(configUrl + "/agents/" + encodeURIComponent(id), {
        headers: adminHeaders(adminToken, { "Accept-API-Version": "protocol=2.1,resource=3.0" }),
        params: { _fields: `_id,${CLIENT_NAME},${ID_TOKEN_ALGORITHM}` },
      });
      requireStatus(response, 200, operation);
      requireJsonMediaType(response, operation);
      const record = await fixtureJson(response, operation);
      if (!ownsClient(record)) throw new Error(operation + ": unexpected OAuth2 client ID or name");
      const stored = record[ID_TOKEN_ALGORITHM];
      if (!Array.isArray(stored) || stored.length !== 1 || stored[0] !== algorithm) {
        throw new Error("Registered ID token algorithm was not persisted");
      }
    }
    if (Object.hasOwn(registration, ID_TOKEN_ALGORITHM)) {
      await verifyIdTokenSignedResponseAlgorithm(registration[ID_TOKEN_ALGORITHM]);
    }
    async function setIdTokenSignedResponseAlgorithm(algorithm) {
      await readOwnedClient("Verify OAuth2 client ownership before updating ID token algorithm");
      await writeClient("Update registered ID token algorithm", { ...registration, [ID_TOKEN_ALGORITHM]: algorithm });
      await verifyIdTokenSignedResponseAlgorithm(algorithm);
    }

    const { accessToken, refreshToken } = grantType ? await issueTokens(grantType) : {};
    await run({
      id, accessToken, refreshToken, introspect, issueTokens, postRevocation, getRevocation,
      request: oauth, credentials, adoptTokens, oauthUrl, requestToken, clientSecretPost, retainForCleanup,
      clientAssertionForm: assertion?.form, setIdTokenSignedResponseAlgorithm, authorizeCode,
    });
  } catch (error) {
    primaryError = error;
    throw error;
  } finally {
    const codesRemoved = !authorizationAttempted || await cleanupAuthorizationCodes();
    if (!codesRemoved) realm?.retainAuthorizationCodeOwner(resourceOwner.username);
    if (attemptedWrite && await confirmClientOwnership()) {
      for (const [type, tokens] of Object.entries(issuedTokens)) {
        for (const token of tokens) {
          if (!retainedTokens.has(token)) await checkTokenBeforeRevocation(token, type);
        }
      }
      // Revoke refresh tokens first, then explicitly revoke access tokens left outside a cascade.
      let tokensInactive = true;
      for (const [type, tokens] of Object.entries(issuedTokens)) {
        for (const token of tokens) {
          if (!retainedTokens.has(token) && !(await revokeAndVerify(token, type))) tokensInactive = false;
        }
      }
      if (!tokensInactive) failures.push("Retained OAuth2 client because token cleanup was not verified");
      if (!codesRemoved) failures.push("Retained OAuth2 client because authorization-code cleanup was not verified");
      for (let retry = 0; tokensInactive && codesRemoved && !retainedForCleanup && retry < 2; retry++) {
        const response = await admin.delete(url, { headers }).catch(() => undefined);
        const state = await readClientState();
        if (state.absent) {
          deletionVerified = true;
          if (response && !response.ok() && !isTransientFailure(response)) {
            failures.push("Delete OAuth2 client returned HTTP " + response.status());
          }
          break;
        }
        if (retry === 0 && isTransientFailure(response) && state.present) continue;
        failures.push("OAuth2 client remains or its deletion could not be verified");
        break;
      }
    }
    if (retainedForCleanup) failures.push("Retained OAuth2 client " + id + " for dependent cleanup");
    if (administrator) await attempt("Logout fixture administrator", administrator.logout);
    if (oauth) await attempt("Dispose OAuth2 request context", () => oauth.dispose());
    if (admin) await attempt("Dispose administrator request context", () => admin.dispose());
    if (realm && attemptedWrite && failures.length === 0 && (absentBeforeWriteCleanup || deletionVerified)) {
      realm.releaseClient(id);
    }
    if (failures.length) {
      throw new Error("OAuth2 fixture cleanup failed:\n" + failures.join("\n"), { cause: primaryError });
    }
  }
}

const UMA_SCOPE = "uma_protection";
const RESOURCE_SET_PATH = "/resource_set";

function realmResourceSetAdmin(admin, realm, clientId) {
  const adminToken = realm.getAdminToken();
  const typeHeaders = adminHeaders(adminToken, { "Accept-API-Version": "resource=1.0" });
  const appHeaders = adminHeaders(adminToken, { "Accept-API-Version": "resource=2.1" });
  const typesUrl = `${realm.configUrl}/resourcetypes`;
  const appUrl = `${realm.configUrl}/applications/${encodeURIComponent(clientId)}`;
  let ready = false;

  async function prepareDeletion() {
    if (ready) return;
    const types = await admin.get(typesUrl, { headers: typeHeaders, params: { _queryFilter: 'name eq "URL"' } });
    requireStatus(types, 200, "Read the child realm URL resource type");
    const { result } = await fixtureJson(types, "Read the child realm URL resource type");
    const uuid = result?.length === 1 ? result[0].uuid : undefined;
    if (!nonemptyString(uuid)) throw new Error("Expected exactly one URL resource type");

    const app = await admin.get(appUrl, { headers: appHeaders });
    requireStatus(app, 200, "Read the child realm UMA application");
    const data = await fixtureJson(app, "Read the child realm UMA application");
    if (data._id !== clientId) throw new Error("Unexpected UMA application ID");
    const uuids = data.resourceTypeUuids ?? [];
    if (!uuids.includes(uuid)) {
      const updated = await admin.put(appUrl, {
        headers: appHeaders, data: { ...data, resourceTypeUuids: [...uuids, uuid] },
      });
      requireStatus(updated, 200, "Keep the URL resource type attached to the UMA application");
    }
    ready = true;
  }

  async function restoreMissingType(id, resource) {
    const existing = await admin.get(`${typesUrl}/${encodeURIComponent(id)}`, { headers: typeHeaders });
    if (existing.status() !== 404) return false;
    const restored = await admin.post(`${typesUrl}?_action=create`, {
      headers: typeHeaders,
      data: {
        uuid: id,
        name: `${resource.name} - ${id}`,
        patterns: ["uma://-*-"],
        actions: Object.fromEntries(resource.scopes.map((scope) => [scope, true])),
      },
    });
    requireStatus(restored, 201, "Restore the missing child realm UMA resource type");
    return true;
  }

  return { prepareDeletion, restoreMissingType };
}

function realmResourceSetOwner(request, realm, pat, { prepareDeletion, restoreMissingType }) {
  const prefix = `S7-PR12 ${randomUUID()} `;
  const tracked = new Set();
  const conflicts = new Set();
  const pendingDeletions = new Set();
  const authorization = { Authorization: `Bearer ${pat}` };
  const itemPath = (id) => `${RESOURCE_SET_PATH}/${encodeURIComponent(id)}`;
  const owns = (id, body) => body?._id === id && typeof body.name === "string" && body.name.startsWith(prefix);

  async function recordRegistration(response) {
    const body = await response.json().catch(() => undefined);
    if (nonemptyString(body?._id)) tracked.add(body._id);
    return response;
  }

  async function send(method, path, { spelling = "nested", params, headers, data } = {}) {
    const response = await request[method](realm.endpoint(spelling, path, params), {
      headers: { ...authorization, ...headers }, data,
    }).catch(() => { throw new Error(`Resource set ${method.toUpperCase()} request failed`); });
    return method === "post" ? recordRegistration(response) : response;
  }

  async function ids({ retryTransient = false } = {}) {
    const listResources = () => send("get", RESOURCE_SET_PATH + "/", { params: { _queryId: "*" } });
    let list = retryTransient ? await listResources().catch(() => undefined) : await listResources();
    if (retryTransient && isTransientFailure(list)) list = await listResources();
    requireStatus(list, 200, "List owner resource sets");
    requireJsonMediaType(list, "List owner resource sets");
    const body = await fixtureJson(list, "List owner resource sets");
    if (!Array.isArray(body) || !body.every(nonemptyString)) {
      throw new Error("Resource set collection must contain only nonempty IDs");
    }
    for (const id of body) pendingDeletions.delete(id);
    return body;
  }

  const cleanupIds = () => ids({ retryTransient: true });

  async function inspect(id, options) {
    const response = await send("get", itemPath(id), options);
    const body = response.status() === 200 ? await response.json().catch(() => undefined) : undefined;
    // Later evidence of presence supersedes an earlier DELETE attempt.
    if (response.status() === 200 || response.status() === 304) pendingDeletions.delete(id);
    if (owns(id, body)) {
      tracked.add(id);
    } else if (isJsonObject(body) && (Object.hasOwn(body, "_id") && body._id !== id ||
      Object.hasOwn(body, "name") && (typeof body.name !== "string" || !body.name.startsWith(prefix)))) {
      // An unavailable or matching read later in the run cannot clear conflicting ownership.
      conflicts.add(id);
      tracked.add(id);
    }
    return { response, body };
  }

  function requireOwned(id, { response, body } = {}) {
    if (conflicts.has(id)) throw new Error(`Preserved resource set ${id} with conflicting ownership evidence`);
    if (!response) throw new Error(`Ownership remains unverified for resource set ${id}`);
    requireStatus(response, 200, "Read owned resource set");
    requireJsonMediaType(response, "Read owned resource set");
    if (body === undefined) throw new Error("Read owned resource set returned invalid JSON");
    if (!owns(id, body)) throw new Error("Unexpected resource set ID or run marker");
  }

  async function read(id, options) {
    const result = await inspect(id, options);
    requireOwned(id, result);
    return result;
  }

  async function deleteOwned(id, before, options) {
    requireOwned(id, before);
    pendingDeletions.add(id);
    const response = await send("delete", itemPath(id), options);
    const acknowledged = response.status() === 204;
    const serverError = !acknowledged && await isServerError(response);
    if (!acknowledged && !isTransientFailure(response) && !serverError) pendingDeletions.delete(id);
    return { response, serverError };
  }

  async function confirmDeletion(id, response, inventory) {
    const operation = "Read resource set after DELETE with the owner's PAT";
    requireStatus(response, 404, operation);
    requireJsonMediaType(response, operation);
    const body = await fixtureJson(response, operation);
    if (body?.error !== "not_found" || body.error_description !== `Resource set does not exist with id ${id}`) {
      throw new Error("Deleted resource set read did not return its not_found error");
    }
    if (conflicts.has(id)) throw new Error(`Preserved resource set ${id} with conflicting ownership evidence`);
    if (inventory && (await inventory()).includes(id)) {
      throw new Error("Resource set collection still contains the deleted ID");
    }
    pendingDeletions.delete(id);
    tracked.delete(id);
  }

  async function verifyGone(id) {
    const { response } = await inspect(id);
    await confirmDeletion(id, response, ids);
  }

  async function removeOwned(id) {
    const readItem = () => inspect(id).catch(() => undefined);
    let before = await readItem();
    if (isTransientFailure(before?.response) || (before?.response.status() === 404 && tracked.has(id))) {
      before = await readItem();
    }
    if (before?.response.status() === 404) {
      if (pendingDeletions.has(id)) {
        await confirmDeletion(id, before.response, cleanupIds);
        return true;
      }
      if (!tracked.has(id)) return false;
    }
    requireOwned(id, before);

    await prepareDeletion();
    for (let attempt = 0; ; attempt++) {
      const { response: deleted, serverError } = await deleteOwned(id, before, { headers: { "If-Match": "*" } })
        .catch(() => ({}));
      const acknowledged = deleted?.status() === 204;
      const transient = isTransientFailure(deleted);
      if (acknowledged || transient || serverError) {
        // A failed request may have committed. Check before recreating its UMA resource type.
        const first = await readItem();
        const retried = isTransientFailure(first?.response);
        const after = retried ? await inspect(id) : first;
        if (acknowledged || after.response.status() === 404) {
          await confirmDeletion(id, after.response, !acknowledged || retried ? cleanupIds : undefined);
          return true;
        }
        requireOwned(id, after);
        if (attempt === 0) {
          const restored = serverError && await restoreMissingType(id, after.body);
          if (restored || transient) {
            before = after;
            continue;
          }
        }
      }
      if (!deleted) throw new Error("Resource set DELETE request failed");
      requireStatus(deleted, 204, "Delete resource set during cleanup");
    }
  }

  async function warmUp() {
    let completed = false;
    const registrationRequest = {
      post: (url, options) => request.post(url, options).then(recordRegistration)
        .catch(() => { throw new Error("Resource set warm-up POST failed"); }),
    };
    await warmUpResourceSetStore(registrationRequest, pat, async (id) => {
      if (!nonemptyString(id)) throw new Error("Warm-up registration did not return a resource set ID");
      tracked.add(id);
      await removeOwned(id);
      completed = true;
    }, prefix + "warm-up", realm.endpoint("nested", RESOURCE_SET_PATH));
    if (!completed) throw new Error("Child realm resource set warm-up did not complete");
  }

  async function cleanup() {
    const failures = [];
    let complete = true;
    const listed = await ids().catch((error) => {
      failures.push(`List resources before cleanup: ${error.message}`);
      return [];
    });
    const attempted = new Set([...tracked, ...listed]);
    const skippedAfterNotFound = new Set();
    for (const id of attempted) {
      try {
        if (!(await removeOwned(id))) skippedAfterNotFound.add(id);
      } catch (error) {
        complete = false;
        failures.push(error.message);
      }
    }
    try {
      const remaining = await cleanupIds();
      const pending = remaining.filter((id) => !attempted.has(id) || skippedAfterNotFound.has(id));
      for (const id of pending) {
        try {
          await removeOwned(id);
        } catch (error) {
          complete = false;
          failures.push(error.message);
        }
      }
      const finalIds = pending.length ? await cleanupIds() : remaining;
      if (finalIds.length) throw new Error("Resource set collection remains populated");
    } catch (error) {
      complete = false;
      failures.push(`Verify resource set collection after cleanup: ${error.message}`);
    }
    return { complete, failures };
  }

  return { prefix, send, inspect, read, ids, warmUp, deleteOwned, verifyGone, cleanup };
}

export async function withRealmResourceSets({ ignoreHTTPSErrors, ownerCount = 1 }, run) {
  const options = { ignoreHTTPSErrors, maxRedirects: 0 };
  await withRealmProvider({
    ignoreHTTPSErrors,
    providerConfig: { advancedOAuth2Config: { supportedScopes: [SCOPE, "openid", UMA_SCOPE] } },
  }, async (realm) => {
    const admin = unreportedRequest.newContext(options);
    try {
      await runClientSetup(admin, "Ensure child realm UMA provider",
        (safeAdmin) => ensureUmaProvider(realm.getAdminToken(), safeAdmin, realm.configUrl));
      await realm.bootstrapAgentService();
      await withIntrospectionClient({
        ignoreHTTPSErrors, realm, prefix: "s7j4", additionalGrantTypes: ["password"],
        allowedScopes: [UMA_SCOPE],
        clientData: {
          [CLIENT_ATTR + "defaultScopes"]: [`[0]=${UMA_SCOPE}`],
          [CLIENT_ATTR + "redirectionURIs"]: [`[0]=${REDIRECT_URI}`],
          isConsentImplied: true,
        },
      }, async (client) => {
        const policy = realmResourceSetAdmin(admin, realm, client.id);
        const fixtures = [];
        const issuedTokenIds = new Set();
        let primaryError;
        try {
          for (let index = 0; index < ownerCount; index++) {
            const user = await realm.createUser();
            const response = await client.request.post(realm.endpoint("nested", "/access_token"), {
              headers: client.credentials,
              form: { grant_type: "password", username: user.username, password: user.password, scope: UMA_SCOPE },
            }).catch(() => {
              client.retainForCleanup(user.username);
              throw new Error("Issue a child realm PAT: request failed");
            });
            const body = await response.json().catch(() => undefined);
            const accessToken = nonemptyString(body?.access_token) ? body.access_token : undefined;
            const refreshToken = nonemptyString(body?.refresh_token) ? body.refresh_token : undefined;
            // Keep each known identifier associated with its original issuance and token type.
            const { accessToken: newAccess, refreshToken: newRefresh } = client.adoptTokens({
              access_token: issuedTokenIds.has(accessToken) ? undefined : accessToken,
              refresh_token: refreshToken === accessToken || issuedTokenIds.has(refreshToken) ? undefined : refreshToken,
            });
            const tokens = [newAccess, newRefresh].filter(Boolean);
            const incomplete = !accessToken || !refreshToken;
            const reused = accessToken !== newAccess || refreshToken !== newRefresh;
            if (reused || (incomplete && (response.ok() || isTransientFailure(response)))) {
              client.retainForCleanup(user.username, tokens);
            }
            requireStatus(response, 200, "Issue a child realm PAT");
            requireJsonMediaType(response, "Issue a child realm PAT");
            if (reused) throw new Error("PAT issuance returned reused token identifiers");
            if (incomplete) throw new Error("PAT issuance did not return both token identifiers");
            for (const token of tokens) issuedTokenIds.add(token);
            const request = unreportedRequest.newContext(options);
            fixtures.push({
              username: user.username, request,
              tokens,
              owner: realmResourceSetOwner(request, realm, accessToken, policy),
            });
          }
          await run({ realm, owners: fixtures.map(({ owner }) => owner), prepareDeletion: policy.prepareDeletion });
        } catch (error) {
          primaryError = error;
          throw error;
        } finally {
          const failures = [];
          for (const { username, tokens, request, owner } of fixtures) {
            try {
              const result = await owner.cleanup();
              if (!result.complete) client.retainForCleanup(username, tokens);
              failures.push(...result.failures);
            } catch (error) {
              client.retainForCleanup(username, tokens);
              failures.push(error.message);
            } finally {
              await request.dispose().catch(() => failures.push("Dispose owner request context failed"));
            }
          }
          if (failures.length) {
            throw new Error(`UMA fixture cleanup failed:\n${failures.join("\n")}`, { cause: primaryError });
          }
        }
      });
    } finally {
      await admin.dispose();
    }
  });
}

export async function withConsentClient({
  ignoreHTTPSErrors, commonName, device = false, authenticateOwner = true, clientsCanSkipConsent = true,
}, run) {
  await withRealmProvider({
    ignoreHTTPSErrors,
    providerConfig: {
      // Both embedded OpenDJ and LDAPv3ForOpenDS allow this unused fixture user attribute.
      coreOAuth2Config: { savedConsentAttribute: "postalAddress" },
      advancedOAuth2Config: { clientsCanSkipConsent },
    },
  }, async (realm) => {
    await realm.bootstrapAgentService();
    const owner = authenticateOwner ? await realm.createUser({ commonName }) : undefined;
    const session = owner ? await realm.createSession(owner) : undefined;

    await withIntrospectionClient({
      ignoreHTTPSErrors,
      realm,
      resourceOwner: owner,
      prefix: "s7f",
      additionalGrantTypes: device
        ? ["authorization_code", "urn:ietf:params:oauth:grant-type:device_code"]
        : ["authorization_code"],
      clientData: {
        [CLIENT_ATTR + "redirectionURIs"]: ["[0]=" + REDIRECT_URI],
        [CLIENT_ATTR + "responseTypes"]: ["[0]=code"],
        isConsentImplied: false,
      },
    }, async (client) => run({ realm, client, session }));
  });
}

export function readOAuthPageModel(html) {
  const literal = /^\s*pageData\s*=\s*(\{[\s\S]*?^\s*\})(?:;|(?=\s*<\/script>))/m.exec(html)?.[1];
  if (!literal) throw new Error("OAuth page is missing pageData");

  // Normalize object keys and FreeMarker JavaScript string escapes for JSON parsing.
  const json = literal.replace(/"(?:\\.|[^"\\])*"|(\w+)(\s*:)/g, (token, key, colon) => {
    if (key) return JSON.stringify(key) + colon;
    return token.replace(/\\(\\|['>]|x[\da-f]{2})/gi, (escape, value) => {
      if (value === "\\") return escape;
      return value.startsWith("x") ? "\\u00" + value.slice(1) : value;
    });
  });
  try {
    return JSON.parse(json);
  } catch {
    throw new Error("OAuth page contains invalid pageData");
  }
}

export async function withAuthorizeClient({
  ignoreHTTPSErrors, browser, consentImplied = true, realm,
}, run) {
  const id = "s7pr02-" + randomUUID();
  const ownerName = id + "-owner";
  const marker = id + "-fixture";
  const state = id + " +&=%";
  const nonce = id + "-nonce";
  const secret = randomUUID() + randomUUID();
  const contexts = [];
  const codes = new Set();
  const confirmed = new Set();
  const documents = new WeakMap();
  const failures = [];
  const clientsUrl = realm ? realm.configUrl + "/realm-config/agents/OAuth2Client" : OAUTH2_CLIENTS;
  const clientUrl = clientsUrl + "/" + id;
  const realmPath = realm ? "/" + realm.name : "/";
  const providerUrl = realm?.providerUrl ?? `${OPENAM_BASE}/json/realms/${REALM}/realm-config/services/oauth-oidc`;
  const usersUrl = OPENAM_BASE + "/json/realms/root/users";
  const ownerUrl = usersUrl + "/" + ownerName;
  const codeOwner = { clientId: id, ownerName, realmPath };
  let adminToken, ownerToken, ownerSession, provider, htmlContext;
  let clientAttempted = false;
  let ownerAttempted = false;
  let authorizeAttempted = false;
  let primaryError;

  function check(condition, message) {
    if (!condition) throw new Error(message);
  }

  function context(extra = {}) {
    const request = unreportedRequest.newContext({
      ...extra, ignoreHTTPSErrors, maxRedirects: 0,
    });
    contexts.push(request);
    return request;
  }

  const admin = context();
  const anonymous = context();
  const agentHeaders = () => adminHeaders(adminToken, AGENT_VERSION);
  const userHeaders = () => adminHeaders(adminToken, {
    "Accept-API-Version": "protocol=2.1,resource=3.0",
  });
  const tokenHeaders = () => ({ iPlanetDirectoryPro: adminToken });
  const ownsClient = (record) =>
    record?._id === id && clientNames(record).includes(marker);
  const ownsUser = (record) =>
    record?._id === ownerName && [record.cn].flat().includes(marker);

  async function attempt(label, operation) {
    try {
      return await operation();
    } catch (error) {
      failures.push(label + ": " + error.message);
      return undefined;
    }
  }

  const read = (url, headers) => readFixtureRecord(admin, url, { headers });

  async function collection(url, headers, params) {
    const response = await admin.get(url, { headers, params });
    requireStatus(response, 200, "Read fixture collection");
    const body = await response.json();
    check(isCompleteCollection(body), "Fixture collection must be complete");
    return body.result;
  }

  async function clients() {
    const rows = await collection(clientsUrl, agentHeaders(), {
      _queryFilter: "true",
    });
    return rows.filter((row) =>
      row._id === id || clientNames(row).includes(marker));
  }

  async function users() {
    return collection(usersUrl, userHeaders(), {
      _queryFilter: `uid eq "${ownerName}"`,
      _fields: "_id,uid,cn",
    });
  }

  async function inspectRecord(label, url, headers, owns, lookup) {
    const observed = await attempt(label + " ownership read", async () => {
      const response = await read(url, headers);
      if (response.status() === 404) return { status: 404 };
      requireStatus(response, 200, label + " ownership read");
      const record = await response.json();
      check(isJsonObject(record), "Expected a JSON object");
      return { status: 200, record };
    });
    const matches = await attempt(label + " collection read", lookup);
    if ((observed?.status === 200 && !owns(observed.record))
        || matches?.some((record) => !owns(record))) {
      failures.push(label + ": foreign record preserved");
      return "foreign";
    }
    if (observed?.status === 404 && matches?.length === 0) return "absent";
    if (observed?.status === 200 || matches?.length) {
      confirmed.add(url);
      if (observed?.status === 404) {
        failures.push(label + ": direct read falsely reported absence");
      }
      if (observed?.status === 200 && matches?.length === 0) {
        failures.push(label + ": collection omitted an existing record");
      }
      return "owned";
    }
    return "unresolved";
  }

  async function eraseRecord(label, url, headers, owns, lookup) {
    const first = await inspectRecord(label, url, headers, owns, lookup);
    if (first === "absent") return true;
    if (first === "foreign") return false;
    if (first === "unresolved" && !confirmed.has(url)) {
      failures.push(label + ": ownership could not be confirmed");
      return false;
    }

    for (let index = 0; index < 2; index++) {
      if (index === 1) {
        const current = await inspectRecord(label, url, headers, owns, lookup);
        if (current === "absent") return true;
        if (current !== "owned") {
          failures.push(label + ": retry requires current ownership");
          return false;
        }
      }
      let deletion;
      try {
        deletion = await admin.delete(url, { headers });
      } catch {
        deletion = undefined;
      }
      const absent = await attempt(label + " absence verification", async () => {
        const response = await read(url, headers);
        const remaining = await lookup();
        return response.status() === 404 && remaining.length === 0;
      });
      if (absent === true) {
        check(!deletion || deletion.ok() || isTransientFailure(deletion),
          label + ": deletion was rejected");
        return true;
      }
      if (!isTransientFailure(deletion) || index === 1) {
        failures.push(label + ": deletion could not be verified");
        return false;
      }
    }
  }

  async function validate(token) {
    const response = await anonymous.post(
      `${OPENAM_BASE}/json/sessions/${encodeURIComponent(token)}?_action=validate`,
      {
        headers: {
          "Content-Type": "application/json",
          "Accept-API-Version": "protocol=1.0,resource=1.2",
        },
        data: {},
      });
    requireStatus(response, 200, "Validate fixture session");
    const body = await response.json();
    check(isJsonObject(body) && typeof body.valid === "boolean",
      "Session validity must be boolean");
    return body;
  }

  async function logout(token, uid, expectedRealm) {
    if (!token) return true;
    for (let index = 0; index < 2; index++) {
      const session = await validate(token);
      if (!session.valid) return true;
      check(session.uid === uid && session.realm === expectedRealm, "Session ownership mismatch");
      let response;
      try {
        response = await anonymous.post(
          OPENAM_BASE + "/json/sessions/?_action=logout",
          {
            headers: {
              iPlanetDirectoryPro: token,
              "Accept-API-Version": "protocol=1.0,resource=1.2",
            },
          });
      } catch {
        response = undefined;
      }
      if (!(await validate(token)).valid) {
        check(!response || response.ok() || isTransientFailure(response),
          "Session logout was rejected");
        return true;
      }
      check(index === 0 && isTransientFailure(response),
        "Session logout could not be verified");
    }
  }

  function session() {
    return ownerSession ??= createOwnerSession();
  }

  async function createOwnerSession() {
    ownerAttempted = true;
    const created = await admin.post(usersUrl + "?_action=create", {
      headers: userHeaders(),
      data: {
        username: ownerName, userpassword: secret,
        cn: marker, sn: "Authorize",
      },
    });
    check(created.ok(), "Create authorize resource owner failed");
    const record = await read(ownerUrl, userHeaders());
    requireStatus(record, 200, "Read authorize resource owner");
    check(ownsUser(await record.json()), "Resource owner marker mismatch");
    confirmed.add(ownerUrl);
    ownerToken = await getAuthToken(context(), ownerName, secret, realm && `${realm.configUrl}/authenticate`);
    check(nonemptyString(ownerToken), "Resource-owner session is missing");
    const identity = await validate(ownerToken);
    const ownsSession = identity.uid === ownerName && identity.realm === realmPath;
    if (identity.valid && !ownsSession) ownerToken = undefined;
    check(identity.valid && ownsSession, "Resource-owner session has an unexpected identity or realm");
    return context({
      storageState: {
        cookies: [{
          name: "iPlanetDirectoryPro", value: ownerToken,
          domain: new URL(OPENAM_BASE).hostname,
          path: "/", expires: -1, httpOnly: false,
          secure: false, sameSite: "Lax",
        }],
        origins: [],
      },
    });
  }

  function trackCode(code) {
    if (nonemptyString(code)) codes.add(code);
  }

  async function capture(response) {
    let { text, validUrls } = await captureAuthorizationResponseCodes(response, trackCode);
    if (/<(?:form|input)\b/i.test(text)) {
      htmlContext ??= browser.newContext({ javaScriptEnabled: false, ignoreHTTPSErrors });
      const page = await (await htmlContext).newPage();
      try {
        await page.route("**/*", (route) => route.abort());
        await page.setContent(text);
        const parsed = await page.evaluate(() => ({
          codes: Array.from(document.querySelectorAll('input[name="code"]'),
            (input) => input.value),
          forms: Array.from(document.forms, (form) => ({
            method: form.method,
            action: form.getAttribute("action"),
            inputs: Array.from(form.querySelectorAll("input"), (input) => ({
              name: input.name, value: input.value, type: input.type,
            })),
          })),
        }));
        documents.set(response, parsed.forms);
        parsed.codes.forEach(trackCode);
        for (const form of parsed.forms) {
          if (form.action && !captureAuthorizationCodesInUrl(form.action, trackCode)) validUrls = false;
        }
      } finally {
        await page.close();
      }
    }
    check(validUrls, "Authorization response contains an invalid URL");
    return response;
  }

  try {
    adminToken = realm?.getAdminToken() ?? await runClientSetup(admin, "Authenticate administrator",
      (request) => getAdminToken(request));
    check(nonemptyString(adminToken), "Administrator session is missing");
    if (!realm) {
      await runClientSetup(admin, "Ensure authorize provider",
        (request) => ensureProviderConfig(adminToken, request));
    }
    const config = await admin.get(providerUrl, { headers: adminHeaders(adminToken, CONFIG_VERSION) });
    requireStatus(config, 200, "Read authorize provider");
    provider = await config.json();

    clientAttempted = true;
    realm?.trackClient(id);
    await runClientSetup(admin, "Write authorize client",
      (request) => ensureClient(adminToken, request, id, {
        userpassword: secret,
        [CLIENT_NAME]: ["[0]=" + marker],
        [CLIENT_ATTR + "clientType"]: "Confidential",
        [CLIENT_ATTR + "redirectionURIs"]: ["[0]=" + REDIRECT_URI],
        [CLIENT_ATTR + "scopes"]: ["[0]=openid", "[1]=profile"],
        [CLIENT_ATTR + "defaultScopes"]: ["[0]=openid", "[1]=profile"],
        [CLIENT_ATTR + "grantTypes"]: ["[0]=authorization_code"],
        [CLIENT_ATTR + "responseTypes"]: ["[0]=code"],
        [CLIENT_ATTR + "tokenEndPointAuthMethod"]: "client_secret_basic",
        isConsentImplied: consentImplied,
        sunIdentityServerDeviceStatus: "Active",
      }, clientsUrl));
    const written = await read(clientUrl, agentHeaders());
    requireStatus(written, 200, "Read authorize client");
    check(ownsClient(await written.json()), "Authorize client marker mismatch");
    confirmed.add(clientUrl);

    const { challenge } = await pkce();
    function url(parameters = {}) {
      const params = new URLSearchParams({
        response_type: "code", client_id: id, redirect_uri: REDIRECT_URI,
        scope: "openid profile", state, nonce,
        code_challenge: challenge, code_challenge_method: "S256",
        ...parameters,
      });
      return realm ? realm.endpoint("query", "/authorize", params)
        : `${OPENAM_BASE}/oauth2/authorize?${params}`;
    }
    await run({
      id, ownerName, state, nonce, provider, url, session,
      issuer: realm?.oauthUrl ?? `${OPENAM_BASE}/oauth2`,
      forms: (response) => documents.get(response) ?? [],
      get: async (parameters = {}, authenticated = false) => {
        const request = authenticated ? await session() : anonymous;
        authorizeAttempted = true;
        return capture(await request.get(url(parameters)));
      },
      approve: async (parameters, csrf) => {
        const request = await session();
        authorizeAttempted = true;
        return capture(await request.post(url(parameters), {
          form: { decision: "allow", save_consent: "on", csrf },
        }));
      },
      validateSession: async () => {
        check(nonemptyString(ownerToken), "No resource-owner session to validate");
        return validate(ownerToken);
      },
      readOwner: async (attribute) => {
        const response = await admin.get(ownerUrl, {
          headers: userHeaders(), params: { _fields: attribute },
        });
        requireStatus(response, 200, "Read resource-owner profile");
        return response.json();
      },
    });
  } catch (error) {
    primaryError = error;
    throw error;
  } finally {
    let tokensCleared = true;
    if (adminToken && authorizeAttempted) {
      for (const code of codes) {
        const removed = await attempt("Remove authorization code",
          () => eraseAuthorizationCode(admin, tokenHeaders(), code, codeOwner));
        if (removed !== true) tokensCleared = false;
      }
      // Check the empty postcondition only after every captured code was removed.
      if (tokensCleared) {
        const empty = await attempt("Verify authorization-code collection empty",
          async () => {
            const rows = await collection(CTS_OAUTH2_TOKENS, tokenHeaders(), {
              _queryId: `userName=${ownerName},clientID=${id},realm=${realmPath}`,
            });
            check(rows.length === 0, "Authorization-code collection is not empty");
            return true;
          });
        tokensCleared = empty === true;
      }
    }
    const ownerLoggedOut = await attempt("Logout resource owner", () => logout(ownerToken, ownerName, realmPath));
    if (adminToken && tokensCleared) {
      const clientRemoved = !clientAttempted || await attempt("Remove authorize client", () =>
        eraseRecord("Authorize client", clientUrl, agentHeaders(), ownsClient, clients));
      const ownerRemoved = !ownerAttempted || (ownerLoggedOut && await attempt("Remove authorize owner", () =>
        eraseRecord("Authorize owner", ownerUrl, userHeaders(), ownsUser, users)));
      if (clientRemoved && ownerRemoved && ownerLoggedOut) realm?.releaseClient(id);
    } else if (adminToken && (clientAttempted || ownerAttempted)) {
      failures.push("Dependent records retained for unresolved token cleanup");
    }
    if (!realm) await attempt("Logout administrator", () => logout(adminToken, ADMIN_USER, "/"));
    const inertContext = await htmlContext?.catch(() => undefined);
    if (inertContext) {
      await attempt("Close inert HTML context", () => inertContext.close());
    }
    for (const request of contexts) {
      await attempt("Dispose authorize context", () => request.dispose());
    }
    if (failures.length) {
      throw new Error("Authorize fixture cleanup failed:\n" + failures.join("\n"),
        { cause: primaryError });
    }
  }
}

/**
 * A Playwright request context whose cookie jar holds the given session, and nothing else.
 *
 * On /oauth2/authorize the `iPlanetDirectoryPro` HEADER does not authenticate -- only the COOKIE does.
 */
export function sessionContext(apiRequest, ssoToken, extraCookies = []) {
  const domain = new URL(OPENAM_BASE).hostname;
  return apiRequest.newContext({
    ignoreHTTPSErrors: true,
    storageState: {
      cookies: [{ name: "iPlanetDirectoryPro", value: ssoToken }, ...extraCookies].map((cookie) => ({
        ...cookie, domain, path: "/", expires: -1, httpOnly: false, secure: false, sameSite: "Lax",
      })),
      origins: [],
    },
  });
}

/**
 * Runs a full authorization_code + PKCE exchange.
 *
 * Returns `{code, tokens}`: the authorization code the authorize step issued, and the token response. The code
 * is kept apart from the token response so a caller can compare that response's member set whole.
 *
 * @param context a request context whose jar carries the resource owner's session
 */
export async function authorizationCodeTokens(context, { clientId, clientSecret, scope, nonce } = {}) {
  const { verifier, challenge } = await pkce();
  const params = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: REDIRECT_URI,
    scope,
    state: "fixture-state",
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  if (nonce) params.set("nonce", nonce);

  const authorize = await context.get(`${OPENAM_BASE}/oauth2/authorize?${params}`, { maxRedirects: 0 });
  if (authorize.status() !== 302) {
    throw new Error(`authorize did not redirect: ${authorize.status()} ${await authorize.text()}`);
  }
  // An authorize-side error is a 302 too: to redirect_uri?error=... or to the login page. Report its Location
  // here; without a code the token endpoint would only answer invalid_grant, which hides the cause.
  const location = authorize.headers()["location"];
  const code = new URL(location, OPENAM_BASE).searchParams.get("code");
  if (!code) {
    throw new Error(`authorize redirected without a code: ${location}`);
  }

  const token = await context.post(`${OPENAM_BASE}/oauth2/access_token`, {
    headers: { Authorization: basicAuth(clientId, clientSecret) },
    form: { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: verifier },
  });
  if (!token.ok()) {
    throw new Error(`token exchange failed: ${token.status()} ${await token.text()}`);
  }
  return { code, tokens: await token.json() };
}

/** A token for the given resource-server client at the requested scope, via the ROPC grant. */
async function resourceServerToken(request, clientId, username, password, scope) {
  const response = await request.post(`${OPENAM_BASE}/oauth2/access_token`, {
    headers: { Authorization: basicAuth(clientId, RS_CLIENT_SECRET) },
    form: { grant_type: "password", username, password, scope },
  });
  if (!response.ok()) {
    throw new Error(`${scope} token request failed: ${response.status()} ${await response.text()}`);
  }
  return (await response.json()).access_token;
}

/** Protection API token -- what a resource server presents to /oauth2/resource_set and /uma/permission_request. */
export async function protectionApiToken(request, clientId, username, password) {
  return resourceServerToken(request, clientId, username, password, "uma_protection");
}

/** Authorization API token -- what a requesting party presents to /uma/authz_request. */
export async function authorizationApiToken(request, clientId, username, password) {
  return resourceServerToken(request, clientId, username, password, "uma_authorization");
}

