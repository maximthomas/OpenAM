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

import { createHash, randomBytes } from "node:crypto";
import { expect, test } from "@playwright/test";
import { OPENAM_BASE } from "../common/openam-commons.mjs";
import { REDIRECT_URI, withIntrospectionClient, withRealmProvider } from "../common/oauth2-fixtures.mjs";

test.use({ trace: "off", screenshot: "off" });

const OPENID_SCOPE = "openid";
const CLIENT_ATTR = "com.forgerock.openam.oauth2provider.";

async function withAuthorizeClient({ ignoreHTTPSErrors, providerConfig, isConsentImplied = false }, run) {
  await withRealmProvider({ ignoreHTTPSErrors, providerConfig }, async (realm) => {
    await realm.bootstrapAgentService();
    await withIntrospectionClient({
      ignoreHTTPSErrors,
      realm,
      prefix: "s7j1",
      additionalGrantTypes: ["authorization_code"],
      clientData: {
        [CLIENT_ATTR + "scopes"]: ["[0]=" + OPENID_SCOPE],
        [CLIENT_ATTR + "redirectionURIs"]: ["[0]=" + REDIRECT_URI],
        [CLIENT_ATTR + "responseTypes"]: ["[0]=code"],
        isConsentImplied,
      },
    }, (client) => run(realm, client));
  });
}

function authorizeParams(client, state, extra) {
  return new URLSearchParams({
    response_type: "code",
    client_id: client.id,
    redirect_uri: REDIRECT_URI,
    scope: OPENID_SCOPE,
    state,
    ...extra,
  });
}

async function discover(realm, client) {
  const response = await client.request.get(realm.endpoint("nested", "/.well-known/openid-configuration"), {
    maxRedirects: 0,
  });
  expect(response.status(), "Realm discovery returns the direct response").toBe(200);
  return readJson(response, "Realm discovery");
}

async function readJson(response, label) {
  try {
    return await response.json();
  } catch {
    throw new Error(label + " returned invalid JSON (HTTP " + response.status() + ")");
  }
}

function parsedUrl(value, label) {
  try {
    return new URL(value);
  } catch {
    throw new Error(label + " is missing or malformed");
  }
}

function sortedQuery(params) {
  const sorted = new URLSearchParams(params);
  sorted.sort();
  return sorted.toString();
}

function expectLoginRedirect(response, realm, params, label) {
  expect(response.status(), label + " returns the direct login redirect").toBe(301);
  const location = parsedUrl(response.headers().location, label + " Location");
  const expectedLogin = new URL(OPENAM_BASE + "/UI/Login");
  expect(location.origin === expectedLogin.origin && location.pathname === expectedLogin.pathname,
    label + " targets /UI/Login").toBe(true);
  const realms = location.searchParams.getAll("realm");
  expect(realms.length === 1 && realms[0] === "/" + realm.name, label + " preserves the realm").toBe(true);
  const targets = location.searchParams.getAll("goto");
  expect(targets.length, label + " includes one goto").toBe(1);
  const goto = parsedUrl(targets[0], label + " goto");
  expect(goto.origin + goto.pathname === realm.endpoint("nested", "/authorize"), label + " goto targets /authorize")
    .toBe(true);
  expect(sortedQuery(goto.searchParams) === sortedQuery(params), label + " goto preserves all authorize parameters")
    .toBe(true);
  return location.searchParams;
}

test("acr_values selects the first supported login chain", async ({ ignoreHTTPSErrors }) => {
  const providerConfig = {
    advancedOIDCConfig: {
      loaMapping: { "s7-first": "ldapService", "s7-second": "amsterService" },
    },
  };

  await withAuthorizeClient({ ignoreHTTPSErrors, providerConfig }, async (realm, client) => {
    const discovery = await discover(realm, client);
    const supported = discovery?.acr_values_supported;
    expect(Array.isArray(supported) && supported.includes("s7-first") && supported.includes("s7-second"),
      "Discovery advertises both configured ACR values").toBe(true);

    const cases = [
      { acr: "s7-unknown s7-first s7-second", services: ["ldapService"] },
      { acr: "s7-unknown s7-second s7-first", services: ["amsterService"] },
      { acr: "s7-unknown", services: [] },
    ];
    for (const { acr, services } of cases) {
      const label = "acr_values=" + acr;
      const params = authorizeParams(client, "acr-login", { acr_values: acr });
      const response = await client.request.get(realm.endpoint("nested", "/authorize", params), { maxRedirects: 0 });
      const login = expectLoginRedirect(response, realm, params, label);
      const headers = response.headers();
      expect(headers["cache-control"] === "no-store", label + " returns Cache-Control: no-store").toBe(true);
      expect(headers.pragma === "no-cache", label + " returns Pragma: no-cache").toBe(true);
      const actualServices = login.getAll("service");
      expect(actualServices.length === services.length && actualServices.every((service, i) => service === services[i]),
        label + " selects the expected login service").toBe(true);
      expect(login.has("module"), label + " omits the login module").toBe(false);
    }
  });
});

const CLAIMS_ENABLED = { advancedOIDCConfig: { claimsParameterSupported: true } };
const MALFORMED_CLAIMS = "{";

async function expectClaimsSupport(realm, client, supported) {
  const discovery = await discover(realm, client);
  expect(discovery?.claims_parameter_supported === supported,
    "Discovery reports claims_parameter_supported=" + supported).toBe(true);
  return discovery;
}

function expectCallback(response, label) {
  expect(response.status(), label + " returns the direct callback redirect").toBe(302);
  const location = parsedUrl(response.headers().location, label + " Location");
  expect(location.origin + location.pathname === REDIRECT_URI, label + " targets the registered callback").toBe(true);
  expect(location.hash === "", label + " has no fragment").toBe(true);
  return location.searchParams;
}

function expectQuery(query, fields, label) {
  const keys = Object.keys(fields);
  expect([...query].length === keys.length && keys.every((key) => query.getAll(key).length === 1),
    label + " returns exactly the expected query fields").toBe(true);
  for (const [key, expected] of Object.entries(fields)) {
    expect(query.get(key) === expected, label + " preserves query " + key).toBe(true);
  }
}

function nonempty(value) {
  return typeof value === "string" && value.trim().length > 0;
}

async function authorizeCode(realm, client, session, { state, claims, issuer, label }) {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const params = authorizeParams(client, state, {
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  if (claims !== undefined) params.set("claims", claims);

  const response = await session.get(realm.endpoint("nested", "/authorize", params), { maxRedirects: 0 });
  const callback = expectCallback(response, label);
  const code = callback.get("code");
  expect(nonempty(code), label + " issues a nonempty code").toBe(true);
  expectQuery(callback, { code, state, scope: OPENID_SCOPE, client_id: client.id, iss: issuer }, label);
  return { code, verifier };
}

async function exchangeCode(realm, client, { code, verifier }, label) {
  const response = await client.request.post(realm.endpoint("nested", "/access_token"), {
    maxRedirects: 0,
    headers: client.credentials,
    form: { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: verifier },
  });
  const body = await response.json().catch(() => undefined);
  const { accessToken, refreshToken } = client.adoptTokens(body);
  expect(response.status(), label + " code exchange returns the direct response").toBe(200);
  expect(nonempty(accessToken), label + " code exchange issues an access token").toBe(true);
  expect(nonempty(refreshToken), label + " code exchange issues a refresh token").toBe(true);
  expect(nonempty(body?.id_token), label + " code exchange issues an ID token").toBe(true);
  expect(body?.scope === OPENID_SCOPE, label + " code exchange reports only openid scope").toBe(true);
  return accessToken;
}

async function readUserInfo(realm, client, accessToken, owner, label) {
  const token = await client.introspect(accessToken, "access_token", "POST",
    label + " access token introspection", realm.endpoint("nested", "/introspect"));
  expect(token?.active === true, label + " access token is active").toBe(true);
  expect(token?.scope === OPENID_SCOPE, label + " access token has only openid scope in introspection").toBe(true);

  const response = await client.request.get(realm.endpoint("nested", "/userinfo"), {
    maxRedirects: 0,
    headers: { Authorization: "Bearer " + accessToken },
  });
  expect(response.status(), label + " Bearer UserInfo returns the direct response").toBe(200);
  const userInfo = await readJson(response, label + " UserInfo");
  expect(userInfo?.sub === owner.username, label + " UserInfo identifies the resource owner").toBe(true);
  return userInfo;
}

test("claims requests given_name without the profile scope", async ({ ignoreHTTPSErrors }) => {
  await withAuthorizeClient({
    ignoreHTTPSErrors,
    providerConfig: {
      ...CLAIMS_ENABLED,
      coreOIDCConfig: { supportedClaims: ["given_name"] },
    },
    isConsentImplied: true,
  }, async (realm, client) => {
    const { issuer } = await expectClaimsSupport(realm, client, true);
    expect(nonempty(issuer), "Discovery advertises a nonempty issuer").toBe(true);
    expect(parsedUrl(issuer, "Discovery issuer").href === new URL(realm.oauthUrl).href,
      "Discovery issuer identifies the realm").toBe(true);
    const owner = await realm.createUser();
    const session = await realm.createSession(owner);

    const withClaims = "With claims";
    const withoutClaims = "Without claims";
    const requested = await authorizeCode(realm, client, session, {
      state: "claims-requested",
      claims: JSON.stringify({ userinfo: { given_name: null } }),
      issuer,
      label: withClaims,
    });
    const control = await authorizeCode(realm, client, session, {
      state: "claims-omitted",
      issuer,
      label: withoutClaims,
    });
    expect(requested.code === control.code, "Authorize issues distinct codes").toBe(false);
    expect(requested.verifier === control.verifier, "Authorize requests use distinct PKCE verifiers").toBe(false);

    const requestedToken = await exchangeCode(realm, client, requested, withClaims);
    const controlToken = await exchangeCode(realm, client, control, withoutClaims);
    expect(requestedToken === controlToken, "Code exchanges issue distinct access tokens").toBe(false);

    const requestedInfo = await readUserInfo(realm, client, requestedToken, owner, withClaims);
    const controlInfo = await readUserInfo(realm, client, controlToken, owner, withoutClaims);
    expect(requestedInfo.given_name === "Realm", "Requested UserInfo contains given_name").toBe(true);
    expect(Object.hasOwn(controlInfo, "given_name"), "Control UserInfo omits given_name").toBe(false);
  });
});

test("claims rejects malformed JSON when enabled", async ({ ignoreHTTPSErrors }) => {
  await withAuthorizeClient({ ignoreHTTPSErrors, providerConfig: CLAIMS_ENABLED }, async (realm, client) => {
    await expectClaimsSupport(realm, client, true);
    const state = "claims-malformed-enabled";
    const params = authorizeParams(client, state, { claims: MALFORMED_CLAIMS });
    const response = await client.request.get(realm.endpoint("nested", "/authorize", params), { maxRedirects: 0 });
    const label = "Malformed claims";
    const callback = expectCallback(response, label);
    // The target OIDC error for malformed claims is invalid_request. Restlet returns bad_request.
    expectQuery(callback, {
      error: "bad_request",
      error_description: "Invalid JSON in supplied claims parameter.",
      state,
    }, label);
  });
});

test("claims is ignored when disabled by default", async ({ ignoreHTTPSErrors }) => {
  await withAuthorizeClient({ ignoreHTTPSErrors }, async (realm, client) => {
    await expectClaimsSupport(realm, client, false);
    const params = authorizeParams(client, "claims-malformed-disabled", { claims: MALFORMED_CLAIMS });
    const response = await client.request.get(realm.endpoint("nested", "/authorize", params), { maxRedirects: 0 });
    expectLoginRedirect(response, realm, params, "Claims disabled by default");
  });
});
