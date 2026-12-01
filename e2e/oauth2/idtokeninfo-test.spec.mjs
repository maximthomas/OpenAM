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

import { expect, test } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { pkce, REDIRECT_URI, withIntrospectionClient, withRealmProvider } from "../common/oauth2-fixtures.mjs";

const UNSUPPORTED_ALGORITHM = "unsupported id_token_signed_response_alg";
const UNSUPPORTED_REGISTRATION = "not-a-signing-algorithm";

function nonemptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

async function readJson(response, operation) {
  return response.json().catch(() => {
    throw new Error(operation + " returned invalid JSON (HTTP " + response.status() + ")");
  });
}

async function issueIdToken(realm, session, client, nonce, authentication) {
  const state = randomUUID();
  const { verifier, challenge } = await pkce();
  const authorize = await session.get(realm.oauthUrl + "/authorize", {
    params: {
      response_type: "code", client_id: client.id, redirect_uri: REDIRECT_URI, scope: "openid",
      state, nonce, code_challenge: challenge, code_challenge_method: "S256",
    },
  });
  expect(authorize.status(), "Authorization returns a direct code redirect").toBe(302);
  let location;
  try { location = new URL(authorize.headers().location); }
  catch { throw new Error("Authorization returned a missing or malformed redirect"); }
  const code = location.searchParams.get("code");
  expect(location.searchParams.get("state") === state, "Authorization preserves state").toBe(true);
  location.search = "";
  expect(location.href === REDIRECT_URI, "Authorization uses the registered redirect URI").toBe(true);
  expect(nonemptyString(code), "Authorization issues a nonempty code").toBe(true);

  const response = await client.request.post(realm.oauthUrl + "/access_token", {
    headers: authentication.headers,
    form: { ...authentication.form, grant_type: "authorization_code", code,
      redirect_uri: REDIRECT_URI, code_verifier: verifier },
  });
  const tokens = await readJson(response, "Code exchange");
  const { accessToken, refreshToken } = client.adoptTokens(tokens);
  expect(response.status(), "Code exchange returns the direct response").toBe(200);
  expect(nonemptyString(accessToken), "Code exchange issues a nonempty access token").toBe(true);
  expect(nonemptyString(refreshToken), "Code exchange issues a nonempty refresh token").toBe(true);
  const idToken = tokens?.id_token;
  expect(nonemptyString(idToken), "Code exchange issues a nonempty ID token").toBe(true);
  const parts = idToken.split(".");
  expect(parts.length, "Issued ID token has three segments").toBe(3);
  let header;
  try { header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")); }
  catch { throw new Error("Issued ID token has an invalid JWT header"); }
  expect(header?.alg === "HS256", "Issued ID token uses HS256").toBe(true);
  return idToken;
}

async function discoverTokenEndpoint(realm, request) {
  const response = await request.get(realm.oauthUrl + "/.well-known/openid-configuration");
  expect(response.status(), "Read realm OIDC discovery").toBe(200);
  const discovery = await readJson(response, "Read realm OIDC discovery");
  expect(discovery?.issuer === realm.oauthUrl, "Discovery advertises this realm issuer").toBe(true);
  expect(discovery?.token_endpoint === realm.oauthUrl + "/access_token",
    "Discovery advertises this realm token endpoint").toBe(true);
  return discovery.token_endpoint;
}

async function withIdToken({ ignoreHTTPSErrors, clientAssertionAlgorithm, authenticationEnabled = true }, run) {
  const advancedOIDCConfig = { storeOpsTokens: false };
  if (!authenticationEnabled) advancedOIDCConfig.idTokenInfoClientAuthenticationEnabled = false;
  await withRealmProvider({
    ignoreHTTPSErrors,
    providerConfig: {
      advancedOIDCConfig,
      coreOAuth2Config: { issueRefreshToken: true },
    },
  }, async (realm) => {
    await realm.bootstrapAgentService();
    const owner = await realm.createUser();
    const session = await realm.createSession(owner);
    await withIntrospectionClient({
      ignoreHTTPSErrors, realm, prefix: "s7-pr07",
      expectedIdTokenInfoClientAuthentication: authenticationEnabled,
      ...(clientAssertionAlgorithm && { tokenEndpointAuthMethod: "private_key_jwt", clientAssertionAlgorithm }),
      additionalGrantTypes: ["authorization_code", "refresh_token"],
      allowedScopes: ["openid"],
      clientData: {
        "com.forgerock.openam.oauth2provider.redirectionURIs": ["[0]=" + REDIRECT_URI],
        "com.forgerock.openam.oauth2provider.responseTypes": ["[0]=code"],
        "com.forgerock.openam.oauth2provider.idTokenSignedResponseAlg": "HS256",
        isConsentImplied: true,
      },
    }, async (client) => {
      const nonce = randomUUID();
      const tokenEndpoint = clientAssertionAlgorithm && await discoverTokenEndpoint(realm, client.request);
      const authentication = tokenEndpoint
        ? { form: client.clientAssertionForm(tokenEndpoint) }
        : { headers: client.credentials };
      const idToken = await issueIdToken(realm, session, client, nonce, authentication);
      await run({
        client, tokenEndpoint,
        async idTokenInfo({ headers, form } = {}) {
          return client.request.post(realm.oauthUrl + "/idtokeninfo", {
            headers, form: { ...form, id_token: idToken },
          });
        },
        claims: { iss: realm.oauthUrl, aud: client.id, sub: owner.username, nonce, tokenName: "id_token" },
      });
    });
  });
}

function expectCacheHeaders(response, operation) {
  const headers = response.headers();
  expect(headers["cache-control"] === undefined, operation + " omits Cache-Control").toBe(true);
  expect(headers.pragma === undefined, operation + " omits Pragma").toBe(true);
}

async function expectClaims(response, claims, operation) {
  expect(response.status(), operation).toBe(200);
  expect(response.headers()["content-type"] === "application/json;charset=UTF-8",
    operation + " returns JSON with UTF-8 charset").toBe(true);
  expectCacheHeaders(response, operation);
  const body = await readJson(response, operation);
  for (const [name, value] of Object.entries(claims)) {
    expect(isDeepStrictEqual(body?.[name], value), operation + " preserves the " + name + " claim").toBe(true);
  }
}

async function expectError(response, error, description, operation) {
  expect(response.status(), operation).toBe(400);
  expect(response.headers()["content-type"] === "application/json", operation + " returns JSON").toBe(true);
  expectCacheHeaders(response, operation);
  const body = await readJson(response, operation);
  expect(isDeepStrictEqual(body, { error, error_description: description }),
    operation + " returns the expected OAuth2 error").toBe(true);
}

async function expectInvalidClient(response, operation) {
  await expectError(response, "invalid_client", "no registered client matches audience of id_token", operation);
  expect(response.headers()["www-authenticate"] === undefined, operation + " omits WWW-Authenticate").toBe(true);
}

test("accepts a mixed-case registered ID token algorithm", async ({ ignoreHTTPSErrors }) => {
  await withIdToken({ ignoreHTTPSErrors }, async ({ client, idTokenInfo, claims }) => {
    const auth = { headers: client.credentials };
    await expectClaims(await idTokenInfo(auth), claims, "Validate ID token with HS256 registration");

    await client.setIdTokenSignedResponseAlgorithm(UNSUPPORTED_REGISTRATION);
    await expectError(await idTokenInfo(auth), "bad_request", UNSUPPORTED_ALGORITHM,
      "Reject ID token with unsupported registration");

    await client.setIdTokenSignedResponseAlgorithm("Hs256");
    await expectClaims(await idTokenInfo(auth), claims, "Validate ID token with Hs256 registration");
  });
});

test("rejects an unsupported registered ID token algorithm", async ({ ignoreHTTPSErrors }) => {
  await withIdToken({ ignoreHTTPSErrors }, async ({ client, idTokenInfo, claims }) => {
    const auth = { headers: client.credentials };
    await expectClaims(await idTokenInfo(auth), claims, "Validate ID token with HS256 registration");

    await client.setIdTokenSignedResponseAlgorithm(UNSUPPORTED_REGISTRATION);
    await expectError(await idTokenInfo(auth), "bad_request", UNSUPPORTED_ALGORITHM,
      "Reject ID token with unsupported registration");
  });
});

test("rejects an ID token after its registered algorithm changes", async ({ ignoreHTTPSErrors }) => {
  await withIdToken({ ignoreHTTPSErrors }, async ({ client, idTokenInfo, claims }) => {
    const auth = { headers: client.credentials };
    await expectClaims(await idTokenInfo(auth), claims, "Validate ID token with HS256 registration");

    await client.setIdTokenSignedResponseAlgorithm("HS384");
    await expectError(await idTokenInfo(auth), "bad_request", "invalid id_token",
      "Reject ID token with mismatched registration");
  });
});

test("authenticates idtokeninfo with form credentials", async ({ ignoreHTTPSErrors }) => {
  await withIdToken({ ignoreHTTPSErrors }, async ({ client, idTokenInfo, claims }) => {
    const form = client.clientSecretPost();
    await expectClaims(await idTokenInfo({ form }), claims, "Validate ID token with form credentials");
    await expectInvalidClient(await idTokenInfo({ form: { ...form, client_secret: randomUUID() } }),
      "Reject an incorrect form secret");
    await expectInvalidClient(await idTokenInfo(), "Reject missing client credentials");
  });
});

test("validates an RSA client assertion for idtokeninfo", async ({ ignoreHTTPSErrors }) => {
  await withIdToken({ ignoreHTTPSErrors, clientAssertionAlgorithm: "RS256" },
    async ({ client, idTokenInfo, claims, tokenEndpoint }) => {
      const assertion = client.clientAssertionForm(tokenEndpoint);
      await expectClaims(await idTokenInfo({ form: assertion }), claims, "Validate ID token with an RSA assertion");

      const wrongAudience = client.clientAssertionForm(client.oauthUrl + "/idtokeninfo");
      await expectInvalidClient(await idTokenInfo({ form: wrongAudience }), "Reject RSA assertion for idtokeninfo audience");

      const wrongIssuer = client.clientAssertionForm(tokenEndpoint, { issuer: "unregistered-" + randomUUID() });
      await expectInvalidClient(await idTokenInfo({ form: wrongIssuer }), "Reject RSA assertion with mismatched issuer");
    });
});

test("authenticates idtokeninfo with an HS256 client assertion", async ({ ignoreHTTPSErrors }) => {
  await withIdToken({ ignoreHTTPSErrors, clientAssertionAlgorithm: "HS256" },
    async ({ client, idTokenInfo, claims, tokenEndpoint }) => {
      const assertion = client.clientAssertionForm(tokenEndpoint);
      await expectClaims(await idTokenInfo({ form: assertion }), claims, "Validate ID token with an HS256 assertion");

      const invalid = client.clientAssertionForm(tokenEndpoint);
      const [header, payload, signature] = invalid.client_assertion.split(".");
      const signatureBytes = Buffer.from(signature, "base64url");
      signatureBytes[0] ^= 1;
      invalid.client_assertion = [header, payload, signatureBytes.toString("base64url")].join(".");
      await expectInvalidClient(await idTokenInfo({ form: invalid }), "Reject an invalid HS256 assertion signature");
    });
});

test("accepts an HMAC ID token without client credentials when authentication is disabled", async ({ ignoreHTTPSErrors }) => {
  await withIdToken({ ignoreHTTPSErrors, authenticationEnabled: false }, async ({ idTokenInfo, claims }) => {
    await expectClaims(await idTokenInfo(), claims, "Validate ID token without client credentials");
  });
});
