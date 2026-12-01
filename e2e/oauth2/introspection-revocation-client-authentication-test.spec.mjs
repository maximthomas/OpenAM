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

import { randomUUID } from "node:crypto";
import { expect, test } from "@playwright/test";
import {
  SCOPE, basicAuth, ensureRootOAuth2Provider, isInactiveIntrospection, unreportedRequest, withIntrospectionClient,
} from "../common/oauth2-fixtures.mjs";
import { OPENAM_BASE } from "../common/openam-commons.mjs";

test.use({ trace: "off", screenshot: "off" });

const ACCESS_TOKEN = "access_token";
const FORM_CLIENT = {
  tokenEndpointAuthMethod: "client_secret_basic",
  allowedScopes: [SCOPE, "openid"],
};
const AUTHENTICATION_ERROR = "Client authentication failed";
const BASIC_CHALLENGE = 'Basic realm="/"';

const IDENTITY_ERROR = "JWT 'iss' and 'sub' claims must be equal to the client_id";

const SIGNATURE_ERROR = "JWT is not valid";

function withClient(ignoreHTTPSErrors, options, run) {
  return withIntrospectionClient({
    ignoreHTTPSErrors,
    prefix: "s7-pr06",
    grantType: "client_credentials",
    cleanupWithBasicRevocation: true,
    ...options,
  }, run);
}

function jwtClient(clientAssertionAlgorithm) {
  return {
    tokenEndpointAuthMethod: "private_key_jwt",
    clientAssertionAlgorithm,
    allowedScopes: [SCOPE],
  };
}

async function discoverIntrospection(fixture) {
  const response = await fixture.request.get(fixture.oauthUrl + "/.well-known/openid-configuration");
  expectJson(response, 200, "OpenID Connect discovery");
  const metadata = await response.json();
  expect(metadata?.introspection_endpoint === fixture.oauthUrl + "/introspect",
    "Discovery advertises the introspection endpoint").toBe(true);
  return metadata;
}

function corruptSignature(form) {
  const [header, claims, encodedSignature] = form.client_assertion.split(".");
  const signature = Buffer.from(encodedSignature, "base64url");
  signature[0] ^= 1;
  return { ...form, client_assertion: `${header}.${claims}.${signature.toString("base64url")}` };
}

function post(request, endpoint, form, headers) {
  return request.post(endpoint, { form, headers, maxRedirects: 0 });
}

async function postWithoutCredentials(ignoreHTTPSErrors, endpoint, token) {
  const request = unreportedRequest.newContext({ ignoreHTTPSErrors });
  try {
    return await post(request, endpoint, { token });
  } finally {
    await request.dispose();
  }
}

async function isMissingRootProvider(response) {
  if (response.status() !== 404) return false;
  const body = await response.json().catch(() => undefined);
  return body?.error === "not_found" && body.error_description === "No OpenID Connect provider for realm /";
}

function expectJson(response, status, operation) {
  expect(response.status(), operation).toBe(status);
  const mediaType = response.headers()["content-type"]?.split(";")[0].trim().toLowerCase();
  expect(mediaType === "application/json", `${operation} returns application/json`).toBe(true);
}

async function endpointBody(response, status, operation, challenge) {
  expectJson(response, status, operation);
  const headers = response.headers();
  expect(headers["www-authenticate"] === challenge,
    `${operation} returns the expected WWW-Authenticate header`).toBe(true);
  expect(headers["cache-control"] === undefined, `${operation} omits Cache-Control`).toBe(true);
  expect(headers.pragma === undefined, `${operation} omits Pragma`).toBe(true);
  return response.json();
}

async function expectRejected(response, status, description, operation, challenge) {
  const body = await endpointBody(response, status, operation, challenge);
  expect(body?.error === "invalid_client", `${operation} returns invalid_client`).toBe(true);
  expect(body?.error_description === description, `${operation} returns the expected error description`).toBe(true);
}

function expectActive(body, fixture, operation) {
  expect(body?.active === true, `${operation} reports an active token`).toBe(true);
  expect(body.client_id === fixture.id, `${operation} identifies the test client`).toBe(true);
  expect(body.token_type === ACCESS_TOKEN, `${operation} identifies an access token`).toBe(true);
}

async function expectActiveViaBasic(fixture, token, operation) {
  const body = await fixture.introspect(token, ACCESS_TOKEN, "POST", operation);
  expectActive(body, fixture, operation);
}

async function prepareRevocation(fixture) {
  const { accessToken: control } = await fixture.issueTokens("client_credentials");
  // Both issuances already require a nonempty access token.
  expect(fixture.accessToken !== control, "Target and control tokens differ").toBe(true);
  await expectActiveViaBasic(fixture, fixture.accessToken, "Target before revocation");
  await expectActiveViaBasic(fixture, control, "Control before revocation");
  return control;
}

async function expectRevoked(response, fixture, control, operation) {
  const body = await endpointBody(response, 200, operation);
  const empty = body !== null && typeof body === "object" && !Array.isArray(body)
    && Object.keys(body).length === 0;
  expect(empty, `${operation} returns an empty JSON object`).toBe(true);
  const state = await fixture.introspect(fixture.accessToken, ACCESS_TOKEN, "POST", "Target after revocation");
  expect(isInactiveIntrospection(state), "Target after revocation reports exactly an inactive token").toBe(true);
  await expectActiveViaBasic(fixture, control, "Control after revocation");
}

test("introspects with form credentials and rejects invalid credentials", async ({ ignoreHTTPSErrors }) => {
  await withClient(ignoreHTTPSErrors, FORM_CLIENT, async (fixture) => {
    const endpoint = fixture.oauthUrl + "/introspect";
    const form = { token: fixture.accessToken, token_type_hint: ACCESS_TOKEN };
    const credentials = fixture.clientSecretPost();

    const valid = await post(fixture.request, endpoint, { ...form, ...credentials });
    const operation = "Introspection with form credentials";
    expectActive(await endpointBody(valid, 200, operation), fixture, operation);

    const invalidForm = await post(fixture.request, endpoint, {
      ...form, ...credentials, client_secret: "invalid-secret",
    });
    await expectRejected(invalidForm, 400, AUTHENTICATION_ERROR, "Introspection with invalid form secret");

    const invalidBasic = await post(fixture.request, endpoint, form, {
      Authorization: basicAuth(fixture.id, "invalid-secret"),
    });
    await expectRejected(
      invalidBasic, 401, AUTHENTICATION_ERROR,
      "Introspection with invalid Basic secret",
    );
  });
});

test("revokes with form credentials and preserves the token after rejected authentication", async ({ ignoreHTTPSErrors }) => {
  await withClient(ignoreHTTPSErrors, { ...FORM_CLIENT, allowInactiveBeforeCleanup: true }, async (fixture) => {
    const control = await prepareRevocation(fixture);
    const endpoint = fixture.oauthUrl + "/token/revoke";
    const form = { token: fixture.accessToken };
    const credentials = fixture.clientSecretPost();

    const anonymous = await postWithoutCredentials(ignoreHTTPSErrors, endpoint, fixture.accessToken);
    await expectRejected(anonymous, 400, AUTHENTICATION_ERROR, "Revocation without credentials for an active token");
    await expectActiveViaBasic(fixture, fixture.accessToken, "Target after missing credentials");

    const invalidForm = await post(fixture.request, endpoint, {
      ...form, ...credentials, client_secret: "invalid-secret",
    });
    await expectRejected(invalidForm, 400, AUTHENTICATION_ERROR, "Revocation with invalid form secret");
    await expectActiveViaBasic(fixture, fixture.accessToken, "Target after invalid form secret");

    const invalidBasic = await post(fixture.request, endpoint, form, {
      Authorization: basicAuth(fixture.id, "invalid-secret"),
    });
    await expectRejected(
      invalidBasic, 401, AUTHENTICATION_ERROR,
      "Revocation with invalid Basic secret",
      BASIC_CHALLENGE,
    );
    await expectActiveViaBasic(fixture, fixture.accessToken, "Target after invalid Basic secret");

    const valid = await post(fixture.request, endpoint, { ...form, ...credentials });
    await expectRevoked(valid, fixture, control, "Revocation with form credentials");
  });
});

for (const [endpoint, operation] of [
  ["/introspect", "introspection"],
  ["/token/revoke", "revocation"],
]) {
  test(`rejects ${operation} without client credentials`, async ({ ignoreHTTPSErrors }) => {
    const url = OPENAM_BASE + "/oauth2" + endpoint;
    const token = randomUUID();
    let response = await postWithoutCredentials(ignoreHTTPSErrors, url, token);
    // Restlet introspection resolves the provider before authenticating the client.
    if (endpoint === "/introspect" && await isMissingRootProvider(response)) {
      await ensureRootOAuth2Provider({ ignoreHTTPSErrors });
      response = await postWithoutCredentials(ignoreHTTPSErrors, url, token);
    }
    await expectRejected(response, 400, AUTHENTICATION_ERROR, `Anonymous ${operation}`);
  });
}

test("requires the introspection audience and matching client assertion identities", async ({ ignoreHTTPSErrors }) => {
  await withClient(ignoreHTTPSErrors, jwtClient("RS256"), async (fixture) => {
    const { introspection_endpoint: endpoint, token_endpoint: tokenEndpoint } = await discoverIntrospection(fixture);
    expect(tokenEndpoint === fixture.oauthUrl + "/access_token", "Discovery advertises the token endpoint").toBe(true);

    const form = { token: fixture.accessToken, token_type_hint: ACCESS_TOKEN };
    const valid = await post(fixture.request, endpoint, { ...form, ...fixture.clientAssertionForm(endpoint) });
    const operation = "Introspection with an RS256 assertion";
    expectActive(await endpointBody(valid, 200, operation), fixture, operation);

    const wrongAudience = await post(fixture.request, endpoint, {
      ...form, ...fixture.clientAssertionForm(tokenEndpoint),
    });
    await expectRejected(
      wrongAudience, 400, "Audience validation failed",
      "Introspection with the token endpoint audience",
    );

    const mismatched = await post(fixture.request, endpoint, {
      ...form, ...fixture.clientAssertionForm(endpoint, { issuer: fixture.id + "-issuer" }),
    });
    await expectRejected(
      mismatched, 400, IDENTITY_ERROR,
      "Introspection with mismatched assertion identities",
    );
  });
});

test("revokes with an RS256 assertion for a different endpoint and rejects mismatched identities", async ({ ignoreHTTPSErrors }) => {
  await withClient(ignoreHTTPSErrors, { ...jwtClient("RS256"), allowInactiveBeforeCleanup: true }, async (fixture) => {
    const control = await prepareRevocation(fixture);
    const endpoint = fixture.oauthUrl + "/token/revoke";
    const audience = fixture.oauthUrl + "/introspect";
    const form = { token: fixture.accessToken };

    const mismatched = await post(fixture.request, endpoint, {
      ...form, ...fixture.clientAssertionForm(audience, { issuer: fixture.id + "-issuer" }),
    });
    await expectRejected(
      mismatched, 400, IDENTITY_ERROR,
      "Revocation with mismatched assertion identities",
    );
    await expectActiveViaBasic(fixture, fixture.accessToken, "Target after mismatched assertion identities");

    // Restlet passes null for the revocation audience, so endpoint audience matching is skipped.
    // S11b will decide the target behavior when moving revocation off Restlet.
    const valid = await post(fixture.request, endpoint, { ...form, ...fixture.clientAssertionForm(audience) });
    await expectRevoked(valid, fixture, control, "Revocation with an RS256 introspection audience");
  });
});

test("introspects with HS256 and rejects an invalid signature", async ({ ignoreHTTPSErrors }) => {
  await withClient(ignoreHTTPSErrors, jwtClient("HS256"), async (fixture) => {
    const { introspection_endpoint: endpoint } = await discoverIntrospection(fixture);
    const form = { token: fixture.accessToken, token_type_hint: ACCESS_TOKEN };
    const valid = await post(fixture.request, endpoint, { ...form, ...fixture.clientAssertionForm(endpoint) });
    const operation = "Introspection with an HS256 assertion";
    expectActive(await endpointBody(valid, 200, operation), fixture, operation);

    const invalid = await post(fixture.request, endpoint, {
      ...form, ...corruptSignature(fixture.clientAssertionForm(endpoint)),
    });
    await expectRejected(invalid, 400, SIGNATURE_ERROR, "Introspection with an invalid HS256 signature");
  });
});

test("revokes with HS256 and preserves the token after an invalid signature", async ({ ignoreHTTPSErrors }) => {
  await withClient(ignoreHTTPSErrors, { ...jwtClient("HS256"), allowInactiveBeforeCleanup: true }, async (fixture) => {
    const control = await prepareRevocation(fixture);
    const endpoint = fixture.oauthUrl + "/token/revoke";
    const form = { token: fixture.accessToken };

    const invalid = await post(fixture.request, endpoint, {
      ...form, ...corruptSignature(fixture.clientAssertionForm(endpoint)),
    });
    await expectRejected(invalid, 400, SIGNATURE_ERROR, "Revocation with an invalid HS256 signature");
    await expectActiveViaBasic(fixture, fixture.accessToken, "Target after an invalid HS256 signature");

    const valid = await post(fixture.request, endpoint, { ...form, ...fixture.clientAssertionForm(endpoint) });
    await expectRevoked(valid, fixture, control, "Revocation with an HS256 assertion");
  });
});
