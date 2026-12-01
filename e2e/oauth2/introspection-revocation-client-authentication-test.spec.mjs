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
  SCOPE, basicAuth, isInactiveIntrospection, unreportedRequest, withIntrospectionClient,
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

function withClient(ignoreHTTPSErrors, options, run) {
  return withIntrospectionClient({
    ignoreHTTPSErrors,
    prefix: "s7-pr06",
    grantType: "client_credentials",
    ...options,
  }, run);
}

function post(request, endpoint, form, headers) {
  return request.post(endpoint, { form, headers, maxRedirects: 0 });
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
    const request = unreportedRequest.newContext({ ignoreHTTPSErrors });
    try {
      const response = await post(request, OPENAM_BASE + "/oauth2" + endpoint, { token: randomUUID() });
      await expectRejected(response, 400, AUTHENTICATION_ERROR, `Anonymous ${operation}`);
    } finally {
      await request.dispose();
    }
  });
}
