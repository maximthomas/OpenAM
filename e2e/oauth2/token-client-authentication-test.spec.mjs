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
import { SCOPE, isInactiveIntrospection, withIntrospectionClient } from "../common/oauth2-fixtures.mjs";

test.use({ trace: "off", screenshot: "off" });

const AUTH_METHODS = ["client_secret_post", "private_key_jwt"];
const BASIC_CHALLENGE = 'Basic realm="/"';
const METHOD_ERROR = "Invalid authentication method for accessing this endpoint.";

function withClient(ignoreHTTPSErrors, options, run) {
  return withIntrospectionClient({ ignoreHTTPSErrors, prefix: "s7-pr05", ...options }, run);
}

function expectJson(response, status, operation) {
  expect(response.status(), operation).toBe(status);
  const mediaType = response.headers()["content-type"]?.split(";")[0].trim().toLowerCase();
  expect(mediaType === "application/json", `${operation} returns JSON`).toBe(true);
}

function expectDirective(value, directive, operation) {
  const directives = value?.split(",").map((entry) => entry.trim().toLowerCase());
  expect(directives?.includes(directive) === true, operation).toBe(true);
}

function expectTokenResponse(response, status, operation) {
  expectJson(response, status, operation);
  const headers = response.headers();
  expectDirective(headers["cache-control"], "no-store", `${operation} sends Cache-Control: no-store`);
  expectDirective(headers.pragma, "no-cache", `${operation} sends Pragma: no-cache`);
}

function expectIssued(result, operation) {
  expectTokenResponse(result.response, 200, operation);
  expect(Boolean(result.accessToken), `${operation} issues a nonempty access token`).toBe(true);
  expect(result.body?.token_type === "Bearer", `${operation} issues a Bearer token`).toBe(true);
}

function expectRejected(result, status, description, operation, challenge) {
  expectTokenResponse(result.response, status, operation);
  expect(result.body?.error === "invalid_client", `${operation} returns invalid_client`).toBe(true);
  expect(result.body?.error_description === description, `${operation} returns the expected reason`).toBe(true);
  expect(result.response.headers()["www-authenticate"] === challenge,
    `${operation} returns the expected challenge`).toBe(true);
  expect(!Object.hasOwn(result.body, "access_token") && !Object.hasOwn(result.body, "refresh_token"),
    `${operation} omits token fields`).toBe(true);
}

async function expectActive(fixture, token, type, operation) {
  const state = await fixture.introspect(token, type, "POST", operation);
  expect(state?.active === true && state.client_id === fixture.id && state.token_type === type,
    `${operation} verifies an active token owned by this client`).toBe(true);
}

async function registeredAuthentication(fixture, method) {
  if (method === "client_secret_post") {
    return () => ({ form: fixture.clientSecretPost() });
  }
  const response = await fixture.request.get(`${fixture.oauthUrl}/.well-known/openid-configuration`);
  expectJson(response, 200, "Read OAuth2 discovery");
  const { token_endpoint: audience } = await response.json();
  expect(audience === `${fixture.oauthUrl}/access_token`, "Discovery advertises this token endpoint").toBe(true);
  return () => ({ form: fixture.clientAssertionForm(audience) });
}

function invalidSignature(form) {
  const [header, claims, signature] = form.client_assertion.split(".");
  const replacement = signature[0] === "A" ? "B" : "A";
  return { ...form, client_assertion: `${header}.${claims}.${replacement}${signature.slice(1)}` };
}

test("authenticates form credentials and rejects invalid or missing credentials", async ({ ignoreHTTPSErrors }) => {
  await withClient(ignoreHTTPSErrors, {
    tokenEndpointAuthMethod: "client_secret_post",
    allowedScopes: [SCOPE, "openid"],
  }, async (fixture) => {
    const form = fixture.clientSecretPost();
    const issued = await fixture.requestToken("client_credentials", { authentication: { form } });
    expectIssued(issued, "Valid form credentials");
    const invalid = await fixture.requestToken("client_credentials", {
      authentication: { form: { ...form, client_secret: randomUUID() } },
    });
    expectRejected(invalid, 400, "Client authentication failed", "Invalid form secret");
    const missing = await fixture.requestToken("client_credentials", { authentication: {} });
    expectRejected(missing, 400, "Client authentication failed", "Missing client credentials");
    await expectActive(fixture, issued.accessToken, "access_token", "Token after rejected requests");
  });
});

test("authenticates an RSA assertion for the token endpoint and rejects an unrelated audience",
  async ({ ignoreHTTPSErrors }) => {
    await withClient(ignoreHTTPSErrors, {
      tokenEndpointAuthMethod: "private_key_jwt",
      allowedScopes: [SCOPE, "openid"],
      clientAssertionAlgorithm: "RS256",
    }, async (fixture) => {
      const authenticate = await registeredAuthentication(fixture, "private_key_jwt");
      const issued = await fixture.requestToken("client_credentials", { authentication: authenticate() });
      expectIssued(issued, "Valid RSA assertion");
      const form = fixture.clientAssertionForm("https://audience.invalid/token");
      const rejected = await fixture.requestToken("client_credentials", { authentication: { form } });
      expectRejected(rejected, 400, "Audience validation failed", "Unrelated RSA audience");
      await expectActive(fixture, issued.accessToken, "access_token", "Token after audience rejection");
    });
  });

test("accepts an HS256 assertion registered as private_key_jwt and rejects an invalid signature",
  async ({ ignoreHTTPSErrors }) => {
    await withClient(ignoreHTTPSErrors, {
      tokenEndpointAuthMethod: "private_key_jwt",
      allowedScopes: [SCOPE, "openid"],
      clientAssertionAlgorithm: "HS256",
    }, async (fixture) => {
      const authenticate = await registeredAuthentication(fixture, "private_key_jwt");
      const issued = await fixture.requestToken("client_credentials", { authentication: authenticate() });
      expectIssued(issued, "Valid HS256 assertion");
      const form = invalidSignature(authenticate().form);
      const rejected = await fixture.requestToken("client_credentials", { authentication: { form } });
      expectRejected(rejected, 400, "JWT is not valid", "Invalid HS256 signature");
      await expectActive(fixture, issued.accessToken, "access_token", "Token after signature rejection");
    });
  });

for (const method of AUTH_METHODS) {
  test(`requires registered ${method} when the client allows openid`, async ({ ignoreHTTPSErrors }) => {
    await withClient(ignoreHTTPSErrors, {
      tokenEndpointAuthMethod: method,
      allowedScopes: [SCOPE, "openid"],
      clientAssertionAlgorithm: method === "private_key_jwt" ? "RS256" : undefined,
    }, async (fixture) => {
      const rejected = await fixture.requestToken("client_credentials");
      expectRejected(rejected, 401, METHOD_ERROR, "Basic method mismatch", BASIC_CHALLENGE);
      const authenticate = await registeredAuthentication(fixture, method);
      const issued = await fixture.requestToken("client_credentials", { authentication: authenticate() });
      expectIssued(issued, "Registered method succeeds");
      await expectActive(fixture, issued.accessToken, "access_token", "Token from registered method");
    });
  });

  test(`accepts Basic for a ${method} client without registered openid`, async ({ ignoreHTTPSErrors }) => {
    await withClient(ignoreHTTPSErrors, {
      tokenEndpointAuthMethod: method,
      allowedScopes: [SCOPE],
    }, async (fixture) => {
      const issued = await fixture.requestToken("client_credentials");
      expectIssued(issued, "Basic succeeds without registered openid");
      await expectActive(fixture, issued.accessToken, "access_token", "Token from Basic");
    });
  });
}

for (const method of AUTH_METHODS) {
  test(`enforces ${method} during a refresh grant and rotates the token`, async ({ ignoreHTTPSErrors }) => {
    await withClient(ignoreHTTPSErrors, {
      tokenEndpointAuthMethod: method,
      allowedScopes: [SCOPE, "openid"],
      clientAssertionAlgorithm: method === "private_key_jwt" ? "RS256" : undefined,
      additionalGrantTypes: ["password", "refresh_token"],
      requireRefreshRotation: true,
      allowInactiveBeforeCleanup: true,
    }, async (fixture) => {
      const authenticate = await registeredAuthentication(fixture, method);
      const original = await fixture.requestToken("password", { authentication: authenticate() });
      expectIssued(original, "Issue original grant");
      expect(Boolean(original.refreshToken) && original.refreshToken !== original.accessToken,
        "Original grant includes a distinct nonempty refresh token").toBe(true);

      const rejected = await fixture.requestToken("refresh_token", { priorRefreshToken: original.refreshToken });
      expectRejected(rejected, 401, METHOD_ERROR, "Refresh with mismatched Basic method", BASIC_CHALLENGE);
      await expectActive(fixture, original.refreshToken, "refresh_token", "Original refresh token after rejection");
      await expectActive(fixture, original.accessToken, "access_token", "Original access token after rejection");

      const rotated = await fixture.requestToken("refresh_token", {
        priorRefreshToken: original.refreshToken,
        authentication: authenticate(),
      });
      expectIssued(rotated, "Refresh with registered method");
      expect(Boolean(rotated.refreshToken) && rotated.refreshToken !== original.refreshToken
        && rotated.refreshToken !== rotated.accessToken,
      "Refresh issues a distinct replacement refresh token").toBe(true);

      const originalState = await fixture.introspect(
        original.refreshToken, "refresh_token", "POST", "Original refresh token after exchange",
      );
      expect(isInactiveIntrospection(originalState), "Original refresh token is inactive after exchange").toBe(true);
      await expectActive(fixture, rotated.refreshToken, "refresh_token", "Replacement refresh token");
      await expectActive(fixture, rotated.accessToken, "access_token", "Replacement access token");
    });
  });
}

test("rejects a client assertion with different iss and sub at access_token", async ({ ignoreHTTPSErrors }) => {
  await withClient(ignoreHTTPSErrors, {
    tokenEndpointAuthMethod: "private_key_jwt",
    allowedScopes: [SCOPE, "openid"],
    clientAssertionAlgorithm: "RS256",
  }, async (fixture) => {
    const audience = fixture.oauthUrl + "/access_token";
    const issued = await fixture.requestToken("client_credentials", {
      authentication: { form: fixture.clientAssertionForm(audience) },
    });
    expectIssued(issued, "Matching issuer and subject");

    const form = fixture.clientAssertionForm(audience, { issuer: fixture.id + "-issuer" });
    const rejected = await fixture.requestToken("client_credentials", { authentication: { form } });
    expectRejected(rejected, 400, "JWT 'iss' and 'sub' claims must be equal to the client_id",
      "Mismatched issuer and subject");
    await expectActive(fixture, issued.accessToken, "access_token", "Control token after identity rejection");
  });
});
