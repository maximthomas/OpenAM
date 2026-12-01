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
import { OPENAM_BASE } from "../common/openam-commons.mjs";
import {
  pkce, readOAuthPageModel, SCOPE, unreportedRequest, withIntrospectionClient, withRealmProvider,
} from "../common/oauth2-fixtures.mjs";

const DEVICE_CODE = "/device/code";
const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const DEVICE_USER = "/device/user";
const ACCESS_TOKEN = "/access_token";
const TOKEN_FIELDS = ["access_token", "refresh_token", "id_token"];
const VERIFICATION_URL = "https://device.example.invalid/s7-pr09";
const POLL_PENDING = "authorization_pending";
const DECLINED = "authorization_declined";
const CODES = ["device_code", "user_code"];
const NO_CACHE_HEADERS = ["cache-control", "pragma"];
const MISSING_PARAMETERS = "client_id, scope and response_type are required parameters";

const testContract = test.extend({
  anonymous: async ({ ignoreHTTPSErrors }, use) => {
    const request = unreportedRequest.newContext({ ignoreHTTPSErrors, maxRedirects: 0 });
    try {
      await use(request);
    } finally {
      await request.dispose();
    }
  },
});

testContract.use({ trace: "off", screenshot: "off" });

function codeForm(clientId) {
  return { client_id: clientId, scope: SCOPE, response_type: "device_code" };
}

function expectContentType(response, expected, label) {
  const mediaType = response.headers()["content-type"]?.split(";")[0].trim().toLowerCase();
  expect(mediaType, label + " content type").toBe(expected);
}

function expectJson(response, status, label) {
  expect(response.status(), label + " HTTP status").toBe(status);
  expectContentType(response, "application/json", label);
}

function expectOmitted(record, fields, label) {
  for (const field of fields) {
    expect(Object.hasOwn(record, field), label + " omits " + field).toBe(false);
  }
}

async function expectCodeError(response, error, description) {
  expectJson(response, 400, "Device code error");
  const body = await response.json();
  expect(body.error, "Device code OAuth2 error").toBe(error);
  expect(body.error_description, "Device code OAuth2 error description").toBe(description);
  expectOmitted(body, CODES, "Device code error");
  expectOmitted(response.headers(), [...NO_CACHE_HEADERS, "www-authenticate"], "Device code error headers");
}

testContract.describe("Device code issuance contract", () => {
  const endpoint = OPENAM_BASE + "/oauth2" + DEVICE_CODE;

  for (const method of ["GET", "PUT"]) {
    testContract(`rejects ${method}`, async ({ anonymous }) => {
      const response = await anonymous[method.toLowerCase()](endpoint);
      expect(response.status()).toBe(405);
    });
  }

  for (const field of ["client_id", "scope", "response_type"]) {
    testContract(`rejects missing ${field}`, async ({ anonymous }) => {
      const form = codeForm("s7-pr09-unknown-" + randomUUID());
      delete form[field];
      // The OAuth2 error for a missing required parameter is invalid_request.
      await expectCodeError(await anonymous.post(endpoint, { form }), "bad_request", MISSING_PARAMETERS);
    });
  }

  testContract("rejects an unknown client", async ({ anonymous }) => {
    const form = codeForm("s7-pr09-unknown-" + randomUUID());
    await expectCodeError(await anonymous.post(endpoint, { form }), "invalid_client", "Client authentication failed");
  });
});

function nonempty(value) {
  return typeof value === "string" && value.trim().length > 0;
}

async function devicePage(response, label) {
  expect(response.status(), label + " HTTP status").toBe(200);
  const headers = response.headers();
  expectContentType(response, "text/html", label);
  const cache = headers["cache-control"]?.split(",").map((directive) => directive.trim().toLowerCase());
  expect(cache, label + " Cache-Control").toContain("no-store");
  const html = await response.text();
  const main = /<script\b[^>]*\bdata-main="([^"]+)"/.exec(html)?.[1];
  expect(main?.endsWith("/XUI/main-device"), label + " XUI entry point is main-device").toBe(true);
  return readOAuthPageModel(html);
}

async function entryForm(response, realmName) {
  const model = await devicePage(response, "Device code entry form");
  // The POST can recover its realm from the code, so verify routing on the GET.
  expect(model.realm, "Code entry realm before submitting user_code").toBe("/" + realmName);
  expect(nonempty(model.csrf), "Code entry CSRF is nonempty").toBe(true);
  expect(model.errorCode, "Code entry form error").toBeUndefined();
  expect(model.done, "Code entry form is incomplete").toBeFalsy();
  return model.csrf;
}

async function openCodeEntry({ session, realm, spelling, userCode, usePkce }) {
  const endpoint = realm.endpoint(spelling, DEVICE_USER);
  if (!usePkce) return { endpoint, csrf: await entryForm(await session.get(endpoint), realm.name) };

  const parameters = new URLSearchParams([["user_code", userCode], ["probe", "first + value"], ["probe", "second & value"]]);
  const navigation = new URL(realm.endpoint(spelling, DEVICE_USER, parameters));
  const response = await session.get(navigation.href);
  expect(response.status(), "Code entry redirect HTTP status").toBe(303);
  const location = response.headers().location;
  expect(nonempty(location), "Code entry redirect includes Location").toBe(true);
  const target = new URL(location, navigation);
  expect(target.origin, "Code entry redirect origin").toBe(navigation.origin);
  expect(target.pathname, "Code entry redirect path").toBe(navigation.pathname);
  expect(target.searchParams.has("user_code"), "Code entry redirect strips user_code").toBe(false);
  const expected = [["probe", "first + value"], ["probe", "second & value"]];
  if (spelling === "query") expected.push(["realm", realm.name]);
  expect([...target.searchParams], "Code entry redirect preserves query parameters in order").toEqual(expected);
  return { endpoint, csrf: await entryForm(await session.get(target.href), realm.name) };
}

function decide(session, endpoint, userCode, csrf, decision) {
  return session.post(endpoint, { form: { user_code: userCode, csrf, decision, save_consent: "off" } });
}

async function exchange(client, endpoint, deviceCode, verifier) {
  const form = { grant_type: DEVICE_GRANT, device_code: deviceCode };
  if (verifier !== undefined) form.code_verifier = verifier;
  const response = await client.request.post(endpoint, { headers: client.credentials, form });
  const body = await response.json();
  const { accessToken } = client.adoptTokens(body);
  return { response, body, accessToken };
}

function expectTokenError({ response, body }, status, errors) {
  const label = errors.join(" or ");
  expectJson(response, status, label);
  expect(errors, "Device token OAuth2 error").toContain(body.error);
  expectOmitted(body, TOKEN_FIELDS, label);
}

function expectDeclined(result) {
  expectTokenError(result, 403, [DECLINED]);
}

function redeemedToken({ response, accessToken }) {
  expectJson(response, 200, "Device token exchange");
  expect(nonempty(accessToken), "Device access token is nonempty").toBe(true);
  return accessToken;
}

async function verifyDeviceCleanup({ client, realm, session, verifier, deviceCode, userCode }) {
  const poll = () => exchange(client, realm.oauthUrl + ACCESS_TOKEN, deviceCode, verifier);
  if (deviceCode) {
    // A failed transport can leave the code pending. A known user code still lets us try denial.
    const result = userCode ? await poll().catch(() => undefined) : await poll();
    const status = result?.response.status();
    if (status === 403) return expectDeclined(result);
    if (status === 200) {
      redeemedToken(result);
      return expectDeclined(await poll());
    }
    if (!userCode) expectTokenError(result, 400, [POLL_PENDING, "slow_down"]);
  }
  if (!userCode) {
    throw new Error(deviceCode
      ? "Device code is pending and its user code is unavailable"
      : "Both device grant codes are unavailable");
  }

  const endpoint = realm.oauthUrl + DEVICE_USER;
  const csrf = await entryForm(await session.get(endpoint), realm.name);
  const denial = await decide(session, endpoint, userCode, csrf, "deny").catch(() => undefined);
  const status = denial?.status();
  if (status !== undefined && status < 500 && status !== 408 && status !== 429) {
    const model = await devicePage(denial, "Device cleanup decision");
    expect(model.done === true || model.errorCode === "not_found", "Device cleanup decision completed").toBe(true);
  }
  if (deviceCode) return expectDeclined(await poll());

  const retryCsrf = await entryForm(await session.get(endpoint), realm.name);
  const retry = await devicePage(await decide(session, endpoint, userCode, retryCsrf, "deny"), "Device cleanup retry form");
  expect(retry.errorCode, "Cleaned up user code is not found").toBe("not_found");
  expect(nonempty(retry.csrf) && retry.csrf !== retryCsrf, "Device cleanup retry form has a fresh CSRF").toBe(true);
  expect(retry.done, "Device cleanup retry form is incomplete").toBeFalsy();
}

async function withDeviceGrant({ ignoreHTTPSErrors, spelling, usePkce }) {
  const deviceCodeConfig = usePkce
    ? { verificationUrl: VERIFICATION_URL, deviceCodeLifetime: 420, devicePollInterval: 7 }
    : { verificationUrl: "" };

  await withRealmProvider({ ignoreHTTPSErrors, providerConfig: { deviceCodeConfig } }, async (realm) => {
    await realm.bootstrapAgentService();
    const resourceOwner = await realm.createUser();
    const session = await realm.createSession(resourceOwner);
    await withIntrospectionClient({
      ignoreHTTPSErrors, realm, resourceOwner, prefix: "s7-pr09",
      additionalGrantTypes: [DEVICE_GRANT], clientData: { isConsentImplied: false },
      cleanupWithBasicRevocation: true,
    }, async (client) => {
      const { verifier, challenge } = usePkce ? await pkce() : {};
      const form = {
        ...codeForm(client.id), code_challenge_method: usePkce ? "S256" : "bogus",
        ...(usePkce ? { code_challenge: challenge } : {}),
      };
      const tokenEndpoint = realm.endpoint(spelling, ACCESS_TOKEN);
      let deviceCode, userCode, cleanupNeeded = true, primaryError;
      try {
        const issued = await client.request.post(realm.endpoint(spelling, DEVICE_CODE), { form });
        const body = await issued.json();
        client.adoptTokens(body);
        deviceCode = nonempty(body?.device_code) ? body.device_code : undefined;
        userCode = nonempty(body?.user_code) ? body.user_code : undefined;
        const status = issued.status();
        const rejected = status >= 400 && status < 500 && nonempty(body?.error);
        cleanupNeeded = Boolean(deviceCode || userCode) || !rejected;
        expectJson(issued, 200, "Device code issuance");
        expect(Boolean(deviceCode), "Device code is nonempty").toBe(true);
        expect(Boolean(userCode), "User code is nonempty").toBe(true);
        expect(body.expires_in, "Device code lifetime").toBe(usePkce ? 420 : 300);
        expect(body.interval, "Device poll interval").toBe(usePkce ? 7 : 5);
        expect(body.verification_uri, "Device verification URI")
          .toBe(usePkce ? VERIFICATION_URL : OPENAM_BASE + "/oauth2/device/user");
        // The target cache headers for a successful device authorization are no-store and no-cache.
        expectOmitted(issued.headers(), [...NO_CACHE_HEADERS, "location"], "Device code issuance headers");
        expectOmitted(body, ["verification_uri_complete"], "Device code issuance");

        const { endpoint, csrf } = await openCodeEntry({ session, realm, spelling, userCode, usePkce });
        const pending = await exchange(client, tokenEndpoint, deviceCode, verifier);
        expectTokenError(pending, 400, [POLL_PENDING]);
        expect(pending.body.error_description, "Pending device token description")
          .toBe("The user has not yet completed authorization");

        const allowed = await decide(session, endpoint, userCode, csrf, "allow");
        expect((await devicePage(allowed, "Device approval")).done, "Device approval is complete").toBe(true);
        const token = redeemedToken(await exchange(client, tokenEndpoint, deviceCode, verifier));
        const inspected = await client.introspect(token, "access_token");
        expect(inspected.active, "Device token is active").toBe(true);
        expect(inspected.client_id, "Device token belongs to the client").toBe(client.id);
        expect(inspected.sub, "Device token subject is the resource owner").toBe(resourceOwner.username);
        expectDeclined(await exchange(client, tokenEndpoint, deviceCode, verifier));
        cleanupNeeded = false;
      } catch (error) {
        primaryError = error;
        throw error;
      } finally {
        if (cleanupNeeded) {
          const cleanup = { client, realm, session, verifier, deviceCode, userCode };
          const failures = [];
          for (let attempt = 0; attempt < 2; attempt++) {
            try {
              await verifyDeviceCleanup(cleanup);
              break;
            } catch (error) {
              failures.push(error.message);
            }
          }
          if (failures.length === 2) {
            client.retainForCleanup();
            throw new Error("Device grant cleanup was not verified:\n" + failures.join("\n"), { cause: primaryError });
          }
        }
      }
    });
  });
}

testContract.describe("Device authorization in a child realm", () => {
  testContract("ignores a challenge method without a challenge", async ({ ignoreHTTPSErrors }) => {
    await withDeviceGrant({ ignoreHTTPSErrors, spelling: "nested", usePkce: false });
  });

  for (const spelling of ["nested", "legacy", "flat", "query"]) {
    testContract(`completes the device flow through ${spelling}`, async ({ ignoreHTTPSErrors }) => {
      await withDeviceGrant({ ignoreHTTPSErrors, spelling, usePkce: true });
    });
  }
});
