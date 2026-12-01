/*
 * The contents of this file are subject to the terms of the Common Development and
 * Distribution License (the License). You may not use this file except in compliance
 * with the License.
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

import { setTimeout as delay } from "node:timers/promises";
import { expect, test } from "@playwright/test";
import { OPENAM_BASE } from "../common/openam-commons.mjs";
import {
  REDIRECT_URI, SCOPE, pkce, readOAuthPageModel, unreportedRequest, withConsentClient,
  withIntrospectionClient, withRealmProvider,
} from "../common/oauth2-fixtures.mjs";

test.use({ trace: "off", screenshot: "off" });

const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const APPROVAL_LIFETIME = 300;
const EXPIRY_LIFETIME = 5;
const TOKEN_FIELDS = ["access_token", "refresh_token", "id_token"];

function nonemptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function requireText(value, label) {
  expect(nonemptyString(value), label).toBe(true);
  return value;
}

function expectMediaType(response, expected) {
  expect(response.headers()["content-type"]?.split(";")[0] === expected,
    "Response media type is " + expected).toBe(true);
}

async function htmlModel(response, module) {
  expect(response.status(), "Direct device form status").toBe(200);
  expectMediaType(response, "text/html");
  const cache = response.headers()["cache-control"]?.split(",").map((value) => value.trim());
  expect(cache?.includes("no-store"), "Device HTML has Cache-Control: no-store").toBe(true);
  expect(response.headers().location === undefined, "Device HTML has no Location").toBe(true);
  const html = await response.text();
  const entry = /<script\b[^>]*\bdata-main="([^"]+)"/.exec(html)?.[1];
  expect(entry?.endsWith("/XUI/" + module), "Device HTML loads " + module).toBe(true);
  return readOAuthPageModel(html);
}

async function entryCsrf(context, formUrl) {
  const model = await htmlModel(await context.get(formUrl), "main-device");
  expect(!Object.hasOwn(model, "errorCode") && !Object.hasOwn(model, "done"),
    "Device entry form is ready for a code").toBe(true);
  return requireText(model.csrf, "Device entry form has a CSRF token");
}

function submitCode(context, url, device, csrf, fields = {}) {
  return context.post(url, { form: { user_code: device.userCode, csrf, ...fields } });
}

async function expectRejection(response) {
  const model = await htmlModel(response, "main-device");
  expect(model.errorCode === "not_found", "Device form reports not_found").toBe(true);
  expect(Boolean(model.done), "Rejected device form is incomplete").toBe(false);
  requireText(model.csrf, "Rejected device form has a CSRF token");
}

function checkedUrl(value, requestUrl, expectedUrl, label) {
  requireText(value, label + " exists");
  expect(URL.canParse(value, requestUrl), label + " is a valid URL").toBe(true);
  const url = new URL(value, requestUrl);
  const expected = new URL(expectedUrl);
  expect(url.origin === expected.origin && !url.username && !url.password,
    label + " keeps the OpenAM origin").toBe(true);
  expect(url.pathname === expected.pathname, label + " keeps the exact path").toBe(true);
  return url;
}

function expectLoginRedirect(response, formUrl) {
  expect(response.status(), "Live device code redirects directly to login").toBe(301);
  const login = checkedUrl(response.headers().location, formUrl, OPENAM_BASE + "/UI/Login", "Login redirect");
  const destinations = login.searchParams.getAll("goto");
  expect(destinations.length === 1 && destinations[0] === formUrl,
    "Login returns to the nested device form").toBe(true);
}

async function issueDevice({ realm, client }, fallbackLifetime) {
  const { verifier, challenge } = await pkce();
  const response = await client.request.post(realm.oauthUrl + "/device/code", {
    form: {
      client_id: client.id, scope: SCOPE, response_type: "code",
      code_challenge: challenge, code_challenge_method: "S256",
    },
  });
  const receivedAt = performance.now();
  const body = await response.json().catch(() => undefined);
  client.adoptTokens(body);
  const expiresIn = body?.expires_in;
  const lifetime = Number.isFinite(expiresIn) && expiresIn > 0 ? expiresIn : fallbackLifetime;
  return {
    response, expiresIn, verifier, deadline: receivedAt + lifetime * 1000,
    userCode: nonemptyString(body?.user_code) ? body.user_code : undefined,
    deviceCode: nonemptyString(body?.device_code) ? body.device_code : undefined,
    terminal: false,
  };
}

async function pollDevice({ realm, client }, device, withVerifier = true) {
  const form = { grant_type: DEVICE_GRANT, device_code: device.deviceCode };
  if (withVerifier) form.code_verifier = device.verifier;
  const response = await client.request.post(realm.oauthUrl + "/access_token", {
    headers: client.credentials, form,
  });
  const body = await response.json().catch(() => undefined);
  const tokens = client.adoptTokens(body);
  return { response, body, tokens };
}

function expectTokenError({ response, body }, status, error) {
  expect(response.status(), "HTTP status for " + error).toBe(status);
  expectMediaType(response, "application/json");
  expect(body?.error === error, "OAuth2 error is " + error).toBe(true);
  for (const field of TOKEN_FIELDS) {
    expect(Object.hasOwn(body, field), error + " omits " + field).toBe(false);
  }
}

function confirmDeclined(outcome, device) {
  expectTokenError(outcome, 403, "authorization_declined");
  device.terminal = true;
}

async function waitForExpiry(device) {
  // Use the response receipt as the start and wait strictly past the advertised lifetime.
  let remaining = device.deadline - performance.now();
  while (remaining >= 0) {
    await delay(Math.floor(remaining) + 1);
    remaining = device.deadline - performance.now();
  }
}

function combinedFailure(primary, cleanup) {
  // Playwright reports the aggregate message without the errors array.
  return new AggregateError([primary, cleanup],
    primary.message + "\nDevice cleanup: " + cleanup.message, { cause: primary });
}

async function withCleanup(run, cleanup) {
  let failure;
  try {
    return await run();
  } catch (error) {
    failure = error;
    throw error;
  } finally {
    try {
      await cleanup();
    } catch (error) {
      throw failure ? combinedFailure(failure, error) : error;
    }
  }
}

async function finishDeviceCleanup(fixture, device, outcome) {
  const status = outcome.response.status();
  if (status === 200 || status === 401 && outcome.body?.error === "expired_token") {
    outcome = await pollDevice(fixture, device);
  }
  confirmDeclined(outcome, device);
}

async function cleanupDevice(fixture, device) {
  if (!device.userCode && !device.deviceCode) return;

  if (device.deviceCode) {
    const first = await pollDevice(fixture, device);
    const pending = first.response.status() === 400 &&
      ["authorization_pending", "slow_down"].includes(first.body?.error);
    if (!pending) {
      await finishDeviceCleanup(fixture, device, first);
      return;
    }
  }

  const { realm, session, anonymous } = fixture;
  const formUrl = realm.oauthUrl + "/device/user";
  const checkUserCode = async (context) => {
    const csrf = await entryCsrf(context, formUrl);
    await expectRejection(await submitCode(context, formUrl, device, csrf));
  };
  let declineError;
  if (session && device.userCode) {
    try {
      const csrf = await entryCsrf(session, formUrl);
      const decline = await submitCode(session, formUrl, device, csrf, { decision: "deny", save_consent: "off" });
      const model = await htmlModel(decline, "main-device");
      expect(model.done === true || model.errorCode === "not_found", "Cleanup declines the device code").toBe(true);
      if (device.deviceCode) {
        await finishDeviceCleanup(fixture, device, await pollDevice(fixture, device));
      } else {
        await checkUserCode(session);
      }
      return;
    } catch (error) {
      declineError = error;
    }
  }

  try {
    await waitForExpiry(device);
    if (device.deviceCode) {
      await finishDeviceCleanup(fixture, device, await pollDevice(fixture, device));
    } else {
      await checkUserCode(session ?? anonymous);
    }
  } catch (error) {
    throw declineError ? combinedFailure(declineError, error) : error;
  }
}

async function withDeviceGrant(fixture, fallbackLifetime, run) {
  const device = await issueDevice(fixture, fallbackLifetime);
  return withCleanup(async () => {
    expect(device.response.status(), "Device authorization status").toBe(200);
    expectMediaType(device.response, "application/json");
    requireText(device.userCode, "Device authorization returns a user code");
    requireText(device.deviceCode, "Device authorization returns a device code");
    return run(device);
  }, async () => {
    if (!device.terminal) await cleanupDevice(fixture, device);
  });
}

test("rejects an already approved device user code before redemption", async ({ ignoreHTTPSErrors }) => {
  test.setTimeout(420_000);
  await withConsentClient({ ignoreHTTPSErrors, device: true }, async (fixture) => {
    const { realm, client, session } = fixture;
    const formUrl = realm.oauthUrl + "/device/user";
    await withDeviceGrant(fixture, APPROVAL_LIFETIME, async (device) => {
      const entry = await submitCode(session, formUrl, device, await entryCsrf(session, formUrl));
      const { oauth2Data } = await htmlModel(entry, "main-authorize");
      expect(oauth2Data?.clientId === client.id, "Consent identifies the device client").toBe(true);
      expect(oauth2Data?.userCode === device.userCode, "Consent identifies the issued user code").toBe(true);
      const csrf = requireText(oauth2Data?.csrf, "Device consent has a CSRF token");
      const target = checkedUrl(oauth2Data.formTarget, formUrl, formUrl, "Device consent target");
      const approval = await submitCode(session, target.href, device, csrf, { decision: "allow", save_consent: "off" });
      const model = await htmlModel(approval, "main-device");
      expect(model.done === true, "Device approval is complete").toBe(true);

      const replay = await submitCode(session, formUrl, device, await entryCsrf(session, formUrl));
      await expectRejection(replay);

      const { response, tokens } = await pollDevice(fixture, device);
      expect(response.status(), "First redemption retains approval").toBe(200);
      expectMediaType(response, "application/json");
      requireText(tokens.accessToken, "Approved device grant issues an access token");
      confirmDeclined(await pollDevice(fixture, device), device);
    });
  });
});

async function exerciseExpiredCode(fixture, formUrl) {
  const { anonymous } = fixture;
  const liveCsrf = await entryCsrf(anonymous, formUrl);
  return withDeviceGrant(fixture, EXPIRY_LIFETIME, async (device) => {
    expect(device.expiresIn === EXPIRY_LIFETIME, "Device authorization expires in five seconds").toBe(true);
    const live = await submitCode(anonymous, formUrl, device, liveCsrf);
    expectLoginRedirect(live, formUrl);
    const expiredCsrf = await entryCsrf(anonymous, formUrl);
    await waitForExpiry(device);

    // Missing PKCE proof leaves the stored grant intact, even after expiry.
    const probe = await pollDevice(fixture, device, false);
    if (probe.response.status() === 403) {
      confirmDeclined(probe, device);
      return false;
    }
    expectTokenError(probe, 400, "invalid_request");
    expect(probe.body.error_description === "code_verifier parameter required",
      "Presence probe reaches the PKCE verifier").toBe(true);

    const rejected = await submitCode(anonymous, formUrl, device, expiredCsrf);
    const expired = await pollDevice(fixture, device);
    if (expired.response.status() === 403) {
      confirmDeclined(expired, device);
      throw new Error("CTS grant disappeared after the presence probe; expiry was not confirmed");
    }
    await expectRejection(rejected);
    expectTokenError(expired, 401, "expired_token");
    confirmDeclined(await pollDevice(fixture, device), device);
    return true;
  });
}

test("rejects an expired device user code while its grant is still stored", async ({ ignoreHTTPSErrors }) => {
  await withRealmProvider({
    ignoreHTTPSErrors, providerConfig: { deviceCodeConfig: { deviceCodeLifetime: EXPIRY_LIFETIME } },
  }, async (realm) => {
    await realm.bootstrapAgentService();
    await withIntrospectionClient({
      ignoreHTTPSErrors, realm, prefix: "s7h2",
      additionalGrantTypes: ["authorization_code", DEVICE_GRANT],
      clientData: {
        "com.forgerock.openam.oauth2provider.redirectionURIs": ["[0]=" + REDIRECT_URI],
        "com.forgerock.openam.oauth2provider.responseTypes": ["[0]=code"],
        isConsentImplied: false,
      },
    }, async (client) => {
      const anonymous = unreportedRequest.newContext({ ignoreHTTPSErrors, maxRedirects: 0 });
      await withCleanup(async () => {
        const fixture = { realm, client, anonymous };
        const formUrl = realm.oauthUrl + "/device/user";
        if (await exerciseExpiredCode(fixture, formUrl)) return;
        expect(await exerciseExpiredCode(fixture, formUrl),
          "CTS grant survived the deadline before at least one expiry submission").toBe(true);
      }, () => anonymous.dispose());
    });
  });
});
