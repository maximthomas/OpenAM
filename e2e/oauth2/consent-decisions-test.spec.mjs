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
  REDIRECT_URI, SCOPE, pkce, readOAuthPageModel, withConsentClient,
} from "../common/oauth2-fixtures.mjs";

test.use({ trace: "off", screenshot: "off" });

const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const QUERY_METADATA = { decision: "metadata", save_consent: "off" };
const TOKEN_FIELDS = ["access_token", "refresh_token", "id_token"];

function requireText(value, label) {
  expect(typeof value === "string" && value.trim().length > 0, label).toBe(true);
  return value;
}

async function check(failures, label, run) {
  try {
    return await test.step(label, run);
  } catch (error) {
    failures.push({ label, error });
  }
}

function finishChecks(failures) {
  if (failures.length === 1) throw failures[0].error;
  if (failures.length > 1) {
    const errors = failures.map(({ label, error }) =>
      new Error(label + ": " + (error.message ?? "Check failed"), { cause: error }));
    // Playwright's reporter serializes the cause and message, but omits AggregateError.errors.
    const message = ["Consent checks or cleanup failed", ...errors.map((error) => error.message)].join("\n");
    throw new AggregateError(errors, message, { cause: failures[0].error });
  }
}

async function htmlModel(response, status, module) {
  expect(response.status()).toBe(status);
  expect(response.headers()["content-type"]?.split(";")[0]).toBe("text/html");
  expect(response.headers()["cache-control"]?.split(",").map((value) => value.trim()))
    .toContain("no-store");
  expect(response.headers().location === undefined, "HTML has no Location").toBe(true);
  const html = await response.text();
  const entry = /<script\b[^>]*\bdata-main="([^"]+)"/.exec(html)?.[1];
  expect(entry?.endsWith("/XUI/" + module), "Expected XUI entry point").toBe(true);
  return readOAuthPageModel(html);
}

async function authorizeRequest({ realm, client }) {
  const { verifier, challenge } = await pkce();
  const state = randomUUID();
  const url = realm.endpoint("nested", "/authorize", new URLSearchParams({
    client_id: client.id, redirect_uri: REDIRECT_URI, response_type: "code", scope: SCOPE,
    state, code_challenge: challenge, code_challenge_method: "S256",
  }));
  return { url, state, verifier };
}

function callback(response) {
  const location = response.headers().location;
  if (!location) return undefined;
  try {
    const url = new URL(location);
    if (url.origin + url.pathname === REDIRECT_URI && !url.username && !url.password) return url;
  } catch {
    return undefined;
  }
}

function callbackParams(location) {
  return [location.searchParams, new URLSearchParams(location.hash.slice(1))];
}

function adoptCallbackTokens(client, response) {
  const location = callback(response);
  if (!location) return;
  for (const params of callbackParams(location)) {
    for (const field of ["access_token", "refresh_token"]) {
      for (const token of params.getAll(field)) {
        if (token.trim()) client.adoptTokens({ [field]: token });
      }
    }
  }
}

async function consumeCallbackCodes({ realm, client }, response, request, failures, label) {
  const location = callback(response);
  if (!location) return;
  const codes = new Set(callbackParams(location).flatMap((params) => params.getAll("code"))
    .filter((code) => code.trim()));
  for (const [index, code] of [...codes].entries()) {
    await check(failures, `${label} (#${index + 1})`, async () => {
      const result = await client.request.post(realm.oauthUrl + "/access_token", {
        headers: client.credentials,
        form: {
          grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, code_verifier: request.verifier,
        },
      });
      const body = await result.json().catch(() => undefined);
      const { accessToken } = client.adoptTokens(body);
      expect(result.status(), "A returned authorization code is redeemable").toBe(200);
      requireText(accessToken, "Code exchange issues a nonempty access token");
    });
  }
}

function assertCallback(response, request, outcome) {
  expect(response.status()).toBe(302);
  const location = callback(response);
  expect(Boolean(location), "Redirect uses the registered callback").toBe(true);
  expect(location.hash === "", "Code callback has no fragment").toBe(true);
  const params = location.searchParams;
  const state = params.getAll("state");
  expect(state.length === 1 && state[0] === request.state, "Callback preserves exactly one state").toBe(true);
  expect(TOKEN_FIELDS.every((field) => !params.has(field)), "Code callback omits tokens").toBe(true);
  const code = params.getAll("code");
  const error = params.getAll("error");
  if (outcome === "allow") {
    expect(code.length, "Callback has exactly one code").toBe(1);
    requireText(code[0], "Callback code is nonempty");
    expect(error.length, "Approval callback omits errors").toBe(0);
  } else {
    expect(code.length, "Denial callback omits the code").toBe(0);
    expect(error.length === 1 && error[0] === "access_denied", "Callback is access_denied").toBe(true);
  }
}

async function consentModel(response, client, userCode) {
  const { oauth2Data } = await htmlModel(response, 200, "main-authorize");
  expect(oauth2Data?.clientId === client.id, "Consent identifies the same client").toBe(true);
  expect(oauth2Data?.scope === SCOPE, "Consent shows the expected scope").toBe(true);
  expect(oauth2Data?.isSaveConsentEnabled === true, "Consent can be saved").toBe(true);
  if (userCode) {
    expect(oauth2Data.userCode === userCode, "Consent identifies the issued user code").toBe(true);
  }
  return {
    csrf: requireText(oauth2Data.csrf, "Consent CSRF is nonempty"),
    formTarget: oauth2Data.formTarget,
  };
}

async function readConsent(fixture, saved) {
  const request = await authorizeRequest(fixture);
  const response = await fixture.session.get(request.url);
  adoptCallbackTokens(fixture.client, response);
  const failures = [];
  const consent = await check(failures, "Check saved consent read-back", async () => {
    if (saved) {
      assertCallback(response, request, "allow");
      return;
    }
    return consentModel(response, fixture.client);
  });
  await consumeCallbackCodes(fixture, response, request, failures, "Consume read-back authorization code");
  finishChecks(failures);
  return { ...request, csrf: consent?.csrf };
}

async function assertCsrfError(response) {
  const model = await htmlModel(response, 400, "main-authorize");
  expect(model.error?.message === "bad_request", "CSRF response is bad_request").toBe(true);
}

function withQuery(url, extra) {
  const target = new URL(url);
  for (const [key, value] of Object.entries(extra)) target.searchParams.append(key, value);
  return target.href;
}

const AUTHORIZE_CASES = [
  { title: "allows without saving", decision: "allow", save: "off", outcome: "allow" },
  { title: "saves the submitted approval", decision: "allow", save: "on", outcome: "allow", metadata: true },
  { title: "denies without saving", decision: "deny", save: "off", outcome: "deny" },
  { title: "rejects invalid CSRF without saving", decision: "allow", save: "on", outcome: "reject" },
];

for (const { title, decision, save, outcome, metadata } of AUTHORIZE_CASES) {
  test(`authorize ${title}`, async ({ ignoreHTTPSErrors }) => {
    await withConsentClient({ ignoreHTTPSErrors }, async (fixture) => {
      const initial = await readConsent(fixture, false);
      const url = metadata ? withQuery(initial.url, QUERY_METADATA) : initial.url;
      const response = await fixture.session.post(url, {
        form: { decision, save_consent: save, csrf: outcome === "reject" ? "invalid-consent-csrf" : initial.csrf },
      });
      adoptCallbackTokens(fixture.client, response);

      const failures = [];
      await check(failures, "Check first authorization decision response", async () => {
        if (outcome === "reject") await assertCsrfError(response);
        else assertCallback(response, initial, outcome);
      });
      await consumeCallbackCodes(fixture, response, initial, failures, "Consume submitted authorization code");
      await check(failures, "Read consent after authorization decision",
        () => readConsent(fixture, outcome === "allow" && save === "on"));
      finishChecks(failures);
    });
  });
}

async function issueDevice({ realm, client }) {
  const { verifier, challenge } = await pkce();
  const response = await client.request.post(realm.oauthUrl + "/device/code", {
    form: {
      client_id: client.id, scope: SCOPE, response_type: "code",
      code_challenge: challenge, code_challenge_method: "S256",
    },
  });
  const body = await response.json().catch(() => undefined);
  return {
    response,
    userCode: typeof body?.user_code === "string" && body.user_code.trim() ? body.user_code : undefined,
    deviceCode: typeof body?.device_code === "string" && body.device_code.trim() ? body.device_code : undefined,
    verifier,
  };
}

function assertDeviceIssuance({ response, userCode, deviceCode }) {
  expect(response.status()).toBe(200);
  expect(response.headers()["content-type"]?.split(";")[0]).toBe("application/json");
  requireText(userCode, "Device issuance returns a user code");
  requireText(deviceCode, "Device issuance returns a device code");
  return true;
}

async function deviceEntryCsrf({ realm, session }) {
  const entry = await htmlModel(await session.get(realm.oauthUrl + "/device/user"), 200, "main-device");
  expect(!Object.hasOwn(entry, "errorCode") && !Object.hasOwn(entry, "done"),
    "Device entry form is ready for a code").toBe(true);
  return requireText(entry.csrf, "Entry form CSRF is nonempty");
}

function submitDevice({ session }, url, device, fields) {
  return session.post(url, { form: { user_code: device.userCode, ...fields } });
}

async function assertDeviceThanks(response) {
  const model = await htmlModel(response, 200, "main-device");
  expect(model.done === true, "Device confirmation is complete").toBe(true);
}

async function pollDevice({ realm, client }, device) {
  const response = await client.request.post(realm.oauthUrl + "/access_token", {
    headers: client.credentials,
    form: { grant_type: DEVICE_GRANT, device_code: device.deviceCode, code_verifier: device.verifier },
  });
  const body = await response.json().catch(() => undefined);
  const tokens = client.adoptTokens(body);
  return { status: response.status(), mediaType: response.headers()["content-type"], body, tokens };
}

function assertDeviceOutcome({ status, mediaType, body, tokens }, outcome) {
  expect(mediaType?.split(";")[0]).toBe("application/json");
  if (outcome === "allow") {
    expect(status).toBe(200);
    requireText(tokens.accessToken, "Device grant issues a nonempty access token");
    return;
  }
  expect(status).toBe(outcome === "deny" ? 403 : 400);
  expect(body?.error === (outcome === "deny" ? "authorization_declined" : "authorization_pending"),
    "Device response has the expected OAuth2 error").toBe(true);
  if (outcome !== "deny") {
    expect(body.error_description === "The user has not yet completed authorization",
      "Pending response has the expected description").toBe(true);
  }
  for (const name of TOKEN_FIELDS) {
    expect(Object.hasOwn(body, name), "Unapproved device response omits " + name).toBe(false);
  }
}

async function verifyRedeemedDeviceCode(fixture, device, failures) {
  return check(failures, "Verify redeemed device code is gone", async () => {
    assertDeviceOutcome(await pollDevice(fixture, device), "deny");
    return true;
  });
}

async function cleanupDevice(fixture, device, failures) {
  const url = fixture.realm.oauthUrl + "/device/user";
  if (device.userCode) {
    await check(failures, "Decline the remaining device code", async () => {
      const entry = await fixture.session.get(url);
      const entryModel = readOAuthPageModel(await entry.text());
      const csrf = requireText(entryModel.csrf, "Cleanup entry form CSRF is nonempty");
      const response = await submitDevice(fixture, url, device, { decision: "deny", save_consent: "off", csrf });
      const model = readOAuthPageModel(await response.text());
      expect(model.done === true || model.errorCode === "not_found",
        "Cleanup confirms decline or an already absent user code").toBe(true);
    });
  }

  if (!device.deviceCode) {
    if (device.userCode) {
      await check(failures, "Verify user code cleanup", async () => {
        const csrf = await deviceEntryCsrf(fixture);
        const response = await submitDevice(fixture, url, device, { csrf });
        const model = await htmlModel(response, 200, "main-device");
        expect(!model.done, "Device cleanup read-back selects the entry view").toBe(true);
        expect(model.errorCode === "not_found", "Cleaned-up user code is unavailable").toBe(true);
      });
    }
    return;
  }
  const poll = await check(failures, "Verify device code cleanup", () => pollDevice(fixture, device));
  if (!poll) return;
  if (poll.status === 200) {
    await check(failures, "Check tokens returned during cleanup", async () => assertDeviceOutcome(poll, "allow"));
    await verifyRedeemedDeviceCode(fixture, device, failures);
  } else {
    await check(failures, "Check that the device code is unavailable", async () => assertDeviceOutcome(poll, "deny"));
  }
}

const DEVICE_CASES = [
  { title: "keeps code entry pending", outcome: "pending" },
  { title: "saves the submitted approval", decision: "allow", save: "on", outcome: "allow", metadata: true },
  { title: "denies without saving", decision: "deny", save: "off", outcome: "deny" },
  { title: "rejects invalid CSRF without saving", decision: "allow", save: "on", outcome: "reject" },
];

for (const { title, decision, save, outcome, metadata } of DEVICE_CASES) {
  test(`device consent ${title}`, async ({ ignoreHTTPSErrors }) => {
    await withConsentClient({ ignoreHTTPSErrors, device: true }, async (fixture) => {
      await readConsent(fixture, false);
      const device = await issueDevice(fixture);
      const failures = [];
      if (!await check(failures, "Check device issuance response", () => assertDeviceIssuance(device))) {
        await cleanupDevice(fixture, device, failures);
        finishChecks(failures);
        return;
      }
      let terminal = false;

      try {
        await check(failures, "Check first device decision response", async () => {
          const entryCsrf = await deviceEntryCsrf(fixture);
          const entryUrl = new URL(fixture.realm.oauthUrl + "/device/user");
          entryUrl.searchParams.set("display", "page");
          if (metadata || outcome === "pending") entryUrl.searchParams.set("decision", QUERY_METADATA.decision);
          if (metadata) entryUrl.searchParams.set("save_consent", QUERY_METADATA.save_consent);
          const form = await submitDevice(fixture, entryUrl.href, device, { csrf: entryCsrf });
          const { csrf, formTarget } = await consentModel(form, fixture.client, device.userCode);
          const action = new URL(requireText(formTarget, "Device consent action is nonempty"), entryUrl);
          expect(action.origin === entryUrl.origin && !action.username && !action.password && !action.hash,
            "Device consent action stays on the same origin").toBe(true);
          expect(action.pathname === entryUrl.pathname, "Device consent action stays in the fixture realm").toBe(true);

          // Stable sorting ignores order across keys and preserves repeated values in their original order.
          const actionQuery = new URLSearchParams(action.searchParams);
          const entryQuery = new URLSearchParams(entryUrl.searchParams);
          actionQuery.sort();
          entryQuery.sort();
          expect(actionQuery.toString() === entryQuery.toString(),
            "Device consent action preserves the entry query").toBe(true);
          if (!decision) return;

          const response = await submitDevice(fixture, action.href, device, {
            decision, save_consent: save, csrf: outcome === "reject" ? "invalid-consent-csrf" : csrf,
          });
          if (outcome === "reject") await assertCsrfError(response);
          else await assertDeviceThanks(response);
        });

        const poll = await check(failures, "Read device grant state", () => pollDevice(fixture, device));
        if (poll) {
          await check(failures, "Check device grant outcome", async () => assertDeviceOutcome(poll, outcome));
          terminal = poll.status === 200
            ? await verifyRedeemedDeviceCode(fixture, device, failures)
            : poll.status === 403 && poll.body?.error === "authorization_declined";
        }
        await check(failures, "Read consent after device decision",
          () => readConsent(fixture, outcome === "allow" && save === "on"));
      } finally {
        if (!terminal) await cleanupDevice(fixture, device, failures);
      }
      finishChecks(failures);
    });
  });
}
