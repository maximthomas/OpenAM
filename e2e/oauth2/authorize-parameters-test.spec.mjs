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

import { test, expect } from "@playwright/test";
import { OPENAM_BASE } from "../common/openam-commons.mjs";
import {
  REDIRECT_URI, pageDataValue, withAuthorizeClient, withRealmProvider,
} from "../common/oauth2-fixtures.mjs";

test.use({ trace: "off", screenshot: "off" });

function expectNoCache(response) {
  expect(response.headers()["cache-control"]).toBe("no-store");
  expect(response.headers()["pragma"]).toBe("no-cache");
}

function expectCallback(response, fragment = false) {
  expect(response.status()).toBe(302);
  expectNoCache(response);
  const locations = response.headersArray()
    .filter(({ name }) => name.toLowerCase() === "location");
  expect(locations).toHaveLength(1);
  const location = new URL(locations[0].value);
  const callback = new URL(location);
  callback.search = "";
  callback.hash = "";
  expect(callback.href).toBe(REDIRECT_URI);
  if (fragment) {
    expect(location.search).toBe("");
    expect(location.hash.length).toBeGreaterThan(1);
    return new URLSearchParams(location.hash.slice(1));
  }
  expect(location.hash).toBe("");
  return location.searchParams;
}

function expectCode(parameters, fixture, fragment = false) {
  const keys = ["client_id", "code", "iss", "scope", "state"];
  if (fragment) keys.push("session_state");
  expect([...parameters.keys()].sort()).toEqual(keys.sort());
  const code = parameters.get("code");
  expect(Boolean(code?.trim())).toBe(true);
  expect(parameters.get("state")).toBe(fixture.state);
  expect(parameters.get("scope")?.split(" ").sort()).toEqual(["openid", "profile"]);
  expect(parameters.get("iss")).toBe(fixture.issuer);
  expect(parameters.get("client_id")).toBe(fixture.id);
  if (fragment) expect(parameters.get("session_state")).toBe(fixture.nonce);
  return code;
}

function expectError(response, fixture, error, description) {
  const parameters = expectCallback(response);
  expect([...parameters.keys()].sort())
    .toEqual(["error", "error_description", "state"]);
  expect(parameters.get("error")).toBe(error);
  expect(parameters.get("error_description")).toBe(description);
  expect(parameters.get("state")).toBe(fixture.state);
}

test("response_mode=fragment returns the code and state in the fragment",
  async ({ ignoreHTTPSErrors, browser }) => {
    await withAuthorizeClient({ ignoreHTTPSErrors, browser }, async (fixture) => {
      expect(fixture.provider.advancedOAuth2Config.clientsCanSkipConsent).toBe(true);
      const response = await fixture.get({ response_mode: "fragment" }, true);
      expectCode(expectCallback(response, true), fixture, true);
    });
  });

test("response_mode=form_post returns matching hidden fields and action query",
  async ({ ignoreHTTPSErrors, browser }) => {
    await withAuthorizeClient({ ignoreHTTPSErrors, browser }, async (fixture) => {
      expect(fixture.provider.advancedOAuth2Config.clientsCanSkipConsent).toBe(true);
      const requestParameters = { response_mode: "form_post" };
      const response = await fixture.get(requestParameters, true);
      expect(response.status()).toBe(200);
      expect(response.headers()["content-type"]).toBe("text/html;charset=UTF-8");
      expect(response.headers().location).toBeUndefined();
      expectNoCache(response);

      const forms = fixture.forms(response);
      expect(forms).toHaveLength(1);
      const [form] = forms;
      expect(form.method).toBe("post");
      expect(form.inputs.every((input) => input.type === "hidden")).toBe(true);
      const parameters = new URLSearchParams(form.inputs.map(({ name, value }) => [name, value]));
      expectCode(parameters, fixture);

      const action = new URL(form.action);
      expect(action.hash).toBe("");
      // Restlet duplicates the response in the action query.
      // The target action is the registered callback without these parameters.
      expect([...action.searchParams.entries()].sort())
        .toEqual([...parameters.entries()].sort());
      action.search = "";
      expect(action.href).toBe(REDIRECT_URI);
      await expectAutomaticPost(response, browser, ignoreHTTPSErrors, form,
        fixture.url(requestParameters));
    });
  });

for (const mode of ["form_post", "fragment"]) {
  test(`response_mode=${mode} keeps invalid_scope in the callback query`,
    async ({ ignoreHTTPSErrors, browser }) => {
      await withAuthorizeClient({ ignoreHTTPSErrors, browser }, async (fixture) => {
        const response = await fixture.get({
          response_mode: mode, scope: "s7pr02-invalid-scope",
        });
        // Restlet selects error placement from response_type=code.
        // The target contract applies the requested response mode to errors.
        expectError(response, fixture, "invalid_scope",
          "Unknown/invalid scope(s): [s7pr02-invalid-scope]");
      });
    });
}

async function expectAutomaticPost(response, browser, ignoreHTTPSErrors, form, authorizeUrl) {
  const context = await browser.newContext({ ignoreHTTPSErrors, serviceWorkers: "block" });
  try {
    const renderUrl = new URL(authorizeUrl).href;
    const html = await response.text();
    const responseHeaders = response.headers();
    const headers = { "content-type": responseHeaders["content-type"] };
    const policy = responseHeaders["content-security-policy"];
    if (policy !== undefined) headers["content-security-policy"] = policy;
    // Replay Restlet's self-contained page and intercept its callback locally.
    await context.route("**/*", (route) => {
      const request = route.request();
      if (request.method() === "GET" && request.url() === renderUrl) {
        return route.fulfill({ status: 200, headers, body: html });
      }
      return route.fulfill({
        status: 200, contentType: "text/plain", body: "captured",
      });
    });
    const page = await context.newPage();
    const [request] = await Promise.all([
      page.waitForRequest((candidate) =>
        candidate.isNavigationRequest() && candidate.url() !== renderUrl
        && candidate.frame() === page.mainFrame(),
      { timeout: 5000 }),
      page.goto(renderUrl, { waitUntil: "commit" }),
    ]);
    expect(request.method()).toBe("POST");
    expect(request.url()).toBe(new URL(form.action).href);
    expect(request.headers()["content-type"])
      .toMatch(/^application\/x-www-form-urlencoded(?:;|$)/i);
    const submitted = new URLSearchParams(request.postData() ?? "");
    expect([...submitted.entries()].sort())
      .toEqual(form.inputs.map(({ name, value }) => [name, value]).sort());
  } finally {
    await context.close();
  }
}

test("prompt=none without a session returns interaction_required",
  async ({ ignoreHTTPSErrors, browser }) => {
    await withAuthorizeClient({ ignoreHTTPSErrors, browser }, async (fixture) => {
      expectError(await fixture.get({ prompt: "none" }), fixture,
        "interaction_required",
        "The request requires some interaction that is not allowed.");
    });
  });

test("prompt=none with a session and implied consent returns a code",
  async ({ ignoreHTTPSErrors, browser }) => {
    await withAuthorizeClient({ ignoreHTTPSErrors, browser }, async (fixture) => {
      expect(fixture.provider.advancedOAuth2Config.clientsCanSkipConsent).toBe(true);
      const response = await fixture.get({ prompt: "none" }, true);
      expectCode(expectCallback(response), fixture);
    });
  });

test("prompt=none without saved consent returns consent_required",
  async ({ ignoreHTTPSErrors, browser }) => {
    await withAuthorizeClient({
      ignoreHTTPSErrors, browser, consentImplied: false,
    }, async (fixture) => {
      expectError(await fixture.get({ prompt: "none" }, true), fixture,
        "consent_required", "The request requires consent.");
    });
  });

test("prompt=consent reopens consent after the same grant was saved",
  async ({ ignoreHTTPSErrors, browser }) => {
    await withRealmProvider({
      ignoreHTTPSErrors,
      // The default OpenDJ identity store allows writes to postalAddress.
      providerConfig: { coreOAuth2Config: { savedConsentAttribute: "postalAddress" } },
    }, async (realm) => {
      await realm.bootstrapAgentService();
      await withAuthorizeClient({
        ignoreHTTPSErrors, browser, realm, consentImplied: false,
      }, async (fixture) => {
        expectError(await fixture.get({ prompt: "none" }, true), fixture,
          "consent_required", "The request requires consent.");
        const csrf = await expectConsent(await fixture.get({}, true), fixture);
        const approved = expectCode(expectCallback(await fixture.approve({}, csrf)), fixture);

        const attribute = fixture.provider.coreOAuth2Config.savedConsentAttribute;
        expect(Boolean(attribute)).toBe(true);
        const owner = await fixture.readOwner(attribute);
        expect([owner[attribute]].flat().some((value) => {
          if (typeof value !== "string") return false;
          const [client, ...scopes] = value.trim().split(/\s+/);
          return client === fixture.id && scopes.sort().join(" ") === "openid profile";
        })).toBe(true);

        const replayCode = expectCode(expectCallback(await fixture.get({}, true)), fixture);
        expect(replayCode !== approved, "Authorization reuses the saved grant and issues a fresh code").toBe(true);
        await expectConsent(await fixture.get({ prompt: "consent" }, true), fixture, { prompt: "consent" });
      });
    });
  });

test("prompt=login redirects to login and invalidates the presented session",
  async ({ ignoreHTTPSErrors, browser }) => {
    await withAuthorizeClient({ ignoreHTTPSErrors, browser }, async (fixture) => {
      await fixture.session();
      const before = await fixture.validateSession();
      expect(before.valid).toBe(true);
      expect(before.uid).toBe(fixture.ownerName);

      const response = await fixture.get({ prompt: "login" }, true);
      expect(response.status()).toBe(301);
      expectNoCache(response);
      const locations = response.headersArray()
        .filter(({ name }) => name.toLowerCase() === "location");
      expect(locations).toHaveLength(1);
      const location = new URL(locations[0].value);
      expect(location.username).toBe("");
      expect(location.password).toBe("");
      expect(location.origin + location.pathname).toBe(`${OPENAM_BASE}/UI/Login`);
      expect(location.hash).toBe("");
      expect([...location.searchParams.keys()].sort()).toEqual(["goto", "realm"]);
      expect(location.searchParams.get("realm")).toBe("/");
      const actual = new URL(location.searchParams.get("goto"));
      const expected = new URL(fixture.url({ prompt: "" }));
      expect(actual.username).toBe("");
      expect(actual.password).toBe("");
      expect(actual.origin + actual.pathname)
        .toBe(expected.origin + expected.pathname);
      expect(actual.hash).toBe("");
      expect([...actual.searchParams.entries()].sort())
        .toEqual([...expected.searchParams.entries()].sort());
      expect((await fixture.validateSession()).valid).toBe(false);
    });
  });

for (const prompt of ["none login", "none consent", "select_account"]) {
  test(`prompt=${prompt} returns the current bad_request error`,
    async ({ ignoreHTTPSErrors, browser }) => {
      await withAuthorizeClient({ ignoreHTTPSErrors, browser }, async (fixture) => {
        // Restlet returns bad_request; the OIDC target error is invalid_request.
        expectError(await fixture.get({ prompt }), fixture,
          "bad_request", `Prompt parameter ${prompt} is invalid or unsupported`);
      });
    });
}

async function expectConsent(response, fixture, parameters = {}) {
  expect(response.status()).toBe(200);
  expect(response.headers()["content-type"]).toBe("text/html;charset=UTF-8");
  expect(response.headers().location).toBeUndefined();
  expectNoCache(response);
  const html = await response.text();
  expect(html.includes("isSaveConsentEnabled: true"), "Consent page enables saving").toBe(true);
  expect(pageDataValue(html, "clientId")).toBe(fixture.id);
  expect(pageDataValue(html, "responseType")).toBe("code");
  expect(pageDataValue(html, "redirectUri")).toBe(REDIRECT_URI);
  expect(pageDataValue(html, "state")).toBe(fixture.state);
  expect(pageDataValue(html, "scope")?.split(" ").sort())
    .toEqual(["openid", "profile"]);

  const target = new URL(fixture.url(parameters));
  const formTarget = pageDataValue(html, "formTarget")?.replace(/^\\+(?=\/)/, "");
  expect(formTarget).toBe(target.pathname + target.search);
  const csrf = pageDataValue(html, "csrf");
  expect(Boolean(csrf?.trim())).toBe(true);
  const cookies = response.headersArray().filter(({ name, value }) =>
    name.toLowerCase() === "set-cookie" && /^(?:__Host-)?oauth2_csrf=/.test(value));
  expect(cookies).toHaveLength(1);
  const cookie = cookies[0].value.split(";")[0];
  expect(cookie.slice(cookie.indexOf("=") + 1)).toBe(csrf);
  return csrf;
}
