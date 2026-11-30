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
  REDIRECT_URI, pageDataValue, withAuthorizeClient,
} from "../common/oauth2-fixtures.mjs";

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
  expect(Boolean(parameters.get("code")?.trim())).toBe(true);
  expect(parameters.get("state")).toBe(fixture.state);
  expect(parameters.get("scope")?.split(" ").sort()).toEqual(["openid", "profile"]);
  expect(parameters.get("iss")).toBe(`${OPENAM_BASE}/oauth2`);
  expect(parameters.get("client_id")).toBe(fixture.id);
  if (fragment) expect(parameters.get("session_state")).toBe(fixture.nonce);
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
      const response = await fixture.get({ response_mode: "form_post" }, true);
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
      await expectAutomaticPost(response, browser, ignoreHTTPSErrors, form);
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

async function expectAutomaticPost(response, browser, ignoreHTTPSErrors, form) {
  const context = await browser.newContext({ ignoreHTTPSErrors, serviceWorkers: "block" });
  try {
    const renderUrl = "http://s7pr02.invalid/response";
    const html = await response.text();
    await context.route("**/*", (route) => {
      if (route.request().url() === renderUrl) {
        return route.fulfill({
          status: 200, contentType: response.headers()["content-type"], body: html,
        });
      }
      return route.fulfill({
        status: 200, contentType: "text/plain", body: "captured",
      });
    });
    const page = await context.newPage();
    const [request] = await Promise.all([
      page.waitForRequest((candidate) =>
        candidate.isNavigationRequest() && candidate.url() !== renderUrl,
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
