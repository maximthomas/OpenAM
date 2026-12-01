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
import {
  REDIRECT_URI, SCOPE, pkce, readOAuthPageModel, withConsentClient,
} from "../common/oauth2-fixtures.mjs";

test.use({ trace: "off", screenshot: "off" });

const TEXT = "S7 R&D < 3 > 1";

async function authorizationParams(clientId) {
  const { challenge } = await pkce();
  return new URLSearchParams({
    client_id: clientId, redirect_uri: REDIRECT_URI, response_type: "code",
    scope: SCOPE, code_challenge: challenge, code_challenge_method: "S256",
  });
}

async function assertEncodedText(page, value, expected) {
  expect(typeof value === "string", "HTML model field is present").toBe(true);
  expect(value.includes("&amp;") && value.includes("&lt;") && value.includes("&gt;"),
    "HTML model encodes ampersand and angle brackets").toBe(true);
  const decoded = await page.evaluate((encoded) => {
    const field = document.createElement("textarea");
    field.innerHTML = encoded;
    return field.value;
  }, value);
  expect(decoded === expected, "One HTML decode gives the original text").toBe(true);
}

test("encodes the authorization error description as text", async ({ ignoreHTTPSErrors, page }) => {
  await withConsentClient({ ignoreHTTPSErrors, authenticateOwner: false }, async ({ realm, client }) => {
    const params = await authorizationParams(client.id);
    params.append(TEXT, "first");
    params.append(TEXT, "second");
    const response = await client.request.get(realm.endpoint("nested", "/authorize", params));

    expect(response.status()).toBe(400);
    expect(response.headers()["content-type"]).toBe("text/html;charset=UTF-8");
    expect(response.headers().location === undefined, "Error has no Location").toBe(true);
    expect(response.headers()["cache-control"]).toBe("no-store");
    expect(response.headers().pragma).toBe("no-cache");
    const { error } = readOAuthPageModel(await response.text());
    expect(error?.message === "invalid_request", "Error is invalid_request").toBe(true);
    await assertEncodedText(page, error?.description,
      "Invalid Request, duplicate request parameter found : " + TEXT);
  });
});

for (const display of ["page", "popup"]) {
  test(`encodes the consent owner name in the ${display} model`, async ({ ignoreHTTPSErrors, page }) => {
    await withConsentClient({ ignoreHTTPSErrors, commonName: TEXT }, async ({ realm, client, session }) => {
      const params = await authorizationParams(client.id);
      params.set("display", display);
      const response = await session.get(realm.endpoint("nested", "/authorize", params));

      expect(response.status()).toBe(200);
      expect(response.headers()["content-type"]).toBe("text/html;charset=UTF-8");
      expect(response.headers()["cache-control"]).toBe("no-store");
      const html = await response.text();
      const content = display === "popup" ? await page.evaluate((source) => {
        const document = new DOMParser().parseFromString(source, "text/html");
        return document.querySelector("#print")?.innerHTML;
      }, html) : html;

      expect(Boolean(content), "Consent content is present in the selected view").toBe(true);
      const { oauth2Data } = readOAuthPageModel(content);
      expect(oauth2Data?.clientId === client.id, "Consent shows the provisioned client").toBe(true);
      await assertEncodedText(page, oauth2Data?.userName, TEXT);
    });
  });
}
