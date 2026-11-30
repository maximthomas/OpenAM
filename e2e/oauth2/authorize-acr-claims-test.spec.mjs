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
import { OPENAM_BASE } from "../common/openam-commons.mjs";
import { REDIRECT_URI, withIntrospectionClient, withRealmProvider } from "../common/oauth2-fixtures.mjs";

test.use({ trace: "off", screenshot: "off" });

const OPENID_SCOPE = "openid";
const CLIENT_ATTR = "com.forgerock.openam.oauth2provider.";

async function withAuthorizeClient(ignoreHTTPSErrors, providerConfig, run) {
  await withRealmProvider({ ignoreHTTPSErrors, providerConfig }, async (realm) => {
    await realm.bootstrapAgentService();
    await withIntrospectionClient({
      ignoreHTTPSErrors,
      realm,
      prefix: "s7j1",
      additionalGrantTypes: ["authorization_code"],
      clientData: {
        [CLIENT_ATTR + "scopes"]: ["[0]=" + OPENID_SCOPE],
        [CLIENT_ATTR + "redirectionURIs"]: ["[0]=" + REDIRECT_URI],
        [CLIENT_ATTR + "responseTypes"]: ["[0]=code"],
      },
    }, (client) => run(realm, client));
  });
}

function authorizeParams(client, state, extra) {
  return new URLSearchParams({
    response_type: "code",
    client_id: client.id,
    redirect_uri: REDIRECT_URI,
    scope: OPENID_SCOPE,
    state,
    ...extra,
  });
}

async function discover(realm, client) {
  const response = await client.request.get(realm.endpoint("nested", "/.well-known/openid-configuration"), {
    maxRedirects: 0,
  });
  expect(response.status(), "Realm discovery returns the direct response").toBe(200);
  return readJson(response, "Realm discovery");
}

async function readJson(response, label) {
  try {
    return await response.json();
  } catch {
    throw new Error(label + " returned invalid JSON (HTTP " + response.status() + ")");
  }
}

function parsedUrl(value, label) {
  try {
    return new URL(value);
  } catch {
    throw new Error(label + " is missing or malformed");
  }
}

function sortedQuery(params) {
  const sorted = new URLSearchParams(params);
  sorted.sort();
  return sorted.toString();
}

function expectLoginRedirect(response, realm, params, label) {
  expect(response.status(), label + " returns the direct login redirect").toBe(301);
  const location = parsedUrl(response.headers().location, label + " Location");
  expect(location.origin + location.pathname === OPENAM_BASE + "/UI/Login", label + " targets /UI/Login")
    .toBe(true);
  const realms = location.searchParams.getAll("realm");
  expect(realms.length === 1 && realms[0] === "/" + realm.name, label + " preserves the realm").toBe(true);
  const targets = location.searchParams.getAll("goto");
  expect(targets.length, label + " includes one goto").toBe(1);
  const goto = parsedUrl(targets[0], label + " goto");
  expect(goto.origin + goto.pathname === realm.endpoint("nested", "/authorize"), label + " goto targets /authorize")
    .toBe(true);
  expect(sortedQuery(goto.searchParams) === sortedQuery(params), label + " goto preserves all authorize parameters")
    .toBe(true);
  return location.searchParams;
}

test("acr_values selects the first supported login chain", async ({ ignoreHTTPSErrors }) => {
  const providerConfig = {
    advancedOIDCConfig: {
      loaMapping: { "s7-first": "ldapService", "s7-second": "amsterService" },
    },
  };

  await withAuthorizeClient(ignoreHTTPSErrors, providerConfig, async (realm, client) => {
    const discovery = await discover(realm, client);
    const supported = discovery?.acr_values_supported;
    expect(Array.isArray(supported) && supported.includes("s7-first") && supported.includes("s7-second"),
      "Discovery advertises both configured ACR values").toBe(true);

    const cases = [
      { acr: "s7-unknown s7-first s7-second", services: ["ldapService"] },
      { acr: "s7-unknown s7-second s7-first", services: ["amsterService"] },
      { acr: "s7-unknown", services: [] },
    ];
    for (const { acr, services } of cases) {
      const label = "acr_values=" + acr;
      const params = authorizeParams(client, "acr-login", { acr_values: acr });
      const response = await client.request.get(realm.endpoint("nested", "/authorize", params), { maxRedirects: 0 });
      const login = expectLoginRedirect(response, realm, params, label);
      const headers = response.headers();
      expect(headers["cache-control"] === "no-store", label + " returns Cache-Control: no-store").toBe(true);
      expect(headers.pragma === "no-cache", label + " returns Pragma: no-cache").toBe(true);
      const actualServices = login.getAll("service");
      expect(actualServices.length === services.length && actualServices.every((service, i) => service === services[i]),
        label + " selects the expected login service").toBe(true);
      expect(login.has("module"), label + " omits the login module").toBe(false);
    }
  });
});
