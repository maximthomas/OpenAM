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
import { randomUUID } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { OPENAM_BASE } from "../common/openam-commons.mjs";
import { hasStoredRegistrationAccessToken, REDIRECT_URI, unreportedRequest, withRealmProvider }
  from "../common/oauth2-fixtures.mjs";

test.use({ trace: "off", screenshot: "off" });

const CLIENT_LABEL = "com.forgerock.openam.oauth2provider.clientName";
const CLIENT_REDIRECTS = "com.forgerock.openam.oauth2provider.redirectionURIs";
const DENIED_RESPONSE = { error: "access_denied", error_description: "Access Token not valid" };

function decodedValues(values) {
  return [values].flat().map((value) => typeof value === "string" ? value.replace(/^\[\d+\]=/, "") : value);
}

async function verifyFirstRegistration(ignoreHTTPSErrors, spelling, allowDynamicRegistration) {
  const providerConfig = {
    advancedOIDCConfig: { allowDynamicRegistration, generateRegistrationAccessTokens: false },
  };
  await withRealmProvider({ ignoreHTTPSErrors, providerConfig }, async (realm) => {
    const config = (await realm.readProviderConfig())?.advancedOIDCConfig;
    expect(config?.allowDynamicRegistration, "Realm dynamic registration setting").toBe(allowDynamicRegistration);
    expect(config?.generateRegistrationAccessTokens, "Realm registration access tokens are disabled").toBe(false);

    const id = randomUUID();
    const name = "s7-registration-" + randomUUID();
    const attempt = realm.trackRegistration(id, name);
    const request = unreportedRequest.newContext({ ignoreHTTPSErrors, maxRedirects: 0 });
    let response, body;
    try {
      response = await request.post(realm.endpoint(spelling, "/connect/register"), {
        maxRetries: 0,
        data: { client_id: id, client_name: name, redirect_uris: [REDIRECT_URI] },
      });
      body = await response.json().catch(() => undefined);
      attempt.captureResponse(body);
    } finally {
      await request.dispose();
    }

    const exactDenial = isDeepStrictEqual(body, DENIED_RESPONSE);
    if (!allowDynamicRegistration && response.status() === 400 && exactDenial) attempt.confirmDenial();
    expect(response.status(), "First anonymous registration POST status").toBe(allowDynamicRegistration ? 201 : 400);
    const headers = response.headers();
    const mediaType = headers["content-type"]?.split(";")[0].trim().toLowerCase();
    expect(mediaType === "application/json", "Registration response media type is application/json").toBe(true);
    expect(headers["www-authenticate"] === undefined, "Registration WWW-Authenticate is absent").toBe(true);
    expect(headers["cache-control"] === undefined, "Registration Cache-Control is absent").toBe(true);
    expect(headers.pragma === undefined, "Registration Pragma is absent").toBe(true);

    if (allowDynamicRegistration) {
      expect(body?.client_id === id, "Response echoes the client ID").toBe(true);
      expect(body?.client_name === name, "Response echoes the client name").toBe(true);
      expect(isDeepStrictEqual(body?.redirect_uris, [REDIRECT_URI]), "Response echoes the redirect URI").toBe(true);
      expect(typeof body?.client_secret === "string" && body.client_secret.trim().length > 0,
        "Response contains a client secret").toBe(true);
      expect(body?.client_secret_expires_at === 0, "Client secret does not expire").toBe(true);
      expect(!Object.hasOwn(body, "registration_access_token"), "Response omits the registration access token")
        .toBe(true);
      // The management URI should use the registration realm:
      // ${OPENAM_BASE}/oauth2/realms/root/realms/<realm>/connect/register?client_id=<id>.
      expect(body?.registration_client_uri === OPENAM_BASE + "/oauth2/connect/register?client_id=" + id,
        "Restlet returns a root registration management URI").toBe(true);

      const stored = await attempt.readClient(id);
      expect(stored?._id === id, "CREST item contains the registered client ID").toBe(true);
      expect(isDeepStrictEqual(decodedValues(stored?.[CLIENT_LABEL]), [name]),
        "CREST item contains the registered client name").toBe(true);
      expect(isDeepStrictEqual(decodedValues(stored?.[CLIENT_REDIRECTS]), [REDIRECT_URI]),
        "CREST item contains the registered redirect URI").toBe(true);
      expect(hasStoredRegistrationAccessToken(stored), "Stored client has no registration access token").toBe(false);
      const clients = await attempt.listClients();
      expect(clients.length, "CREST collection contains one client after registration").toBe(1);
      expect(clients[0]._id === id && isDeepStrictEqual(decodedValues(clients[0][CLIENT_LABEL]), [name]),
        "CREST collection contains the registered client ID and name").toBe(true);
    } else {
      expect(exactDenial, "Registration denial contains only the expected error details").toBe(true);
      expect((await attempt.readClient(id)) === null, "CREST item returns HTTP 404 after denial").toBe(true);
      const clients = await attempt.listClients({ allowUninitialized: true });
      expect(clients.length, "CREST collection is empty after denial").toBe(0);
    }
  });
}

for (const spelling of ["nested", "legacy", "flat", "query"]) {
  test("accepts the first anonymous dynamic registration in an open child realm via " + spelling,
    async ({ ignoreHTTPSErrors }) => {
      await verifyFirstRegistration(ignoreHTTPSErrors, spelling, true);
    });
}

test("rejects the first anonymous dynamic registration in a closed child realm via nested",
  async ({ ignoreHTTPSErrors }) => {
    await verifyFirstRegistration(ignoreHTTPSErrors, "nested", false);
  });
