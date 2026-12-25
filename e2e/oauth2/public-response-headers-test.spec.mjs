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
import { REALM, ensureRootOAuth2Provider } from "../common/oauth2-fixtures.mjs";

const OAUTH2 = OPENAM_BASE + "/oauth2";

test("tokeninfo without a token returns 401 without a challenge", async ({ request }) => {
  for (const method of ["GET", "HEAD"]) {
    const response = await request.fetch(OAUTH2 + "/tokeninfo", { method, maxRedirects: 0 });
    expect(response.status(), method).toBe(401);
    if (method === "GET") {
      expect(response.headers()["content-type"], method).toBe("application/json");
      expect((await response.json()).error).toBe("invalid_token");
    }
    // Restlet omits the challenge. The target 401 response should include a Bearer challenge.
    expect(response.headers()["www-authenticate"], method + " WWW-Authenticate").toBeUndefined();
  }
});

test("OIDC discovery omits cache headers on both root paths", async ({ request, ignoreHTTPSErrors }) => {
  await ensureRootOAuth2Provider({ ignoreHTTPSErrors });
  for (const prefix of ["", "/realms/" + REALM]) {
    const path = prefix + "/.well-known/openid-configuration";
    for (const method of ["GET", "HEAD"]) {
      const label = method + " " + path;
      const response = await request.fetch(OAUTH2 + path, { method, maxRedirects: 0 });
      expect(response.status(), label).toBe(200);
      expect(response.headers()["content-type"], label).toBe("application/json;charset=UTF-8");
      if (method === "GET") {
        expect((await response.json()).issuer, label).toBe(OAUTH2);
      }
      expect(response.headers()["cache-control"], label + " Cache-Control").toBeUndefined();
      expect(response.headers().pragma, label + " Pragma").toBeUndefined();
      expect(response.headers().expires, label + " Expires").toBeUndefined();
    }
  }
});
