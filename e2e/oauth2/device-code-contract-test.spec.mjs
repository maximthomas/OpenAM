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
import { SCOPE, unreportedRequest } from "../common/oauth2-fixtures.mjs";

const DEVICE_CODE = "/device/code";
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

function codeForm(clientId) {
  return { client_id: clientId, scope: SCOPE, response_type: "device_code" };
}

function expectJson(response, status, label) {
  expect(response.status(), label + " HTTP status").toBe(status);
  const mediaType = response.headers()["content-type"]?.split(";")[0].trim().toLowerCase();
  expect(mediaType, label + " content type").toBe("application/json");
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
