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

import { isDeepStrictEqual } from "node:util";
import { expect, test } from "@playwright/test";
import { OPENAM_BASE } from "../common/openam-commons.mjs";
import { withRealmResourceSets } from "../common/oauth2-fixtures.mjs";

const COLLECTION = "/resource_set";
const SPELLINGS = ["nested", "legacy", "flat", "query"];
const WEAK_ETAG = /^W\/"-?\d+"$/;
const ITEM_LIFECYCLE = "characterizes first resource set registration and the item lifecycle in a child realm";

test.use({ trace: "off", screenshot: "off" });

function item(id) {
  return `${COLLECTION}/${encodeURIComponent(id)}`;
}

function expectJson(response, status) {
  expect(response.status()).toBe(status);
  expect(response.headers()["content-type"]?.split(";")[0]).toBe("application/json");
}

async function expectError(response, status, error, description) {
  expectJson(response, status);
  const body = await response.json();
  const receivedDescription = body?.error_description;
  const matchesDescription = typeof description === "string"
    ? receivedDescription === description
    : typeof receivedDescription === "string" && description.test(receivedDescription);
  const expected = { error, error_description: receivedDescription };
  expect(matchesDescription && isDeepStrictEqual(body, expected), `HTTP ${status} ${error} body`).toBe(true);
}

function expectNoCacheHeaders(response) {
  for (const name of ["cache-control", "pragma", "expires"]) {
    expect(response.headers()[name], name).toBeUndefined();
  }
}

async function expectRegistration(response, realm) {
  expectJson(response, 201);
  const body = await response.json();
  expect(body._id).toEqual(expect.stringMatching(/\S/));
  expect(response.headers().etag).toMatch(WEAK_ETAG);
  const policy = new URL(body.user_access_policy_uri);
  expect(policy.origin + policy.pathname).toBe(`${OPENAM_BASE}/XUI/`);
  expect([...policy.searchParams]).toEqual([["realm", `/${realm.name}`]]);
  expect(policy.hash).toBe(`#uma/share/${body._id}`);
  return body._id;
}

async function recordIdsNamed(owner, name) {
  const matched = [];
  for (const id of await owner.ids()) {
    const response = await owner.send("get", item(id));
    if (response.status() === 404) continue;
    expectJson(response, 200);
    const record = await response.json();
    expect(record._id).toBe(id);
    owner.remember(id, record);
    if (record.name === name) matched.push(id);
  }
  return matched;
}

test(ITEM_LIFECYCLE, async ({ ignoreHTTPSErrors }) => {
  await withRealmResourceSets({ ignoreHTTPSErrors }, async ({ realm, owners: [owner], prepareDeletion }) => {
    const cold = { name: owner.prefix + "first request", scopes: ["read"] };
    const first = await owner.send("post", COLLECTION, { data: cold });
    const coldId = await expectRegistration(first, realm);
    expect((await owner.read(coldId)).body).toMatchObject({ _id: coldId, ...cold });

    await owner.warmUp();
    const created = { name: owner.prefix + "item", scopes: ["read", "write"] };
    const id = await expectRegistration(await owner.send("post", COLLECTION, { data: created }), realm);
    const { response: initial, body: original } = await owner.read(id);
    expect(original).toMatchObject({ _id: id, ...created });
    const etag = initial.headers().etag;
    expect(etag).toMatch(WEAK_ETAG);

    for (const spelling of SPELLINGS) {
      const { response, body } = await owner.read(id, { spelling });
      expect(body).toEqual(original);
      expect(response.headers().etag).toBe(etag);
      expectNoCacheHeaders(response);
      const head = await owner.send("head", item(id), { spelling });
      expectJson(head, 200);
      expect(head.headers().etag).toBe(etag);
      expect(await head.text()).toBe("");
    }

    const cached = await owner.send("get", item(id), { headers: { "If-None-Match": etag } });
    expect(cached.status()).toBe(304);
    expect(cached.headers().etag).toBe(etag);
    expect(await cached.text()).toBe("");

    const update = { name: owner.prefix + "updated item", scopes: ["read"] };
    const rejected = await owner.send("put", item(id), { data: update });
    await expectError(rejected, 400, "server_error", /Require If-Match header to update Resource Set/);
    const unchanged = await owner.read(id);
    expect(unchanged.body).toEqual(original);
    expect(unchanged.response.headers().etag).toBe(etag);

    const updated = await owner.send("put", item(id), { headers: { "If-Match": etag }, data: update });
    expectJson(updated, 200);
    expect((await updated.json())._id).toBe(id);
    const updatedTag = updated.headers().etag;
    expect(updatedTag).toMatch(WEAK_ETAG);
    expect(updatedTag).not.toBe(etag);
    await prepareDeletion();
    const beforeDelete = await owner.read(id);
    expect(beforeDelete.body).toMatchObject({ _id: id, ...update });
    const currentTag = beforeDelete.response.headers().etag;
    expect(currentTag).toBe(updatedTag);
    const deleted = await owner.send("delete", item(id), { headers: { "If-Match": currentTag } });
    expect(deleted.status()).toBe(204);
    expect(await deleted.text()).toBe("");
    await owner.verifyGone(id);
    expect(await owner.ids()).not.toContain(id);
  });
});
