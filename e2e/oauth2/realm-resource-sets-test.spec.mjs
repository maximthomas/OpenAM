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
import { isDeepStrictEqual } from "node:util";
import { expect, test } from "@playwright/test";
import { OPENAM_BASE } from "../common/openam-commons.mjs";
import { unreportedRequest, withRealmProvider, withRealmResourceSets } from "../common/oauth2-fixtures.mjs";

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
    const { response, body: record } = await owner.inspect(id);
    if (response.status() === 404) continue;
    expectJson(response, 200);
    expect(record?._id).toBe(id);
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

    const { response: cached } = await owner.inspect(id, { headers: { "If-None-Match": etag } });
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

test("lists resource sets by owner through both collection routes in a child realm", async ({ ignoreHTTPSErrors }) => {
  await withRealmResourceSets({ ignoreHTTPSErrors, ownerCount: 2 }, async ({ realm, owners: [first, second] }) => {
    await first.warmUp();
    const data = { name: first.prefix + "first owner", scopes: ["read"] };
    const firstId = await expectRegistration(await first.send("post", COLLECTION, { data }), realm);
    const secondData = { name: second.prefix + "second owner", scopes: ["read"] };
    const secondId = await expectRegistration(await second.send("post", COLLECTION + "/", { data: secondData }), realm);
    expect(secondId).not.toBe(firstId);

    for (const [owner, ownId, foreignId, ownedData] of [
      [first, firstId, secondId, data],
      [second, secondId, firstId, secondData],
    ]) {
      for (const spelling of SPELLINGS) {
        expect((await owner.read(ownId, { spelling })).body).toMatchObject({ _id: ownId, ...ownedData });
        for (const path of [COLLECTION, COLLECTION + "/"]) {
          const list = await owner.send("get", path, { spelling });
          expectJson(list, 200);
          expectNoCacheHeaders(list);
          expect(list.headers().etag).toBeUndefined();
          const ids = await list.json();
          expect(ids).toEqual(expect.arrayContaining([ownId]));
          expect(ids).not.toContain(foreignId);

          const head = await owner.send("head", path, { spelling });
          expectJson(head, 200);
          expectNoCacheHeaders(head);
          expect(head.headers().etag).toBeUndefined();
          expect(await head.text()).toBe("");
        }
        const query = await owner.send("get", COLLECTION + "/", {
          spelling, params: { _queryId: "*" },
        });
        expectJson(query, 200);
        const ids = await query.json();
        expect(ids).toEqual(expect.arrayContaining([ownId]));
        expect(ids).not.toContain(foreignId);
      }
    }

    const original = await first.read(firstId);
    const duplicate = await first.send("post", COLLECTION + "/", { data });
    await expectError(duplicate, 400, "Bad Request", `A shared item with the name '${data.name}' already exists`);
    expect(await recordIdsNamed(first, data.name)).toEqual([firstId]);
    const unchanged = await first.read(firstId);
    expect(unchanged.body).toEqual(original.body);
    expect(unchanged.response.headers().etag).toBe(original.response.headers().etag);

    for (const method of ["get", "put", "delete"]) {
      const options = method === "get" ? {} : { headers: { "If-Match": "*" } };
      if (method === "put") options.data = { name: first.prefix + "rejected change", scopes: ["write"] };
      const rejected = method === "get" ? (await second.inspect(firstId)).response
        : await second.send(method, item(firstId), options);
      await expectError(rejected, 404, "not_found", `Resource set does not exist with id ${firstId}`);
      if (method !== "get") {
        const after = await first.read(firstId);
        expect(after.body).toEqual(original.body);
        expect(after.response.headers().etag).toBe(original.response.headers().etag);
      }
    }
  });
});

for (const [label, headers] of [
  ["a missing", {}],
  ["an invalid", { Authorization: "Bearer not-a-real-resource-set-token" }],
]) {
  test(`rejects ${label} bearer on child realm resource set routes`, async ({ ignoreHTTPSErrors }) => {
    const request = unreportedRequest.newContext({ ignoreHTTPSErrors, maxRedirects: 0 });
    const paths = [COLLECTION, COLLECTION + "/", item(randomUUID())];
    async function check(url) {
      const response = await request.get(url, { headers });
      await expectError(response, 401, "invalid_token",
        "The access token provided is expired, revoked, malformed, or invalid for other reasons.");
      expectNoCacheHeaders(response);
      // The target contract sends WWW-Authenticate: Bearer.
      expect(response.headers()["www-authenticate"]).toBeUndefined();
    }
    try {
      for (const path of paths) await check(`${OPENAM_BASE}/oauth2${path}`);
      await withRealmProvider({ ignoreHTTPSErrors, configureProvider: false }, async (realm) => {
        for (const path of paths) await check(realm.endpoint("nested", path));
      });
    } finally {
      await request.dispose();
    }
  });
}
