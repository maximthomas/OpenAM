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

import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { statSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import { ADMIN_PASS, ADMIN_USER, OPENAM_BASE, getAdminToken } from "../common/openam-commons.mjs";
import { startSdkProxy } from "./sdk-proxy.mjs";

const source = fileURLToPath(new URL("./ReadConfig.java", import.meta.url));
const verifier = fileURLToPath(new URL("./prepare-artifacts.py", import.meta.url));
const realms = "/json/global-config/realms";
const rootSuffix = process.env.OPENAM_ROOT_SUFFIX;

test.use({ trace: "off", screenshot: "off", video: "off" });

async function request(path, method, headers = {}, data) {
  try {
    return await fetch(OPENAM_BASE + path, {
      method,
      headers: { "Content-Type": "application/json", "Accept-API-Version": "protocol=1.0,resource=1.0",
        ...headers },
      body: data === undefined ? undefined : JSON.stringify(data),
      redirect: "manual",
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    throw new Error("OpenAM fixture or session request failed");
  }
}

async function body(response, operation) {
  if (!response.ok) throw new Error(operation + " returned HTTP " + response.status);
  try {
    return await response.json();
  } catch {
    throw new Error(operation + " returned invalid JSON");
  }
}

function sessionRequest(token, action) {
  return request("/json/realms/root/sessions?_action=" + action, "POST", {
    iPlanetDirectoryPro: token, "Accept-API-Version": "protocol=1.0,resource=1.2",
  });
}

async function sessionIdentity(token) {
  const response = await request("/json/realms/root/users?_action=idFromSession", "POST", {
    iPlanetDirectoryPro: token, "Accept-API-Version": "protocol=1.0,resource=2.0",
  });
  if (response.status === 401) return null;
  const identity = await body(response, "Session identity");
  if (typeof identity.id !== "string" || !identity.id) {
    throw new Error("Session identity did not return a user ID");
  }
  return identity.id;
}

async function ensureLoggedOut(token) {
  if (await sessionIdentity(token) === null) return;
  await body(await sessionRequest(token, "logout"), "Fallback session logout");
  if (await sessionIdentity(token) !== null) throw new Error("Fallback session logout left a valid session");
}

function sdkPaths() {
  const { CLIENTSDK_CURRENT_JAR: current, CLIENTSDK_CURRENT_SHA256: currentSha256,
    CLIENTSDK_RELEASED_JAR: released, CLIENTSDK_SERVLET_API_JAR: servletApi,
    OPENAM_WAR_REVISION: warRevision, OPENAM_DEPLOYED_WAR_SHA256: warSha256 } = process.env;
  if (!current || !currentSha256 || !released || !servletApi || !rootSuffix?.trim()) {
    throw new Error("Set CLIENTSDK_CURRENT_JAR, CLIENTSDK_CURRENT_SHA256, CLIENTSDK_RELEASED_JAR, " +
      "CLIENTSDK_SERVLET_API_JAR and OPENAM_ROOT_SUFFIX");
  }
  if (!/^[a-f0-9]{64}$/.test(warSha256 ?? "") || !/^[a-f0-9]{40}$/.test(warRevision ?? "")) {
    throw new Error("Set OPENAM_DEPLOYED_WAR_SHA256 and OPENAM_WAR_REVISION after verifying the deployed WAR");
  }
  if (!statSync(servletApi, { throwIfNoEntry: false })?.isFile()) {
    throw new Error("Client SDK artifact preparation failed: Jakarta Servlet API JAR is missing");
  }
  try {
    const metadata = JSON.parse(execFileSync("python3", [verifier, "verify", current, released, currentSha256],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }));
    return { current: resolve(current), released: resolve(released), servletApi: resolve(servletApi), metadata };
  } catch (failure) {
    const message = failure.stderr?.trim();
    throw new Error(message?.startsWith("Client SDK artifact preparation failed:")
      ? message : "Client SDK artifact verification could not run");
  }
}

function clientProperties(directory) {
  const server = new URL(OPENAM_BASE);
  return [
    "com.iplanet.am.serverMode=false",
    "com.iplanet.services.debug.level=off",
    "com.iplanet.services.debug.directory=" + directory,
    "com.iplanet.am.sdk.package=com.iplanet.am.sdk.remote",
    "com.sun.identity.sm.sms_object_class_name=com.sun.identity.sm.jaxrpc.SMSJAXRPCObject",
    "com.iplanet.am.sdk.caching.enabled=false",
    "com.sun.identity.sm.cache.enabled=false",
    "com.sun.identity.sm.ldap.enableProxy=false",
    "com.sun.identity.idm.remote.notification.enabled=false",
    "com.sun.identity.sm.notification.enabled=false",
    "com.iplanet.am.session.client.polling.enable=true",
    "com.iplanet.am.naming.url=" + OPENAM_BASE + "/namingservice",
    "com.iplanet.am.server.protocol=" + server.protocol.slice(0, -1),
    "com.iplanet.am.server.host=" + server.hostname,
    "com.iplanet.am.server.port=" + (server.port || (server.protocol === "https:" ? "443" : "80")),
    "com.iplanet.am.services.deploymentDescriptor=" + server.pathname,
    "com.iplanet.am.cookie.name=iPlanetDirectoryPro",
    "com.sun.identity.sm.root.suffix=" + rootSuffix,
  ].join("\n");
}

async function runClient(classpath, realm, value, proxy, report) {
  const directory = await mkdtemp(join(tmpdir(), "openam-clientsdk-"));
  try {
    await writeFile(join(directory, "AMConfig.properties"), clientProperties(directory), { mode: 0o600 });
    const java = process.env.JAVA_HOME ? join(process.env.JAVA_HOME, "bin", "java") : "java";
    const child = spawn(java, ["-Dhttp.proxyHost=127.0.0.1", "-Dhttp.proxyPort=" + proxy.port,
      "-Dhttp.nonProxyHosts=127.0.0.1", "--source", "11", "-cp", [directory, ...classpath].join(delimiter),
      source, ADMIN_USER, "/" + realm, value, proxy.registrationUrl], {
      env: { PATH: process.env.PATH, LANG: process.env.LANG },
      cwd: directory,
      stdio: ["pipe", "pipe", "ignore"],
    });
    let started = true;
    child.on("error", () => { started = false; });
    child.stdin.on("error", () => {});
    const closed = new Promise((resolve) => child.once("close", (code, signal) => resolve({ code, signal })));
    const limiter = setTimeout(() => child.kill("SIGKILL"), 60_000);

    try {
      child.stdin.write(Buffer.from(ADMIN_PASS, "utf8").toString("base64") + "\n");
      for await (const line of createInterface({ input: child.stdout })) {
        if (line === "CLIENTSDK restored") {
          report.restored = true;
          const session = proxy.getSession();
          const identity = session ? await sessionIdentity(session) : null;
          report.validBeforeRead = identity?.toLowerCase() === ADMIN_USER.toLowerCase();
          if (report.validBeforeRead) proxy.allowRead();
          child.stdin.end(report.validBeforeRead ? "read\n" : "stop\n");
        } else if (line === "CLIENTSDK read") {
          report.read = true;
        } else if (line === "CLIENTSDK logout") {
          report.logout = true;
        } else {
          const stage = /^CLIENTSDK failure (jdk|login|issued|register|restore|verify|principal|validate|read|logout|bootstrap-logout)$/.exec(line)?.[1];
          if (stage) report.failures.push(stage);
        }
      }
      const { code, signal } = await closed;
      report.jvmExited = started && code === 0;
      if (!started || code !== 0 || signal) throw new Error("SDK JVM failed to exit normally");
    } finally {
      clearTimeout(limiter);
      if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
      await closed;
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
    report.temporaryFilesRemoved = true;
  }
}

async function runScenario(variant, rejectRead, info) {
  if (new URL(OPENAM_BASE).protocol !== "http:") {
    throw new Error("The Client SDK test proxy requires an HTTP OpenAM test instance");
  }
  const artifacts = sdkPaths();
  const report = {
    artifact: variant,
    sdk: artifacts.metadata[variant],
    warSha256: process.env.OPENAM_DEPLOYED_WAR_SHA256,
    warRevision: process.env.OPENAM_WAR_REVISION,
    testRevision: process.env.GITHUB_SHA ?? process.env.OPENAM_TEST_REVISION,
    topology: process.env.OPENAM_TEST_TOPOLOGY ?? "embedded OpenDJ",
    location: process.env.GITHUB_ACTIONS === "true" ? "GitHub Actions" : "local",
    restored: false, validBeforeRead: false, read: false, logout: false, invalidAfterLogout: false,
    jvmExited: false, temporaryFilesRemoved: false, realmRemoved: false, failures: [],
  };
  const realm = "clientsdk" + randomUUID().replaceAll("-", "");
  const realmResource = realms + "/" + Buffer.from("/" + realm).toString("base64url");
  const config = "/json/realms/root/realms/" + realm + "/realm-config/services/baseurl";
  const value = "https://" + realm + ".example.invalid";
  const targetDn = "ou=default,ou=organizationconfig,ou=1.0,ou=amRealmBaseURL,ou=services,o=" +
    realm + ",ou=services," + rootSuffix;
  let adminToken;
  let realmRequested = false;
  let proxy;
  const errors = [];
  try {
    try {
      adminToken = await getAdminToken({ post: (_, { headers }) =>
        request("/json/authenticate", "POST", headers, {}) });
    } catch {
      throw new Error("Fixture administrator login failed");
    }
    if (typeof adminToken !== "string" || !adminToken) throw new Error("Fixture administrator login did not return a session");
    const headers = { iPlanetDirectoryPro: adminToken };
    realmRequested = true;
    await body(await request(realms + "?_action=create", "POST", headers,
      { name: realm, parentPath: "/", active: true, aliases: [] }), "Fixture realm creation");
    await body(await request(config + "?_action=create", "POST", headers,
      { source: "FIXED_VALUE", fixedValue: value }), "Fixture configuration write");
    proxy = await startSdkProxy(OPENAM_BASE, targetDn, rejectRead);
    await runClient([artifacts[variant], artifacts.servletApi], realm, value, proxy, report);
    if (proxy.getSession()) report.invalidAfterLogout = await sessionIdentity(proxy.getSession()) === null;
  } catch (failure) {
    errors.push(failure.message);
  } finally {
    const sdkSession = proxy?.getSession();
    const bootstrapSessions = proxy?.getBootstrapSessions() ?? [];
    if (proxy) {
      report.naming = proxy.naming;
      report.reads = proxy.reads;
      await proxy.close();
    }
    if (sdkSession && !report.invalidAfterLogout) {
      try {
        await ensureLoggedOut(sdkSession);
      } catch {
        errors.push("Fallback SDK session cleanup failed");
      }
    }
    for (const token of bootstrapSessions) {
      try {
        await ensureLoggedOut(token);
      } catch {
        errors.push("SDK application session cleanup failed");
      }
    }
    if (adminToken) {
      if (realmRequested) {
        try {
          const headers = { iPlanetDirectoryPro: adminToken };
          const deleted = await request(realmResource, "DELETE", headers);
          if (!deleted.ok && deleted.status !== 404) throw new Error("Realm deletion failed");
          report.realmRemoved = (await request(realmResource, "GET", headers)).status === 404;
          if (!report.realmRemoved) throw new Error("Realm still visible after cleanup");
        } catch {
          errors.push("Fixture realm cleanup could not be verified");
        }
      }
      try {
        await ensureLoggedOut(adminToken);
      } catch {
        errors.push("Fixture administrator session cleanup failed");
      }
    }
    const result = JSON.stringify(report);
    console.log("Client SDK result " + result);
    await info.attach("client-sdk-result", { body: result, contentType: "application/json" });
  }
  if (errors.length) throw new Error(errors.join("\n"));
  return report;
}

function expectSuccessfulRead(report) {
  expect(report.read, "SDK read must return the exact saved value").toBe(true);
}

for (const variant of ["current", "released"]) {
  for (const rejectRead of [false, true]) {
    const mode = rejectRead ? "reports targeted SOAP read failure" : "reads saved configuration over SOAP";
    test(variant + " Client SDK " + mode, async ({}, info) => {
      const report = await runScenario(variant, rejectRead, info);
      expect(report, "SDK session and cleanup").toMatchObject({
        restored: true, validBeforeRead: true, logout: true, invalidAfterLogout: true,
        jvmExited: true, temporaryFilesRemoved: true, realmRemoved: true,
      });
      expect(report.naming, "Naming advertised the contacted SMS endpoint").toEqual(expect.arrayContaining([
        expect.objectContaining({ status: 200, advertisedSms: true }),
      ]));
      expect(report.reads.length, "Observed SOAP reads of the fixture").toBeGreaterThan(0);
      for (const read of report.reads) {
        expect(read, "SOAP read of the fixture used the restored session").toMatchObject({
          method: "POST", operation: "read", sameSession: true, advertisedEndpoint: true,
          rejectedByProxy: rejectRead, status: rejectRead ? 503 : 200,
        });
      }
      if (rejectRead) {
        expect(report.failures).toEqual(["read"]);
        expect(() => expectSuccessfulRead(report)).toThrow("SDK read must return the exact saved value");
      } else {
        expect(report.failures).toEqual([]);
        expectSuccessfulRead(report);
      }
    });
  }
}
