import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../src/lib/auth.ts", import.meta.url), "utf8");
const output = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;

// load runs auth.ts with a recording fetch. localStorage and document.cookie
// throw: the session is an HttpOnly cookie that script must never handle.
function load(respond) {
  const calls = [];
  const exports = {};
  const forbidden = () => {
    throw new Error("auth.ts touched script-readable token storage");
  };
  const document = {};
  Object.defineProperty(document, "cookie", { get: forbidden, set: forbidden });
  vm.runInNewContext(output, {
    exports,
    document,
    process: { env: {} },
    window: { location: { protocol: "https:" } },
    localStorage: { getItem: forbidden, setItem: forbidden, removeItem: forbidden },
    fetch: async (url, init = {}) => {
      calls.push({ url, init });
      return respond(url, init);
    },
  });
  return { auth: exports.auth, calls };
}

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

test("auth.ts never stores or reads a token in script-readable storage", () => {
  assert.doesNotMatch(source, /localStorage|document\.cookie|Authorization/);
});

test("session state comes from the server with the cookie attached", async () => {
  const { auth, calls } = load(() => json({ authenticated: true, subject: "ARTEX", expires_at: 1 }));
  // JSON round trip: objects built inside the vm context have another realm's prototype.
  assert.deepEqual(JSON.parse(JSON.stringify(await auth.session())), {
    authenticated: true,
    subject: "ARTEX",
    expires_at: 1,
  });
  assert.equal(calls[0].url, "/api/auth/session");
  assert.equal(calls[0].init.credentials, "same-origin");
  assert.equal(calls[0].init.headers, undefined);
  const user = await auth.currentUser();
  assert.equal(user.username, "ARTEX");
});

test("a signed-out answer, a server error or a network failure reads as signed out", async () => {
  for (const respond of [
    () => json({ authenticated: false }),
    () => json({ error: "x" }, 500),
    () => {
      throw new Error("offline");
    },
  ]) {
    const { auth } = load(respond);
    assert.equal((await auth.session()).authenticated, false);
    assert.equal(await auth.currentUser(), null);
  }
});

test("logout asks the server to expire the HttpOnly cookie", async () => {
  const { auth, calls } = load(() => new Response(null, { status: 204 }));
  await auth.logout();
  assert.equal(calls[0].url, "/api/auth/logout");
  assert.equal(calls[0].init.method, "POST");
  assert.equal(calls[0].init.credentials, "same-origin");
  const failing = load(() => {
    throw new Error("offline");
  });
  await failing.auth.logout();
});
