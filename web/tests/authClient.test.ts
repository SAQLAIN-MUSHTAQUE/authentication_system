import { beforeEach, expect, test, vi } from "vitest";

type Client = typeof import("../src/authClient");
type Answer = { status: number; body?: unknown };

let client: Client;
let asked: { path: string; method: string; token: string | null; body: unknown }[];
let answers: Record<string, (Answer | Error)[]>;

/** Answers each path with its list, one after another, and keeps what was asked. */
beforeEach(async () => {
  asked = [];
  answers = {};
  vi.stubGlobal("fetch", async (path: string, init: RequestInit) => {
    const token = new Headers(init.headers).get("authorization");
    asked.push({ path, method: init.method!, token, body: init.body ? JSON.parse(String(init.body)) : undefined });
    expect(init.credentials).toBe("include");
    const answer = answers[path]?.shift() ?? new Error(`unexpected call to ${path}`);
    if (answer instanceof Error) throw answer;
    return new Response(answer.body === undefined ? "not json" : JSON.stringify(answer.body), { status: answer.status });
  });
  vi.resetModules();
  client = await import("../src/authClient");
});

const ok = (body: unknown): Answer => ({ status: 200, body });
const token = (access_token: string, user_id = "1") => ok({ access_token, expires_in: 3600, user_id });
const user = { id: "1", name: "", email: "ada@example.com", phone_number: null };
const paths = () => asked.map((call) => call.path);

async function signIn() {
  answers["/auth/verify"] = [ok({ access_token: "first", expires_in: 3600, new_account: true, user })];
  await client.verifySignIn({ email: "ada@example.com" }, "challenge", "123456");
}

test("signing in keeps the token in memory only", async () => {
  await signIn();
  answers["/auth/me"] = [ok(user)];
  expect(await client.api("/auth/me")).toEqual(user);
  expect(asked[0].body).toEqual({ email: "ada@example.com", challenge_id: "challenge", code: "123456" });
  expect(asked[1].token).toBe("Bearer first");
  expect(localStorage.length + sessionStorage.length).toBe(0);
  expect(document.cookie).toBe("");
});

test("with MFA on, the first step gives no token", async () => {
  answers["/auth/verify"] = [ok({ mfa_required: true, mfa_token: "m", support_email: "s@example.com" })];
  expect(await client.verifySignIn({ email: "a@example.com" }, "c", "123456")).toHaveProperty("mfa_required", true);
  answers["/auth/mfa/login"] = [ok({ access_token: "second", expires_in: 3600, new_account: false, user })];
  await client.finishMfa("m", "654321");
  answers["/auth/me"] = [ok(user)];
  await client.api("/auth/me");
  expect(asked.map((call) => call.token)).toEqual([null, null, "Bearer second"]);
});

test("a reload restores the person from the cookies, or finds them signed out", async () => {
  answers["/auth/token/refresh"] = [token("new"), { status: 401, body: { detail: "over" } }];
  answers["/auth/me"] = [ok(user)];
  expect(await client.restore()).toEqual(user);
  expect(await client.restore()).toBeNull();
});

test("requests that fail together share one renewal and are sent again", async () => {
  await signIn();
  answers["/a"] = [{ status: 401 }, ok("a")];
  answers["/b"] = [{ status: 401 }, ok("b")];
  answers["/auth/token/refresh"] = [token("new")];
  expect(await Promise.all([client.api("/a"), client.api("/b")])).toEqual(["a", "b"]);
  expect(paths().filter((path) => path === "/auth/token/refresh")).toHaveLength(1);
  expect(asked.slice(-2).map((call) => call.token)).toEqual(["Bearer new", "Bearer new"]);
});

test.each(["DELETE", "POST", "GET"])("a %s is never repeated as somebody who signed in from another tab", async (method) => {
  const signedOut = vi.fn();
  client.whenSignedOut(signedOut);
  await signIn();
  answers["/auth/me"] = [{ status: 401 }];
  answers["/auth/token/refresh"] = [token("bo's", "2")];
  await expect(client.api("/auth/me", method)).rejects.toMatchObject({ status: 401 });
  expect(paths()).toEqual(["/auth/verify", "/auth/me", "/auth/token/refresh"]);
  expect(signedOut).toHaveBeenCalledOnce();
  answers["/auth/token/refresh"] = [token("bo's", "2")]; // the page then asks who is signed in, and shows Bo
  answers["/auth/me"] = [ok({ ...user, id: "2" })];
  expect(await client.restore()).toMatchObject({ id: "2" });
});

test("a late answer is not repeated either, when the page already shows somebody else", async () => {
  const signedOut = vi.fn();
  client.whenSignedOut(signedOut);
  await signIn();
  let late = (_answer: Response) => {};
  const usual = fetch;
  vi.stubGlobal("fetch", (path: string, init: RequestInit) =>
    path === "/slow" ? (asked.push({ path, method: init.method!, token: null, body: null }),
      new Promise<Response>((answer) => { late = answer; })) : usual(path, init));
  const slow = client.api("/slow", "DELETE");
  answers["/auth/token/refresh"] = [token("bo's", "2")];
  answers["/auth/me"] = [ok({ ...user, id: "2" })];
  await client.restore(); // the page now shows Bo
  late(new Response("{}", { status: 401 }));
  await expect(slow).rejects.toMatchObject({ status: 401 });
  expect(paths().filter((path) => path === "/slow")).toHaveLength(1);
  expect(signedOut).not.toHaveBeenCalled(); // and Bo's page stays as it is
});

test("an answer that isn't JSON is an error, and an empty one isn't", async () => {
  await signIn();
  answers["/invoices"] = [{ status: 200 }]; // such as the page itself, when the proxy doesn't know the path
  await expect(client.api("/invoices")).rejects.toMatchObject({ status: 200 });
  vi.stubGlobal("fetch", async () => new Response(null, { status: 204 }));
  expect(await client.api("/invoices", "DELETE")).toBeNull();
});

test("only a 401 from the renewal signs the person out", async () => {
  const signedOut = vi.fn();
  client.whenSignedOut(signedOut);
  await signIn();
  answers["/a"] = [{ status: 401 }, { status: 401 }, { status: 401 }, { status: 503, body: { detail: "busy" } }];
  answers["/auth/token/refresh"] = [new Error("offline"), { status: 503, body: { detail: "busy" } }];
  await expect(client.api("/a")).rejects.toMatchObject({ status: 0 });
  await expect(client.api("/a")).rejects.toMatchObject({ status: 503, message: "busy" });
  expect(signedOut).not.toHaveBeenCalled();
  answers["/auth/token/refresh"] = [{ status: 401 }];
  await expect(client.api("/a")).rejects.toMatchObject({ status: 401 });
  expect(signedOut).toHaveBeenCalledOnce();
});

test("a failed sign-out is reported, not hidden", async () => {
  await signIn();
  answers["/auth/signout"] = [{ status: 503, body: { detail: "busy" } }, ok({})];
  await expect(client.signOut()).rejects.toThrow("busy");
  await client.signOut();
  answers["/auth/me"] = [ok(user)];
  await client.api("/auth/me");
  expect(asked.at(-1)!.token).toBeNull();
});

test("tabs take turns to renew and to sign in", async () => {
  const request = vi.fn((_name: string, work: () => Promise<unknown>) => work());
  vi.stubGlobal("navigator", { locks: { request } });
  answers["/auth/token/refresh"] = [{ status: 401 }];
  expect(await client.restore()).toBeNull();
  await signIn();
  expect(request.mock.calls.map(([name]) => name)).toEqual(["auth-cookies", "auth-cookies"]);
  vi.unstubAllGlobals();
});

test("errors carry the server's message and what it asks for", () => {
  const { ApiError } = client;
  expect(new ApiError(400, "Wrong code").message).toBe("Wrong code");
  expect(new ApiError(500, undefined).message).toMatch(/try again/i);
  expect(new ApiError(403, { error: "mfa_required", message: "Enter it", support_email: "s@example.com" }))
    .toMatchObject({ message: "Enter it", error: "mfa_required", supportEmail: "s@example.com" });
});
