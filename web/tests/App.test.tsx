import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { App } from "../src/App";

vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);

type Answer = { status: number; body?: unknown };
const ada = { id: "1", name: "Ada", email: "ada@example.com", phone_number: null };
const bo = { id: "2", name: "Bo", email: "bo@example.com", phone_number: null };
const mfaNeeded = { error: "mfa_required", message: "Enter the code.", support_email: "s@example.com" };
let who: typeof ada | null;
let answers: Record<string, Answer[]>;
let asked: string[];
let page: HTMLElement;
let root: Root;

/** A small server: `who` is signed in, and `answers` holds what a call gets instead, once each. */
beforeEach(() => {
  who = ada;
  answers = {};
  asked = [];
  vi.stubGlobal("fetch", async (path: string, { method }: RequestInit) => {
    asked.push(`${method} ${path}`);
    const usual: Record<string, unknown> = {
      "POST /auth/token/refresh": { access_token: "t", expires_in: 3600, user_id: who?.id },
      "GET /auth/me": who,
      "GET /auth/mfa": { enabled: false, backup_codes_left: 0, support_email: "s@example.com" },
      "GET /auth/sessions": { sessions: [] },
      "POST /auth/mfa/check": { status: "ok" },
    };
    const { status, body } = answers[`${method} ${path}`]?.shift()
      ?? (who ? { status: 200, body: usual[`${method} ${path}`] ?? {} } : { status: 401, body: { detail: "over" } });
    return new Response(JSON.stringify(body ?? {}), { status });
  });
  document.body.innerHTML = "<div></div>";
  page = document.body.firstElementChild as HTMLElement;
  root = createRoot(page);
});
afterEach(async () => act(async () => root.unmount()));

const open = () => act(async () => root.render(<App />));
const visibleAlert = () => [...page.querySelectorAll("[role=alert]")].find((found) => !found.closest("[hidden]"))?.textContent;

async function press(name: string) {
  const button = [...page.querySelectorAll("button")].find((found) => found.textContent === name)!;
  await act(async () => button.click());
}

async function type(input: HTMLInputElement, value: string) {
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

test("a page that shows Ada turns into Bo's when Bo signed in from another tab, and deletes nobody", async () => {
  await open();
  expect(page.textContent).toContain("Hello, Ada");
  who = bo;
  answers["DELETE /auth/me"] = [{ status: 401 }];
  vi.stubGlobal("confirm", () => true);
  await press("Delete my account");
  expect(page.textContent).toContain("Hello, Bo");
  expect(asked.filter((call) => call === "DELETE /auth/me")).toHaveLength(1);
});

test("a late answer about Ada doesn't put her name on Bo's page", async () => {
  await open();
  let late = (_answer: Response) => {};
  const usual = fetch;
  vi.stubGlobal("fetch", (path: string, init: RequestInit) =>
    init.method === "PATCH" ? new Promise<Response>((answer) => { late = answer; }) : usual(path, init));
  await type(page.querySelector("input[autocomplete=name]")!, "Ada L");
  await press("Save");
  who = bo;
  answers["POST /auth/mfa/setup"] = [{ status: 401 }];
  await press("Turn on");
  expect(page.textContent).toContain("Hello, Bo");
  await act(async () => late(new Response(JSON.stringify({ ...ada, name: "Ada L" }), { status: 200 })));
  expect(page.textContent).toContain("Hello, Bo");
});

test("a session that ended leads to the sign-in page and says why", async () => {
  await open();
  who = null;
  await press("Sign out");
  expect(page.textContent).toContain("Sign in or sign up");
  expect(visibleAlert()).toContain("Your session has ended");
});

test("a first visit shows no message, and an outage never says signed out", async () => {
  answers["POST /auth/token/refresh"] = [{ status: 503 }];
  await open();
  expect(page.textContent).toContain("If you were signed in, you still are");
  who = null;
  await press("Try again");
  expect(page.textContent).toContain("Sign in or sign up");
  expect(visibleAlert()).toBeUndefined();
});

test("a new address after the fresh proof: the form says what to do next", async () => {
  answers["POST /auth/address/start"] = [{ status: 403, body: { detail: mfaNeeded } }];
  await open();
  await press("Add");
  await type(page.querySelector("input[type=tel]")!, "+14155550123");
  await press("Send a code");
  expect(page.textContent).toContain("Is it you?");
  await type(page.querySelector("input.code")!, "123456");
  await press("Continue");
  expect(page.textContent).not.toContain("Is it you?");
  expect(visibleAlert()).toBe("Press the button again to send the code.");
});

test("a failure while proving who you are is shown", async () => {
  answers["POST /auth/mfa/setup"] = [{ status: 403, body: { detail: { ...mfaNeeded, error: "sign_in_again" } } }];
  answers["POST /auth/signout"] = [{ status: 503, body: { detail: "The service is busy." } }];
  await open();
  await press("Turn on");
  await press("Sign in again");
  expect(visibleAlert()).toBe("The service is busy.");
});
