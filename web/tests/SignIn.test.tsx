import { act } from "react";
import { createRoot } from "react-dom/client";
import { beforeEach, expect, test, vi } from "vitest";
import { SignIn } from "../src/SignIn";

vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);

const user = { id: "1", name: "", email: "ada@example.com", phone_number: null };
let answers: { status: number; body: unknown }[];
let asked: { path: string; body: Record<string, string> }[];
let page: HTMLElement;
const done = vi.fn();

beforeEach(async () => {
  answers = [];
  asked = [];
  done.mockReset();
  vi.stubGlobal("fetch", async (path: string, init: RequestInit) => {
    asked.push({ path, body: JSON.parse(String(init.body)) });
    const { status, body } = answers.shift()!;
    return new Response(JSON.stringify(body), { status });
  });
  document.body.innerHTML = "<div></div>";
  page = document.body.firstElementChild as HTMLElement;
  await act(async () => createRoot(page).render(<SignIn onDone={done} />));
});

async function type(value: string) {
  const input = page.querySelector("input")!;
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

async function press(name: string) {
  const button = [...page.querySelectorAll("button")].find((found) => found.textContent!.includes(name))!;
  await act(async () => button.click());
}

const sent = { status: 200, body: { status: "sent", challenge_id: "c1", resend_in: 60 } };

test("email, wrong code, right code, then the authenticator code", async () => {
  answers = [sent, { status: 400, body: { detail: "That code isn't right. 4 tries left." } },
    { status: 200, body: { mfa_required: true, mfa_token: "m1", support_email: "s@example.com" } },
    { status: 200, body: { access_token: "t", expires_in: 3600, new_account: false, user } }];
  await type("ada@example.com");
  await press("Send me a code");
  expect(page.textContent).toContain("ada@example.com");
  expect(page.querySelector("input")!.autocomplete).toBe("one-time-code");
  await type("000000");
  await press("Continue");
  expect(page.querySelector("[role=alert]")!.textContent).toContain("4 tries left");
  await type("123 456");
  await press("Continue");
  expect(done).not.toHaveBeenCalled();
  await type("654321");
  await press("Sign in");
  expect(done).toHaveBeenCalledWith(user, false);
  expect(asked.map((call) => call.path)).toEqual(["/auth/start", "/auth/verify", "/auth/verify", "/auth/mfa/login"]);
  expect(asked[2].body).toEqual({ email: "ada@example.com", challenge_id: "c1", code: "123456" });
  expect(asked[3].body).toEqual({ mfa_token: "m1", code: "654321" });
});

test("an expired second step starts the sign-in again and says why", async () => {
  answers = [sent, { status: 200, body: { mfa_required: true, mfa_token: "m1", support_email: "s@example.com" } },
    { status: 410, body: { detail: "This sign-in has expired. Please start again." } }];
  await press("Use WhatsApp instead");
  await type("+14155550123");
  await press("Send me a code");
  await type("123456");
  await press("Continue");
  await press("Use a backup code");
  await type("ABCDE-12345");
  await press("Sign in");
  expect(asked[0].body).toEqual({ phone_number: "+14155550123" });
  expect(asked[2].body.code).toBe("ABCDE12345");
  expect(page.querySelector("[role=alert]")!.textContent).toContain("expired");
  answers = [sent, { status: 200, body: { mfa_required: true, mfa_token: "m2", support_email: "s@example.com" } }];
  await type("+14155550123");
  await press("Send me a code");
  expect(page.querySelector("[role=alert]")).toBeNull(); // the old message is gone
  await type("123456");
  await press("Continue");
  await press("Start again");
  expect(page.textContent).toContain("Send me a code");
});
