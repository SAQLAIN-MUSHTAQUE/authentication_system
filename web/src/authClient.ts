/** The browser's half of sign-in, without React: it works in any web app. The access token lives in this module's
 *  memory, never in localStorage, a URL or a cookie of our own. A reload gets a new one from the httpOnly cookies. */

/** Empty: the API is reached through the site's own address. Otherwise https://api.example.com. Without Vite, write it
 *  here. */
const BASE = (import.meta.env?.VITE_API_URL ?? "").replace(/\/$/, "");
const TRY_AGAIN = "Something went wrong. Please try again.";

export interface User {
  id: string;
  name: string;
  email: string | null;
  phone_number: string | null;
}
export type Address = { email: string } | { phone_number: string };
export interface SignedIn { access_token: string; expires_in: number; new_account: boolean; user: User }
export interface MfaNeeded { mfa_required: true; mfa_token: string; support_email: string }
export interface CodeSent { status: string; challenge_id: string; resend_in: number }
export interface Session { session_id: string; label: string; created_at: string; last_seen_at: string; current: boolean }
export interface MfaStatus { enabled: boolean; backup_codes_left: number; support_email: string }

/** `error` is "mfa_required" or "sign_in_again" when a sensitive action needs a fresh proof. Status 0: no answer. */
export class ApiError extends Error {
  readonly status: number;
  readonly error?: string;
  readonly supportEmail?: string;

  constructor(status: number, detail: unknown) {
    const given = (typeof detail === "object" && detail !== null ? detail : {}) as Record<string, string>;
    super(typeof detail === "string" ? detail : given.message ?? TRY_AGAIN);
    this.status = status;
    this.error = given.error;
    this.supportEmail = given.support_email;
  }
}

let accessToken: string | null = null;
let userId: string | null = null; // the person this page shows
let refreshing: Promise<boolean> | null = null;
let onSignedOut: () => void = () => {};

/** Called when the person this page shows is no longer the one signed in: the session is over, or somebody else signed
 *  in from another tab. Call restore() there and show what it finds. */
export function whenSignedOut(callback: () => void): void {
  onSignedOut = callback;
}

async function send(path: string, method: string, body?: unknown): Promise<Response> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (accessToken) headers["Authorization"] = `Bearer ${accessToken}`;
  try {
    return await fetch(BASE + path, {
      method, headers, credentials: "include", body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(30_000), // a renewal without an answer would keep the other tabs waiting
    });
  } catch {
    throw new ApiError(0, "We couldn't reach the server. Please try again.");
  }
}

async function read<T>(answer: Response): Promise<T> {
  const body = answer.status === 204 ? null : await answer.json().catch(() => undefined);
  if (!answer.ok || body === undefined) throw new ApiError(answer.status, body?.detail); // undefined: it wasn't JSON
  return body as T;
}

async function renew(): Promise<boolean> {
  const answer = await send("/auth/token/refresh", "POST");
  const done = answer.status === 401 ? null : await read<{ access_token: string; user_id: string }>(answer);
  // Tabs share their cookies. A button on Ada's page must never act on the account of Bo, who signed in elsewhere.
  accessToken = done && (userId === null || userId === done.user_id) ? done.access_token : null;
  if (accessToken) userId = done!.user_id;
  return accessToken !== null;
}

/** For calls that set cookies: tabs take turns, so an older cookie never overwrites a newer one. */
const inTurn = <T>(work: () => Promise<T>): Promise<T> =>
  navigator.locks ? navigator.locks.request("auth-cookies", work) as Promise<T> : work();

/** A new access token from the cookies. True: renewed. False: this person is signed out. Anything but a clear answer
 *  throws and keeps the person signed in, so a short outage signs nobody out. Requests that fail together share one
 *  call. */
function refresh(): Promise<boolean> {
  refreshing ??= inTurn(renew).finally(() => {
    refreshing = null;
  });
  return refreshing;
}

/** Every signed-in call goes through here. An expired token is renewed and the request sent again, once, and only for
 *  the person who sent it: a late answer can arrive when the page already shows somebody else. */
export async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const used = accessToken, who = userId;
  let answer = await send(path, method, body);
  if (answer.status === 401) {
    // Another request may have renewed it already.
    const renewed = userId === who && (accessToken !== used || (await refresh()));
    if (!renewed || !accessToken || userId !== who) {
      if (userId === who) onSignedOut();
      throw new ApiError(401, "Your session has expired. Please sign in again.");
    }
    answer = await send(path, method, body);
  }
  return read<T>(answer);
}

/** On page load, before choosing between the app and the sign-in page. Show a loading state until it settles. */
export async function restore(): Promise<User | null> {
  userId = null;
  return (await refresh()) ? api<User>("/auth/me") : null;
}

export const startSignIn = async (address: Address) => read<CodeSent>(await send("/auth/start", "POST", address));

export async function verifySignIn(address: Address, challengeId: string, code: string): Promise<SignedIn | MfaNeeded> {
  const done = await read<SignedIn | MfaNeeded>(
    await inTurn(() => send("/auth/verify", "POST", { ...address, challenge_id: challengeId, code })));
  if ("access_token" in done) remember(done);
  return done;
}

export async function finishMfa(mfaToken: string, code: string): Promise<SignedIn> {
  const done = await read<SignedIn>(
    await inTurn(() => send("/auth/mfa/login", "POST", { mfa_token: mfaToken, code })));
  remember(done);
  return done;
}

function remember(done: SignedIn): void {
  accessToken = done.access_token;
  userId = done.user.id;
}

export async function signOut(everywhere = false): Promise<void> {
  await api(everywhere ? "/auth/sessions" : "/auth/signout", everywhere ? "DELETE" : "POST");
  accessToken = userId = null;
}

export async function deleteAccount(): Promise<void> {
  await api("/auth/me", "DELETE");
  accessToken = userId = null;
}
