import { QRCodeSVG } from "qrcode.react";
import { useCallback, useEffect, useState } from "react";
import { AddressForm, CHANNELS, type Channel } from "./AddressForm";
import {
  api, ApiError, deleteAccount, signOut, type Address, type CodeSent, type MfaStatus, type Session, type User,
} from "./authClient";
import { CodeForm, messageOf } from "./CodeForm";

const PATHS = { email: "email", whatsapp: "phone_number" } as const;

/** Runs a sensitive action. When the server wants a fresh proof first, it asks for it and runs the action again. */
function useConfirmed() {
  const [asking, setAsking] = useState<{ error: ApiError; again: () => Promise<unknown> } | null>(null);
  const [problem, setProblem] = useState("");

  const run = useCallback(async (action: () => Promise<unknown>) => {
    setProblem("");
    try {
      await action();
    } catch (error) {
      if (error instanceof ApiError && error.error) setAsking({ error, again: action });
      else setProblem(messageOf(error));
    }
  }, []);

  async function confirm(code: string) {
    await api("/auth/mfa/check", "POST", { code });
    const again = asking!.again;
    setAsking(null);
    await run(again);
  }

  /** For a form that shows its own errors: ask for the proof, and let the person press its button again. */
  const ask = (error: ApiError) => setAsking({ error, again: async () => {} });

  return { run, ask, problem, asking: asking?.error ?? null, confirm, cancel: () => setAsking(null) };
}

export function Account({ user, newAccount, onUser, onSignedOut }: {
  user: User;
  newAccount: boolean;
  onUser: (user: User) => void;
  onSignedOut: () => void;
}) {
  const { run, ask, problem, asking, confirm, cancel } = useConfirmed();
  const [endedOthers, setEndedOthers] = useState(0); // reloads the list of devices
  const others = () => setEndedOthers((times) => times + 1);
  const end = (action: () => Promise<void>) => run(async () => { await action(); onSignedOut(); });

  return (
    <>
      {problem && <p role="alert">{problem}</p>}
      {asking && (
        <section>
          <h1>Is it you?</h1>
          <p>{asking.message}</p>
          {asking.error === "mfa_required"
            ? <CodeForm label="Code from your authenticator app" button="Continue" supportEmail={asking.supportEmail}
                        onCode={confirm} />
            : <button onClick={() => end(signOut)}>Sign in again</button>}
          <button className="quiet" onClick={cancel}>Cancel</button>
        </section>
      )}
      <div className="sections" hidden={Boolean(asking)}>
        <section>
          <h1>{user.name ? `Hello, ${user.name}` : "Your account"}</h1>
          {newAccount && (
            <p className="note">We made a new account for {user.email ?? user.phone_number}. If you already have one,
              delete this one below and use your other sign-in option.</p>
          )}
          <Name user={user} onUser={onUser} run={run} />
          <button className="quiet" onClick={() => end(signOut)}>Sign out</button>
        </section>
        <Addresses user={user} onUser={(changed) => { onUser(changed); others(); }} ask={ask} />
        <Mfa run={run} onTurnedOn={others} />
        <Devices key={endedOthers} run={run} onEverywhere={() => end(() => signOut(true))} />
        <section>
          <h2>Delete account</h2>
          <p>This removes your account and signs you out everywhere. It can't be undone.</p>
          <button className="danger" onClick={() => {
            if (window.confirm("Delete your account for good?")) void end(deleteAccount);
          }}>Delete my account</button>
        </section>
      </div>
    </>
  );
}

type Run = (action: () => Promise<unknown>) => Promise<void>;

function Name({ user, onUser, run }: { user: User; onUser: (user: User) => void; run: Run }) {
  const [name, setName] = useState(user.name);
  return (
    <form onSubmit={(event) => {
      event.preventDefault();
      void run(async () => onUser(await api<User>("/auth/me", "PATCH", { name })));
    }}>
      <label>Name
        <input value={name} onChange={(event) => setName(event.target.value)} maxLength={80} autoComplete="name" />
      </label>
      <button type="submit" disabled={name.trim() === user.name}>Save</button>
    </form>
  );
}

function Addresses({ user, onUser, ask }: {
  user: User;
  onUser: (user: User) => void;
  ask: (error: ApiError) => void;
}) {
  const [changing, setChanging] = useState<Channel | null>(null);

  async function start(address: Address): Promise<CodeSent> {
    try {
      return await api<CodeSent>("/auth/address/start", "POST", address);
    } catch (error) {
      if (!(error instanceof ApiError) || !error.error) throw error;
      ask(error);
      throw new Error("Press the button again to send the code."); // what the form shows once the proof was given
    }
  }

  async function verify(address: Address, challenge_id: string, code: string) {
    onUser(await api<User>("/auth/address/verify", "POST", { ...address, challenge_id, code }));
    setChanging(null);
  }

  return (
    <section>
      <h2>Ways to sign in</h2>
      {CHANNELS.map((channel) => (
        <div key={channel} className="row">
          <span>{channel === "email" ? "Email" : "WhatsApp"}<small>{user[PATHS[channel]] ?? "Not added"}</small></span>
          <button className="quiet" onClick={() => setChanging(changing === channel ? null : channel)}>
            {changing === channel ? "Cancel" : user[PATHS[channel]] ? "Change" : "Add"}
          </button>
        </div>
      ))}
      {changing && <AddressForm key={changing} channel={changing} button="Send a code" start={start} verify={verify} />}
    </section>
  );
}

function Mfa({ run, onTurnedOn }: { run: Run; onTurnedOn: () => void }) {
  const [status, setStatus] = useState<MfaStatus | null>(null);
  const [setup, setSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [copied, setCopied] = useState(false);
  const [asked, setAsked] = useState<"backup-codes" | "disable" | null>(null);

  const load = useCallback(async () => setStatus(await api<MfaStatus>("/auth/mfa")), []);
  useEffect(() => void run(load), [run, load]);

  async function confirmSetup(code: string) {
    setCodes((await api<{ backup_codes: string[] }>("/auth/mfa/setup/confirm", "POST", { code })).backup_codes);
    setSetup(null);
    onTurnedOn();
  }

  async function giveCode(code: string) {
    const done = await api<{ backup_codes?: string[] }>(`/auth/mfa/${asked}`, "POST", { code });
    setAsked(null);
    if (done.backup_codes) setCodes(done.backup_codes);
    else await load();
  }

  return (
    <section>
      <h2>Two-step sign-in</h2>
      {codes ? (
        <>
          <p>Save these backup codes. Each one works once when you don't have your phone. They are shown only now.</p>
          <ul className="codes">{codes.map((code) => <li key={code}>{code}</li>)}</ul>
          <button className="quiet" onClick={() => run(async () => {
            await navigator.clipboard.writeText(codes.join("\n"));
            setCopied(true);
          })}>{copied ? "Copied" : "Copy"}</button>
          <button onClick={() => { setCodes(null); setCopied(false); void run(load); }}>I've saved my codes</button>
        </>
      ) : setup ? (
        <>
          <p>Scan this with your authenticator app, then enter the code it shows.</p>
          <div className="qr"><QRCodeSVG value={setup.otpauth_uri} size={176} marginSize={2} title="QR code for your authenticator app" /></div>
          <p className="hint">On this phone? <a href={setup.otpauth_uri}>Open your app</a>, or type this key:
            <code>{setup.secret}</code></p>
          <CodeForm label="Code from the app" button="Turn on" onCode={confirmSetup} />
          <button className="quiet" onClick={() => setSetup(null)}>Cancel</button>
        </>
      ) : asked ? (
        <>
          <CodeForm label="Code from your authenticator app" button={asked === "disable" ? "Turn off" : "Make new codes"}
                    supportEmail={status?.support_email} onCode={giveCode} />
          <button className="quiet" onClick={() => setAsked(null)}>Cancel</button>
        </>
      ) : status?.enabled ? (
        <>
          <p>On. You have {status.backup_codes_left} backup codes left.</p>
          <button className="quiet" onClick={() => setAsked("backup-codes")}>Make new backup codes</button>
          <button className="quiet" onClick={() => setAsked("disable")}>Turn off</button>
        </>
      ) : status && (
        <>
          <p>Off. Add a code from an authenticator app to every sign-in.</p>
          <button onClick={() => run(async () => setSetup(await api("/auth/mfa/setup", "POST")))}>Turn on</button>
        </>
      )}
    </section>
  );
}

function Devices({ run, onEverywhere }: { run: Run; onEverywhere: () => void }) {
  const [sessions, setSessions] = useState<Session[]>([]);
  const load = useCallback(
    async () => setSessions((await api<{ sessions: Session[] }>("/auth/sessions")).sessions), []);
  useEffect(() => void run(load), [run, load]);

  return (
    <section>
      <h2>Signed-in devices</h2>
      {sessions.map((session) => (
        <div key={session.session_id} className="row">
          <span>{session.label}{session.current && " (this one)"}
            <small>Last active {new Date(session.last_seen_at).toLocaleString()}</small></span>
          {!session.current && (
            <button className="quiet" onClick={() => run(async () => {
              await api(`/auth/sessions/${session.session_id}`, "DELETE");
              await load();
            })}>Sign out</button>
          )}
        </div>
      ))}
      <button className="quiet" onClick={onEverywhere}>Sign out everywhere</button>
    </section>
  );
}
