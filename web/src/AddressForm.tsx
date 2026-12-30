import { useEffect, useState, type FormEvent } from "react";
import type { Address, CodeSent } from "./authClient";
import { CodeForm, messageOf } from "./CodeForm";

export type Channel = "email" | "whatsapp";
/** The channels the server is set up for. Take one out if you use only the other. */
export const CHANNELS: readonly Channel[] = ["email", "whatsapp"];

/** An address, then the code sent to it. Used to sign in and to add an address to an account. */
export function AddressForm({ channel, button, start, verify, children }: {
  channel: Channel;
  button: string;
  start: (address: Address) => Promise<CodeSent>;
  verify: (address: Address, challengeId: string, code: string) => Promise<unknown>;
  children?: React.ReactNode;
}) {
  const [typed, setTyped] = useState("");
  const [sent, setSent] = useState<CodeSent | null>(null);
  const [wait, setWait] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const address: Address = channel === "email" ? { email: typed } : { phone_number: typed };

  useEffect(() => {
    if (wait <= 0) return;
    const timer = setTimeout(() => setWait(wait - 1), 1000);
    return () => clearTimeout(timer);
  }, [wait]);

  async function ask(event?: FormEvent) {
    event?.preventDefault();
    setBusy(true);
    setError("");
    try {
      const answer = await start(address);
      setSent(answer);
      setWait(answer.resend_in);
    } catch (problem) {
      setError(messageOf(problem));
    } finally {
      setBusy(false);
    }
  }

  if (sent) {
    return (
      <>
        <p>We sent a 6-digit code to <strong>{typed}</strong>. It works for 10 minutes.</p>
        <CodeForm label="6-digit code" button="Continue"
                  onCode={(code) => verify(address, sent.challenge_id, code)} />
        {error && <p role="alert">{error}</p>}
        <p className="hint">
          <button type="button" className="link" disabled={wait > 0 || busy} onClick={() => ask()}>
            {wait > 0 ? `Send a new code in ${wait} s` : "Send a new code"}
          </button>
          <button type="button" className="link" onClick={() => { setSent(null); setError(""); }}>Go back</button>
        </p>
      </>
    );
  }
  return (
    <form onSubmit={ask}>
      {channel === "email" ? (
        <label>Email
          <input key="email" required type="email" value={typed} onChange={(event) => setTyped(event.target.value)}
                 autoComplete="email" placeholder="ada@example.com" />
        </label>
      ) : (
        <label>WhatsApp number, with the country code
          <input key="whatsapp" required type="tel" value={typed} onChange={(event) => setTyped(event.target.value)}
                 autoComplete="tel" placeholder="+1 201 555 0123" />
        </label>
      )}
      {error && <p role="alert">{error}</p>}
      <button type="submit" disabled={busy}>{busy ? "Sending..." : button}</button>
      {children}
    </form>
  );
}
