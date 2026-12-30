import { useRef, useState, type FormEvent } from "react";

export const messageOf = (problem: unknown) =>
  problem instanceof Error ? problem.message : "Something went wrong. Please try again.";

/** One box for every code: email, WhatsApp, authenticator and backup codes. One box is easier than six to paste into
 *  and to use with a screen reader, and `one-time-code` lets phones offer the code by themselves. */
export function CodeForm({ label, button, supportEmail, onCode }: {
  label: string;
  button: string;
  /** Given for authenticator codes: offers a backup code, and this address when those are lost too. */
  supportEmail?: string;
  /** Rejects when the server refuses the code. Its message is shown here. */
  onCode: (code: string) => Promise<unknown>;
}) {
  const [code, setCode] = useState("");
  const [backup, setBackup] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const plain = code.replace(/[\s-]/g, "");
  const ready = backup ? plain.length === 10 : /^\d{6}$/.test(plain);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!ready || busy) return;
    setBusy(true);
    setError("");
    try {
      await onCode(plain);
    } catch (problem) {
      setCode("");
      setError(messageOf(problem));
      input.current?.focus();
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit}>
      <label>
        {backup ? "Backup code" : label}
        <input
          key={String(backup)} // a new box, so the phone shows the right keyboard
          ref={input}
          autoFocus
          className="code"
          value={code}
          onChange={(event) => setCode(event.target.value)}
          inputMode={backup ? "text" : "numeric"}
          autoComplete={backup ? "off" : "one-time-code"}
          maxLength={backup ? 12 : 7}
          aria-invalid={Boolean(error)}
        />
      </label>
      {error && <p role="alert">{error}</p>}
      <button type="submit" disabled={!ready || busy}>{busy ? "Checking..." : button}</button>
      {supportEmail && (
        <p className="hint">
          <button type="button" className="link" onClick={() => { setBackup(!backup); setCode(""); setError(""); }}>
            {backup ? "Use your authenticator app" : "Use a backup code"}
          </button>
          {" "}Lost both? Email <a href={`mailto:${supportEmail}`}>{supportEmail}</a>.
        </p>
      )}
    </form>
  );
}
