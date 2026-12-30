import { useState } from "react";
import { AddressForm, CHANNELS } from "./AddressForm";
import { ApiError, finishMfa, startSignIn, verifySignIn, type Address, type MfaNeeded, type User } from "./authClient";
import { CodeForm } from "./CodeForm";

/** Address, then its code, then the authenticator code when MFA is on. New and existing people take the same steps. */
export function SignIn({ notice = "", onDone }: {
  /** Why the person has to sign in, when they didn't ask to. */
  notice?: string;
  onDone: (user: User, newAccount: boolean) => void;
}) {
  const [channel, setChannel] = useState(CHANNELS[0]);
  const [mfa, setMfa] = useState<MfaNeeded | null>(null);
  const [message, setMessage] = useState(notice);
  const other = CHANNELS.find((name) => name !== channel);

  function start(address: Address) {
    setMessage("");
    return startSignIn(address);
  }

  async function verify(address: Address, challengeId: string, code: string) {
    const done = await verifySignIn(address, challengeId, code);
    if ("mfa_required" in done) setMfa(done);
    else onDone(done.user, done.new_account);
  }

  async function giveMfaCode(code: string) {
    try {
      onDone((await finishMfa(mfa!.mfa_token, code)).user, false);
    } catch (problem) {
      if (!(problem instanceof ApiError) || problem.status !== 410) throw problem; // a wrong code: the form says so
      setMfa(null); // expired, or too many tries: from the start
      setMessage(problem.message);
    }
  }

  return (
    <section>
      <h1>{mfa ? "One more step" : "Sign in or sign up"}</h1>
      {message && <p role="alert">{message}</p>}
      {mfa ? (
        <>
          <CodeForm label="Code from your authenticator app" button="Sign in" supportEmail={mfa.support_email}
                    onCode={giveMfaCode} />
          <button className="quiet" onClick={() => setMfa(null)}>Start again</button>
        </>
      ) : (
        <AddressForm key={channel} channel={channel} button="Send me a code" start={start} verify={verify}>
          {other && (
            <button type="button" className="quiet" onClick={() => setChannel(other)}>
              {other === "email" ? "Use email instead" : "Use WhatsApp instead"}
            </button>
          )}
        </AddressForm>
      )}
    </section>
  );
}
