import { useCallback, useEffect, useState } from "react";
import { Account } from "./Account";
import { restore, whenSignedOut, type User } from "./authClient";
import { SignIn } from "./SignIn";

type Screen =
  | { name: "loading" | "offline" | "signIn"; notice?: string }
  | { name: "account"; user: User; newAccount: boolean };

export function App() {
  const [screen, setScreen] = useState<Screen>({ name: "loading" });

  const load = useCallback((notice?: string) => {
    setScreen({ name: "loading" });
    restore().then(
      (user) => setScreen(user ? { name: "account", user, newAccount: false } : { name: "signIn", notice }),
      () => setScreen({ name: "offline" })); // no clear answer: that never means signed out
  }, []);

  useEffect(() => {
    whenSignedOut(() => load("Your session has ended. Please sign in again."));
    load();
  }, [load]);

  if (screen.name === "loading") return <main aria-busy="true"><p className="center">Loading...</p></main>;
  if (screen.name === "offline") {
    return (
      <main>
        <section>
          <h1>We couldn't reach the server</h1>
          <p>If you were signed in, you still are. Please try again in a moment.</p>
          <button onClick={() => load()}>Try again</button>
        </section>
      </main>
    );
  }
  return (
    <main>
      {screen.name === "account"
        ? <Account user={screen.user} newAccount={screen.newAccount} onSignedOut={() => setScreen({ name: "signIn" })}
                   onUser={(user) => setScreen((now) => ( // a late answer about Ada must not change Bo's page
                     now.name === "account" && now.user.id === user.id ? { ...now, user } : now))} />
        : <SignIn notice={screen.notice} onDone={(user, newAccount) => setScreen({ name: "account", user, newAccount })} />}
    </main>
  );
}
