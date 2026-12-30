# Security

The rules this project follows. The numbers are from the
[OWASP Application Security Verification Standard 4.0.3](https://github.com/OWASP/ASVS/tree/v4.0.3). They show which
rule each point answers. This is not a certification, and nobody outside the project has audited it.

## Codes

| Rule | ASVS |
|---|---|
| Made with a cryptographic random generator | 2.7.6 |
| Kept only as a keyed hash. Never logged, never in an email subject | 2.7.5 |
| Work once, for 10 minutes, and only for the request that asked for them | 2.7.2, 2.7.3 |
| Tries are counted before comparing, so guesses sent in parallel all count | 2.2.1 |
| Limits per code, address and network. IPv6 is counted per /64, the least one person gets | 2.2.1 |
| The answer is the same whether or not an account exists | |

## Sessions and tokens

| Rule | ASVS |
|---|---|
| A new random session at every sign-in, 256 bits | 3.2.1, 3.2.2 |
| Cookies are `HttpOnly`, `Secure`, `SameSite=Lax`. The session cookie uses `__Host-` | 3.4.1 to 3.4.4 |
| No token in a URL or in localStorage | 3.1.1, 3.2.3 |
| Signing out ends the session on the server | 3.3.1 |
| People see their sessions and can end one or all | 3.3.4 |
| The JWT algorithm is fixed. Issuer, audience, expiry, user and session are required | 3.5.3 |
| The renewal route refuses other origins | |

## MFA and changes to the account

| Rule | ASVS |
|---|---|
| With MFA on, the first code never opens a session | |
| Authenticator codes and backup codes work once | 2.6.1, 2.8.4 |
| Authenticator secrets are encrypted. Backup codes are 50 random bits, kept as keyed hashes with the user id | 2.6.2 |
| Turning MFA on, or replacing an address, ends every other session | |
| Signing in ends the session this browser had before | |
| An MFA setup can be confirmed only in the browser that started it | |
| Sensitive actions need a sign-in or MFA code from the last 15 minutes when they start | 3.7.1 |
| Changes to the account check the session in the database, not in memory | |
| The owner gets an email about every change. For a new address, the old email gets it | 2.2.3 |
| An address counts only after a code to it came back | |

## The app

| Rule | ASVS |
|---|---|
| Unexpected errors show a general message. Logs hold the place and type, not the values | 7.1.1, 7.4.1 |
| Sign-ins, sign-outs, wrong MFA codes and security changes are logged with the user id. Wrong email and WhatsApp codes are logged without one, because nobody is known yet. No address or code is ever logged | 7.1.3 |
| `Cache-Control: no-store` on every answer | 8.2.1 |
| The app doesn't start with a short, missing or repeated key, and the error doesn't print it | |

## Changing a key

| Key | What happens |
|---|---|
| `AUTH_JWT_SECRET` | Access tokens stop working. Browsers renew by themselves and nobody notices |
| `AUTH_HASH_SECRET` | Live codes and **all backup codes** stop working. People stay signed in |
| `AUTH_ENCRYPTION_KEYS` | Put the new key first and keep the old one after a comma. Each person moves to the new key when they next enter an authenticator code. Remove the old key later: whoever hasn't moved by then can sign in only with a backup code. The log names them |

Keep a safe copy of the last two. Use different keys for every environment.

## Known limits

- **Email and WhatsApp codes are a weak proof on their own.** ASVS 2.2.2 wants something stronger next to them. MFA is
  that, but it is optional here. To require it, add a guard to your own routes that refuses people without MFA.
- **A code can be passed on** by somebody who is tricked. Only passkeys prevent this.
- **Whoever controls the inbox or the phone number controls the account** when MFA is off. Phone numbers also get new
  owners after a while.
- **The codes of an address can be blocked** by a stranger: for an hour by asking for five, or for a day by entering ten
  wrong ones. This is the price of a hard limit on guessing. A person who added the other channel before can use that.
- **People on one network share one limit**, 30 requests an hour. Raise `AUTH_IP_REQUESTS_PER_HOUR` for offices, or one
  person can stop the others from signing in.
- **A patient stranger can learn that an address is in use.** The count of wrong codes starts again when the owner signs
  in, and somebody who keeps entering wrong ones can see that. "Wait 60 seconds" also shows that a code was just sent.
- **Sessions last 30 days.** That fits ASVS level 1. Level 2 asks for a new sign-in after 12 hours, or 30 minutes
  without use (3.3.2). `AUTH_SESSION_DAYS` goes down to one day.
- **A signed-out token can work for up to 30 seconds** in another server process, on routes that use only `signed_in`.
  Changes to the account refuse it at once.
- **A lost answer can end a session.** If a browser never receives the answer to a renewal and comes back more than two
  minutes later, it looks like a copied token and the person signs in again.
- **Ending another session doesn't ask for a new proof**, which ASVS 3.3.4 wants.
- **A reused authenticator code is refused and logged, but the owner isn't told** (2.8.5).
- **Security notices go by email only.** An account with just a WhatsApp number gets none.
- **There is no CAPTCHA.** Somebody with many networks can have codes sent to many people, and many IPv6 networks are
  easy to get. `WHATSAPP_MAX_PER_HOUR` limits the cost, but once it is reached **nobody** gets a WhatsApp code until the
  hour is over. The log says so. For a public launch, add a CAPTCHA or a proxy rule in front of `/auth/start`.
