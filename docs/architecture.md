# Architecture

## Which secret lives where

This table is the heart of the design. Each secret is in the one place where it does the least harm if it leaks.

| Secret | With the person | On the server | Lasts |
|---|---|---|---|
| 6-digit code | Their inbox or WhatsApp | Redis, a keyed hash | 10 minutes, one use |
| Challenge id | The page's memory | Redis, its hash | 10 minutes |
| Session cookie | httpOnly cookie | MongoDB, its hash | 30 days, never extended |
| Refresh token | httpOnly cookie, sent only to `/auth/token` | MongoDB, its hash | Replaced at every use |
| Access token | The page's memory | Not stored. Its session is checked | 1 hour |
| Authenticator secret | The authenticator app | MongoDB, encrypted. During setup Redis, encrypted, for 15 minutes | Until MFA is turned off |
| Backup codes | Wherever they saved them | MongoDB, keyed hashes | One use each |
| MFA sign-in token | The page's memory | Redis, its hash | 5 minutes, one use |

Redis holds only short-lived things. If it is lost, nobody is signed out: people ask for a new code.

## Why it is built this way

**One flow for signing up and signing in.** A code is always sent, and the account is made when the code comes back. So
the answer never tells a stranger who has an account, and nobody can hold an account under your address. The price: a
person who joined with WhatsApp and later types their email gets a second account. The answer then has
`new_account: true`, and the page tells them. To join the two, they delete the new account and add the email to the old
one.

**A challenge id.** A code works only for the browser that asked for it. Seeing somebody's code isn't enough, and a
stranger can't use up the tries of a code they didn't ask for.

**Both a token and a session.** The access token names the user and the session. The session record is what makes it
valid. So signing out takes effect at once, not when the token expires.

**Keyed hashes for codes.** There are only a million 6-digit codes. A plain hash can be reversed in under a second by
trying them all. The key isn't in Redis, so a stolen copy of Redis is useless. Addresses and IPs are hashed the same
way.

**The next refresh token is derived, not random.** Two tabs often renew at the same moment. Both must end up with the
same new token, or the second one looks like a thief.

**Two cookies.** The session cookie uses `__Host-`, so another subdomain can't plant one. The refresh cookie is sent to
one route only, so it stays out of every other request. Both are needed to renew. Another subdomain can still plant a
second refresh cookie, so the server looks at every one it receives.

**An MFA setup belongs to one browser.** If it belonged to the person, somebody else in the account could start one,
keep the secret, and wait for the owner to turn that same one on.

## Renewing

What `/auth/token/refresh` does with the refresh token it receives:

| The token is | Result |
|---|---|
| The current one | Swapped for the next one |
| The previous one, within 120 seconds of the swap | The same next one again: a retry or a second tab |
| Anything older or unknown | Treated as copied: the session ends for everybody holding it |
| Missing | 401. The session stays |

## The session cache

Every request checks that its session still exists. The answer is remembered for 30 seconds in the server process, and
requests that arrive together share one database read.

- Signing out deletes the record first and forgets the cached answer after. A check that was already running isn't
  remembered.
- When the database is slow or down the answer is 503. Letting the request through would accept signed-out tokens, and
  a 401 would sign everybody out.
- Each process has its own memory, so another process can accept a signed-out token until its 30 seconds are over. That
  is enough to add an address and own the account. So `current_user`, `recently_confirmed` and `signed_in_now` never use
  the memory, and every route that changes something uses one of them.

You can run as many processes as you like: all shared state is in MongoDB and Redis.

## Every limit

| Limit | Value | Where |
|---|---|---|
| Life of a code | 10 minutes | `codes.CODE_SECONDS` |
| Tries per code | 5 | `codes.CODE_TRIES` |
| Wait for a new code | 60 seconds | `codes.RESEND_SECONDS` |
| Codes per address | 5 an hour | `codes.CODES_PER_HOUR` |
| Wrong codes in a row per address | 10 a day | `codes.GUESSES_PER_DAY` |
| Requests per network | 30 an hour | `AUTH_IP_REQUESTS_PER_HOUR` |
| WhatsApp messages, all together | 500 an hour | `WHATSAPP_MAX_PER_HOUR` |
| Session | 30 days | `AUTH_SESSION_DAYS` |
| Access token | 1 hour | `tokens.ACCESS_TOKEN_SECONDS` |
| MFA step of a sign-in | 5 minutes, 5 tries | `mfa.LOGIN_SECONDS`, `mfa.LOGIN_TRIES` |
| Wrong MFA codes in a row | 10 a day at sign-in, and 10 a day in the settings | `codes.GUESSES_PER_DAY` |
| MFA setup | 15 minutes, 10 tries | `mfa.SETUP_SECONDS`, `codes.GUESSES_PER_DAY` |
| Fresh proof | 15 minutes | `mfa.PASS_SECONDS` |

A guesser gets 10 tries a day against a million codes: 1 chance in 100,000 a day for each address. An authenticator code
is compared with three valid ones (now, and 30 seconds either side), so there it is 3 in 100,000.

If you change the life of a code, also change the "10 minutes" in the emails, the page and the WhatsApp template.

## Data

| Collection | One record is | Unique |
|---|---|---|
| `users` | A person: `name`, `email`, `phone_number`, `created_at` | Each email, each number |
| `auth_sessions` | A signed-in browser. MongoDB deletes it when it expires | |
| `user_mfa` | A person with MFA on. No record means MFA is off | One per person |

An address is stored only after its owner proved it. **If you import people from elsewhere, don't write unproven
addresses into these fields**: whoever has the address could sign in to that account. The `_id` must be text, not an
ObjectId. Write emails in lower case and numbers like `+14155550123`, or the person gets a second account.

## Another database

Rewrite `api/db/store.py` and `api/db/mongo.py`. Nothing else touches the database. Functions marked ATOMIC must stay
one conditional write, and the two unique indexes are part of the security.
