# Passwordless authentication

A complete sign-in system you can run as it is or build into your own app. People sign in with a 6-digit code sent by
**email** or **WhatsApp**. There are no passwords to forget, reuse or leak.

Built with FastAPI, MongoDB, Redis and React.

- [What you get](#what-you-get)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Settings](#settings)
- [API](#api)
- [Use it in your app](#use-it-in-your-app)
- [Project layout](#project-layout)
- [Tests](#tests)
- [Going online](#going-online)
- [Known limits](#known-limits)

## What you get

| Feature | What it means |
|---|---|
| Codes by email or WhatsApp | Each works on its own. You can turn on one or both |
| One flow for everybody | Signing up and signing in are the same two steps. The answers never say who has an account |
| Real sessions | 30 days in each browser, stored on the server. Signing out also stops the access token |
| Rotating refresh tokens | A copied token is noticed and ends the session |
| Session cache | A signed-in request usually needs no database read |
| MFA | Google Authenticator, 1Password and similar apps, plus ten backup codes |
| Fresh proof for sensitive actions | Changing an address or deleting the account needs a sign-in or MFA code from the last 15 minutes |
| Device list | See every signed-in browser, end one, or end all |
| Limits | On codes, wrong tries, requests per network and WhatsApp messages |
| Security emails | The owner hears about every change to their sign-in |

## How it works

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as API
    participant R as Redis
    participant D as MongoDB
    B->>A: POST /auth/start (email or number)
    A->>R: check the limits, keep a keyed hash of the code
    A-->>B: challenge_id
    Note over A,B: the code arrives by email or WhatsApp
    B->>A: POST /auth/verify (challenge_id and code)
    A->>R: count the try, compare, delete the code
    A->>D: find or create the account, start the session
    A-->>B: two httpOnly cookies and a 1-hour access token
    B->>A: any request with the access token
    A->>D: is the session still live? (remembered for 30 seconds)
```

With MFA on, `/auth/verify` gives a five-minute token instead of a session, and `/auth/mfa/login` finishes the sign-in.

More detail: [docs/architecture.md](docs/architecture.md) explains the design, and
[docs/security.md](docs/security.md) lists the rules it follows.

## Quick start

You need Python 3.11 or newer, Node.js 24.15 or newer, and Docker (or your own MongoDB and Redis 7 or newer).

```bash
git clone https://github.com/SAQLAIN-MUSHTAQUE/authentication_system.git
cd authentication_system
make install              # Python and web packages
cp .env.example .env
make keys                 # prints three lines: paste them over the empty ones in .env
make stores               # MongoDB and Redis in Docker. Without Docker: see below
make run                  # the API on http://localhost:8000
```

In a second terminal:

```bash
make web                  # the page on http://localhost:5173
```

Open <http://localhost:5173> and type any email address. With `APP_ENV=local` and no email provider set, **the code is
printed in the terminal of the API**, so you can try everything without an account anywhere. The API's own
documentation is at <http://localhost:8000/docs> (local only).

The limits also apply while you try it: 5 codes an hour for one address, and about 15 sign-ins an hour from one
computer. `AUTH_IP_REQUESTS_PER_HOUR` raises the second one.

Always use `localhost` in the browser, not `127.0.0.1`. Browsers treat them as different sites.

### Without Docker

Install [MongoDB 8](https://www.mongodb.com/docs/manual/administration/install-on-linux/) (`mongod`) and
[Redis 7 or newer](https://redis.io/docs/latest/operate/oss_and_stack/install/) (`redis-server`). Then, instead of
`make stores`, keep this running in its own terminal:

```bash
make stores-local         # Ctrl+C stops both
```

The database is kept in `.data/`, and MongoDB's log is `.data/mongod.log`. A Redis that is already running is used as it
is.

On Ubuntu 26.04, MongoDB's own `resolute` source may not have the server yet. Use the `noble` one.

Without `make`, run the commands from the [Makefile](Makefile) by hand.

## Settings

Settings come from the environment or from `.env`. The app doesn't start when a required one is missing or unsafe.

### The app

| Name | Default | What it is |
|---|---|---|
| `APP_NAME` | `Example` | Shown in emails and in the authenticator app |
| `APP_ENV` | `production` | `local`, `staging` or `production`. Only `local` allows cookies over http and prints codes |
| `APP_SUPPORT_EMAIL` | **required** | Shown to people who are locked out |
| `APP_ORIGINS` | **required** | The sites that may call the API, comma-separated: `https://app.example.com`. With `APP_ENV=local` they start with `http://`, otherwise with `https://` |
| `APP_TRUSTED_IP_HEADER` | none | The header your own proxy sets with the visitor's IP. See [The proxy](docs/setup.md#the-proxy) |

### Keys and sign-in

| Name | Default | What it is |
|---|---|---|
| `AUTH_JWT_SECRET` | **required** | Signs access tokens. At least 32 characters |
| `AUTH_HASH_SECRET` | **required** | Keys the hashes of codes and derives refresh tokens. At least 32 characters |
| `AUTH_ENCRYPTION_KEYS` | **required** | Encrypts the authenticator secrets. Fernet keys, comma-separated, newest first |
| `AUTH_REDIS_URL` | **required** | `redis://` or, with TLS, `rediss://`. Redis 7 or newer |
| `AUTH_SESSION_DAYS` | `30` | How long a sign-in lasts, from 1 to 365. Using the app doesn't extend it |
| `AUTH_SESSION_CACHE_SECONDS` | `30` | How long a session check is remembered, up to 300. `0` checks the database every time |
| `AUTH_IP_REQUESTS_PER_HOUR` | `30` | Requests for email and WhatsApp codes and checks of them, per network. A sign-in uses two. Raise it when many people share one network, such as an office |

`make keys` prints the three keys. All of them must be different. What happens when you change one is in
[docs/security.md](docs/security.md#changing-a-key).

### Database

| Name | Default | What it is |
|---|---|---|
| `MONGO_URI` | **required** | `mongodb://` or `mongodb+srv://` |
| `MONGO_DATABASE` | **required** | The database name |

### Email and WhatsApp

Outside local development at least one must be set up. [docs/setup.md](docs/setup.md) has the steps.

| Name | Default | What it is |
|---|---|---|
| `SMTP_HOST` | none | Turns email on |
| `SMTP_PORT` | `587` | `587` (STARTTLS) or `465` (TLS) |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | none | From your email provider |
| `SMTP_SENDER` | **required** with email | `Example <no-reply@example.com>` |
| `SMTP_FALLBACK_HOST`, `SMTP_FALLBACK_PORT`, `SMTP_FALLBACK_USERNAME`, `SMTP_FALLBACK_PASSWORD` | none | A second provider for when the first one is down |
| `WHATSAPP_API_URL` | none | Turns WhatsApp on: `https://graph.facebook.com/<version>/<phone number id>` |
| `WHATSAPP_ACCESS_TOKEN` | **required** with WhatsApp | A permanent token of a system user |
| `WHATSAPP_CODE_TEMPLATE` | `sign_in_code` | The approved template |
| `WHATSAPP_TEMPLATE_LANGUAGE` | `en` | Must match the template exactly |
| `WHATSAPP_MAX_PER_HOUR` | `500` | For the whole app, because every message costs money |

The web page has one setting of its own, `VITE_API_URL`, needed at build time only when the API has another address than
the page.

## API

Everything is JSON. An address is either `{"email": "ada@example.com"}` or `{"phone_number": "+14155550123"}`.

### Signing in

| Route | Body | Answer |
|---|---|---|
| `POST /auth/start` | an address | `{"status": "sent", "challenge_id", "resend_in": 60}` |
| `POST /auth/verify` | the address, `challenge_id`, `code` | signed in, or `mfa_required` |
| `POST /auth/mfa/login` | `mfa_token`, `code` | signed in |
| `POST /auth/token/refresh` | nothing; the browser sends its cookies | `{"access_token", "expires_in", "user_id"}` |

```jsonc
// signed in; the cookies are set on the same answer
{"access_token": "...", "expires_in": 3600, "new_account": false,
 "user": {"id": "...", "name": "Ada", "email": "ada@example.com", "phone_number": null}}

// MFA is on: no session yet
{"mfa_required": true, "mfa_token": "...", "support_email": "support@example.com"}
```

### Signed in

Send `Authorization: Bearer <access_token>`. Routes marked **fresh** need a sign-in or MFA code from the last 15
minutes.

| Route | Body | What it does |
|---|---|---|
| `GET /auth/me` | | The account: `{"id", "name", "email", "phone_number"}` |
| `PATCH /auth/me` | `name` | Changes the name. Answers like `GET` |
| `DELETE /auth/me` | | Deletes the account. **Fresh** |
| `POST /auth/address/start` | an address | Sends a code to a new email or number. Answers like `/auth/start`. **Fresh** |
| `POST /auth/address/verify` | the address, `challenge_id`, `code` | Saves it, for signing in from now on. Answers like `GET /auth/me`. Replacing an address ends the other sessions |
| `POST /auth/signout` | | Ends this session |
| `GET /auth/sessions` | | `{"sessions": [{"session_id", "label", "created_at", "last_seen_at", "current"}]}`. `last_seen_at` changes when a browser renews its token, about once an hour |
| `DELETE /auth/sessions/{session_id}` | | Ends one |
| `DELETE /auth/sessions` | | Ends all, this one too. `ended` in the answer is how many |
| `GET /auth/mfa` | | `{"enabled", "backup_codes_left", "support_email"}` |
| `POST /auth/mfa/setup` | | `{"secret", "otpauth_uri"}` for the QR code. **Fresh** |
| `POST /auth/mfa/setup/confirm` | `code` | Turns MFA on and ends the other sessions. `{"backup_codes"}`: ten codes, shown only now |
| `POST /auth/mfa/check` | `code` | Counts as fresh for 15 minutes |
| `POST /auth/mfa/backup-codes` | `code` | `{"backup_codes"}`: ten new ones. The old ones stop working |
| `POST /auth/mfa/disable` | `code` | Turns MFA off |

`GET /health` answers `{"status": "healthy"}` when MongoDB and Redis answer.

### Errors

`detail` holds a sentence you can show. For the first two kinds of 403 below it is an object with `error`, `message` and
`support_email`.

| Status | Meaning | What the page does |
|---|---|---|
| 400 | Wrong or expired code, or a bad number | Show `detail` |
| 401 | The session is over | Renew once with `/auth/token/refresh`. If that is also 401, show the sign-in page |
| 403 `mfa_required` | A fresh MFA code is needed | Ask for it, call `/auth/mfa/check`, try again |
| 403 `sign_in_again` | A fresh sign-in is needed | Sign out and in again |
| 403 with a sentence | The request came from a site that isn't in `APP_ORIGINS` | Fix the setting |
| 404 | That session doesn't exist | Load the list again |
| 409 | The address is on another account, or MFA is already on | Show `detail` |
| 410 | The MFA step has expired | Start the sign-in again |
| 422 | The request is malformed. `detail` names the fields when it can | Show `detail` |
| 429 | Too many codes or tries | Show `detail` |
| 500 | Something unexpected. The log says where | Show `detail` |
| 503 | A code couldn't be sent, or a store is down | Say "try again". **Don't sign the person out** |

## Use it in your app

### In the API

Add your own routes next to the ones in `api/routes/`, include them in `api/__init__.py`, and say what each one needs:

```python
from fastapi import APIRouter, Depends

from api.middleware.auth import SignedIn, recently_confirmed, signed_in

router = APIRouter()


@router.get("/invoices")
async def invoices(who: SignedIn = Depends(signed_in)):  # anybody signed in
    return await load_invoices(who.user_id)


@router.delete("/bank-account")
async def remove_bank(who: SignedIn = Depends(recently_confirmed)):  # also a fresh proof
    ...
```

`signed_in` is fast, because it remembers a session for 30 seconds. For anything that matters use one that asks the
database: `signed_in_now`, `current_user` for the whole account, or `recently_confirmed` for a fresh proof.

When your app keeps data about people, delete it in `delete` in `api/services/accounts.py`.

### In the browser

[web/src/authClient.ts](web/src/authClient.ts) has no dependencies and works with any framework. Without
Vite, write the address of your API at its top.

```ts
import { api, restore, whenSignedOut } from "./authClient";

const show = async () => render(await restore());   // the person, or null: show the sign-in page
whenSignedOut(show);                                // the session is over, or another tab signed in as somebody else
await show();                                       // on page load
const invoices = await api<Invoice[]>("/invoices"); // renews an expired token by itself
```

`restore()` throws when the server can't be reached. Show a "try again" page then, because the person is still signed
in. [App.tsx](web/src/App.tsx) shows the whole pattern.

To sign somebody in, call `startSignIn`, then `verifySignIn`, and `finishMfa` when the answer has `mfa_required`.
`signOut` ends the session. [SignIn.tsx](web/src/SignIn.tsx) shows them in use.

- Add the paths of your own routes, such as `/invoices`, to `proxy` in [vite.config.ts](web/vite.config.ts). Otherwise
  they don't reach the API in development.
- If you use only email or only WhatsApp, take the other one out of `CHANNELS` in
  [AddressForm.tsx](web/src/AddressForm.tsx). Two of the web tests use both.

### Helping somebody who lost everything

When a person has lost both their authenticator and their backup codes, check who they are, then run this on the server:

```bash
.venv/bin/python -m api.reset_mfa ada@example.com               # or a number: +14155550123
docker exec <container> python -m api.reset_mfa ada@example.com   # when it runs in Docker
```

It turns MFA off, signs them out everywhere and tells them by email.

## Project layout

```
main.py                     starts the app
api/
  __init__.py               the app: startup, headers, CORS, errors
  core/config/settings.py   every setting
  routes/                   auth.py and mfa.py: thin, they call the services
  middleware/auth.py        who is signed in, fresh proof, the visitor's IP
  services/
    codes.py                one-time codes and their limits
    delivery.py             email and WhatsApp
    sign_in.py              signing in, adding an address
    sessions.py             cookies, renewal, the cache, signing out
    accounts.py             the name, deleting an account
    mfa.py                  authenticator, backup codes, the 15-minute pass
  db/                       mongo.py, documents.py, and store.py with every query
  schemas/auth.py           the shapes of requests and answers
  utils/                    hashing, encryption, tokens, Redis
  reset_mfa.py              the support command
web/                        the React page and the browser client
tests/                      the API's tests
docs/                       architecture, security, setup
```

## Tests

```bash
make test        # the API
make test-web    # the page
make lint
```

The API's tests go through the real routes, with in-memory stand-ins for MongoDB and Redis. No message is ever sent.
On GitHub the same tests also run against real MongoDB and Redis servers. To do that yourself, set `TEST_MONGO_URI` and
`TEST_REDIS_URL`. **This empties the Redis database you give it**, so never use one that holds real data.

## Going online

[docs/setup.md](docs/setup.md) covers email, WhatsApp, domains, the proxy and Redis. The three things people miss:

1. The page and the API must share a main domain, such as `app.example.com` and `api.example.com`, or the page's own
   server must pass the API's paths on.
2. Behind a proxy, set `APP_TRUSTED_IP_HEADER`, or all visitors share one limit.
3. Set `APP_ENV=production` and use new keys.

The API as a Docker image, with its settings in a file and its port open only to the proxy on the same server:

```bash
docker build -t passwordless-auth .
docker run -d --env-file .env -p 127.0.0.1:8000:8000 passwordless-auth
```

Inside the container `localhost` is the container itself, so `MONGO_URI` and `AUTH_REDIS_URL` need another address.

The page is a set of static files. `cd web && npm ci && npm run build` puts them in `web/dist`, for any web host.

## Known limits

- A code can be passed on. Somebody who is tricked into reading their code to a stranger lets them in. MFA makes this
  harder, and only passkeys prevent it. Passkeys aren't part of this project.
- A stranger can block the codes of an address for a while by asking for many or entering wrong ones.

The full list is in [docs/security.md](docs/security.md#known-limits).

## License

[MIT](LICENSE). To report a security problem, see [SECURITY.md](SECURITY.md).
