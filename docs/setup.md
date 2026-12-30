# Setting up email, WhatsApp and a server

## Email

1. Choose a provider with SMTP, such as Amazon SES, Postmark, SendGrid, Resend or Azure Communication Services.
2. Verify your sending domain. Add the **SPF** and **DKIM** records the provider gives you, and a **DMARC** record.
   Without them the codes land in spam.
3. Ask the provider to raise the sending limit of a new account before you launch.
4. Set the `SMTP_` settings.
5. Optional but worth it: a second provider in `SMTP_FALLBACK_`. It must be allowed to send as `SMTP_SENDER` too. When
   email is down, people who use only email can't sign in.

## WhatsApp

Codes must go through a template of the **Authentication** category. A normal message reaches a person only within 24
hours of their last message to you.

1. Create a Meta business account and an app with the WhatsApp product, and add a phone number.
2. Complete Meta's business verification.
3. Create a **system user** and a permanent token with the permissions `whatsapp_business_messaging` (to send) and
   `whatsapp_business_management` (to create the template). The token on the dashboard's test page is temporary.
4. Create the template. Meta fixes its text, and you choose the options:

   ```bash
   curl -X POST "https://graph.facebook.com/<version>/<whatsapp business account id>/message_templates" \
     -H "Authorization: Bearer <access token>" -H "Content-Type: application/json" \
     -d '{
       "name": "sign_in_code", "language": "en", "category": "authentication",
       "components": [
         {"type": "body", "add_security_recommendation": true},
         {"type": "footer", "code_expiration_minutes": 10},
         {"type": "buttons", "buttons": [{"type": "otp", "otp_type": "copy_code", "text": "Copy code"}]}
       ]
     }'
   ```

5. Wait until it is approved.
6. Set the `WHATSAPP_` settings.

Good to know:

- Meta charges for each message, and prices differ by country. Set `WHATSAPP_MAX_PER_HOUR` to what you expect.
- The language must match the template exactly: `en` and `en_US` are different.
- When Meta accepts a message, that doesn't mean it arrived. Delivery is reported later to a webhook, which this
  project doesn't have.
- Meta changes these rules from time to time. Check its pages on
  [authentication templates](https://developers.facebook.com/documentation/business-messaging/whatsapp/templates/authentication-templates/authentication-templates).

## Domains

The page and the API must share a main domain, such as `app.example.com` and `api.example.com`. Browsers don't send
these cookies between unrelated sites, so on `my-app.vercel.app` and `api.example.com` people are signed out at every
reload.

If they can't share one, let the page's own server pass `/auth` and your other API paths on to the API, as the Vite
server does here in development. Keep the path the same: the refresh cookie is sent only to `/auth/token`. If the
browser sees another path, such as `/api/auth/token`, change `REFRESH_COOKIE_PATH` in `api/services/sessions.py` and
build the page with `VITE_API_URL=/api`.

When the API has its own address, build the page with `VITE_API_URL=https://api.example.com npm run build`.

## The proxy

Serve everything over https, and let the proxy **overwrite** the header with the visitor's IP. In Nginx:

```nginx
location / {
    proxy_pass         http://127.0.0.1:8000;
    proxy_set_header   Host       $host;
    proxy_set_header   X-Real-IP  $remote_addr;
}
```

Then set `APP_TRUSTED_IP_HEADER=x-real-ip`. Behind Cloudflare it is `cf-connecting-ip`, and the server must then accept
traffic only from [Cloudflare's addresses](https://www.cloudflare.com/ips/). Otherwise anybody who reaches it directly
can write that header.

- Without this setting, every visitor seems to have the proxy's address, and all of them together share one limit.
- Nobody may reach the API around the proxy, or they can write that header themselves. Let the API listen on
  `127.0.0.1`, or close its port in the firewall.
- Run uvicorn with `--no-proxy-headers`, as the Dockerfile does. Otherwise it may trust `X-Forwarded-For`, which
  anybody can write.
- Add a second limit in the proxy for `/auth/`, and a limit on the size of requests.

## MongoDB and Redis

- Use TLS and a password for both: `mongodb+srv://` and `rediss://`.
- The app creates its indexes when it starts. The unique ones fail if a collection already holds duplicates.
- Set the Redis eviction policy to `noeviction`, or give sign-in its own Redis. A full Redis that throws keys away also
  throws the counters of wrong codes away.

## Try by hand before you launch

- [ ] Sign in with a real email and a real WhatsApp number. The email isn't in spam.
- [ ] Reload, open a second tab, close and open the browser: still signed in.
- [ ] Stop the API, click around, start it again: still signed in.
- [ ] Turn MFA on with a real phone. Sign out. Sign in with the app, then with a backup code.
- [ ] Sign out in one browser: the other stays signed in. "Sign out everywhere" ends both.
- [ ] In the browser's developer tools, localStorage is empty and both cookies show `HttpOnly` and `Secure`.
- [ ] The logs hold no code, token, address or number.
