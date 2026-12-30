from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response, status

from api.db.documents import User
from api.middleware.auth import SignedIn, client_ip, current_user, recently_confirmed, signed_in, signed_in_now
from api.schemas.auth import AddressRequest, MfaLoginRequest, ProfileRequest, UserAnswer, VerifyRequest
from api.services import accounts, mfa, sessions, sign_in
from api.services.delivery import send_notice

auth_router = APIRouter(prefix="/auth", tags=["Sign-in"])


# ── Signing in ───────────────────────────────────────────────────────────────

async def _complete(user: User, new_account: bool, request: Request, response: Response, *, gave_mfa: bool) -> dict:
    """The only place a session begins: once every code asked for was right."""
    session_id, tokens = await sessions.start(user.id, request, response)
    # Turning MFA on, replacing an address and deleting the account end every other session. One of them may have
    # happened since `user` was read, before this session existed.
    if not await accounts.has_same_addresses(user) or (not gave_mfa and await mfa.is_on(user.id)):
        await sessions.end(user.id, session_id)
        raise sessions.signed_out()
    await mfa.give_pass(session_id)
    return {**tokens, "new_account": new_account, "user": UserAnswer.of(user)}


@auth_router.post("/start")
async def start(body: AddressRequest, request: Request):
    """Sends a code. {"status": "sent", "challenge_id", "resend_in"}, whether or not an account exists."""
    return await sign_in.start(sign_in.clean_address(body.email, body.phone_number), client_ip(request))


@auth_router.post("/verify")
async def verify(body: VerifyRequest, request: Request, response: Response):
    """Signs in, and creates the account the first time: {"access_token", "expires_in", "new_account", "user"}. With
    MFA on: {"mfa_required", "mfa_token", "support_email"} and no session yet; /auth/mfa/login finishes."""
    address = sign_in.clean_address(body.email, body.phone_number)
    user, new_account = await sign_in.verify(address, body.challenge_id, body.code, client_ip(request))
    if await mfa.is_on(user.id):
        return await mfa.start_login(user.id)
    return await _complete(user, new_account, request, response, gave_mfa=False)


@auth_router.post("/mfa/login")
async def mfa_login(body: MfaLoginRequest, request: Request, response: Response):
    """The second step. Answers like /auth/verify. 400: wrong code, try again. 410: start the sign-in again."""
    user = await mfa.finish_login(body.mfa_token, body.code)
    return await _complete(user, False, request, response, gave_mfa=True)


@auth_router.post("/token/refresh")
async def refresh(request: Request, response: Response):
    """{"access_token", "expires_in", "user_id"}, for the browser's cookies. Keep its path under
    sessions.REFRESH_COOKIE_PATH."""
    return await sessions.refresh(request, response)


# ── The account ──────────────────────────────────────────────────────────────

@auth_router.get("/me")
async def me(user: User = Depends(current_user)):
    return UserAnswer.of(user)


@auth_router.patch("/me")
async def change_name(body: ProfileRequest, user: User = Depends(current_user)):
    """Only the name. An email or a number changes through /auth/address, with a code."""
    return UserAnswer.of(await accounts.rename(user, body.name))


@auth_router.delete("/me", dependencies=[Depends(recently_confirmed)])
async def delete_account(response: Response, background: BackgroundTasks, user: User = Depends(current_user)):
    """Ends every session and deletes the account."""
    await accounts.delete(user)
    sessions.clear_cookies(response)
    background.add_task(send_notice, user.email, "Your account was deleted.")
    return {"status": "deleted"}


@auth_router.post("/address/start")
async def start_address(body: AddressRequest, request: Request, who: SignedIn = Depends(recently_confirmed)):
    """Sends a code to a new email or number. Answers like /auth/start."""
    return await sign_in.start_new_address(who.user_id, sign_in.clean_address(body.email, body.phone_number),
                                           client_ip(request))


@auth_router.post("/address/verify")
async def verify_address(body: VerifyRequest, request: Request, background: BackgroundTasks,
                         who: SignedIn = Depends(signed_in), user: User = Depends(current_user)):
    """Saves it: the account can sign in with it from now on. Replacing an address signs out every other session. 409:
    another account has it."""
    address = sign_in.clean_address(body.email, body.phone_number)
    await sign_in.verify_new_address(user, who.session_id, address, body.challenge_id, body.code, client_ip(request))
    changed = "email address" if address.field == "email" else "WhatsApp number"
    background.add_task(send_notice, user.email,  # the email from before the change
                        f"The {changed} on your account was changed. The new one can now be used to sign in.")
    return UserAnswer.of(user.model_copy(update={address.field: address.value}))


# ── Sessions ─────────────────────────────────────────────────────────────────

@auth_router.post("/signout")
async def sign_out(response: Response, who: SignedIn = Depends(signed_in)):
    await sessions.end(who.user_id, who.session_id)
    sessions.clear_cookies(response)
    return {"status": "signed out"}


@auth_router.get("/sessions")
async def list_sessions(who: SignedIn = Depends(signed_in)):
    """{"sessions": [{"session_id", "label", "created_at", "last_seen_at", "current"}]}, newest use first."""
    return {"sessions": await sessions.overview(who.user_id, who.session_id)}


@auth_router.delete("/sessions/{session_id}")
async def end_session(session_id: str, who: SignedIn = Depends(signed_in_now)):
    if not await sessions.end(who.user_id, session_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Session not found.")
    return {"status": "signed out"}


@auth_router.delete("/sessions")
async def end_all_sessions(response: Response, who: SignedIn = Depends(signed_in_now)):
    """Sign out everywhere, here included."""
    ended = await sessions.end_all(who.user_id)
    sessions.clear_cookies(response)
    return {"status": "signed out everywhere", "ended": ended}
