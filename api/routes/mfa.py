from fastapi import APIRouter, BackgroundTasks, Depends

from api.db.documents import User
from api.middleware.auth import SignedIn, current_user, recently_confirmed, signed_in, signed_in_now
from api.schemas.auth import CodeRequest
from api.services import mfa
from api.services.delivery import send_notice

mfa_router = APIRouter(prefix="/auth/mfa", tags=["MFA"])


@mfa_router.get("")
async def overview(who: SignedIn = Depends(signed_in)):
    """{"enabled", "backup_codes_left", "support_email"}."""
    return await mfa.overview(who.user_id)


@mfa_router.post("/setup")
async def setup(who: SignedIn = Depends(recently_confirmed), user: User = Depends(current_user)):
    """{"secret", "otpauth_uri"}: show the URI as a QR code. MFA stays off until /setup/confirm. 409: already on."""
    return await mfa.start_setup(user, who.session_id)


@mfa_router.post("/setup/confirm")
async def confirm_setup(body: CodeRequest, background: BackgroundTasks, who: SignedIn = Depends(signed_in),
                        user: User = Depends(current_user)):
    """Turns MFA on. {"backup_codes"}: ten codes, never shown again. Signs out every other session."""
    backup_codes = await mfa.confirm_setup(user.id, body.code, who.session_id)
    background.add_task(send_notice, user.email, "MFA is now on for your account.")
    return {"backup_codes": backup_codes}


@mfa_router.post("/check")
async def check(body: CodeRequest, who: SignedIn = Depends(signed_in_now)):
    """A right code allows sensitive actions for 15 minutes. Use it when a route answers 403 `mfa_required`."""
    await mfa.check(who.user_id, body.code, "app")
    await mfa.give_pass(who.session_id)
    return {"status": "ok"}


@mfa_router.post("/backup-codes")
async def backup_codes(body: CodeRequest, background: BackgroundTasks, user: User = Depends(current_user)):
    """{"backup_codes"}: ten new codes. The old ones stop working."""
    await mfa.check(user.id, body.code, "app")
    shown = await mfa.new_backup_codes(user.id)
    background.add_task(send_notice, user.email, "New MFA backup codes were made for your account.")
    return {"backup_codes": shown}


@mfa_router.post("/disable")
async def disable(body: CodeRequest, background: BackgroundTasks, user: User = Depends(current_user)):
    await mfa.check(user.id, body.code, "app")
    await mfa.turn_off(user.id)
    background.add_task(send_notice, user.email, "MFA is now off for your account.")
    return {"status": "off"}
