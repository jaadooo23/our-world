import json

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.core.security import verify_supabase_token
from app.db.client import supabase_admin
from app.core.config import get_settings

bearer_scheme = HTTPBearer()


def _find_auth_user_by_email(email: str):
    """Find a Supabase Auth user by email using the supported admin list API."""
    page = 1
    per_page = 100
    while True:
        result = supabase_admin.auth.admin.list_users(page=page, per_page=per_page)

        # supabase-py versions may return the users directly as a list, while
        # other response wrappers expose them through a .users attribute.
        if isinstance(result, list):
            users = result
        else:
            users = getattr(result, "users", None) or []

        for user in users:
            if (getattr(user, "email", None) or "").strip().lower() == email:
                return user
        if len(users) < per_page:
            return None
        page += 1


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
) -> dict:
    """
    Validates the Bearer token and returns the app-level user identity.
    Auth aliases resolve to the canonical Supabase user so all aliases share
    the same profile and relationship data.
    """
    token = credentials.credentials
    payload = verify_supabase_token(token)
    authenticated_user_id = payload.get("sub")

    try:
        response = supabase_admin.auth.admin.get_user_by_id(authenticated_user_id)
        if not response or not response.user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found",
            )

        authenticated_email = (response.user.email or "").strip().lower()
        settings = get_settings()
        try:
            aliases = json.loads(settings.account_email_aliases or "{}")
        except (TypeError, json.JSONDecodeError):
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Account alias configuration is invalid.",
            )

        if not isinstance(aliases, dict):
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Account alias configuration must be a JSON object.",
            )

        canonical_email = aliases.get(authenticated_email)
        app_user_id = authenticated_user_id

        if canonical_email:
            canonical_email = str(canonical_email).strip().lower()
            canonical_user = _find_auth_user_by_email(canonical_email)
            if not canonical_user:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="The canonical account for this login alias could not be found.",
                )
            app_user_id = str(canonical_user.id)

        return {"id": app_user_id, "email": response.user.email}
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate user",
        )


async def get_current_user_with_relationship(
    current_user: dict = Depends(get_current_user),
) -> dict:
    """
    Extends get_current_user by also loading the relationship_id.
    Use on routes that need relationship context.
    """
    user_id = current_user["id"]

    response = (
        supabase_admin.table("relationship_members")
        .select("relationship_id")
        .eq("user_id", user_id)
        .maybe_single()
        .execute()
    )

    if not response or not response.data:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not part of any relationship yet.",
        )

    current_user["relationship_id"] = response.data["relationship_id"]
    return current_user
