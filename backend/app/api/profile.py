from typing import Any

from fastapi import APIRouter, Depends
from pymongo.database import Database

from app.api.deps import get_database, verify_csrf
from app.core.database import Collections
from app.core.security import utcnow
from app.schemas.auth import LanguageUpdateRequest, UserPublic
from app.services.auth_service import serialize_user

router = APIRouter(prefix="/profile", tags=["profile"])


@router.patch("/language", response_model=UserPublic)
def update_preferred_language(
    payload: LanguageUpdateRequest,
    user: dict[str, Any] = Depends(verify_csrf),
    db: Database = Depends(get_database),
) -> UserPublic:
    db[Collections.USERS].update_one(
        {"_id": user["_id"]},
        {"$set": {"preferred_language": payload.preferred_language, "updated_at": utcnow()}},
    )
    updated = db[Collections.USERS].find_one({"_id": user["_id"]})
    return serialize_user(updated)
