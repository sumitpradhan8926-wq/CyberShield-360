from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from starlette.responses import JSONResponse
from sqlalchemy.orm import Session

from app.models.user import User
from app.db.session import get_db
from app.security.ai_assistant import (
    AIConcurrencyLimitExceeded,
    AIInputRejected,
    AIProviderError,
    AIProviderTimeout,
    AIRateLimitExceeded,
    MissingGeminiAPIKey,
    UnsafeAIResponse,
    acquire_ai_slot,
    enforce_ai_rate_limit,
    generate_ai_answer,
    release_ai_slot,
    validate_ai_input,
)
from app.security.auth import get_current_user
from app.security.scan_history_store import save_scan, scan_persistence_metadata

router = APIRouter(prefix="/ai", tags=["AI"])


class ChatMessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(..., min_length=1, max_length=5000)


@router.post("/chat")
async def ask_ai(
    payload: ChatMessageRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        enforce_ai_rate_limit(int(current_user.id))
    except AIRateLimitExceeded as exc:
        return JSONResponse(
            status_code=429,
            content={"success": False, "error": str(exc)},
            headers={"Cache-Control": "no-store", "Retry-After": str(exc.retry_after)},
        )

    try:
        question = validate_ai_input(payload.message)
        acquire_ai_slot()
    except AIInputRejected as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except AIConcurrencyLimitExceeded as exc:
        return JSONResponse(
            status_code=503,
            content={"success": False, "error": str(exc)},
            headers={"Cache-Control": "no-store", "Retry-After": "1"},
        )

    try:
        answer = await generate_ai_answer(question)
    except MissingGeminiAPIKey as exc:
        raise HTTPException(
            status_code=503,
            detail="AI provider is not configured.",
        ) from exc
    except AIProviderTimeout as exc:
        raise HTTPException(
            status_code=504,
            detail="AI provider exceeded its time limit.",
        ) from exc
    except UnsafeAIResponse as exc:
        raise HTTPException(
            status_code=502,
            detail="The AI provider returned a blocked response.",
        ) from exc
    except AIProviderError as exc:
        raise HTTPException(
            status_code=502,
            detail="AI provider request failed.",
        ) from exc
    finally:
        release_ai_slot()

    saved = save_scan(
        db,
        int(current_user.id),
        "ai",
        "AI Security Assistant",
        None,
        "GUIDANCE",
        {
            "answer": answer,
            "disclaimer": "AI-generated cybersecurity guidance, not a verified scan result.",
        },
    )

    return {
        "success": True,
        "status": "success",
        "answer": answer,
        "model": "gemini",
        **scan_persistence_metadata(saved),
    }
