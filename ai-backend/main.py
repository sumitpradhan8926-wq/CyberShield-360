
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from app.config import settings
from app.core.request_limits import RequestBodySizeLimitMiddleware
from app.routers import ai, auth, scan_history, scanners, users

# Load environment variables from the .env file
load_dotenv(dotenv_path=Path(__file__).resolve().parent / ".env")

# Create FastAPI application
app = FastAPI(
    title="CyberShield 360 AI Assistant",
    description="AI-powered cybersecurity assistant",
    version="1.0.0",
)

# Allow requests from the React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(
    RequestBodySizeLimitMiddleware,
    path=f"{settings.api_prefix}/scans/email/header",
    max_request_bytes=256 * 1024,
)
app.add_middleware(
    RequestBodySizeLimitMiddleware,
    path=f"{settings.api_prefix}/scans/password",
    max_request_bytes=32 * 1024,
)
app.add_middleware(
    RequestBodySizeLimitMiddleware,
    path=f"{settings.api_prefix}/scans/port",
    max_request_bytes=16 * 1024,
    error_message="Port scan request exceeds the maximum request size.",
)

app.include_router(scanners.router, prefix=settings.api_prefix)
app.include_router(auth.router, prefix=settings.api_prefix)
app.include_router(users.router, prefix=settings.api_prefix)
app.include_router(ai.router, prefix=settings.api_prefix)
app.include_router(scan_history.router, prefix=settings.api_prefix)


# Root endpoint
@app.get("/")
def home():
    return {
        "status": "success",
        "message": "CyberShield 360 AI Assistant API is running",
    }


# Health check endpoint
@app.get("/health")
def health():
    return {
        "status": "running",
        "gemini_configured": bool(settings.gemini_api_key),
    }


@app.post("/ai/chat", deprecated=True, include_in_schema=False)
def deprecated_ai_chat():
    raise HTTPException(
        status_code=410,
        detail="This AI endpoint is deprecated. Use POST /api/v1/ai/chat.",
    )
