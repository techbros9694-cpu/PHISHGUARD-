from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.scan import router as v1_scan_router

app = FastAPI(
    title="PHISHGUARD API",
    description="Explainable security analysis for URLs, files, and Android APKs.",
    version="0.1.0",
)

# CORS configuration: restrict to specific origins rather than allowing all.
# In production, replace the placeholder with your actual frontend origin(s).
# Example: origins = ["https://phishguard.example.com", "https://localhost:5173"]
origins = ["https://localhost:5173"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["POST", "GET", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

app.include_router(v1_scan_router, prefix="/api/v1")


@app.get("/health", tags=["System"])
def health_check() -> dict[str, str]:
    return {"status": "ok", "service": "phishguard-api"}


@app.get("/", tags=["System"])
def root() -> dict[str, str]:
    return {
        "name": "PHISHGUARD",
        "message": "Security analysis API is running.",
        "docs": "/docs",
    }
