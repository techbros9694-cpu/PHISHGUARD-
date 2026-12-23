from fastapi import FastAPI

app = FastAPI(
    title="PHISHGUARD API",
    description="Explainable security analysis for URLs, files, and Android APKs.",
    version="0.1.0",
)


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
