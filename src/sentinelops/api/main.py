from fastapi import FastAPI

app = FastAPI(
    title="SentinelOps API",
    description="Security Operations and Incident Response Platform",
    version="0.1.0",
)


@app.get("/health", tags=["health"])
def health_check():
    return {
        "status": "ok",
        "service": "sentinelops-api",
        "version": "0.1.0",
    }


@app.get("/health", tags=["health"])
def health_check():
    return {
        "status": "ok",
        "service": "sentinelops-api",
        "version": "0.1.0",
    }
