from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="Fake Internal Metadata", docs_url=None, redoc_url=None)


@app.get("/latest/meta-data/instance-id")
def instance_id() -> dict[str, str]:
    return {"instance_id": "lab-instance-7f3a"}


@app.get("/latest/meta-data/iam/security-credentials")
def credentials(x_lab_metadata_token: str | None = Header(default=None)) -> dict[str, str]:
    if x_lab_metadata_token != "lab-only-token":
        raise HTTPException(status_code=401, detail="Metadata token required")
    return {"access_key_id": "LAB_NOT_A_REAL_KEY", "secret_access_key": "LAB_NOT_A_REAL_SECRET"}
