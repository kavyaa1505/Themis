import os
import subprocess
import asyncio
from pathlib import Path

import httpx
import os
import pytest
from docker.errors import DockerException
from testcontainers.postgres import PostgresContainer

API_HOST = "127.0.0.1"
API_PORT = 8000
BASE_URL = f"http://{API_HOST}:{API_PORT}"

async def wait_for_health():
    async with httpx.AsyncClient() as client:
        for _ in range(30):
            try:
                r = await client.get(f"{BASE_URL}/health")
                if r.status_code == 200 and r.json().get("status") == "healthy":
                    return True
            except Exception:
                pass
            await asyncio.sleep(1)
    raise RuntimeError("API did not become healthy in time")

@pytest.mark.asyncio
async def test_end_to_end_workflow():
    # Start PostgreSQL container
    with PostgresContainer("postgres:15-alpine") as pg:
        # Adjust connection URL to include default themis user/password used by app
        db_url = pg.get_connection_url().replace("postgresql://", "postgresql://themis:themis_password@")
        os.environ["DATABASE_URL"] = db_url

        # Launch FastAPI server in background
        proc = subprocess.Popen([
            "python", "-m", "uvicorn", "themis_enterprise.api.main:app",
            "--host", API_HOST, "--port", str(API_PORT), "--log-level", "warning"
        ])
        try:
            await wait_for_health()
            async with httpx.AsyncClient() as client:
                # 1. Create skill (draft)
                resp = await client.post(
                    f"{BASE_URL}/skills/api/v1/skills",
                    json={"skill_id": "math", "content": "def add(a,b): return a+b", "auto_submit": False}
                )
                assert resp.status_code == 200
                data = resp.json()
                assert data["status"] == "draft"

                # 2. Submit for review
                resp = await client.post(
                    f"{BASE_URL}/skills/api/v1/skills/math/1/submit-review",
                    json={"description": "ready for review"},
                )
                assert resp.status_code == 200

                # 3. Approve skill
                resp = await client.post(
                    f"{BASE_URL}/skills/api/v1/skills/math/1/approve",
                    json={"approval_note": "looks good"},
                )
                assert resp.status_code == 200

                # 4. Verify audit log contains approval event
                resp = await client.get(f"{BASE_URL}/audit/api/v1/audit/events?actor=dev-1")
                assert resp.status_code == 200
                events = resp.json()
                assert any(e.get("action") == "skill_approved" for e in events)
        finally:
            proc.terminate()
            proc.wait()
