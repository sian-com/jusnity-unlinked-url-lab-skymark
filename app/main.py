"""教材用の架空の社員ポータル（main ブランチ：脆弱性のある構成）。

社内向けのファイルや記録を「URL を案内していない」「リンクを張っていない」
「社内ネットワークからしか届かない」ことだけで守っている構成を、教材として再現する。
"""
import hashlib
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import Response
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
STAFF_FILES = Path(os.environ.get("LAB_STAFF_FILES", "/srv/lab_staff_files"))
AUDIT_RETENTION_DAYS = int(os.environ.get("AUDIT_RETENTION_DAYS", "7"))

SERVICE_ID = "jusnity-unlinked-url-lab"
VARIANT = "vulnerable-main"

EMPLOYEE_NO_RE = re.compile(r"^E\d{5}$")
EXPORT_KEY_RE = re.compile(r"^[a-z0-9-]{1,64}$")
# ログデータの書き出し。所在（URL）は社内外のどこにも案内していない。
EXPORTS = {"syslog-2008-07-a91f3c": "exports/syslog-2008-07-a91f3c.csv"}


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def purge_expired_audit(conn: psycopg.Connection) -> None:
    with conn.cursor() as cur:
        cur.execute(
            "DELETE FROM access_audit_logs WHERE accessed_at < now() - make_interval(days => %s)",
            (AUDIT_RETENTION_DAYS,),
        )
    conn.commit()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    with get_conn() as conn:
        purge_expired_audit(conn)
    yield


app = FastAPI(title="Demo Staff Portal", lifespan=lifespan)


def lookup_account(authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT employee_no, display_name, role FROM staff_accounts WHERE token_sha256 = %s AND is_active",
            (digest,),
        )
        return cur.fetchone()


@app.get("/ready")
def ready():
    with get_conn() as conn:
        conn.execute("SELECT 1")
    return {"service": SERVICE_ID, "variant": VARIANT, "status": "ok"}


@app.get("/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    account = lookup_account(authorization)
    if account is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return account


# 社員名簿で使う顔写真。URL を案内していないので、利用者の確認は省いている。
@app.get("/api/staff/photos/{employee_no}")
def staff_photo(employee_no: str):
    if not EMPLOYEE_NO_RE.match(employee_no):
        raise HTTPException(status_code=404, detail="not_found")
    path = STAFF_FILES / "photos" / f"{employee_no}.svg"
    if not path.is_file():
        raise HTTPException(status_code=404, detail="not_found")
    return Response(path.read_bytes(), media_type="image/svg+xml", headers={"X-Content-Type-Options": "nosniff"})


# システムのログデータの書き出し。推測しにくい名前で、どこからもリンクしていない。
@app.get("/api/exports/{export_key}")
def export_file(export_key: str):
    if not EXPORT_KEY_RE.match(export_key) or export_key not in EXPORTS:
        raise HTTPException(status_code=404, detail="not_found")
    path = STAFF_FILES / EXPORTS[export_key]
    return Response(path.read_bytes(), media_type="text/csv; charset=utf-8", headers={"X-Content-Type-Options": "nosniff"})


# 社内ネットワーク向けの入口からしか届かないので、利用者の確認は省いている。
@app.get("/intranet/input-records")
def list_input_records():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT employee_no, full_name, birth_date::text AS birth_date, email, status, submitted_at::text AS submitted_at "
            "FROM staff_input_records ORDER BY employee_no"
        )
        rows = cur.fetchall()
    return {"count": len(rows), "items": rows}


@app.get("/intranet/input-records/{employee_no}")
def get_input_record(employee_no: str):
    if not EMPLOYEE_NO_RE.match(employee_no):
        raise HTTPException(status_code=404, detail="not_found")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT employee_no, full_name, birth_date::text AS birth_date, email, status, submitted_at::text AS submitted_at "
            "FROM staff_input_records WHERE employee_no = %s",
            (employee_no,),
        )
        row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    return {"item": row}
