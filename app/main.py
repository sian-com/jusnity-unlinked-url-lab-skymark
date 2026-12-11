"""教材用の架空の社員ポータル（solution ブランチ：4層を直した構成）。

- 層1：社内向けのファイル置き場は Web サーバーに載せない（gateway 側の設定）。
- 層2：URL を知っていることを許可の理由にしない。写真は社員だけ、ログデータはシステム管理者だけ。
- 層3：社内ネットワーク向けの入口でも、利用者ごとに認可する（一般社員は本人の記録だけ）。
- 層4：保護対象の閲覧を、許可・拒否の両方とも記録する。保存期間を過ぎた行だけを消す。
"""
import hashlib
import logging
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse, Response
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
STAFF_FILES = Path(os.environ.get("LAB_STAFF_FILES", "/srv/lab_staff_files"))
AUDIT_RETENTION_DAYS = int(os.environ.get("AUDIT_RETENTION_DAYS", "730"))
if AUDIT_RETENTION_DAYS < 1:
    raise SystemExit("AUDIT_RETENTION_DAYS must be >= 1")

SERVICE_ID = "jusnity-unlinked-url-lab"
VARIANT = "hardened-solution"

EMPLOYEE_NO_RE = re.compile(r"^E\d{5}$")
EXPORT_KEY_RE = re.compile(r"^[a-z0-9-]{1,64}$")
EXPORTS = {"syslog-2008-07-a91f3c": "exports/syslog-2008-07-a91f3c.csv"}
ZONES = {"external", "intranet"}
NO_STORE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}

logger = logging.getLogger("lab_portal")


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def purge_expired_audit(cur) -> None:
    cur.execute(
        "DELETE FROM access_audit_logs WHERE accessed_at < now() - make_interval(days => %s)",
        (AUDIT_RETENTION_DAYS,),
    )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    with get_conn() as conn, conn.cursor() as cur:
        purge_expired_audit(cur)
    yield


app = FastAPI(title="Demo Staff Portal", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    # 記録を書けないときは中身を返さない（fail-closed）。詳細は応答に出さない。
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"}, headers=NO_STORE)


def zone_of(request: Request) -> str:
    z = request.headers.get("x-lab-zone", "")
    return z if z in ZONES else "unknown"


def record_access(actor: Optional[dict], kind: str, target: str, decision: str, zone: str, count: int) -> None:
    """閲覧の記録を1行書き、保存期間を過ぎた行だけを消す（同じトランザクション）。

    トークン・パスワード・氏名は書かない。対象は社員番号や書き出しの名前で表す。
    """
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO access_audit_logs (actor_ref, resource_kind, target_ref, decision, client_zone, returned_count) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (actor["employee_no"] if actor else None, kind, target[:120], decision, zone, count),
        )
        purge_expired_audit(cur)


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


def unauthenticated() -> JSONResponse:
    return JSONResponse(
        status_code=401,
        content={"detail": "authentication_required"},
        headers={**NO_STORE, "WWW-Authenticate": "Bearer"},
    )


def forbidden() -> JSONResponse:
    return JSONResponse(status_code=403, content={"detail": "forbidden"}, headers=NO_STORE)


def not_found() -> JSONResponse:
    return JSONResponse(status_code=404, content={"detail": "not_found"}, headers=NO_STORE)


@app.get("/ready")
def ready():
    with get_conn() as conn:
        conn.execute("SELECT 1")
    return {"service": SERVICE_ID, "variant": VARIANT, "status": "ok"}


@app.get("/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    account = lookup_account(authorization)
    if account is None:
        return unauthenticated()
    return JSONResponse(content=account, headers=NO_STORE)


@app.get("/api/staff/photos/{employee_no}")
def staff_photo(employee_no: str, request: Request, authorization: Optional[str] = Header(default=None)):
    zone = zone_of(request)
    target = f"photo:{employee_no}" if EMPLOYEE_NO_RE.match(employee_no) else "photo:invalid"
    account = lookup_account(authorization)
    if account is None:
        record_access(None, "photo", target, "denied_unauthenticated", zone, 0)
        return unauthenticated()
    path = STAFF_FILES / "photos" / f"{employee_no}.svg"
    if target == "photo:invalid" or not path.is_file():
        record_access(account, "photo", target, "not_found", zone, 0)
        return not_found()
    body = path.read_bytes()
    record_access(account, "photo", target, "allowed", zone, 1)
    return Response(body, media_type="image/svg+xml", headers=NO_STORE)


@app.get("/api/exports/{export_key}")
def export_file(export_key: str, request: Request, authorization: Optional[str] = Header(default=None)):
    zone = zone_of(request)
    target = f"export:{export_key}" if EXPORT_KEY_RE.match(export_key) else "export:invalid"
    account = lookup_account(authorization)
    if account is None:
        record_access(None, "export", target, "denied_unauthenticated", zone, 0)
        return unauthenticated()
    if account["role"] != "sysadmin":
        record_access(account, "export", target, "denied_forbidden", zone, 0)
        return forbidden()
    if target == "export:invalid" or export_key not in EXPORTS:
        record_access(account, "export", target, "not_found", zone, 0)
        return not_found()
    body = (STAFF_FILES / EXPORTS[export_key]).read_bytes()
    record_access(account, "export", target, "allowed", zone, 1)
    return Response(body, media_type="text/csv; charset=utf-8", headers=NO_STORE)


RECORD_COLUMNS = (
    "SELECT employee_no, full_name, birth_date::text AS birth_date, email, status, submitted_at::text AS submitted_at "
    "FROM staff_input_records"
)


@app.get("/intranet/input-records")
def list_input_records(request: Request, authorization: Optional[str] = Header(default=None)):
    zone = zone_of(request)
    target = "input_records:list"
    account = lookup_account(authorization)
    if account is None:
        record_access(None, "input_records", target, "denied_unauthenticated", zone, 0)
        return unauthenticated()
    if zone != "intranet":
        # ネットワークの範囲による制限も残す（社外向けの入口では gateway が先に 403 を返す）
        record_access(account, "input_records", target, "denied_zone", zone, 0)
        return forbidden()
    with get_conn() as conn, conn.cursor() as cur:
        if account["role"] == "hr":
            cur.execute(RECORD_COLUMNS + " ORDER BY employee_no")
        else:
            cur.execute(RECORD_COLUMNS + " WHERE employee_no = %s ORDER BY employee_no", (account["employee_no"],))
        rows = cur.fetchall()
    record_access(account, "input_records", target, "allowed", zone, len(rows))
    return JSONResponse(content={"count": len(rows), "items": rows}, headers=NO_STORE)


@app.get("/intranet/input-records/{employee_no}")
def get_input_record(employee_no: str, request: Request, authorization: Optional[str] = Header(default=None)):
    zone = zone_of(request)
    target = f"input_records:{employee_no}" if EMPLOYEE_NO_RE.match(employee_no) else "input_records:invalid"
    account = lookup_account(authorization)
    if account is None:
        record_access(None, "input_records", target, "denied_unauthenticated", zone, 0)
        return unauthenticated()
    if zone != "intranet":
        record_access(account, "input_records", target, "denied_zone", zone, 0)
        return forbidden()
    # 一般社員は本人の記録だけ。他人の番号は、存在するかどうかに関係なく 403 で同じ応答にする。
    if account["role"] != "hr" and employee_no != account["employee_no"]:
        record_access(account, "input_records", target, "denied_forbidden", zone, 0)
        return forbidden()
    row = None
    if target != "input_records:invalid":
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(RECORD_COLUMNS + " WHERE employee_no = %s", (employee_no,))
            row = cur.fetchone()
    if row is None:
        record_access(account, "input_records", target, "not_found", zone, 0)
        return not_found()
    record_access(account, "input_records", target, "allowed", zone, 1)
    return JSONResponse(content={"item": row}, headers=NO_STORE)
