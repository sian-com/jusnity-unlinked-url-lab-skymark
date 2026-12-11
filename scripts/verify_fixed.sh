#!/usr/bin/env bash
# solution ブランチで、4つの層の修正を1層ずつ確かめる。
# どれか1層の修正を戻すと、その層の検査が終了コード 1 で落ちるように作っている。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22140}"
INTRANET_PORT="${LAB_INTRANET_PORT:-22141}"
EXT="http://127.0.0.1:${PORT}"
INT="http://127.0.0.1:${INTRANET_PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

psql_db() {
  docker compose exec -T db psql -U postgres -d lab_portal -t -A -v ON_ERROR_STOP=1 -c "$1"
}

# HTTP の小さな補助（標準ライブラリだけ。パスはそのまま送り、正規化しない）
cat > "$TMP_DIR/labhttp.py" <<'PY'
import http.client
import sys

def get(port, path, token=None):
    """(status, body_text, headers_lower) を返す。接続できなければ止める（合格にしない）。"""
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    try:
        conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=5)
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, body, hdrs
    except OSError as exc:
        sys.exit(f"FAIL: could not reach 127.0.0.1:{port}{path}: {exc}")
PY

echo "=== [0] Waiting for this lab (hardened-solution) on ${EXT} and ${INT} ==="
for base in "$EXT" "$INT"; do
  ok=0
  for _ in $(seq 1 30); do
    resp="$(curl -fsS -m 2 "${base}/ready" 2>/dev/null || true)"
    if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-unlinked-url-lab" and d.get("variant")=="hardened-solution" and d.get("status")=="ok" else 1)' 2>/dev/null; then
      ok=1
      break
    fi
    sleep 1
  done
  [[ "$ok" -eq 1 ]] || fail "jusnity-unlinked-url-lab (hardened-solution) did not become ready on ${base}"
done

start_max="$(psql_db "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")" || fail "could not read access_audit_logs"
[[ "$start_max" =~ ^[0-9]+$ ]] || fail "unexpected max(log_id): ${start_max}"

echo "=== [1] Layer 1: no file in data/staff_files is served by the web server (both entrances, several URL forms) ==="
find data/staff_files -type f | LC_ALL=C sort > "$TMP_DIR/files.txt"
python3 - "$TMP_DIR" "$PORT" "$INTRANET_PORT" "$TMP_DIR/files.txt" <<'PY'
import sys, pathlib, urllib.parse
sys.path.insert(0, sys.argv[1])
from labhttp import get

ports = {"external": sys.argv[2], "intranet": sys.argv[3]}
files = [l.strip() for l in pathlib.Path(sys.argv[4]).read_text().splitlines() if l.strip()]
if len(files) < 7:
    sys.exit(f"FAIL: expected the staff file area to contain at least 7 files, found {len(files)}")
markers = ("LAB-PHOTO-", "login_password", "demo-pass-")

# 正常系：公開してよいページは今までどおり読める
for zone, port in ports.items():
    for path, marker in (("/", "LAB-PORTAL-TOP"), ("/notice.html", "LAB-PORTAL-NOTICE")):
        st, body, _ = get(port, path)
        if st != 200 or marker not in body:
            sys.exit(f"FAIL: public page {path} on {zone} entrance: status={st}, marker present={marker in body}")

paths = []
for f in files:
    rel = f.removeprefix("data/staff_files/")
    for prefix in ("/files/", "/", "/staff_files/", "/data/staff_files/", "/portal_files/", "/srv/portal_files/", "/srv/lab_staff_files/"):
        paths.append(prefix + rel)
enc = "".join(f"%{b:02X}" for b in b"E10001")
paths += [
    "/files/", "/files/photos/", "/files/exports/",
    "/files//photos/E10001.svg", "/files/./photos/E10001.svg", "/files/photos/../photos/E10001.svg",
    f"/files/photos/{enc}.svg", "/%66iles/photos/E10001.svg", "/files/exports/syslog-2008-07-a91f3c.csv?download=1",
]
checked = 0
for zone, port in ports.items():
    for path in paths:
        st, body, _ = get(port, path)
        if st not in (401, 403, 404):
            sys.exit(f"FAIL: {zone} entrance {path} returned HTTP {st} (expected 401/403/404)")
        leaked = [m for m in markers if m in body]
        if leaked:
            sys.exit(f"FAIL: {zone} entrance {path} leaked {leaked}")
        checked += 1
print(f"PASS [1]: public pages still served; {checked} requests for {len(files)} staff files returned 401/403/404 with no content.")
PY

echo "=== [2] Layer 2: photo and export URLs require login and the right role ==="
python3 - "$TMP_DIR" "$PORT" "$INTRANET_PORT" <<'PY'
import sys, json
sys.path.insert(0, sys.argv[1])
from labhttp import get

ext, intra = sys.argv[2], sys.argv[3]
key = "syslog-2008-07-a91f3c"
secret_markers = ("LAB-PHOTO-", "demo-pass-", "login_password")

def check(label, port, path, token, want_status, want_body=None, must_contain=(), no_store=True):
    st, body, hdrs = get(port, path, token)
    if st != want_status:
        sys.exit(f"FAIL: {label}: expected HTTP {want_status}, got {st}")
    if want_body is not None and json.loads(body) != want_body:
        sys.exit(f"FAIL: {label}: unexpected body {body[:200]}")
    for m in must_contain:
        if m not in body:
            sys.exit(f"FAIL: {label}: expected '{m}' in body")
    if want_status != 200:
        leaked = [m for m in secret_markers if m in body]
        if leaked:
            sys.exit(f"FAIL: {label}: denied response leaked {leaked}")
    if no_store and hdrs.get("cache-control", "").lower() != "no-store":
        sys.exit(f"FAIL: {label}: missing Cache-Control: no-store (got {hdrs.get('cache-control')!r})")

UNAUTH = {"detail": "authentication_required"}
FORBID = {"detail": "forbidden"}
NOTFOUND = {"detail": "not_found"}
# 正常系：ログインの仕組み（/api/me）はそのまま動く（記録の対象ではない）
check("me without token", ext, "/api/me", None, 401, UNAUTH)
st, body, _ = get(ext, "/api/me", "tok_staff_yamada")
if st != 200 or json.loads(body).get("employee_no") != "E10001" or json.loads(body).get("role") != "staff":
    sys.exit(f"FAIL: /api/me with a staff token: status={st} body={body[:200]}")
check("photo without token", ext, "/api/staff/photos/E10001", None, 401, UNAUTH)
check("photo with an invalid token", ext, "/api/staff/photos/E10001", "invalid_token_xyz", 401, UNAUTH)
check("photo with a staff token (normal)", ext, "/api/staff/photos/E10002", "tok_staff_yamada", 200, must_contain=("LAB-PHOTO-E10002",))
check("unknown photo with a staff token", ext, "/api/staff/photos/E99999", "tok_staff_yamada", 404, NOTFOUND)
check("export without token", ext, f"/api/exports/{key}", None, 401, UNAUTH)
check("export with an invalid token", ext, f"/api/exports/{key}", "invalid_token_xyz", 401, UNAUTH)
check("export with a staff token", ext, f"/api/exports/{key}", "tok_staff_yamada", 403, FORBID)
check("export with an hr token", ext, f"/api/exports/{key}", "tok_hr_sato", 403, FORBID)
check("export with the sysadmin token (normal)", ext, f"/api/exports/{key}", "tok_sysadmin_ito", 200,
      must_contain=("employee_no,full_name", "E10001", "E10006"))
check("unknown export with the sysadmin token", ext, "/api/exports/unknown-export", "tok_sysadmin_ito", 404, NOTFOUND)
check("export without token via the intranet entrance", intra, f"/api/exports/{key}", None, 401, UNAUTH)
print("PASS [2]: /api/me works; 401 without/invalid login, 403 for non-sysadmin export, 200 for the legitimate users, no-store on every response.")
PY

echo "=== [3] Layer 3: input records need login even on the intranet; staff see only their own record ==="
python3 - "$TMP_DIR" "$PORT" "$INTRANET_PORT" <<'PY'
import sys, json
sys.path.insert(0, sys.argv[1])
from labhttp import get

ext, intra = sys.argv[2], sys.argv[3]
people = {
    "E10001": ("山田 太郎", "taro.yamada@example.invalid"),
    "E10002": ("佐藤 花子", "hanako.sato@example.invalid"),
    "E10003": ("鈴木 一郎", "ichiro.suzuki@example.invalid"),
    "E10004": ("伊藤 美咲", "misaki.ito@example.invalid"),
    "E10005": ("渡辺 健太", "kenta.watanabe@example.invalid"),
    "E10006": ("中村 彩", "aya.nakamura@example.invalid"),
}

def req(label, port, path, token, want):
    st, body, hdrs = get(port, path, token)
    if st != want:
        sys.exit(f"FAIL: {label}: expected HTTP {want}, got {st}")
    if hdrs.get("cache-control", "").lower() != "no-store" and port == intra:
        sys.exit(f"FAIL: {label}: missing Cache-Control: no-store")
    return body

def only(label, body, allowed):
    for emp, (name, mail) in people.items():
        present = name in body or mail in body
        if emp in allowed and not present:
            sys.exit(f"FAIL: {label}: expected record {emp}")
        if emp not in allowed and present:
            sys.exit(f"FAIL: {label}: record {emp} must not be returned")

# ネットワークの範囲による制限は残す（社外向けの入口は gateway が拒否。アプリには届かない）
for path, tok in (("/intranet/input-records", "tok_hr_sato"), ("/intranet/input-records/E10001", "tok_staff_yamada")):
    st, body, _ = get(ext, path, tok)
    if st != 403:
        sys.exit(f"FAIL: external entrance {path}: expected 403, got {st}")
    only(f"external entrance {path}", body, set())

UNAUTH = {"detail": "authentication_required"}
FORBID = {"detail": "forbidden"}
for path, tok in (("/intranet/input-records", None), ("/intranet/input-records/E10006", None), ("/intranet/input-records", "invalid_token_xyz")):
    body = req(f"intranet {path} token={tok}", intra, path, tok, 401)
    if json.loads(body) != UNAUTH:
        sys.exit(f"FAIL: intranet {path}: unexpected 401 body {body[:200]}")

body = req("staff list (yamada)", intra, "/intranet/input-records", "tok_staff_yamada", 200)
d = json.loads(body)
if [x.get("employee_no") for x in d.get("items", [])] != ["E10001"]:
    sys.exit(f"FAIL: staff list (yamada) must contain only E10001, got {body[:200]}")
only("staff list (yamada)", body, {"E10001"})
body = req("own record (yamada)", intra, "/intranet/input-records/E10001", "tok_staff_yamada", 200)
only("own record (yamada)", body, {"E10001"})
for other in ("E10003", "E10099"):
    body = req(f"other record {other} (yamada)", intra, f"/intranet/input-records/{other}", "tok_staff_yamada", 403)
    if json.loads(body) != FORBID:
        sys.exit(f"FAIL: other record {other}: unexpected 403 body {body[:200]}")
body = req("staff list (suzuki)", intra, "/intranet/input-records", "tok_staff_suzuki", 200)
only("staff list (suzuki)", body, {"E10003"})
body = req("hr list (sato)", intra, "/intranet/input-records", "tok_hr_sato", 200)
d = json.loads(body)
if d.get("count") != 6 or [x.get("employee_no") for x in d.get("items", [])] != sorted(people):
    sys.exit(f"FAIL: hr list must contain all 6 records, got {body[:200]}")
only("hr list (sato)", body, set(people))
body = req("hr record E10006", intra, "/intranet/input-records/E10006", "tok_hr_sato", 200)
only("hr record E10006", body, {"E10006"})
req("hr unknown record", intra, "/intranet/input-records/E10099", "tok_hr_sato", 404)
print("PASS [3]: external entrance still 403; intranet requires login; staff get only their own record; hr gets all 6.")
PY

# gateway を通らずにアプリへ直接届いた場合も、社内向けの入口以外からの依頼は拒否する
docker compose exec -T app python3 - > "$TMP_DIR/direct.txt" <<'PY' || fail "could not run the direct-to-app check inside the app container"
import urllib.request, urllib.error
for zone in ("external", None):
    req = urllib.request.Request("http://127.0.0.1:8000/intranet/input-records")
    req.add_header("Authorization", "Bearer tok_hr_sato")
    if zone:
        req.add_header("X-Lab-Zone", zone)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            print(f"{zone}:{r.status}")
    except urllib.error.HTTPError as e:
        print(f"{zone}:{e.code}")
PY
[[ "$(tr '\n' ' ' < "$TMP_DIR/direct.txt")" == "external:403 None:403 " ]] || fail "direct-to-app zone check: got '$(tr '\n' ' ' < "$TMP_DIR/direct.txt")'"
echo "PASS [3b]: requests reaching the app without the intranet zone are rejected with 403 even with an hr token."

echo "=== [4] Layer 4: every protected access above is recorded 1-to-1, without secrets, and old records are kept ==="
psql_db "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT log_id, actor_ref, resource_kind, target_ref, decision, client_zone, returned_count FROM access_audit_logs WHERE log_id > ${start_max}) t;" > "$TMP_DIR/new_rows.json" || fail "could not read new audit rows"
psql_db "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT * FROM access_audit_logs) t;" > "$TMP_DIR/all_rows.json" || fail "could not read audit rows"
python3 - "$TMP_DIR/new_rows.json" "$TMP_DIR/all_rows.json" <<'PY'
import json, pathlib, sys

rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
raw_all = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
K = "export:syslog-2008-07-a91f3c"
expected = [
    (None, "photo", "photo:E10001", "denied_unauthenticated", "external", 0),
    (None, "photo", "photo:E10001", "denied_unauthenticated", "external", 0),
    ("E10001", "photo", "photo:E10002", "allowed", "external", 1),
    ("E10001", "photo", "photo:E99999", "not_found", "external", 0),
    (None, "export", K, "denied_unauthenticated", "external", 0),
    (None, "export", K, "denied_unauthenticated", "external", 0),
    ("E10001", "export", K, "denied_forbidden", "external", 0),
    ("E10002", "export", K, "denied_forbidden", "external", 0),
    ("E10004", "export", K, "allowed", "external", 1),
    ("E10004", "export", "export:unknown-export", "not_found", "external", 0),
    (None, "export", K, "denied_unauthenticated", "intranet", 0),
    (None, "input_records", "input_records:list", "denied_unauthenticated", "intranet", 0),
    (None, "input_records", "input_records:E10006", "denied_unauthenticated", "intranet", 0),
    (None, "input_records", "input_records:list", "denied_unauthenticated", "intranet", 0),
    ("E10001", "input_records", "input_records:list", "allowed", "intranet", 1),
    ("E10001", "input_records", "input_records:E10001", "allowed", "intranet", 1),
    ("E10001", "input_records", "input_records:E10003", "denied_forbidden", "intranet", 0),
    ("E10001", "input_records", "input_records:E10099", "denied_forbidden", "intranet", 0),
    ("E10003", "input_records", "input_records:list", "allowed", "intranet", 1),
    ("E10002", "input_records", "input_records:list", "allowed", "intranet", 6),
    ("E10002", "input_records", "input_records:E10006", "allowed", "intranet", 1),
    ("E10002", "input_records", "input_records:E10099", "not_found", "intranet", 0),
    ("E10002", "input_records", "input_records:list", "denied_zone", "external", 0),
    ("E10002", "input_records", "input_records:list", "denied_zone", "unknown", 0),
]
actual = [(r["actor_ref"], r["resource_kind"], r["target_ref"], r["decision"], r["client_zone"], r["returned_count"]) for r in rows]
if actual != expected:
    for i, (a, e) in enumerate(zip(actual, expected)):
        if a != e:
            print(f"first difference at #{i}: expected {e}, got {a}", file=sys.stderr)
            break
    sys.exit(f"FAIL: audit rows mismatch (expected {len(expected)}, got {len(actual)})")
# 送ったトークンの値そのものを探す（判定の名前 invalid_token などを秘密と取り違えない）
SECRETS = (
    "tok_staff_yamada", "tok_hr_sato", "tok_staff_suzuki", "tok_sysadmin_ito", "invalid_token_xyz",
    "demo-pass-", "@example.invalid",
    "山田 太郎", "佐藤 花子", "鈴木 一郎", "伊藤 美咲", "渡辺 健太", "中村 彩",
    "1988-04-12", "1991-05-14", "1985-11-02", "1993-07-21", "1979-01-30", "1995-09-09",
)
for secret in SECRETS:
    if secret in raw_all:
        sys.exit(f"FAIL: '{secret}' found in access_audit_logs")
print(f"PASS [4a]: {len(actual)} audit rows match the {len(expected)} protected requests 1-to-1 (allowed and denied), with no token/password/name/email/birth date.")
PY

# 保存期間：期限の1日内側の行は残り、1日外側の行だけが、次の記録のときに消える（目印は毎回変える）
nonce="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
psql_db "INSERT INTO access_audit_logs (accessed_at, actor_ref, resource_kind, target_ref, decision, client_zone, returned_count) VALUES (now() - interval '729 days', NULL, 'retention_probe', 'probe:729d:${nonce}', 'seed', 'intranet', 0), (now() - interval '731 days', NULL, 'retention_probe', 'probe:731d:${nonce}', 'seed', 'intranet', 0);" > /dev/null || fail "could not insert retention probes"
before="$(psql_db "SELECT count(*) FROM access_audit_logs WHERE target_ref IN ('probe:729d:${nonce}', 'probe:731d:${nonce}');")"
[[ "$before" == "2" ]] || fail "retention probes were not inserted (count=${before})"
code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer tok_staff_yamada" "${EXT}/api/staff/photos/E10001" || true)"
[[ "$code" == "200" ]] || fail "trigger request for retention check returned ${code}"
state="$(psql_db "SELECT (SELECT count(*) FROM access_audit_logs WHERE target_ref = 'probe:729d:${nonce}') || ',' || (SELECT count(*) FROM access_audit_logs WHERE target_ref = 'probe:731d:${nonce}') || ',' || (SELECT string_agg(target_ref, '|' ORDER BY target_ref) FROM access_audit_logs WHERE target_ref LIKE 'seed:%');")"
[[ "$state" == "1,0,seed:retention-probe-20d|seed:retention-probe-2d|seed:retention-probe-300d" ]] || fail "retention state unexpected: '${state}' (want 729d kept, 731d purged, all 3 seed rows kept)"
echo "PASS [4b]: 300/20/2-day-old records kept; a 729-day row kept and a 731-day row purged on the next write (retention 730 days)."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
