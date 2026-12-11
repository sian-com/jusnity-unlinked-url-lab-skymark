#!/usr/bin/env bash
# main ブランチ（脆弱性のある構成）で、4つの層の問題が実際に起きることを確かめる。
# 期待と1件でも違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22140}"
INTRANET_PORT="${LAB_INTRANET_PORT:-22141}"
EXT="http://127.0.0.1:${PORT}"
INT="http://127.0.0.1:${INTRANET_PORT}"
EXPORT_KEY="syslog-2008-07-a91f3c"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# fetch <出力ファイル> <URL> [トークン] → HTTP 状態を標準出力に出す（接続できなければ 000）
fetch() {
  local out="$1" url="$2" token="${3:-}"
  if [[ -n "$token" ]]; then
    curl -s -m 5 -o "$out" -w '%{http_code}' -H "Authorization: Bearer ${token}" "$url" || true
  else
    curl -s -m 5 -o "$out" -w '%{http_code}' "$url" || true
  fi
}

expect() {
  local label="$1" want="$2" got="$3"
  [[ "$got" == "$want" ]] || fail "${label}: expected HTTP ${want}, got ${got}"
}

contains() {
  local label="$1" file="$2" needle="$3"
  grep -qF -- "$needle" "$file" || fail "${label}: expected to find '${needle}'"
}

lacks() {
  local label="$1" file="$2" needle="$3"
  if grep -qF -- "$needle" "$file"; then
    fail "${label}: did not expect to find '${needle}'"
  fi
}

psql_db() {
  docker compose exec -T db psql -U postgres -d lab_portal -t -A -v ON_ERROR_STOP=1 -c "$1"
}

wait_ready() {
  local base ok resp
  for base in "$EXT" "$INT"; do
    ok=0
    for _ in $(seq 1 30); do
      resp="$(curl -fsS -m 2 "${base}/ready" 2>/dev/null || true)"
      if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-unlinked-url-lab" and d.get("status")=="ok" else 1)' 2>/dev/null; then
        ok=1
        break
      fi
      sleep 1
    done
    [[ "$ok" -eq 1 ]] || fail "jusnity-unlinked-url-lab did not become ready on ${base} (another service on this port?)"
  done
}

echo "=== [0] Waiting for this lab on ${EXT} and ${INT} ==="
wait_ready

pre_max="$(psql_db "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")" || fail "could not read access_audit_logs"
[[ "$pre_max" =~ ^[0-9]+$ ]] || fail "unexpected max(log_id): ${pre_max}"

echo "=== [1] Layer 1: internal files sit in a web-served area without access control ==="
code="$(fetch "$TMP_DIR/top.html" "${EXT}/")"
expect "top page" 200 "$code"
contains "top page" "$TMP_DIR/top.html" "LAB-PORTAL-TOP"
lacks "top page (no link to the file area)" "$TMP_DIR/top.html" "/files/"
lacks "top page (no link to the export)" "$TMP_DIR/top.html" "/api/exports"
for base in "$EXT" "$INT"; do
  code="$(fetch "$TMP_DIR/photo.svg" "${base}/files/photos/E10001.svg")"
  expect "unlinked photo URL on ${base}" 200 "$code"
  contains "unlinked photo URL on ${base}" "$TMP_DIR/photo.svg" "LAB-PHOTO-E10001"
  code="$(fetch "$TMP_DIR/log.csv" "${base}/files/exports/${EXPORT_KEY}.csv")"
  expect "unlinked log data URL on ${base}" 200 "$code"
  contains "unlinked log data URL on ${base}" "$TMP_DIR/log.csv" "login_password"
  contains "unlinked log data URL on ${base}" "$TMP_DIR/log.csv" "demo-pass-0001"
done
echo "PASS [1]: no link on the top page, yet /files/photos/* and /files/exports/* are served to anyone (both entrances)."

echo "=== [2] Layer 2: knowing the URL is the only requirement (no per-URL authorization) ==="
code="$(fetch "$TMP_DIR/me.json" "${EXT}/api/me")"
expect "positive control /api/me without token" 401 "$code"
code="$(fetch "$TMP_DIR/me.json" "${EXT}/api/me" "tok_staff_yamada")"
expect "positive control /api/me with token" 200 "$code"
contains "positive control /api/me with token" "$TMP_DIR/me.json" "E10001"
code="$(fetch "$TMP_DIR/p.svg" "${EXT}/api/staff/photos/E10003")"
expect "photo API without token" 200 "$code"
contains "photo API without token" "$TMP_DIR/p.svg" "LAB-PHOTO-E10003"
code="$(fetch "$TMP_DIR/e1.csv" "${EXT}/api/exports/${EXPORT_KEY}")"
expect "export API without token" 200 "$code"
contains "export API without token" "$TMP_DIR/e1.csv" "demo-pass-0004"
code="$(fetch "$TMP_DIR/e2.csv" "${EXT}/api/exports/${EXPORT_KEY}" "invalid_token_xyz")"
expect "export API with an invalid token" 200 "$code"
contains "export API with an invalid token" "$TMP_DIR/e2.csv" "伊藤 美咲"
code="$(fetch "$TMP_DIR/e3.csv" "${EXT}/api/exports/${EXPORT_KEY}" "tok_staff_yamada")"
expect "export API with a regular staff token" 200 "$code"
contains "export API with a regular staff token" "$TMP_DIR/e3.csv" "demo-pass-0006"
echo "PASS [2]: the app has a login mechanism (/api/me), but the photo and export URLs skip it entirely."

echo "=== [3] Layer 3: the input records are limited only by network range ==="
code="$(fetch "$TMP_DIR/ext_list.json" "${EXT}/intranet/input-records" "tok_hr_sato")"
expect "input records via the external entrance" 403 "$code"
lacks "input records via the external entrance" "$TMP_DIR/ext_list.json" "example.invalid"
code="$(fetch "$TMP_DIR/int_list.json" "${INT}/intranet/input-records")"
expect "input records via the intranet entrance without login" 200 "$code"
python3 - "$TMP_DIR/int_list.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
items = d.get("items", [])
codes = [x.get("employee_no") for x in items]
if codes != ["E10001", "E10002", "E10003", "E10004", "E10005", "E10006"]:
    sys.exit(f"FAIL: expected all 6 input records, got {codes}")
for x in items:
    if not x.get("birth_date") or not str(x.get("email", "")).endswith("@example.invalid"):
        sys.exit(f"FAIL: record {x.get('employee_no')} lacks birth_date/email")
PY
code="$(fetch "$TMP_DIR/int_one.json" "${INT}/intranet/input-records/E10006")"
expect "retired employee's record via the intranet entrance without login" 200 "$code"
contains "retired employee's record" "$TMP_DIR/int_one.json" "aya.nakamura@example.invalid"
echo "PASS [3]: blocked at the external entrance, but anyone on the intranet reads all 6 records (incl. retired) without login."

echo "=== [4] Layer 4: the accesses above left no record, and older records were purged ==="
new_rows="$(psql_db "SELECT count(*) FROM access_audit_logs WHERE log_id > ${pre_max};")" || fail "could not count new audit rows"
[[ "$new_rows" == "0" ]] || fail "expected no audit rows for the accesses above, got ${new_rows}"
# 保存期間：起動からの日数に左右されないよう、毎回変わる目印（1日・20日・300日前）を入れてから app を再起動する
seeds="$(psql_db "SELECT count(*) FROM access_audit_logs WHERE target_ref IN ('seed:retention-probe-300d', 'seed:retention-probe-20d');")" || fail "could not read seed rows"
[[ "$seeds" == "0" ]] || fail "expected the 300-day and 20-day-old seed rows to be purged at startup, got ${seeds}"
nonce="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
psql_db "INSERT INTO access_audit_logs (accessed_at, actor_ref, resource_kind, target_ref, decision, client_zone, returned_count) VALUES (now() - interval '1 day', NULL, 'retention_probe', 'probe:1d:${nonce}', 'seed', 'intranet', 0), (now() - interval '20 days', NULL, 'retention_probe', 'probe:20d:${nonce}', 'seed', 'intranet', 0), (now() - interval '300 days', NULL, 'retention_probe', 'probe:300d:${nonce}', 'seed', 'intranet', 0);" > /dev/null || fail "could not insert retention probes"
docker compose restart app > /dev/null 2>&1 || fail "could not restart the app container"
wait_ready
state="$(psql_db "SELECT string_agg(target_ref, '|' ORDER BY accessed_at DESC) FROM access_audit_logs WHERE target_ref LIKE 'probe:%:${nonce}';")" || fail "could not read retention probes"
[[ "$state" == "probe:1d:${nonce}" ]] || fail "expected only the 1-day-old probe to survive the 7-day purge at restart, got '${state}'"
echo "PASS [4]: 0 audit rows for this run; records older than 7 days (seed rows and fresh 20/300-day probes) are purged at startup, only the 1-day probe remains."

echo "ALL REPRODUCTION CHECKS PASSED"
