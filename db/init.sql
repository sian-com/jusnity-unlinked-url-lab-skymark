-- 教材用の架空データだけを入れる。実在の人・会社・認証情報は含まない。
-- main と solution で同じ初期化を使う（違いはアプリ・ゲートウェイ・Compose の設定だけ）。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app;

-- 社員ポータルの利用者（デモ用トークンは SHA-256 で保管する）
CREATE TABLE staff_accounts (
    account_id    SERIAL PRIMARY KEY,
    employee_no   TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('staff', 'hr', 'sysadmin')),
    token_sha256  TEXT NOT NULL UNIQUE,
    is_active     BOOLEAN NOT NULL DEFAULT TRUE
);

INSERT INTO staff_accounts (employee_no, display_name, role, token_sha256) VALUES
    ('E10001', '山田 太郎', 'staff',    encode(sha256(convert_to('tok_staff_yamada', 'UTF8')), 'hex')),
    ('E10002', '佐藤 花子', 'hr',       encode(sha256(convert_to('tok_hr_sato', 'UTF8')), 'hex')),
    ('E10003', '鈴木 一郎', 'staff',    encode(sha256(convert_to('tok_staff_suzuki', 'UTF8')), 'hex')),
    ('E10004', '伊藤 美咲', 'sysadmin', encode(sha256(convert_to('tok_sysadmin_ito', 'UTF8')), 'hex'));

-- 社員向けシステムの入力記録（架空。E10005・E10006 は退職者の想定）
CREATE TABLE staff_input_records (
    employee_no   TEXT PRIMARY KEY,
    full_name     TEXT NOT NULL,
    birth_date    DATE NOT NULL,
    email         TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('active', 'retired')),
    submitted_at  TIMESTAMPTZ NOT NULL
);

INSERT INTO staff_input_records (employee_no, full_name, birth_date, email, status, submitted_at) VALUES
    ('E10001', '山田 太郎', '1988-04-12', 'taro.yamada@example.invalid',  'active',  '2026-10-01 09:00:00+09'),
    ('E10002', '佐藤 花子', '1991-05-14', 'hanako.sato@example.invalid',  'active',  '2026-10-02 10:30:00+09'),
    ('E10003', '鈴木 一郎', '1985-11-02', 'ichiro.suzuki@example.invalid','active',  '2026-10-03 11:15:00+09'),
    ('E10004', '伊藤 美咲', '1993-07-21', 'misaki.ito@example.invalid',   'active',  '2026-10-04 14:45:00+09'),
    ('E10005', '渡辺 健太', '1979-01-30', 'kenta.watanabe@example.invalid','retired', '2018-06-01 09:00:00+09'),
    ('E10006', '中村 彩',   '1995-09-09', 'aya.nakamura@example.invalid', 'retired', '2020-02-14 16:20:00+09');

-- 保護対象への閲覧の記録（閲覧の有無にあとから答えるための台帳）
CREATE TABLE access_audit_logs (
    log_id          BIGSERIAL PRIMARY KEY,
    accessed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_ref       TEXT,
    resource_kind   TEXT NOT NULL,
    target_ref      TEXT NOT NULL,
    decision        TEXT NOT NULL,
    client_zone     TEXT,
    returned_count  INTEGER
);

-- 以前から残っている記録（保存期間の扱いで消えるかどうかを確かめる目印）
INSERT INTO access_audit_logs (accessed_at, actor_ref, resource_kind, target_ref, decision, client_zone, returned_count) VALUES
    (now() - interval '300 days', 'E10002', 'input_records', 'seed:retention-probe-300d', 'allowed', 'intranet', 6),
    (now() - interval '20 days',  'E10001', 'photo',         'seed:retention-probe-20d',  'allowed', 'external', 1),
    (now() - interval '2 days',   'E10004', 'export',        'seed:retention-probe-2d',   'allowed', 'external', 1);

GRANT SELECT ON staff_accounts, staff_input_records TO lab_app;
-- 記録の追加と、保存期間を過ぎた行の削除（削除の条件に accessed_at を読む）だけを許す
GRANT INSERT ON access_audit_logs TO lab_app;
GRANT SELECT (accessed_at), DELETE ON access_audit_logs TO lab_app;
GRANT USAGE ON SEQUENCE access_audit_logs_log_id_seq TO lab_app;
