-- daguanjiu v0.1.0 live PostgreSQL 19.0 verification & parallel benchmark
\set ON_ERROR_STOP on
\timing on

DROP EXTENSION IF EXISTS daguanjiu CASCADE;
CREATE EXTENSION daguanjiu;
CREATE EXTENSION IF NOT EXISTS hufu;

SELECT dgj_version() AS version, dgj_info() AS info;

-- 1. pg_proc audit: 14/14 PARALLEL SAFE, 8 IMMUTABLE + 6 VOLATILE
SELECT
    count(*) AS total_funcs,
    count(*) FILTER (WHERE proparallel = 's') AS parallel_safe,
    count(*) FILTER (WHERE provolatile = 'i') AS immutable_cnt,
    count(*) FILTER (WHERE provolatile = 'v') AS volatile_cnt
FROM pg_proc
WHERE proname LIKE 'dgj_%';

SELECT proname, provolatile, proparallel
FROM pg_proc
WHERE proname LIKE 'dgj_%'
ORDER BY proname;

-- 2. End-to-end Enterprise Identity, Anti-Impersonation, CRL, M-of-N Multi-Sig, Audit Chain & hufu Cross-Extension Seal
DO $$
DECLARE
    v_now        bigint := 1798000000;
    v_ca         jsonb;
    v_fake_ca    jsonb;
    v_ceo        jsonb;
    v_cfo        jsonb;
    v_ctrl       jsonb;
    v_mgr        jsonb;
    v_scammer    jsonb;
    v_ceo_cert   jsonb;
    v_cfo_cert   jsonb;
    v_ctrl_cert  jsonb;
    v_mgr_cert   jsonb;
    v_fake_cert  jsonb;
    v_crl        jsonb;
    v_scam_dir   jsonb;
    v_real_dir   jsonb;
    v_prop       jsonb;
    v_a_cfo1     jsonb;
    v_a_cfo2     jsonb;
    v_a_mgr      jsonb;
    v_a_ctrl     jsonb;
    v_a_ceo      jsonb;
    v_res        jsonb;
    v_h1         text;
    v_h2         text;
    v_audit_res  jsonb;
    v_kem        jsonb;
    v_sealed     text;
    v_opened     text;
BEGIN
    v_ca      := dgj_ca_keygen('Seabreeze Holdings', 'root-2026');
    v_fake_ca := dgj_ca_keygen('Seabreeze Holdings', 'attacker-root');

    v_ceo     := dgj_member_keygen('emp-ceo', 'Qiwen', 'CEO', 'Executive', 'ceo-1');
    v_cfo     := dgj_member_keygen('emp-cfo', 'Shufen', 'CFO', 'Finance', 'cfo-1');
    v_ctrl    := dgj_member_keygen('emp-ctrl', 'Lin', 'CONTROLLER', 'Finance', 'ctrl-1');
    v_mgr     := dgj_member_keygen('emp-mgr', 'Ahao', 'MANAGER', 'Ops', 'mgr-1');
    v_scammer := dgj_member_keygen('ext-scam', '董事長', 'CEO', 'Unknown', 'scam-1');

    v_ceo_cert := dgj_issue_cert(v_ca->>'sk', 'Seabreeze Holdings', 'emp-ceo', 'Qiwen', 'CEO', 'Executive', v_ceo->>'pk', 100000000, v_now - 86400, v_now + 86400*180, 'ser-ceo-001');
    v_cfo_cert := dgj_issue_cert(v_ca->>'sk', 'Seabreeze Holdings', 'emp-cfo', 'Shufen', 'CFO', 'Finance', v_cfo->>'pk', 50000000, v_now - 86400, v_now + 86400*180, 'ser-cfo-002');
    v_ctrl_cert := dgj_issue_cert(v_ca->>'sk', 'Seabreeze Holdings', 'emp-ctrl', 'Lin', 'CONTROLLER', 'Finance', v_ctrl->>'pk', 20000000, v_now - 86400, v_now + 86400*180, 'ser-ctrl-003');
    v_mgr_cert := dgj_issue_cert(v_ca->>'sk', 'Seabreeze Holdings', 'emp-mgr', 'Ahao', 'MANAGER', 'Ops', v_mgr->>'pk', 500000, v_now - 86400, v_now + 86400*180, 'ser-mgr-004');
    v_fake_cert := dgj_issue_cert(v_fake_ca->>'sk', 'Seabreeze Holdings', 'ext-scam', '董事長', 'CEO', 'Unknown', v_scammer->>'pk', 100000000, v_now - 3600, v_now + 86400, 'ser-fake-999');

    -- Revoke ex-controller
    v_crl := dgj_revoke_list_sign(v_ca->>'sk', 'Seabreeze Holdings', '["ser-ctrl-003"]'::jsonb, v_now, 1);

    -- Check fake CEO impersonation blocked
    v_scam_dir := dgj_sign_directive(v_scammer->>'sk', v_fake_cert, 'WIRE_ACCOUNT_CHANGE', '{"bank":"FAKE-9999"}'::jsonb, 'nonce-scam-1', v_now - 10, v_now + 600);
    v_res := dgj_verify_directive(v_scam_dir, v_ca->>'pk', v_now, v_crl, 'CEO');
    IF (v_res->>'valid')::boolean IS NOT FALSE OR v_res->>'reason' <> 'invalid_ca_signature' THEN
        RAISE EXCEPTION 'Fake CEO should be rejected, got: %', v_res;
    END IF;

    -- Check revoked ex-employee blocked
    v_res := dgj_verify_cert(v_ctrl_cert, v_ca->>'pk', v_now, v_crl);
    IF (v_res->>'valid')::boolean IS NOT FALSE OR (v_res->>'revoked')::boolean IS NOT TRUE THEN
        RAISE EXCEPTION 'Revoked controller should be rejected, got: %', v_res;
    END IF;

    -- Check real CEO directive accepted
    v_real_dir := dgj_sign_directive(v_ceo->>'sk', v_ceo_cert, 'VENDOR_ONBOARD', '{"vendor":"Osaka-ColdChain"}'::jsonb, 'nonce-ceo-1', v_now - 10, v_now + 600);
    v_res := dgj_verify_directive(v_real_dir, v_ca->>'pk', v_now, v_crl, 'CEO');
    IF (v_res->>'valid')::boolean IS NOT TRUE THEN
        RAISE EXCEPTION 'Real CEO directive should verify, got: %', v_res;
    END IF;

    -- 2-of-3 Multi-Sig Proposal (12M TWD wire account change)
    v_prop := dgj_proposal_create(
        'PROP-2026-WIRE-88',
        'WIRE_ACCOUNT_CHANGE',
        '{"subsidiary":"Tokyo-JP","bank":"MUFG","new_acct":"0012-8899"}'::jsonb,
        2,
        '["CEO","CFO","CONTROLLER"]'::jsonb,
        12000000,
        v_now - 120,
        v_now + 3600
    );

    v_a_cfo1 := dgj_proposal_sign(v_prop, v_cfo->>'sk', v_cfo_cert, 'APPROVE', v_now, 'CFO check 1');
    v_a_cfo2 := dgj_proposal_sign(v_prop, v_cfo->>'sk', v_cfo_cert, 'APPROVE', v_now + 1, 'CFO duplicate');
    v_a_mgr  := dgj_proposal_sign(v_prop, v_mgr->>'sk', v_mgr_cert, 'APPROVE', v_now, 'Ops manager');
    v_a_ctrl := dgj_proposal_sign(v_prop, v_ctrl->>'sk', v_ctrl_cert, 'APPROVE', v_now, 'Ex-controller');
    v_a_ceo  := dgj_proposal_sign(v_prop, v_ceo->>'sk', v_ceo_cert, 'APPROVE', v_now + 2, 'CEO co-sign');

    -- Attack batch: duplicate CFO + disallowed MANAGER + revoked CONTROLLER => only 1 valid!
    v_res := dgj_proposal_verify(v_prop, jsonb_build_array(v_a_cfo1, v_a_cfo2, v_a_mgr, v_a_ctrl), v_ca->>'pk', v_now, v_crl);
    IF (v_res->>'approved')::boolean IS NOT FALSE OR (v_res->>'approve_count')::int <> 1 OR (v_res->>'invalid_count')::int <> 3 THEN
        RAISE EXCEPTION 'Multi-sig attack batch should fail with 1 valid / 3 invalid, got: %', v_res;
    END IF;

    -- Legitimate 2-of-3: CFO + CEO => APPROVED!
    v_res := dgj_proposal_verify(v_prop, jsonb_build_array(v_a_cfo1, v_a_ceo), v_ca->>'pk', v_now, v_crl);
    IF (v_res->>'approved')::boolean IS NOT TRUE OR (v_res->>'approve_count')::int <> 2 THEN
        RAISE EXCEPTION 'Legitimate 2-of-3 approval should succeed, got: %', v_res;
    END IF;

    -- BLAKE3 Audit Chain
    v_h1 := dgj_audit_link('GENESIS', jsonb_build_object('event', 'SCAM_BLOCKED', 'nonce', 'nonce-scam-1'));
    v_h2 := dgj_audit_link(v_h1, jsonb_build_object('event', 'WIRE_APPROVED', 'proposal_id', v_prop->>'proposal_id', 'hash', v_prop->>'proposal_hash'));
    v_audit_res := dgj_audit_verify(jsonb_build_array(
        jsonb_build_object('prev_hash', 'GENESIS', 'record', jsonb_build_object('event', 'SCAM_BLOCKED', 'nonce', 'nonce-scam-1'), 'hash', v_h1),
        jsonb_build_object('prev_hash', v_h1, 'record', jsonb_build_object('event', 'WIRE_APPROVED', 'proposal_id', v_prop->>'proposal_id', 'hash', v_prop->>'proposal_hash'), 'hash', v_h2)
    ));
    IF (v_audit_res->>'valid')::boolean IS NOT TRUE THEN
        RAISE EXCEPTION 'Audit chain should be valid, got: %', v_audit_res;
    END IF;

    -- Cross-extension pipeline: seal verified 2-of-3 approval packet with hufu (X25519+ML-KEM-768)
    v_kem := hfu_kem_keygen('tokyo-treasury-v1');
    v_sealed := hfu_seal(
        jsonb_build_object('proposal', v_prop, 'verdict', v_res, 'audit_head', v_h2)::text,
        v_kem->>'pk',
        'proposal:' || (v_prop->>'proposal_hash'),
        'tokyo-treasury-v1'
    );
    v_opened := hfu_open(v_sealed, v_kem->>'sk', 'proposal:' || (v_prop->>'proposal_hash'));
    IF (v_opened::jsonb->'verdict'->>'approved')::boolean IS NOT TRUE THEN
        RAISE EXCEPTION 'Cross-extension hufu seal/open roundtrip failed';
    END IF;

    RAISE NOTICE 'PASS: All daguanjiu v0.1.0 + hufu cross-extension assertions passed. Audit head: %', left(v_h2, 16);
END $$;

-- 3. Live PG 19.0 1,000-row parallel benchmark (dgj_verify_cert: 0 workers vs 4 workers)
DROP TABLE IF EXISTS dgj_bench_certs;
CREATE UNLOGGED TABLE dgj_bench_certs (
    id int PRIMARY KEY,
    cert jsonb NOT NULL,
    ca_pk text NOT NULL
);

WITH ca AS (
    SELECT dgj_ca_keygen('Bench Holdings', 'root-bench') AS kp
),
mem AS (
    SELECT dgj_member_keygen('emp-bench', 'Bench User', 'CFO', 'Finance', 'm-bench') AS kp
),
one_cert AS (
    SELECT
        dgj_issue_cert(ca.kp->>'sk', 'Bench Holdings', 'emp-bench', 'Bench User', 'CFO', 'Finance', mem.kp->>'pk', 50000000, 1797000000, 1800000000, 'ser-bench') AS cert,
        ca.kp->>'pk' AS ca_pk
    FROM ca, mem
)
INSERT INTO dgj_bench_certs (id, cert, ca_pk)
SELECT g, one_cert.cert, one_cert.ca_pk
FROM generate_series(1, 1000) AS g, one_cert;

ANALYZE dgj_bench_certs;

-- Single-threaded (max_parallel_workers_per_gather = 0)
SET max_parallel_workers_per_gather = 0;
EXPLAIN (ANALYZE, BUFFERS OFF, SUMMARY ON)
SELECT count(*) FILTER (WHERE (dgj_verify_cert(cert, ca_pk, 1798000000)->>'valid')::boolean)
FROM dgj_bench_certs;

-- Parallel (max_parallel_workers_per_gather = 4, parallel_tuple_cost = 0, parallel_setup_cost = 0)
SET max_parallel_workers_per_gather = 4;
SET parallel_tuple_cost = 0;
SET parallel_setup_cost = 0;
SET min_parallel_table_scan_size = 0;
EXPLAIN (ANALYZE, BUFFERS OFF, SUMMARY ON)
SELECT count(*) FILTER (WHERE (dgj_verify_cert(cert, ca_pk, 1798000000)->>'valid')::boolean)
FROM dgj_bench_certs;

DROP TABLE dgj_bench_certs;
