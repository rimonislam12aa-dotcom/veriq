from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import random
import socket
import sqlite3
import ssl
import tempfile
import threading
import time
import unittest
import urllib.error
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import crawler.security as crawler_security
from crawler.dedup import sha256_hex
from crawler.engine import VeriqBasicCrawler
from crawler.models import CrawlDomain, CrawlUrl
from crawler.retry import (
    RetryPolicy,
    classify_failure,
    compute_backoff_delay_sec,
    parse_retry_after_sec,
    utc_now_iso,
)
from crawler.security import HttpResponseData
from crawler.storage.sqlite_adapter import SqliteTemporaryStorageAdapter
from crawler.worker import CrawlerWorkerService, run_crawl_job


def _mock_public_dns(host, port, *args, **kwargs):
    if host in ('who.int', 'www.who.int', 'worldbank.org', 'example.org', 'bn.wikipedia.org'):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', port or 443))]
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', port or 80))]


def _who_domain() -> CrawlDomain:
    return CrawlDomain(
        domain='who.int',
        display_name='World Health Organization',
        base_url='https://www.who.int',
        category_hint='International Organization',
        crawl_delay_ms=500,
    )


def _signed_headers(secret: str, raw_body: bytes) -> dict[str, str]:
    ts = str(int(time.time()))
    payload = f'{ts}.'.encode('utf-8') + raw_body
    sig = hmac.new(secret.encode('utf-8'), payload, hashlib.sha256).hexdigest()
    return {
        'Content-Type': 'application/json',
        'Content-Length': str(len(raw_body)),
        'X-VERIQ-Timestamp': ts,
        'X-VERIQ-Signature': sig,
    }


class TestPersistentFrontierAndWorker(unittest.TestCase):
    def test_persistent_frontier_dedup_bounded_claim_and_completed_preservation(self) -> None:
        storage = SqliteTemporaryStorageAdapter(':memory:')
        storage.initialize()
        try:
            dom_id = storage.upsert_domain(_who_domain())
            items = [
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url=f'https://www.who.int/news/item-{i}',
                    url_hash=sha256_hex(f'https://www.who.int/news/item-{i}'),
                    depth=0,
                    status='pending',
                    priority=100 - i,
                )
                for i in range(4)
            ]
            # Duplicate item in same enqueue call
            items.append(
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url='https://www.who.int/news/item-0',
                    url_hash=sha256_hex('https://www.who.int/news/item-0'),
                    depth=0,
                    status='pending',
                )
            )
            res1 = storage.enqueue_frontier_urls(items)
            self.assertEqual(res1['inserted'], 4)
            self.assertEqual(res1['already_existing'], 1)

            claimed = storage.claim_frontier_batch('w1', limit=2, lease_sec=30.0)
            self.assertEqual(len(claimed), 2)
            # Highest priority (lowest numeric priority value = 97 -> item-3, then item-2)
            self.assertEqual(claimed[0].canonical_url, 'https://www.who.int/news/item-3')
            self.assertEqual(claimed[1].canonical_url, 'https://www.who.int/news/item-2')
            self.assertEqual(claimed[0].status, 'processing')
            self.assertEqual(claimed[0].attempt_count, 1)
            self.assertEqual(claimed[0].lease_owner, 'w1')

            assert claimed[0].id is not None
            ok_done = storage.complete_frontier_url(claimed[0].id, 'w1', final_status='fetched', http_status=200)
            self.assertTrue(ok_done)

            # Re-enqueue completed URL must preserve completed state and count already_completed
            res2 = storage.enqueue_frontier_urls([
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url='https://www.who.int/news/item-3',
                    url_hash=sha256_hex('https://www.who.int/news/item-3'),
                    depth=0,
                    status='pending',
                )
            ])
            self.assertEqual(res2['inserted'], 0)
            self.assertEqual(res2['already_completed'], 1)

            row = storage._conn.execute(
                'SELECT status, lease_owner FROM crawl_urls WHERE id = ?',
                (claimed[0].id,),
            ).fetchone()
            self.assertEqual(row['status'], 'fetched')
            self.assertIsNone(row['lease_owner'])
        finally:
            storage.close()

    def test_retry_policy_classification_backoff_jitter_and_max_attempts(self) -> None:
        policy = RetryPolicy(max_attempts=3, base_delay_sec=2.0, max_delay_sec=10.0, jitter_ratio=0.25)

        # Transient failures
        c503 = classify_failure(http_status=503)
        self.assertTrue(c503.retryable)
        self.assertEqual(c503.category, 'transient_server_error')

        c429 = classify_failure(http_status=429)
        self.assertTrue(c429.retryable)
        self.assertEqual(c429.category, 'transient_rate_limit')

        c_timeout = classify_failure(exception=TimeoutError('timed out'))
        self.assertTrue(c_timeout.retryable)
        self.assertEqual(c_timeout.category, 'transient_timeout')

        # Permanent failures (never retried)
        c404 = classify_failure(http_status=404)
        self.assertFalse(c404.retryable)
        self.assertEqual(c404.category, 'permanent_http_client_error')

        c_ssl_chain = classify_failure(
            exception=urllib.error.URLError(
                ssl.SSLCertVerificationError(1, 'certificate verify failed: unable to get local issuer certificate')
            )
        )
        self.assertFalse(c_ssl_chain.retryable)
        self.assertEqual(c_ssl_chain.error_code, 'ssl_incomplete_cert_chain')

        c_ssl = classify_failure(
            exception=urllib.error.URLError(ssl.SSLCertVerificationError(1, 'certificate verify failed'))
        )
        self.assertFalse(c_ssl.retryable)
        self.assertEqual(c_ssl.error_code, 'ssl_cert_verify_failed')

        c_ssrf = classify_failure(exception=ValueError('SSRF_BLOCKED: private IP'))
        self.assertFalse(c_ssrf.retryable)
        self.assertEqual(c_ssrf.terminal_status, 'blocked_ssrf')

        # Bounded exponential backoff with jitter & Retry-After cap
        rng = random.Random(42)
        d1 = compute_backoff_delay_sec(1, policy, rng=rng)
        d2 = compute_backoff_delay_sec(2, policy, rng=rng)
        d_cap = compute_backoff_delay_sec(8, policy, rng=rng)
        self.assertTrue(1.5 <= d1 <= 2.5)
        self.assertTrue(3.0 <= d2 <= 5.0)
        self.assertLessEqual(d_cap, 10.0)
        self.assertEqual(parse_retry_after_sec({'Retry-After': '120'}), 120.0)
        d_retry_after = compute_backoff_delay_sec(1, policy, retry_after_sec=120.0, rng=rng)
        self.assertTrue(7.5 <= d_retry_after <= 10.0)

        # Retry state machine & max_attempts termination + no immediate retry loop
        storage = SqliteTemporaryStorageAdapter(':memory:')
        storage.initialize()
        try:
            dom_id = storage.upsert_domain(_who_domain())
            url = 'https://www.who.int/news/transient-1'
            storage.enqueue_frontier_urls([
                CrawlUrl(domain_id=dom_id, canonical_url=url, url_hash=sha256_hex(url))
            ])

            t0 = '2026-12-16T10:00:00Z'
            t1 = '2026-12-16T10:00:01Z'
            t2 = '2026-12-16T10:00:10Z'
            t3 = '2026-12-16T10:00:30Z'

            # Attempt 1 -> fails 503 -> retry_scheduled for t2
            c1 = storage.claim_frontier_batch('w1', limit=1, now_iso=t0)
            self.assertEqual(len(c1), 1)
            ok, st1 = storage.fail_frontier_url(
                c1[0].id,  # type: ignore[arg-type]
                'w1',
                retryable=True,
                max_attempts=3,
                error_code='http_503',
                error_category='transient_http',
                next_retry_at=t2,
                http_status=503,
                now_iso=t0,
            )
            self.assertTrue(ok)
            self.assertEqual(st1, 'retry_scheduled')

            # Immediate re-claim at t1 (< t2) must return empty (prevents retry loop)
            self.assertEqual(storage.claim_frontier_batch('w1', limit=1, now_iso=t1), [])

            # Claim at t2 -> fails attempt 2 -> retry_scheduled for t3
            c2 = storage.claim_frontier_batch('w1', limit=1, now_iso=t2)
            self.assertEqual(len(c2), 1)
            self.assertEqual(c2[0].attempt_count, 2)
            ok2, st2 = storage.fail_frontier_url(
                c2[0].id,  # type: ignore[arg-type]
                'w1',
                retryable=True,
                max_attempts=3,
                error_code='http_503',
                error_category='transient_http',
                next_retry_at=t3,
                http_status=503,
                now_iso=t2,
            )
            self.assertTrue(ok2)
            self.assertEqual(st2, 'retry_scheduled')

            # Attempt 3 -> hits max_attempts=3 -> terminal failed
            c3 = storage.claim_frontier_batch('w1', limit=1, now_iso=t3)
            self.assertEqual(len(c3), 1)
            self.assertEqual(c3[0].attempt_count, 3)
            ok3, st3 = storage.fail_frontier_url(
                c3[0].id,  # type: ignore[arg-type]
                'w1',
                retryable=True,
                max_attempts=3,
                error_code='http_503',
                error_category='transient_http',
                next_retry_at=t3,
                http_status=503,
                now_iso=t3,
            )
            self.assertTrue(ok3)
            self.assertEqual(st3, 'failed')

            final_row = storage._conn.execute(
                'SELECT status, attempt_count, error_category FROM crawl_urls WHERE id = ?',
                (c3[0].id,),
            ).fetchone()
            self.assertEqual(final_row['status'], 'failed')
            self.assertEqual(final_row['attempt_count'], 3)
            self.assertEqual(final_row['error_category'], 'max_attempts_exceeded')
        finally:
            storage.close()

    def test_expired_lease_recovery_and_stale_worker_fencing(self) -> None:
        storage = SqliteTemporaryStorageAdapter(':memory:')
        storage.initialize()
        try:
            dom_id = storage.upsert_domain(_who_domain())
            url = 'https://www.who.int/news/crashed-item'
            storage.enqueue_frontier_urls([
                CrawlUrl(domain_id=dom_id, canonical_url=url, url_hash=sha256_hex(url))
            ])

            t0 = '2026-12-16T10:00:00Z'
            t_after_expiry = '2026-12-16T10:02:00Z'

            # Worker A claims with 30s lease and "crashes"
            claimed_a = storage.claim_frontier_batch('worker-A', limit=1, lease_sec=30.0, now_iso=t0)
            self.assertEqual(len(claimed_a), 1)
            item_id = claimed_a[0].id
            assert item_id is not None

            # Before lease expiry, another claim does not steal item
            self.assertEqual(
                storage.claim_frontier_batch('worker-B', limit=1, lease_sec=30.0, now_iso='2026-12-16T10:00:15Z'),
                [],
            )

            # After lease expiry, worker B recovers and claims it
            claimed_b = storage.claim_frontier_batch(
                'worker-B', limit=1, lease_sec=60.0, max_attempts=3, now_iso=t_after_expiry
            )
            self.assertEqual(len(claimed_b), 1)
            self.assertEqual(claimed_b[0].lease_owner, 'worker-B')
            self.assertEqual(claimed_b[0].attempt_count, 2)

            # Stale Worker A wakes up and attempts to renew/fail/complete -> must be fenced (False)
            self.assertFalse(storage.renew_frontier_lease(item_id, 'worker-A', now_iso=t_after_expiry))
            self.assertFalse(storage.complete_frontier_url(item_id, 'worker-A', now_iso=t_after_expiry))
            ok_stale_fail, _ = storage.fail_frontier_url(
                item_id,
                'worker-A',
                retryable=False,
                max_attempts=3,
                error_code='stale',
                error_category='permanent_http',
                now_iso=t_after_expiry,
            )
            self.assertFalse(ok_stale_fail)

            # Active Worker B completes cleanly
            self.assertTrue(storage.complete_frontier_url(item_id, 'worker-B', http_status=200, now_iso=t_after_expiry))
        finally:
            storage.close()

    def test_concurrent_workers_never_duplicate_claim_same_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = str(Path(tmp_dir) / 'concurrent_frontier.sqlite3')
            seed_storage = SqliteTemporaryStorageAdapter(db_path)
            seed_storage.initialize()
            dom_id = seed_storage.upsert_domain(_who_domain())
            seed_storage.enqueue_frontier_urls([
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url=f'https://www.who.int/news/doc-{i}',
                    url_hash=sha256_hex(f'https://www.who.int/news/doc-{i}'),
                )
                for i in range(16)
            ])
            seed_storage.close()

            claimed_ids_by_worker: dict[str, list[int]] = {'w-0': [], 'w-1': [], 'w-2': [], 'w-3': []}
            start_barrier = threading.Barrier(4)

            def worker_claim_loop(idx: int) -> None:
                wid = f'w-{idx}'
                s = SqliteTemporaryStorageAdapter(db_path)
                try:
                    start_barrier.wait(timeout=5.0)
                    while True:
                        batch = s.claim_frontier_batch(wid, limit=2, lease_sec=60.0)
                        if not batch:
                            break
                        for item in batch:
                            assert item.id is not None
                            claimed_ids_by_worker[wid].append(item.id)
                            s.complete_frontier_url(item.id, wid, http_status=200)
                finally:
                    s.close()

            with ThreadPoolExecutor(max_workers=4) as pool:
                futs = [pool.submit(worker_claim_loop, i) for i in range(4)]
                for f in futs:
                    f.result()

            all_claimed = [uid for ids in claimed_ids_by_worker.values() for uid in ids]
            self.assertEqual(len(all_claimed), 16)
            self.assertEqual(len(set(all_claimed)), 16)

    def test_restart_recovery_resumes_pending_and_abandoned_frontier_work(self) -> None:
        with (
            patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_mock_public_dns),
            tempfile.TemporaryDirectory() as tmp_dir,
        ):
            db_path = str(Path(tmp_dir) / 'restart_recovery.sqlite3')
            pages = {
                'https://www.who.int/robots.txt': HttpResponseData(
                    final_url='https://www.who.int/robots.txt',
                    status=200,
                    headers={'content-type': 'text/plain'},
                    body=b'User-agent: *\nAllow: /\n',
                ),
                'https://www.who.int/news/one': HttpResponseData(
                    final_url='https://www.who.int/news/one',
                    status=200,
                    headers={'content-type': 'text/html'},
                    body=b'<title>WHO One</title><body><main><p>First clean air report for urban districts.</p></main></body>',
                ),
                'https://www.who.int/news/two': HttpResponseData(
                    final_url='https://www.who.int/news/two',
                    status=200,
                    headers={'content-type': 'text/html'},
                    body=b'<title>WHO Two</title><body><main><p>Second water sanitation policy document for rural centers.</p></main></body>',
                ),
                'https://www.who.int/news/three': HttpResponseData(
                    final_url='https://www.who.int/news/three',
                    status=200,
                    headers={'content-type': 'text/html'},
                    body=b'<title>WHO Three</title><body><main><p>Third maternal nutrition assessment update for hospitals.</p></main></body>',
                ),
            }

            def mock_fetch(url: str, _t: int) -> HttpResponseData:
                return pages[url]

            # Run 1 stops after max_documents=1, leaving items 2 and 3 persisted in frontier
            s1 = SqliteTemporaryStorageAdapter(db_path)
            s1.initialize()
            try:
                c1 = VeriqBasicCrawler(storage=s1, fetcher=mock_fetch, enforce_rate_limit=False, max_workers=1)
                c1.register_domains([_who_domain()])
                stats1 = c1.crawl_urls(
                    [
                        'https://www.who.int/news/one',
                        'https://www.who.int/news/two',
                        'https://www.who.int/news/three',
                    ],
                    max_documents=1,
                )
                self.assertEqual(stats1.documents_inserted, 1)
                metrics1 = s1.get_frontier_metrics()
                self.assertEqual(metrics1.completed, 1)
                self.assertEqual(metrics1.pending, 2)

                # Simulate an abandoned crashed-worker processing lease on item two
                s1._conn.execute(
                    """
                    UPDATE crawl_urls SET
                      status = 'processing',
                      lease_owner = 'crashed-worker-99',
                      lease_expires_at = '2020-01-01T00:00:00Z'
                    WHERE canonical_url = 'https://www.who.int/news/two';
                    """
                )
                s1._conn.commit()
            finally:
                s1.close()

            # Restarted worker on same SQLite DB resumes without re-crawling item one
            s2 = SqliteTemporaryStorageAdapter(db_path)
            s2.initialize()
            try:
                c2 = VeriqBasicCrawler(storage=s2, fetcher=mock_fetch, enforce_rate_limit=False, max_workers=2)
                stats2 = c2.crawl_urls([], max_documents=10, resume_frontier=True)
                self.assertEqual(stats2.documents_inserted, 2)
                metrics2 = s2.get_frontier_metrics()
                self.assertEqual(metrics2.completed, 3)
                self.assertEqual(metrics2.pending, 0)
                self.assertEqual(metrics2.active_leases, 0)
            finally:
                s2.close()

    def test_legacy_sqlite_crawl_urls_table_upgrades_without_data_loss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = str(Path(tmp_dir) / 'legacy_frontier.sqlite3')
            conn = sqlite3.connect(db_path)
            conn.executescript(
                """
                CREATE TABLE crawl_domains (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  domain TEXT NOT NULL UNIQUE,
                  display_name TEXT NOT NULL,
                  base_url TEXT NOT NULL,
                  category_hint TEXT NOT NULL
                );
                CREATE TABLE crawl_urls (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  domain_id INTEGER NOT NULL REFERENCES crawl_domains(id) ON DELETE RESTRICT,
                  canonical_url TEXT NOT NULL UNIQUE,
                  url_hash TEXT NOT NULL UNIQUE,
                  discovered_from_url TEXT,
                  depth INTEGER NOT NULL DEFAULT 0,
                  status TEXT NOT NULL DEFAULT 'pending' CHECK (
                    status IN ('pending', 'queued', 'fetched', 'skipped_robots', 'skipped_policy', 'failed', 'blocked_ssrf')
                  ),
                  http_status INTEGER,
                  content_type TEXT,
                  etag TEXT,
                  last_modified_header TEXT,
                  retry_count INTEGER NOT NULL DEFAULT 0,
                  last_error_code TEXT,
                  last_crawled_at TEXT,
                  created_at TEXT NOT NULL DEFAULT (datetime('now')),
                  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                );
                """
            )
            conn.execute(
                "INSERT INTO crawl_domains (id, domain, display_name, base_url, category_hint) VALUES (1, 'who.int', 'WHO', 'https://www.who.int', 'International Organization')"
            )
            conn.execute(
                "INSERT INTO crawl_urls (domain_id, canonical_url, url_hash, status, retry_count) VALUES (1, 'https://www.who.int/legacy', ?, 'pending', 1)",
                (sha256_hex('https://www.who.int/legacy'),),
            )
            conn.commit()
            conn.close()

            adapter = SqliteTemporaryStorageAdapter(db_path)
            adapter.initialize()
            try:
                batch = adapter.claim_frontier_batch('upgrade-worker', limit=5)
                self.assertEqual(len(batch), 1)
                self.assertEqual(batch[0].canonical_url, 'https://www.who.int/legacy')
                # Legacy retry_count=1 preserved in attempt_count and incremented on claim -> 2
                self.assertEqual(batch[0].attempt_count, 2)
                self.assertEqual(batch[0].status, 'processing')
            finally:
                adapter.close()

    def test_worker_service_bounded_concurrency_overload_and_graceful_shutdown(self) -> None:
        secret = 'z' * 40
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = str(Path(tmp_dir) / 'worker_svc.sqlite3')

            # Seed an expired processing lease to verify startup reclamation
            seed = SqliteTemporaryStorageAdapter(db_path)
            seed.initialize()
            dom_id = seed.upsert_domain(_who_domain())
            seed.enqueue_frontier_urls([
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url='https://www.who.int/news/abandoned-on-boot',
                    url_hash=sha256_hex('https://www.who.int/news/abandoned-on-boot'),
                )
            ])
            seed.claim_frontier_batch('old-dead-worker', limit=1, lease_sec=1.0, now_iso='2020-01-01T00:00:00Z')
            seed.close()

            in_flight_gate = threading.Event()
            first_started = threading.Event()
            max_concurrent_observed = [0]
            active_now = [0]
            obs_lock = threading.Lock()
            finished_jobs: list[str] = []

            def fake_job_runner(job_id: str, **_kwargs):
                with obs_lock:
                    active_now[0] += 1
                    if active_now[0] > max_concurrent_observed[0]:
                        max_concurrent_observed[0] = active_now[0]
                first_started.set()
                in_flight_gate.wait(timeout=3.0)
                with obs_lock:
                    active_now[0] -= 1
                    finished_jobs.append(job_id)
                return {'ok': True, 'job_id': job_id, 'status': 'completed'}

            service = CrawlerWorkerService(
                host='127.0.0.1',
                port=0,
                hmac_secret=secret,
                sqlite_path=db_path,
                max_workers=1,
                max_queued=2,
                heartbeat_interval_sec=0.1,
                job_runner=fake_job_runner,
            )
            srv_thread = threading.Thread(target=service.serve_forever, daemon=True)
            srv_thread.start()

            try:
                # Wait briefly for startup maintenance tick (heartbeat + lease recovery)
                deadline = time.time() + 3.0
                while time.time() < deadline:
                    check = SqliteTemporaryStorageAdapter(db_path)
                    try:
                        m = check.get_frontier_metrics()
                        if m.active_workers >= 1 and m.retry_scheduled >= 1:
                            break
                    finally:
                        check.close()
                    time.sleep(0.05)

                check = SqliteTemporaryStorageAdapter(db_path)
                try:
                    metrics = check.get_frontier_metrics()
                    self.assertEqual(metrics.retry_scheduled, 1)
                    self.assertGreaterEqual(metrics.active_workers, 1)
                finally:
                    check.close()

                def post_job(jid: str) -> tuple[int, dict]:
                    body = json.dumps({'jobId': jid}).encode('utf-8')
                    conn = http.client.HTTPConnection('127.0.0.1', service.bound_port, timeout=3.0)
                    try:
                        conn.request('POST', '/worker/jobs/start', body=body, headers=_signed_headers(secret, body))
                        resp = conn.getresponse()
                        data = json.loads(resp.read().decode('utf-8'))
                        return resp.status, data
                    finally:
                        conn.close()

                j1 = str(uuid.uuid4())
                j2 = str(uuid.uuid4())
                j3 = str(uuid.uuid4())

                s1, d1 = post_job(j1)
                self.assertEqual(s1, 202)
                self.assertTrue(first_started.wait(timeout=2.0))

                # Duplicate submission for active job deduplicates cleanly
                s_dup, d_dup = post_job(j1)
                self.assertEqual(s_dup, 202)
                self.assertTrue(d_dup.get('deduplicated'))

                # Second queued job accepted up to max_queued=2
                s2, _ = post_job(j2)
                self.assertEqual(s2, 202)

                # Third queued job rejected with 503 WORKER_BUSY (bounded capacity)
                s3, d3 = post_job(j3)
                self.assertEqual(s3, 503)
                self.assertEqual(d3['code'], 'WORKER_BUSY')

                # Release jobs and initiate graceful shutdown
                in_flight_gate.set()
                service.stop()
                srv_thread.join(timeout=3.0)

                self.assertEqual(max_concurrent_observed[0], 1)
                self.assertEqual(set(finished_jobs), {j1, j2})

                # Heartbeat marked stopped in SQLite
                final_check = SqliteTemporaryStorageAdapter(db_path)
                try:
                    wrow = final_check._conn.execute(
                        'SELECT status FROM crawler_workers WHERE worker_id = ?',
                        (service.worker_id,),
                    ).fetchone()
                    self.assertIsNotNone(wrow)
                    self.assertEqual(wrow['status'], 'stopped')
                finally:
                    final_check.close()
            finally:
                in_flight_gate.set()
                service.stop()
                srv_thread.join(timeout=2.0)

    def test_ssrf_and_redirect_blocking_preserved_with_persistent_frontier(self) -> None:
        with (
            patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_mock_public_dns),
        ):
            storage = SqliteTemporaryStorageAdapter(':memory:')
            storage.initialize()
            try:
                crawler = VeriqBasicCrawler(
                    storage=storage,
                    fetcher=lambda u, _t: (_ for _ in ()).throw(ValueError('SSRF_BLOCKED: redirect to loopback')),
                    enforce_rate_limit=False,
                    max_workers=2,
                )
                crawler.register_domains([_who_domain()])
                # Mock robots.txt ok cleanly
                crawler.robots.can_fetch = lambda _u: (True, None)  # type: ignore[method-assign]
                stats = crawler.crawl_urls([
                    'http://127.0.0.1:8080/internal',
                    'https://www.who.int/redirect-ssrf',
                ])
                self.assertEqual(stats.ssrf_blocked, 2)
                rows = storage._conn.execute('SELECT status, error_category FROM crawl_urls').fetchall()
                self.assertTrue(all(r['status'] == 'blocked_ssrf' for r in rows))
                self.assertTrue(all(r['error_category'] == 'permanent_ssrf' for r in rows))
            finally:
                storage.close()


if __name__ == '__main__':
    unittest.main()
