from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import sqlite3
import threading
import time
from typing import Any, Callable, Optional
import uuid

from crawler.config import DEFAULT_SQLITE_PATH, load_crawler_config
from crawler.dedup import normalize_domain_host
from crawler.engine import VeriqBasicCrawler
from crawler.models import CrawlDomain, CrawlRunStats
from crawler.security import HttpFetcherFn
from crawler.storage.sqlite_adapter import SqliteTemporaryStorageAdapter

ACTIVE_JOB_STATUSES = ('running', 'cancel_requested')
MAX_WORKER_CONCURRENCY = 4


def load_seed_domains(path: str = 'crawler/seed_domains.json') -> list[CrawlDomain]:
    raw = json.loads(Path(path).read_text(encoding='utf-8'))
    return [
        CrawlDomain(
            domain=item['domain'],
            display_name=item['display_name'],
            base_url=item['base_url'],
            category_hint=item['category_hint'],
            primary_language=item.get('primary_language', 'en'),
            is_enabled=bool(item.get('is_enabled', True)),
            crawl_delay_ms=int(item.get('crawl_delay_ms', 2000)),
            max_pages_per_run=int(item.get('max_pages_per_run', 50)),
            authority_score=int(item.get('authority_score', 50)),
            notes=item.get('notes'),
        )
        for item in raw
    ]


def _append_audit_log(
    conn: sqlite3.Connection,
    *,
    event_type: str,
    actor: str,
    role: Optional[str],
    target_type: Optional[str],
    target_id: Optional[str],
    status: str,
    detail: Optional[str] = None,
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs (
          id, event_type, actor, role, ip_address, target_type, target_id, status, detail
        ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?);
        """,
        (str(uuid.uuid4()), event_type, actor, role, target_type, target_id, status, detail),
    )


def _ensure_seed_domains_present(storage: SqliteTemporaryStorageAdapter) -> None:
    for domain in load_seed_domains():
        host = normalize_domain_host(domain.domain)
        if storage.get_domain_by_host(host) is None:
            storage.upsert_domain(domain)


def _is_cancel_requested(storage: SqliteTemporaryStorageAdapter, job_id: str) -> bool:
    with storage._lock:
        row = storage._conn.execute(
            'SELECT status FROM crawl_jobs WHERE id = ?',
            (job_id,),
        ).fetchone()
    if row is None:
        return True
    return str(row['status']) in ('cancel_requested', 'cancelled')


def _serialize_stats(stats: CrawlRunStats) -> str:
    payload = {
        'run_id': stats.run_id,
        'pages_fetched': stats.pages_fetched,
        'documents_inserted': stats.documents_inserted,
        'documents_updated': stats.documents_updated,
        'duplicates_skipped': stats.duplicates_skipped,
        'robots_skipped': stats.robots_skipped,
        'disallowed_domains_skipped': stats.disallowed_domains_skipped,
        'ssrf_blocked': stats.ssrf_blocked,
        'skipped_urls_count': stats.skipped_urls_count,
        'errors_count': stats.errors_count,
        'cancelled': stats.cancelled,
        'timed_out': stats.timed_out,
        'skipped_urls': stats.skipped_urls[:20],
    }
    return json.dumps(payload, ensure_ascii=False)


def _resolve_bounded_concurrency(explicit: Optional[int]) -> int:
    if explicit is not None:
        return max(1, min(MAX_WORKER_CONCURRENCY, int(explicit)))
    raw = os.environ.get('VERIQ_WORKER_MAX_CONCURRENCY', '').strip()
    if raw:
        try:
            return max(1, min(MAX_WORKER_CONCURRENCY, int(raw)))
        except ValueError:
            pass
    return 2


def run_crawl_job(
    job_id: str,
    *,
    sqlite_path: Optional[str] = None,
    fetcher: Optional[HttpFetcherFn] = None,
    enforce_rate_limit: bool = True,
    max_runtime_override: Optional[int] = None,
    seed_domains_path: str = 'crawler/seed_domains.json',
    max_workers: Optional[int] = None,
    worker_id: Optional[str] = None,
    stop_event: Optional[threading.Event] = None,
    lease_duration_sec: float = 60.0,
) -> dict[str, Any]:
    """
    Execute a queued crawl_jobs record inside SQLite.
    Worker confirms 'running' before crawling, reclaims stale URL leases,
    processes eligible frontier items with bounded concurrency, and atomically
    records 'completed', 'cancelled', or 'failed' upon completion.
    """
    cfg = load_crawler_config()
    resolved_path = sqlite_path or cfg.sqlite_path or DEFAULT_SQLITE_PATH
    storage = SqliteTemporaryStorageAdapter(db_path=resolved_path)

    try:
        storage.initialize()
        conn = storage._conn

        with storage._lock:
            storage._begin_immediate()
            job_row = conn.execute(
                'SELECT * FROM crawl_jobs WHERE id = ?',
                (job_id,),
            ).fetchone()
            if job_row is None:
                conn.rollback()
                return {'ok': False, 'status': 'not_found', 'error_code': 'JOB_NOT_FOUND'}

            current_status = str(job_row['status'])
            if current_status != 'queued':
                conn.rollback()
                return {
                    'ok': False,
                    'status': current_status,
                    'error_code': f'JOB_NOT_QUEUED:{current_status}',
                }

            active_other = conn.execute(
                "SELECT id FROM crawl_jobs WHERE id != ? AND status IN ('running', 'cancel_requested') LIMIT 1",
                (job_id,),
            ).fetchone()
            if active_other is not None:
                conn.rollback()
                return {
                    'ok': False,
                    'status': 'conflict',
                    'error_code': 'CONCURRENT_JOB_ACTIVE',
                }

            requested_by = str(job_row['requested_by'])
            conn.execute(
                """
                UPDATE crawl_jobs SET
                  status = 'running',
                  worker_pid = ?,
                  started_at = COALESCE(started_at, datetime('now')),
                  updated_at = datetime('now')
                WHERE id = ? AND status = 'queued';
                """,
                (os.getpid(), job_id),
            )
            _append_audit_log(
                conn,
                event_type='job_started',
                actor=requested_by,
                role='crawler_admin',
                target_type='crawl_job',
                target_id=job_id,
                status='success',
                detail=f'worker_pid={os.getpid()}',
            )
            conn.commit()

        if Path(seed_domains_path).exists():
            for domain in load_seed_domains(seed_domains_path):
                host = normalize_domain_host(domain.domain)
                if storage.get_domain_by_host(host) is None:
                    storage.upsert_domain(domain)

        seed_urls = json.loads(str(job_row['seed_urls_json']))
        timeout_sec = (
            max_runtime_override
            if max_runtime_override is not None
            else int(job_row['timeout_sec'])
        )
        bounded_workers = _resolve_bounded_concurrency(max_workers)
        crawler = VeriqBasicCrawler(
            storage=storage,
            fetcher=fetcher,
            enforce_rate_limit=enforce_rate_limit,
            max_workers=bounded_workers,
            lease_duration_sec=lease_duration_sec,
            worker_id=worker_id,
            stop_event=stop_event,
        )

        def _should_cancel() -> bool:
            if stop_event is not None and stop_event.is_set():
                return True
            return _is_cancel_requested(storage, job_id)

        try:
            stats = crawler.crawl_urls(
                seed_urls,
                run_label=str(job_row['run_label']),
                max_documents=int(job_row['max_documents']),
                max_depth=int(job_row['max_depth']),
                follow_same_domain_links=bool(job_row['follow_links']),
                should_cancel=_should_cancel,
                max_runtime_sec=timeout_sec,
                max_workers=bounded_workers,
                job_id=job_id,
            )
            cancel_flag = stats.cancelled or _should_cancel()
            if cancel_flag:
                final_status = 'cancelled'
                error_code: Optional[str] = 'CANCELLED_BY_REQUEST'
                audit_event = 'job_cancelled'
                audit_status = 'success'
            elif stats.timed_out:
                final_status = 'failed'
                error_code = 'JOB_TIMEOUT'
                audit_event = 'job_failed'
                audit_status = 'failure'
            else:
                final_status = 'completed'
                error_code = None
                audit_event = 'job_completed'
                audit_status = 'success'

            stats_json = _serialize_stats(stats)
            with storage._lock:
                storage._begin_immediate()
                conn.execute(
                    """
                    UPDATE crawl_jobs SET
                      status = ?,
                      crawl_run_id = COALESCE(?, crawl_run_id),
                      stats_json = ?,
                      error_code = ?,
                      finished_at = datetime('now'),
                      updated_at = datetime('now')
                    WHERE id = ?;
                    """,
                    (final_status, stats.run_id, stats_json, error_code, job_id),
                )
                _append_audit_log(
                    conn,
                    event_type=audit_event,
                    actor=requested_by,
                    role='crawler_admin',
                    target_type='crawl_job',
                    target_id=job_id,
                    status=audit_status,
                    detail=f'inserted={stats.documents_inserted},fetched={stats.pages_fetched},error={error_code or "none"}',
                )
                conn.commit()
            return {
                'ok': final_status != 'failed',
                'job_id': job_id,
                'status': final_status,
                'error_code': error_code,
                'crawl_run_id': stats.run_id,
                'stats': json.loads(stats_json),
            }
        except Exception as exc:
            err_code = f'WORKER_EXCEPTION:{type(exc).__name__}'
            with storage._lock:
                storage._begin_immediate()
                conn.execute(
                    """
                    UPDATE crawl_jobs SET
                      status = 'failed',
                      error_code = ?,
                      finished_at = datetime('now'),
                      updated_at = datetime('now')
                    WHERE id = ?;
                    """,
                    (err_code, job_id),
                )
                _append_audit_log(
                    conn,
                    event_type='job_failed',
                    actor=requested_by,
                    role='crawler_admin',
                    target_type='crawl_job',
                    target_id=job_id,
                    status='failure',
                    detail=err_code,
                )
                conn.commit()
            return {
                'ok': False,
                'job_id': job_id,
                'status': 'failed',
                'error_code': err_code,
            }
    finally:
        storage.close()


def verify_worker_hmac(secret: str, timestamp: str, raw_body: bytes, signature: str) -> bool:
    if len(secret) < 32:
        return False
    try:
        ts_val = int(timestamp)
    except ValueError:
        return False
    now_sec = int(time.time())
    if abs(now_sec - ts_val) > 120:
        return False
    signed_payload = f'{ts_val}.'.encode('utf-8') + raw_body
    expected = hmac.new(secret.encode('utf-8'), signed_payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.strip().lower())


class CrawlerWorkerService:
    """
    Bounded-concurrency HTTP worker service with startup lease recovery,
    periodic heartbeats, duplicate job submission protection, and graceful shutdown.
    """

    def __init__(
        self,
        *,
        host: str = '127.0.0.1',
        port: int = 8787,
        hmac_secret: Optional[str] = None,
        sqlite_path: Optional[str] = None,
        max_workers: Optional[int] = None,
        max_queued: Optional[int] = None,
        heartbeat_interval_sec: float = 10.0,
        job_runner: Optional[Callable[..., dict[str, Any]]] = None,
    ) -> None:
        resolved_secret = (
            hmac_secret
            if hmac_secret is not None
            else os.environ.get('CRAWLER_WORKER_HMAC_SECRET', '').strip()
        )
        if len(resolved_secret) < 32:
            raise RuntimeError(
                'CRAWLER_WORKER_HMAC_SECRET (>= 32 characters) is required to run serve-worker.'
            )

        self.host = host
        self.port = port
        self._hmac_secret = resolved_secret
        cfg = load_crawler_config()
        self.sqlite_path = sqlite_path or cfg.sqlite_path or DEFAULT_SQLITE_PATH
        self.max_workers = _resolve_bounded_concurrency(max_workers)
        self.max_queued = max(self.max_workers, max_queued or (self.max_workers * 4))
        self.heartbeat_interval_sec = max(0.05, float(heartbeat_interval_sec))
        self.worker_id = f'worker-svc-{os.getpid()}-{uuid.uuid4().hex[:8]}'
        self._job_runner = job_runner or run_crawl_job

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._shutting_down = False
        self._stopped = False
        self._inflight_jobs: dict[str, Future[dict[str, Any]]] = {}
        self._executor = ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix='veriq-worker-svc',
        )

        self._httpd = self._build_server()
        self.bound_port = int(self._httpd.server_address[1])
        self._maintenance_thread: Optional[threading.Thread] = None

    def _build_server(self) -> ThreadingHTTPServer:
        service = self

        class WorkerHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return  # Never log raw headers/secrets to stdout

            def _send_json(
                self,
                code: int,
                payload: dict[str, Any],
                extra_headers: Optional[dict[str, str]] = None,
            ) -> None:
                raw = json.dumps(payload).encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                if extra_headers:
                    for hdr_k, hdr_v in extra_headers.items():
                        self.send_header(hdr_k, hdr_v)
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                if self.path != '/worker/jobs/start':
                    self._send_json(404, {'ok': False, 'code': 'NOT_FOUND'})
                    return

                length_hdr = self.headers.get('Content-Length', '0')
                try:
                    content_len = int(length_hdr)
                except ValueError:
                    self._send_json(400, {'ok': False, 'code': 'INVALID_LENGTH'})
                    return
                if content_len <= 0 or content_len > 16_384:
                    self._send_json(400, {'ok': False, 'code': 'INVALID_BODY_SIZE'})
                    return

                raw_body = self.rfile.read(content_len)
                ts = self.headers.get('X-VERIQ-Timestamp', '')
                sig = self.headers.get('X-VERIQ-Signature', '')
                if not verify_worker_hmac(service._hmac_secret, ts, raw_body, sig):
                    self._send_json(401, {'ok': False, 'code': 'INVALID_WORKER_SIGNATURE'})
                    return

                try:
                    body = json.loads(raw_body.decode('utf-8'))
                    job_id = str(body.get('jobId') or '').strip()
                    uuid.UUID(job_id)
                except Exception:
                    self._send_json(400, {'ok': False, 'code': 'INVALID_JOB_ID'})
                    return

                status_code, response_payload = service.submit_job(job_id)
                extra = {'Retry-After': '5'} if status_code == 503 else None
                self._send_json(status_code, response_payload, extra_headers=extra)

        return ThreadingHTTPServer((self.host, self.port), WorkerHandler)

    def _run_startup_and_maintenance_tick(self, status: Optional[str] = None) -> None:
        storage = SqliteTemporaryStorageAdapter(db_path=self.sqlite_path)
        try:
            storage.initialize()
            storage.reclaim_expired_leases()
            with self._lock:
                active_count = len(self._inflight_jobs)
                shutting_down = self._shutting_down
            effective_status = status or (
                'stopping' if shutting_down else ('running' if active_count > 0 else 'idle')
            )
            storage.upsert_worker_heartbeat(
                self.worker_id,
                pid=os.getpid(),
                status=effective_status,
                active_tasks=active_count,
                max_concurrency=self.max_workers,
            )
        except Exception:
            # Maintenance ticks must never kill the HTTP listener loop
            pass
        finally:
            storage.close()

    def _maintenance_loop(self) -> None:
        self._run_startup_and_maintenance_tick()
        while not self._stop_event.wait(timeout=self.heartbeat_interval_sec):
            self._run_startup_and_maintenance_tick()

    def submit_job(self, job_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock:
            if self._shutting_down:
                return 503, {'ok': False, 'code': 'WORKER_SHUTTING_DOWN'}
            existing = self._inflight_jobs.get(job_id)
            if existing is not None and not existing.done():
                return 202, {
                    'ok': True,
                    'accepted': True,
                    'deduplicated': True,
                    'jobId': job_id,
                }
            if len(self._inflight_jobs) >= self.max_queued:
                return 503, {
                    'ok': False,
                    'code': 'WORKER_BUSY',
                    'message': 'Worker concurrency queue is full; retry shortly.',
                }

            fut = self._executor.submit(self._execute_job, job_id)
            self._inflight_jobs[job_id] = fut

            def _cleanup(_done: Future[dict[str, Any]]) -> None:
                with self._lock:
                    if self._inflight_jobs.get(job_id) is _done:
                        self._inflight_jobs.pop(job_id, None)

            fut.add_done_callback(_cleanup)
            return 202, {'ok': True, 'accepted': True, 'jobId': job_id}

    def _execute_job(self, job_id: str) -> dict[str, Any]:
        return self._job_runner(
            job_id,
            sqlite_path=self.sqlite_path,
            max_workers=self.max_workers,
            worker_id=f'{self.worker_id}:{job_id[:8]}',
            stop_event=self._stop_event,
        )

    def start_background_maintenance(self) -> None:
        if self._maintenance_thread is None:
            self._run_startup_and_maintenance_tick(status='starting')
            self._maintenance_thread = threading.Thread(
                target=self._maintenance_loop,
                name='veriq-worker-heartbeat',
                daemon=True,
            )
            self._maintenance_thread.start()

    def serve_forever(self) -> None:
        self.start_background_maintenance()
        try:
            self._httpd.serve_forever()
        finally:
            self.stop()

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._shutting_down = True
            self._stop_event.set()
            self._stopped = True

        self._run_startup_and_maintenance_tick(status='stopping')
        try:
            self._httpd.shutdown()
        except Exception:
            pass
        try:
            self._httpd.server_close()
        except Exception:
            pass
        self._executor.shutdown(wait=True, cancel_futures=False)
        if self._maintenance_thread is not None and self._maintenance_thread.is_alive():
            self._maintenance_thread.join(timeout=2.0)
        self._run_startup_and_maintenance_tick(status='stopped')


def serve_worker(
    host: str = '127.0.0.1',
    port: int = 8787,
    *,
    sqlite_path: Optional[str] = None,
    max_workers: Optional[int] = None,
    max_queued: Optional[int] = None,
    heartbeat_interval_sec: float = 10.0,
) -> None:
    """
    Optional HMAC-authenticated HTTP endpoint for separated worker hosting.
    Requires CRAWLER_WORKER_HMAC_SECRET (>= 32 chars) in environment.
    """
    service = CrawlerWorkerService(
        host=host,
        port=port,
        sqlite_path=sqlite_path,
        max_workers=max_workers,
        max_queued=max_queued,
        heartbeat_interval_sec=heartbeat_interval_sec,
    )

    prev_sigint = None
    prev_sigterm = None
    install_signals = threading.current_thread() is threading.main_thread()
    if install_signals:
        def _handle_shutdown(_signum: int, _frame: Any) -> None:
            threading.Thread(target=service.stop, daemon=True).start()

        prev_sigint = signal.getsignal(signal.SIGINT)
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGINT, _handle_shutdown)
        signal.signal(signal.SIGTERM, _handle_shutdown)

    try:
        service.serve_forever()
    finally:
        service.stop()
        if install_signals:
            if prev_sigint is not None:
                signal.signal(signal.SIGINT, prev_sigint)
            if prev_sigterm is not None:
                signal.signal(signal.SIGTERM, prev_sigterm)
