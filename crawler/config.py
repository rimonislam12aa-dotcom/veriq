from __future__ import annotations

import os
from dataclasses import dataclass

DEFAULT_STORAGE_BACKEND = 'sqlite'
DEFAULT_CRAWLER_DATA_DIR = 'data'
DEFAULT_SQLITE_FILENAME = 'veriq_crawler_temp.sqlite3'
DEFAULT_SQLITE_PATH = f'{DEFAULT_CRAWLER_DATA_DIR}/{DEFAULT_SQLITE_FILENAME}'


@dataclass(frozen=True, slots=True)
class CrawlerConfig:
    """Safe, zero-configuration defaults without required environment variables."""

    storage_backend: str = DEFAULT_STORAGE_BACKEND
    sqlite_path: str = DEFAULT_SQLITE_PATH
    data_dir: str = DEFAULT_CRAWLER_DATA_DIR
    postgres_dsn: str = ''


def load_crawler_config() -> CrawlerConfig:
    """
    Resolve crawler settings with safe defaults so preview and local runs need zero env vars.
    Canonical normal variables:
      - VERIQ_STORAGE_BACKEND (legacy alias: VERIQ_STORAGE)
      - CRAWLER_DATA_DIR      (legacy alias: CRAWLER_DATA)
      - VERIQ_SQLITE_PATH
    Canonical PostgreSQL secret (required ONLY when VERIQ_STORAGE_BACKEND=postgres):
      - DATABASE_URL          (legacy alias: CRAWLER_DATABASE_URL)
    """
    backend = (
        os.environ.get('VERIQ_STORAGE_BACKEND')
        or os.environ.get('VERIQ_STORAGE')
        or DEFAULT_STORAGE_BACKEND
    ).strip().lower()

    data_dir = (
        os.environ.get('CRAWLER_DATA_DIR')
        or os.environ.get('CRAWLER_DATA')
        or DEFAULT_CRAWLER_DATA_DIR
    ).strip() or DEFAULT_CRAWLER_DATA_DIR
    default_db_file = f'{data_dir.rstrip("/")}/{DEFAULT_SQLITE_FILENAME}'

    sqlite_path = (
        os.environ.get('VERIQ_SQLITE_PATH') or default_db_file
    ).strip() or default_db_file

    postgres_dsn = (
        os.environ.get('DATABASE_URL')
        or os.environ.get('CRAWLER_DATABASE_URL')
        or ''
    ).strip()

    return CrawlerConfig(
        storage_backend=backend,
        sqlite_path=sqlite_path,
        data_dir=data_dir,
        postgres_dsn=postgres_dsn,
    )
