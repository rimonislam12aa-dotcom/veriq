# VERIQ Hybrid Database Backup & Recovery Strategy

This document outlines the operational backup, integrity verification, and recovery procedures for VERIQ's hybrid database architecture (PostgreSQL 16 for production/scale and SQLite for local development/preview).

---

## 1. PostgreSQL 16 Backup & Recovery Strategy (Production / Scale)

### A. Backup Approach
- **Logical Backups (`pg_dump`)**:
  - Perform daily compressed logical backups using `pg_dump` with custom format (`-Fc`) to preserve metadata, table schemas, indexes, and full-text search vectors (`search_vector_en`, `search_vector_simple`).
  - Command template (run via secure automated backup cron with least-privilege role `veriq_api_ro` or backup user):
    ```bash
    pg_dump --format=custom --compress=9 --file="/backups/veriq_pg_$(date +%Y%m%d_%H%M%S).dump" "$DATABASE_URL"
    ```
- **Point-In-Time Recovery (PITR)**:
  - Enabled via PostgreSQL Write-Ahead Logging (WAL) archiving to durable cloud object storage (e.g., Google Cloud Storage or S3) with a continuous archiving interval.

### B. Backup Integrity Verification
- Automated weekly test restorations into an isolated staging database container:
  ```bash
  pg_restore --clean --if-exists --dbname="$STAGING_DATABASE_URL" "/backups/veriq_pg_latest.dump"
  ```
- Automated row-count integrity checks across critical tables (`crawl_domains`, `crawl_urls`, `documents`, `crawl_runs`, `crawl_jobs`, `audit_logs`).

### C. Disaster Recovery Procedure
1. Provision a clean PostgreSQL 16 database instance with least-privilege role scripts (`db/roles/002_provision_roles.sql`, `003_phase2_admin_roles.sql`).
2. Restore schema and data from the latest verified backup:
   ```bash
   pg_restore --dbname="$PRODUCTION_DATABASE_URL" "/backups/veriq_pg_latest.dump"
   ```
3. Run verification health check queries (`SELECT 1 AS health;`) and verify application health endpoint (`/api/health`).

---

## 2. SQLite Backup & Recovery Strategy (Local Development / Preview)

### A. Backup Approach
- **Online Backup API**:
  - Use SQLite's safe online backup API or copy WAL-enabled database files (`data/veriq_crawler_temp.sqlite3`, `-wal`, `-shm`) during quiet periods or transaction boundaries to avoid partial reads.
  - Snapshot command:
    ```bash
    sqlite3 data/veriq_crawler_temp.sqlite3 ".backup 'data/backups/veriq_sqlite_backup_$(date +%Y%m%d_%H%M%S).db'"
    ```

### B. Recovery Procedure
1. Stop the application server or crawler workers.
2. Replace the active database file with the verified backup snapshot:
   ```bash
   cp data/backups/veriq_sqlite_backup_latest.db data/veriq_crawler_temp.sqlite3
   ```
3. Restart application services and verify SQLite integrity (`PRAGMA integrity_check;`).

---

## 3. Security & Compliance
- **Credential Protection**: Backup scripts must ingest `DATABASE_URL` via environment variables; never hardcode connection credentials in backup scripts or version control.
- **Encryption at Rest**: All backup dumps stored in cloud storage or disk must be encrypted at rest (AES-256).
- **Access Control**: Backup files restricted to authorized DevOps personnel only.
