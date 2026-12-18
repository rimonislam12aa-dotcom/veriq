# VERIQ — Phase 2.3C Recovery Manifest (`recovery/phase23c/`)

**Archive Anchor**: `veriq-release-5b21a4b.zip` (commit `5b21a4bc998c41356fbdf2d36f35c93ec099a475`, timestamp `2026-12-16 12:11`, `112` entries, `1,318,550` uncompressed bytes; verified via `manifest.txt`).  
**Workspace Constraints**: No existing project files were modified or overwritten. No Migration `006` SQL was generated or invented.

---

## 1. Directory Structure

- `recovery/phase23c/archive_5b21a4b/` — Bit-for-bit extracts recovered from `veriq-release-5b21a4b.zip` (commit `5b21a4bc`), preserving original repository relative paths (`23` files). Includes both untouched baseline copies (`RECOVERED_COPY`) and historical archive versions of files whose current disk versions differ (`CONFLICT`), plus `requirements.txt` (absent on current disk).
- `recovery/phase23c/reconstructed_session_docs/` — Exact snapshots of the `19` `docs/PHASE23C_*.md` files authored during earlier turns of this AI Studio session (`PARTIALLY_RECOVERED` / `RECONSTRUCTED`), explicitly segregated from `archive_5b21a4b/` and accompanied by `RECONSTRUCTED_NOTICE.md`.

---

## 2. Recovered Release Archive Files (`recovery/phase23c/archive_5b21a4b/`)

| # | Relative Path (`archive_5b21a4b/...`) | Status | Source | Disk Match | Bytes | SHA-256 |
|---|---|---|---|---|---:|---|
| 1 | `db/migrations/001_init_hybrid_schema.sql` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 10188 | `ab029aec6eebd2c9ce4ef5a6fb20a3da5b5873c498a6951bec1bb6ef7d6b2758` |
| 2 | `db/migrations/002_phase2_jobs_audit.sql` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 3607 | `bb03b4e0eb020de33cf9ea992d79af32cf42703f6b46c3b5c2aa1784a3e29728` |
| 3 | `db/migrations/003_phase1b_hardening_and_fts.sql` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 6335 | `9f5a0e750bd67e34abe61b21d503e2d19cac844ca07f765f3a941b3747dbb49e` |
| 4 | `db/migrations/004_phase23a_persistent_frontier.sql` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 6000 | `f02b5f3fd3da6f7c74efed5431f3976d266876c8247fc53ae8c6d708a0ca65c6` |
| 5 | `db/migrations/005_phase23b_metadata_enrichment.sql` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 3277 | `320bb19c5dd95c68ccc2b49beb27c0c4600f8caa334f120c6ef836ef16158f1d` |
| 6 | `db/roles/002_provision_roles.sql` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 5830 | `c26587c8766fdb79a48b980ef520d37d0120c0a5bbf071898af8cfa276c353e9` |
| 7 | `db/roles/003_phase2_admin_roles.sql` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 5068 | `c68bc6170e9917b41256e05018c13b6b85990057bb87f95cf91a2df531778672` |
| 8 | `db/roles/provision_all_roles.sql` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 565 | `7712eb97610aebdd49448b23d16a78282192c7a5089789b0f84e6e6567d91297` |
| 9 | `docs/DATABASE_BACKUP_AND_RECOVERY.md` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 3139 | `02ae344fb70f804b0077fbe3b59fbef87a0799a6288625965a8d504bdc2e30f2` |
| 10 | `docs/HYBRID_DATABASE_SETUP_BN.md` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 16372 | `297ec4e4969ed56a3cf45c0b36e1a09a171daa13a1456b5caad7141aed6f98ee` |
| 11 | `.github/workflows/pg16-verify.yml` | `CONFLICT` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Differs from disk | 7641 | `8516324a71367e0bb9772eaab30d2e42cb8bb77d2934d28b9392df5d9b6b628e` |
| 12 | `scripts/verify-pg16.sh` | `CONFLICT` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Differs from disk | 43708 | `f4282749d72a6e7bd352a3c3fdcde3e681f9d445bca35571d3efad8c302712be` |
| 13 | `scripts/check-release-readiness.ts` | `CONFLICT` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Differs from disk | 12232 | `703da441df02198b74b34f94ed8caca3c96894a312eb88597197ad2c51c602fe` |
| 14 | `tests/dbSchemaStatic.test.ts` | `CONFLICT` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Differs from disk | 22339 | `2e99898489390fd99e197694f05d73d8a95061001ad69a787f7103a3af4d0540` |
| 15 | `tests/postgresLiveIntegration.test.ts` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 15773 | `04c38ede2ff5e84a8de4548fee7e2fef5229791e1899f772e27f30ea62a800ea` |
| 16 | `server/postgresAdapter.ts` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 9016 | `1a826ccd6e91e7fa6f7a9723a2331f11b53fc0103af26f6da9e49f493d41c614` |
| 17 | `server/phase2Db.ts` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 23257 | `0bbaf3c7eb85a15f2122739d71fd2681606aeb8b60d3933ecb5fc98e1c96d807` |
| 18 | `scripts/hash-pg-scram.ts` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical | 2326 | `4acebe71c52f5a9ad2f53b6c67952dc02670a25a998cd9f9b739a23e39c639db` |
| 19 | `requirements.txt` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Missing on disk | 177 | `c028fb7677047d05148c9dbf16d0d861340e61b338e88ae7825995dd6f178fd8` |
| 20 | `server/corpusRetrieval.ts` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Identical *(TS dep for #15)* | 22869 | `24241dc5a3a1267e5f07377eb9364c17c9fc8db3652c66138c8b8ac1a9ae6d09` |
| 21 | `server/security.ts` | `CONFLICT` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Differs from disk *(TS dep for #17)* | 10889 | `aa81c5990cbcfa7e8edc40384667ecf06d7c1d203d631823a818fb2c62d06d13` |
| 22 | `server/searchQuality.ts` | `CONFLICT` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Differs from disk *(TS dep for #20)* | 45579 | `e688ed95910334de15cab5cacbfe93a70463d754d3f284fde6d954733d4301de` |
| 23 | `src/types/veriq.ts` | `CONFLICT` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | Differs from disk *(TS dep for #20/#22)* | 3261 | `e0151e12f718047efec48555025ca28b8a7328e376ba779d61545fe5b83a9723` |

### Conflict Diff Summary (`veriq-release-5b21a4b.zip` vs Current Disk)
- **`.github/workflows/pg16-verify.yml`** (disk SHA-256 `676c318a162397caa8b72aa558f3b231c9b1fcd41dfbf6e62c16935338f99f4a`, 7650 B): line 45 changed from `pip install -r requirements.txt` (zip) to `pip install psycopg[binary] psycopg-pool` (disk).
- **`scripts/verify-pg16.sh`** (disk SHA-256 `36e7601fc2b22dddab25934ab832db49b3a534459cbfaaf82564741ca10730cd`, 43717 B): line 155 help text changed from `pip install -r requirements.txt` (zip) to `pip install psycopg[binary] psycopg-pool` (disk).
- **`tests/dbSchemaStatic.test.ts`** (disk SHA-256 `29975e49e16ba238740065485cd6402ff0bafbae06752acbc63802a571264238`, 22349 B): line 255 assertion updated from `pip install -r requirements\.txt` (zip) to `pip install psycopg\[binary\] psycopg-pool` (disk).
- **`scripts/check-release-readiness.ts`** (disk SHA-256 `638e95c60d9835401b379413c249130be6b906dfcac382474247d002823c2013`, 12208 B): removed `'requirements.txt'` from `requiredFiles` (zip line 87) to match removal of `requirements.txt` from disk.

---

## 3. Session-Reconstructed Phase 2.3C Documents (`recovery/phase23c/reconstructed_session_docs/`)

All `19` files below are snapshots of session-authored documents created in `docs/` during this recovery session (`in_zip = False`). None are pre-compaction original artifacts.

| # | Relative Path (`reconstructed_session_docs/...`) | Status | Source | Bytes | SHA-256 |
|---|---|---|---|---:|---|
| 1 | `RECONSTRUCTED_NOTICE.md` | `RECONSTRUCTED` | Recovery provenance notice | 1091 | *(generated in recovery pass)* |
| 2 | `docs/PHASE23C_APPROVED_DESIGN_SPECIFICATION.md` | `RECONSTRUCTED` | Session reconstruction from fragments + `001`–`005` baseline | 22500 | `cd5e7a2d39805b76da79a7c395f6bf3dae0f2dcbae359eee9bc04518c24c86e2` |
| 3 | `docs/PHASE23C_EVIDENCE_AND_GAP_REGISTER.md` | `PARTIALLY_RECOVERED` | Session evidence register (verified/recovered vs `MISSING`) | 6471 | `93b62473136f626977e6e5f1d4db9fe22458c98f15c22843ee1e8b32c36133bb` |
| 4 | `docs/PHASE23C_HISTORICAL_RECOVERY_REPORT.md` | `PARTIALLY_RECOVERED` | Session historical recovery synthesis | 9424 | `68875bb9a8befb14d07eba97d0facde4ccde2ee0cfa9be80e55600a7001bbb69` |
| 5 | `docs/PHASE23C_HISTORICAL_VERSION_COMPARISON.md` | `PARTIALLY_RECOVERED` | Session comparison of recovered fragments vs repo baseline | 5676 | `6c4fe83990109b16bedb191a30271e52bde54dc935ca8e43ac6c481fe090f66b` |
| 6 | `docs/PHASE23C_INDEX_REFERENCE.md` | `RECONSTRUCTED` | Session index reference (`0/14` original SQL recovered) | 4843 | `18d65dbd6b01ea3a2b3265765df277546d37a4e52a531ebb01da5b2e50151251` |
| 7 | `docs/PHASE23C_NEON_CONNECTION_AND_TARGET_REPORT.md` | `RECONSTRUCTED` | Session Neon audit template (`BLOCKED` live target) | 3499 | `47dc1370c148557c9cf446d001411876f46d53baee03b94b9efaae0b3173e696` |
| 8 | `docs/PHASE23C_NEON_FUNCTION_AND_RPC_CATALOG.md` | `RECONSTRUCTED` | Session Neon function/RPC audit template (`BLOCKED` live target) | 4051 | `83cc8df18b58e128fbfeaf43afa7884069b26f2ad2aa66ea03a1003ab3242caa` |
| 9 | `docs/PHASE23C_NEON_INDEX_CATALOG.md` | `RECONSTRUCTED` | Session Neon index audit template (`BLOCKED` live target) | 4047 | `2b301fdab2a5ee4d62be89e367ce2f7ded80ce17120dc87a51d6f615ac7dfbeb` |
| 10 | `docs/PHASE23C_NEON_MIGRATION_HISTORY_AUDIT.md` | `RECONSTRUCTED` | Session Neon `schema_migrations` audit template (`BLOCKED`) | 2882 | `e8be36a66f648d754812c227eda35c7b1af13a9cf6778c79e6086ecc02d5c88f` |
| 11 | `docs/PHASE23C_NEON_PERMISSION_AND_TRIGGER_AUDIT.md` | `RECONSTRUCTED` | Session Neon grants/triggers audit template (`BLOCKED`) | 5421 | `c4bbb853dde9116d5528f01aef84bd4b0ab5679c282b582a80c4f1bd45523131` |
| 12 | `docs/PHASE23C_NEON_RECONCILIATION_FINAL.md` | `RECONSTRUCTED` | Session Neon reconciliation summary (`BLOCKED` live target) | 6765 | `1ff317ab109d92383dd77edd4687aec5999d801c763cede6b95bd42f73cbdd5f` |
| 13 | `docs/PHASE23C_NEON_RECONCILIATION_REPORT.md` | `RECONSTRUCTED` | Session Neon reconciliation plan & Queries A–G (`BLOCKED`) | 7635 | `ba13f43f2daf1445aa2d57c9f3d472977c7eef92d4a54d6a6a73840629284d15` |
| 14 | `docs/PHASE23C_NEON_TABLE_AND_COLUMN_CATALOG.md` | `RECONSTRUCTED` | Session Neon table/column audit template (`BLOCKED` live target) | 9084 | `919fa4fa563f85558ac6b1ff13f97030782f7a7f975799ab3bcd1916fe85ad18` |
| 15 | `docs/PHASE23C_ORIGINAL_APPROVED_INDEX_SQL.md` | `RECONSTRUCTED` | Session index SQL placeholder (`0/14` SQL recovered) | 3845 | `9b28fcb976ccb8ef5d911d811e3697473bdedeb16b90a5c05ae8ca141b85e6a9` |
| 16 | `docs/PHASE23C_ORIGINAL_APPROVED_RPC_SQL.md` | `PARTIALLY_RECOVERED` | Session RPC SQL reference (9 signatures/grants; `0/9` bodies) | 9542 | `dfb31f5329e7533ea9e77ae3aa13ff02f49b3a4c9b37722d61ec4e70d2d493d7` |
| 17 | `docs/PHASE23C_REMAINING_SPECIFICATION_GAPS.md` | `PARTIALLY_RECOVERED` | Session gap specification & missing artifacts register | 6128 | `40e6602144d5109990af7cc88bdaae875617153d3656f3098a98fabe9a8b0955` |
| 18 | `docs/PHASE23C_ROLLBACK_AND_FAILSAFE_PLAN.md` | `RECONSTRUCTED` | Session-authored `PROPOSED` rollback & fail-safe framework | 13575 | `7b835c21a14d5d888575cda0052b71a7e76dcfe6262f235a17407573beeaba97` |
| 19 | `docs/PHASE23C_RPC_REFERENCE.md` | `PARTIALLY_RECOVERED` | Session RPC inventory (9 signatures/grants; contracts/bodies `MISSING`) | 12864 | `3472b40e26ea78795843cf522ec6556607344bd0d892fb4608ca0638952731bc` |
| 20 | `docs/PHASE23C_SPECIFICATION_RECOVERY_REPORT.md` | `PARTIALLY_RECOVERED` | Session specification recovery report (Phase 1 baseline + gaps) | 11839 | `a6f615a53e258ad4a87fa851be518e4ee89012f68bbea749daa1f91eb5b3b163` |
