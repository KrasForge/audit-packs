# Specialist Brief — `pack-multitenant-rls-authz-v1` (Multi-Tenant RLS, SQL/ORM & IDOR)

**Pack ID:** `pack-multitenant-rls-authz-v1`  
**Bridge Contract:** `pack_bridge_api = "v1"` (static hits route strictly as candidates to `p4` + `p6`; never bypass `p6` execution receipts)  
**Declarative Rules:** `rules.dl` (`logos.datalog-check-v1`)

## 1. Threat Surface & High-Signal Failure Modes

Multi-tenant services sharing a relational database or ORM repository layer suffer cross-tenant data leaks and unauthorized writes whenever even one query or endpoint omits tenant/owner scoping:

1. **Missing Tenant / Owner Filters (`rls-missing-tenant-filter`)**
   - SQL statements (`SELECT`, `UPDATE`, `DELETE`), Spring `@Query` / JPQL methods, SQLAlchemy / FastAPI repositories, or TypeScript/Rust ORM queries operating on multi-tenant tables or records without filtering on `tenant_id`, `org_id`, `organization_id`, `workspace_id`, `account_id`, or `owner_id` (and without setting session RLS context `SET LOCAL app.tenant_id`).
   - **Python precision:** a Python query is reported only if its entity has an owner column or an owner relationship, the query itself has no owner predicate (`filter_by(user=user)` and `filter(Book.user_id == user.id)` are owner predicates), and at least one path from an entrypoint has no administrator check. If the schema of the entity is not in the program, the entity counts as owned when any other entity is. `INSERT` is out of scope.
   - **Invariant:** Every read/write query against a multi-tenant entity must bind an authenticated tenant or owner predicate—or rely on enforced PostgreSQL RLS with session tenant context.

2. **Insecure Direct Object Reference (`rls-idor-unchecked-object-access`)**
   - FastAPI (`@app.get`, `@router.delete`), Spring (`@GetMapping`, `@PutMapping`, `@DeleteMapping`), or Express/Node endpoints taking a path object ID (`/{id}`, `/{doc_id}`, `@PathVariable`) and fetching/mutating by primary key (`findById`, `get_by_id`, `session.get`, `filter_by(id=...)`) without checking `owner_id`/`tenant_id` against the authenticated principal (`current_user`, `@PreAuthorize`, `check_owner`).

3. **Row-Level Security (RLS) Bypass & Policy Gaps (`rls-bypass-policy-or-role`)**
   - Multi-tenant `CREATE TABLE` schemas declaring `tenant_id` / `org_id` / `owner_id` without `ENABLE ROW LEVEL SECURITY` / `FORCE ROW LEVEL SECURITY`.
   - `ALTER ROLE` / `CREATE ROLE` with `BYPASSRLS`, `DISABLE ROW LEVEL SECURITY`, `SET row_security = off`, permissive `CREATE POLICY ... USING (true)`, `SECURITY DEFINER` SQL functions without tenant checks/search_path pinning, or ORM escape hatches (`unscoped()`, `bypass_rls`, `ignore_tenant`).

## 2. Verification & Proof Requirements (`p6`)

- Static hits from `multitenant-rls-authz-detect` and derived tuples from `multitenant-rls-authz-datalog` enter `p4_manual_review/findings.json` and `p6_exploit_development/exploit-candidates.json`.
- Validate cross-tenant read/write PoCs with two distinct principals (Tenant A vs. Tenant B) via `pytest` or `mvn test` using `audit-core pack-verify multitenant_rls_authz`.
