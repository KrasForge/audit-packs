"""Shared parsers and Datalog fact extraction for ``pack-multitenant-rls-authz-v1``."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, replace

from audit_packs.multitenant_rls_authz.checks._python_scope import (
    UNRESOLVED,
    PythonProject,
    index_project,
    queries_in,
    runs_unread_query,
)
from audit_packs.multitenant_rls_authz.detectors import DetectorContext

from audit_packs.sol_scan import (
    blank_c_like,
    blank_python_comments,
    line_of,
    match_brace,
)

# ── Multi-tenant scope predicates ────────────────────────────────────────────

_TENANT_PRED_RE = re.compile(
    r"\b(?:tenant_id|tenantId|org_id|orgId|organization_id|organizationId|"
    r"workspace_id|workspaceId|account_id|accountId|owner_id|ownerId|"
    r"user_id|userId|principal_id|principalId)\b"
    r"|\bSET\s+LOCAL\s+app\.(?:tenant_id|org_id|owner_id)\b"
    r"|\bcurrent_setting\s*\(\s*['\"]app\.(?:tenant_id|org_id|owner_id)['\"]",
    re.IGNORECASE,
)

_TENANT_AUTHZ_CHECK_RE = re.compile(
    r"\b(?:tenant_id|tenantId|org_id|orgId|organization_id|workspace_id|"
    r"owner_id|ownerId|user_id|userId)\b[\s\S]{0,60}(?:==|!=|\.equals\s*\(|===|!==)"
    r"|@\s*PreAuthorize\b"
    r"|\b(?:check_owner|check_tenant|verify_owner|verify_tenant|assert_owner|"
    r"assert_tenant|require_owner|require_tenant|authorize_resource|"
    r"is_owner|ensure_tenant_access|enforce_tenant)\s*\(",
    re.IGNORECASE,
)

# ── 1. SQL / JPQL / ORM queries ──────────────────────────────────────────────

_SQL_STMT_RE = re.compile(
    r"\b(?P<op>SELECT|UPDATE|DELETE)\b(?P<body>[^;]*?)(?:;|$)",
    re.IGNORECASE | re.DOTALL,
)

_SPRING_QUERY_RE = re.compile(
    r"@\s*Query\s*\((?P<args>[\s\S]*?)\)\s*(?:[\w<>,?\[\]\s]+?)\b(?P<method>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)",
    re.DOTALL,
)

_ORM_QUERY_CALL_RE = re.compile(
    r"(?:\.(?:query|execute|scalars|scalar|findById|findAll|findUnique|findFirst|findMany|"
    r"deleteById|updateOne|deleteOne|filter_by|filter|where)\s*\()"
    r"|\bselect\s*\(\s*[A-Z]\w*"
    r"|\bsession\.get\s*\("
    r"|\bsqlx::query(?:_as)?!?\s*\(",
)

_MULTITENANT_FILE_HINT_RE = re.compile(
    r"\b(?:tenant|organization|workspace|owner_id|ownerId|org_id|orgId|"
    r"document|invoice|order|project|secret|report|record|case|finding|capsule)\b",
    re.IGNORECASE,
)

# ── 2. Object-ID HTTP / API endpoints (IDOR) ─────────────────────────────────

_PY_ROUTE_RE = re.compile(
    r"^(?P<indent>[ \t]*)@\s*(?:app|router)\.(?P<verb>get|post|put|patch|delete)\s*\(\s*['\"](?P<path>[^'\"]*\{[^}]+\}[^'\"]*)['\"][^\n]*\)\s*\n"
    r"(?:[ \t]*@[^\n]*\n)*"
    r"[ \t]*(?:async\s+)?def\s+(?P<name>[A-Za-z_]\w*)\s*\(",
    re.MULTILINE,
)

_JAVA_ROUTE_RE = re.compile(
    r"@\s*(?:GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping)\s*\((?P<route>[^)]*\{[^}]+\}[^)]*)\)"
    r"[\s\S]{0,240}?(?:public|protected|private)?\s+[\w<>?,\s\[\]]+\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)\s*(?:throws\s+[^{]+)?\{",
    re.DOTALL,
)

_JS_ROUTE_RE = re.compile(
    r"\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\(\s*['\"](?P<path>[^'\"]*:[A-Za-z_]\w*[^'\"]*)['\"]"
    r"[\s\S]{0,200}?(?:async\s+)?\([^)]*\)\s*(?::[^=]+)?=>\s*\{",
    re.DOTALL,
)

_ID_LOOKUP_RE = re.compile(
    r"\b(?:findById|getById|get_by_id|get_or_404|findUnique|findFirst|findOne|"
    r"deleteById|delete_by_id|session\.get|db\.get|get_object)\s*\("
    r"|\bWHERE\s+id\s*="
    r"|\.filter_by\s*\(\s*id\s*="
    r"|\.filter\s*\([^)]*\.id\s*==",
    re.IGNORECASE,
)

# ── 3. PostgreSQL RLS & ORM bypasses ─────────────────────────────────────────

_CREATE_TABLE_RE = re.compile(
    r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[\w\"`]+\.)?(?P<name>[\w\"`]+)\s*\((?P<cols>[\s\S]*?)\)\s*;",
    re.IGNORECASE,
)

_ENABLE_RLS_RE = re.compile(
    r"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?:[\w\"`]+\.)?(?P<name>[\w\"`]+)\s+(?:ENABLE|FORCE)\s+ROW\s+LEVEL\s+SECURITY\b",
    re.IGNORECASE,
)

_RLS_BYPASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("role granted BYPASSRLS privilege", re.compile(r"\b(?:CREATE|ALTER)\s+ROLE\b[^;]*\bBYPASSRLS\b", re.IGNORECASE)),
    ("ROW LEVEL SECURITY explicitly disabled", re.compile(r"\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b|\bSET\s+(?:LOCAL\s+)?row_security\s*=\s*(?:off|false)\b", re.IGNORECASE)),
    ("permissive wildcard RLS policy USING (true)", re.compile(r"\bCREATE\s+POLICY\b[^;]*\bUSING\s*\(\s*true\s*\)", re.IGNORECASE)),
    ("SECURITY DEFINER function without SET search_path", re.compile(r"\bSECURITY\s+DEFINER\b(?![\s\S]{0,160}\bSET\s+search_path\b)", re.IGNORECASE)),
    ("ORM tenant/RLS filter bypass call", re.compile(r"\b(?:bypass_rls|ignore_tenant|all_tenants\s*=\s*True|without_tenant_scope|disable_rls|\.unscoped\s*\(\s*\))", re.IGNORECASE)),
)

_PY_DEF_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?:async\s+)?def\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)",
    re.MULTILINE,
)

_RUST_FN_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)[^{;]*\{",
    re.DOTALL,
)


@dataclass(frozen=True)
class QuerySite:
    site_id: str
    file: str
    line: int
    label: str
    has_tenant_filter: bool
    #: Entities read without an owner predicate, and the function that reads them.
    #: Empty for the languages where the statement is judged on its own text.
    entities: tuple[str, ...] = ()
    function: str = ""


@dataclass(frozen=True)
class EndpointSite:
    site_id: str
    file: str
    line: int
    name: str
    checks_authz: bool


@dataclass(frozen=True)
class RlsBypassHit:
    site_id: str
    file: str
    line: int
    reason: str


def _strip_sql_comments(sql: str) -> str:
    buf = list(sql)
    i, n = 0, len(sql)
    while i < n:
        if sql[i:i + 2] == "--":
            j = sql.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                buf[k] = " "
            i = j
            continue
        if sql[i:i + 2] == "/*":
            j = sql.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if buf[k] != "\n":
                    buf[k] = " "
            i = j
            continue
        i += 1
    return "".join(buf)


def _py_block(text: str, start_offset: int, indent: int) -> str:
    lines = text.splitlines(keepends=True)
    offsets: list[int] = []
    acc = 0
    for ln in lines:
        offsets.append(acc)
        acc += len(ln)
    start_line = text.count("\n", 0, start_offset)
    end_idx = len(text)
    for j in range(start_line + 1, len(lines)):
        stripped = lines[j].lstrip(" \t")
        if not stripped or stripped.startswith("#"):
            continue
        cur_indent = len(lines[j]) - len(stripped)
        if cur_indent <= indent and not stripped.startswith((")", "]", "}")):
            end_idx = offsets[j]
            break
    return text[start_offset:end_idx]


def python_project_for(ctx: DetectorContext) -> PythonProject:
    cached = ctx._parse_cache.get("python_project")
    if cached is None:
        cached = index_project(
            [(sf.path, sf.text) for sf in ctx.sources if sf.suffix == ".py"],
            sql=[_strip_sql_comments(sf.text) for sf in ctx.sources if sf.suffix == ".sql"],
        )
        ctx._parse_cache["python_project"] = cached
    return cached


def query_sites_for(ctx: DetectorContext) -> list[QuerySite]:
    cached = ctx._parse_cache.get("query_sites")
    if cached is not None:
        return cached
    sites: list[QuerySite] = []

    for sf in ctx.sources:
        if sf.suffix == ".sql":
            clean = _strip_sql_comments(sf.text)
            for m in _SQL_STMT_RE.finditer(clean):
                stmt = m.group(0)
                if re.search(r"\b(?:pg_catalog|information_schema|migrations|schema_version)\b", stmt, re.IGNORECASE):
                    continue
                if not re.search(r"\b(?:FROM|UPDATE|INTO)\s+\w+", stmt, re.IGNORECASE):
                    continue
                # Skip subqueries inside CREATE POLICY definitions
                prefix = clean[max(0, m.start() - 120):m.start()]
                if re.search(r"\bCREATE\s+POLICY\b", prefix, re.IGNORECASE):
                    continue
                ln = line_of(sf.text, m.start())
                has_filter = bool(_TENANT_PRED_RE.search(stmt))
                sites.append(QuerySite(
                    site_id=f"{sf.path}:L{ln}",
                    file=sf.path,
                    line=ln,
                    label=f"SQL {m.group('op').upper()} statement",
                    has_tenant_filter=has_filter,
                ))

        elif sf.suffix == ".java":
            code = blank_c_like(sf.text, blank_strings=False)
            for m in _SPRING_QUERY_RE.finditer(code):
                method = m.group("method")
                chunk = m.group(0)
                ln = line_of(sf.text, m.start())
                has_filter = bool(_TENANT_PRED_RE.search(chunk))
                sites.append(QuerySite(
                    site_id=f"{sf.path}:{method}",
                    file=sf.path,
                    line=ln,
                    label=f"Spring @Query `{method}`",
                    has_tenant_filter=has_filter,
                ))

        elif sf.suffix == ".py":
            if not _MULTITENANT_FILE_HINT_RE.search(sf.text):
                continue
            for m in _PY_DEF_RE.finditer(sf.text):
                name = m.group("name")
                indent = len(m.group("indent"))
                raw_block = _py_block(sf.text, m.start(), indent)
                body = blank_python_comments(raw_block, blank_strings=False)
                # Skip route handlers (analyzed by IDOR detector) unless they embed raw SQL/ORM query
                line_start = sf.text.rfind("\n", 0, m.start())
                prev_lines = sf.text[max(0, line_start - 160):m.start()]
                is_route = bool(re.search(r"@\s*(?:app|router)\.(?:get|post|put|patch|delete)\b", prev_lines))
                has_sql = bool(re.search(r"\b(?:SELECT|UPDATE|DELETE)\b[\s\S]{0,120}\b(?:FROM|SET)\b", body, re.IGNORECASE))
                has_orm = bool(_ORM_QUERY_CALL_RE.search(body))
                if not (has_sql or has_orm):
                    continue
                if is_route and not has_sql:
                    continue
                # `^[ \t]*` cannot start on an earlier line, so this is the `def` line.
                ln = line_of(sf.text, m.start())
                function = python_project_for(ctx).functions.get((sf.path, ln))
                entities: tuple[str, ...] = ()
                if function is None:  # does not parse: the text is all there is
                    has_filter = bool(_TENANT_PRED_RE.search(body))
                else:
                    queries = queries_in(function)
                    unscoped = {q.entity for q in queries
                                if not q.owner_bound and not q.admin_guarded}
                    if not queries and runs_unread_query(function) \
                            and not _TENANT_PRED_RE.search(body):
                        unscoped = {UNRESOLVED}
                    entities = tuple(sorted(unscoped))
                    has_filter = not entities
                sites.append(QuerySite(
                    site_id=f"{sf.path}:{name}",
                    file=sf.path,
                    line=ln,
                    label=f"Python repository/query `{name}`",
                    has_tenant_filter=has_filter,
                    entities=entities,
                    function=function.symbol if function else "",
                ))

        elif sf.suffix == ".rs":
            code = blank_c_like(sf.text, blank_strings=False)
            for m in _RUST_FN_RE.finditer(code):
                open_idx = m.end() - 1
                close_idx = match_brace(code, open_idx)
                body = code[open_idx + 1:close_idx - 1]
                if not _ORM_QUERY_CALL_RE.search(body):
                    continue
                ln = line_of(sf.text, m.start())
                has_filter = bool(_TENANT_PRED_RE.search(body))
                sites.append(QuerySite(
                    site_id=f"{sf.path}:{m.group('name')}",
                    file=sf.path,
                    line=ln,
                    label=f"Rust SQL/ORM function `{m.group('name')}`",
                    has_tenant_filter=has_filter,
                ))

    # Two classes may each have a `find`. The rules know a site by its id alone, so
    # a shared one would let the scoped `find` speak for the other.
    shared = {i for i, n in Counter(s.site_id for s in sites).items() if n > 1}
    sites = [replace(s, site_id=f"{s.site_id}:L{s.line}") if s.site_id in shared else s
             for s in sites]
    ctx._parse_cache["query_sites"] = sites
    return sites


def endpoint_sites_for(ctx: DetectorContext) -> list[EndpointSite]:
    cached = ctx._parse_cache.get("endpoint_sites")
    if cached is not None:
        return cached
    endpoints: list[EndpointSite] = []

    for sf in ctx.sources:
        if sf.suffix == ".py":
            for m in _PY_ROUTE_RE.finditer(sf.text):
                name = m.group("name")
                indent = len(m.group("indent"))
                block = _py_block(sf.text, m.start("name"), indent)
                body = blank_python_comments(block, blank_strings=False)
                if not _ID_LOOKUP_RE.search(body):
                    continue
                ln = line_of(sf.text, m.start())
                checks = bool(
                    _TENANT_AUTHZ_CHECK_RE.search(body)
                    or (_TENANT_PRED_RE.search(body) and re.search(r"(?:tenant_id|owner_id|org_id)\s*=", body))
                )
                endpoints.append(EndpointSite(
                    site_id=f"{sf.path}:{name}",
                    file=sf.path,
                    line=ln,
                    name=name,
                    checks_authz=checks,
                ))

        elif sf.suffix == ".java":
            code = blank_c_like(sf.text, blank_strings=False)
            for m in _JAVA_ROUTE_RE.finditer(code):
                open_idx = m.end() - 1
                close_idx = match_brace(code, open_idx)
                full_block = code[max(0, m.start() - 120):close_idx]
                body = code[open_idx + 1:close_idx - 1]
                if not _ID_LOOKUP_RE.search(body):
                    continue
                ln = line_of(sf.text, m.start())
                checks = bool(
                    _TENANT_AUTHZ_CHECK_RE.search(full_block)
                    or _TENANT_PRED_RE.search(body)
                )
                endpoints.append(EndpointSite(
                    site_id=f"{sf.path}:{m.group('name')}",
                    file=sf.path,
                    line=ln,
                    name=m.group("name"),
                    checks_authz=checks,
                ))

        elif sf.suffix in (".ts", ".tsx", ".js"):
            code = blank_c_like(sf.text, blank_strings=False)
            for m in _JS_ROUTE_RE.finditer(code):
                open_idx = m.end() - 1
                close_idx = match_brace(code, open_idx)
                body = code[open_idx + 1:close_idx - 1]
                if not _ID_LOOKUP_RE.search(body):
                    continue
                ln = line_of(sf.text, m.start())
                checks = bool(_TENANT_AUTHZ_CHECK_RE.search(body) or _TENANT_PRED_RE.search(body))
                endpoints.append(EndpointSite(
                    site_id=f"{sf.path}:L{ln}",
                    file=sf.path,
                    line=ln,
                    name=m.group("path"),
                    checks_authz=checks,
                ))

    ctx._parse_cache["endpoint_sites"] = endpoints
    return endpoints


def rls_tables_and_bypasses(
    ctx: DetectorContext,
) -> tuple[list[tuple[str, str, int, bool]], list[RlsBypassHit]]:
    """Return ``(tables: [(table, file, line, rls_enabled)], bypass_hits)``."""
    rls_enabled_global: set[str] = set()
    for sf in ctx.sources:
        if sf.suffix == ".sql":
            clean = _strip_sql_comments(sf.text)
            for m in _ENABLE_RLS_RE.finditer(clean):
                rls_enabled_global.add(m.group("name").strip('"`').lower())

    tables: list[tuple[str, str, int, bool]] = []
    bypasses: list[RlsBypassHit] = []

    for sf in ctx.sources:
        text = _strip_sql_comments(sf.text) if sf.suffix == ".sql" else sf.text
        if sf.suffix == ".sql":
            for m in _CREATE_TABLE_RE.finditer(text):
                tname = m.group("name").strip('"`').lower()
                cols = m.group("cols")
                if _TENANT_PRED_RE.search(cols):
                    ln = line_of(sf.text, m.start())
                    tables.append((tname, sf.path, ln, tname in rls_enabled_global))

        for reason, pat in _RLS_BYPASS_PATTERNS:
            for m in pat.finditer(text):
                ln = line_of(sf.text, m.start())
                bypasses.append(RlsBypassHit(
                    site_id=f"{sf.path}:L{ln}",
                    file=sf.path,
                    line=ln,
                    reason=reason,
                ))

    return tables, bypasses


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()


def extract_datalog_facts(ctx: DetectorContext) -> dict[str, list[list[str]]]:
    """Extract normalized Datalog relations for ``pack-multitenant-rls-authz-v1/rules.dl``."""
    facts: dict[str, list[list[str]]] = {
        "multitenant_query": [],
        "has_tenant_filter": [],
        "query_entity": [],
        "query_function": [],
        "tenant_owned_entity": [],
        "entrypoint": [],
        "admin_only_function": [],
        "call_edge": [],
        "object_endpoint": [],
        "checks_object_owner_or_tenant": [],
        "multitenant_table": [],
        "table_rls_enabled": [],
        "rls_bypass_site": [],
    }

    project = python_project_for(ctx)
    facts["entrypoint"] = [[symbol] for symbol in sorted(project.entrypoints)]
    facts["admin_only_function"] = [[symbol] for symbol in sorted(project.admin_functions)]
    # A call behind an administrator check gives a non-administrator no path, so
    # only the others are edges.
    facts["call_edge"] = [list(e) for e in sorted(
        {(e.caller, e.callee) for e in project.edges if not e.admin_guarded})]

    for qs in query_sites_for(ctx):
        facts["multitenant_query"].append([qs.site_id])
        if qs.has_tenant_filter:
            facts["has_tenant_filter"].append([qs.site_id])
        for entity in qs.entities:
            facts["query_entity"].append([qs.site_id, entity])
            if project.is_owned(entity) and [entity] not in facts["tenant_owned_entity"]:
                facts["tenant_owned_entity"].append([entity])
        if qs.function:
            facts["query_function"].append([qs.site_id, qs.function])

    for ep in endpoint_sites_for(ctx):
        facts["object_endpoint"].append([ep.site_id])
        if ep.checks_authz:
            facts["checks_object_owner_or_tenant"].append([ep.site_id])

    tables, bypasses = rls_tables_and_bypasses(ctx)
    for tname, _file, _ln, enabled in tables:
        facts["multitenant_table"].append([tname])
        if enabled:
            facts["table_rls_enabled"].append([tname])

    for bp in bypasses:
        facts["rls_bypass_site"].append([bp.site_id])

    return {k: v for k, v in facts.items() if v}
