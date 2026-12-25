"""Shared parsers and Datalog fact extraction for ``pack-memory-concurrency-v1``."""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_packs.memory_concurrency.detectors import DetectorContext

from audit_packs.sol_scan import SourceFile, blank_c_like, line_of, match_brace

# ── Function extraction across Rust, C/C++, and Go ───────────────────────────

_RUST_FN_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:(?:#\[[^\]]*\]\s*)*)"
    r"(?:pub(?:\s*\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?"
    r"(?:unsafe\s+)?(?:extern\s+(?:\"[^\"]*\"\s+|\s+))?fn\s+(?P<name>[A-Za-z_]\w*)"
    r"(?:<[^>]*>)?\s*\((?P<params>[^)]*)\)[^{;]*\{",
    re.DOTALL,
)

_GO_FN_RE = re.compile(
    r"(?:^|\n)[ \t]*func\s+(?:\([^)]*\)\s*)?(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)[^{]*\{",
    re.DOTALL,
)

_C_FN_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:(?:static|inline|extern|virtual|constexpr|__attribute__\s*\(\([^)]*\)\))\s+)*"
    r"[A-Za-z_][\w:*&<>\s]*?\b(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^;{}]*)\)"
    r"(?:\s*(?:const|noexcept|override|final))*\s*\{",
    re.DOTALL,
)

_C_KEYWORDS = frozenset({
    "if", "else", "for", "while", "switch", "catch", "do", "return", "sizeof",
})

# ── 1. Missing flush / fsync barrier (Laplace #301) ──────────────────────────

_DURABLE_CONTEXT_RE = re.compile(
    r"\b(?:wal|checkpoint|snapshot|journal|durable|commit|persist|replay|"
    r"state_file|ledger|epoch|manifest|metadata|atomic_write|save_state|"
    r"flush_segment|flush_log|write_frame|write_header)\b",
    re.IGNORECASE,
)

_FILE_WRITE_RE = re.compile(
    r"\.(?:write_all|write_vectored|write_fmt|write)\s*\("
    r"|\bstd::fs::write\s*\(|\bfs::write\s*\("
    r"|\bFile::create\s*\(|\bOpenOptions::new\s*\("
    r"|\b(?:pwrite|pwrite64|fwrite|writev)\s*\("
    r"|\bwrite\s*\(\s*[a-zA-Z_]\w*fd\w*\s*,"
    r"|\bos\.WriteFile\s*\("
    r"|\b(?:std::fs::rename|fs::rename|rename|renameat)\s*\(",
)

_USERSPACE_FLUSH_ONLY_RE = re.compile(
    r"\.flush\s*\(\s*\)|\bfflush\s*\(|\bFlush\s*\(\s*\)"
)

_DURABILITY_BARRIER_RE = re.compile(
    r"\.sync_all\s*\(\s*\)|\.sync_data\s*\(\s*\)"
    r"|\b(?:fsync|fdatasync|syncfs|FlushFileBuffers)\s*\("
    r"|\bmsync\s*\([^)]*MS_SYNC"
    r"|\b(?:O_SYNC|O_DSYNC|O_DIRECT)\b"
    r"|\.Sync\s*\(\s*\)"
    r"|\b(?:flush_and_sync|sync_dir|sync_parent_dir|fsync_dir)\s*\(",
)

_IN_MEMORY_ONLY_RE = re.compile(
    r"\b(?:Vec::new|Cursor::new|String::new|bytes::Buffer|stringstream)\b"
)

# ── 2. TOCTOU filesystem & lock-gap races ────────────────────────────────────

_FS_CHECK_RE = re.compile(
    r"\.(?:exists|is_file|is_dir|metadata|symlink_metadata)\s*\(\s*\)"
    r"|\b(?:fs::metadata|std::fs::metadata|fs::symlink_metadata)\s*\("
    r"|\b(?:access|stat|lstat|faccessat)\s*\("
    r"|\bos\.(?:Stat|Lstat)\s*\(",
)

_FS_USE_RE = re.compile(
    r"\b(?:File::open|File::create|OpenOptions::new|fs::read|fs::write|"
    r"std::fs::read|std::fs::write|fs::remove_file|std::fs::remove_file|"
    r"fs::rename|std::fs::rename|fs::set_permissions|fs::copy)\s*\("
    r"|\b(?:open|fopen|unlink|chmod|chown|remove|mkdir)\s*\("
    r"|\bos\.(?:Open|OpenFile|Create|Remove|Chmod|ReadFile|WriteFile)\s*\(",
)

_FS_ATOMIC_GUARD_RE = re.compile(
    r"\.create_new\s*\(\s*true\s*\)"
    r"|\bO_EXCL\b|\bO_NOFOLLOW\b"
    r"|\b(?:openat|fstat|fchmod|fchown|unlinkat|renameat2)\s*\("
    r"|\bO_CREAT\s*\|\s*O_EXCL\b",
)

_LOCK_DROP_RE = re.compile(
    r"\bdrop\s*\(\s*[A-Za-z_]\w*\s*\)"
    r"|\.unlock\s*\(\s*\)|\.Unlock\s*\(\s*\)"
    r"|\bpthread_mutex_unlock\s*\(",
)

# ── 3. Lock-order inversion (AB-BA) ──────────────────────────────────────────

_MULTI_LOCK_SAFE_RE = re.compile(
    r"\b(?:std::scoped_lock|std::lock|lock_in_order|acquire_ordered)\b"
)

_LOCK_EVENT_RE = re.compile(
    r"(?:(?:let\s+(?:mut\s+)?(?P<guard>[A-Za-z_]\w*)\s*=\s*)?"
    r"(?P<rs_lock>(?:self\.)?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)"
    r"\.(?:lock|read|write|try_lock)\s*\(\s*\))"
    r"|(?:\bpthread_mutex_lock\s*\(\s*&?(?P<c_lock>[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)*)\s*\))"
    r"|(?:\bstd::(?:lock_guard|unique_lock)\s*(?:<[^>]*>)?\s*(?P<cpp_guard>[A-Za-z_]\w*)\s*\(\s*(?P<cpp_lock>[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)*)\s*\))"
    r"|(?P<go_lock>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\.(?:Lock|RLock)\s*\(\s*\)"
    r"|(?:\bdrop\s*\(\s*(?P<drop_guard>[A-Za-z_]\w*)\s*\))"
    r"|(?:\bpthread_mutex_unlock\s*\(\s*&?(?P<c_unlock>[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)*)\s*\))"
    r"|(?P<go_unlock>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\.(?:Unlock|RUnlock)\s*\(\s*\)"
    r"|(?P<cpp_unlock>[A-Za-z_]\w*)\.unlock\s*\(\s*\)",
)

# ── 4. Unsafe memory / FFI patterns ──────────────────────────────────────────

_EXTERN_C_RE = re.compile(r'\bextern\s+"C(?:-unwind)?"\s+fn\b')
_RUST_PANIC_RE = re.compile(
    r"\.unwrap\s*\(\s*\)|\.expect\s*\(|\b(?:panic!|todo!|unimplemented!|unreachable!|assert!|assert_eq!|assert_ne!)\s*\("
)
_CATCH_UNWIND_RE = re.compile(r"\bcatch_unwind\s*\(")

_RAW_PTR_SINK_RE = re.compile(
    r"\bslice::from_raw_parts(?:_mut)?\s*\("
    r"|\bCStr::from_ptr\s*\("
    r"|\bptr::(?:read|write|copy_nonoverlapping|copy)\s*\("
    r"|\bstd::mem::transmute\b|\bmem::transmute\b"
    r"|\b(?:strcpy|strcat|sprintf|gets)\s*\(",
)

_RAW_PTR_GUARD_RE = re.compile(
    r"\.is_null\s*\(\s*\)"
    r"|\b(?:NonNull|checked_mul|checked_add|size_of|align_of|static_assert|MAX_LEN|MAX_BYTES|max_len)\b"
    r"|\blen\s*(?:<=|<|==|!=)\s*(?:0|[A-Z_][A-Z0-9_]*|cap|capacity)\b",
)

_C_UNSAFE_SINK_RE = re.compile(r"\b(?:strcpy|strcat|sprintf|gets)\s*\(")
_C_FREE_RE = re.compile(r"\bfree\s*\(\s*(?P<var>[A-Za-z_]\w*)\s*\)\s*;")


@dataclass(frozen=True)
class NativeFunction:
    """One parsed Rust, C/C++, or Go function."""

    name: str
    file: str
    line: int
    header: str
    body: str      # comment+string-blanked body
    raw_body: str  # verbatim body
    lang: str      # "rs" | "c" | "go"

    @property
    def fid(self) -> str:
        return f"{self.file}:{self.name}"


def _extract_functions_from_file(sf: SourceFile) -> list[NativeFunction]:
    code = blank_c_like(sf.text, blank_strings=True)
    raw_no_comments = blank_c_like(sf.text, blank_strings=False)
    fns: list[NativeFunction] = []

    if sf.suffix == ".rs":
        pattern = _RUST_FN_RE
        lang = "rs"
    elif sf.suffix == ".go":
        pattern = _GO_FN_RE
        lang = "go"
    else:
        pattern = _C_FN_RE
        lang = "c"

    pos = 0
    for m in pattern.finditer(code):
        if m.start() < pos:
            continue
        name = m.group("name")
        if lang == "c" and name in _C_KEYWORDS:
            continue
        open_idx = m.end() - 1
        close_idx = match_brace(code, open_idx)
        pos = close_idx
        header_raw = raw_no_comments[m.start():open_idx]
        fns.append(NativeFunction(
            name=name,
            file=sf.path,
            line=line_of(sf.text, m.start() + (1 if sf.text[m.start():m.start() + 1] == "\n" else 0)),
            header=header_raw,
            body=code[open_idx + 1:close_idx - 1],
            raw_body=sf.text[open_idx + 1:close_idx - 1],
            lang=lang,
        ))
    return fns


def functions_for(ctx: DetectorContext) -> list[NativeFunction]:
    cached = ctx._parse_cache.get("native_fns")
    if cached is None:
        cached = []
        for sf in ctx.sources:
            cached.extend(_extract_functions_from_file(sf))
        ctx._parse_cache["native_fns"] = cached
    return cached


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()


# ── Detector state helpers ───────────────────────────────────────────────────

def flush_barrier_state(fn: NativeFunction, file_text: str) -> tuple[bool, bool, str]:
    """Return ``(is_durable_write, has_barrier, reason)``."""
    writes_file = bool(_FILE_WRITE_RE.search(fn.body))
    if not writes_file:
        return False, True, ""
    if _IN_MEMORY_ONLY_RE.search(fn.body) and not re.search(
        r"\b(?:File|OpenOptions|fs::|pwrite|fwrite|rename|write\s*\(\s*\w*fd)", fn.body
    ):
        return False, True, ""

    durable_context = bool(
        _DURABLE_CONTEXT_RE.search(fn.name)
        or _DURABLE_CONTEXT_RE.search(fn.file)
        or _DURABLE_CONTEXT_RE.search(fn.raw_body)
        or _USERSPACE_FLUSH_ONLY_RE.search(fn.body)
        or re.search(r"\b(?:std::fs::rename|fs::rename|rename)\s*\(", fn.body)
    )
    if not durable_context:
        return False, True, ""

    has_barrier = bool(_DURABILITY_BARRIER_RE.search(fn.body))
    if has_barrier:
        return True, True, ""

    if _USERSPACE_FLUSH_ONLY_RE.search(fn.body):
        reason = "calls userspace flush()/fflush() without OS durability barrier (sync_all/sync_data/fsync/fdatasync)"
    elif re.search(r"\b(?:std::fs::rename|fs::rename|rename)\s*\(", fn.body):
        reason = "performs write + rename without fsync/sync_all durability barrier"
    else:
        reason = "writes durable WAL/checkpoint/snapshot state without fsync/sync_all/fdatasync barrier"
    return True, False, reason


def toctou_state(fn: NativeFunction) -> tuple[bool, bool, str]:
    """Return ``(is_toctou_candidate, has_guard, reason)``."""
    chk = _FS_CHECK_RE.search(fn.body)
    if chk is not None:
        use = _FS_USE_RE.search(fn.body, chk.end())
        if use is not None:
            guarded = bool(_FS_ATOMIC_GUARD_RE.search(fn.body))
            return True, guarded, "filesystem check (exists/stat/access) followed by separate path-based open/write/remove"

    # Lock-gap TOCTOU: acquire lock, check/read, drop/unlock, then re-acquire lock and mutate
    locks = list(re.finditer(r"\.(?:lock|read|write|Lock|RLock)\s*\(\s*\)|\bpthread_mutex_lock\s*\(", fn.body))
    if len(locks) >= 2:
        drops = list(_LOCK_DROP_RE.finditer(fn.body))
        for d in drops:
            if locks[0].end() < d.start() < locks[1].start():
                between = fn.body[locks[0].end():d.start()]
                after = fn.body[locks[1].end():]
                has_check_first = bool(re.search(r"\bif\b|\bmatch\b|==|!=|>=|<=", between))
                has_recheck_second = bool(re.search(r"\bif\b|\bassert|\bensure|\brequire", after))
                if has_check_first and not has_recheck_second:
                    return True, False, "releases lock between check and subsequent locked mutation without re-validating"

    return False, True, ""


def _normalize_lock_name(raw: str) -> str:
    cleaned = raw.strip().lstrip("&")
    if cleaned.startswith("self."):
        cleaned = cleaned[5:]
    cleaned = cleaned.replace("->", ".")
    return cleaned


def extract_lock_edges(fn: NativeFunction) -> list[tuple[str, str]]:
    """Return ordered ``(held_lock, next_lock)`` acquisition pairs inside *fn*."""
    if _MULTI_LOCK_SAFE_RE.search(fn.body):
        return []

    held: list[tuple[str, str | None]] = []  # (lock_name, guard_var)
    edges: list[tuple[str, str]] = []

    for m in _LOCK_EVENT_RE.finditer(fn.body):
        drop_guard = m.group("drop_guard") or m.group("cpp_unlock")
        if drop_guard:
            held = [(lk, g) for lk, g in held if g != drop_guard]
            continue
        unlock_name = m.group("c_unlock") or m.group("go_unlock")
        if unlock_name:
            norm = _normalize_lock_name(unlock_name)
            held = [(lk, g) for lk, g in held if lk != norm]
            continue

        lock_raw = (
            m.group("rs_lock")
            or m.group("c_lock")
            or m.group("cpp_lock")
            or m.group("go_lock")
        )
        if not lock_raw:
            continue
        lock_name = _normalize_lock_name(lock_raw)
        guard_var = m.group("guard") or m.group("cpp_guard")

        for prev_lock, _ in held:
            if prev_lock != lock_name:
                edges.append((prev_lock, lock_name))
        if all(lk != lock_name for lk, _ in held):
            held.append((lock_name, guard_var))

    return edges


def find_lock_order_inversions(
    ctx: DetectorContext,
) -> list[tuple[str, str, NativeFunction, NativeFunction]]:
    """Return ``(lock_a, lock_b, fn_ab, fn_ba)`` pairs participating in a lock-order cycle."""
    edge_origin: dict[tuple[str, str], NativeFunction] = {}
    adj: dict[str, set[str]] = {}
    for fn in functions_for(ctx):
        for a, b in extract_lock_edges(fn):
            edge_origin.setdefault((a, b), fn)
            adj.setdefault(a, set()).add(b)

    # Transitive reachability with witness first edge
    reach: dict[str, dict[str, NativeFunction]] = {}
    for start in sorted(adj):
        visited: dict[str, NativeFunction] = {}
        stack = [(nbr, edge_origin[(start, nbr)]) for nbr in sorted(adj[start])]
        while stack:
            node, origin = stack.pop()
            if node in visited:
                continue
            visited[node] = origin
            for nxt in sorted(adj.get(node, ())):
                if nxt not in visited:
                    stack.append((nxt, origin))
        reach[start] = visited

    inversions: list[tuple[str, str, NativeFunction, NativeFunction]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for a in sorted(reach):
        for b in sorted(reach[a]):
            if a == b:
                continue
            if a in reach.get(b, {}):
                pair = (min(a, b), max(a, b))
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                fn_ab = reach[pair[0]][pair[1]]
                fn_ba = reach[pair[1]][pair[0]]
                inversions.append((pair[0], pair[1], fn_ab, fn_ba))
    return inversions


def unsafe_ffi_state(fn: NativeFunction) -> tuple[bool, bool, bool, bool, bool, list[str]]:
    """Return ``(is_ffi, can_panic, has_catch_unwind, has_raw_ptr_sink, checks_ptr_bounds, reasons)``."""
    is_ffi = bool(_EXTERN_C_RE.search(fn.header))
    can_panic = is_ffi and bool(_RUST_PANIC_RE.search(fn.body))
    has_catch = bool(_CATCH_UNWIND_RE.search(fn.body))

    reasons: list[str] = []
    if is_ffi and can_panic and not has_catch:
        reasons.append("extern \"C\" FFI function can panic across ABI boundary without catch_unwind")

    has_c_unsafe = fn.lang == "c" and bool(_C_UNSAFE_SINK_RE.search(fn.body))
    has_raw_sink = bool(_RAW_PTR_SINK_RE.search(fn.body))
    checks_bounds = (not has_c_unsafe) and bool(_RAW_PTR_GUARD_RE.search(fn.body))

    if has_c_unsafe:
        reasons.append("uses unbounded C buffer function (strcpy/strcat/sprintf/gets)")
    elif has_raw_sink and not checks_bounds:
        reasons.append("dereferences raw pointer / slice / transmute without null or bounds validation")

    # C use-after-free heuristic: free(p) followed by deref without NULL reset
    if fn.lang == "c":
        for fm in _C_FREE_RE.finditer(fn.body):
            var = fm.group("var")
            tail = fn.body[fm.end():]
            if not re.search(rf"\b{re.escape(var)}\s*=\s*(?:NULL|nullptr|0)\b", tail):
                if re.search(rf"(?:\*\s*{re.escape(var)}\b|\b{re.escape(var)}\s*(?:->|\[))", tail):
                    has_raw_sink = True
                    checks_bounds = False
                    reasons.append(f"potential use-after-free on `{var}` after free() without NULL reset")
                    break

    return is_ffi, can_panic, has_catch, has_raw_sink, checks_bounds, reasons


def extract_datalog_facts(ctx: DetectorContext) -> dict[str, list[list[str]]]:
    """Extract normalized Datalog relations for ``pack-memory-concurrency-v1/rules.dl``."""
    facts: dict[str, list[list[str]]] = {
        "durable_write_fn": [],
        "has_flush_barrier": [],
        "toctou_candidate_fn": [],
        "has_atomic_fd_guard": [],
        "lock_order_edge": [],
        "same_lock": [],
        "unsafe_ffi_fn": [],
        "ffi_can_panic": [],
        "has_catch_unwind": [],
        "raw_ptr_sink": [],
        "checks_ptr_bounds": [],
    }
    file_map = {sf.path: sf.text for sf in ctx.sources}
    locks_seen: set[str] = set()
    edges_seen: set[tuple[str, str]] = set()

    for fn in functions_for(ctx):
        fid = fn.fid
        is_dur, has_bar, _ = flush_barrier_state(fn, file_map.get(fn.file, ""))
        if is_dur:
            facts["durable_write_fn"].append([fid])
            if has_bar:
                facts["has_flush_barrier"].append([fid])

        is_toc, has_guard, _ = toctou_state(fn)
        if is_toc:
            facts["toctou_candidate_fn"].append([fid])
            if has_guard:
                facts["has_atomic_fd_guard"].append([fid])

        for a, b in extract_lock_edges(fn):
            locks_seen.add(a)
            locks_seen.add(b)
            if (a, b) not in edges_seen:
                edges_seen.add((a, b))
                facts["lock_order_edge"].append([a, b])

        is_ffi, can_panic, has_catch, raw_sink, checks_bounds, _ = unsafe_ffi_state(fn)
        if is_ffi:
            facts["unsafe_ffi_fn"].append([fid])
            if can_panic:
                facts["ffi_can_panic"].append([fid])
            if has_catch:
                facts["has_catch_unwind"].append([fid])
        if raw_sink:
            facts["raw_ptr_sink"].append([fid])
            if checks_bounds:
                facts["checks_ptr_bounds"].append([fid])

    for lk in sorted(locks_seen):
        facts["same_lock"].append([lk, lk])

    return {k: v for k, v in facts.items() if v}
