"""Which Python queries touch tenant-owned rows, and who can reach them (BAS-FIX-04).

``rls-missing-tenant-filter`` used to ask one question of a whole function: does
its text contain ``user_id``? So a demo table without any owner column was a
finding, ``filter_by(user=user)`` was not a filter, and a helper that only an
administrator can reach was a leak. This module answers the three questions the
rule needs, per query: which entity it reads, whether it is bound to an owner,
and which callers get to it without an administrator check.
"""

from __future__ import annotations

import ast
import re
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

#: An entity the query names in a way this module cannot read.
UNRESOLVED = "?"

_OWNER_COLUMN_RE = re.compile(
    r"^(?:tenant|org|organi[sz]ation|workspace|account|owner|user|principal)_?id$", re.IGNORECASE)
_OWNER_RELATION_RE = re.compile(
    r"^(?:tenant|org|organi[sz]ation|workspace|account|owner|user)$", re.IGNORECASE)
_COLUMN_CALL_RE = re.compile(
    r"(?:Column|mapped_column|Field|ForeignKey|OneToOneField|IntegerField|UUIDField|CharField|"
    r"relationship|Relationship|relation)$")
_ORM_FILTERS = frozenset({"filter", "filter_by", "where", "exclude", "get", "get_or_404"})
_ORM_ENTRY = frozenset({"select", "update", "delete", "query", "get", "get_or_404", "scalars"})

_SQL_RE = re.compile(r"\b(?:SELECT\b[\s\S]*?\bFROM|UPDATE|DELETE\s+FROM)\s+[\"'`]?"
                     r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)", re.IGNORECASE)
_QUERY_CALLS = _ORM_FILTERS | _ORM_ENTRY | {"execute", "scalar"}
#: Statements that hand nobody a row of somebody else.
_WRITE_ONLY_RE = re.compile(
    r"\s*(?:INSERT|CREATE|DROP|ALTER|PRAGMA|SET|BEGIN|COMMIT|ROLLBACK)\b", re.IGNORECASE)
_SQL_OWNER_RE = re.compile(
    r"\b(?:tenant|org|organi[sz]ation|workspace|account|owner|user|principal)_?id\b"
    r"|\bcurrent_setting\s*\(\s*'app\.", re.IGNORECASE)
_SESSION_RLS_RE = re.compile(
    r"\bSET\s+LOCAL\s+app\.(?:tenant_id|org_id|owner_id)\b"
    r"|\bset_config\s*\(\s*'app\.(?:tenant_id|org_id|owner_id)'", re.IGNORECASE)
_CREATE_TABLE_RE = re.compile(
    r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[\w\"`]+\.)?[\"`]?(\w+)[\"`]?\s*\(([\s\S]*?)\)\s*;",
    re.IGNORECASE)
#: Tables that hold nobody's rows.
_SYSTEM_TABLES = frozenset({"dual", "information_schema", "pg_catalog", "sqlite_master",
                            "alembic_version", "schema_version", "migrations"})

_ADMIN_NAME_RE = re.compile(r"^(?:is_|has_)?(?:admin|administrator|superuser|superadmin|staff)"
                            r"(?:_user|_role)?$", re.IGNORECASE)
_ADMIN_CALL_RE = re.compile(
    r"^(?:is_|check_|require_|ensure_|assert_|verify_)(?:admin|superuser|superadmin)\w*$"
    r"|^(?:has|require|check|requires)_(?:any_)?(?:role|roles)$|^role_required$|^admin_required$",
    re.IGNORECASE)
_ADMIN_ROLE_RE = re.compile(r"\b(?:super)?admin(?:istrator)?\b", re.IGNORECASE)
#: Whose attribute it is. ``payload.admin`` is what the client says about itself.
_PRINCIPAL_RE = re.compile(r"user|principal|identity|subject|actor|auth|member|account|^self$|^g$",
                           re.IGNORECASE)

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(frozen=True, slots=True)
class PythonQuery:
    entity: str
    owner_bound: bool
    admin_guarded: bool


@dataclass(frozen=True, slots=True)
class CallEdge:
    caller: str
    callee: str
    admin_guarded: bool


@dataclass(frozen=True, slots=True)
class _Function:
    symbol: str
    path: str
    cls: str
    node: FunctionNode


@dataclass
class PythonProject:
    """Every parsed Python file of the program, and what it declares."""

    # mutable builder: filled by :func:`index_project`, then only read
    functions: dict[tuple[str, int], _Function] = field(default_factory=dict)
    owned: set[str] = field(default_factory=set)
    known: set[str] = field(default_factory=set)
    edges: list[CallEdge] = field(default_factory=list)
    entrypoints: set[str] = field(default_factory=set)
    admin_functions: set[str] = field(default_factory=set)

    def is_owned(self, entity: str) -> bool:
        """Whether rows of *entity* belong to somebody.

        A schema that is not in the program (another repository, a dynamic model)
        counts as owned as soon as anything here is: silence would hide a leak.
        """
        name = entity.lower()
        if name in _SYSTEM_TABLES:
            return False
        if name in self.owned:
            return True
        return name not in self.known and bool(self.owned)


def declare_sql_tables(project: PythonProject, text: str) -> None:
    for m in _CREATE_TABLE_RE.finditer(text):
        table = m.group(1).lower()
        project.known.add(table)
        if _SQL_OWNER_RE.search(m.group(2)):
            project.owned.add(table)


def index_project(files: Iterable[tuple[str, str]], sql: Iterable[str] = ()) -> PythonProject:
    project = PythonProject()
    trees: list[tuple[str, ast.Module]] = []
    for text in sql:
        declare_sql_tables(project, text)
    for path, text in files:
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            continue
        trees.append((path, tree))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                declare_sql_tables(project, node.value)
            elif isinstance(node, ast.ClassDef):
                _declare_model(project, node)
        for fn in _functions(path, tree):
            project.functions[(path, fn.node.lineno)] = fn
    _link(project, trees)
    return project


def _functions(path: str, tree: ast.Module) -> Iterator[_Function]:
    def visit(node: ast.AST, cls: str) -> Iterator[_Function]:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                yield from visit(child, child.name)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualified = f"{cls}.{child.name}" if cls else child.name
                yield _Function(f"{path}:{qualified}:{child.lineno}", path, cls, child)
                yield from visit(child, "")
            else:
                yield from visit(child, cls)

    yield from visit(tree, "")


def _declare_model(project: PythonProject, cls: ast.ClassDef) -> None:
    columns: list[tuple[str, ast.expr | None, ast.expr | None]] = []
    names = {cls.name.lower()}
    for stmt in cls.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            if name == "__tablename__" and isinstance(stmt.value, ast.Constant):
                names.add(str(stmt.value.value).lower())
            columns.append((name, stmt.value, None))
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            columns.append((stmt.target.id, stmt.value, stmt.annotation))
    mapped = [name for name, value, annotation in columns
              if (isinstance(value, ast.Call) and _COLUMN_CALL_RE.search(_text(value.func)))
              or "Mapped[" in _text(annotation)]
    is_table = len(names) > 1 or any(kw.arg == "table" for kw in cls.keywords)
    if not mapped and not is_table:
        return
    if is_table:
        mapped = [name for name, _, _ in columns]
    project.known |= names
    if any(_OWNER_COLUMN_RE.match(n) or _OWNER_RELATION_RE.match(n) for n in mapped):
        project.owned |= names


# -- queries ----------------------------------------------------------------


def queries_in(function: _Function) -> list[PythonQuery]:
    """The queries of *function* itself, without those of functions nested in it."""
    node = function.node
    parents = _parents(node)
    own = list(_own_nodes(node))
    session_rls = any(isinstance(n, ast.Constant) and isinstance(n.value, str)
                      and _SESSION_RLS_RE.search(n.value) for n in own)
    docstring = ast.get_docstring(node, clean=False)
    out: list[PythonQuery] = []
    for n in own:
        entity = ""
        bound = False
        if isinstance(n, ast.JoinedStr) or (
                isinstance(n, ast.Constant) and isinstance(n.value, str)):
            if isinstance(parents.get(n), (ast.JoinedStr, ast.FormattedValue)) \
                    or n is _docstring_node(node, docstring):
                continue
            sql = _string(n)
            m = _SQL_RE.search(sql)
            if not m:
                continue
            # A statement concatenated from pieces is one statement.
            whole: ast.AST = n
            while isinstance(parents.get(whole), ast.BinOp):
                whole = parents[whole]
            entity = m.group(1)
            bound = bool(_SQL_OWNER_RE.search(_strings(whole)))
        elif isinstance(n, (ast.Call, ast.Attribute)):
            entity = _orm_entity(n)
            if not entity:
                continue
            bound = any(_binds_owner(part) for part in _statement(n, node, parents))
        else:
            continue
        out.append(PythonQuery(entity, bound or session_rls, _admin_guarded(n, node, parents)))
    return out


def runs_unread_query(function: _Function) -> bool:
    """Whether *function* runs a statement whose entity the source does not spell out."""
    return any(
        isinstance(n, ast.Call) and _called(n) in _QUERY_CALLS
        and not _WRITE_ONLY_RE.match(_strings(n))
        for n in _own_nodes(function.node))


def _orm_entity(node: ast.AST) -> str:
    """The model at the root of a query chain, named where the chain starts."""
    if isinstance(node, ast.Attribute):
        # Book.query..., Book.objects...
        if node.attr in ("query", "objects") and isinstance(node.value, ast.Name) \
                and node.value.id[:1].isupper():
            return node.value.id
        return ""
    if isinstance(node, ast.Call) and node.args:
        method = _called(node)
        first = node.args[0]
        while isinstance(first, ast.Attribute) and isinstance(first.value, ast.Name):
            first = first.value  # select(Book.title)
        if method in _ORM_ENTRY and isinstance(first, ast.Name) and first.id[:1].isupper():
            return first.id
    return ""


def _statement(node: ast.AST, function: FunctionNode,
               parents: dict[ast.AST, ast.AST]) -> list[ast.AST]:
    """The chain *node* starts, and what is later chained onto the name it is bound to."""
    top = node
    while isinstance(parents.get(top), (ast.Attribute, ast.Call)):
        parent = parents[top]
        if isinstance(parent, ast.Call) and parent.func is not top:
            break
        top = parent
    parts = [top]
    holder = parents.get(top)
    if isinstance(holder, ast.Assign) and len(holder.targets) == 1 \
            and isinstance(holder.targets[0], ast.Name):
        name = holder.targets[0].id
        for sub in ast.walk(function):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) \
                    and sub.func.attr in _ORM_FILTERS and _root_name(sub.func) == name:
                parts.append(sub)
    return parts


def _binds_owner(statement: ast.AST) -> bool:
    for n in ast.walk(statement):
        if isinstance(n, ast.Call) and _called(n) in _ORM_FILTERS:
            for kw in n.keywords:
                # user_id=..., user=user, Django's owner__id=...
                column = (kw.arg or "").split("__", 1)[0]
                if _OWNER_COLUMN_RE.match(column) or _OWNER_RELATION_RE.match(column):
                    return True
        elif isinstance(n, ast.Compare) and len(n.ops) == 1 \
                and isinstance(n.ops[0], (ast.Eq, ast.In)):
            for side in (n.left, *n.comparators):
                # Book.user == user, Book.user_id == user.id; not `user.name == x`
                if isinstance(side, ast.Attribute) and isinstance(side.value, ast.Name) \
                        and side.value.id[:1].isupper() \
                        and (_OWNER_COLUMN_RE.match(side.attr) or _OWNER_RELATION_RE.match(side.attr)):
                    return True
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) \
                and _SQL_OWNER_RE.search(n.value):
            return True
    return False


# -- administrator checks ----------------------------------------------------


def _is_admin_test(test: ast.AST, function: FunctionNode) -> bool:
    """Whether *test* being true means the caller is an administrator."""
    if isinstance(test, ast.BoolOp):
        verdicts = [_is_admin_test(v, function) for v in test.values]
        return any(verdicts) if isinstance(test.op, ast.And) else all(verdicts)
    if isinstance(test, ast.Attribute):
        return bool(_ADMIN_NAME_RE.match(test.attr) and _PRINCIPAL_RE.search(_owner_of(test)))
    if isinstance(test, ast.Name):
        values = [n.value for n in ast.walk(function) if isinstance(n, ast.Assign)
                  for t in n.targets if isinstance(t, ast.Name) and t.id == test.id]
        return bool(values) and all(
            not isinstance(v, ast.Name) and _is_admin_test(v, function) for v in values)
    if isinstance(test, ast.Call):
        name = _called(test)
        if not _ADMIN_CALL_RE.match(name):
            return False
        return "role" not in name.lower() or name == "admin_required" \
            or bool(_ADMIN_ROLE_RE.search(_strings(test)))
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        left, right = test.left, test.comparators[0]
        if isinstance(test.ops[0], (ast.Eq, ast.Is)):
            if isinstance(right, ast.Constant) and right.value is True:
                return _is_admin_test(left, function)
            return isinstance(left, ast.Attribute) and "role" in left.attr.lower() \
                and bool(_PRINCIPAL_RE.search(_owner_of(left))) \
                and bool(_ADMIN_ROLE_RE.search(_strings(right)))
        if isinstance(test.ops[0], ast.In):
            return isinstance(right, ast.Attribute) and "role" in right.attr.lower() \
                and bool(_PRINCIPAL_RE.search(_owner_of(right))) \
                and bool(_ADMIN_ROLE_RE.search(_strings(left)))
    return False


def _is_not_admin_test(test: ast.AST, function: FunctionNode) -> bool:
    """Whether *test* being false means the caller is an administrator."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _is_admin_test(test.operand, function)
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        return any(_is_not_admin_test(v, function) for v in test.values)
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        positive = {ast.NotEq: ast.Eq, ast.IsNot: ast.Is, ast.NotIn: ast.In}.get(type(test.ops[0]))
        if positive is not None:
            return _is_admin_test(ast.Compare(test.left, [positive()], test.comparators), function)
    return False


def _admin_guarded(node: ast.AST, function: FunctionNode,
                   parents: dict[ast.AST, ast.AST]) -> bool:
    """Whether every path to *node* inside *function* went through an administrator check."""
    child = node
    while child is not function:
        parent = parents[child]
        if isinstance(parent, ast.If) and child is not parent.test:
            in_body = child in parent.body
            if in_body and _is_admin_test(parent.test, function):
                return True
            if not in_body and _is_not_admin_test(parent.test, function):
                return True
        for name in ("body", "orelse", "finalbody"):
            block = getattr(parent, name, None)
            if isinstance(block, list) and child in block:
                for before in block[:block.index(child)]:
                    if _stops_non_admins(before, function):
                        return True
        child = parent
    return False


def _stops_non_admins(stmt: ast.stmt, function: FunctionNode) -> bool:
    if isinstance(stmt, ast.If) and stmt.body:
        last = stmt.body[-1]
        leaves = isinstance(last, (ast.Return, ast.Raise)) or (
            isinstance(last, ast.Expr) and isinstance(last.value, ast.Call)
            and _called(last.value) == "abort")
        return leaves and _is_not_admin_test(stmt.test, function)
    if isinstance(stmt, ast.Assert):
        return _is_admin_test(stmt.test, function)
    # require_admin(user): raises, by its name.
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call) \
        and _called(stmt.value).lower().startswith(("require_", "ensure_", "assert_")) \
        and _is_admin_test(stmt.value, function)


def _admin_only(function: FunctionNode) -> bool:
    """``@admin_required``, ``@require_role("admin")``, ``Depends(require_admin)``."""
    guards: list[ast.expr] = list(function.decorator_list)
    guards += [d for d in (*function.args.defaults, *function.args.kw_defaults) if d is not None]
    for guard in guards:
        for n in ast.walk(guard):
            if isinstance(n, ast.Call) and _is_admin_test(n, function):
                return True
            if isinstance(n, (ast.Name, ast.Attribute)):
                name = n.id if isinstance(n, ast.Name) else n.attr
                if _ADMIN_CALL_RE.match(name) and "admin" in name.lower():
                    return True
    return False


# -- call graph ---------------------------------------------------------------


def _link(project: PythonProject, trees: list[tuple[str, ast.Module]]) -> None:
    by_file: dict[tuple[str, str, str], list[str]] = {}
    by_class: dict[tuple[str, str], list[str]] = {}
    by_method: dict[str, list[str]] = {}
    by_module: dict[tuple[str, str], list[str]] = {}
    for fn in project.functions.values():
        name = fn.node.name
        by_file.setdefault((fn.path, fn.cls, name), []).append(fn.symbol)
        if fn.cls:
            by_class.setdefault((fn.cls, name), []).append(fn.symbol)
            by_method.setdefault(name, []).append(fn.symbol)
        else:
            by_module.setdefault((_module(fn.path), name), []).append(fn.symbol)
        if _admin_only(fn.node):
            project.admin_functions.add(fn.symbol)
    classes = {cls for cls, _ in by_class}

    imports: dict[str, dict[str, tuple[str, str]]] = {}
    for path, tree in trees:
        names = imports.setdefault(path, {})
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom):
                for a in n.names:
                    names[a.asname or a.name] = ((n.module or "").rsplit(".", 1)[-1], a.name)
            elif isinstance(n, ast.Import):
                for a in n.names:
                    names[a.asname or a.name] = (a.name.rsplit(".", 1)[-1], "")

    def callees(fn: _Function, call: ast.Call) -> list[str]:
        if isinstance(call.func, ast.Name):
            name = call.func.id
            local = by_file.get((fn.path, "", name), [])
            if local:
                return local
            module, original = imports[fn.path].get(name, ("", name))
            return by_module.get((module, original), [])
        if not isinstance(call.func, ast.Attribute):
            return []
        name, base = call.func.attr, call.func.value
        if isinstance(base, ast.Name):
            if base.id in ("self", "cls") and fn.cls:
                return by_class.get((fn.cls, name), [])
            module, original = imports[fn.path].get(base.id, ("", base.id))
            if (original or base.id) in classes:
                return by_class.get((original or base.id, name), [])
            if base.id in imports[fn.path]:
                return by_module.get((original or module, name), [])
        # An object of unknown type: every method of that name may be meant.
        return by_method.get(name, [])

    called: set[str] = set()
    top_level = [(path, n) for path, tree in trees for n in _own_nodes(tree)
                 if isinstance(n, ast.Call)]
    for fn in project.functions.values():
        parents = _parents(fn.node)
        for n in _own_nodes(fn.node):
            if not isinstance(n, ast.Call):
                continue
            for callee in callees(fn, n):
                if callee != fn.symbol:
                    called.add(callee)
                    project.edges.append(
                        CallEdge(fn.symbol, callee, _admin_guarded(n, fn.node, parents)))
    for path, n in top_level:
        module_level = _Function("", path, "", ast.FunctionDef(name="", body=[], decorator_list=[]))
        project.entrypoints.update(callees(module_level, n))

    # A function nobody here calls is called from outside: a route table in YAML,
    # a framework, a command line. A decorated one may be, too.
    for fn in project.functions.values():
        plain = {"staticmethod", "classmethod", "property"}
        decorated = any(_text(d) not in plain for d in fn.node.decorator_list)
        if fn.symbol not in called or decorated:
            project.entrypoints.add(fn.symbol)
    # What is still unreachable calls itself in a circle; do not hide it.
    onward: dict[str, list[str]] = {}
    for edge in project.edges:
        onward.setdefault(edge.caller, []).append(edge.callee)
    seen = set(project.entrypoints)
    queue = deque(seen)
    while queue:
        for nxt in onward.get(queue.popleft(), ()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    project.entrypoints |= {f.symbol for f in project.functions.values()} - seen


# -- small AST helpers ---------------------------------------------------------


def _module(path: str) -> str:
    stem = path.rsplit("/", 1)[-1].removesuffix(".py")
    return path.rsplit("/", 2)[-2] if stem == "__init__" and "/" in path else stem


def _parents(root: ast.AST) -> dict[ast.AST, ast.AST]:
    return {child: node for node in ast.walk(root) for child in ast.iter_child_nodes(node)}


def _own_nodes(root: ast.AST) -> Iterator[ast.AST]:
    queue = deque(ast.iter_child_nodes(root))
    while queue:
        node = queue.popleft()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        yield node
        queue.extend(ast.iter_child_nodes(node))


def _docstring_node(function: FunctionNode, docstring: str | None) -> ast.AST | None:
    if docstring is None or not isinstance(function.body[0], ast.Expr):
        return None
    return function.body[0].value


def _called(call: ast.Call) -> str:
    return call.func.attr if isinstance(call.func, ast.Attribute) else (
        call.func.id if isinstance(call.func, ast.Name) else "")


def _root_name(node: ast.AST) -> str:
    while isinstance(node, (ast.Attribute, ast.Call)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.id if isinstance(node, ast.Name) else ""


def _owner_of(node: ast.Attribute) -> str:
    """The name whose attribute *node* is: ``user`` in ``request.user.is_admin``."""
    base = node.value
    if isinstance(base, ast.Call):
        return _called(base)
    return base.attr if isinstance(base, ast.Attribute) else (
        base.id if isinstance(base, ast.Name) else "")


def _string(node: ast.AST) -> str:
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else ""
    if isinstance(node, ast.JoinedStr):
        return "".join(_string(v) if isinstance(v, ast.Constant) else "x" for v in node.values)
    return ""


def _strings(node: ast.AST) -> str:
    return " ".join(n.value for n in ast.walk(node)
                    if isinstance(n, ast.Constant) and isinstance(n.value, str))


def _text(node: ast.AST | None) -> str:
    return ast.unparse(node) if node is not None else ""
