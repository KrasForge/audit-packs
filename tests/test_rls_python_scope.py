"""Tenant affinity, ORM relationships and administrator paths (BAS-FIX-04)."""

from __future__ import annotations

from pathlib import Path

import pytest
from audit_packs.multitenant_rls_authz.checks import run_findings
from audit_packs.multitenant_rls_authz.detectors import DetectorContext

MODELS = """
class Book(db.Model):
    __tablename__ = 'books'
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    user = db.relationship('User', back_populates='books')

class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String)
"""


def _lines(tmp_path: Path, **files: str) -> list[tuple[str, int]]:
    # The pack only opens Python files that speak of records, invoices, tenants, ...
    sources = [("models.py", MODELS)] + [(f"{n}.py", f"{t}# record\n") for n, t in files.items()]
    ctx = DetectorContext.from_sources(tmp_path, sources)
    return [(f["file"], f["line"]) for f in run_findings(ctx)["findings"]
            if f["detector"] == "rls-missing-tenant-filter"]


@pytest.mark.parametrize("query", [
    "Book.query.filter_by(title=t).first()",
    "Book.query.filter(Book.title == t).all()",
    "db.session.query(Book).filter(Book.title == t).first()",
    "db.session.execute(select(Book).where(Book.title == t))",
    "db.execute('SELECT * FROM books WHERE title = ?', (t,))",
    # A filter on some other user's name is not an owner predicate of the book.
    "Book.query.filter(user.name == t).first()",
])
def test_an_owned_entity_without_an_owner_predicate_fires(tmp_path: Path, query: str):
    assert _lines(tmp_path, api=f"def get_book(t, user):\n    return {query}\n") == [("api.py", 1)]


@pytest.mark.parametrize("query", [
    "Book.query.filter_by(user=user, title=t).first()",
    "Book.query.filter(Book.user == user).first()",
    "Book.query.filter(Book.user_id == user.id, Book.title == t).first()",
    "db.session.execute(select(Book).where(Book.user_id == user.id))",
    "db.execute('SELECT * FROM books WHERE title = ? AND user_id = ?', (t, user.id))",
    # Nobody owns a user row, and DUAL has no rows to own.
    "User.query.filter_by(username=t).first()",
    "db.execute('SELECT 1 FROM DUAL WHERE 1 = ?', (t,))",
])
def test_scoped_or_ownerless_queries_are_silent(tmp_path: Path, query: str):
    assert _lines(tmp_path, api=f"def get_book(t, user):\n    return {query}\n") == []


def test_one_scoped_query_does_not_excuse_another(tmp_path: Path):
    # VAmPI api_views/books.py: the vulnerable and the fixed branch in one function.
    assert _lines(tmp_path, api="""def get_by_title(t, user):
    if vuln:
        return Book.query.filter_by(title=t).first()
    return Book.query.filter_by(user=user, title=t).first()
""") == [("api.py", 1)]


def test_insert_is_not_a_read(tmp_path: Path):
    assert _lines(tmp_path, api="""def add_book(t, user):
    db.session.add(Book(title=t, user=user))
    db.execute('INSERT INTO books (title) VALUES (?)', (t,))
""") == []


_HELPER = "def purge(t):\n    Book.query.filter_by(title=t).delete()\n"


@pytest.mark.parametrize("caller", [
    "def view(t):\n    if user.admin:\n        purge(t)\n",
    "def view(t):\n    if not current_user.is_admin:\n        abort(403)\n    purge(t)\n",
    "def view(t):\n    require_admin(user)\n    purge(t)\n",
    "@admin_required\ndef view(t):\n    purge(t)\n",
    "def view(t):\n    if user.admin:\n        middle(t)\ndef middle(t):\n    purge(t)\n",
])
def test_a_helper_that_only_administrators_reach_is_silent(tmp_path: Path, caller: str):
    assert _lines(tmp_path, api=f"{caller}{_HELPER}") == []


@pytest.mark.parametrize("caller", [
    "def view(t):\n    purge(t)\n",
    # The other branch, a role the client claims, and a second, open path.
    "def view(t):\n    if user.admin:\n        pass\n    else:\n        purge(t)\n",
    "def view(t):\n    if payload.admin:\n        purge(t)\n",
    "def view(t):\n    if user.admin or t:\n        purge(t)\n",
    "def view(t):\n    if user.admin:\n        purge(t)\ndef other(t):\n    purge(t)\n",
])
def test_one_path_without_an_administrator_check_is_enough(tmp_path: Path, caller: str):
    lines = caller.count("\n")
    assert _lines(tmp_path, api=f"{caller}{_HELPER}") == [("api.py", lines + 1)]


def test_functions_that_only_call_each_other_are_not_hidden(tmp_path: Path):
    code = "def a(t):\n    b(t)\n    return Book.query.filter_by(title=t)\ndef b(t):\n    a(t)\n"
    assert _lines(tmp_path, api=code) == [("api.py", 1)]


def test_an_entity_with_an_unseen_schema_still_counts(tmp_path: Path):
    code = "def get(t):\n    return Invoice.query.filter_by(id=t).first()\n"
    assert _lines(tmp_path, api=code) == [("api.py", 1)]


def test_two_methods_of_one_name_are_two_sites(tmp_path: Path):
    code = """class A:
    def find(self, t, user):
        return Book.query.filter_by(title=t, user=user).first()
class B:
    def find(self, t):
        return Book.query.filter_by(title=t).first()
"""
    assert _lines(tmp_path, api=code) == [("api.py", 5)]
