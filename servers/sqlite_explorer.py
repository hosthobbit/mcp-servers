#!/usr/bin/env python3
"""MCP server: explore a SQLite database strictly read-only (list tables, describe, sample rows, run one SELECT).

Safety layers: the file is opened with URI mode=ro, PRAGMA query_only=ON, and an authorizer that
denies everything except reads (writes, ATTACH, PRAGMA, extension loading, transactions are all
refused); only a single SELECT / WITH...SELECT / EXPLAIN statement is accepted; a step limit
aborts runaway queries. The database must sit inside MCP_ROOT.
Limits: rows capped (default 50, max 500), cells truncated to 500 chars, BLOBs shown as sizes,
total output size capped; opening a WAL-mode database may need its -wal/-shm files to be readable;
it cannot see data a writer has not yet committed.
"""
import os, re, sqlite3, sys, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("sqlite-explorer", "0.1.0")
MAX_ROWS, MAX_CELL, MAX_BYTES, MAX_STEPS = 500, 500, 40000, 20_000_000
DENY_FUNCS = {"load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"}
OK = sqlite3.SQLITE_OK
DENY = sqlite3.SQLITE_DENY
READ_ACTIONS = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_RECURSIVE}
SAFE_PRAGMAS = {"table_info", "table_xinfo", "index_list", "index_info", "foreign_key_list"}


def authorizer(allow_schema_pragmas=False):
    def auth(action, a1, a2, db, trigger):
        if action in READ_ACTIONS:
            return OK
        if action == sqlite3.SQLITE_FUNCTION:
            return DENY if (a2 or a1 or "").lower() in DENY_FUNCS else OK
        if action == sqlite3.SQLITE_PRAGMA and allow_schema_pragmas and (a1 or "").lower() in SAFE_PRAGMAS:
            return OK
        return DENY
    return auth


def connect(path, internal=False):
    full = _sandbox.safe_path(path)
    if not os.path.isfile(full):
        raise ValueError(f"not a file: {path}")
    with open(full, "rb") as f:
        if f.read(16) != b"SQLite format 3\0":
            raise ValueError("not a SQLite 3 database file")
    uri = "file:" + urllib.parse.quote(full) + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=2)
    con.execute("PRAGMA query_only=ON")
    con.set_authorizer(authorizer(allow_schema_pragmas=internal))
    steps = [0]

    def prog():
        steps[0] += 1000
        return 1 if steps[0] > MAX_STEPS else 0
    con.set_progress_handler(prog, 1000)
    return con


def tables(con):
    return [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name")]


def check_table(con, name):
    if not isinstance(name, str) or not name:
        raise ValueError("table must be a non-empty string")
    if name not in tables(con):  # allowlist: only names that really exist in this database
        raise ValueError(f"unknown table or view: {name[:80]!r}")
    return '"' + name.replace('"', '""') + '"'


def cell(v):
    if isinstance(v, bytes):
        return f"<blob {len(v)} bytes>"
    if isinstance(v, str) and len(v) > MAX_CELL:
        return v[:MAX_CELL] + f"...[{len(v) - MAX_CELL} more chars]"
    return v


def fetch(cur, n):
    cols = [d[0] for d in cur.description] if cur.description else []
    rows, size, cut = [], 0, False
    for r in cur.fetchmany(n + 1):
        if len(rows) >= n:
            cut = True
            break
        row = [cell(v) for v in r]
        size += len(repr(row))
        if size > MAX_BYTES:
            cut = True
            break
        rows.append(row)
    return {"columns": cols, "rows": rows, "row_count": len(rows), "truncated": cut}


def nrows(n):
    if n is None:
        return 50
    if not isinstance(n, int) or isinstance(n, bool) or n < 1:
        raise ValueError("n must be a positive integer")
    return min(n, MAX_ROWS)


def clean_sql(sql):
    """Validate that sql is exactly one SELECT/WITH/EXPLAIN statement; return it without trailing semicolon."""
    if not isinstance(sql, str) or not sql.strip():
        raise ValueError("sql must be a non-empty string")
    if len(sql) > 10000:
        raise ValueError("sql too long (limit 10000 characters)")
    if "\0" in sql:
        raise ValueError("NUL character in sql")
    stripped = re.sub(r"^(?:\s+|--[^\n]*(?:\n|$)|/\*.*?\*/)+", "", sql, flags=re.S)
    first = re.match(r"[A-Za-z]+", stripped)
    if not first or first.group(0).upper() not in ("SELECT", "WITH", "EXPLAIN", "VALUES"):
        raise ValueError("only a single SELECT (or WITH ... SELECT / EXPLAIN) statement is allowed")
    body = sql.strip()
    while body.endswith(";"):
        body = body[:-1].rstrip()
    if not sqlite3.complete_statement(body + ";") or ";" in re.sub(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|`[^`]*`|\[[^\]]*\]|--[^\n]*|/\*.*?\*/", "", body, flags=re.S):
        raise ValueError("multiple statements are not allowed")
    return body


DB = {"db": {"type": "string", "description": "SQLite file relative to MCP_ROOT"}}


@s.tool("list_tables", "List tables and views in a SQLite database with row counts (exact counts).",
        DB, ["db"])
def list_tables(db):
    con = connect(db)
    try:
        out = []
        for name in tables(con)[:200]:
            q = check_table(con, name)
            kind = con.execute("SELECT type FROM sqlite_master WHERE name=?", (name,)).fetchone()[0]
            try:
                n = con.execute(f"SELECT COUNT(*) FROM {q}").fetchone()[0]
            except sqlite3.Error as e:
                n = f"unavailable ({e})"
            out.append({"name": name, "type": kind, "rows": n})
        return {"tables": out}
    finally:
        con.close()


@s.tool("describe_table", "Columns (name, type, not-null, default, primary key), indexes, foreign keys and CREATE statement for one table or view.",
        {**DB, "table": {"type": "string"}}, ["db", "table"])
def describe_table(db, table):
    con = connect(db, internal=True)
    try:
        q = check_table(con, table)
        cols = [{"name": r[1], "type": r[2], "not_null": bool(r[3]), "default": r[4], "primary_key": r[5]} for r in con.execute(f"PRAGMA table_info({q})")]
        idx = [{"name": r[1], "unique": bool(r[2])} for r in con.execute(f"PRAGMA index_list({q})")]
        fks = [{"from": r[3], "table": r[2], "to": r[4]} for r in con.execute(f"PRAGMA foreign_key_list({q})")]
        sql = con.execute("SELECT sql FROM sqlite_master WHERE name=?", (table,)).fetchone()[0]
        return {"table": table, "columns": cols, "indexes": idx, "foreign_keys": fks, "create_sql": cell(sql)}
    finally:
        con.close()


@s.tool("sample_rows", "First n rows of a table or view (default 5, max 500). Table name must exist in the database.",
        {**DB, "table": {"type": "string"}, "n": {"type": "integer"}}, ["db", "table"])
def sample_rows(db, table, n=5):
    n = nrows(n if n is not None else 5)
    con = connect(db)
    try:
        q = check_table(con, table)
        return fetch(con.execute(f"SELECT * FROM {q} LIMIT {n + 1}"), n)
    finally:
        con.close()


@s.tool("run_select", "Run ONE read-only SELECT / WITH...SELECT / EXPLAIN statement. Multiple statements, PRAGMA, ATTACH, writes and load_extension are rejected. "
        "Rows capped (default 50, max 500); long cells truncated; BLOBs shown as sizes.",
        {**DB, "sql": {"type": "string"}, "max_rows": {"type": "integer"}}, ["db", "sql"])
def run_select(db, sql, max_rows=50):
    n = nrows(max_rows)
    body = clean_sql(sql)
    con = connect(db)
    try:
        try:
            return fetch(con.execute(body), n)
        except sqlite3.DatabaseError as e:
            msg = str(e)
            if "not authorized" in msg or "readonly" in msg or "interrupted" in msg:
                raise ValueError(f"query refused or aborted by read-only safety rules: {msg}")
            raise ValueError(f"SQL error: {msg}")
    finally:
        con.close()


if __name__ == "__main__":
    s.run()
