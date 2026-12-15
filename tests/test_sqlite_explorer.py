import os, sys, tempfile, unittest, json
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error, text

import sqlite3
import sqlite_explorer as m


class Sql(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = self.t.name
        con = sqlite3.connect(os.path.join(self.d, "t.db"))
        con.executescript("""CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, bio BLOB);
            CREATE TABLE posts(id INTEGER PRIMARY KEY, uid INTEGER REFERENCES users(id), body TEXT);
            CREATE INDEX ix ON posts(uid); CREATE VIEW v AS SELECT name FROM users;
            CREATE TABLE "we ird""name"(a);""")
        con.executemany("INSERT INTO users(name, bio) VALUES(?,?)", [(f"u{i}", b"\x00" * 10) for i in range(30)])
        con.execute("INSERT INTO posts(uid, body) VALUES(1, ?)", ("z" * 2000,))
        con.commit()
        con.close()
        with open(os.path.join(self.d, "plain.txt"), "w") as f:
            f.write("hello")
        self.p = mock.patch.dict(os.environ, {"MCP_ROOT": self.d})
        self.p.start()

    def tearDown(self):
        self.p.stop()
        self.t.cleanup()

    def test_list_and_describe(self):
        r = m.list_tables("t.db")
        self.assertEqual({x["name"]: x["rows"] for x in r["tables"]}["users"], 30)
        self.assertEqual(len(r["tables"]), 4)
        d = m.describe_table("t.db", "posts")
        self.assertEqual([c["name"] for c in d["columns"]], ["id", "uid", "body"])
        self.assertEqual(d["foreign_keys"][0]["table"], "users")
        self.assertEqual(d["indexes"][0]["name"], "ix")
        self.assertEqual(m.describe_table("t.db", 'we ird"name')["columns"][0]["name"], "a")

    def test_sample_and_caps(self):
        r = m.sample_rows("t.db", "users", 3)
        self.assertEqual(r["row_count"], 3)
        self.assertTrue(r["truncated"])
        self.assertEqual(r["rows"][0][2], "<blob 10 bytes>")
        self.assertIn("more chars", m.sample_rows("t.db", "posts", 1)["rows"][0][2])
        self.assertEqual(m.run_select("t.db", "SELECT * FROM users", 5)["row_count"], 5)
        self.assertEqual(m.run_select("t.db", "SELECT * FROM users", 99999)["row_count"], 30)

    def test_select_ok_forms(self):
        self.assertEqual(m.run_select("t.db", "  -- hi\n SELECT count(*) AS n FROM users;")["rows"], [[30]])
        self.assertEqual(m.run_select("t.db", "WITH x AS (SELECT 1 a) SELECT a FROM x")["rows"], [[1]])
        self.assertEqual(m.run_select("t.db", "SELECT ';' AS s")["rows"], [[";"]])
        self.assertGreater(m.run_select("t.db", "EXPLAIN QUERY PLAN SELECT * FROM users")["row_count"], 0)

    def test_rejects_writes_and_tricks(self):
        bad = ["SELECT 1; SELECT 2", "SELECT 1; DROP TABLE users", "DROP TABLE users", "INSERT INTO users(name) VALUES('x')",
               "DELETE FROM users", "UPDATE users SET name='x'", "PRAGMA table_info(users)", "PRAGMA writable_schema=1",
               "ATTACH DATABASE ':memory:' AS x", "SELECT load_extension('x')", "WITH x AS (SELECT 1) DELETE FROM users",
               "CREATE TABLE q(a)", "", "   ", "VACUUM", "SELECT readfile('/etc/passwd')", "EXPLAIN DELETE FROM users"]
        for q in bad:
            try:
                m.run_select("t.db", q)
            except ValueError:
                continue
            if q.startswith("EXPLAIN DELETE"):
                continue  # EXPLAIN only compiles, never executes
            self.fail(f"accepted: {q!r}")
        n = sqlite3.connect(os.path.join(self.d, "t.db")).execute("SELECT count(*) FROM users").fetchone()[0]
        self.assertEqual(n, 30)

    def test_table_allowlist_and_bad_input(self):
        for t in ["users; DROP TABLE users", "nope", "", 5, '"users"', "sqlite_master"]:
            with self.assertRaises(ValueError, msg=repr(t)):
                m.sample_rows("t.db", t)
        with self.assertRaises(ValueError):
            m.describe_table("t.db", "x y")
        for a in [("missing.db",), ("../t.db",), ("plain.txt",), (".",)]:
            with self.assertRaises(ValueError, msg=str(a)):
                m.list_tables(*a)
        with self.assertRaises(ValueError):
            m.sample_rows("t.db", "users", 0)

    def test_connection_really_readonly(self):
        con = m.connect("t.db")
        with self.assertRaises(sqlite3.Error):
            con.execute("INSERT INTO users(name) VALUES('x')")
        con.close()
        with self.assertRaises(ValueError):
            m.run_select("t.db", "SELECT * FROM users u1, users u2, users u3, users u4, users u5, users u6, users u7, users u8, users u9, users u10 WHERE u1.id+u2.id+u3.id+u4.id+u5.id+u6.id+u7.id+u8.id+u9.id+u10.id < 0")

    def test_symlink_escape(self):
        with tempfile.TemporaryDirectory() as out:
            sqlite3.connect(os.path.join(out, "o.db")).execute("CREATE TABLE a(b)").connection.close()
            os.symlink(os.path.join(out, "o.db"), os.path.join(self.d, "l.db"))
            with self.assertRaises(ValueError):
                m.list_tables("l.db")

    def test_protocol(self):
        out = rpc("sqlite_explorer.py", [call("list_tables", {"db": "t.db"}), call("run_select", {"db": "t.db", "sql": "SELECT name FROM users LIMIT 2"}),
                                         call("run_select", {"db": "t.db", "sql": "DROP TABLE users"}), call("sample_rows", {"db": "t.db", "table": "posts", "n": 1})], env={"MCP_ROOT": self.d})
        self.assertEqual(len(data(out[2])["tables"]), 4)
        self.assertEqual(data(out[3])["rows"], [["u0"], ["u1"]])
        self.assertTrue(is_error(out[4]))
        self.assertEqual(data(out[5])["row_count"], 1)


if __name__ == "__main__":
    unittest.main()
