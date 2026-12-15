import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import htaccess_lint as h
from helpers import rpc, call, data, is_error


def codes(r, level=None):
    return {f["code"] for f in r["findings"] if level is None or f["level"] == level}


class Lint(unittest.TestCase):
    def test_redirect_loop_and_missing_L(self):
        r = h.lint_htaccess("RewriteEngine On\nRewriteRule ^(.*)$ /$1 [R]\nRewriteRule ^a$ /b [R=301]\n")
        self.assertIn("redirect-loop", codes(r, "error")); self.assertIn("missing-L", codes(r))

    def test_conditional_catchall_is_not_a_loop(self):
        r = h.lint_htaccess("RewriteEngine On\nRewriteCond %{HTTP_HOST} ^www\\.\nRewriteRule ^(.*)$ /$1 [R,L]\n")
        self.assertNotIn("redirect-loop", codes(r))

    def test_https_after_catchall(self):
        t = ("RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^(.*)$ index.php [L]\n"
             "RewriteCond %{HTTPS} off\nRewriteRule ^(.*)$ https://%{HTTP_HOST}/$1 [R=301,L]\n")
        self.assertIn("https-after-catchall", codes(h.lint_htaccess(t)))
        ok = ("RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^(.*)$ https://%{HTTP_HOST}/$1 [R=301,L]\n"
              "RewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^(.*)$ index.php [L]\n")
        self.assertNotIn("https-after-catchall", codes(h.lint_htaccess(ok)))
        self.assertNotIn("hint-https", codes(h.lint_htaccess(ok)))
        self.assertIn("hint-https", codes(h.lint_htaccess("RewriteEngine On\nRewriteRule ^a$ /b [L]\nRewriteRule ^c$ /d [L]\n")))

    def test_old_access_duplicate_engine_php_value(self):
        r = h.lint_htaccess("RewriteEngine On\nRewriteEngine On\nOrder allow,deny\nAllow from all\nphp_value memory_limit 256M\n")
        self.assertTrue({"apache22-access", "duplicate-rewriteengine", "php-handler"} <= codes(r))
        ok = h.lint_htaccess("<IfModule mod_php.c>\nphp_value memory_limit 256M\n</IfModule>\n")
        self.assertNotIn("php-handler", codes(ok))

    def test_expires_and_cache(self):
        r = h.lint_htaccess('ExpiresByType image/png "access plus banana"\nHeader set Cache-Control "max-age=abc"\n')
        self.assertTrue({"expires-syntax", "expires-inactive", "cache-syntax"} <= codes(r))
        good = h.lint_htaccess('ExpiresActive On\nExpiresByType image/png "access plus 1 month"\nExpiresDefault "access plus 2 days"\nHeader set Cache-Control "public, max-age=3600"\n')
        self.assertEqual(good["findings"], [])

    def test_unmatched_ifmodule(self):
        self.assertIn("unclosed-container", codes(h.lint_htaccess("<IfModule mod_rewrite.c>\nRewriteEngine On\n")))
        self.assertIn("unmatched-close", codes(h.lint_htaccess("</IfModule>\n")))
        self.assertIn("unmatched-close", codes(h.lint_htaccess("<IfModule a>\n</FilesMatch>\n")))
        self.assertEqual(h.lint_htaccess("<IfModule mod_headers.c>\nHeader set X-Test 1\n</IfModule>\n")["findings"], [])

    def test_orphan_cond_and_no_engine_and_bad_args(self):
        r = h.lint_htaccess("RewriteCond %{HTTPS} off\nHeader set X-A 1\nRewriteRule only_one_arg\n")
        self.assertTrue({"orphan-rewritecond", "rewriterule-args"} <= codes(r))
        self.assertIn("rewrite-without-engine", codes(h.lint_htaccess("RewriteRule ^a$ /b [L]\n")))

    def test_comments_continuations_and_limits(self):
        r = h.lint_htaccess("# RewriteRule ^(.*)$ /$1 [R]\nRewriteEngine On\nRewriteRule ^a$ \\\n /b [L]\n")
        self.assertNotIn("redirect-loop", codes(r))
        self.assertIn("heuristic", r["note"].lower())
        big = "\n".join(f"Order allow,deny\nRewriteRule ^a{i}$ /b [R]" for i in range(200))
        r = h.lint_htaccess("RewriteEngine On\n" + big)
        self.assertLessEqual(len(r["findings"]), 50); self.assertGreater(r["truncated"], 0)

    def test_input_validation(self):
        for kw in ({}, {"text": "a", "path": "b"}, {"text": "x" * (200 * 1024 + 1)}):
            with self.assertRaises(ValueError):
                h.lint_htaccess(**kw)


class Explain(unittest.TestCase):
    def test_rules(self):
        r = h.explain_rule("RewriteRule ^old/(.*)$ /new/$1 [R=301,L,NC]")
        self.assertIn("301", r["summary"]); self.assertEqual([f["flag"] for f in r["flags"]], ["R=301", "L", "NC"])
        self.assertIn("NOT an existing regular file", h.explain_rule("RewriteCond %{REQUEST_FILENAME} !-f")["summary"])
        self.assertIn("Host header", h.explain_rule("RewriteCond %{HTTP_HOST} ^www\\. [NC,OR]")["summary"])
        self.assertIn("410", h.explain_rule("Redirect gone /old")["summary"])
        self.assertEqual(h.explain_rule("RedirectPermanent /a https://example.org/b")["status"], 301)
        self.assertIn("403", h.explain_rule("RewriteRule ^secret - [F]")["summary"])

    def test_bad(self):
        for bad in ("", "RewriteRule onlyone", "Header set X 1", "RewriteCond a"):
            with self.assertRaises(ValueError):
                h.explain_rule(bad)


class Simulate(unittest.TestCase):
    RULES = ("RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^(.*)$ https://%{HTTP_HOST}/$1 [R=301,L]\n"
             "Redirect 301 /old /new\nRedirectMatch 302 ^/blog/(\\d+)$ /posts/$1\nRedirect gone /dead\n")

    def test_chain_to_final(self):
        r = h.simulate_redirect("http://example.com/old/page?x=1", self.RULES)
        self.assertEqual(r["result"], "final"); self.assertEqual(r["final_url"], "https://example.com/new/page?x=1")
        self.assertEqual(len(r["hops"]), 2)
        self.assertEqual(h.simulate_redirect("https://example.com/blog/42", self.RULES)["final_url"], "https://example.com/posts/42")
        self.assertEqual(h.simulate_redirect("https://example.com/dead", self.RULES)["result"], "gone")
        self.assertEqual(h.simulate_redirect("https://example.com/", self.RULES)["hops"], [])

    def test_loop_detected(self):
        r = h.simulate_redirect("https://example.com/a", "Redirect 301 /a /b\nRedirect 301 /b /a\n")
        self.assertEqual(r["result"], "loop")
        r = h.simulate_redirect("https://example.com/x", "RewriteEngine On\nRewriteRule ^(.*)$ /$1/ [R,L]\n")
        self.assertIn(r["result"], ("loop", "hop_limit"))

    def test_hop_limit(self):
        rules = "\n".join(f"Redirect 301 /p{i} /p{i + 1}" for i in range(15))
        r = h.simulate_redirect("https://example.com/p0", rules)
        self.assertEqual(r["result"], "hop_limit"); self.assertEqual(len(r["hops"]), 10)

    def test_unsupported_skipped_and_listed(self):
        rules = ("RewriteEngine On\nRewriteMap m txt:/x\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^(.*)$ index.php [L]\n"
                 "RewriteCond %{HTTP:X-Forwarded-Proto} !https\nRewriteRule ^a$ /b [R]\nRewriteRule ^c$ /d [C]\n<If \"true\">\nRedirect /z /y\n</If>\n")
        r = h.simulate_redirect("https://example.com/a", rules)
        self.assertEqual(r["result"], "final")
        what = " | ".join(x["what"] for x in r["skipped_unsupported"])
        for needle in ("RewriteMap", "REQUEST_FILENAME", "X-Forwarded-Proto", "flags C", "<if>"):
            self.assertIn(needle, what)
        self.assertIn("subset", r["supported_subset"].lower())

    def test_other_host_stops_and_bad_input(self):
        r = h.simulate_redirect("https://example.com/a", "Redirect 301 /a https://example.org/a\n")
        self.assertEqual((r["result"], r["final_url"]), ("left_site", "https://example.org/a"))
        for kw in ({"url": "ftp://x/"}, {"url": ""}, {"url": "https://example.com/"}):
            with self.assertRaises(ValueError):
                h.simulate_redirect(**kw)

    def test_internal_rewrite_and_engine_off(self):
        r = h.simulate_redirect("https://example.com/p/1", "RewriteEngine On\nRewriteRule ^p/(\\d+)$ page.php?id=$1 [L]\n")
        self.assertEqual(r["final_url"], "https://example.com/page.php?id=1")
        r = h.simulate_redirect("https://example.com/a", "RewriteRule ^a$ /b [R,L]\n")
        self.assertEqual(r["hops"], []); self.assertTrue(r["skipped_unsupported"])


class PhpIni(unittest.TestCase):
    def test_findings(self):
        r = h.lint_php_ini("[PHP]\nmemory_limit = 64M\nupload_max_filesize = 128M\npost_max_size = 8M\ndisplay_errors = On\nmax_execution_time = 0\nregister_globals = On\n")
        self.assertTrue({"upload-vs-post", "display-errors", "exec-unlimited", "deprecated"} <= codes(r))
        r = h.lint_php_ini("memory_limit = -1\npost_max_size = 512M\nmemory_limit = 128M\nupload_max_filesize = 10x\nphp_value a b\n")
        self.assertTrue({"duplicate", "post-vs-memory", "bad-size", "htaccess-syntax"} <= codes(r))
        self.assertIn("memory-unlimited", codes(h.lint_php_ini("memory_limit = -1\n")))

    def test_clean(self):
        good = "memory_limit = 256M\npost_max_size = 64M\nupload_max_filesize = 32M\ndisplay_errors = Off\nmax_execution_time = 30 ; fine\n"
        self.assertEqual(h.lint_php_ini(good)["findings"], [])

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            h.lint_php_ini()


class Files(unittest.TestCase):
    def test_sandbox_and_symlink(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            with open(os.path.join(root, ".htaccess"), "w") as f:
                f.write("Order allow,deny\n")
            with open(os.path.join(outside, "secret.htaccess"), "w") as f:
                f.write("Order allow,deny\n")
            os.symlink(os.path.join(outside, "secret.htaccess"), os.path.join(root, "link"))
            old = os.environ.get("MCP_ROOT"); os.environ["MCP_ROOT"] = root
            try:
                self.assertIn("apache22-access", codes(h.lint_htaccess(path=".htaccess")))
                for p in ("link", "../x", os.path.join(outside, "secret.htaccess")):
                    with self.assertRaises(ValueError):
                        h.lint_htaccess(path=p)
            finally:
                if old is None:
                    os.environ.pop("MCP_ROOT")
                else:
                    os.environ["MCP_ROOT"] = old


class Protocol(unittest.TestCase):
    def test_end_to_end(self):
        out = rpc("htaccess_lint.py", [call("lint_htaccess", {"text": "RewriteEngine On\nRewriteRule ^(.*)$ /$1 [R]\n"}),
                                       call("explain_rule", {"line": "RewriteRule ^a$ /b [R=301,L]"}),
                                       call("simulate_redirect", {"url": "https://example.com/a", "rules": "Redirect 301 /a /b"}),
                                       call("lint_php_ini", {"text": "display_errors = On"}), call("explain_rule", {"line": "nonsense"}),
                                       call("lint_htaccess", {})])
        self.assertIn("redirect-loop", codes(data(out[2]))); self.assertIn("301", data(out[3])["summary"])
        self.assertEqual(data(out[4])["final_url"], "https://example.com/b"); self.assertIn("display-errors", codes(data(out[5])))
        self.assertTrue(is_error(out[6])); self.assertTrue(is_error(out[7]))


if __name__ == "__main__":
    unittest.main()
