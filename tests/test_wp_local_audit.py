import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers")); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error
import wp_local_audit as w

DBPASS = "Zz9-hunter2-DBPASS"
SALT = "Xq!7fakeSALTvalue/abcdefghijklmnop"
CONFIG = """<?php
define( 'DB_NAME', 'wpdb' );
define( 'DB_PASSWORD', '%s' );
// define( 'WP_DEBUG', true );
define( 'WP_DEBUG', true );
define( 'AUTH_KEY', 'put your unique phrase here' );
define( 'SECURE_AUTH_KEY', '%s1' );
define( 'LOGGED_IN_KEY', '%s2' );
define( 'NONCE_KEY', '%s3' );
define( 'AUTH_SALT', '%s4' );
define( 'SECURE_AUTH_SALT', '%s5' );
define( 'LOGGED_IN_SALT', '%s6' );
define( 'NONCE_SALT', '%s7' );
$table_prefix = 'wp_';
""" % ((DBPASS,) + (SALT,) * 7)


def w_(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode is not None:
        os.chmod(path, mode)


def build(tmp):
    root = os.path.join(tmp, "site")
    w_(root + "/wp-includes/version.php", "<?php\n$wp_version = '6.4.2';\n$wp_db_version = 1;\n")
    w_(root + "/wp-config.php", CONFIG, 0o640)
    w_(root + "/wp-content/plugins/good-plugin/good-plugin.php", "<?php\n/*\nPlugin Name: Good Plugin\nVersion: 1.2.3\nRequires at least: 5.8\nRequires PHP: 7.4\n*/\n")
    w_(root + "/wp-content/plugins/hello.php", "<?php\n/* Plugin Name: Hello\nVersion: 1.7 */\n")
    w_(root + "/wp-content/plugins/nohdr/x.php", "<?php echo 1;")
    w_(root + "/wp-content/themes/mytheme/style.css", "/*\nTheme Name: My Theme\nVersion: 2.0\nRequires at least: 6.0\n*/")
    w_(root + "/wp-content/uploads/index.php", "<?php // Silence is golden.\n")
    w_(root + "/wp-content/uploads/2024/shell.php", "<?php\n$a=1;\neval(base64_decode('aGk='));\n")
    w_(root + "/wp-content/plugins/good-plugin/bad.php", "<?php\npreg_replace('/x/e', 'y', $z);\n" + "x" * 300 + " eval(gzinflate(  $q));\n")
    w_(root + "/wp-content/plugins/good-plugin/ok.php", "<?php preg_replace('/a/', 'b/e', $x); echo 'fine';\n")
    w_(root + "/wp-content/uploads/world.txt", "x", 0o666)
    os.makedirs(root + "/wp-content/uploads/open", exist_ok=True)
    os.chmod(root + "/wp-content/uploads/open", 0o777)
    # symlinks to an outside folder/file: must not be followed
    outside = os.path.join(tmp, "outside")
    w_(outside + "/secret.php", "<?php eval(base64_decode('x')); // DBPASS " + DBPASS)
    os.symlink(outside + "/secret.php", root + "/wp-content/uploads/link.php")
    os.symlink(outside, root + "/wp-content/linkdir")
    return root


class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = build(self.tmp.name)
        self.old = os.environ.get("MCP_ROOT")
        os.environ["MCP_ROOT"] = self.tmp.name

    def tearDown(self):
        if self.old is None:
            os.environ.pop("MCP_ROOT", None)
        else:
            os.environ["MCP_ROOT"] = self.old
        self.tmp.cleanup()

    def test_inventory(self):
        r = w.inventory("site")
        self.assertEqual(r["core_version"], "6.4.2")
        p = {x["slug"]: x for x in r["plugins"]}
        self.assertEqual(p["good-plugin"]["version"], "1.2.3"); self.assertEqual(p["good-plugin"]["requires_wp"], "5.8")
        self.assertEqual(p["good-plugin"]["requires_php"], "7.4"); self.assertEqual(p["hello"]["version"], "1.7")
        self.assertIsNone(p["nohdr"]["name"])
        self.assertEqual(r["themes"][0]["name"], "My Theme"); self.assertEqual(r["themes"][0]["version"], "2.0")

    def test_config_risks_and_redaction(self):
        r = w.config_risks("site")
        ids = {f["id"] for f in r["findings"]}
        self.assertTrue({"wp_debug_on", "salts_default_or_weak", "default_table_prefix", "file_edit_allowed"} <= ids)
        blob = json.dumps(r)
        self.assertNotIn(DBPASS, blob); self.assertNotIn(SALT, blob); self.assertNotIn("hunter2", blob)

    def test_commented_debug_ignored(self):
        f = w.config_findings("<?php\n// define('WP_DEBUG', true);\ndefine('WP_DEBUG', false);\ndefine('DISALLOW_FILE_EDIT', true);\n")
        self.assertNotIn("wp_debug_on", {x["id"] for x in f}); self.assertNotIn("file_edit_allowed", {x["id"] for x in f})

    def test_suspicious_php(self):
        r = w.suspicious_php("site")
        pats = {(f["path"], f["pattern"]) for f in r["findings"]}
        self.assertIn(("wp-content/uploads/2024/shell.php", "php_file_in_uploads"), pats)
        self.assertIn(("wp-content/uploads/2024/shell.php", "eval_base64_decode"), pats)
        self.assertIn(("wp-content/plugins/good-plugin/bad.php", "preg_replace_e_modifier"), pats)
        self.assertIn(("wp-content/plugins/good-plugin/bad.php", "eval_gzinflate_or_rot13"), pats)
        paths = {f["path"] for f in r["findings"]}
        self.assertNotIn("wp-content/plugins/good-plugin/ok.php", paths)       # no false positive
        self.assertNotIn("wp-content/uploads/index.php", paths)                 # silence-is-golden stub
        for f in r["findings"]:
            self.assertEqual(set(f), {"path", "line", "pattern"})               # never any line content

    def test_symlinks_not_followed(self):
        blob = json.dumps(w.suspicious_php("site")) + json.dumps(w.permissions("site")) + json.dumps(w.inventory("site"))
        self.assertNotIn("link.php", blob); self.assertNotIn("secret.php", blob); self.assertNotIn("linkdir", blob)

    def test_permissions(self):
        r = w.permissions("site")
        self.assertIn("wp-content/uploads/world.txt", [x["path"] for x in r["world_writable_files"]])
        self.assertIn("wp-content/uploads/open", [x["path"] for x in r["world_writable_dirs"]])
        self.assertEqual(r["wp_config"]["mode"], "0o640"); self.assertEqual(r["wp_config"]["severity"], "ok")
        os.chmod(self.root + "/wp-config.php", 0o666)
        self.assertEqual(w.permissions("site")["wp_config"]["severity"], "high")

    def test_bad_input(self):
        with self.assertRaises(ValueError): w.inventory("../..")                 # escapes sandbox
        with self.assertRaises(ValueError): w.inventory("nothere")
        os.makedirs(os.path.join(self.tmp.name, "empty"))
        with self.assertRaises(ValueError): w.inventory("empty")                # not WordPress
        with self.assertRaises(ValueError): w.config_risks("site/wp-content")   # not a WP root / no wp-config

    def test_protocol(self):
        env = {"MCP_ROOT": self.tmp.name}
        out = rpc("wp_local_audit.py", [call("inventory", {"folder": "site"}), call("config_risks", {"folder": "site"}),
                                         call("suspicious_php", {"folder": "../.."})], env=env)
        self.assertEqual(data(out[2])["core_version"], "6.4.2")
        self.assertNotIn(DBPASS, json.dumps(out[3])); self.assertTrue(is_error(out[4]))


if __name__ == "__main__": unittest.main()
