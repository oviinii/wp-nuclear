"""Testes do wp-nuclear (stdlib unittest, zero dependências).

Rodar:  python3 -m unittest discover -s tests -v
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import wp_nuclear as wp  # noqa: E402


class TestParseCfg(unittest.TestCase):
    CFG = """<?php
define( 'DB_NAME', 'wordpress' );
define( 'DB_USER', 'wpuser' );
define( 'DB_PASSWORD', 's3nha#com@simbolos' );
$table_prefix = 'wp_';
"""

    def test_extrai_valor(self):
        self.assertEqual(wp.parse_cfg(self.CFG, "DB_NAME"), "wordpress")
        self.assertEqual(wp.parse_cfg(self.CFG, "DB_PASSWORD"), "s3nha#com@simbolos")

    def test_chave_ausente_retorna_vazio(self):
        self.assertEqual(wp.parse_cfg(self.CFG, "NAO_EXISTE"), "")

    def test_table_prefix_customizado(self):
        self.assertEqual(wp.table_prefix(self.CFG), "wp_")
        self.assertEqual(wp.table_prefix("$table_prefix = 'xyz_';"), "xyz_")

    def test_table_prefix_default_quando_ausente(self):
        self.assertEqual(wp.table_prefix("<?php echo 1;"), "wp_")


class TestGen(unittest.TestCase):
    def test_tamanho(self):
        self.assertEqual(len(wp.gen()), 64)
        self.assertEqual(len(wp.gen(16)), 16)

    def test_alfabeto_customizado(self):
        s = wp.gen(50, alphabet="ab")
        self.assertTrue(set(s) <= {"a", "b"})

    def test_e_aleatorio(self):
        self.assertNotEqual(wp.gen(32), wp.gen(32))


class TestSignatures(unittest.TestCase):
    def test_signatures_json_e_valido(self):
        sig = wp.load_signatures(wp.SIG_DEFAULT)
        self.assertIn("root_high", sig)
        self.assertIsInstance(sig["root_high"], list)


class TestHtaccessERobots(unittest.TestCase):
    def test_decoy_sitemap_numerado(self):
        self.assertTrue(wp.any_digit_decoy("Disallow: /sitemap36.xml"))
        self.assertFalse(wp.any_digit_decoy("Disallow: /sitemap.xml"))

    def test_clean_robots_remove_decoy(self):
        rob = "User-agent: *\nDisallow: /\nSitemap: http://x/sitemap36.xml\n"
        out = wp.clean_robots(rob, "http://x")
        self.assertNotIn("sitemap36", out)
        self.assertIn("Allow: /", out)

    def test_strip_htaccess_corta_ate_lscache(self):
        ht = "# KGS_BOT_RULE\nRewriteRule .* https://evil [L]\n\n# BEGIN LSCACHE\n# END LSCACHE\n# BEGIN WordPress\n"
        out = wp.strip_htaccess_blocks(ht)
        self.assertTrue(out.startswith("# BEGIN LSCACHE"))
        self.assertNotIn("KGS_BOT_RULE", out)

    def test_strip_htaccess_remove_bloco_nox(self):
        ht = "# BEGIN NOX-CLOAK-RULE\nRewriteCond %{HTTP_USER_AGENT} google\n\n# BEGIN WordPress\n<IfModule>\n</IfModule>\n"
        out = wp.strip_htaccess_blocks(ht)
        self.assertNotIn("NOX-CLOAK-RULE", out)
        self.assertIn("# BEGIN WordPress", out)


class TestFindings(unittest.TestCase):
    F = [
        {"path": "/public_html/index_original.php", "sev": "high", "kind": "restore-needed", "msg": "x"},
        {"path": "/public_html/mrkt.php", "sev": "high", "kind": "malware", "msg": "y"},
    ]

    def test_restore_needed(self):
        self.assertTrue(wp.sig_restore_needed(self.F))
        self.assertFalse(wp.sig_restore_needed([]))

    def test_index_original_path(self):
        self.assertEqual(wp.sig_index_original_path(self.F, "/public_html"), "/public_html/index_original.php")
        self.assertEqual(wp.sig_index_original_path([], "/public_html"), "/public_html/index_original.php")


class TestRelatorio(unittest.TestCase):
    def test_load_report_roundtrip(self):
        rep = {"host": "ftp.example.com", "user": "u", "path": "/public_html", "findings": []}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(rep, fh)
            tmp = fh.name
        try:
            self.assertEqual(wp.load_report(tmp), rep)
        finally:
            os.unlink(tmp)

    def test_html_escape(self):
        self.assertEqual(wp.html_escape("<script>alert('x')</script>"),
                         "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;")


if __name__ == "__main__":
    unittest.main()
