"""The offline guide and synthetic example should stay consistent with the CLI."""

import ast
import json
from pathlib import Path
import unittest

from git_secret_scanner import detect


ROOT = Path(__file__).resolve().parents[1]


class DocumentationTests(unittest.TestCase):
    def test_offline_map_matches_both_source_files(self):
        html = (ROOT / "docs/it/scanner-map.html").read_text(encoding="utf-8")
        raw = html.split('<script type="application/json" id="scanner-data">', 1)[1]
        symbols = json.loads(raw.split("</script>", 1)[0])["symbols"]
        sources = {
            "original": ROOT / "git_secret_scanner.py",
            "italian": ROOT / "docs/it/scanner_annotated.py",
        }
        trees = []
        for mode, path in sources.items():
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
            trees.append(ast.dump(tree))
            definitions = [n for n in ast.walk(tree) if isinstance(n, (ast.ClassDef, ast.FunctionDef))]
            self.assertEqual(len(definitions), len(symbols))
            lines = source.splitlines()
            for name, metadata in symbols.items():
                snippet = metadata["code"][mode]
                self.assertEqual(snippet["lines"], lines[snippet["start"] - 1:snippet["end"]], name)
        self.assertEqual(trees[0], trees[1])

    def test_sample_is_portable_and_has_no_raw_findings(self):
        data = (ROOT / "examples/demo-report.json").read_bytes()
        report = json.loads(data)
        self.assertEqual(report["repository"]["path"], "demo")
        self.assertEqual(report["repository"]["git_dir"], "demo/.git")
        self.assertFalse(report["scope"]["values_included"])
        self.assertFalse(report["scope"]["provider_validation"])
        self.assertEqual(report["summary"]["unique_findings"], 20)
        self.assertEqual(len(report["findings"]), 20)
        self.assertFalse(list(detect(data)))
        for item in report["findings"]:
            self.assertNotIn("value", item)
            self.assertNotIn("preview", item)
            self.assertTrue(item["locations"])
