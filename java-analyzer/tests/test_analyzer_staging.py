import tempfile
import unittest
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import analyzer


class JavaSourceStagingTest(unittest.TestCase):
    def test_flattens_duplicate_names_and_reports_missing_source(self):
        test_root = Path(__file__).resolve().parents[2] / ".analysis-work"
        test_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=test_root) as raw:
            root = Path(raw)
            project = root / "project"
            first = project / ("deep" * 8) / "one" / "Same.java"
            second = project / "two" / "Same.java"
            first.parent.mkdir(parents=True)
            second.parent.mkdir(parents=True)
            first.write_text("package one; class Same {}", encoding="utf-8")
            second.write_text("package two; class Same {}", encoding="utf-8")
            missing = project / "gone" / "Missing.java"

            staged, mapping, failures = analyzer._stage(
                project, [first, second, missing], root / "work")

            self.assertEqual(2, len(mapping))
            self.assertEqual(2, len(list(staged.rglob("*.java"))))
            self.assertEqual(1, len(failures))
            self.assertTrue(all(len(path.relative_to(staged).parts) == 2 for path in staged.rglob("*.java")))

    def test_restores_original_file_path_in_cpg_facts(self):
        facts = {"calls": [{"file": r"C:\\tmp\\eligible-source\\abc123\\Demo.java"}]}
        analyzer._restore_source_paths(facts, {"abc123/demo.java": "src/main/java/a/Demo.java"})
        self.assertEqual("src/main/java/a/Demo.java", facts["calls"][0]["file"])


if __name__ == "__main__":
    unittest.main()
