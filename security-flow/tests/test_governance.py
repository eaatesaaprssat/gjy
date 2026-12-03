import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from governance import authorization_paths, authorization_sources

class SourceAuthorizationTests(unittest.TestCase):
    def test_branch_requires_both_paths(self):
        facts = {"methods":[{"fullName":"entry","cfgEntries":[1]}],
                 "calls":[{"caller":"entry","id":2,"name":"requireAdmin"},{"caller":"entry","id":3,"name":"exportPrivateKey","line":7}],
                 "cfgEdges":[{"source":1,"target":2},{"source":2,"target":3}]}
        self.assertFalse(authorization_paths(facts))
        facts["cfgEdges"].append({"source":1,"target":3})
        self.assertEqual(authorization_paths(facts)[0]["line"],7)
        facts["cfgEdges"].pop(0)
        self.assertFalse(authorization_paths(facts))
    def test_non_crypto_files_selected(self):
        with tempfile.TemporaryDirectory() as d:
            for filename in ("a.java","a.cpp","a.py"):
                path = Path(d,filename)
                path.write_text("requireAdmin()",encoding="utf-8")
                self.assertEqual(list(authorization_sources([path])),[path])
