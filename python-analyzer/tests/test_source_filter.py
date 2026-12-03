import tempfile
import unittest
from pathlib import Path

from semantic_protocol import load_semantic_rules
from source_filter import filter_sources, imports_for_file


ROOT = Path(__file__).resolve().parents[1]


class SourceFilterTest(unittest.TestCase):
    def test_cipher_factory_enables_the_derived_context_protocol(self):
        rules = load_semantic_rules(ROOT / "rules" / "semantic")
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            root = Path(directory)
            source = root / "cipher.py"
            source.write_text("from cryptography.hazmat.primitives.ciphers import Cipher\n",encoding="utf8")
            result = filter_sources(root,[source],rules)
            self.assertIn("PY-SEM-CRYPTOGRAPHY-CONTEXT",result["fileRules"][str(source)])

    def test_builtin_open_is_an_implicit_flow_import_only_when_used(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            used = root / "used.py"
            plain = root / "plain.py"
            used.write_text("secret = open('secret.txt').read()\n", encoding="utf-8")
            plain.write_text("secret = 'value'\n", encoding="utf-8")
            self.assertIn("builtins.open", imports_for_file(used))
            self.assertNotIn("builtins.open", imports_for_file(plain))
    def test_import_filter_selects_specs_per_file(self):
        rules = load_semantic_rules(ROOT / "rules" / "semantic")
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            root = Path(directory)
            aes = root / "aes.py"
            hashes = root / "hashes.py"
            legacy_sm4 = root / "legacy_sm4.py"
            plain = root / "plain.py"
            aes.write_text("from Crypto.Cipher import AES\n", encoding="utf-8")
            hashes.write_text(
                "from cryptography.hazmat.primitives import hashes\n", encoding="utf-8"
            )
            legacy_sm4.write_text("from gmssl import sm4\n", encoding="utf-8")
            plain.write_text("import json\n", encoding="utf-8")

            result = filter_sources(root, [aes, hashes, legacy_sm4, plain], rules)
            aes_ids = set(result["fileRules"][str(aes)])
            hash_ids = set(result["fileRules"][str(hashes)])
            legacy_sm4_ids = set(result["fileRules"][str(legacy_sm4)])
            self.assertEqual({"PY-SEM-PYCRYPTODOME-AES"}, aes_ids)
            self.assertIn("PY-SEM-CRYPTOGRAPHY-HASH", hash_ids)
            self.assertNotIn("PY-SEM-CRYPTOGRAPHY-CIPHER", hash_ids)
            self.assertEqual({"PY-SEM-GMSSL-SM4"}, legacy_sm4_ids)
            self.assertNotIn(str(plain), result["fileRules"])

    def test_no_direct_import_means_file_is_skipped(self):
        rules = load_semantic_rules(ROOT / "rules" / "semantic")
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            root = Path(directory)
            helper = root / "helper.py"
            helper.write_text("def update(ctx, data):\n    ctx.update(data)\n", encoding="utf-8")
            result = filter_sources(root, [helper], rules)
            self.assertEqual([], result["eligible"])
            self.assertEqual([], result["activeRules"])


if __name__ == "__main__":
    unittest.main()
