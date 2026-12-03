import tempfile
import unittest
from pathlib import Path

from semantic_protocol import analyze_protocols, load_semantic_rules


ROOT = Path(__file__).resolve().parents[1]


class SemanticProtocolTest(unittest.TestCase):
    def test_cipher_context_aad_must_precede_data_and_final_is_terminal(self):
        result = self.analyze_source(
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            "ctx = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()\n"
            "ctx.authenticate_additional_data(aad)\n"
            "ctx.update(data)\n"
            "ctx.authenticate_additional_data(aad)\n"
            "ctx.finalize()\n"
            "ctx.update(data)\n"
        )
        errors = [f["line"] for f in result["findings"]
                  if f["ruleId"] == "PY-SEM-CRYPTOGRAPHY-CONTEXT-ORDER"]
        self.assertEqual([5, 7], errors)

    def test_explicit_empty_rule_selection_does_not_reload_every_rule(self):
        result = analyze_protocols(ROOT, {"calls": [], "methods": [], "callEdges": [],
                                          "astEdges": [], "cfgEdges": [], "ddgEdges": []}, rules=[])
        self.assertEqual(0, result["stats"]["semanticRuleCount"])

    def analyze_source(self, source: str, cpg_facts=None):
        work = ROOT / ".test-work"
        work.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work) as temp:
            project = Path(temp)
            (project / "sample.py").write_text(source, encoding="utf-8")
            return analyze_protocols(project, cpg_facts)

    def test_aead_tag_required_only_for_unfinished_authenticated_decrypt(self):
        result = self.analyze_source(
            "from Crypto.Cipher import AES\n"
            "bad = AES.new(key, mode=AES.MODE_GCM)\n"
            "bad.decrypt(data)\n"
            "good = AES.new(key, AES.MODE_GCM)\n"
            "good.decrypt(data)\n"
            "good.verify(tag)\n"
            "cbc = AES.new(key, AES.MODE_CBC, iv=iv)\n"
            "cbc.decrypt(data)\n"
        )
        pending = [f["line"] for f in result["findings"]
                   if f["ruleId"] == "PY-SEM-PYCRYPTODOME-AES-INCOMPLETE"]
        self.assertEqual([2], pending)

    def test_update_material_is_bound_to_receiver_even_with_local_update_function(self):
        result = self.analyze_source(
            "from gmssl import Sm4Cbc\n"
            "def update(k, iv, data):\n"
            "    a = Sm4Cbc(k, iv, True)\n"
            "    b = Sm4Cbc(k, None, True)\n"
            "    a.update(data)\n"
            "    b.update(data)\n"
        )
        missing = [(f["line"], f["message"]) for f in result["findings"]
                   if f["ruleId"].endswith("-REQUIRES")]
        self.assertEqual([(6, "Update 前同一上下文需要已设置的 iv")], missing)

    def test_rule_schema_loads(self):
        rules = load_semantic_rules()
        self.assertGreaterEqual(len(rules), 44)
        self.assertTrue(all("ORDER" in rule and "EVENTS" in rule for rule in rules))

    def test_required_none_parameters_and_optional_aead_data(self):
        result = self.analyze_source(
            "from gmssl import Sm4Cbc\n"
            "from Crypto.Cipher import AES\n"
            "bad = None\n"
            "a = Sm4Cbc(bad, None, True)\n"
            "a.update(None)\n"
            "b = AES.new(key, AES.MODE_GCM)\n"
            "b.encrypt_and_digest(b'')\n"
        )
        nulls=[f for f in result["findings"] if "不能为 None" in f["message"]]
        self.assertEqual([4,4,5],sorted(f["line"] for f in nulls))

    def test_cryptography_pbkdf2_keyword_constraints(self):
        result = self.analyze_source(
            "from cryptography.hazmat.primitives import hashes\n"
            "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\n"
            "kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=16, salt=b'fixed', iterations=1000)\n"
            "kdf.derive(b'password')\n"
        )
        ids = {item["ruleId"] for item in result["findings"]}
        self.assertIn("PY-SEM-CRYPTOGRAPHY-PBKDF2-CONSTRAINT", ids)

    def test_pycryptodome_one_shot_kdf_is_checked(self):
        result = self.analyze_source(
            "from Crypto.Protocol.KDF import PBKDF2\n"
            "from Crypto.Hash import SHA1\n"
            "PBKDF2(b'pw', b'salt', dkLen=16, count=1000, hmac_hash_module=SHA1)\n"
        )
        matches = [item for item in result["findings"] if item["ruleId"].startswith("PY-SEM-PYCRYPTODOME-PBKDF2")]
        self.assertGreaterEqual(len(matches), 2)

    def test_legacy_pycryptodome_cipher_is_forbidden(self):
        result = self.analyze_source(
            "from Crypto.Cipher import DES\n"
            "cipher = DES.new(b'12345678', DES.MODE_ECB)\n"
        )
        self.assertTrue(any(item["ruleId"].startswith("PY-SEM-PYCRYPTODOME-LEGACY-CIPHER") for item in result["findings"]))

    def test_gmssl_sm9_requires_master_initialization(self):
        result = self.analyze_source(
            "from gmssl import *\n"
            "master = Sm9EncMasterKey()\n"
            "master.encrypt(b'key material', 'Alice')\n"
        )
        order = [item for item in result["findings"] if item["ruleId"] == "PY-SEM-GMSSL-SM9-ENC-ORDER"]
        self.assertTrue(order)

    def test_gmssl_zuc_key_and_iv_lengths(self):
        result = self.analyze_source(
            "from gmssl import Zuc\n"
            "z = Zuc(b'short', b'fixed-iv')\n"
            "z.update(b'data')\n"
            "z.finish()\n"
        )
        constraints = [item for item in result["findings"] if item["ruleId"] == "PY-SEM-GMSSL-ZUC-CONSTRAINT"]
        self.assertGreaterEqual(len(constraints), 2)

    def test_safe_gmssl_sm3_protocol(self):
        result = self.analyze_source(
            "from gmssl import *\n"
            "ctx = Sm3()\n"
            "ctx.update(b'data')\n"
            "ctx.digest()\n"
        )
        matches = [item for item in result["findings"] if item["ruleId"].startswith("PY-SEM-GMSSL-SM3")]
        self.assertEqual([], matches)

    def test_intra_update_after_finalize_is_rejected(self):
        result = self.analyze_source(
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            "import os\n"
            "cipher = Cipher(algorithms.AES(os.urandom(32)), modes.CBC(os.urandom(16)))\n"
            "ctx = cipher.encryptor()\n"
            "ctx.finalize()\n"
            "ctx.update(b'data')\n"
        )
        order = [item for item in result["findings"] if item["ruleId"].endswith("-ORDER")]
        self.assertTrue(order)
        self.assertIn("INTRA", order[0]["category"])

    def test_inter_call_order_is_rejected(self):
        result = analyze_protocols(ROOT / "tests" / "fixtures" / "inter_protocol" / "unsafe.py")
        order = [item for item in result["findings"] if item["ruleId"].endswith("-ORDER")]
        self.assertTrue(order)
        self.assertIn("INTER", order[0]["category"])
        self.assertIn("setKey", order[0]["expected"])

    def test_safe_inter_protocol_has_no_order_finding(self):
        result = analyze_protocols(ROOT / "tests" / "fixtures" / "inter_protocol" / "safe.py")
        order = [item for item in result["findings"] if item["ruleId"].endswith("-ORDER")]
        self.assertEqual([], order)

    def test_whitelist_unknown_key_length_is_reported_unproven(self):
        result = self.analyze_source(
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "def use(key, nonce, data):\n"
            "    aead = AESGCM(key)\n"
            "    return aead.encrypt(nonce, data, None)\n"
        )
        unproven = [item for item in result["findings"] if item["ruleId"] == "PY-SEM-CRYPTOGRAPHY-AESGCM-UNPROVEN"]
        self.assertGreaterEqual(len(unproven), 2)
        self.assertTrue(all(item["severity"] == "MEDIUM" for item in unproven))

    def test_sm2_signature_mode_rejects_verify_on_sign_context(self):
        result = self.analyze_source(
            "from gmssl import Sm2Signature, DO_SIGN\n"
            "ctx = Sm2Signature(object(), b'1234567812345678', DO_SIGN)\n"
            "ctx.update(b'message')\n"
            "ctx.verify(b'signature')\n"
        )
        self.assertTrue(any(item["ruleId"] == "PY-SEM-GMSSL-SM2-SIGNATURE-ORDER" for item in result["findings"]))

    def test_sm4_raw_block_requires_exact_block(self):
        result = self.analyze_source(
            "from gmssl import Sm4, DO_ENCRYPT, rand_bytes\n"
            "cipher = Sm4(rand_bytes(16), DO_ENCRYPT)\n"
            "cipher.encrypt(b'short')\n"
        )
        self.assertTrue(any(item["ruleId"] == "PY-SEM-GMSSL-SM4-BLOCK-CONSTRAINT" for item in result["findings"]))

    def test_eea3_profile_rejects_invalid_bearer_and_direction(self):
        result = self.analyze_source(
            "from vendor.zuc import eea3\n"
            "import os\n"
            "eea3(os.urandom(16), 1, 32, 2, 128, b'0123456789abcdef')\n"
        )
        matches = [item for item in result["findings"] if item["ruleId"] == "PY-SEM-ZUC-128-EEA3-PROFILE-CONSTRAINT"]
        self.assertGreaterEqual(len(matches), 2)

    def test_sm9_public_master_cannot_extract_private_key(self):
        result = self.analyze_source(
            "from gmssl import Sm9EncMasterKey\n"
            "master = Sm9EncMasterKey()\n"
            "master.import_public_master_key_pem('enc_mpk.pem')\n"
            "master.extract_key('Alice')\n"
        )
        self.assertTrue(any(item["ruleId"] == "PY-SEM-GMSSL-SM9-ENC-ORDER" for item in result["findings"]))

    def test_requires_rejects_sm2_signature_without_key_predicate(self):
        result = self.analyze_source(
            "from gmssl import Sm2Key, Sm2Signature, DO_SIGN\n"
            "key = Sm2Key()\n"
            "ctx = Sm2Signature(key, b'1234567812345678', DO_SIGN)\n"
            "ctx.update(b'message')\n"
            "ctx.sign()\n"
        )
        self.assertTrue(any(item["ruleId"] == "PY-SEM-GMSSL-SM2-SIGNATURE-REQUIRES" for item in result["findings"]))

    def test_ensures_satisfies_sm2_requires_across_function(self):
        result = self.analyze_source(
            "from gmssl import Sm2Key, Sm2Signature, DO_SIGN\n"
            "def sign_message(key):\n"
            "    ctx = Sm2Signature(key, b'1234567812345678', DO_SIGN)\n"
            "    ctx.update(b'message')\n"
            "    ctx.sign()\n"
            "key = Sm2Key()\n"
            "key.generate_key()\n"
            "sign_message(key)\n"
        )
        requires = [item for item in result["findings"] if "-REQUIRES" in item["ruleId"]]
        self.assertEqual([], requires)
        self.assertGreaterEqual(result["stats"]["requiresSatisfiedCount"], 1)
        self.assertGreaterEqual(result["stats"]["predicateGeneratedCount"], 3)

    def test_sm9_user_key_ensure_satisfies_signature_require(self):
        result = self.analyze_source(
            "from gmssl import Sm9SignMasterKey, Sm9Signature, DO_SIGN\n"
            "master = Sm9SignMasterKey()\n"
            "master.generate_master_key()\n"
            "key = master.extract_key('Alice')\n"
            "ctx = Sm9Signature(DO_SIGN)\n"
            "ctx.update(b'message')\n"
            "ctx.sign(key)\n"
        )
        requires = [item for item in result["findings"] if item["ruleId"] == "PY-SEM-GMSSL-SM9-SIGNATURE-REQUIRES"]
        self.assertEqual([], requires)
        self.assertGreaterEqual(result["stats"]["requiresSatisfiedCount"], 1)

    def test_negates_removes_sm3_predicate_after_reset(self):
        result = self.analyze_source(
            "from gmssl import Sm3\n"
            "ctx = Sm3()\n"
            "ctx.update(b'message')\n"
            "ctx.digest()\n"
            "ctx.reset()\n"
        )
        self.assertGreaterEqual(result["stats"]["predicateGeneratedCount"], 1)
        self.assertGreaterEqual(result["stats"]["predicateNegatedCount"], 1)
        self.assertEqual(0, result["stats"]["activePredicateCount"])

    def test_aead_nonce_reuse_is_rejected(self):
        result = self.analyze_source(
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "import os\n"
            "aead = AESGCM(os.urandom(32))\n"
            "nonce = os.urandom(12)\n"
            "aead.encrypt(nonce, b'one', None)\n"
            "aead.encrypt(nonce, b'two', None)\n"
        )
        findings = [item for item in result["findings"] if "nonce" in item["message"].lower()]
        self.assertTrue(findings)

    def test_field_sensitive_value_flow_rejects_weak_ssl_protocol(self):
        result = self.analyze_source(
            "import ssl\n"
            "class BaseRunner:\n"
            "    def __init__(self, argument):\n"
            "        self.argument = argument\n"
            "obj = BaseRunner(ssl.PROTOCOL_SSLv2)\n"
            "ssl.wrap_socket(object(), ssl_version=obj.argument)\n"
        )
        matches = [item for item in result["findings"] if item["ruleId"] == "PY-SEM-PYTHON-SSL-PROTOCOL-CONSTRAINT"]
        self.assertEqual(1, len(matches))
        self.assertIn("PROTOCOL_SSLv2", matches[0]["actual"])
        self.assertGreaterEqual(result["stats"]["fieldSensitiveReadCount"], 1)

    def test_field_sensitive_crypto_context_detects_order_across_methods(self):
        result = self.analyze_source(
            "from cryptography.hazmat.primitives import hashes\n"
            "class DigestBox:\n"
            "    def __init__(self):\n"
            "        self.ctx = hashes.Hash(hashes.SHA256())\n"
            "    def finish(self):\n"
            "        self.ctx.finalize()\n"
            "    def append(self, data):\n"
            "        self.ctx.update(data)\n"
            "box = DigestBox()\n"
            "box.finish()\n"
            "box.append(b'late')\n"
        )
        matches = [item for item in result["findings"] if item["ruleId"] == "PY-SEM-CRYPTOGRAPHY-HASH-ORDER"]
        self.assertEqual(1, len(matches))
        self.assertIn("INTER", matches[0]["category"])
        self.assertGreaterEqual(result["stats"]["fieldObjectCount"], 1)

    def test_field_sensitive_objects_do_not_share_crypto_state(self):
        result = self.analyze_source(
            "from cryptography.hazmat.primitives import hashes\n"
            "class DigestBox:\n"
            "    def __init__(self):\n"
            "        self.ctx = hashes.Hash(hashes.SHA256())\n"
            "    def finish(self):\n"
            "        self.ctx.finalize()\n"
            "    def append(self, data):\n"
            "        self.ctx.update(data)\n"
            "first = DigestBox()\n"
            "second = DigestBox()\n"
            "first.finish()\n"
            "second.append(b'ok')\n"
            "second.finish()\n"
        )
        matches = [item for item in result["findings"] if item["ruleId"].endswith("-ORDER")]
        self.assertEqual([], matches)
        self.assertGreaterEqual(result["stats"]["heapObjectCount"], 2)

    def test_non_commercial_pycryptodome_order_is_enforced(self):
        result = self.analyze_source(
            "from Crypto.Hash import HMAC, SHA256\n"
            "from Crypto.Random import get_random_bytes\n"
            "mac = HMAC.new(get_random_bytes(32), digestmod=SHA256)\n"
            "mac.digest()\n"
            "mac.update(b'after-final')\n"
        )
        matches = [item for item in result["findings"] if item["ruleId"] == "PY-SEM-PYCRYPTODOME-HMAC-ORDER"]
        self.assertEqual(1, len(matches))

    def test_order_inside_augmented_assignment_is_enforced(self):
        result = self.analyze_source(
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            "import os\n"
            "cipher = Cipher(algorithms.AES(os.urandom(32)), modes.CBC(os.urandom(16)))\n"
            "ctx = cipher.encryptor()\n"
            "data = ctx.finalize()\n"
            "data += ctx.update(b'late')\n"
        )
        self.assertTrue(any(item["ruleId"] == "PY-SEM-CRYPTOGRAPHY-CONTEXT-ORDER" for item in result["findings"]))

    def test_local_class_field_value_reaches_crypto_constraint(self):
        result = self.analyze_source(
            "from Crypto.Cipher import AES\n"
            "import os\n"
            "def encrypt(data):\n"
            "    class Options:\n"
            "        def __init__(self, nonce):\n"
            "            self.nonce = nonce\n"
            "    options = Options(b'fixed-nonce!')\n"
            "    cipher = AES.new(os.urandom(16), AES.MODE_GCM, nonce=options.nonce)\n"
            "    return cipher.encrypt_and_digest(data)\n"
        )
        matches = [item for item in result["findings"] if item["ruleId"] == "PY-SEM-PYCRYPTODOME-AES-CONSTRAINT"]
        self.assertTrue(any("nonce" in item["message"].lower() for item in matches))
        self.assertGreaterEqual(result["stats"]["fieldSensitiveReadCount"], 1)

    def test_factory_returned_protocol_object_flows_across_functions(self):
        result = self.analyze_source(
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            "import os\n"
            "def make_context():\n"
            "    cipher = Cipher(algorithms.AES(os.urandom(32)), modes.CBC(os.urandom(16)))\n"
            "    return cipher.encryptor()\n"
            "def finish(context):\n"
            "    context.finalize()\n"
            "def consume(context):\n"
            "    context.update(b'late')\n"
            "ctx = make_context()\n"
            "finish(ctx)\n"
            "consume(ctx)\n"
        )
        matches = [item for item in result["findings"] if item["ruleId"] == "PY-SEM-CRYPTOGRAPHY-CONTEXT-ORDER"]
        self.assertEqual(1, len(matches))
        self.assertIn("INTER", matches[0]["category"])
        self.assertGreaterEqual(result["stats"]["returnObjectPropagationCount"], 1)

    def test_multilevel_field_protocol_object_flows_across_functions(self):
        result = self.analyze_source(
            "from cryptography.hazmat.primitives import hashes\n"
            "class Inner:\n"
            "    def __init__(self):\n"
            "        self.ctx = hashes.Hash(hashes.SHA256())\n"
            "class Outer:\n"
            "    def __init__(self):\n"
            "        self.inner = Inner()\n"
            "def finish(box):\n"
            "    box.inner.ctx.finalize()\n"
            "def append(box):\n"
            "    box.inner.ctx.update(b'late')\n"
            "holder = Outer()\n"
            "finish(holder)\n"
            "append(holder)\n"
        )
        matches = [item for item in result["findings"] if item["ruleId"] == "PY-SEM-CRYPTOGRAPHY-HASH-ORDER"]
        self.assertEqual(1, len(matches))
        self.assertIn("INTER", matches[0]["category"])
        self.assertGreaterEqual(result["stats"]["fieldObjectCount"], 2)

    def test_factory_allocations_at_different_callsites_are_isolated(self):
        result = self.analyze_source(
            "from cryptography.hazmat.primitives import hashes\n"
            "def make():\n"
            "    return hashes.Hash(hashes.SHA256())\n"
            "first = make()\n"
            "second = make()\n"
            "first.finalize()\n"
            "second.update(b'ok')\n"
            "second.finalize()\n"
        )
        order = [item for item in result["findings"] if item["ruleId"].endswith("-ORDER")]
        self.assertEqual([], order)
        self.assertGreaterEqual(result["stats"]["protocolObjectCount"], 2)

    def test_joern_field_def_use_reaches_fixed_iv_constraint(self):
        source = (
            "from Crypto.Cipher import AES\n"
            "import os\n"
            "class Options:\n"
            "    def __init__(self, iv):\n"
            "        self.iv = iv\n"
            "box = Options(b'0000000000000000')\n"
            "cipher = AES.new(os.urandom(16), AES.MODE_CBC, iv=box.iv)\n"
        )
        cpg_facts = {
            "calls": [
                {"id": "10", "name": "<operator>.fieldAccess", "code": "self.iv", "line": 5,
                 "caller": ":<module>.Options.__init__", "file": "sample.py", "arguments": []},
                {"id": "11", "name": "<operator>.assignment", "code": "self.iv = iv", "line": 5,
                 "caller": ":<module>.Options.__init__", "file": "sample.py",
                 "arguments": [{"index": 1, "code": "self.iv"}, {"index": 2, "code": "iv"}]},
                {"id": "20", "name": "Options", "code": "Options(b'0000000000000000')", "line": 6,
                 "caller": ":<module>", "file": "sample.py", "arguments": []},
                {"id": "30", "name": "<operator>.fieldAccess", "code": "box.iv", "line": 7,
                 "caller": ":<module>", "file": "sample.py", "arguments": []},
                {"id": "31", "name": "new", "code": "AES.new(os.urandom(16), AES.MODE_CBC, iv=box.iv)",
                 "line": 7, "caller": ":<module>", "file": "sample.py", "arguments": []},
            ],
            "callEdges": [], "astEdges": [], "cfgEdges": [], "ddgEdges": [],
        }
        result = self.analyze_source(source, cpg_facts)
        matches = [
            item for item in result["findings"]
            if item["ruleId"] == "PY-SEM-PYCRYPTODOME-AES-CONSTRAINT"
            and "IV不得硬编码" in item["message"]
        ]
        self.assertEqual(1, len(matches))
        self.assertIn("CPG-FIELD-DEFUSE", matches[0]["actual"])
        self.assertTrue(any("CPG字段def-use" in step for step in matches[0]["dataFlow"]))
        self.assertEqual(1, result["stats"]["cpgFieldDefUseCount"])


if __name__ == "__main__":
    unittest.main()
