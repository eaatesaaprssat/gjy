import unittest
import tempfile
from pathlib import Path

from dsl import load_rules
from semantic_engine import analyze_protocols
from source_filter import filter_sources


ROOT = Path(__file__).resolve().parents[1]


def call(node_id, line, name, code, caller="main", arguments=None, file="sample.c"):
    return {
        "id": str(node_id), "line": line, "column": 1, "name": name, "code": code,
        "caller": caller, "file": file,
        "arguments": [
            {"index": index + 1, "code": value, "line": line}
            for index, value in enumerate(arguments or [])
        ],
    }


def facts(calls, methods=None, parameters=None, call_edges=None, ast_edges=None):
    return {
        "methods": methods or [{"name": "main", "fullName": "main", "file": "sample.c", "line": 1}],
        "parameters": parameters or [], "calls": calls, "callEdges": call_edges or [],
        "astEdges": ast_edges or [], "cfgEdges": [], "ddgEdges": [], "literals": [], "identifiers": [],
    }


class CppAnalyzerTest(unittest.TestCase):
    def test_aes_key_completion_requires_use_of_the_same_object(self):
        for receiver in (None, "&other", "&ak"):
            with self.subTest(receiver=receiver):
                calls = [call(1, 38, "AES_set_encrypt_key", "set key",
                              arguments=["key16", "128", "&ak"])]
                if receiver is not None:
                    calls.append(call(2, 39, "AES_encrypt", "encrypt block",
                                      arguments=["in", "out", receiver]))
                findings = analyze_protocols(ROOT, facts(calls), ROOT / "rules")["findings"]
                unfinished = [f["line"] for f in findings
                              if f["ruleId"] == "CPP-OPENSSL-LOWLEVEL-AES-INCOMPLETE"]
                self.assertEqual([] if receiver == "&ak" else [38], unfinished)
                if receiver == "&ak":
                    review = next(f for f in findings if f["ruleId"] == "CPP-OPENSSL-LOWLEVEL-AES-REVIEW")
                    self.assertIn("sample.c:38 setKey -> READY", review["dataFlow"])
                    self.assertIn("sample.c:39 block -> USED", review["dataFlow"])

    def test_streaming_verify_can_continue_but_one_shot_requires_reinit(self):
        for streaming in (True, False):
            final = "EVP_DigestVerifyFinal" if streaming else "EVP_DigestVerify"
            calls = [call(1,1,"EVP_DigestVerifyInit","init",arguments=["ctx","NULL","EVP_sha256()","NULL","key"]),
                     call(2,2,final,"verify",arguments=["ctx","sig","32","data","16"]),
                     call(3,3,"EVP_DigestVerifyUpdate","update",arguments=["ctx","data","16"])]
            result = analyze_protocols(ROOT, facts(calls), ROOT / "rules")
            errors = [f for f in result["findings"] if f["ruleId"] == "CPP-OPENSSL-DIGEST-VERIFY-ORDER"]
            self.assertEqual(0 if streaming else 1,len(errors))

    def test_verify_null_key_reuse_and_reset_follow_predicates(self):
        for reset in (False, True):
            calls = [call(1,1,"EVP_DigestVerifyInit","init",arguments=["ctx","NULL","EVP_sha256()","NULL","key"]),
                     call(2,2,"EVP_DigestVerifyFinal","verify",arguments=["ctx","sig","32"])]
            if reset: calls.append(call(3,3,"EVP_MD_CTX_reset","reset",arguments=["ctx"]))
            calls.append(call(4,4,"EVP_DigestVerifyInit_ex","reuse",arguments=["ctx","NULL","NULL","NULL","NULL","NULL","NULL"]))
            result = analyze_protocols(ROOT, facts(calls), ROOT / "rules")
            errors = [f for f in result["findings"] if f["ruleId"] == "CPP-OPENSSL-DIGEST-VERIFY-PREDICATE"]
            self.assertEqual(1 if reset else 0,len(errors))

    def test_hmac_reset_invalidates_key_and_digest_predicates(self):
        calls = [
            call(1,1,"<operator>.assignment","ctx = HMAC_CTX_new()",arguments=["ctx","HMAC_CTX_new()"]),
            call(2,1,"HMAC_CTX_new","HMAC_CTX_new()"),
            call(3,2,"HMAC_Init_ex","init",arguments=["ctx","key","32","EVP_sha256()","NULL"]),
            call(4,3,"HMAC_Update","valid",arguments=["ctx","data","16"]),
            call(5,4,"HMAC_CTX_reset","reset",arguments=["ctx"]),
            call(6,5,"HMAC_Init_ex","reuse",arguments=["ctx","NULL","0","NULL","NULL"]),
            call(7,6,"HMAC_Update","invalid",arguments=["ctx","data","16"]),
        ]
        result = analyze_protocols(ROOT, facts(calls), ROOT / "rules")
        missing = [(f["line"], f["actual"]) for f in result["findings"]
                   if f["ruleId"] == "CPP-OPENSSL-HMAC-PREDICATE"]
        self.assertCountEqual([(6,"缺少 key"),(6,"缺少 digest")], missing)

    def test_mac_use_after_free_is_invalid(self):
        calls = [
            call(1,1,"<operator>.assignment","ctx = EVP_MAC_CTX_new(mac)",arguments=["ctx","EVP_MAC_CTX_new(mac)"]),
            call(2,1,"EVP_MAC_CTX_new","EVP_MAC_CTX_new(mac)",arguments=["mac"]),
            call(3,2,"EVP_MAC_init","init",arguments=["ctx","key","32","NULL"]),
            call(4,3,"EVP_MAC_CTX_free","free",arguments=["ctx"]),
            call(5,4,"EVP_MAC_update","bad",arguments=["ctx","data","16"]),
        ]
        result = analyze_protocols(ROOT, facts(calls), ROOT / "rules")
        self.assertTrue(any(f["line"] == 4 and f["ruleId"] == "CPP-OPENSSL-EVP-MAC-ORDER"
                            for f in result["findings"]))

    def test_explicit_empty_rule_selection_does_not_reload_every_rule(self):
        result = analyze_protocols(ROOT, facts([]), ROOT / "rules", rules=[])
        self.assertEqual(0, result["stats"]["dslRuleCount"])

    def test_lowlevel_rsa_padding_and_size(self):
        calls = [
            call(1, 1, "RSA_public_encrypt", "encrypt", arguments=["n", "in", "out", "rsa", "RSA_NO_PADDING"]),
            call(2, 2, "RSA_public_encrypt", "encrypt", arguments=["n", "in", "out", "rsa", "RSA_PKCS1_OAEP_PADDING"]),
            call(3, 3, "RSA_generate_key_ex", "keygen", arguments=["rsa", "512", "e", "NULL"]),
            call(4, 4, "RSA_generate_key_ex", "keygen", arguments=["rsa", "3072", "e", "NULL"]),
        ]
        result = analyze_protocols(ROOT, facts(calls), ROOT / "rules")
        self.assertEqual([1, 3], sorted(f["line"] for f in result["findings"]
                         if f["ruleId"] == "CPP-OPENSSL-LOWLEVEL-RSA-CONSTRAINT"))

    def test_evp_update_requires_material_on_the_same_context(self):
        for staged in (False, True):
            calls = [
                call(1, 1, "<operator>.assignment", "ctx = EVP_CIPHER_CTX_new()", arguments=["ctx", "EVP_CIPHER_CTX_new()"]),
                call(2, 1, "EVP_CIPHER_CTX_new", "EVP_CIPHER_CTX_new()"),
                call(3, 2, "EVP_EncryptInit_ex", "init", arguments=["ctx", "EVP_aes_128_cbc()", "NULL", "<unknown> NULL", "NULL"]),
                call(4, 3, "EVP_EncryptInit_ex", "supply", arguments=["ctx" if staged else "other", "NULL", "NULL", "key", "iv"]),
                call(5, 4, "EVP_EncryptUpdate", "update", arguments=["ctx", "out", "&n", "in", "16"]),
            ]
            result = analyze_protocols(ROOT, facts(calls), ROOT / "rules")
            missing = [f["actual"] for f in result["findings"] if f["ruleId"].endswith("-PREDICATE")]
            self.assertCountEqual([] if staged else ["缺少 key", "缺少 iv"], missing)

    def test_dsl_rules_load(self):
        rules = load_rules(ROOT / "rules")
        self.assertGreaterEqual(len(rules), 13)
        self.assertTrue(all(rule["EVENTS"] and rule["ORDER"]["transitions"] for rule in rules))
        self.assertTrue(all(rule["IMPORTS"] for rule in rules))

    def test_required_rsa_key_null_forms_and_aliases(self):
        nulls = ["NULL", "nullptr", "0", "0L", "(RSA *)0", "<unknown> NULL", "static_cast<RSA*>(nullptr)"]
        for null in nulls:
            with self.subTest(null=null):
                calls = [call(1, 1, "<operator>.assignment", "bad = " + null, arguments=["bad", null]),
                         call(2, 2, "RSA_public_encrypt", "encrypt", arguments=["16", "in", "out", "bad", "RSA_PKCS1_OAEP_PADDING"])]
                result = analyze_protocols(ROOT, facts(calls), ROOT / "rules")
                self.assertTrue(any(f["line"] == 2 and f["message"] == "RSA公钥对象不能为NULL" for f in result["findings"]))
        calls = [call(1,1,"RSA_public_encrypt","encrypt",arguments=["16","in","out","NOT_NULL_KEY","RSA_PKCS1_OAEP_PADDING"])]
        self.assertFalse(any("不能为NULL" in f["message"] for f in analyze_protocols(ROOT,facts(calls),ROOT / "rules")["findings"]))

    def test_null_length_query_and_zero_length_update_are_allowed(self):
        calls = [call(1,1,"<operator>.assignment","ctx = EVP_CIPHER_CTX_new()",arguments=["ctx","EVP_CIPHER_CTX_new()"]),
                 call(2,1,"EVP_CIPHER_CTX_new","new()"),
                 call(3,2,"EVP_EncryptInit_ex","init",arguments=["ctx","EVP_aes_128_ecb()","NULL","key","NULL"]),
                 call(4,3,"<operator>.assignment","n = 0",arguments=["n","0"]),
                 call(5,4,"EVP_EncryptUpdate","empty",arguments=["ctx","out","&n","NULL","0"]),
                 call(6,5,"EVP_EncryptUpdate","bad",arguments=["ctx","out","&n","NULL","16"]),
                 call(7,6,"EVP_PKEY_encrypt","query",arguments=["pctx","NULL","&n","input","16"]),
                 call(8,7,"EVP_EncryptUpdate","ccm length announcement",arguments=["ctx","NULL","&n","NULL","16"])]
        rows=analyze_protocols(ROOT,facts(calls),ROOT / "rules")["findings"]
        missing=[f for f in rows if "不能为NULL" in f["message"]]
        self.assertEqual([5],[f["line"] for f in missing])

    def test_include_filter_selects_only_rules_for_matching_headers(self):
        rules = load_rules(ROOT / "rules")
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            root = Path(directory)
            evp = root / "evp.c"
            aes = root / "aes.c"
            plain = root / "plain.c"
            evp.write_text("#include <openssl/evp.h>\n", encoding="utf-8")
            aes.write_text("#include <openssl/aes.h>\n", encoding="utf-8")
            plain.write_text("#include <stdio.h>\n", encoding="utf-8")
            result = filter_sources(root, [evp, aes, plain], rules)
            evp_ids = set(result["fileRules"][str(evp)])
            aes_ids = set(result["fileRules"][str(aes)])
            self.assertIn("CPP-OPENSSL-EVP-CIPHER", evp_ids)
            self.assertNotIn("CPP-OPENSSL-HMAC", evp_ids)
            self.assertEqual({"CPP-OPENSSL-LOWLEVEL-AES"}, aes_ids)
            self.assertNotIn(str(plain), result["fileRules"])

    def test_openssl_alias_order_and_hardcoded_material(self):
        calls = [
            call(1, 2, "<operator>.assignment", 'key[16] = "0123456789abcdef"', "sample.c:<global>",
                 ['key[16]', '"0123456789abcdef"']),
            call(2, 3, "<operator>.assignment", 'iv[16] = "0000000000000000"', "sample.c:<global>",
                 ['iv[16]', '"0000000000000000"']),
            call(10, 5, "<operator>.assignment", "holder.ctx = EVP_CIPHER_CTX_new()", arguments=["holder.ctx", "EVP_CIPHER_CTX_new()"]),
            call(11, 5, "EVP_CIPHER_CTX_new", "EVP_CIPHER_CTX_new()"),
            call(12, 6, "<operator>.assignment", "alias = holder.ctx", arguments=["alias", "holder.ctx"]),
            call(13, 7, "EVP_EncryptUpdate", "EVP_EncryptUpdate(alias,...)", arguments=["alias", "out", "out_len", "in", "16"]),
            call(14, 8, "EVP_EncryptInit_ex", "EVP_EncryptInit_ex(alias,...)",
                 arguments=["alias", "EVP_aes_128_cbc()", "NULL", "key", "iv"]),
            call(15, 9, "EVP_EncryptFinal_ex", "EVP_EncryptFinal_ex(alias,...)", arguments=["alias", "out", "out_len"]),
            call(16, 10, "EVP_CIPHER_CTX_free", "EVP_CIPHER_CTX_free(alias)", arguments=["alias"]),
        ]
        result = analyze_protocols(ROOT, facts(calls), ROOT / "rules")
        ids = [item["ruleId"] for item in result["findings"]]
        self.assertIn("CPP-OPENSSL-EVP-CIPHER-ORDER", ids)
        constraints = [item for item in result["findings"] if item["ruleId"].endswith("-CONSTRAINT")]
        self.assertGreaterEqual(len(constraints), 2)
        self.assertGreater(result["stats"]["aliasResolutionCount"], 0)

    def test_interprocedural_object_state_is_preserved(self):
        methods = [
            {"name": "main", "fullName": "main", "file": "sample.c", "line": 1},
            {"name": "consume", "fullName": "consume", "file": "sample.c", "line": 10},
        ]
        parameters = [{"name": "ctx", "code": "EVP_CIPHER_CTX *ctx", "index": 1, "method": "consume", "file": "sample.c", "line": 10}]
        calls = [
            call(20, 2, "<operator>.assignment", "ctx = EVP_CIPHER_CTX_new()", arguments=["ctx", "EVP_CIPHER_CTX_new()"]),
            call(21, 2, "EVP_CIPHER_CTX_new", "EVP_CIPHER_CTX_new()"),
            call(22, 3, "consume", "consume(ctx)", arguments=["ctx"]),
            call(30, 11, "EVP_EncryptUpdate", "EVP_EncryptUpdate(ctx,...)", "consume",
                 ["ctx", "out", "out_len", "in", "16"]),
        ]
        edges = [{"callId": "22", "caller": "main", "callee": "consume", "file": "sample.c", "line": 3}]
        result = analyze_protocols(ROOT, facts(calls, methods, parameters, edges), ROOT / "rules")
        order = [item for item in result["findings"] if item["ruleId"] == "CPP-OPENSSL-EVP-CIPHER-ORDER"]
        self.assertEqual(1, len(order))
        self.assertEqual("CPG协议-INTER", order[0]["category"])

    def test_gmssl_sm3_update_before_init_is_rejected(self):
        calls = [
            call(40, 3, "sm3_update", "sm3_update(&ctx, data, 16)", arguments=["&ctx", "data", "16"]),
            call(41, 4, "sm3_init", "sm3_init(&ctx)", arguments=["&ctx"]),
            call(42, 5, "sm3_finish", "sm3_finish(&ctx, out)", arguments=["&ctx", "out"]),
        ]
        result = analyze_protocols(ROOT, facts(calls), ROOT / "rules")
        self.assertTrue(any(item["ruleId"] == "CPP-GMSSL-SM3-ORDER" for item in result["findings"]))

    def test_secure_random_openssl_sequence_is_safe(self):
        calls = [
            call(50, 2, "RAND_priv_bytes", "RAND_priv_bytes(key, 32)", arguments=["key", "32"]),
            call(51, 3, "RAND_bytes", "RAND_bytes(iv, 12)", arguments=["iv", "12"]),
            call(52, 4, "<operator>.assignment", "ctx = EVP_CIPHER_CTX_new()", arguments=["ctx", "EVP_CIPHER_CTX_new()"]),
            call(53, 4, "EVP_CIPHER_CTX_new", "EVP_CIPHER_CTX_new()"),
            call(54, 5, "EVP_EncryptInit_ex", "EVP_EncryptInit_ex(ctx,...)",
                 arguments=["ctx", "EVP_aes_256_gcm()", "NULL", "key", "iv"]),
            call(55, 6, "EVP_EncryptUpdate", "EVP_EncryptUpdate(ctx,...)", arguments=["ctx", "out", "out_len", "in", "16"]),
            call(56, 7, "EVP_EncryptFinal_ex", "EVP_EncryptFinal_ex(ctx,...)", arguments=["ctx", "out", "out_len"]),
            call(57, 8, "EVP_CIPHER_CTX_free", "EVP_CIPHER_CTX_free(ctx)", arguments=["ctx"]),
        ]
        checked = [{"source": str(1000 + node), "target": str(node), "sourceLabel": "CONTROL_STRUCTURE",
                    "sourceName": "IF", "sourceCode": "if (crypto_call() != 1) return -1;"}
                   for node in (50, 51, 54, 55, 56)]
        result = analyze_protocols(ROOT, facts(calls, ast_edges=checked), ROOT / "rules")
        openssl = [item for item in result["findings"] if item["ruleId"].startswith("CPP-OPENSSL-EVP-CIPHER")]
        self.assertEqual([], openssl)

    def test_rsa_encrypt_is_not_misclassified_as_key_generation(self):
        calls = [
            call(60, 2, "<operator>.assignment", "ctx = EVP_PKEY_CTX_new(key, NULL)",
                 arguments=["ctx", "EVP_PKEY_CTX_new(key, NULL)"]),
            call(61, 2, "EVP_PKEY_CTX_new", "EVP_PKEY_CTX_new(key, NULL)", arguments=["key", "NULL"]),
            call(62, 3, "EVP_PKEY_encrypt_init", "EVP_PKEY_encrypt_init(ctx)", arguments=["ctx"]),
            call(63, 4, "EVP_PKEY_CTX_set_rsa_padding", "EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING)",
                 arguments=["ctx", "RSA_PKCS1_PADDING"]),
            call(64, 5, "EVP_PKEY_encrypt", "EVP_PKEY_encrypt(ctx, out, out_len, in, in_len)",
                 arguments=["ctx", "out", "out_len", "in", "in_len"]),
            call(65, 6, "EVP_PKEY_CTX_free", "EVP_PKEY_CTX_free(ctx)", arguments=["ctx"]),
        ]
        result = analyze_protocols(ROOT, facts(calls), ROOT / "rules")
        ids = [item["ruleId"] for item in result["findings"]]
        self.assertIn("CPP-OPENSSL-RSA-ENCRYPT-CONSTRAINT", ids)
        self.assertFalse(any(item.startswith("CPP-OPENSSL-RSA-KEYGEN") for item in ids))

    def test_digest_sign_has_own_protocol_and_detects_double_hash(self):
        calls = [
            call(70, 2, "<operator>.assignment", "ctx = EVP_MD_CTX_new()", arguments=["ctx", "EVP_MD_CTX_new()"]),
            call(71, 2, "EVP_MD_CTX_new", "EVP_MD_CTX_new()"),
            call(72, 3, "EVP_DigestSignInit", "EVP_DigestSignInit(ctx, NULL, EVP_sm3(), NULL, key)",
                 arguments=["ctx", "NULL", "EVP_sm3()", "NULL", "key"]),
            call(73, 4, "EVP_DigestSignUpdate", "EVP_DigestSignUpdate(ctx, digest, 32)",
                 arguments=["ctx", "digest", "32"]),
            call(74, 5, "EVP_DigestSignFinal", "EVP_DigestSignFinal(ctx, sig, sig_len)",
                 arguments=["ctx", "sig", "sig_len"]),
            call(75, 6, "EVP_MD_CTX_free", "EVP_MD_CTX_free(ctx)", arguments=["ctx"]),
        ]
        result = analyze_protocols(ROOT, facts(calls), ROOT / "rules")
        ids = [item["ruleId"] for item in result["findings"]]
        self.assertIn("CPP-OPENSSL-DIGEST-SIGN-CONSTRAINT", ids)
        self.assertNotIn("CPP-OPENSSL-DIGEST-INCOMPLETE", ids)


if __name__ == "__main__":
    unittest.main()
