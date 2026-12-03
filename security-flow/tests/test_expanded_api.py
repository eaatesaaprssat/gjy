import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'security-flow'))
from flow_engine import analyze_security_flows, _matches
from rule_loader import load_flow_rules, matching_rule_ids
from test_flow_engine import call


class ExpandedApiTests(unittest.TestCase):
    def test_anchored_api_matches_canonical_name(self):
        self.assertTrue(_matches({'api':'^EVP_EncryptUpdate$'},call(1,1,'EVP_EncryptUpdate','encrypt(ctx)')))
        self.assertFalse(_matches({'api':'^EVP_EncryptUpdate$'},call(1,1,'EVP_DecryptUpdate','decrypt(ctx)')))
    def test_all_flow_regex_and_argument_models_are_valid(self):
        for folder in ('java-analyzer', 'python-analyzer', 'c-cpp-analyzer'):
            rules = load_flow_rules([ROOT / folder / 'rules'])
            self.assertEqual(len(rules), len({r['ID'] for r in rules}))
            for rule in rules:
                for expression in rule.get('IMPORTS', []):
                    re.compile(expression)
                for events in rule['EVENTS'].values():
                    for event in events:
                        re.compile(event['api'])
                        if 'inputArgumentIndex' in event:
                            self.assertIn('outputArgumentIndex', event)

    def test_cloud_api_import_sink_and_safe_unsafe_dataflow(self):
        cases = [('java-analyzer','software.amazon.awssdk.services.s3.S3Client', 'S3Client.putObject'),
                 ('python-analyzer','boto3', 's3.put_object'),
                 ('c-cpp-analyzer','azure/storage/blobs.hpp', 'BlockBlobClient.UploadFrom')]
        for folder, imported, api in cases:
            rule = json.loads((ROOT / folder / 'rules/data_protection/object_storage.flow.json').read_text())
            self.assertIn(rule['ID'], matching_rule_ids([imported], [rule]))
            facts = {'calls': [call(1,1,'getParameter','getParameter("secret")'),
                               call(3,3,api,api+'(secret)')], 'ddgEdges': [{'source':'1','target':'3'}]}
            # A synthetic source isolates sink/protection semantics from frontend typing.
            rule['EVENTS']['SOURCES'] = [{'api':'getParameter'}]
            self.assertEqual(1, len(analyze_security_flows(facts,[rule])['findings']))
            rule['EVENTS']['PROTECTORS'] = [{'api':'encrypt', 'ensures':'confidential'}]
            facts['calls'].insert(1,call(2,2,'encrypt','encrypt(secret)'))
            facts['ddgEdges'] = [{'source':'1','target':'2'}, {'source':'2','target':'3'}]
            self.assertEqual([],analyze_security_flows(facts,[rule])['findings'])
            rule['EVENTS']['PROTECTORS'][0]['ensures'] = 'integrity'
            self.assertEqual(1,len(analyze_security_flows(facts,[rule])['findings']))

    def test_c_buffer_protector_uses_input_and_output_not_context(self):
        rule = {'ID':'BUFFER', 'CATEGORY':'DATA_PROTECTION', 'EVENTS':{
            'SOURCES':[{'api':'readSecret'}], 'PROTECTORS':[{'api':'EVP_EncryptUpdate',
              'inputArgumentIndex':4,'outputArgumentIndex':2,'ensures':'confidential'}],
            'SINKS':[{'api':'UploadFrom','requires':['confidential']} ]}}
        protector=call(2,2,'EVP_EncryptUpdate','EVP_EncryptUpdate(ctx,out,n,in,len)')
        protector['arguments']=[{'id':'ctx','index':1},{'id':'out','index':2},{'id':'in','index':4}]
        facts={'calls':[call(1,1,'readSecret','secret=readSecret()'), protector,
                        call(3,3,'UploadFrom','UploadFrom(out)')],
               'ddgEdges':[{'source':'1','target':'in'},{'source':'out','target':'3'}]}
        self.assertEqual([],analyze_security_flows(facts,[rule])['findings'])
        facts['ddgEdges']=[{'source':'1','target':'ctx'},{'source':'ctx','target':'3'}]
        self.assertEqual(1,len(analyze_security_flows(facts,[rule])['findings']))

    def test_mac_signatures_are_not_confidentiality_protectors(self):
        for folder in ('java-analyzer','python-analyzer','c-cpp-analyzer'):
            rules=load_flow_rules([ROOT/folder/'rules/data_protection'])
            for rule in rules:
                for event in rule['EVENTS'].get('PROTECTORS',[]):
                    for api in ('Mac.doFinal','Signature.sign','hmac.digest','HMAC_Final','EVP_DigestSignFinal'):
                        self.assertFalse(re.search(event['api'],api,re.I), (rule['ID'],api))

    def test_unchecked_authentication_return_does_not_establish_identity(self):
        rule={'ID':'AUTH-RESULT','CATEGORY':'AUTHENTICATION','EVENTS':{
            'VERIFIERS':[{'api':'check_password','factor':'PASSWORD','strength':2,'resultMustBeChecked':True}],
            'SUCCESS':[{'api':'create_session'}]}}
        facts={'calls':[call(1,1,'check_password','check_password(raw,hash)'),
                        call(2,2,'create_session','create_session()')],
               'cfgEdges':[{'source':'1','target':'2'}]}
        result=analyze_security_flows(facts,[rule])
        self.assertEqual('AUTH-RESULT-RESULT-UNPROVEN',result['findings'][0]['ruleId'])
