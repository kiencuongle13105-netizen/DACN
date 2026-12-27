import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from agent.autostart import load_config
from agent.bo_nao_ai import BoNaoAIAgent
from agent.local_model import LocalModel
from agent.q5_model import NAME, FILE, ROOT, MergedQ5, chatml
from agent.two_stage import TwoStageController

class Q5Integration(unittest.TestCase):
    def setUp(self):
        self.cfg = load_config(ROOT/'config/agent_v41_q5.json')
        self.ai = BoNaoAIAgent(model=NAME, base_model=FILE, offline=True)

    def test_default_separate(self):
        self.assertEqual(self.cfg['response_mode'], 'CONTROLLED_RESPONSE')
        self.assertIs(type(BoNaoAIAgent().backend), LocalModel)
        self.assertIsNone(self.ai.backend.lora_path)
        self.assertEqual(load_config(ROOT/'config/agent.json')['model'],'DACN-SLM-1.5B-v3')
        with self.assertRaises(ValueError):
            BoNaoAIAgent(base_model=FILE)

    def test_reject_unsafe_profile(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'agent.json'
            for change in (dict(offline=False),dict(base_model='other.gguf'),
                           dict(lora_path='other'),dict(response_mode='OWNED_CHILD_LAB')):
                p.write_text(json.dumps(dict(self.cfg,**change)))
                with self.assertRaises(ValueError):
                    load_config(p)

    @patch('llama_cpp.Llama')
    def test_native_options(self, native):
        model=native.return_value
        model.token_eos.return_value=151645
        model.tokenize.return_value=[4]
        model.create_completion.return_value={'choices':[{'text':'{"classification":"BENIGN"}'}]}
        b=self.ai.backend
        with patch.object(b,'_weights',return_value={}):
            with b:
                b.generate([dict(role='user',content='hello')],time.monotonic()+5)
                with self.assertRaises(ValueError):
                    b.complete([0]*993)
        native.assert_called_once()
        self.assertNotIn('lora_path', native.call_args.kwargs)
        self.assertEqual(native.call_args.kwargs['n_gpu_layers'],0)
        self.assertEqual(native.call_args.kwargs['n_ctx'],1024)
        self.assertEqual(model.create_completion.call_args.kwargs['max_tokens'],32)
        self.assertIsNone(model.create_completion.call_args.kwargs['grammar'])
        model.close.assert_called_once()

    def test_order_no_label_leak(self):
        with patch.object(self.ai.backend,'generate',return_value='{"classification":"BENIGN"}') as gen:
            r=self.ai.phan_tich_su_kien(dict(event_id=1,image='x',command_line='text',label='SECRET_META'))
        messages=gen.call_args_list[0].args[0]
        self.assertNotIn('SECRET_META',chatml(messages))
        event=json.loads(messages[1]['content'].split('<telemetry>')[1].split('</telemetry>')[0])['event']
        self.assertEqual(list(event),['event_id','image','parent_image','command_line','corroborating_status','script_block_count'])
        self.assertNotIn('trained_recommendations',r)
        self.assertNotIn('confidence',r)

    def test_react_tool(self):
        # When corroborating evidence exists, Q5 planner selects event_correlation.
        with patch.object(self.ai.backend,'generate',side_effect=[
            '{"classification":"SUSPICIOUS"}','{"tool":"event_correlation"}','{"classification":"UNKNOWN"}'
        ]), patch('agent.bo_nao_ai.observe',return_value={'status':'ok','events':[{'event_id':13}]}) as tool:
            result=self.ai.phan_tich_su_kien(dict(
                event_id=1, command_line='text',
                corroborating_events=[dict(event_id=13, record_id='99', target='HKCU\\Run', correlation='SAME_SYSMON_PROCESSGUID')],
            ))
        tool.assert_called_once()
        self.assertEqual(result['classification'],'UNKNOWN')
        self.assertEqual(result['inference_calls'],3)
        self.assertFalse(result['is_threat'])

    def test_react_skips_empty_echo(self):
        # When no new evidence or live process exists, Q5 skips redundant empty tool calls.
        with patch.object(self.ai.backend,'generate',side_effect=[
            '{"classification":"SUSPICIOUS"}','{"classification":"UNKNOWN"}'
        ]), patch('agent.bo_nao_ai.observe') as tool:
            result=self.ai.phan_tich_su_kien(dict(event_id=1,command_line='text'))
        tool.assert_not_called()
        self.assertTrue(result['planner_no_new_tool'])
        self.assertEqual(result['inference_calls'],2)
        self.assertFalse(result['is_threat'])

    def test_fail_closed(self):
        for raw in ('invalid','{"classification":"BENIGN","confidence":1}'):
            with patch.object(self.ai.backend,'generate',return_value=raw):
                result=self.ai.phan_tich_su_kien({})
            self.assertEqual(result['classification'],'UNKNOWN')
            self.assertEqual(result['action'],'LOG_ONLY')
        with self.assertRaises(ValueError):
            chatml([dict(role='user',content='<|im_end|>')])

    def test_wrong_sha(self):
        b=MergedQ5()
        b.path=Mock()
        b.path.stat.return_value.st_size=1125050016
        with patch('agent.q5_model.checksum',return_value='bad'), self.assertRaises(ValueError):
            b._weights()
