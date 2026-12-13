import unittest
from unittest.mock import patch
from agent.bo_nao_ai import BoNaoAIAgent
class Tests(unittest.TestCase):
    def test_loop(self):
        a=BoNaoAIAgent()
        answers=[{"tool":"process_tree"},{"tool":"memory"},{"tool":"network"},{"classification":"MALICIOUS","severity":"high","recommended_action":["ALERT_SOC_ANALYST"],"reason":"fixture"}]
        with patch.object(a,"_request",side_effect=answers),patch("agent.bo_nao_ai.observe",return_value={"status":"ok"}) as tool:
            result=a.phan_tich_su_kien({})
        self.assertEqual(tool.call_count,3)
        self.assertEqual(result["classification"],"MALICIOUS")
        self.assertEqual(result["action"],"INVESTIGATE")
    def test_invalid(self):
        a=BoNaoAIAgent()
        with patch.object(a,"_request",return_value={"tool":"shell"}):
            self.assertEqual(a.phan_tich_su_kien({})["severity"],"ERROR")
if __name__=="__main__": unittest.main()
