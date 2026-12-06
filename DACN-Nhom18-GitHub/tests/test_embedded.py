import unittest
from agent.bo_nao_ai import BoNaoAIAgent

class Backend:
    def generate(self, messages, deadline):
        assert isinstance(messages, list)
        return '{"tool":"finish"}'

class EmbeddedTest(unittest.TestCase):
    def test_direct_backend(self):
        a=BoNaoAIAgent(backend=Backend())
        self.assertEqual(a._request("test", {}, __import__("time").monotonic()+10), {"tool":"finish"})
