import json
import unittest

from env_orchestrator.demo import run_demo


class DemoTests(unittest.TestCase):
    def test_offline_demo(self):
        result = run_demo()
        self.assertEqual(len(result["sync_environment"]["changes"]), 3)
        self.assertEqual(result["repeat_sync"]["changes"], [])
        self.assertNotIn("sb_publishable_offline_demo_only", json.dumps(result))
        self.assertNotIn("offline-demo-token", json.dumps(result))
