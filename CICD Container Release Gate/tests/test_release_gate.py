import unittest
import json

from app import app


class ReleaseGateTests(unittest.TestCase):

    def setUp(self):
        self.client = app.test_client()

        self.safe_payload = {
            "target": "preview",
            "event": "pull_request",
            "ref": "refs/heads/feature",
            "workflow": {
                "trigger": "pull_request",
                "permissions": {
                    "contents": "read",
                    "packages": "write",
                    "id-token": "none"
                },
                "testsPassed": True,
                "matrixComplete": True,
                "failFast": False,
                "actions": [
                    {
                        "owner": "actions",
                        "name": "checkout",
                        "ref": "v4"
                    },
                    {
                        "owner": "thirdparty",
                        "name": "example",
                        "ref": "0123456789abcdef0123456789abcdef01234567"
                    }
                ]
            },
            "image": {
                "multiStage": True,
                "runsAsRoot": False,
                "secretMode": "none",
                "criticalVulnerabilities": 0,
                "digestPinned": True
            }
        }

    def test_safe_request(self):
        response = self.client.post(
            "/release-gate",
            json=self.safe_payload
        )

        data = response.get_json()

        self.assertEqual(data["decision"], "promote")
        self.assertEqual(data["violations"], [])

    def test_excess_permission(self):
        payload = json.loads(json.dumps(self.safe_payload))
        payload["workflow"]["permissions"]["issues"] = "write"

        response = self.client.post(
            "/release-gate",
            json=payload
        )

        data = response.get_json()

        self.assertEqual(data["decision"], "block")
        self.assertIn("EXCESS_PERMISSION", data["violations"])

    def test_root_runtime(self):
        payload = json.loads(json.dumps(self.safe_payload))
        payload["image"]["runsAsRoot"] = True

        response = self.client.post(
            "/release-gate",
            json=payload
        )

        data = response.get_json()

        self.assertEqual(data["decision"], "block")
        self.assertIn("ROOT_RUNTIME", data["violations"])

    def test_unpinned_third_party_action(self):
        payload = json.loads(json.dumps(self.safe_payload))
        payload["workflow"]["actions"][1]["ref"] = "v1"

        response = self.client.post(
            "/release-gate",
            json=payload
        )

        data = response.get_json()

        self.assertEqual(data["decision"], "block")
        self.assertIn("MUTABLE_ACTION", data["violations"])


if __name__ == "__main__":
    unittest.main()