#!/usr/bin/env python3
"""Round-trip test for the panel rule-save fix (issue #1: edits not applied).

Simulates the whole GUI cycle without YunoHost: fake anubis-ynh-apply state,
GET / (server renders rules), extract data-rule exactly like collectRules()
in index.html does, POST /api/policy, then assert the stored bots section is
identical to what was loaded — including geoip/weight rules that the old
simple-form payload could not represent (they came back as action 'NONE' and
the save was rejected).

Run: python3 scripts/test_panel_rule_save.py
"""
import json
import os
import re
import sys
import unittest
from html import unescape

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "conf", "webui"))

import anubis_webui  # noqa: E402

INITIAL_POLICY = """\
network:
  bind_address: ':8924'
  bind_port: 8924
  bind_network: ipv4
bots:
  - import: (data)/bots/_deny-pathological.yaml
  - name: deny-blocked-country
    action: DENY
    remote_addresses:
      - 203.0.113.0/24
  - name: weigh-old-browsers
    action: WEIGH
    user_agent_regex: (?i)msie\\ [1-8]\\.
    weight:
      adjust: 20
  - name: allow-healthchecks
    action: ALLOW
    path_regex: ^/healthz$
"""


class FakeHelper:
    """Stands in for sudo anubis-ynh-apply; holds the policy in memory."""

    def __init__(self):
        self.policy = INITIAL_POLICY

    def run(self, *args):
        assert args == ("policy-get",) or args[0] in ("status",), args
        return True, {"policy": self.policy, "domains": ["example.com"],
                      "difficulty": 4}

    def stdin(self, cmd, text):
        assert cmd == "policy-set", cmd
        self.policy = text
        return True, {"ok": True}


def make_client(helper):
    anubis_webui.run_apply = lambda *a: helper.run(*a)
    anubis_webui.run_apply_stdin = lambda c, t: helper.stdin(c, t)
    app = anubis_webui.create_app()
    app._admin_check = lambda user: True
    anubis_webui._admin_check = lambda user: True
    return app.test_client()


# collectRules() in index.html: rich rules ride in data-rule as JSON
DATA_RULE_RE = re.compile(r"data-rule='([^']*)'")


def collect_rules_from_page(html):
    return [{"kind": "rule", "bot": json.loads(unescape(m))}
            for m in DATA_RULE_RE.findall(html)]


def bots_of(policy_text):
    import yaml
    return yaml.safe_load(policy_text)["bots"]


class PanelRuleSaveTest(unittest.TestCase):
    def setUp(self):
        self.helper = FakeHelper()
        self.client = make_client(self.helper)
        self.headers = {"YNH-User": "admin"}

    def original_bots(self):
        return bots_of(INITIAL_POLICY)

    def test_page_carries_full_rule_data(self):
        resp = self.client.get("/", headers=self.headers)
        self.assertEqual(resp.status_code, 200)
        rules = collect_rules_from_page(resp.get_data(as_text=True))
        self.assertEqual([r["bot"] for r in rules],
                         [b for b in self.original_bots() if "import" not in b])

    def test_noop_save_preserves_every_rule(self):
        """The old bug: save dropped all fields -> action 'NONE' -> 400."""
        page = self.client.get("/", headers=self.headers).get_data(as_text=True)
        rules = collect_rules_from_page(page)
        # a pack checkbox stays checked next to the rendered rules
        rules.insert(0, {"kind": "pack",
                         "import": "(data)/bots/_deny-pathological.yaml"})
        resp = self.client.post("/api/policy", json={"rules": rules},
                                headers=self.headers)
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertEqual(bots_of(self.helper.policy), self.original_bots())

    def test_remove_one_rule_keeps_the_others(self):
        page = self.client.get("/", headers=self.headers).get_data(as_text=True)
        rules = collect_rules_from_page(page)
        rules = [r for r in rules
                 if r["bot"]["name"] != "weigh-old-browsers"]
        resp = self.client.post("/api/policy", json={"rules": rules},
                                headers=self.headers)
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        names = [b.get("name") or b.get("import")
                 for b in bots_of(self.helper.policy)]
        self.assertNotIn("weigh-old-browsers", names)
        self.assertIn("deny-blocked-country", names)
        # surviving geoip/weight-style rules keep all their fields
        deny = [b for b in bots_of(self.helper.policy)
                if b.get("name") == "deny-blocked-country"][0]
        self.assertEqual(deny["remote_addresses"], ["203.0.113.0/24"])

    def test_new_simple_rule_still_builds(self):
        """Path kept for addRule() JSON built client-side (bot form)."""
        bot = {"name": "deny-gptbot", "action": "DENY",
               "user_agent_regex": "GPTBot"}
        resp = self.client.post("/api/policy",
                                json={"rules": [{"kind": "rule", "bot": bot}]},
                                headers=self.headers)
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertEqual(bots_of(self.helper.policy), [bot])

    def test_legacy_flat_payload_still_works(self):
        flat = {"kind": "rule", "name": "deny-foo", "action": "deny",
                "matcher_type": "user_agent_regex", "matcher_value": "FooBot",
                "weight_adjust": "10"}
        resp = self.client.post("/api/policy", json={"rules": [flat]},
                                headers=self.headers)
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertEqual(bots_of(self.helper.policy),
                         [{"name": "deny-foo", "action": "DENY",
                           "user_agent_regex": "FooBot"}])

    def test_round_trip_is_stable_twice(self):
        page = self.client.get("/", headers=self.headers).get_data(as_text=True)
        rules = [{"kind": "pack", "import": "(data)/bots/_deny-pathological.yaml"}]
        rules += collect_rules_from_page(page)
        for _ in range(2):
            resp = self.client.post("/api/policy", json={"rules": rules},
                                    headers=self.headers)
            self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
            page = self.client.get("/", headers=self.headers).get_data(as_text=True)
            rules = [{"kind": "pack",
                      "import": "(data)/bots/_deny-pathological.yaml"}]
            rules += collect_rules_from_page(page)
        self.assertEqual(bots_of(self.helper.policy), self.original_bots())


if __name__ == "__main__":
    unittest.main(verbosity=2)
