import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import gate


class Fake:
    """Answers the az/gh calls the gate makes."""

    def __init__(self, **overrides):
        self.cluster = dict(listener="Running", scale_set_id="1", min="0", max="0",
                            netpol="runner-job-egress", automount="false", enforce="restricted")
        self.on_secret = []
        self.roles = [{"roleDefinitionName": "Storage Blob Data Reader",
                       "scope": "/x" + gate.ARTIFACT_CONTAINER}]
        self.private = True
        self.scaled = []
        self.__dict__.update(overrides)

    def __call__(self, args):
        if args[0] == "gh":
            return json.dumps({"private": self.private, "allow_forking": False})
        command = " ".join(args[1:4])
        if command == "vm show -g":
            return json.dumps({"identity": {"type": "UserAssigned", "userAssignedIdentities": {"a": {"principalId": "p"}}}})
        if command == "keyvault list -g":
            return json.dumps([{"name": "kv"}])
        if command == "keyvault show -n":
            return json.dumps({"id": "/v", "properties": {"enableRbacAuthorization": True, "publicNetworkAccess": "Disabled"}})
        if command == "role assignment list":
            return json.dumps(self.on_secret if "--scope" in args else self.roles)
        script = args[args.index("--scripts") + 1]
        if "helm upgrade" in script:
            self.cluster["max"] = script.split("maxRunners=")[1].split()[0]
            self.scaled.append(self.cluster["max"])
            out = f"scaled=yes\nmax={self.cluster['max']}\n"
        else:
            out = "".join(f"{k}={v}\n" for k, v in self.cluster.items())
        return json.dumps({"value": [{"message": f"Enable succeeded: \n[stdout]\n{out}\n[stderr]\n"}]})


def gate_run(action, fake):
    return gate.main([action], live=gate.Live("sub", execute=fake))


class GateTests(unittest.TestCase):
    def test_open_scales_to_exactly_one_and_close_returns_to_zero(self):
        fake = Fake()
        self.assertEqual(gate_run("open", fake), 0)
        self.assertEqual(gate_run("close", fake), 0)
        self.assertEqual(fake.scaled, ["1", "0"])
        # Helm compares the two numbers, so both must be set on the command line.
        self.assertIn("--set minRunners=0 --set maxRunners=", gate.SCALE)

    def test_verify_never_changes_capacity(self):
        fake = Fake()
        self.assertEqual(gate_run("verify", fake), 0)
        self.assertEqual(fake.scaled, [])

    def test_open_refuses_each_failed_check(self):
        cluster = Fake().cluster
        bad = [dict(on_secret=[{"roleDefinitionName": "Key Vault Secrets User"}]),
               dict(roles=[{"roleDefinitionName": "Contributor", "scope": "/subscriptions/s"}]),
               dict(private=False),
               dict(cluster={**cluster, "netpol": ""}),
               dict(cluster={**cluster, "max": "5"}),
               dict(cluster={**cluster, "scale_set_id": ""})]
        for override in bad:
            with self.subTest(override=override):
                fake = Fake(**override)
                self.assertEqual(gate_run("open", fake), 2)
                self.assertEqual(fake.scaled, [])


if __name__ == "__main__":
    unittest.main()
