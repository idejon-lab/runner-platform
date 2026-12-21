import base64
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import enrollment
import gate

REVIEWED = enrollment.job_egress_policy("arc-runners")["spec"]["egress"]
OLD_POLICY = [rule for rule in REVIEWED if rule != enrollment.STATE_STORAGE_RULE]


def encoded(egress):
    return base64.b64encode(json.dumps(egress).encode()).decode()


class Fake:
    """Answers the az/gh calls the gate makes. Applying the egress policy updates the cluster."""

    def __init__(self, **overrides):
        self.cluster = dict(listener="Running", scale_set_id="1", min="0", max="0",
                            netpol="runner-job-egress", egress_b64=encoded(REVIEWED),
                            automount="false", enforce="restricted")
        self.on_secret = []
        self.roles = [{"roleDefinitionName": "Storage Blob Data Reader",
                       "scope": "/x" + gate.ARTIFACT_CONTAINER}]
        self.private = True
        self.scaled = []
        self.applied = []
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
        if "apply --server-side" in script:
            document = json.loads(next(line for line in script.splitlines() if line.startswith('{"apiVersion"')))
            self.applied.append(document)
            self.cluster["egress_b64"] = encoded(document["spec"]["egress"])
            out = "applied=yes\n"
        elif "helm upgrade" in script:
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

    def test_egress_applies_reviewed_policy_and_does_not_scale(self):
        fake = Fake(cluster=dict(Fake().cluster, egress_b64=encoded(OLD_POLICY)))
        self.assertEqual(gate_run("egress", fake), 0)
        self.assertEqual(len(fake.applied), 1)
        self.assertEqual(fake.applied[0], enrollment.job_egress_policy("arc-runners"))
        self.assertEqual(fake.scaled, [])
        self.assertEqual(gate_run("verify", fake), 0)

    def test_egress_is_idempotent(self):
        fake = Fake(cluster=dict(Fake().cluster, egress_b64=encoded(OLD_POLICY)))
        self.assertEqual(gate_run("egress", fake), 0)
        self.assertEqual(gate_run("egress", fake), 0)
        self.assertEqual(fake.scaled, [])
        self.assertEqual(fake.applied[0], fake.applied[1])

    def test_egress_refuses_when_other_checks_fail_and_applies_nothing(self):
        cluster = Fake().cluster
        bad = [dict(private=False),
               dict(on_secret=[{"roleDefinitionName": "Key Vault Secrets User"}]),
               dict(cluster={**cluster, "listener": "Stopped", "egress_b64": encoded(OLD_POLICY)}),
               dict(cluster={**cluster, "max": "5", "egress_b64": encoded(OLD_POLICY)})]
        for override in bad:
            with self.subTest(override=override):
                fake = Fake(**override)
                self.assertEqual(gate_run("egress", fake), 2)
                self.assertEqual(fake.applied, [])
                self.assertEqual(fake.scaled, [])

    def test_egress_reports_failure_when_readback_does_not_match(self):
        fake = Fake(cluster=dict(Fake().cluster, egress_b64=encoded(OLD_POLICY)))

        def accepted_but_unchanged(args):
            if "apply --server-side" in args[args.index("--scripts") + 1]:
                return json.dumps({"value": [{"message": "[stdout]\napplied=yes\n[stderr]\n"}]})
            return fake(args)
        self.assertEqual(gate.main(["egress"], live=gate.Live("sub", execute=accepted_but_unchanged)), 2)

    def test_verify_fails_naming_the_missing_exception_before_egress(self):
        fake = Fake(cluster=dict(Fake().cluster, egress_b64=encoded(OLD_POLICY)))
        lines = []
        self.assertFalse(gate.Live("sub", execute=fake).verify(report=lines.append))
        self.assertIn(f"FAIL  state storage exception {enrollment.STATE_CIDR} TCP 443 present"
                      " (run 'gate.py egress' if FAIL)", lines)
        self.assertEqual(gate_run("open", fake), 2)
        self.assertEqual(fake.scaled, [])

    def test_verify_fails_when_an_extra_private_destination_is_allowed(self):
        extra = {"to": [{"ipBlock": {"cidr": "10.64.2.4/32"}}], "ports": [{"protocol": "TCP", "port": 443}]}
        fake = Fake(cluster=dict(Fake().cluster, egress_b64=encoded(REVIEWED + [extra])))
        lines = []
        self.assertFalse(gate.Live("sub", execute=fake).verify(report=lines.append))
        self.assertIn("PASS  state storage exception 10.64.2.5/32 TCP 443 present"
                      " (run 'gate.py egress' if FAIL)", lines)
        self.assertIn("FAIL  job egress rules equal the reviewed policy (no other destinations)", lines)
        self.assertEqual(gate_run("open", fake), 2)

    def test_verify_never_changes_capacity(self):
        fake = Fake()
        self.assertEqual(gate_run("verify", fake), 0)
        self.assertEqual(fake.scaled, [])
        self.assertEqual(fake.applied, [])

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
