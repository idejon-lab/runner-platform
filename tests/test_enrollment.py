import base64
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import enrollment as e


def config():
    return {"schema_version": 1, "tenant_id": "11111111-1111-4111-8111-111111111111",
            "enrollment_client_id": "22222222-2222-4222-8222-222222222222",
            "vault_uri": "https://labvault.vault.azure.net", "secret_name": "arc-github-app",
            "secret_version": "a" * 32, "github_owner": "idejon-lab", "execution_repository": "platform-execution",
            "controller_namespace": "arc-systems", "runner_namespace": "arc-runners", "pool_name": "alz-mgmt-dev",
            "controller_image": "ghcr.io/actions/gha-runner-scale-set-controller:0.0.0@sha256:" + "a" * 64,
            "runner_image": "ghcr.io/idejon-lab/terraform-runner@sha256:" + "b" * 64,
            "source_commit": "c" * 40}


def fake_secret():
    return {"github_app_id": "123", "github_app_installation_id": "456",
            "github_app_private_key": "-----BEGIN RSA PRIVATE KEY-----\nFAKE",
            "registry_username": "pull-user", "registry_token": "ghp_" + "A" * 36}


class EnrollmentTests(unittest.TestCase):
    def test_valid_nonsecret_config(self):
        self.assertEqual(e.validate(config()), config())

    def test_refuses_unpinned_public_or_ambiguous_config(self):
        for key, value in (("runner_image", "ghcr.io/idejon-lab/terraform-runner:latest"),
                           ("execution_repository", "public-repo"), ("secret_version", "latest"),
                           ("pool_name", "another-pool"),
                           ("vault_uri", "https://evil.invalid"), ("runner_namespace", "arc-systems")):
            with self.subTest(key=key):
                candidate = config()
                candidate[key] = value
                with self.assertRaises(ValueError):
                    e.validate(candidate)

    def test_no_job_capacity_or_vault_key_in_helm_values(self):
        controller, runners = e.values(config())
        self.assertEqual(runners["maxRunners"], 0)
        self.assertEqual(runners["minRunners"], 0)
        self.assertIsInstance(runners["githubConfigSecret"], str)
        spec = runners["template"]["spec"]
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertFalse(spec["hostNetwork"])
        self.assertNotIn("containerMode", runners)
        self.assertEqual(controller["image"]["tag"], "0.0.0@sha256:" + "a" * 64)

    def test_job_policy_blocks_imds_and_control_plane(self):
        policy = e.manifests(config())[-1]["spec"]
        self.assertEqual(policy["ingress"], [])
        excluded = policy["egress"][1]["to"][0]["ipBlock"]["except"]
        self.assertIn("169.254.0.0/16", excluded)
        self.assertIn("10.0.0.0/8", excluded)
        self.assertEqual(policy["egress"][1]["ports"], [{"protocol": "TCP", "port": 443}])
        self.assertEqual(excluded, ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                                    "127.0.0.0/8", "100.64.0.0/10", "168.63.129.16/32"])

    def test_only_exception_is_the_state_storage_endpoint(self):
        policy = e.manifests(config())[-1]
        self.assertEqual(policy["spec"]["egress"][2], {"to": [{"ipBlock": {"cidr": "10.64.2.5/32"}}],
                                                       "ports": [{"protocol": "TCP", "port": 443}]})
        self.assertEqual(len(policy["spec"]["egress"]), 3)
        self.assertNotIn("10.64.2.4", json.dumps(policy))

    def test_policy_builder_is_shared_by_manifests_and_gate(self):
        import gate
        self.assertEqual(e.manifests(config())[-1], e.job_egress_policy("arc-runners"))
        self.assertEqual(gate.enrollment.job_egress_policy("arc-runners")["spec"]["egress"],
                         e.manifests(config())[-1]["spec"]["egress"])

    def test_secret_version_and_tenant_bound(self):
        claims = base64.urlsafe_b64encode(json.dumps({"tid": config()["tenant_id"]}).encode()).decode().rstrip("=")
        token = {"access_token": "header." + claims + ".signature", "resource": "https://vault.azure.net", "expires_on": "1234567890"}
        secret = fake_secret()
        response = {"id": config()["vault_uri"] + "/secrets/arc-github-app/" + "a" * 32, "value": json.dumps(secret)}
        with patch.object(e, "get_json", side_effect=[token, response]) as get:
            actual, expires = e.app_secret(config())
            self.assertEqual(actual, secret)
            self.assertEqual(expires, 1234567890)
            self.assertIn("client_id=22222222", get.call_args_list[0].args[0])
        response["id"] += "wrong"
        with patch.object(e, "get_json", side_effect=[token, response]):
            with self.assertRaises(ValueError):
                e.app_secret(config())

    def test_registry_credential_must_be_a_classic_token(self):
        claims = base64.urlsafe_b64encode(json.dumps({"tid": config()["tenant_id"]}).encode()).decode().rstrip("=")
        token = {"access_token": "header." + claims + ".signature", "resource": "https://vault.azure.net", "expires_on": "1"}
        for key, value in (("registry_token", "github_pat_" + "A" * 40), ("registry_token", "ghp_short"),
                           ("registry_token", "ghs_" + "A" * 36), ("registry_token", "ghp_" + "A" * 36 + "\n"),
                           ("registry_token", 12345), ("registry_username", 7),
                           ("registry_username", "bad user"), ("registry_username", ""),
                           ("registry_username", "a" * 40), ("extra_key", "x")):
            with self.subTest(key=key, value=value):
                secret = fake_secret()
                secret[key] = value
                response = {"id": config()["vault_uri"] + "/secrets/arc-github-app/" + "a" * 32, "value": json.dumps(secret)}
                with patch.object(e, "get_json", side_effect=[token, response]):
                    with self.assertRaises(ValueError):
                        e.app_secret(config())
        secret = fake_secret()
        del secret["registry_token"]
        response = {"id": config()["vault_uri"] + "/secrets/arc-github-app/" + "a" * 32, "value": json.dumps(secret)}
        with patch.object(e, "get_json", side_effect=[token, response]):
            with self.assertRaises(ValueError):
                e.app_secret(config())

    def test_pull_credential_is_kept_out_of_the_arc_secret_and_used_by_job_pods(self):
        arc, pull = e.secret_documents(fake_secret(), "arc-runners")
        self.assertEqual(set(arc["stringData"]), set(e.APP_KEYS))
        self.assertEqual(pull["type"], "kubernetes.io/dockerconfigjson")
        auths = json.loads(pull["stringData"][".dockerconfigjson"])["auths"]
        self.assertEqual(set(auths), {"ghcr.io"})
        self.assertEqual(base64.b64decode(auths["ghcr.io"]["auth"]).decode(), "pull-user:ghp_" + "A" * 36)
        self.assertEqual({d["metadata"]["namespace"] for d in (arc, pull)}, {"arc-runners"})
        docker = json.loads(pull["stringData"][".dockerconfigjson"])["auths"]["ghcr.io"]
        self.assertEqual((docker["username"], docker["password"]), ("pull-user", "ghp_" + "A" * 36))
        _, runners = e.values(config())
        self.assertEqual(runners["template"]["spec"]["imagePullSecrets"], [{"name": "ghcr-pull"}])
        self.assertNotIn("ghp_", json.dumps(runners))

    def test_commands_never_include_secret_arguments_and_suppress_errors(self):
        from subprocess import CompletedProcess
        with patch.object(e.subprocess, "run", return_value=CompletedProcess([], 1, "TOPSECRET", "TOPSECRET")):
            with self.assertRaisesRegex(RuntimeError, "output suppressed") as caught:
                e.command(["fake"], "TOPSECRET")
            self.assertNotIn("TOPSECRET", str(caught.exception))

    def test_secret_uses_server_side_apply_without_last_applied_annotation(self):
        with patch.object(e, "kubectl", return_value="") as command:
            e.apply({"kind": "Secret", "stringData": {"key": "FAKE"}})
            self.assertIn("--server-side", command.call_args.args)
            self.assertNotIn("FAKE", command.call_args.args)

    def test_manifest_commit_is_bound_to_config(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = set(__import__("bundle").FILES) | {"bin/helm", "charts/controller.tgz", "charts/runners.tgz"}
            (root / "manifest.json").write_text(json.dumps({"schema_version": 1, "source_commit": "a" * 40,
                                                          "files": {name: "b" * 64 for name in files}}))
            with self.assertRaisesRegex(ValueError, "commit mismatch"):
                e.verify_files(root, "c" * 40)


if __name__ == "__main__":
    unittest.main()
