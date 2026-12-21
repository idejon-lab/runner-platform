#!/usr/bin/env python3
# BLAST RADIUS: resource
# TICKET: idejon-lab-development-bootstrap
"""Internal one-shot enrollment worker. Default invocation validates only.

Host installation is reviewed pipeline content, never a workstation operation.
No capacity-enabling command exists here: enrollment always leaves maxRunners=0.
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

ROOT = Path("/opt/idejon-lab")
KUBECONFIG = "/etc/rancher/k3s/k3s.yaml"
SECRET = "arc-github-app"
PULL_SECRET = "ghcr-pull"
FIELD_MANAGER = "idejon-lab-enrollment"
# The only private destination job pods may reach: the private endpoint of the environment
# Terraform state storage account. Shared with gate.py, which applies and verifies it.
STATE_CIDR = "10.64.2.5/32"
STATE_STORAGE_RULE = {"to": [{"ipBlock": {"cidr": STATE_CIDR}}], "ports": [{"protocol": "TCP", "port": 443}]}
APP_KEYS = ("github_app_id", "github_app_installation_id", "github_app_private_key")
PULL_KEYS = ("registry_username", "registry_token")
KEYS = {"schema_version", "tenant_id", "enrollment_client_id", "vault_uri", "secret_name",
        "secret_version", "github_owner", "execution_repository", "controller_namespace",
        "runner_namespace", "pool_name", "controller_image", "runner_image", "source_commit"}


def validate(config):
    if set(config) != KEYS or config["schema_version"] != 1:
        raise ValueError("unsupported configuration schema")
    for key in ("tenant_id", "enrollment_client_id"):
        if uuid.UUID(config[key]).int == 0:
            raise ValueError("real identity IDs required")
    for key in ("controller_namespace", "runner_namespace", "pool_name"):
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,40}[a-z0-9]", config[key]):
            raise ValueError("invalid Kubernetes name")
    if config["controller_namespace"] == config["runner_namespace"]:
        raise ValueError("separate controller and runner namespaces required")
    if config["github_owner"] != "idejon-lab" or config["execution_repository"] != "platform-execution":
        raise ValueError("only the dedicated private execution repository is admitted")
    if config["pool_name"] != "alz-mgmt-dev":
        raise ValueError("only the reviewed development runner pool is admitted")
    if not re.fullmatch(r"https://[a-z0-9-]{3,24}\.vault\.azure\.net", config["vault_uri"]):
        raise ValueError("invalid vault URI")
    if config["secret_name"] != SECRET or not re.fullmatch(r"[a-fA-F0-9]{32}", config["secret_version"]):
        raise ValueError("exact App secret version required")
    if not re.fullmatch(r"[a-f0-9]{40}", config["source_commit"]):
        raise ValueError("source commit required")
    if not re.fullmatch(r"ghcr\.io/actions/gha-runner-scale-set-controller:[a-zA-Z0-9._-]+@sha256:[a-f0-9]{64}", config["controller_image"]):
        raise ValueError("controller image must include version and digest")
    if not re.fullmatch(r"ghcr\.io/idejon-lab/terraform-runner@sha256:[a-f0-9]{64}", config["runner_image"]):
        raise ValueError("reviewed tool runner image digest required")
    return config


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("redirects are forbidden")


def get_json(url, headers):
    # Ignore ambient proxy settings, particularly for link-local IMDS credentials.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url, headers=headers)
    with opener.open(request, timeout=15) as response:
        data = response.read(128 * 1024 + 1)
        if len(data) > 128 * 1024:
            raise ValueError("response too large")
        return json.loads(data)


def app_secret(config):
    query = urllib.parse.urlencode({"api-version": "2018-02-01", "resource": "https://vault.azure.net",
                                  "client_id": config["enrollment_client_id"]})
    token = get_json("http://169.254.169.254/metadata/identity/oauth2/token?" + query,
                     {"Metadata": "true"})
    if token.get("resource", "").rstrip("/") != "https://vault.azure.net":
        raise ValueError("unexpected token audience")
    # Tenant is independently checked via the token claims; signature is trusted only
    # because the token was returned directly by fixed IMDS, not arbitrary input.
    payload = token["access_token"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if claims.get("tid", "").lower() != config["tenant_id"].lower():
        raise ValueError("unexpected token tenant")
    url = (config["vault_uri"] + "/secrets/" + SECRET + "/" + config["secret_version"] + "?api-version=7.4")
    response = get_json(url, {"Authorization": "Bearer " + token["access_token"]})
    expected_id = config["vault_uri"] + "/secrets/" + SECRET + "/" + config["secret_version"]
    if response.get("id", "").lower() != expected_id.lower():
        raise ValueError("unexpected secret version")
    secret = json.loads(response["value"])
    if set(APP_KEYS) <= set(secret) and not set(PULL_KEYS) <= set(secret):
        raise ValueError("secret version lacks registry keys; seed a new version and update secret_version")
    if set(secret) != set(APP_KEYS + PULL_KEYS):
        raise ValueError("invalid App secret schema")
    if not all(re.fullmatch(r"[1-9][0-9]*", str(secret[key])) for key in ("github_app_id", "github_app_installation_id")):
        raise ValueError("invalid App identifiers")
    key = secret["github_app_private_key"]
    if not isinstance(key, str) or not key.startswith(("-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----")):
        raise ValueError("invalid App private key")
    # Classic personal access token (read:packages): GHCR accepts no App or fine-grained token.
    if not (isinstance(secret["registry_username"], str) and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", secret["registry_username"])
            and isinstance(secret["registry_token"], str) and re.fullmatch(r"ghp_[A-Za-z0-9]{36}", secret["registry_token"])):
        raise ValueError("invalid registry credential")
    return secret, int(token["expires_on"])


def command(args, data=None, timeout=300):
    result = subprocess.run(args, input=data, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout, check=False,
                            env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/root",
                                 "KUBECONFIG": KUBECONFIG, "HELM_CACHE_HOME": "/run/idejon-lab/helm"})
    if result.returncode:
        # Full helm/kubectl output can contain secrets; never copy it into logs.
        raise RuntimeError("reviewed host command failed (output suppressed)")
    return result.stdout


def kubectl(*args, data=None):
    return command(["/usr/local/bin/k3s", "kubectl", "--kubeconfig", KUBECONFIG, *args], data)


def apply(document):
    # Server-side apply avoids serializing the App key a second time in the
    # client-side last-applied-configuration annotation.
    return kubectl("apply", "--server-side", f"--field-manager={FIELD_MANAGER}", "-f", "-", data=json.dumps(document))


def namespace(name):
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": {
        "pod-security.kubernetes.io/enforce": "restricted",
        "pod-security.kubernetes.io/enforce-version": "latest"}}}


def security():
    return {"allowPrivilegeEscalation": False, "runAsNonRoot": True,
            "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}}


def job_egress_policy(ns):
    # Jobs have no Kubernetes token/RBAC, Docker socket, privileged mode or host mounts.
    # Link-local, control plane and private networks are excluded by the broad rule. The
    # state storage endpoint is the single exception, as its own rule. gate.py reuses this
    # function to apply the same policy to an enrolled cluster and to verify it.
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {
        "name": "runner-job-egress", "namespace": ns}, "spec": {
        "podSelector": {"matchLabels": {"idejon-lab/role": "runner-job"}},
        "policyTypes": ["Ingress", "Egress"], "ingress": [], "egress": [
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                     "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
             "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
            {"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8", "172.16.0.0/12",
              "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "168.63.129.16/32"]}}],
             "ports": [{"protocol": "TCP", "port": 443}]},
            json.loads(json.dumps(STATE_STORAGE_RULE))]}}


def manifests(config):
    ns = config["runner_namespace"]
    sa = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "terraform-job", "namespace": ns},
          "automountServiceAccountToken": False}
    return [namespace(config["controller_namespace"]), namespace(ns), sa, job_egress_policy(ns)]


def secret_documents(secret, namespace):
    """The vault secret becomes two Kubernetes Secrets. Job pods get neither mounted; ARC components in the runner namespace may still be able to read them."""
    registry = secret["registry_username"] + ":" + secret["registry_token"]
    dockerconfig = {"auths": {"ghcr.io": {"username": secret["registry_username"],
                                          "password": secret["registry_token"],
                                          "auth": base64.b64encode(registry.encode()).decode()}}}
    return [{"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": {
                "name": SECRET, "namespace": namespace}, "stringData": {key: str(secret[key]) for key in APP_KEYS}},
            {"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/dockerconfigjson", "metadata": {
                "name": PULL_SECRET, "namespace": namespace}, "stringData": {".dockerconfigjson": json.dumps(dockerconfig)}}]


def values(config):
    repo, tag = config["controller_image"].split(":", 1)
    controller = {"image": {"repository": repo, "tag": tag}, "replicaCount": 1,
                  "serviceAccount": {"name": "arc-controller"},
                  "podSecurityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                  "securityContext": security(),
                  "flags": {"watchSingleNamespace": config["runner_namespace"], "logLevel": "warn"}}
    runners = {"githubConfigUrl": "https://github.com/idejon-lab/platform-execution",
               "githubConfigSecret": SECRET, "runnerScaleSetName": config["pool_name"],
               "minRunners": 0, "maxRunners": 0,
               "controllerServiceAccount": {"namespace": config["controller_namespace"], "name": "arc-controller"},
               "listenerTemplate": {"spec": {"securityContext": {"runAsNonRoot": True,
                 "seccompProfile": {"type": "RuntimeDefault"}},
                 "containers": [{"name": "listener", "securityContext": security()}]}},
               "template": {"metadata": {"labels": {"idejon-lab/role": "runner-job"}}, "spec": {
                 "serviceAccountName": "terraform-job", "automountServiceAccountToken": False,
                 "imagePullSecrets": [{"name": PULL_SECRET}],
                 "hostNetwork": False, "hostPID": False, "hostIPC": False,
                 "securityContext": {"runAsUser": 1001, "runAsGroup": 1001, "fsGroup": 1001,
                                     "seccompProfile": {"type": "RuntimeDefault"}},
                 "nodeSelector": {"kubernetes.io/arch": "amd64"},
                 "containers": [{"name": "runner", "image": config["runner_image"],
                    "command": ["/home/runner/run.sh"], "securityContext": security(),
                    "resources": {"requests": {"cpu": "250m", "memory": "512Mi"},
                                  "limits": {"cpu": "1500m", "memory": "4Gi"}}}]}}}
    return controller, runners


def verify_files(root, expected_source_commit):
    manifest = json.loads((root / "manifest.json").read_text())
    from bundle import FILES
    expected = set(FILES) | {"bin/helm", "charts/controller.tgz", "charts/runners.tgz"}
    if manifest.get("schema_version") != 1 or set(manifest.get("files", {})) != expected:
        raise ValueError("invalid installed manifest")
    if manifest.get("source_commit") != expected_source_commit:
        raise ValueError("bundle source commit mismatch")
    for name, digest in manifest["files"].items():
        path = root / name
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("installed bundle changed")
    return hashlib.sha256((root / "manifest.json").read_bytes()).hexdigest()


def install(config, root=ROOT):
    if os.geteuid() != 0:
        raise ValueError("reviewed root service required")
    validate(config)
    mode = Path(KUBECONFIG).stat()
    if mode.st_uid != 0 or stat.S_IMODE(mode.st_mode) != 0o600:
        raise ValueError("kubeconfig must be root-owned mode 0600")
    manifest_digest = verify_files(root, config["source_commit"])
    for attempt in range(30):
        try:
            kubectl("wait", "--for=condition=Ready", "node", "--all", "--timeout=10s")
            break
        except (RuntimeError, subprocess.TimeoutExpired):
            if attempt == 29:
                raise RuntimeError("K3s readiness timed out")
            time.sleep(5)
    for document in manifests(config):
        apply(document)
    secret, expires = app_secret(config)
    for document in secret_documents(secret, config["runner_namespace"]):
        apply(document)
    del secret
    controller, runners = values(config)
    runtime = Path("/run/idejon-lab")
    runtime.mkdir(mode=0o700, exist_ok=True)
    # Values contain references only; key material never enters Helm release state.
    with tempfile.TemporaryDirectory(dir=runtime) as temporary:
        for release, chart, ns, data in (("arc-controller", "controller.tgz", config["controller_namespace"], controller),
                                         (config["pool_name"], "runners.tgz", config["runner_namespace"], runners)):
            filename = Path(temporary) / (release + ".json")
            filename.write_text(json.dumps(data))
            filename.chmod(0o600)
            command([str(root / "bin/helm"), "upgrade", "--install", release,
                     str(root / "charts" / chart), "--namespace", ns,
                     "--values", str(filename), "--wait", "--timeout", "180s"], timeout=240)
    cluster_uid = json.loads(kubectl("get", "namespace", "kube-system", "-o", "json"))["metadata"]["uid"]
    # Helm --wait does not prove external GitHub registration for ARC custom
    # resources. Keep that explicit until pinned-chart live acceptance exists.
    receipt = {"schema_version": 1, "stage": "installed-zero-capacity-unverified", "cluster_uid": cluster_uid,
               "source_commit": config["source_commit"], "manifest_sha256": manifest_digest,
               "pool_name": config["pool_name"], "max_runners": 0, "min_runners": 0,
               "github_registration_verified": False,
               "enrollment_token_expires_at": expires, "revocation_verified": False,
               "created_at": datetime.now(timezone.utc).isoformat()}
    receipt_path = Path("/var/lib/idejon-lab/enrollment.json")
    receipt_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
    receipt_path.chmod(0o600)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config")
    parser.add_argument("--install-zero", action="store_true")
    args = parser.parse_args()
    config = validate(json.loads(Path(args.config).read_text()))
    if args.install_zero:
        print(json.dumps(install(config)))
    else:
        print(json.dumps({"valid": True, "mutation": False, "capacity": 0}))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Exception values from SDKs/commands can include bearer tokens or secret bytes.
        print("Enrollment failed; sensitive diagnostics suppressed.", file=sys.stderr)
        sys.exit(2)
