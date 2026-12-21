#!/usr/bin/env python3
# BLAST RADIUS: resource (runner capacity of one ARC scale set)
# TICKET: idejon-lab-development-bootstrap
"""Activation gate for the development runner. Run by the operator, never by a job.

  verify  read-only live checks
  egress  apply the reviewed job egress policy (adds the state storage exception);
          no capacity change. Checks everything except the policy itself first.
  open    verify, then allow exactly ONE runner
  close   return to zero capacity (no preconditions)

Nothing is trusted from local files or receipts: every check reads Azure, GitHub
or the cluster at the time of the run.
"""
import argparse
import base64
import json
import subprocess
import sys

import enrollment

PROJECT = "idejon-lab"
MANAGEMENT_RG = f"rg-{PROJECT}-management"
BOOTSTRAP_RG = f"rg-{PROJECT}-bootstrap"
RUNNER_VM = f"vm-{PROJECT}-runner"
REPOSITORY = "idejon-lab/platform-execution"
POOL = "alz-mgmt-dev"
NAMESPACE = "arc-runners"
CONTROLLER_NAMESPACE = "arc-systems"
SECRET = "arc-github-app"
ARTIFACT_CONTAINER = "/blobServices/default/containers/runner-bootstrap"

KUBECTL = "k3s kubectl --kubeconfig /etc/rancher/k3s/k3s.yaml"
PROBE = f"""
K="{KUBECTL}"
echo listener=$($K get pods -n {CONTROLLER_NAMESPACE} --no-headers | awk '/^{POOL}-.*listener/{{print $3}}')
echo scale_set_id=$($K get autoscalingrunnersets -n {NAMESPACE} {POOL} -o jsonpath='{{.metadata.annotations.runner-scale-set-id}}')
echo min=$($K get autoscalingrunnersets -n {NAMESPACE} {POOL} -o jsonpath='{{.spec.minRunners}}')
echo max=$($K get autoscalingrunnersets -n {NAMESPACE} {POOL} -o jsonpath='{{.spec.maxRunners}}')
echo netpol=$($K get networkpolicy -n {NAMESPACE} runner-job-egress -o jsonpath='{{.metadata.name}}')
echo egress_b64=$($K get networkpolicy -n {NAMESPACE} runner-job-egress -o jsonpath='{{.spec.egress}}' | base64 -w0)
echo automount=$($K get serviceaccount -n {NAMESPACE} terraform-job -o jsonpath='{{.automountServiceAccountToken}}')
echo enforce=$($K get namespace {NAMESPACE} -o jsonpath='{{.metadata.labels.pod-security\\.kubernetes\\.io/enforce}}')
"""

SCALE = """
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
/opt/idejon-lab/bin/helm upgrade {pool} /opt/idejon-lab/charts/runners.tgz -n {namespace} \\
  --reuse-values --set minRunners=0 --set maxRunners={count} --wait --timeout 180s >/dev/null 2>&1 && echo scaled=yes || echo scaled=no
echo max=$({kubectl} get autoscalingrunnersets -n {namespace} {pool} -o jsonpath='{{.spec.maxRunners}}')
"""

# The document is the reviewed policy from enrollment.py, as one JSON line. A
# quoted heredoc keeps the shell from expanding anything inside it.
APPLY_EGRESS = """
K="{kubectl}"
$K apply --server-side --field-manager={manager} -f - <<'JSON' >/dev/null 2>&1 && echo applied=yes || echo applied=no
{document}
JSON
"""


def run(args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            timeout=600, check=False)
    if result.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} {args[2]} failed: {result.stderr.strip()[:300]}")
    return result.stdout


def run_checks(checks, report):
    passed = True
    for name, ok in checks:
        report(f"{'PASS' if ok else 'FAIL'}  {name}")
        passed = passed and ok
    return passed


def live_egress(state):
    """The live spec.egress list, or None when absent or unreadable."""
    try:
        return json.loads(base64.b64decode(state.get("egress_b64", ""))) or None
    except ValueError:
        return None


class Live:
    def __init__(self, subscription, execute=run):
        self.subscription, self.execute = subscription, execute

    def az(self, *args):
        out = self.execute(["az", *args, "--subscription", self.subscription, "-o", "json"])
        return json.loads(out)

    def on_runner(self, script):
        message = self.az("vm", "run-command", "invoke", "-g", MANAGEMENT_RG, "-n", RUNNER_VM,
                          "--command-id", "RunShellScript", "--scripts", script)["value"][0]["message"]
        stdout = message.split("[stdout]", 1)[-1].split("[stderr]", 1)[0]
        return dict(line.split("=", 1) for line in stdout.split() if "=" in line)

    def identity_checks(self):
        identities = self.az("vm", "show", "-g", MANAGEMENT_RG, "-n", RUNNER_VM)["identity"]
        principals = [v["principalId"] for v in (identities.get("userAssignedIdentities") or {}).values()]
        yield "runner host has exactly one identity", len(principals) == 1 and "SystemAssigned" not in identities.get("type", "")
        vaults = self.az("keyvault", "list", "-g", BOOTSTRAP_RG)
        if len(vaults) != 1:
            yield "exactly one bootstrap vault", False
            return
        vault = self.az("keyvault", "show", "-n", vaults[0]["name"])
        yield "vault uses RBAC", vault["properties"].get("enableRbacAuthorization") is True
        yield "vault public access disabled", vault["properties"].get("publicNetworkAccess") == "Disabled"
        for principal in principals:
            on_secret = self.az("role", "assignment", "list", "--assignee", principal, "--include-groups",
                                "--include-inherited", "--scope", f"{vault['id']}/secrets/{SECRET}")
            yield "no role reaches the App secret (direct, group or inherited)", on_secret == []
            everywhere = self.az("role", "assignment", "list", "--assignee", principal, "--include-groups", "--all")
            yield "only role is artifact read", all(
                r["roleDefinitionName"] == "Storage Blob Data Reader" and r["scope"].endswith(ARTIFACT_CONTAINER)
                for r in everywhere)

    def repository_checks(self):
        repo = json.loads(self.execute(["gh", "api", f"repos/{REPOSITORY}"]))
        yield "execution repository is private", repo.get("private") is True
        yield "execution repository forking disabled", repo.get("allow_forking") is False

    def cluster_checks(self, state):
        yield "listener running", state.get("listener") == "Running"
        yield "scale set registered with GitHub", state.get("scale_set_id", "").isdigit()
        yield "no idle runners", state.get("min") == "0"
        yield "capacity is zero or one", state.get("max") in ("0", "1")
        yield "job egress policy present", state.get("netpol") == "runner-job-egress"
        yield "job service account token off", state.get("automount") == "false"
        yield "restricted pod security enforced", state.get("enforce") == "restricted"

    def egress_checks(self, state):
        live = live_egress(state)
        yield (f"state storage exception {enrollment.STATE_CIDR} TCP 443 present"
               " (run 'gate.py egress' if FAIL)"), enrollment.STATE_STORAGE_RULE in (live or [])
        # Exact equality: any other destination, including a private one, fails.
        yield ("job egress rules equal the reviewed policy (no other destinations)",
               live == enrollment.job_egress_policy(NAMESPACE)["spec"]["egress"])

    def verify(self, report=print):
        state = self.on_runner(PROBE)
        return run_checks([*self.identity_checks(), *self.repository_checks(),
                           *self.cluster_checks(state), *self.egress_checks(state)], report)

    def egress(self, report=print):
        # Policy checks are skipped here: this command is what makes them pass.
        state = self.on_runner(PROBE)
        if not run_checks([*self.identity_checks(), *self.repository_checks(), *self.cluster_checks(state)], report):
            return False
        document = json.dumps(enrollment.job_egress_policy(NAMESPACE))
        applied = self.on_runner(APPLY_EGRESS.format(kubectl=KUBECTL, manager=enrollment.FIELD_MANAGER,
                                                     document=document))
        if applied.get("applied") != "yes":
            raise RuntimeError("egress policy apply was not accepted by the cluster")
        if not run_checks(self.egress_checks(self.on_runner(PROBE)), report):
            raise RuntimeError("egress policy not confirmed by read-back")
        return True

    def scale(self, count):
        state = self.on_runner(SCALE.format(pool=POOL, namespace=NAMESPACE, count=count, kubectl=KUBECTL))
        if state.get("scaled") != "yes" or state.get("max") != str(count):
            raise RuntimeError(f"capacity change not confirmed (max={state.get('max')})")


def main(argv=None, live=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("verify", "egress", "open", "close"))
    parser.add_argument("--subscription", help="defaults to the current az account")
    args = parser.parse_args(argv)
    try:
        if live is None:
            subscription = args.subscription or run(["az", "account", "show", "--query", "id", "-o", "tsv"]).strip()
            live = Live(subscription)
        if args.action == "close":
            live.scale(0)
            print("Capacity closed (maxRunners=0).")
            return 0
        if args.action == "egress":
            if not live.egress():
                print("REFUSED: checks failed; job egress policy unchanged.", file=sys.stderr)
                return 2
            print("Job egress policy confirmed by read-back (state storage exception only). Capacity unchanged.")
            return 0
        if not live.verify():
            print("REFUSED: checks failed; capacity unchanged.", file=sys.stderr)
            return 2
        if args.action == "open":
            live.scale(1)
            print("Capacity open for ONE runner. Run the acceptance workflow, then 'gate.py close' unless it passes.")
        return 0
    except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
