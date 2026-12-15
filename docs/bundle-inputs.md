# Reviewed bundle inputs (proposed)

`config/reviewed-inputs.json` is the lock that `src/bundle.py --lock` checks. It is a proposal until a human has reviewed the evidence below. Retrieved 2026-12-15.

| Input | Version | Source | SHA-256 |
|---|---|---|---|
| `bin/helm` | Helm v4.3.3, linux/amd64 | `https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz` (`helm` inside `linux-amd64/`) | `aa3a2a5e…485d5a` (binary) |
| `charts/controller.tgz` | `gha-runner-scale-set-controller` 0.15.1 | `oci://ghcr.io/actions/actions-runner-controller-charts/gha-runner-scale-set-controller:0.15.1` | `248807b8…cd747` (chart layer) |
| `charts/runners.tgz` | `gha-runner-scale-set` 0.15.1 | `oci://ghcr.io/actions/actions-runner-controller-charts/gha-runner-scale-set:0.15.1` | `233b3c53…247b1` (chart layer) |

Full digests are in the JSON file.

## Evidence

- **Helm archive** `6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656` matched both the published `.sha256sum` and the GitHub release notes. Both come from the Helm project, so this detects corruption, not a compromised release. No detached signature is published for this release (the `.asc` URL returns 404), and GPG was not available to verify one.
- **Binary** is an ELF64 x86-64 executable, as `bundle.py` also enforces. It was not run.
- **Charts** were fetched by digest from the publisher's registry. The SHA-256 of each downloaded layer equals its OCI layer digest. Manifest digests: controller `sha256:c2497a6d…a3aae`, scale set `sha256:2ae7e43d…1e365`. Both charts declare `version` and `appVersion` 0.15.1, so they are compatible with each other.
- **Not verified:** publisher attestations. `gh attestation verify` could not run here and the attestation API returned nothing for these artifacts. Do not describe these inputs as signature-verified.
- **Controller access to Secrets:** with `watchSingleNamespace`, the chart's namespaced Role lets the controller `get`, `create`, `update`, `patch` and `delete` Secrets in the runner namespace. It can therefore read both `arc-github-app` and `ghcr-pull`. Job pods cannot.

## Draft enrollment values

Nonsecret, not final. `tenant_id`, `enrollment_client_id`, `vault_uri`, `secret_version` and `source_commit` come from the deployment, and `source_commit` must be the runner-platform commit the bundle is built from.

```json
{
  "controller_image": "ghcr.io/actions/gha-runner-scale-set-controller:0.15.1@sha256:4b51a20db717b194e2f3fa96cfe2ddcb21602811f79053c75fd1a383517b9f90",
  "runner_image": "ghcr.io/idejon-lab/terraform-runner@sha256:fdf6e25694e44120ea6db889c24b8b3228d4f1a17453050ec75791c00040ca2b"
}
```

The controller digest is the multi-platform index (amd64 and arm64) for tag 0.15.1.

## Not yet tested

No Helm render, install or registration test has run. Helm 4 with these charts and with `enrollment.py`'s `upgrade --install --wait` is unproven. If you prefer a Helm 3 line, replace the first row and re-pin.

## Build

```sh
python3 src/bundle.py --helm linux-amd64/helm --controller-chart controller.tgz \
  --runner-chart runners.tgz --lock config/reviewed-inputs.json --output build/runner-bootstrap.tgz
```

Run it from a clean checkout of the merged commit that `source_commit` names.
