# Dedicated development runner platform

Published MIT-licensed source for the dedicated single-node **amd64 K3s** development runner. Enrollment registers a repository-scoped ARC scale set with **zero capacity**; only the operator-run activation gate (`src/gate.py`) opens capacity, to one runner. The foundation ran the enrollment step at zero capacity. Since then the gate's live checks have shown a running listener and a scale set registered with GitHub, and jobs have run on it: the `platform-execution` acceptance workflow passed on 16 December 2026 (run 49897719650) and, with the added checks, on 21 December 2026 (run 50915694610).

## Installation contract

The first foundation pass installs the checksum-pinned K3s binary, enables Kubernetes secret encryption and verifies node readiness with enrollment absent. After WireGuard recovery, administrator approval of the vault private endpoint (since 24 December 2026 the endpoint is instead created for the session by the `up-vault` run in `platform-configs`, approved automatically), App seeding and the separate temporary read grant, a second reviewed foundation plan updates the existing VM extension without replacing the VM. It downloads a nonsecret bundle from authenticated Azure Blob using the enrollment UAMI, verifies the whole archive SHA-256 before safe extraction, then runs the internal one-shot systemd enrollment worker. The Blob endpoint is publicly reachable; anonymous blob access is disabled. This worker has no inbound HTTP endpoint.

`bin/bootstrap-runner.sh /etc/idejon-lab/enrollment.json` is reviewed host content for that bootstrap/remediation pipeline, not a command to execute on the workstation. It installs ARC from local chart archives, reads the exact administrator-seeded App secret version using the enrollment UAMI, and sends the key to Kubernetes over stdin. The key never enters Terraform, custom data, Helm values, subprocess arguments or public logs. Kubernetes retains the standard Secret reference initially; key rotation and cluster backups remain operational responsibilities.

The worker validates the exact public configuration schema in [the example](config/enrollment.example.json). Placeholder identities, image digests, commit and secret version deliberately fail validation. The secret value is JSON with exactly `github_app_id`, `github_app_installation_id`, `github_app_private_key`, `registry_username` and `registry_token`. The last two are a classic GitHub personal access token with only `read:packages` (GHCR accepts no App or fine-grained token), ideally from a dedicated machine account that can read the private `terraform-runner` package. The worker writes the first three to the `arc-github-app` Kubernetes Secret and the last two to a separate `ghcr-pull` image pull Secret, which job pods reference through `imagePullSecrets`. The kubelet uses it for pulls; it is not mounted into job containers and jobs have no Kubernetes API access. Both Secrets live in the runner namespace, so ARC components watching it may be able to read them. The secret version must contain all five keys: seeding a new vault version means updating `secret_version` and re-enrolling. A PAT that expires shows up only as `ImagePullBackOff`, so record its expiry and rotate it the same way.

The App is owned by `idejon-lab`, installed only on `platform-execution`; `githubConfigUrl` registers runners at that private repository. For repository-scoped ARC, GitHub documents repository Administration write and Metadata read permissions. This avoids exposing a runner to public pull requests or relying on paid organization runner-group restrictions. See [GitHub authentication guidance](https://docs.github.com/en/actions/how-tos/manage-runners/use-actions-runner-controller/authenticate-to-the-api).

## Bundle and supply chain

`src/bundle.py` builds the bundle **offline** from clean committed source, reviewed Linux amd64 Helm and two reviewed ARC chart archives. It binds the actual Git HEAD into the manifest; enrollment compares that with the configured source commit. It requires a separately reviewed JSON lock mapping `bin/helm`, `charts/controller.tgz`, `charts/runners.tgz` to their SHA-256 digests. Acquire the exact releases from the publishers, verify signatures/checksums and compatibility, then review the lock before building. The builder does not select a latest version or download executables. Its stdout contains only the resulting bundle digest and size.

```sh
python3 src/bundle.py --helm /path/to/linux-amd64/helm \
  --controller-chart /path/to/gha-runner-scale-set-controller.tgz \
  --runner-chart /path/to/gha-runner-scale-set.tgz \
  --lock /path/to/reviewed-input-sha256.json --output build/runner-bootstrap.tgz
```

Publish only after source/security review, into the dedicated authenticated bootstrap artifact container. Pass the exact Blob URL plus resulting archive hash to foundation. Never use SAS tokens, private keys or credentials in bundle URLs. Chart versions and controller image must be compatible; image digests are mandatory. The custom `terraform-runner` image is described below.

## Runner image

[`image/Dockerfile`](image/Dockerfile) extends the digest-pinned upstream Actions runner with a checksum-verified Terraform and Python, and removes the runner user's `sudo` and `docker` group membership. Ubuntu packages are not version-pinned, so two builds of one commit can differ; deploy by digest only.

Pull requests build the image and run `image/smoke-test.sh`. To publish, run the **Runner image** workflow on `main`. It tests again, pushes to GHCR, attests provenance and prints the `runner_image=...@sha256:` value for the enrollment configuration. The package stays private; the cluster pulls with the `registry_*` credential seeded in the vault secret. Verify a digest with:

```sh
gh attestation verify oci://ghcr.io/idejon-lab/terraform-runner@sha256:DIGEST --repo idejon-lab/runner-platform
```

Upgrade the runner base at least every 30 days (Dependabot proposes the change), then publish and update the enrollment digest.

## Isolation and activation gate

Controller and runner namespaces are separate with restricted Pod Security admission. Jobs receive no Kubernetes API token, host network, host mounts, Docker socket or privileged container mode. Job egress permits DNS and public HTTPS, excludes IMDS/link-local, Azure platform IP, loopback and private address ranges. The source adds one private exception, TCP 443 to `10.64.2.5/32` (the environment Terraform state storage private endpoint), as a separate rule; the vault endpoint `10.64.2.4` stays blocked. The operator applied it to the live cluster with `gate.py egress` on 21 December 2026; the `platform-execution` acceptance run 50915694610 then reached that address from a job while the vault endpoint, NVA, Kubernetes API and instance metadata stayed unreachable. K3s network-policy enforcement and actual IMDS denial require live tests; static policy tests alone do not establish isolation.

Installation writes a nonsecret root-only receipt under `/var/lib/idejon-lab/enrollment.json`, records the last vault-token expiry, and installs `minRunners: 0`, `maxRunners: 0`. The receipt explicitly says `installed-zero-capacity-unverified` and `github_registration_verified: false`: Helm readiness does not establish external ARC registration. The live registration and listener check is `gate.py verify`, described below; the gate does not read or update this receipt. GitHub documents zero min/max as draining capacity in [ARC scale-set configuration](https://docs.github.com/en/actions/how-tos/manage-runners/use-actions-runner-controller/deploy-runner-scale-sets).

### Activation gate

`src/gate.py` is run by the operator from a workstation with `az` and `gh` signed in. It is never run by a job.

```sh
python3 src/gate.py verify   # read-only
python3 src/gate.py egress   # apply the reviewed job egress policy, read it back; no capacity change
python3 src/gate.py open     # verify, then allow exactly one runner
python3 src/gate.py close    # back to zero
```

`egress` exists because the policy is installed at enrollment and enrollment does not re-run. It checks identity, repository and cluster health first, refuses if any fail, then applies the policy built by `src/enrollment.py` (the same function enrollment uses) with server-side apply and reads the live `runner-job-egress` back. Running it again is a no-op that still reports success. It never changes `maxRunners`.

`verify` and `open` require the live egress rules to equal the reviewed policy exactly. Until `egress` has been run on a cluster, they fail with a FAIL line naming the missing `10.64.2.5/32` TCP 443 exception.

`open` refuses unless, at the time of the run: the runner host has one identity whose only role is artifact read; no role reaches the App secret; the vault uses RBAC with public access disabled; the execution repository is private with forking disabled; and the cluster shows a running, registered listener with the job network policy equal to the reviewed policy (including the state storage exception), token-free service account and restricted pod security. It reads no local receipt.

This replaces the earlier plan to authenticate a published revocation report from `bootstrap-proofs`: for a single operator, checking the live state is the authority. Checks cannot see roles inherited from management groups that the operator has no permission to list. Run the `Runner acceptance` workflow in `platform-execution` after `open`, and `close` unless it passes. A capacity change survives reboots.

## Verification

```sh
python3 -m unittest discover -s tests -v
```

Offline tests cover malicious tar paths/types, reviewed input hashes, source-commit binding, exact config admission, zero-capacity values, job isolation, secret tenant/version binding, server-side Secret delivery, and suppression of sensitive subprocess output. Credential-free GitHub CI runs these checks when published. The tests in this repository run offline and prove none of the live behaviour. Live evidence comes from the `platform-execution` acceptance workflow, which runs on this runner: run 50915694610 on 21 December 2026 passed 19 job-boundary checks (no instance metadata, vault endpoint, Kubernetes API, NVA or plain HTTP; the one state endpoint reachable) and 26 sign-in and state-access checks, including refusals outside the `dev01` identity's scope. A node rebuild and re-enrollment have not been tested. No SemVer release tag should be issued until the example/installation proof and required checks are green. Single-node operation explicitly accepts downtime. ARM64 remains a later pool.
