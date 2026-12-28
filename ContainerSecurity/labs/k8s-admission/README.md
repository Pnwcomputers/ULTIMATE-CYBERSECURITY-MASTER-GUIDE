<a id="kubernetes-admission-rbac--networkpolicy-lab"></a>

# ☸️ Kubernetes Admission, RBAC & NetworkPolicy Lab

<!-- section-navigation -->
[Parent Section](../../README.md) · [Master Index](../../../README.md) · [Start Here](../../../START_HERE.md) · [Documentation Index](../../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Observed admission, access and network decisions on a disposable cluster**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../../README.md)*

![Section](https://img.shields.io/badge/Section-ContainerSecurity-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-11-28 (24 of 24 cases passed in CI run 46226561778; synthetic workloads on a disposable kind cluster only)_

> [!IMPORTANT]
> **Scope & safety:** every case runs against a **disposable, single-node kind cluster** that the CI job creates on the GitHub-hosted runner and deletes afterwards. The API server listens on `127.0.0.1` only and no host ports are mapped. The workloads are synthetic and illustrative: a pinned BusyBox image that sleeps or serves one static line, plus Pods that the policies are meant to reject. The rejected images use the reserved name `registry.example.test` and are never pulled. The runner refuses any kube context whose name does not start with `kind-`, so it cannot be pointed at a shared cluster by mistake. Only run it against clusters you own and are allowed to change.

**Prerequisites:** [Kubernetes security](../../kubernetes.md) · [Container security index](../../README.md) · Docker, plus the pinned kind and kubectl binaries, for a local run.

<a id="purpose"></a>
## 🎯 Purpose

Show, with observed API server output, what four built-in Kubernetes controls actually decide:

- **Pod Security Admission (PSA):** namespace labels that enforce or warn on the `restricted` Pod Security Standard.
- **ValidatingAdmissionPolicy (VAP):** a CEL policy, stable since Kubernetes v1.30, that allows only one digest-pinned image repository.
- **RBAC:** a namespaced read-only Role bound to a ServiceAccount, checked with `kubectl auth can-i` and with a real short-lived token.
- **NetworkPolicy:** default-deny ingress followed by a label-scoped allow rule, enforced by kind's default CNI.

The [Kubernetes security guide](../../kubernetes.md) explains these controls. This lab records what one pinned cluster did with them.

## ⚙️ Function

[`run_lab.py`](./run_lab.py) applies the manifests to a disposable kind cluster, runs the 24 cases listed in [`manifest.json`](./manifest.json), compares each result with its expectation and writes an evidence file.

## 🏆 Goal

See which requests each control allows, warns about or denies on one pinned cluster, with evidence that can be compared with a later run.

## 📋 When To Use

- Learning what Pod Security Admission, ValidatingAdmissionPolicy, RBAC and NetworkPolicy decide in practice
- Checking a claim in the [Kubernetes security guide](../../kubernetes.md) against observed output
- Practicing on a disposable cluster, never on production

## 📑 Table Of Contents

- [Layout](#️-layout)
- [How The Cases Work](#-how-the-cases-work)
- [Expected Results](#-expected-results)
- [Run In CI](#-run-in-ci)
- [Run Locally](#-run-locally)
- [Observed CI Evidence](#-observed-ci-evidence)
- [Evidence Interpretation](#-evidence-interpretation)
- [Limitations](#️-limitations)
- [See Also](#-see-also)

<a id="layout"></a>
## 🗂️ Layout

| Path | Content |
| --- | --- |
| `kind-config.yaml` | One control-plane node, API server on loopback, default CNI (kindnetd) |
| `manifests/namespaces.yaml` | Six lab namespaces. PSA labels are pinned to `v1.37`, not `latest` |
| `manifests/psa/` | Privileged Pod, Pod with no `securityContext`, restricted-compliant Pod, privileged Deployment |
| `manifests/vap/` | `image-allowlist.example.test` policy and binding, plus four test Pods |
| `manifests/rbac/reader.yaml` | ServiceAccount `lab-reader`, Role `pod-and-pod-logs-reader`, RoleBinding |
| `manifests/netpol/` | `web` server, `client-allowed` (`access: "true"`), `client-denied`, and two NetworkPolicies |
| `manifest.json` | Tool and image pins, setup, the 24 cases with expectations, SHA-256 table |
| `run_lab.py` | Stdlib runner; `--update-hashes` refreshes the SHA-256 table |
| `evidence/ci-run-<id>.json` | Evidence downloaded from a CI run, named by run ID |

### Pins

| Item | Pin | Source |
| --- | --- | --- |
| kind | v0.33.0, `kind-linux-amd64` SHA-256 `aee61515…8e0d` | kind v0.33.0 release asset `.sha256sum` |
| Node image | `kindest/node:v1.37.0@sha256:a1ed56cf…0ae5` | kind v0.33.0 release notes ("You *must* use the `@sha256` digest") |
| kubectl | v1.37.3, linux/amd64 SHA-256 `9a1b55af…b07c` | `dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl.sha256` |
| Workload image | `busybox:1.38.0@sha256:a46257e0…5fa4` (multi-platform index digest) | `docker-library/repo-info` `repos/busybox/remote/1.38.0.md` |

The workflow verifies both binaries with `sha256sum -c` before using them. The full values are in [`manifest.json`](./manifest.json), and an offline test fails if the workflow and the manifest disagree.

<a id="how-the-cases-work"></a>
## 📖 How The Cases Work

The runner applies the namespaces, the VAP policy and binding, and the RBAC objects. It waits for each namespace's `default` ServiceAccount, then starts the three NetworkPolicy Pods and waits until they are Ready. It then runs the cases in manifest order:

- **`create` cases** run `kubectl create -f <file>` and compare the exit code and output with the expectation. Admitted Pods must also become Ready, and their `imageID` must contain the pinned digest. The first VAP case first polls with `--dry-run=server` until the policy takes effect, because policy activation is asynchronous. The unbound-namespace control uses only a server-side dry run, so nothing is persisted or pulled.
- **`replicaset-blocked`** creates a privileged Deployment in the enforcing namespace. The Deployment itself is admitted, because PSA enforce mode checks Pods rather than workload objects. The runner then waits for the ReplicaSet's `ReplicaFailure` condition to carry the PodSecurity message.
- **`can-i`** runs `kubectl auth can-i <verb> <resource> --as system:serviceaccount:k8s-lab-rbac:lab-reader`. kubectl exits 0 for `yes` and 1 for `no`.
- **`token`** gets a 10-minute bound token with `kubectl create token lab-reader` and calls the API with it through an empty kubeconfig, so the request is authenticated as the ServiceAccount and not impersonated. The token is redacted from the evidence.
- **`reach`** runs `wget -q -T 2 -O - http://<web Pod IP>:8080/` with `kubectl exec` from a client Pod. An attempt counts as reachable only if wget exits 0 and prints the token `k8s-admission-lab-ok`. NetworkPolicy programming is eventually consistent, so the runner polls until the expected state appears and then requires it to hold for 2 or 3 more consecutive attempts. Strict cases fail on any attempt in the other state.

<a id="expected-results"></a>
## 📊 Expected Results

These are expectations from `manifest.json`, not observations.

| Case | Expectation |
| --- | --- |
| `psa-enforce-rejects-privileged-pod` | rc 1; `pods "psa-privileged" is forbidden: violates PodSecurity "restricted:v1.37": privileged (container "app" must not set securityContext.privileged=true)` |
| `psa-enforce-rejects-unhardened-pod` | rc 1; the message lists `allowPrivilegeEscalation != false`, `unrestricted capabilities`, `runAsNonRoot != true` and `seccompProfile` |
| `psa-enforce-admits-restricted-pod` | rc 0, no warning, Pod Ready on the pinned digest |
| `psa-warn-admits-with-warning` | rc 0 with `Warning: would violate PodSecurity "restricted:v1.37"` |
| `psa-enforce-blocks-deployment-pods` | Deployment created, ReplicaSet `ReplicaFailure` mentions `violates PodSecurity "restricted:v1.37"` |
| `vap-denies-unlisted-registry` | rc 1; `ValidatingAdmissionPolicy 'image-allowlist.example.test' with binding 'image-allowlist-binding.example.test' denied request: every container image must come from docker.io/library/busybox (lab allowlist)` |
| `vap-denies-tag-only-image` | rc 1; `... denied request: every container image must be pinned by @sha256 digest` |
| `vap-admits-pinned-allowlisted-pod` | rc 0, Pod Ready on the pinned digest |
| `vap-unbound-namespace-not-enforced` | rc 0, `created (server dry run)`, because the binding does not select that namespace |
| `rbac-can-list-pods` | `yes`, rc 0 |
| `rbac-can-get-pod-logs` | `yes`, rc 0 (`--subresource log`) |
| `rbac-cannot-get-secrets` | `no`, rc 1 |
| `rbac-cannot-create-pods` | `no`, rc 1 |
| `rbac-cannot-create-rolebindings` | `no`, rc 1 |
| `rbac-cannot-list-pods-other-namespace` | `no`, rc 1 (namespace `default`) |
| `rbac-cannot-list-nodes` | `no`, rc 1 (cluster-scoped) |
| `rbac-token-lists-pods` | rc 0, `No resources found in k8s-lab-rbac namespace.` |
| `rbac-token-secrets-forbidden` | rc 1, `secrets is forbidden: User "system:serviceaccount:k8s-lab-rbac:lab-reader" cannot list resource "secrets" ...` |
| `netpol-baseline-labelled-client-reaches` | reachable (positive control, no policy yet) |
| `netpol-baseline-unlabelled-client-reaches` | reachable (positive control) |
| `netpol-default-deny-blocks-labelled-client` | blocked after `default-deny-ingress` is applied |
| `netpol-default-deny-blocks-unlabelled-client` | blocked on every attempt (strict) |
| `netpol-allow-restores-labelled-client` | reachable after `allow-web-from-access` is applied |
| `netpol-allow-still-blocks-unlabelled-client` | blocked on every attempt (strict) |

<a id="run-in-ci"></a>
## 🤖 Run In CI

[`.github/workflows/k8s-admission-lab.yml`](../../../.github/workflows/k8s-admission-lab.yml) runs on pull requests and pushes that touch this folder, the test module or the workflow, and on `workflow_dispatch`. It has `permissions: contents: read`, uses SHA-pinned actions and no secrets. On `ubuntu-24.04` it:

1. Runs [`tools/tests/test_k8s_admission_lab.py`](../../../tools/tests/test_k8s_admission_lab.py) with `PNWC_K8S_ADMISSION_PRODUCING_EVIDENCE=1`, which skips only the stale-evidence check.
2. Downloads kind and kubectl and checks their SHA-256 values.
3. Creates the cluster from the pinned node digest and runs `run_lab.py --require-complete`.
4. Uploads `k8s-admission-evidence.json` as the artifact `k8s-admission-evidence-<run id>`, prints diagnostics on failure, and deletes the cluster.

`guide-tests.yml` runs the same test module without the skip, so committed evidence that no longer matches the inputs fails there. It runs on every pull request, but on push only when `tools/**` changes, so a push that touches only this folder does not trigger it. The check passed in a manual dispatch, [run 46226975131](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46226975131), at `c55a35c`.

<a id="run-locally"></a>
## 💻 Run Locally

Only on a machine where you may create a throwaway cluster:

```bash
kind create cluster --name k8s-admission-lab \
  --image kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5 \
  --config ContainerSecurity/labs/k8s-admission/kind-config.yaml --wait 180s
python3 -B ContainerSecurity/labs/k8s-admission/run_lab.py --require-complete \
  --context kind-k8s-admission-lab --evidence /tmp/k8s-admission-evidence.json
kind delete cluster --name k8s-admission-lab
python3 -B -m unittest tools/tests/test_k8s_admission_lab.py -v
```

A local run writes `evidence_origin: local-observed`. Only CI output (`ci-observed`) is committed. After editing a manifest, run `run_lab.py --update-hashes` and commit the new hashes together with fresh CI evidence.

<a id="observed-ci-evidence"></a>
## 🧾 Observed CI Evidence

Evidence: [`evidence/ci-run-46226561778.json`](./evidence/ci-run-46226561778.json), downloaded from the `k8s-admission-evidence-46226561778` artifact of [CI run 46226561778](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46226561778) (commit `25a96e0`).

- **Runner:** Python 3.12.16 on `Linux-7.0.0-1020-azure-x86_64-with-glibc2.39` (`ubuntu-24.04`).
- **Tools:** kind v0.33.0 and kubectl v1.37.3, both SHA-256 verified. The server reported v1.37.0.
- **Node:** kubelet v1.37.0, containerd 2.3.4, Debian GNU/Linux 13 (trixie) node image. The kube-system DaemonSets were `kindnet` (`docker.io/kindest/kindnetd:v20260820-69b56db7`) and `kube-proxy`.
- **Summary:** 24 of 24 cases passed. Input hashes and tool pins matched the manifest. No case needed more polling than its confirmation count: every NetworkPolicy case saw the expected state on its first attempt.

| Case | Kind | Observed output | Observed |
| --- | --- | --- | --- |
| `psa-enforce-rejects-privileged-pod` | psa | rc 1; `privileged (...)` reported first, then the four other restricted failures | observed pass |
| `psa-enforce-rejects-unhardened-pod` | psa | rc 1; all four expected reasons listed | observed pass |
| `psa-enforce-admits-restricted-pod` | psa | rc 0, no warning; Ready, `imageID` `busybox@sha256:a46257e0…5fa4` | observed pass |
| `psa-warn-admits-with-warning` | psa | rc 0, `pod/psa-default created` plus the `Warning: would violate PodSecurity` line | observed pass |
| `psa-enforce-blocks-deployment-pods` | psa | Deployment created; `ReplicaFailure`: `pods "psa-privileged-deploy-…" is forbidden: violates PodSecurity`; 0 ready replicas | observed pass |
| `vap-denies-unlisted-registry` | vap | rc 1, allowlist message only | observed pass |
| `vap-denies-tag-only-image` | vap | rc 1, digest message only | observed pass |
| `vap-admits-pinned-allowlisted-pod` | vap | rc 0; Ready on the pinned digest | observed pass |
| `vap-unbound-namespace-not-enforced` | vap | rc 0, `pod/vap-unbound-control created (server dry run)` | observed pass |
| `rbac-can-list-pods` | rbac | `yes`, rc 0 | observed pass |
| `rbac-can-get-pod-logs` | rbac | `yes`, rc 0 | observed pass |
| `rbac-cannot-get-secrets` | rbac | `no`, rc 1 | observed pass |
| `rbac-cannot-create-pods` | rbac | `no`, rc 1 | observed pass |
| `rbac-cannot-create-rolebindings` | rbac | `no`, rc 1 | observed pass |
| `rbac-cannot-list-pods-other-namespace` | rbac | `no`, rc 1 | observed pass |
| `rbac-cannot-list-nodes` | rbac | `no`, rc 1, plus `Warning: resource 'nodes' is not namespace scoped` | observed pass |
| `rbac-token-lists-pods` | rbac | rc 0, `No resources found in k8s-lab-rbac namespace.` | observed pass |
| `rbac-token-secrets-forbidden` | rbac | rc 1, `Error from server (Forbidden): secrets is forbidden: User "system:serviceaccount:k8s-lab-rbac:lab-reader" cannot list resource "secrets" ...` | observed pass |
| `netpol-baseline-labelled-client-reaches` | netpol | reachable ×2 | observed pass |
| `netpol-baseline-unlabelled-client-reaches` | netpol | reachable ×2 | observed pass |
| `netpol-default-deny-blocks-labelled-client` | netpol | blocked ×3 (`wget: download timed out`, rc 1) | observed pass |
| `netpol-default-deny-blocks-unlabelled-client` | netpol | blocked ×3 | observed pass |
| `netpol-allow-restores-labelled-client` | netpol | reachable ×3 | observed pass |
| `netpol-allow-still-blocks-unlabelled-client` | netpol | blocked ×3 | observed pass |

<a id="evidence-interpretation"></a>
## 🔍 Evidence Interpretation

- The privileged Pod was rejected with every failed restricted check listed in one message, not only `privileged`. Expect several reasons per rejection.
- A pass means this kind cluster, at the pinned versions, returned the expected exit code and message text, and for admitted Pods reached Ready on the pinned image digest.
- A NetworkPolicy pass means kindnetd, which has shipped kube-network-policies since kind v0.24.0, enforced the policy for Pod-IP traffic within one namespace on one node.
- `summary.input_hashes_match` and `summary.tool_pins_match` confirm that the manifests and the kind, kubectl and server versions matched the manifest.

<a id="limitations"></a>
## ⚠️ Limitations

- **One cluster shape.** A single node, kind's default admission configuration and kindnetd. Managed services such as EKS, GKE and AKS, other CNIs (Calico, Cilium) and multi-node routing were not tested. NetworkPolicy semantics depend on the CNI.
- **NetworkPolicy scope.** Ingress only, Pod IP to Pod IP within one namespace. Egress policies, DNS, Services, `namespaceSelector` and `ipBlock` rules were not exercised.
- **PSA.** Only the `restricted` level at version `v1.37`, through namespace labels. The cluster-wide `AdmissionConfiguration` defaults and exemptions were not changed or tested. Audit mode was not tested because the kind cluster has no audit log configured.
- **VAP.** The policy checks `containers` and `initContainers` on Pod CREATE and UPDATE. It does not match ephemeral containers, which are added through the `pods/ephemeralcontainers` subresource, or workload objects such as Deployments. A prefix allowlist is not signature verification: it does not prove who built an image.
- **RBAC.** `kubectl auth can-i` reflects RBAC as the API server evaluates it for an impersonated user. The token cases call the API directly, but only for `list pods` and `list secrets`.
- **No runtime, audit or secret-at-rest controls.** Falco, audit logging, encryption at rest and image-signature admission are outside this lab.
- **Pins.** kind and kubectl are verified by SHA-256 against values copied from their release pages, not by signature. The node and BusyBox images are pinned by digest and pulled from their public registries during the run.

<a id="see-also"></a>
## 📎 See Also

- [Kubernetes security](../../kubernetes.md): RBAC, Pod Security Standards and NetworkPolicy background
- [Container security](../../containers.md): image and runtime hardening
- [Software supply chain assessment](../../software-supply-chain-assessment.md): image provenance and signing
- [Identity detections lab](../../../Cloud/Identity/detections/README.md): the CI evidence layout this lab follows

---

<!-- section-footer -->
[Parent Section](../../README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /section-footer -->
