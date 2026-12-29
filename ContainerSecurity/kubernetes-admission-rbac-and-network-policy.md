# 🛡️ Kubernetes Admission, RBAC & Network Policy

_Last reviewed: 2026-11-29 (release metadata rechecked; worked examples observed in [k8s-admission lab](labs/k8s-admission/README.md) CI run 46226561778, 24 of 24 cases, on a disposable kind v0.33.0 / Kubernetes v1.37.0 cluster; other statements are from Kubernetes and project documentation)_

> [!CAUTION]
> **Authorized use only.** Apply and test these controls only on clusters you own or are explicitly permitted to change. Admission policies with `failurePolicy: Fail` and default-deny network policies can stop existing workloads; try them on a disposable cluster first. See [LEGAL.md](../LEGAL.md).

**Related reading:** [Software supply-chain assessment](software-supply-chain-assessment.md)

**Prerequisites:** [Kubernetes security](kubernetes.md) · [Container security](containers.md) · [Glossary](../GLOSSARY.md).

## 🎯 Purpose

Show how to design RBAC, enforce Pod Security Standards, write admission policy, and isolate Pod traffic, using output from a real cluster rather than documentation alone.

## ⚙️ Function

Covers RBAC role design and checks, Pod Security Admission (PSA), ValidatingAdmissionPolicy (VAP) compared with Kyverno and OPA Gatekeeper, image-signature admission, and NetworkPolicy. Each section points to the lab case that exercised it and states what the lab did not test.

## 🏆 Goal

Let a reader build a namespace baseline (least-privilege roles, `restricted` Pod Security, an image policy, default-deny ingress) and verify each control with a command whose exit code proves the result.

## 📋 When To Use

- Hardening a namespace or cluster before onboarding workloads
- Choosing between built-in admission and a policy engine
- Verifying that a policy actually blocks what it claims to

## 📑 Table Of Contents

- [Where Each Control Acts](#️-where-each-control-acts)
- [RBAC Design](#-rbac-design)
- [Pod Security Admission](#️-pod-security-admission)
- [ValidatingAdmissionPolicy](#-validatingadmissionpolicy)
- [VAP, Kyverno Or Gatekeeper](#-vap-kyverno-or-gatekeeper)
- [Image-Signature Admission](#-image-signature-admission)
- [NetworkPolicy](#-networkpolicy)
- [What The Lab Did Not Cover](#-what-the-lab-did-not-cover)
- [See Also](#-see-also)

<a id="where-each-control-acts"></a>
## 🛡️ Where Each Control Acts

```mermaid
flowchart LR
    U[Client or ServiceAccount] -->|authn| A[API server]
    A -->|RBAC: may this subject do this verb?| B{Authorized}
    B -->|admission: PSA, VAP, webhooks| C{Admitted}
    C --> E[(etcd)]
    E --> K[kubelet starts Pod]
    K -->|NetworkPolicy via CNI| N[Pod traffic]
```

RBAC decides *who* may make a request. Admission decides whether *this object* is acceptable. NetworkPolicy acts after the Pod runs and depends entirely on the network plugin. A gap in one layer is not covered by the others.

<a id="rbac-design"></a>
## 🔑 RBAC Design

Principles, from the [RBAC documentation](https://kubernetes.io/docs/reference/access-authn-authz/rbac/):

- Prefer namespaced `Role` and `RoleBinding` over cluster-wide grants. Use `resourceNames` to narrow to named objects.
- Give each workload its own ServiceAccount. A ServiceAccount's username is `system:serviceaccount:<namespace>:<name>` (singular); the group for all ServiceAccounts in a namespace is `system:serviceaccounts:<namespace>` (plural).
- Treat these as privileged: `get`/`list`/`watch` on `secrets`, `create` on `pods` or workload objects (a Pod can mount any Secret in its namespace), `bind`/`escalate`, `create` on `rolebindings`, `impersonate`, and anything on `nodes/proxy`. [kubernetes.md](kubernetes.md#rbac) lists the dangerous verbs.

The lab's read-only role ([`manifests/rbac/reader.yaml`](labs/k8s-admission/manifests/rbac/reader.yaml)):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-and-pod-logs-reader
  namespace: k8s-lab-rbac
rules:
  - apiGroups: [""]
    resources: ["pods", "pods/log"]
    verbs: ["get", "list"]
```

### Checking A Grant

`kubectl auth can-i` exits 0 for `yes` and 1 for `no` (kubectl source `cani.go`), and `-q` suppresses the output. That makes it a deterministic CI assertion:

```bash
SA=system:serviceaccount:k8s-lab-rbac:lab-reader
kubectl auth can-i list pods -n k8s-lab-rbac --as "$SA"                  # yes, rc 0
kubectl auth can-i get pods --subresource log -n k8s-lab-rbac --as "$SA" # yes, rc 0
kubectl auth can-i get secrets -n k8s-lab-rbac --as "$SA"                # no,  rc 1
kubectl auth can-i create rolebindings -n k8s-lab-rbac --as "$SA"        # no,  rc 1
kubectl auth can-i list pods -n default --as "$SA"                       # no,  rc 1
```

All of these matched in CI. `can-i` uses impersonation, so the lab also called the API with a real 10-minute token from `kubectl create token lab-reader`. Listing Secrets with it failed with:

```text
Error from server (Forbidden): secrets is forbidden: User "system:serviceaccount:k8s-lab-rbac:lab-reader" cannot list resource "secrets" in API group "" in the namespace "k8s-lab-rbac"
```

Test negative grants as well as positive ones. A role that "works" may also allow far more than intended.

<a id="pod-security-admission"></a>
## 🛡️ Pod Security Admission

PSA has been stable since v1.25 ([docs](https://kubernetes.io/docs/concepts/security/pod-security-admission/)). Namespaces opt in with labels `pod-security.kubernetes.io/<MODE>: <LEVEL>` and `pod-security.kubernetes.io/<MODE>-version: <VERSION>`, where MODE is `enforce`, `audit` or `warn`, and LEVEL is `privileged`, `baseline` or `restricted`.

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: k8s-lab-psa-restricted
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.37
```

Pin `-version` to the cluster's minor version rather than `latest`, so an upgrade cannot silently change what is enforced. Then move the pin deliberately after testing.

### Observed Behaviour

| Lab case | Result in CI |
| --- | --- |
| `psa-enforce-rejects-privileged-pod` | rc 1: `pods "psa-privileged" is forbidden: violates PodSecurity "restricted:v1.37": privileged (container "app" must not set securityContext.privileged=true), …` followed by the four other restricted failures |
| `psa-enforce-rejects-unhardened-pod` | rc 1, listing `allowPrivilegeEscalation != false`, `unrestricted capabilities`, `runAsNonRoot != true`, `seccompProfile` |
| `psa-warn-admits-with-warning` | rc 0, `pod/psa-default created` plus `Warning: would violate PodSecurity "restricted:v1.37": …` |
| `psa-enforce-blocks-deployment-pods` | The **Deployment was created**; its ReplicaSet's `ReplicaFailure` condition carried the PodSecurity message, with 0 ready replicas |

> [!IMPORTANT]
> `enforce` checks Pods only; per the docs it "is **not** applied to workload resources". A Deployment that violates the level is accepted and then never gets Pods. Use `warn` and `audit` (which do apply to workload objects) to see the problem at apply time, and check ReplicaSet conditions in CI.

### A Restricted-Compliant Pod

From [`compliant-pod.yaml`](labs/k8s-admission/manifests/psa/compliant-pod.yaml), admitted with no warning and Ready in CI:

```yaml
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    runAsGroup: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: docker.io/library/busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
```

`runAsNonRoot: true` alone is not enough if the image's default user is root: set a non-zero `runAsUser` or use an image built to run as non-root.

<a id="validatingadmissionpolicy"></a>
## ✅ ValidatingAdmissionPolicy

VAP is stable since v1.30 (`admissionregistration.k8s.io/v1`, [docs](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)). Rules are Common Expression Language (CEL) expressions evaluated in the API server, with no webhook to run. A policy has no effect until a `ValidatingAdmissionPolicyBinding` selects where it applies. `validationActions` takes `Deny`, `Warn` and `Audit`, and `Deny` and `Warn` may not be combined.

The lab's image allowlist ([`image-allowlist-policy.yaml`](labs/k8s-admission/manifests/vap/image-allowlist-policy.yaml)), abridged:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: image-allowlist.example.test
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
  variables:
    - name: images
      expression: >-
        object.spec.containers.map(c, c.image) +
        (has(object.spec.initContainers) ? object.spec.initContainers.map(c, c.image) : [])
  validations:
    - expression: "variables.images.all(i, i.contains('@sha256:'))"
      message: "every container image must be pinned by @sha256 digest"
      reason: Forbidden
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: image-allowlist-binding.example.test
spec:
  policyName: image-allowlist.example.test
  validationActions: [Deny]
  matchResources:
    namespaceSelector:
      matchLabels:
        lab.example.test/image-policy: enforced
```

Observed in CI:

- An image from `registry.example.test` was denied: `ValidatingAdmissionPolicy 'image-allowlist.example.test' with binding 'image-allowlist-binding.example.test' denied request: every container image must come from docker.io/library/busybox (lab allowlist)`.
- A tag-only image was denied with the digest message.
- In a namespace without the label, the same Pod was admitted (`created (server dry run)`): the binding, not the policy, decides scope.
- Policy activation is asynchronous, so the lab polled with `--dry-run=server` until the first denial appeared.

Gaps to close in a real policy: this one does not match `ephemeralContainers` (added through the `pods/ephemeralcontainers` subresource) or workload objects such as Deployments, and a registry prefix says nothing about who built the image.

<a id="vap-kyverno-or-gatekeeper"></a>
## 📦 VAP, Kyverno Or Gatekeeper

| | ValidatingAdmissionPolicy | [Kyverno](https://github.com/kyverno/kyverno) | [OPA Gatekeeper](https://github.com/open-policy-agent/gatekeeper) |
| --- | --- | --- | --- |
| Runs in | API server (built in) | Admission webhook | Admission webhook |
| Language | CEL | YAML and CEL policy CRDs | Rego in `ConstraintTemplate`s |
| Latest release (2026-11-29) | Ships with Kubernetes | v1.20.0 | v3.23.1 |
| Mutation | No (validation only); the separate built-in `MutatingAdmissionPolicy` is stable since v1.36 (feature-gate reference), not tested here | Yes (`MutatingPolicy` and `ClusterPolicy` CRDs) | Yes (mutation CRDs) |
| Image signature checks | No | Yes (`ImageValidatingPolicy` with `cosign` and `notary` attestors) | Not built in; the README lists external data support |
| Reporting | `Audit` action records violations in the API server audit log | Policy report CRDs | Audit functionality (README) |
| Failure dependency | None beyond the API server | Webhook availability | Webhook availability |

Use VAP for structural rules (labels, fields, image references) because it has no extra component that can fail. Add a policy engine when you need mutation beyond what CEL-based `MutatingAdmissionPolicy` offers, signature verification, generation of resources, or reports on objects that already exist. Both Kyverno and Gatekeeper are Apache-2.0 licensed. Neither was deployed in this repository's lab.

<a id="image-signature-admission"></a>
## 🔐 Image-Signature Admission

Admission is where a [verification policy](signing-and-provenance.md#verification-policy) gets enforced. Options documented upstream (none tested here):

- **Kyverno `ImageValidatingPolicy`** (`policies.kyverno.io`, served as `v1`, `v1beta1` and `v1alpha1` in the v1.20.0 CRDs) with `matchImageReferences`, `attestors` (`cosign` with key or `keyless` identity, or `notary`) and CEL `validations`.
- **[Sigstore policy-controller](https://github.com/sigstore/policy-controller)** v0.15.1: an admission controller that enforces `ClusterImagePolicy` objects "based on verifiable supply-chain metadata from `cosign`", configured per namespace. Its README notes it resolves tags so the running image matches the admitted one.

Whatever you choose: require digests (the VAP above can do that without a webhook), pin the signer identity and issuer, decide the `failurePolicy` deliberately, and exempt the policy engine's own namespace with care.

<a id="networkpolicy"></a>
## 🌐 NetworkPolicy

NetworkPolicy works only if the CNI plugin enforces it. kind's default CNI, kindnetd, has enforced it since kind v0.24.0 ("Out-of-the-box support for network policy via sigs.k8s.io/kube-network-policies"), which is what the lab relied on. Per the [concepts page](https://kubernetes.io/docs/concepts/services-networking/network-policies/), Pods are non-isolated until a policy selects them, and policies are additive (allow rules only).

The lab's sequence:

```yaml
# 1. default-deny-ingress.yaml: select every Pod, allow no ingress
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: k8s-lab-netpol
spec:
  podSelector: {}
  policyTypes:
    - Ingress
---
# 2. allow-web-from-access.yaml: let labelled clients reach the web Pod on 8080
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-web-from-access
  namespace: k8s-lab-netpol
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              access: "true"
      ports:
        - protocol: TCP
          port: 8080
```

| Stage | Labelled client | Unlabelled client |
| --- | --- | --- |
| No policy | Reached (×2) | Reached (×2) |
| After default-deny | Blocked (×3, `wget: download timed out`) | Blocked (×3) |
| After allow rule | Reached (×3) | Blocked (×3) |

Always run the "no policy" positive control first. Otherwise a broken client or server looks like a working deny.

Practical notes from the documentation:

- Policy programming is eventually consistent: there is "no way to tell from the Kubernetes API when exactly that happens", and new Pods may start before they are protected. The lab polls until the expected state appears and then requires it to hold.
- "A default deny-all egress policy also blocks DNS traffic". If you add `Egress` to `policyTypes`, add an explicit allow to the cluster DNS Pods. The lab did not test egress.

<a id="what-the-lab-did-not-cover"></a>
## 🧪 What The Lab Did Not Cover

- One single-node kind cluster with kindnetd. Managed clusters (EKS, GKE, AKS), other CNIs (Calico, Cilium) and multi-node routing behave differently.
- PSA `audit` mode, cluster-wide `AdmissionConfiguration` defaults and exemptions.
- Egress, DNS, Service traffic, `namespaceSelector` and `ipBlock` rules.
- Kyverno, Gatekeeper and signature-verifying admission.

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [k8s-admission lab](labs/k8s-admission/README.md): every manifest, expectation and observed output referenced above
- [Kubernetes security](kubernetes.md): attack surface, PSA levels and attack paths
- [Workload identity & secrets](workload-identity-and-secrets.md): ServiceAccount tokens and Secret protection
- [Container runtime detection](container-runtime-detection.md): what to watch after admission
- [Signing & provenance](signing-and-provenance.md): the signatures an admission policy should verify
- [README.md](README.md) - Container & Kubernetes Security section index
- [kubernetes.md](kubernetes.md) - Kubernetes security fundamentals
- [../Cloud/README.md](../Cloud/README.md) - Managed Kubernetes in the cloud section

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
