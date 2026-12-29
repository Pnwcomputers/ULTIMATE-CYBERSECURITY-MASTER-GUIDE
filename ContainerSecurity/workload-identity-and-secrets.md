# 🔑 Workload Identity & Secrets

_Last reviewed: 2026-11-29 (bound-token RBAC behaviour observed in [k8s-admission lab](labs/k8s-admission/README.md) CI run 46226561778; project versions and external-secret behavior were rechecked against official release and project documentation; external stores and cloud workload identity were not tested here)_

**⚡ Jump to:** [Review Checklist](#️-review-checklist)

**Prerequisites:** [Kubernetes security](kubernetes.md) · [Kubernetes admission, RBAC & network policy](kubernetes-admission-rbac-and-network-policy.md) · [Conditional access & workload identities](../Cloud/Identity/conditional-access-and-workload-identities.md).

## 🎯 Purpose

Explain how Kubernetes workloads prove who they are, how to keep their credentials short-lived, and how to protect Secret objects at rest and outside the cluster.

## ⚙️ Function

Covers bound ServiceAccount tokens, encryption of Secrets in etcd, external secret stores (External Secrets Operator and the Secrets Store CSI Driver), and the managed workload identity features of EKS, GKE and AKS.

## 🏆 Goal

Let a reader remove long-lived credentials from Pods, encrypt Secrets at rest with a key held outside etcd, and map a Pod's identity to a cloud role with the narrowest possible trust.

## 📋 When To Use

- Reviewing how a workload authenticates to the API server or to a cloud provider
- Enabling or auditing Secret encryption at rest
- Choosing between native Secrets and an external secret store

## 📑 Table Of Contents

- [ServiceAccount Tokens](#-serviceaccount-tokens)
- [Secrets At Rest](#-secrets-at-rest)
- [External Secret Stores](#-external-secret-stores)
- [Cloud Workload Identity](#-cloud-workload-identity)
- [Review Checklist](#️-review-checklist)
- [See Also](#-see-also)

<a id="serviceaccount-tokens"></a>
## 🔑 ServiceAccount Tokens

Since v1.22 the kubelet mounts a short-lived, automatically rotating token from the TokenRequest API as a projected volume ([service accounts](https://kubernetes.io/docs/concepts/security/service-accounts/)). Older Secret-based tokens "don't expire and don't rotate" and are not recommended. Automatic generation of them was switched off by the `LegacyServiceAccountTokenNoAutoGeneration` feature gate, which went GA in v1.26 and was later removed (the feature-gate reference lists it as stable from v1.26 to v1.28).

Controls:

- **Do not mount a token the workload does not use.** Set `automountServiceAccountToken: false` on the ServiceAccount or the Pod; the Pod setting wins. The lab's ServiceAccount and Pods all set it.
- **Request a token for a specific audience and lifetime** when a workload talks to something other than the API server ([configure service accounts](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/)):

  ```yaml
  volumes:
    - name: vault-token
      projected:
        sources:
          - serviceAccountToken:
              path: vault-token
              expirationSeconds: 7200
              audience: vault
  ```

- **Issue short tokens by hand only for tests.** The lab used `kubectl create token lab-reader -n k8s-lab-rbac --duration 10m` and called the API with it: `list pods` succeeded and `list secrets` was `Forbidden`. `kubectl create token` can also bind a token to an object with `--bound-object-kind`, `--bound-object-name` and `--bound-object-uid`, so it stops working when that object is deleted.
- **Scope RBAC per ServiceAccount.** A token is only as dangerous as the roles bound to it. See [RBAC design](kubernetes-admission-rbac-and-network-policy.md#rbac-design).

<a id="secrets-at-rest"></a>
## 🔑 Secrets At Rest

A Secret is base64-encoded, not encrypted. Unless the API server is started with `--encryption-provider-config`, it stores resources in etcd in plain text. From [Encrypting confidential data at rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/):

| Provider | Notes from the docs |
| --- | --- |
| `identity` | The default. It "does not encrypt stored data and provides _no_ additional confidentiality protection" |
| `aescbc`, `aesgcm`, `secretbox` | Local keys in the config file. Protects against an etcd compromise but "fails to protect against a host compromise", because the keys sit on the control plane host |
| `kms` v1 | Deprecated since v1.28 |
| `kms` v2 | Envelope encryption: a per-resource data key, wrapped by a key encryption key held in an external KMS. An attacker needs etcd **and** the KMS |

The first provider in the list encrypts new writes; on reads, each provider that matches the stored data attempts decryption in order. The documented example for a self-managed control plane:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - aescbc:
          keys:
            - name: key1
              secret: <BASE 64 ENCODED SECRET>   # head -c 32 /dev/urandom | base64
      - identity: {} # fallback that allows reading unencrypted secrets during migration
```

Enabling encryption does not rewrite what is already stored. The docs give this command, run as an administrator that can read and write all Secrets:

```bash
kubectl get secrets --all-namespaces -o json | kubectl replace -f -
```

The docs verify the result by reading the raw etcd value and checking it starts with `k8s:enc:aescbc:v1:`. Restrict the config file so only the user running kube-apiserver can read it. Managed services (EKS, GKE, AKS) expose their own envelope-encryption settings; check the provider's documentation rather than editing API server flags.

> [!NOTE]
> Encryption at rest was not configured or tested in the repository's kind lab. kind does not document an encryption setup.

<a id="external-secret-stores"></a>
## 🔑 External Secret Stores

Keeping the source of truth in a dedicated secret manager gives you rotation, access logs and revocation that Kubernetes Secrets lack.

| Project | Latest release (2026-11-29) | Model |
| --- | --- | --- |
| [External Secrets Operator](https://github.com/external-secrets/external-secrets) | v2.15.0 | Controller that syncs values from an external store into Kubernetes Secrets. CNCF Sandbox project |
| [Secrets Store CSI Driver](https://github.com/kubernetes-sigs/secrets-store-csi-driver) | v1.6.1 | A Kubernetes SIG Auth subproject. Mounts values into Pods through a `SecretProviderClass`; the official provider list includes Akeyless, AWS, Azure, Conjur, GCP, OpenBao and Vault |

![External Secrets Operator and Secrets Store CSI Driver delivery paths](../assets/diagrams/kubernetes-external-secret-delivery-paths.svg)

The architecture decision is where the secret value is materialized and how the application reloads it:

| Choice | Where the value appears | Rotation behavior and review points |
| --- | --- | --- |
| External Secrets Operator (ESO) | ESO's `ExternalSecret` produces a native Kubernetes `Secret`, so the value crosses the API and persistent etcd boundary | `Periodic` is the default refresh policy; `CreatedOnce` and `OnChange` have different update semantics. Choose the policy deliberately and alert on the resource's Ready condition. See the [official ExternalSecret API](https://external-secrets.io/main/api/externalsecret/) |
| CSI volume mount | On Linux the driver documents a `tmpfs` volume mounted into the Pod. On Windows, the project warns that values are written to the node filesystem and may be persistent | Auto-rotation must be enabled (`enableSecretRotation=true` with Helm), the provider must support it, and the application must watch the mounted file. The driver does not restart application Pods. See [concepts](https://secrets-store-csi-driver.sigs.k8s.io/concepts.html), [installation](https://secrets-store-csi-driver.sigs.k8s.io/getting-started/installation) and [rotation](https://secrets-store-csi-driver.sigs.k8s.io/topics/secret-auto-rotation.html) |
| CSI plus optional Secret sync | The file mount remains, and `syncSecret.enabled=true` permits a native Kubernetes `Secret` to be created | This reintroduces the API/etcd and RBAC exposure. A Secret used as an environment variable is not updated inside a running container; restart or safely roll the workload after rotation |

Whenever either path creates a native Kubernetes Secret, follow [Kubernetes Secret good practices](https://kubernetes.io/docs/concepts/security/secrets-good-practices/): enable encryption at rest and restrict `get`, `list` and `watch` access. Base64 is an encoding, not protection. Also protect node access: a user who can exec into the workload or administer the node can read material available to that workload.

The operator or provider's identity to the external store is itself high value. Prefer a narrowly scoped workload identity over a static key; pin its namespace, ServiceAccount, audience and allowed provider paths. Rotation changes stored or mounted bytes—it does not prove the application has reopened its connection, reloaded the file, or stopped accepting the old credential. Test those application-specific outcomes.

<a id="cloud-workload-identity"></a>
## 🔑 Cloud Workload Identity

Each managed Kubernetes service maps a ServiceAccount to a cloud identity using a projected token. None of these were tested in this repository.

| Service | Feature | How the trust is expressed | Notes from vendor docs |
| --- | --- | --- | --- |
| Amazon EKS | [EKS Pod Identity](https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html) | An association of an IAM role with a namespace and ServiceAccount; role trust principal `"Service": "pods.eks.amazonaws.com"` | Agent DaemonSet uses host networking on `169.254.170.23` (IPv4) and `[fd00:ec2::23]` (IPv6). Not available on Fargate, Windows, Outposts, EKS Anywhere or self-managed clusters on EC2 |
| Amazon EKS | [IAM roles for service accounts (IRSA)](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html) | IAM OIDC provider plus `sts:AssumeRoleWithWebIdentity`; trust conditions on `<provider>:sub` = `system:serviceaccount:<ns>:<sa>` and `<provider>:aud` = `sts.amazonaws.com` | ServiceAccount annotation `eks.amazonaws.com/role-arn` |
| Google GKE | [Workload Identity Federation for GKE](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/workload-identity) | IAM principal `principal://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/PROJECT_ID.svc.id.goog/subject/ns/NAMESPACE/sa/SERVICEACCOUNT` | Pods with `hostNetwork: true` do not use it. Enabling it grants no IAM permissions by itself |
| Azure AKS | [Microsoft Entra Workload ID](https://learn.microsoft.com/en-us/azure/aks/workload-identity-overview) | Federated identity credential on a managed identity (max 20 per identity); audience `api://AzureADTokenExchange` | ServiceAccount annotation `azure.workload.identity/client-id`, Pod label `azure.workload.identity/use: "true"`. Read the token path from `AZURE_FEDERATED_TOKEN_FILE`; pod-managed identity is something to migrate away from |

The IRSA annotation, as documented by AWS (placeholder account ID from the AWS docs):

```bash
kubectl annotate serviceaccount -n "$namespace" "$service_account" \
  eks.amazonaws.com/role-arn=arn:aws:iam::111122223333:role/my-role
```

Review the cloud side the same way as GitHub Actions OIDC: the `sub` must name one namespace and ServiceAccount, never a wildcard that admits every workload. The AWS IRSA page shows that `StringLike` with `*` lets every ServiceAccount in a namespace assume the role. The [Cloud identity guide](../Cloud/Identity/conditional-access-and-workload-identities.md#-workload-identity-federation-for-github-actions) covers trust-policy review in more depth.

> [!WARNING]
> Workload identity narrows which credentials a Pod *should* use. It does not by itself stop a Pod from reaching node-level credentials, such as an instance metadata endpoint, if the platform and network policy allow it. Check what a Pod *can* reach as well.

<a id="review-checklist"></a>
## ☑️ Review Checklist

- [ ] Pods that do not call the API server set `automountServiceAccountToken: false`.
- [ ] No legacy `kubernetes.io/service-account-token` Secrets remain in use.
- [ ] Projected tokens for external services set `audience` and a short `expirationSeconds`.
- [ ] Secret encryption at rest is enabled with a KMS-backed provider, and existing Secrets were rewritten after enabling it.
- [ ] RBAC on `secrets` is limited to the workloads and operators that need it.
- [ ] Cloud trust policies pin namespace and ServiceAccount exactly.
- [ ] External secret operators authenticate with workload identity, not static keys.
- [ ] ESO refresh policy or CSI rotation settings match the intended credential lifecycle.
- [ ] Applications reload mounted files, and workloads using environment variables are safely restarted after rotation.
- [ ] Windows CSI nodes have an explicit control for the driver's potentially persistent node-filesystem material.

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [Kubernetes admission, RBAC & network policy](kubernetes-admission-rbac-and-network-policy.md): role design and the bound-token lab cases
- [Conditional access & workload identities](../Cloud/Identity/conditional-access-and-workload-identities.md): federation trust for GitHub Actions and clouds
- [CI/CD threat model & GitHub Actions](ci-cd-threat-model-and-github-actions.md): secrets handling in pipelines
- [Container runtime detection](container-runtime-detection.md): alerting on Secret access
- [README.md](README.md) - Container & Kubernetes Security section index
- [kubernetes.md](kubernetes.md) - Secrets and attack paths
- [../Cloud/README.md](../Cloud/README.md) - Cloud security (EKS/AKS/GKE)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
