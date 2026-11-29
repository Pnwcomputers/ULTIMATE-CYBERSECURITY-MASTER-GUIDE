# 📦 Container & Kubernetes Security
**Older container-security ecosystem:** [Cypherpunk toolkit curation](../Documentation/cypherpunk-pentesting-toolkit-review.md) cross-references legacy scanners and emphasizes current supply-chain and Kubernetes policy verification.



<div align="center">

**Threat model, attack surface, and hardening for containers and Kubernetes**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Focus](https://img.shields.io/badge/Focus-Container_Security-blue?style=for-the-badge)
![Kubernetes](https://img.shields.io/badge/Orchestration-Kubernetes-orange?style=for-the-badge)
![Use](https://img.shields.io/badge/Use-Authorized_Only-red?style=for-the-badge)

</div>

---

**DevSecOps and source-analysis references:** [Awesome DevSecOps](https://github.com/devsecops/awesome-devsecops), [static-analysis tools](https://github.com/analysis-tools-dev/static-analysis) and [the curated project map](../Documentation/awesome-hacking-collections-integration.md).

**Vulnerability intelligence:** Use the [Security API Catalog](../Documentation/security-public-api-catalog.md) to prioritize image/runtime findings with NVD, GHSA and CISA KEV; verify package/version applicability before remediation.

**Software supply-chain workflow:** [OpenSSF Scorecard, Syft SBOM, OSV-Scanner, Trivy, Gitleaks and Cosign](software-supply-chain-assessment.md) complement the [Docker/OCI runtime security](containers.md) and [Docker CLI](docker-cli-operations-reference.md) guides.

## 🎯 Purpose
Dedicated home for container and Kubernetes security - the image/runtime attack
surface, container escape, the Kubernetes threat model, and hardening for both.

## ⚙️ Function
Indexes the Container Security section: cross-cutting fundamentals and tooling
(this file), container/image security and escape techniques
([containers.md](./containers.md)), and Kubernetes security - RBAC, Pod Security
Standards, secrets, network policy, attack paths, and hardening
([kubernetes.md](./kubernetes.md)) - each pairing offense with defense.

## 🏆 Goal
Give practitioners a single reference for how containerized and orchestrated
workloads are attacked and how to harden them, complementing the
[Cloud](../Cloud/README.md) section.

## 📋 When To Use
- Assessing or hardening a container image, runtime, or Kubernetes cluster
- Looking up container-escape vectors or Kubernetes attack paths
- Selecting scanning/runtime-security tooling
- Reviewing a cluster against the CIS Kubernetes Benchmark

---

## 📋 Table Of Contents

- [Overview](#-overview)
- [The Container Threat Model](#-the-container-threat-model)
- [Tooling](#️-tooling)
- [Folder Contents](#-folder-contents)
- [Security & Legal Disclaimer](#️-security--legal-disclaimer)
- [Resources](#-resources)

---

## 🎯 Overview

Containers and Kubernetes are widely used ways to package and orchestrate
applications, and they add attack surface at several layers - the image, the
container runtime, the host, and the orchestrator. This section consolidates container security
(previously scattered across the master guides) into fundamentals plus depth on
containers and Kubernetes.

Like [Cloud](../Cloud/) and [Tradecraft](../Tradecraft/), the material is
**dual-use**: each guide pairs the offensive view (how workloads are attacked and
escaped) with hardening and detection.

---

## 🎯 The Container Threat Model

![Container supply chain and runtime trust boundaries](../assets/diagrams/container-security-boundaries.svg)

*Conceptual security layers; actual containment depends on the runtime and host.*

Attack surface spans four layers:

| Layer | Example risks |
|-------|---------------|
| **Image** | Vulnerable packages, embedded secrets, untrusted base images, no signing |
| **Runtime** | Privileged containers, over-broad capabilities, mounted `docker.sock`, `hostPath` |
| **Host** | Container **escape** to the node; shared kernel for ordinary Linux containers; isolation depends on runtime and configuration |
| **Orchestrator (K8s)** | Over-permissive RBAC, exposed API server, weak Pod Security, flat networking |

The usual Linux container model shares the host kernel, so a kernel vulnerability or unsafe runtime configuration can cross container boundaries. Isolation varies by runtime and configuration; VM-backed products such as Docker Desktop add a virtual-machine boundary between the container engine and desktop host.

---

## 🛠️ Tooling

| Tool | Role |
|------|------|
| [Trivy](https://github.com/aquasecurity/trivy) | Image, filesystem, and IaC vulnerability + misconfiguration scanning |
| [kube-bench](https://github.com/aquasecurity/kube-bench) | CIS Kubernetes Benchmark checks |
| [kubescape](https://github.com/kubescape/kubescape) | Cluster risk analysis, misconfiguration, and compliance scanning |
| [Falco](https://github.com/falcosecurity/falco) | Runtime threat detection (syscall-based); CNCF |
| [Docker Bench for Security](https://github.com/docker/docker-bench-security) | Upstream README maps its checks to CIS Docker Benchmark v1.6.0. The container runner uses host networking/PID and host mounts, so review its privileges and scope before running it. |
| [kube-hunter](https://github.com/aquasecurity/kube-hunter) | Legacy cluster-weakness scanner; upstream says it is no longer under active development. Aqua points to Trivy Kubernetes misconfiguration and KBOM scanning for known-issue assessment; these have different coverage from kube-hunter's exposure probing. |

---

## 📂 Folder Contents

| File | Description | Status |
|------|-------------|--------|
| **[containers.md](./containers.md)** | Image and runtime security, container escape vectors, and hardening (Docker/OCI) | ✅ Complete |
| **[Docker Operations Cheat Sheet](./docker-cli-operations-reference.md)** | Inspect-first Docker CLI/Compose, images, networks, volumes, secure runtime settings, and destructive cleanup cautions | ✅ Reference |
| **[kubernetes.md](./kubernetes.md)** | RBAC, Pod Security Standards, secrets, network policy, attack paths, and hardening | ✅ Complete |
| **[software-supply-chain-assessment.md](./software-supply-chain-assessment.md)** | Versioned source inspection, SBOMs, secret scanning and dependency risk review | ✅ Workflow |

---

## ⚠️ Security & Legal Disclaimer

> [!CAUTION]
> **Authorized use only.** The techniques here are for authorized assessment,
> education, and defensive research. Test only clusters and images you own or have
> **explicit written permission** to assess - and where the cluster runs on a cloud
> provider, follow that provider's penetration-testing policy too. See
> [LEGAL.md](../LEGAL.md).

---

## 📚 Resources

- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes) / [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker)
- [NSA/CISA Kubernetes Hardening Guidance](https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-152a)
- [Kubernetes Security documentation](https://kubernetes.io/docs/concepts/security/)
- [MITRE ATT&CK Containers Matrix](https://attack.mitre.org/matrices/enterprise/containers/)
- [OWASP Kubernetes Top 10](https://owasp.org/www-project-kubernetes-top-ten/)

---

<div align="center">

**⚠️ USE THIS REPO RESPONSIBLY AND LEGALLY ⚠️**

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

</div>

---

## Related Files
- [containers.md](containers.md) - Container image & runtime security
- [kubernetes.md](kubernetes.md) - Kubernetes security
- [../Cloud/README.md](../Cloud/README.md) - Cloud security (managed K8s: EKS/AKS/GKE)
- [CLI field commands](../Documentation/devhints-cli-field-reference.md#8-docker-and-compose-inspection) - Inspection-first Docker and Compose quick reference
- [../LEGAL.md](../LEGAL.md) - Legal notice and authorized-use terms

---
[⬅️ Back to Master Index](../README.md) | [🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
