# 🧠 AnythingLLM Agentflow Documentation

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Custom AgentFlow configurations for cybersecurity assessments, penetration testing, and security automation**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![AnythingLLM](https://img.shields.io/badge/AnythingLLM-AgentFlows-orange?style=for-the-badge)
![Use Case](https://img.shields.io/badge/Use_Case-Cybersecurity_|_Pentesting-red?style=for-the-badge)
![Flows](https://img.shields.io/badge/Flows-Documented-blue?style=for-the-badge)
![Self Hosted](https://img.shields.io/badge/Deployment-Self--Hosted-green?style=for-the-badge)

</div>

---

## 🎯 Purpose

Index and configuration notes for nine documented AnythingLLM AgentFlows covering OSINT/recon, scan analysis, and vulnerability triage. [anything_llm_agentflows.md](anything_llm_agentflows.md) presents analyst-run sequences; it does not imply that one flow automatically invokes another.

## ⚙️ Function

A categorized catalog with purpose, provider-access notes, and links to the individual flow configuration guides. Block availability, syntax, provider access, and pricing can change; check your installed AnythingLLM version and current provider documentation before implementation.

## 🏆 Goal

Use the flow notes to build a synthetic-data lab, then decide which analyst-reviewed flow fits an authorized task.

## 📋 When To Use

- Setting up AnythingLLM AgentFlows for the first time (start here, then open the specific `flow-*.md`)
- Deciding which flow fits a given engagement phase (see "By Use Case" table)
- Troubleshooting a flow that isn't producing expected output (see "Common Issues & Solutions")

## 📑 Table Of Contents

- [Overview](#-overview)
- [Linux Desktop Installer](#-linux-desktop-installer)
- [Available Flow Documentation](#-available-flow-documentation)
- [Quick Reference](#-quick-reference)
- [Repository Layout](#️-repository-layout)
- [How To Use This Documentation](#-how-to-use-this-documentation)
- [Common Issues & Solutions](#-common-issues--solutions)
- [Best Practices](#-best-practices)
- [Maintenance](#-maintenance)
- [Support & Resources](#-support--resources)
- [Version Information](#-version-information)
- [Contributing](#-contributing)
- [License & Usage](#-license--usage)
- [See Also](#-see-also)

<a id="overview"></a>
## 🧭 Overview

This directory contains example configuration notes for AgentFlows used in authorized security work. They are not proof that a flow was run successfully against a live service; validate available blocks, provider settings, and data handling in your installed release.

<a id="linux-desktop-installer"></a>
## 🐧 Linux Desktop Installer

The repository's root [`installer.sh`](../../installer.sh) installs **AnythingLLM Desktop** for a regular Linux user on x86_64 or arm64. The cybersecurity toolkit has a separate [`Scripts/pnwc_install_tools.sh`](../../Scripts/pnwc_install_tools.sh) installer.

Run the reviewed local script from the repository checkout:

```sh
sh installer.sh --help
sh installer.sh --skip-engines
```

The AppImage needs `curl` and `sha256sum` (normally supplied by coreutils). It installs into `$HOME` by default; set `ANYTHING_LLM_INSTALL_DIR` to choose another directory. The installer obtains the architecture-specific checksum from the [official AnythingLLM GitHub release](https://github.com/Mintplex-Labs/anything-llm/releases/latest), compares it with the downloaded CDN AppImage, and publishes only verified bytes. A missing, malformed, or mismatched checksum stops the update and preserves the previous AppImage. During a CDN/release rollout, retry after the published copies agree. `ANYTHINGLLM_APPIMAGE_SHA256` overrides automatic lookup with a separately verified digest; verification cannot be bypassed.

### Optional Local Model Engines

Without `--skip-engines`, the script supports the engine versions selected by the [official vendor Linux installer](https://cdn.anythingllm.com/latest/installer.sh), reviewed **November 30, 2026**:

| Component | Vendor version | Required digest variable |
| --- | --- | --- |
| Ollama, only when existing Ollama model blobs are present | 0.20.7 | `ANYTHINGLLM_OLLAMA_SHA256` |
| Lemonade server (`lemond`) | 2026.40.0 | `ANYTHINGLLM_LEMOND_SHA256` |
| llama.cpp CPU package | b11425 | `ANYTHINGLLM_LLAMACPP_SHA256` |
| llama.cpp Vulkan add-on | b11425 | `ANYTHINGLLM_LLAMACPP_VULKAN_SHA256` |
| llama.cpp CUDA package, selected for compatible NVIDIA hardware | b11425, CUDA 12.8 or 13.4 | `ANYTHINGLLM_LLAMACPP_CUDA_SHA256` |
| FastFlowLM, for compatible AMD XDNA2 NPUs | 1.0.7 | `ANYTHINGLLM_FLM_SHA256` |

These are the vendor's customized engine archives. Their `.sha256` and `.sha256sum` sidecars were unavailable when checked; **the installer skips an optional engine without its trusted, exact artifact digest**. Obtain engine digests from authenticated vendor metadata; a standalone project's similarly named release can contain different bytes. Never substitute an arbitrary hash or disable verification. Set only digests matching the current architecture and the selected backend before running `sh installer.sh`. Ollama additionally needs `zstd`; gzip engine archives require `tar`. Existing engines remain available if an update fails verification or publication.

llama.cpp requires glibc 2.34+ on x86_64 or 2.38+ on arm64. CUDA selection also checks the NVIDIA driver, GPU compute capability, and glibc version. FastFlowLM requires an AMD XDNA2 NPU, glibc 2.39+, and a working `amdxdna` driver (vendor guidance specifies Linux 6.14+); this script does not install kernel drivers. CPU-only installs can proceed without GPU add-ons, while updates preserve installed GPU backends if their verified replacements are unavailable.

Installing the Desktop AppImage does not mean an optional local-model engine was installed. Configure a remote provider or supply the missing engine digest before using local inference. AnythingLLM itself may offer additional engine downloads; those are outside this script's verification.

The script creates no AppArmor policy and does not disable the AppImage sandbox. Installer-managed desktop launchers handle paths containing spaces and are refreshed when the install directory changes. Existing custom or legacy launchers are preserved; update their `Exec` path manually if you move the AppImage.

<a id="available-flow-documentation"></a>
## 📂 Available Flow Documentation

### 🔍 OSINT & Reconnaissance Flows

#### [Companyosint](flow-company_osint.md)
**Purpose:** Gathers public information about target companies  
**Outputs:** Organization-level observations with source, retrieval date and confidence; scope leads for human review  
**Use Cases:** Pre-engagement intelligence, company profiling  

#### [Domainrecon](flow-domain_recon.md)
**Purpose:** Collects domain and certificate data for approved domains  
**Outputs:** Candidate assets and records that require ownership, scope, and source verification  
**Use Cases:** Authorized asset inventory and attack-surface review  

#### [Emailosint](flow-email_osint.md)
**Purpose:** Checks an account owner's email for exposure and public account-security signals using authorized sources  
**Outputs:** Provider metadata and possible public-profile leads; verify matches and minimize personal data  
**Use Cases:** Owner-directed exposure review and authorized assessments  
**Requirements:** HaveIBeenPwned API key

#### [Githubsecrets](flow-github_secrets.md)
**Purpose:** Reviews in-scope public repositories for accidentally committed secrets  
**Outputs:** Candidate findings for private verification; do not reproduce secret values in model prompts or reports  
**Use Cases:** Authorized repository-owner review and scoped assessment  

#### [Breachchecker](flow-breacher_check.md)
**Purpose:** Checks domains/emails against known data breaches  
**Outputs:** Breach history, exposed data types, risk analysis  
**Use Cases:** Domain-wide breach assessment, credential exposure  
**Requirements:** HaveIBeenPwned API key

---

### 🎯 Scanning & Analysis Flows

#### [Nmapanalyzer](flow-nmap_analyzer.md)
**Purpose:** Summarizes authorized Nmap output for analyst review  
**Outputs:** Parsed observations and draft follow-up questions; service/version banners do not confirm a vulnerability  
**Use Cases:** Review of explicitly scoped scan results  

#### [Threatintelcheck](flow-threat_intel.md)
**Purpose:** Summarizes source-reported observations for an authorized IP or domain  
**Outputs:** Time-bounded provider fields and analyst verification questions; no composite score or automatic action  
**Use Cases:** Approved enrichment correlated with local evidence

---

### 🔐 Vulnerability Management Flows

#### [CVELookup](flow-cve_lookup.md)
**Purpose:** Retrieves a matching NVD CVE API 2.0 record for analyst-led triage  
**Outputs:** Draft evidence-linked context and remediation questions; product applicability and fix status require vendor verification  
**Use Cases:** CVE research and vulnerability triage  

#### [Vulnreportgenerator](flow-vulnreport_gen.md)
**Purpose:** Drafts vulnerability report sections from supplied evidence  
**Outputs:** Candidate summaries and remediation text that require evidence, confidentiality, and release review  
**Use Cases:** Analyst-assisted reporting  

<a id="quick-reference"></a>
## ⚡ Quick Reference

### By Use Case

**Pre-Engagement Phase:**
1. CompanyOSINT
2. DomainRecon
3. EmailOSINT
4. GitHubSecrets
5. BreachChecker

**Active Testing Phase:**
1. NmapAnalyzer
2. ThreatIntelCheck
3. CVELookup

**Reporting Phase:**
1. VulnReportGenerator

### By Complexity

**Simple (3-4 blocks):**
- NmapAnalyzer
- CVELookup
- BreachChecker

**Medium (5-6 blocks):**
- GitHubSecrets
- ThreatIntelCheck
- EmailOSINT
- DomainRecon
- VulnReportGenerator

**Complex (6+ blocks):**
- CompanyOSINT

<a id="provider-access-quotas-and-data-handling"></a>
### Provider Access, Quotas & Data Handling

Provider requirements depend on the specific endpoint and subscription:

- **Have I Been Pwned:** Authenticated account, paste, and domain-search operations require the documented headers; operation access varies by subscription. Domain search requires a verified domain. Check current [HIBP API documentation](https://haveibeenpwned.com/scalar/) before configuring a flow. Never put API keys in URLs, prompts, or exported flow definitions.
- **VirusTotal:** The Public API is limited to non-commercial use and is not permitted for business workflows that do not contribute new files. Its current public quota is 4 requests/minute and 500/day, but quotas and licensed capabilities can change. Do not use a public key for a business assessment; check [VirusTotal's current API terms and limits](https://docs.virustotal.com/reference/public-vs-premium-api) and obtain approved access for the intended use.
- **Other providers:** Review the provider's current terms, rate limits, retention, and permitted use. Before sending real data, confirm the destination is approved for that data class and minimize inputs.

<a id="repository-layout"></a>
## 🗂️ Repository Layout

- README.md — this flow catalog and setup notes
- anything_llm_agentflows.md — analyst-run sequence examples and handoff gates
- flow-*.md — individual flow configurations, assumptions, and source checks

The flow guides are stored beside this index in AI/AnythingLLM/; use the relative links above rather than copying files from an export or temporary directory.

<a id="how-to-use-this-documentation"></a>
## 📖 How To Use This Documentation

![Flow setup moves from checking enabled blocks and destinations through a synthetic execution in an isolated workspace to reviewing observed requests before using approved data.](../../assets/diagrams/anythingllm-flow-readiness.svg)

### For Recreation

1. Open the flow's guide and check whether your installed release supports its blocks.
2. Use a separate lab workspace with synthetic inputs. Review the enabled providers, tools, credentials, and destinations before creating the flow.
3. Configure only the blocks needed for the lab, with mock endpoints or approved test endpoints for external calls. Save the flow in the lab.
4. Check the saved flow's enabled state and test with synthetic input. Inspect the actual destinations and the fields that leave the instance before approving a real-data run.

The Flow Builder is available from the workspace's agent skills page. Available blocks can vary by version, and the current upstream guide says new flows are saved as enabled. Checking the flow's scope before saving keeps a draft from becoming available unexpectedly in a shared workspace. [AnythingLLM Flow Builder documentation](https://docs.anythingllm.com/agent-flows/getting-started)

Self-hosting places the application under your control. Model providers, embedding providers, and external tool destinations still need separate review. Check the data sent to each one and use only destinations approved for the input classification. [AnythingLLM embedding models](https://docs.anythingllm.com/features/embedding-models) · [AnythingLLM privacy and data handling](https://docs.anythingllm.com/features/privacy-and-data-handling)

### For Reference

- **Quick lookup** of flow configuration
- **Troubleshooting** common issues
- **API setup** instructions
- **Integration patterns** with other flows

### For Modification

- Each flow can be customized
- Add additional data sources
- Modify prompts for different output formats
- Build analyst-run sequences; validate any supported automated integration separately

<a id="common-issues--solutions"></a>
## 🩹 Common Issues & Solutions

### Variable Substitution
**Problem:** A flow block does not resolve an input  
**Solution:** Check the syntax documented for that block and your installed release; do not assume one variable format works in every field. Test using synthetic data and inspect the rendered request before using approved real data.

### API Authentication
**Problem:** An API returns an authentication or access error  
**Solution:** Check the endpoint's current subscription, required headers, domain verification, account permissions, and provider terms; a valid key alone may not grant access.

### Rate Limiting
**Problem:** A provider returns a quota or throttling response  
**Solution:** Check the current provider plan, limit, and permitted-use terms. Apply documented backoff; a throttled or empty response is not a negative finding.

### Web Scraping Failures
**Problem:** A source returns an error or no content  
**Solution:** Do not evade access controls or anti-bot measures. Use an official API or another source whose terms permit the intended use.

### Large Output Truncation
**Problem:** A result exceeds the flow or model context limit  
**Solution:** Query a narrower authorized subset, preserve source identifiers and retrieval metadata, and verify summaries against the original response.

<a id="best-practices"></a>
## ⭐ Best Practices

### Flow Creation

1. **Start Simple** - Create a minimal flow and test it with synthetic data and approved or mocked destinations before expanding it
2. **Test Each Block** - Verify each block works before adding next
3. **Use Meaningful Names** - Clear variable and block names
4. **Document As You Go** - Note any customizations made
5. **Version Control** - Keep notes on flow versions and changes

### Flow Usage

1. **Verify Authorization** - Always have permission before scanning
2. **Respect Rate Limits** - Don't exceed API quotas
3. **Validate Results** - Cross-check critical findings
4. **Document Findings** - Keep records of all flows run
5. **Secure API Keys** - Never commit keys to repositories

### Integration

1. **Chain Flows Logically** - Follow reconnaissance → analysis → reporting
2. **Save Intermediate Outputs** - Useful for troubleshooting
3. **Batch Processing** - Batch only when scope, provider terms, data minimization, rate limits, and retention have been reviewed
4. **Automate Common Tasks** - Script repetitive flow usage

<a id="maintenance"></a>
## 🔧 Maintenance

### Regular Updates

- **Quarterly Review** - Check if APIs still work
- **Update API Keys** - Rotate keys as needed
- **Refresh Prompts** - Improve based on output quality
- **Add New Sources** - Incorporate new threat intel feeds

### Monitoring

- **Track Success Rate** - Note failed flows
- **Monitor API Quotas** - Avoid exhausting limits
- **Review Output Quality** - Ensure prompts still effective
- **User Feedback** - Improve based on actual usage

<a id="support--resources"></a>
## 💬 Support & Resources

### Documentation
- Each flow .md file contains complete technical details
- Workflow examples: [anything_llm_agentflows.md](anything_llm_agentflows.md)
- Usage patterns and best practices included

### External Resources
- **AnythingLLM Docs:** Check official documentation for updates
- **API Documentation:** Refer to provider docs for API changes
- **Security Communities:** OSINT forums, security subreddits

### Troubleshooting
- Check individual flow documentation "Troubleshooting" section
- Review "Known Issues" sections for common problems
- Test with example inputs provided in each flow doc

<a id="version-information"></a>
## 📜 Version Information

**Documentation Version:** 1.0  
**Reviewed:** 2026-11-24  
**Created By:** Pacific Northwest Computers  
**Purpose:** Complete AgentFlow recreation guide

<a id="contributing"></a>
## 🤝 Contributing

### Adding New Flows

When creating new flows, document:
1. Flow purpose and use case
2. All variables with descriptions
3. Each block configuration with exact settings
4. Complete prompts and instructions
5. Usage examples
6. Integration patterns
7. Troubleshooting tips

### Updating Existing Flows

When modifying flows:
1. Update corresponding .md file
2. Note version changes
3. Document what changed and why
4. Update usage examples if needed
5. Test thoroughly before documenting

<a id="license--usage"></a>
## 📜 License & Usage

**Purpose:** Internal use for cybersecurity assessments  
**Authorization:** Only use flows on authorized targets  
**Compliance:** Follow all applicable laws and regulations  
**Ethical Use:** Responsible disclosure of all findings

<a id="related-files"></a>
## 📎 See Also

- [../README.md](../README.md) - AI section index
- [anything_llm_agentflows.md](anything_llm_agentflows.md) - Chained workflow examples using these flows
- [flow-breacher_check.md](flow-breacher_check.md) - Breach/credential leak checker flow
- [flow-company_osint.md](flow-company_osint.md) - Company OSINT automation flow
- [flow-cve_lookup.md](flow-cve_lookup.md) - CVE research and analysis flow
- [flow-domain_recon.md](flow-domain_recon.md) - Domain reconnaissance flow
- [flow-email_osint.md](flow-email_osint.md) - Email OSINT investigation flow
- [flow-nmap_analyzer.md](flow-nmap_analyzer.md) - Nmap output analysis flow
- [flow-threat_intel.md](flow-threat_intel.md) - Threat intelligence lookup flow
- [flow-vulnreport_gen.md](flow-vulnreport_gen.md) - Vulnerability report generation flow
- [../offline-llm.md](../offline-llm.md) - Offline LLM backend that AnythingLLM can use
- **Agent acceptance tests:** [Promptfoo security evaluation workflow](../llm-security-evaluation-promptfoo.md) covers synthetic data, tool permissions and instruction boundaries before connecting customer data.

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
