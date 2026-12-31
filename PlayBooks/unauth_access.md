# 🔓 Unauthorized Access Investigation Playbook

**⚡ Jump to:** [Quick Reference](#-quick-reference)

## 🎯 Purpose

A full investigation procedure for the two common access-abuse alert types a SOC sees - brute force/credential stuffing and impossible-travel logins - carried from initial alert through to containment and closure.

This playbook provides step-by-step procedures for investigating unauthorized access incidents, with a focus on **brute force attacks** and **impossible travel alerts**. These are common indicators of credential compromise and account takeover attempts.

## ⚙️ Function

Structured in parts: alert triage, brute-force-specific investigation, impossible-travel-specific investigation, and containment. Unlike `sop_phishing_analysis.md` (single-sitting, single-email SOP), this is the longer investigation you escalate into when triage confirms likely account compromise - including scenarios that started as a successful phish.

## 🏆 Goal

Evaluate real account takeover evidence separately from false-positive explanations (e.g., legitimate VPN use triggering impossible-travel), and produce MITRE ATT&CK-mapped (T1110 Brute Force, T1078 Valid Accounts) evidence sufficient to justify containment actions like forced password reset or account lockout.

## 📋 When To Use

- A SIEM, Microsoft Entra ID (formerly Azure AD), Okta, firewall, or VPN alert fires for repeated failed logins or geographically impossible login sequences
- Escalating from `sop_phishing_analysis.md` after a phish led to a successful credential capture
- Investigating a suspected credential-stuffing campaign against multiple accounts

🔴 **Offensive-side companion:** [Checklists/Initial-Access.md](../Checklists/Initial-Access.md)

## 📑 Table Of Contents

- [Playbook Overview](#-playbook-overview)
- [Part 1: Alert Triage](#-part-1-alert-triage)
- [Part 2: Brute Force Investigation](#-part-2-brute-force-investigation)
- [Part 3: Impossible Travel Investigation](#-part-3-impossible-travel-investigation)
- [Part 4: Containment](#-part-4-containment)
- [Part 5: Post-Compromise Investigation](#-part-5-post-compromise-investigation)
- [Part 6: Recovery](#-part-6-recovery)
- [Part 7: Detection Improvements](#-part-7-detection-improvements)
- [Part 8: Reporting](#-part-8-reporting)
- [Quick Reference](#-quick-reference)
- [See Also](#-see-also)

## 📋 Playbook Overview

| Attribute | Details |
|-----------|---------|
| **Incident Type** | Unauthorized Access |
| **Sub-Types** | Brute Force, Impossible Travel, Credential Stuffing |
| **Severity** | Medium to Critical (context-dependent) |
| **MITRE ATT&CK** | T1110 (Brute Force), T1078 (Valid Accounts) |
| **Typical Sources** | SIEM alerts, Microsoft Entra ID, Okta, Firewall, VPN logs |

### Scope

This playbook covers:
- Brute force attacks (password spraying, credential stuffing)
- Impossible travel alerts (geographically impossible logins)
- Account compromise indicators
- Investigation and containment procedures

## 🚨 Part 1: Alert Triage

![An access alert is evaluated against authentication records, user travel context and post-authentication actions before risk-based containment decisions](../assets/diagrams/identity-alert-investigation-evidence-containment.svg)

*Conceptual evidence-to-action decision flow.* [Microsoft's Windows event documentation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) distinguishes successful logon events from evidence of authorization; [Microsoft Entra risk detections](https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-risks) depend on context and can have false positives. A sequence of failures plus a success, or a travel anomaly, is a hypothesis for investigation—not proof of compromise.

### 1.1 Initial Alert Assessment

When an alert fires, gather the following information:

| Field | Description | Example |
|-------|-------------|---------|
| **Alert Type** | Brute force or Impossible travel | `Multiple failed logins` |
| **Target Account** | Username/UPN affected | `jsmith@example.com` |
| **Source IP(s)** | Observed origin IP address(es), not automatically attributed to an attacker | `192.0.2.123` |
| **Timestamp** | When the activity occurred | `2024-01-15 14:23:00 UTC` |
| **Authentication Method** | Protocol used | `RDP, OWA, VPN, SSH` |
| **Success/Failure** | Did any attempts succeed? | `47 failures, 1 success` |
| **Target System** | What was being accessed | `VPN Gateway, O365` |

### 1.2 Severity Classification

| Severity | Example triage criteria | Illustrative triage target |
|----------|----------|---------------|
| **Critical** | Strong evidence of unauthorized privileged access, high-impact data access or active compromise | Immediate |
| **High** | Sustained attempts against high-value accounts or credible evidence of active misuse | < 1 hour |
| **Medium** | Failed attempts only, single account, non-sensitive system | < 4 hours |
| **Low** | Known scanner, honeypot trigger, non-production | < 24 hours |

These priority labels and response times are **illustrative**. They are not contractual SLAs, and a login success by itself does not demonstrate malicious use. Apply the organization's approved incident-response SLAs, identity risk policies and corroborating telemetry. A high-impact privileged incident can require immediate containment even if the initial signal is only a weak anomaly.

### 1.3 Quick Triage Questions

Answer these to determine priority:

```text
□ Did any authentication attempt succeed?
□ Is the targeted account privileged (admin, executive)?
□ Is the attack still ongoing?
□ Are multiple accounts being targeted?
□ Is the source IP internal or external?
□ Does the account have MFA enabled?
□ Has this account been compromised before?
□ Is there any post-authentication suspicious activity?
```

**If YES to any of the first four questions → Escalate immediately**

## 🔨 Part 2: Brute Force Investigation

### 2.1 Understanding Brute Force Attacks

| Attack Type | Description | Detection Pattern |
|-------------|-------------|-------------------|
| **Traditional Brute Force** | Many passwords against one account | High failures, single user |
| **Password Spraying** | One password against many accounts | Low failures per user, many users |
| **Credential Stuffing** | Leaked credentials tested | Varied patterns, known breach data |
| **Dictionary Attack** | Common passwords tried | Sequential common passwords |

### 2.2 Data Collection

#### Windows Event Logs

```text
Event ID 4625 - Failed logon
Event ID 4624 - Successful logon
Event ID 4771 - Kerberos pre-auth failed
Event ID 4776 - NTLM authentication
Event ID 4768 - Kerberos TGT requested
Event ID 4769 - Kerberos service ticket requested
```

**Splunk Query - Failed Logins:**

```spl
index=windows source="WinEventLog:Security" EventCode=4625
| stats count by Account_Name, Source_Network_Address, Failure_Reason
| where count > 5
| sort -count
```

**Splunk Query - Successes and Failures Within the Same 30-Minute Window (Triage):**

```spl
index=windows source="WinEventLog:Security" (EventCode=4625 OR EventCode=4624)
| eval target_user=coalesce(Account_Name, TargetUserName)
| eval source_ip=coalesce(Source_Network_Address, IpAddress)
| where isnotnull(target_user) AND isnotnull(source_ip)
| bin _time span=30m
| stats count(eval(EventCode=4625)) AS failures count(eval(EventCode=4624)) AS successes BY target_user, source_ip, _time
| where failures>5 AND successes>0
| table _time target_user source_ip failures successes
```

**Interpretation:** This query groups both event types into fixed time buckets; it does **not** establish that success occurred *after* the failures, that the authentication belongs to the same session, or that the person was unauthorized. Confirm event ordering, logon type, account and source identity in the raw events. Windows Event 4624/4625 fields and source IP presence vary by logon type and event collection format; check [Microsoft's event references](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) before adapting the field mapping. This SPL is source-reviewed only; it has not been executed against the repository owner's telemetry.

**Elastic ES\|QL Query - Failed Logins:**

```esql
FROM logs-* 
| WHERE winlog.event_id == 4625
| STATS count = COUNT(*) BY winlog.event_data.TargetUserName, source.ip
| WHERE count > 5
```

**Wazuh triage guidance:** Start with the affected agent, exact UTC window, account and authentication-related rule groups; inspect raw event fields and the **actual** triggered rule IDs in this deployment. Do not assume legacy IDs `18106`/`18107` are universal Windows-logon detections across Wazuh releases or customized rule sets. See the [Wazuh custom-rules documentation](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html) for deployment-specific rule behavior.

#### Azure AD / Entra ID

**Sign-in Logs Location:**
- Azure Portal → Microsoft Entra ID → Sign-in logs (or the Microsoft Entra admin center)
- Or via Microsoft Graph API

**Key Fields:**
- `userPrincipalName`
- `ipAddress`
- `location`
- `status.errorCode`
- `status.failureReason`
- `clientAppUsed`
- `deviceDetail`

**Azure AD Error Codes:**

| Error Code | Meaning |
|------------|---------|
| 50126 | Invalid username or password |
| 50053 | Account locked |
| 50057 | Account disabled |
| 50055 | Password expired |
| 50074 | MFA required |
| 53003 | Blocked by Conditional Access |
| 50158 | External security challenge (MFA) |

**KQL Query (Microsoft Sentinel):**

```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType in ("50126", "0")
| summarize FailureCount=countif(ResultType == "50126"),
            SuccessCount=countif(ResultType == "0"),
            IPAddresses=make_set(IPAddress)
            by UserPrincipalName
| where FailureCount > 10
| sort by FailureCount desc
```

#### Linux/SSH

**Auth Log Location:** `/var/log/auth.log` or `/var/log/secure`

**grep for failed SSH:**

```bash
# Failed SSH attempts
grep "Failed password" /var/log/auth.log | tail -n 100

# Extract IPs with failure counts
grep "Failed password" /var/log/auth.log | \
  awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head -20

# Successful logins
grep "Accepted" /var/log/auth.log | tail -n 50
```

**Splunk Query:**

```spl
index=linux sourcetype=linux_secure "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count by src_ip, user
| where count > 5
```

### 2.3 Source IP Analysis

For each attacking IP, investigate:

<a id="step-1-geolocation-and-reputation"></a>
#### Step 1: Geolocation & Reputation

```bash
# Using command line
curl -s "https://ipinfo.io/203.0.113.19" | jq

# Check AbuseIPDB
curl -s "https://api.abuseipdb.com/api/v2/check?ipAddress=203.0.113.19" \
  -H "Key: YOUR_API_KEY" | jq

# Check VirusTotal
curl -s "https://www.virustotal.com/api/v3/ip_addresses/203.0.113.19" \
  -H "x-apikey: YOUR_API_KEY" | jq
```

**Online Tools:**
- [AbuseIPDB](https://www.abuseipdb.com/)
- [VirusTotal](https://www.virustotal.com/)
- [IPVoid](https://www.ipvoid.com/)
- [Shodan](https://www.shodan.io/)
- [GreyNoise](https://www.greynoise.io/)

#### Step 2: Document IP Intelligence

Fill this table from actual time-stamped, source-attributed lookups. Write **Not assessed** for missing fields; do not equate registration country or rough geolocation with an individual's location or identity. Do not query external reputation APIs with sensitive client indicators without approval.

| Field | Finding |
|-------|---------|
| IP Address | |
| Country/City | |
| ISP/ASN | |
| Known VPN/Proxy? | |
| Known Tor Exit? | |
| Abuse Reports | |
| Threat Intel Match | |
| Historical Activity | |

#### Step 3: Check Internal Activity

Has this IP accessed anything else?

```spl
index=* src_ip="203.0.113.19" OR dest_ip="203.0.113.19"
| stats count by index, sourcetype, action
```

### 2.4 Account Analysis

For each targeted account:

#### Step 1: Account Information

```powershell
# Active Directory
Get-ADUser -Identity jsmith -Properties *

# Microsoft Entra ID (PowerShell)
Get-MgUser -UserId jsmith@example.com | Format-List
```

> [!NOTE]
> The **AzureAD** PowerShell module (`Get-AzureADUser`, `Set-AzureADUser`,
> `Revoke-AzureADUserAllRefreshToken`) was deprecated on 2024-03-30 and became
> unsupported after 2025-03-30 (retired mid-2025). For new automation, use the
> **Microsoft Graph PowerShell SDK** (`Get-MgUser`, `Update-MgUser`, and
> `Revoke-MgUserSignInSession -UserId $userId` for revoking a user's sign-in
> sessions). Confirm the required Graph permissions and current behavior in
> [Microsoft's cmdlet reference](https://learn.microsoft.com/en-us/powershell/module/microsoft.graph.users.actions/revoke-mgusersigninsession?view=graph-powershell-1.0).
> The legacy names above are retained only as indicators for older environments.

**Document:**
- Account type (standard, admin, service)
- Department / Manager
- Last password change
- MFA status
- Group memberships
- Recent activity

#### Step 2: Check For Successful Compromise

**Did the attacker get in?**

Windows: success after failures from the same IP.

```spl
index=windows source="WinEventLog:Security" EventCode=4624 
  Account_Name="jsmith" Source_Network_Address="203.0.113.19"
| table _time, Account_Name, Logon_Type, Source_Network_Address
```

```kql
// Azure AD - Success after failures
SigninLogs
| where UserPrincipalName == "jsmith@example.com"
| where ResultType == "0"
| where TimeGenerated > ago(24h)
| project TimeGenerated, IPAddress, Location, AppDisplayName, DeviceDetail
```

#### Step 3: Post-Compromise Activity

If successful login detected, investigate:

All activity from the compromised account:

```spl
index=* user="jsmith" OR Account_Name="jsmith"
| timechart span=1h count by sourcetype
```

**Check for:**
- [ ] Email forwarding rules created
- [ ] Mailbox delegation changes
- [ ] Password reset attempts
- [ ] MFA changes
- [ ] OAuth app consents
- [ ] File access/downloads
- [ ] Lateral movement attempts
- [ ] Privilege escalation

### 2.5 Brute Force Investigation Checklist

```text
INITIAL ASSESSMENT
□ Identify all targeted accounts
□ Determine attack timeframe
□ Identify source IP(s)
□ Check if any attempts succeeded
□ Determine attack type (spray, stuff, traditional)

SOURCE ANALYSIS
□ Geolocate attacking IP(s)
□ Check threat intelligence
□ Identify VPN/Proxy/Tor usage
□ Check for other internal activity from IP
□ Determine if distributed attack (multiple IPs)

ACCOUNT ANALYSIS
□ Review account privileges
□ Check MFA status
□ Verify account owner
□ Check for successful authentication
□ Review post-authentication activity

SCOPE DETERMINATION
□ Are multiple accounts targeted?
□ Is this part of a larger campaign?
□ Are other organizations being hit? (threat intel)
□ How long has this been occurring?
```

## 🌍 Part 3: Impossible Travel Investigation

### 3.1 Understanding Impossible Travel

Impossible travel alerts trigger when a user authenticates from two geographic locations in a timeframe that makes physical travel impossible.

**Example:**
- Login from New York at 10:00 AM
- Login from Moscow at 10:30 AM
- Distance: ~4,600 miles
- Time elapsed: 30 minutes
- **Physically impossible**

### 3.2 Alert Context

| Factor | Consideration |
|--------|---------------|
| **Time difference** | How far apart were the logins? |
| **Distance** | How far apart are the locations? |
| **Travel speed required** | Would require > 500 mph? |
| **VPN usage** | Corporate VPN can cause false positives |
| **Proxy/Anonymizer** | User may be using privacy tools |
| **Mobile device** | Could be traveling |
| **Shared account** | Multiple users on one account |

### 3.3 Data Collection

#### Azure AD Impossible Travel

**Azure Portal:**
1. Microsoft Entra ID → Security → Risky sign-ins
2. Filter by risk type: "Atypical travel" (`unlikelyTravel` in the logs) and "Impossible travel" (`impossibleTravel`)

**KQL Query:**

```kql
SigninLogs
| where TimeGenerated > ago(7d)
| where RiskEventTypes_V2 contains "unlikelyTravel" or RiskEventTypes_V2 contains "impossibleTravel"
| project TimeGenerated, UserPrincipalName, IPAddress, Location, 
          AppDisplayName, RiskLevelDuringSignIn, RiskDetail
| sort by TimeGenerated desc
```

**Get Full Context:**

```kql
let suspectUser = "jsmith@example.com";
SigninLogs
| where TimeGenerated > ago(7d)
| where UserPrincipalName == suspectUser
| project TimeGenerated, IPAddress, Location, City=tostring(LocationDetails.city),
          Country=tostring(LocationDetails.countryOrRegion),
          AppDisplayName, ClientAppUsed, DeviceDetail, ResultType
| sort by TimeGenerated asc
```

#### Okta Impossible Travel

**Okta System Log Query:**

```
eventType eq "user.session.start" and actor.alternateId eq "jsmith@example.com"
```

**Key Fields:**
- `client.ipAddress`
- `client.geographicalContext`
- `authenticationContext`
- `outcome.result`

#### On-Premises Systems

**VPN Logs:**

```spl
index=vpn user="jsmith"
| table _time, user, src_ip, src_country, action
| sort _time
```

**Correlate with other auth sources:**

```spl
index=* (user="jsmith" OR Account_Name="jsmith") 
  (EventCode=4624 OR action=success OR status=success)
| table _time, index, sourcetype, src_ip, action
| sort _time
```

### 3.4 Investigation Steps

#### Step 1: Map The Timeline

Create a timeline of all authentications:

| Time (UTC) | Location | IP Address | Application | Device | Result |
|------------|----------|------------|-------------|--------|--------|
| 10:00:00 | New York, US | 203.0.113.50 | O365 | Windows/Chrome | Success |
| 10:30:00 | Moscow, RU | 203.0.113.19 | O365 | Unknown | Success |
| 10:32:00 | Moscow, RU | 203.0.113.19 | SharePoint | Unknown | Success |

#### Step 2: Calculate Travel Feasibility

```text
Distance between locations: ~4,600 miles
Time between logins: 30 minutes
Required speed: 9,200 mph (impossible)
```

**Online Calculator:** [Distance Calculator](https://www.timeanddate.com/worldclock/distanceresult.html)

#### Step 3: Analyze Each Location

**Location 1 (Expected):**
- Is this the user's normal location?
- Is the IP from corporate network/VPN?
- Is the device known/managed?

**Location 2 (Suspicious):**
- Run IP through threat intelligence
- Check if VPN/Proxy/Tor
- Check device details
- Is this location associated with attacks?

#### Step 4: Contact The User

**Questions to ask:**

```text
1. Were you traveling on [date]?
2. Do you use any VPN services (personal or corporate)?
3. Did you share your credentials with anyone?
4. Do you recognize a login from [location] at [time]?
5. Have you received any suspicious emails recently?
6. Did you click on any links or enter credentials anywhere unusual?
```

**Important:** Contact via known-good channel (phone call, in-person), not email.

#### Step 5: Determine Verdict

| Scenario | Verdict | Action |
|----------|---------|--------|
| User confirms using VPN | Benign | Document, tune detection |
| User was traveling with mobile | Benign | Document |
| User denies activity, unknown device | Compromised | Contain immediately |
| Corporate VPN caused both IPs | False Positive | Tune detection |
| User clicked phishing link | Compromised | Contain, investigate phishing |

### 3.5 Impossible Travel Investigation Checklist

```text
INITIAL ASSESSMENT
□ Document both login locations and times
□ Calculate distance and required travel speed
□ Identify applications accessed from each location
□ Note device details for each login

LOCATION ANALYSIS
□ Analyze Location 1 (expected location)
  □ Corporate IP/VPN?
  □ Known device?
  □ Normal for this user?
□ Analyze Location 2 (suspicious location)
  □ IP reputation check
  □ VPN/Proxy/Tor?
  □ Device fingerprint
  □ Previous activity from this IP

USER VERIFICATION
□ Contact user via secure channel
□ Verify travel status
□ Confirm VPN usage
□ Review for phishing exposure

VERDICT DETERMINATION
□ Confirmed travel/VPN → False positive
□ Unknown activity, user denies → Compromise
□ User clicked phish → Compromise + phishing IR
```

## 🔒 Part 4: Containment

### 4.1 Immediate Actions (Confirmed Compromise)

For Entra ID, use current Microsoft Graph PowerShell or the Microsoft Entra admin center; legacy AzureAD cmdlets are deprecated. Confirm required permissions and user identity before making containment changes.

#### Disable/Reset Account

**Active Directory:**

```powershell
# Disable account immediately
Disable-ADAccount -Identity jsmith

# Reset password
# Generate a unique random temporary password with the approved password manager/reset workflow; never reuse an example secret.
$temporaryPassword = Read-Host "Enter the one-time temporary password" -AsSecureString
Set-ADAccountPassword -Identity jsmith -Reset -NewPassword $temporaryPassword

# Force password change at next logon
Set-ADUser -Identity jsmith -ChangePasswordAtLogon $true
```

**Azure AD:**

```powershell
# Block sign-in (Microsoft Graph PowerShell - AzureAD module deprecated March 30, 2024; retirement after July 1, 2025)
Update-MgUser -UserId jsmith@example.com -AccountEnabled:$false

# Revoke all refresh tokens
Revoke-MgUserSignInSession -UserId jsmith@example.com

# Reset password
# Use the approved Entra admin reset workflow to generate a unique random temporary password and require a change at next sign-in. Deliver it through the verified secure channel; do not place a reusable secret in scripts or logs.
```

**Via Azure Portal:**
1. Azure AD → Users → Select user
2. Click "Revoke sessions"
3. Click "Reset password"
4. Block sign-in if needed

#### Revoke Active Sessions

**Canonical reference:** [Token theft and session revocation](../Cloud/Identity/token-theft-and-session-revocation.md) covers revocation semantics and delay, CAE, and the AWS and Google Cloud equivalents; this playbook keeps the incident procedure.

**Azure AD:**

```powershell
# Revoke all tokens
Revoke-MgUserSignInSession -UserId jsmith@example.com
```

**On-premises.** Confirm the server and account before using the [session logoff command](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/logoff). Signing out can discard unsaved work.

```powershell
# Check for active sessions
query user /server:SERVER01

# Log off user
# Substitute the confirmed affected session ID returned by query user.
$affectedSessionId = 12
logoff.exe $affectedSessionId /server:SERVER01

# `0x3e7` is the Local System logon session, not the affected user's ticket cache. Do not use it as user-session cleanup. Follow the endpoint-specific procedure in the affected user's session and verify the target logon session before purging tickets.
```

#### Block Attacking IP

**Before applying:** Replace the documentation-only TEST-NET address below with an IP verified in incident evidence. Confirm the address, scope, and business impact before creating a block rule; do not copy the example address as an incident indicator. TEST-NET ranges are reserved for documentation ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)).

**Firewall:**

```bash
# iptables
sudo iptables -A INPUT -s 203.0.113.19 -j DROP

# Windows Firewall
New-NetFirewallRule -DisplayName "Block Attacker" -Direction Inbound -Action Block -RemoteAddress 203.0.113.19
```

**Azure AD Conditional Access:**
1. Create Named Location with attacking IP
2. Create Conditional Access policy blocking that location

### 4.2 Extended Containment

#### Check For Persistence

**Email Rules (Exchange Online):**

```powershell
# Check inbox rules (-IncludeHidden also lists rules that Outlook does not show)
Get-InboxRule -Mailbox jsmith@example.com -IncludeHidden | Format-List Name, Description, Enabled, ForwardTo, RedirectTo, DeleteMessage

# Save a copy as evidence before you remove anything
Get-InboxRule -Mailbox jsmith@example.com -IncludeHidden | Export-Clixml .\jsmith-inbox-rules.xml

# Remove suspicious rules
Remove-InboxRule -Mailbox jsmith@example.com -Identity "Suspicious Rule Name"
```

**Mailbox Forwarding:**

```powershell
# Check forwarding
Get-Mailbox -Identity jsmith@example.com | Format-List ForwardingAddress, ForwardingSmtpAddress, DeliverToMailboxAndForward

# Remove forwarding
Set-Mailbox -Identity jsmith@example.com -ForwardingAddress $null -ForwardingSmtpAddress $null
```

**Mailbox Delegation:**

```powershell
# Check delegation
Get-MailboxPermission -Identity jsmith@example.com | Where-Object {$_.IsInherited -eq $false}

# Check send-as
Get-RecipientPermission -Identity jsmith@example.com

# Check calendar delegation
Get-MailboxFolderPermission -Identity jsmith@example.com:\Calendar
```

**OAuth App Consents:**

```powershell
# List OAuth permissions
# Review the user's enterprise application consent grants in the Microsoft Entra admin center. Record the application, permissions, publisher, and approval basis; revoke suspicious grants through the supported admin workflow. The legacy AzureAD cmdlets are deprecated.
```

**Azure Portal:**
1. Azure AD → Users → Select user → Applications
2. Review and revoke suspicious app consents

#### MFA Verification

**See also:** [Phishing-resistant authentication](../Cloud/Identity/phishing-resistant-authentication.md) for authentication strengths and passkey policy, and [Identity incident response](../Cloud/Identity/identity-incident-response.md) for cross-provider identity response.

```powershell
# Check MFA status
Get-MgUser -UserId jsmith@example.com -Property DisplayName,UserPrincipalName | Select-Object DisplayName  # MSOnline deprecated March 30, 2024 and retired April-May 2025; use Get-MgUserAuthenticationMethod below for MFA details

# Check authentication methods (Microsoft Graph)
Get-MgUserAuthenticationMethod -UserId jsmith@example.com
```

**If MFA was bypassed, investigate:**
- Was attacker able to register new MFA device?
- Was there SIM swapping involved?
- Was a phishing kit used that captures MFA?

### 4.3 Containment Checklist

```text
IMMEDIATE (First 30 minutes)
□ Disable/block compromised account
□ Reset password
□ Revoke all active sessions/tokens
□ Block attacking IP (if applicable)
□ Notify user via secure channel

EXTENDED (First 4 hours)
□ Check and remove email forwarding rules
□ Check and remove mailbox delegation
□ Review OAuth app consents
□ Verify MFA methods
□ Check for lateral movement
□ Review file access/downloads
□ Check for data exfiltration

VERIFICATION
□ Confirm account secured
□ Monitor for re-compromise attempts
□ Prepare account for re-enablement
```

## 🔎 Part 5: Post-Compromise Investigation

### 5.1 Determine What Was Accessed

#### Email Access

```powershell
# Exchange Online - Message trace
Get-MessageTraceV2 -SenderAddress jsmith@example.com -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date)  # requires ExchangeOnlineManagement 3.7.0+

# Mailbox audit log
# Search-UnifiedAuditLog returns only 100 records unless you set -ResultSize (maximum 5000).
# If you get exactly 5000, narrow the dates or page through with -SessionId and -SessionCommand ReturnLargeSet.
Search-UnifiedAuditLog -UserIds jsmith@example.com -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -RecordType ExchangeItem -ResultSize 5000

# Mail-read evidence (MailItemsAccessed, RecordType ExchangeItemAggregated)
Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -UserIds jsmith@example.com -Operations MailItemsAccessed -ResultSize 5000
```

**Unified Audit Log:**

```powershell
Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -UserIds jsmith@example.com -RecordType ExchangeItem -ResultSize 5000
```

#### File Access (SharePoint/OneDrive)

```powershell
# Unified Audit Log for file activity
Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -UserIds jsmith@example.com -RecordType SharePointFileOperation -ResultSize 5000 | Select-Object -ExpandProperty AuditData | ConvertFrom-Json
```

**KQL (Microsoft Sentinel):**

```kql
OfficeActivity
| where TimeGenerated > ago(7d)
| where UserId == "jsmith@example.com"
| where RecordType in ("SharePointFileOperation", "OneDriveFileOperation")
| project TimeGenerated, Operation, SourceFileName, Site_Url, ClientIP
| sort by TimeGenerated desc
```

#### Azure/Cloud Resources

```kql
AzureActivity
| where TimeGenerated > ago(7d)
| where Caller == "jsmith@example.com"
| project TimeGenerated, OperationName, ResourceGroup, Resource, ActivityStatus
```

### 5.2 Scope Assessment

| Question | Investigation Method |
|----------|---------------------|
| What emails were read? | MailItemsAccessed audit records (RecordType ExchangeItemAggregated; check IsThrottled) |
| What emails were sent? | Message trace |
| What files were accessed? | SharePoint/OneDrive audit |
| What files were downloaded? | File operation logs |
| Were credentials harvested for other accounts? | Check for internal phishing |
| Was there lateral movement? | Check auth logs for other systems |
| Was data exfiltrated? | DLP logs, network egress |

### 5.3 Impact Assessment Matrix

Mark each box **only** after checking access and audit logs. For unknown outcomes, leave the checkbox unselected and write **Not assessed** in Impact with evidence needed; a blank is not proof that data was protected or exfiltrated. Keep case-specific evidence confidential.

| Data Type | Accessed | Downloaded | Sent Externally | Impact |
|-----------|----------|------------|-----------------|--------|
| Email | ☐ | ☐ | ☐ | |
| Documents | ☐ | ☐ | ☐ | |
| Customer data | ☐ | ☐ | ☐ | |
| Financial data | ☐ | ☐ | ☐ | |
| Source code | ☐ | ☐ | ☐ | |
| Credentials | ☐ | ☐ | ☐ | |

## 🔄 Part 6: Recovery

### 6.1 Account Re-Enablement

**Prerequisites before re-enabling:**
- [ ] New strong password set
- [ ] MFA configured/verified
- [ ] Persistence mechanisms removed
- [ ] User security awareness discussion completed
- [ ] Manager notified

**Re-enable Account:**

```powershell
# Active Directory
Enable-ADAccount -Identity jsmith

# Azure AD
Update-MgUser -UserId jsmith@example.com -AccountEnabled:$true
```

### 6.2 User Communication

**Template: Account Compromise Notification**

```text
Subject: Security Incident - Account Recovery Required

Dear [User],

Our security team detected suspicious activity on your account on [date]. 
As a precaution, we have:

1. Temporarily disabled your account
2. Reset your password
3. Revoked all active sessions

To regain access:
1. Contact IT Security at [phone/email]
2. Verify your identity
3. You will receive a new temporary password
4. Log in and set a new password
5. Re-enroll in MFA if prompted

Please review your email rules, file sharing, and recent activity 
for anything suspicious.

If you clicked a link or entered credentials somewhere unusual, 
please let us know.

IT Security Team
[Contact Info]
```

### 6.3 Monitoring

Implement enhanced monitoring for 30 days:

**Azure AD:**

```kql
// Alert on any sign-in for this user
SigninLogs
| where UserPrincipalName == "jsmith@example.com"
| project TimeGenerated, IPAddress, Location, AppDisplayName, ResultType
```

**SIEM Alert Rule:**
- Alert on any authentication from previously-compromised account
- Alert on authentication from new locations
- Alert on authentication from new devices

## 📊 Part 7: Detection Improvements

### 7.1 Brute Force Detection Rules

**Splunk Alert:**

```spl
index=windows source="WinEventLog:Security" EventCode=4625
| bucket _time span=5m
| stats count by Account_Name, Source_Network_Address, _time
| where count > 10
```

Save this search as a scheduled alert; SPL has no "alert" search command.

**Microsoft Sentinel Analytics Rule:**

```kql
SigninLogs
| where TimeGenerated > ago(5m)
| where ResultType == "50126"
| summarize FailureCount=count(), Accounts=make_set(UserPrincipalName) by IPAddress
| where FailureCount > 10
```

### 7.2 Impossible Travel Detection

**Microsoft Sentinel:**

```kql
let timeWindow = 60m;
let speedThreshold = 500; // miles per hour
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == "0"
| project TimeGenerated, UserPrincipalName, IPAddress, 
          Latitude = toreal(LocationDetails.geoCoordinates.latitude),
          Longitude = toreal(LocationDetails.geoCoordinates.longitude)
| sort by UserPrincipalName, TimeGenerated asc
| extend prevTime = prev(TimeGenerated, 1),
         prevLat = prev(Latitude, 1),
         prevLon = prev(Longitude, 1),
         prevUser = prev(UserPrincipalName, 1)
| where UserPrincipalName == prevUser
| extend timeDiff = datetime_diff('minute', TimeGenerated, prevTime)
| where timeDiff < 60
// Calculate approximate distance (simplified)
| extend distance = sqrt(pow(Latitude - prevLat, 2) + pow(Longitude - prevLon, 2)) * 69
| extend speed = distance / (timeDiff / 60.0)
| where speed > speedThreshold
```

### 7.3 Recommendations

| Control | Recommendation |
|---------|----------------|
| **MFA** | Enforce MFA for all users, especially admins |
| **Conditional Access** | Block legacy auth, require compliant devices |
| **Password Policy** | Minimum 14 chars, ban common passwords |
| **Account Lockout** | 5 failures, 15-minute lockout |
| **Monitoring** | Real-time alerts on auth anomalies |
| **VPN Whitelisting** | Document known VPN IPs to reduce false positives |
| **User Training** | Phishing awareness, credential hygiene |

## 📝 Part 8: Reporting

### 8.1 Executive Summary Template

```text
INCIDENT SUMMARY
================

Incident ID: IR-2024-0042
Date Detected: January 15, 2024
Date Contained: January 15, 2024
Incident Type: Account Compromise via Brute Force

EXECUTIVE SUMMARY
-----------------
On January 15, 2024, our security monitoring detected a successful 
account compromise affecting [user]. An attacker from [country] 
conducted a password spraying attack and successfully authenticated 
to the user's account.

IMPACT
------
- 1 user account compromised
- [X] emails potentially accessed
- [X] files potentially accessed
- No evidence of data exfiltration
- No lateral movement detected

ACTIONS TAKEN
-------------
1. Account disabled within [X] minutes of detection
2. All sessions revoked
3. Password reset
4. Malicious email rules removed
5. Enhanced monitoring implemented

ROOT CAUSE
----------
User fell victim to phishing attack on [date], exposing credentials.
Account did not have MFA enabled.

RECOMMENDATIONS
---------------
1. Enable MFA for all users (Priority: Critical)
2. Implement Conditional Access policies (Priority: High)
3. Conduct phishing awareness training (Priority: High)

TIMELINE
--------
[Include detailed timeline]
```

### 8.2 Technical Report Template

```text
INCIDENT TECHNICAL REPORT
=========================

1. INCIDENT OVERVIEW
   - Incident ID: 
   - Detection Time:
   - Containment Time:
   - Resolution Time:

2. INDICATORS OF COMPROMISE
   - Attacker IP(s):
   - Geolocation:
   - User Agent:
   - Targeted Accounts:

3. ATTACK TIMELINE
   [Detailed timeline with timestamps]

4. FORENSIC FINDINGS
   - Authentication logs analysis
   - Email activity
   - File access
   - Persistence mechanisms

5. IMPACT ASSESSMENT
   - Data accessed
   - Data exfiltrated
   - Systems affected

6. CONTAINMENT ACTIONS
   [List all actions taken]

7. RECOVERY ACTIONS
   [List all recovery steps]

8. LESSONS LEARNED
   - What worked well
   - What could improve
   - Detection gaps

9. RECOMMENDATIONS
   [Prioritized list]

10. APPENDICES
    - Raw log excerpts
    - IOC list
    - Tool output
```

<a id="️-quick-reference"></a>
## ⚡ Quick Reference

### Event IDs

| Event ID | Log | Description |
|----------|-----|-------------|
| 4624 | Security | Successful logon |
| 4625 | Security | Failed logon |
| 4648 | Security | Explicit credentials used |
| 4768 | Security | Kerberos TGT requested |
| 4769 | Security | Kerberos service ticket |
| 4771 | Security | Kerberos pre-auth failed |
| 4776 | Security | NTLM credential validation |
| 4740 | Security | Account locked out |

### Azure AD Error Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 50126 | Invalid username/password |
| 50053 | Account locked |
| 50057 | Account disabled |
| 50074 | MFA required |
| 53003 | Blocked by CA |

### Containment Commands

```powershell
# Disable AD account
Disable-ADAccount -Identity username

# Reset AD password
Set-ADAccountPassword -Identity username -Reset

# Disable Azure AD account
Update-MgUser -UserId user@example.test -AccountEnabled:$false

# Revoke Azure AD sessions
Revoke-MgUserSignInSession -UserId user@example.test
```

### Investigation Queries

Splunk: failed logins.

```spl
index=windows EventCode=4625 | stats count by Account_Name, src_ip
```

Splunk: success after failures.

```spl
index=windows (EventCode=4625 OR EventCode=4624) | transaction Account_Name
```

```kql
// Azure - Failed logins
SigninLogs | where ResultType == "50126" | summarize count() by UserPrincipalName, IPAddress

// Azure - Impossible travel
SigninLogs | where RiskEventTypes_V2 contains "unlikelyTravel" or RiskEventTypes_V2 contains "impossibleTravel"
```

---

*Part of the Incident Response & Log Aggregation Branch*

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - PlayBooks section index
- [Splunk SIEM Deployment Guide](../IncidentResponse/SIEM/splunk.md): searching the logs this playbook asks for

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
