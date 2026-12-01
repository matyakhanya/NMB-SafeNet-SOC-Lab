
> Built a live Security Operations Center in Microsoft Azure to detect and respond to cyber threats in real-time.

### 🔧 What I Built

**1 Active Analytics Rule Deployed** - Monitoring live Entra ID logs for attacks

**Rule 01: Failed Logins - Brute Force Attack**
- **MITRE ATT&CK:** T1110 - Brute Force (Initial Access)
- **KQL Logic:** Detects 10+ failed sign-ins from same IP/user in 10 mins
- **Severity:** Medium
- **Action:** Auto-creates incident for SOC investigation
- **Status:** Active ✅ [See screenshot]

```kql
SigninLogs
| where ResultType != 0
| summarize FailedCount = count() by UserPrincipalName, IPAddress, bin(TimeGenerated, 10m)
| where FailedCount > 10