# Useful KQL Queries for SOC Incident Triage

A collection of Kusto Query Language (KQL) queries created during SC-200 study and Microsoft Sentinel / Defender XDR lab investigations.

---

## 1. Detect Failed Logons (Brute-Force Detection)
Finds accounts with more than 10 failed logon attempts (`EventID 4625`) within a 1-hour window.

```kql
SecurityEvent
| where EventID == 4625
| summarize FailedCount = count() by TargetUserName, Activity, IpAddress, bin(TimeGenerated, 1h)
| where FailedCount > 10
| order by FailedCount desc
