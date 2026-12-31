# Honeypot Breach Investigation: MySQL Ransom Attack on an Exposed Azure VM

**Analyst:** Ayaan Sheikh
**Date:** October 27 to 28, 2026
**Tools:** Microsoft Azure, Microsoft Defender for Endpoint, Microsoft Sentinel, Log Analytics, KQL, MySQL

## Summary

During my LOG(N) Pacific internship, I put a Windows virtual machine running MySQL on the open internet as a honeypot, then investigated what happened to it.

The first outside connection to MySQL arrived about **22 minutes** after the firewall rule changed. Within about nine hours, someone had left a ransom note inside the database, claiming my data was backed up and demanding payment. I used KQL to trace the activity across the Windows, MySQL, and Azure logs.

| Item | Finding |
|---|---|
| Host | `corp-cyber-fed123` (Azure Windows VM, shown as `corp-cyber-fed1` in Defender) |
| Exposure | Network Security Group rule changed October 27, 22:55 UTC |
| First MySQL contact | `46.151.182.191`, October 27, 23:17 UTC |
| Top Windows logon source | `80.94.95.83`: 93 failed logons, 1 successful |
| Impact | Ransom note left in a new database named `recover_your_data` |
| Events reviewed | 373 Windows and MySQL events in one timeline |

## Attack timeline

| Time (UTC) | What happened |
|---|---|
| Oct 27, 22:55 | Security rule change opens the investigation window |
| Oct 27, 23:17 | First outside connection to MySQL, from `46.151.182.191` |
| Oct 28, 01:37 | First failed Windows logons, including `administrator` and `manager` |
| Oct 28, 02:14 | MySQL connections from `35.205.227.45` |
| Oct 28, 06:16 | First match for high-risk MySQL commands |
| Oct 28, 07:26 | Ransom note found in the database |

## Investigation

### 1. When was the machine exposed?

I checked the Azure activity log for changes to the machine's security rules. There was one successful change, and I used its time as the start of my investigation.

```kql
AzureActivity
| where TimeGenerated > ago(7d)
| where _ResourceId has "corp-cyber-fed123-nsg"
| where OperationNameValue endswith "securityRules/write"
| where ActivityStatusValue contains "succe"
| project TimeGenerated, Caller, OperationNameValue, _ResourceId
| order by TimeGenerated desc
```

![Firewall rule change in the Azure activity log](images/01-firewall-rule-change.png)

*Account and subscription details are covered.*

### 2. Who connected to MySQL?

I pulled the IP address out of each raw MySQL log entry, then counted connections and denials. The query returned 12 sources.

```kql
let Start = datetime(2026-10-27T22:55:25Z);
let End = datetime(2026-10-28T07:39:13Z);
MySQLAudit_CL
| where TimeGenerated between (Start .. End)
| where _ResourceId has "corp-cyber-fed123"
| where RawData has "Connect"
| extend IP = extract(@"@'?(\d+\.\d+\.\d+\.\d+)", 1, RawData)
| summarize Attempts = count(), Denied = countif(RawData has "Access denied"), First = min(TimeGenerated), Last = max(TimeGenerated) by IP
| order by First asc
```

![MySQL connection attempts grouped by IP](images/02-mysql-connections-by-ip.png)

One row has 78 entries with no IP address, because those log lines did not contain one my pattern could read.

### 3. Did anyone log in to Windows?

Two public IP addresses tried to log on. One of them, `80.94.95.83`, failed 93 times across several account names and succeeded once.

```kql
let Start = datetime(2026-10-27T22:55:25Z);
let End = datetime(2026-10-28T07:39:13Z);
DeviceLogonEvents
| where TimeGenerated between (Start .. End)
| where DeviceName == "corp-cyber-fed1" and RemoteIPType == "Public"
| summarize Failed = countif(ActionType == "LogonFailed"), Success = countif(ActionType == "LogonSuccess"), Accounts = make_set(AccountName) by RemoteIP
```

![Windows logons grouped by IP](images/03-windows-logons-by-ip.png)

### 4. What was done to the database?

I searched the MySQL log for commands that delete data, change access, or hide activity. There were 10 matches, starting at 06:16 UTC.

```kql
let Start = datetime(2026-10-27T22:55:25Z);
let End = datetime(2026-10-28T07:39:13Z);
MySQLAudit_CL
| where TimeGenerated between (Start .. End)
| where _ResourceId has "corp-cyber-fed123"
| where RawData has_any ("DROP", "REVOKE", "GRANT", "SHUTDOWN", "RESET MASTER", "PURGE")
| project TimeGenerated, RawData
| order by TimeGenerated asc
```

![High-risk MySQL commands](images/04-mysql-destructive-commands.png)

On the server, I found a new database named `recover_your_data`. It held a ransom note saying the data was backed up and had to be paid for.

![Ransom note inside MySQL](images/05-ransom-note.png)

### 5. Putting it in order

I combined the Windows and MySQL logs into one timeline of 373 events, so I could see both sides of the activity in sequence.

![Combined Windows and MySQL timeline](images/06-combined-timeline.png)

## MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Credential Access | T1110 Brute Force | 93 failed logons from `80.94.95.83` |
| Initial Access | T1078 Valid Accounts | 1 successful logon from the same IP |
| Impact | T1657 Financial Theft | Ransom demand left in MySQL |

## Indicators

| Type | Indicator |
|---|---|
| IP | `80.94.95.83` |
| IP | `102.163.62.51` |
| IP | `46.151.182.191` |
| IP | `35.205.227.45` |
| Database | `recover_your_data` |

## Recommendations

1. Isolate the machine and remove the open inbound rule.
2. Rebuild the machine from a clean image, since a public IP logged on successfully.
3. Never expose MySQL or RDP to the internet. Use a VPN or Azure Bastion.
4. Stop the MySQL root account from logging in remotely, and use strong, unique passwords.
5. Set an account lockout policy and require MFA for remote access.
6. Alert on many failed logons followed by a success from the same IP.
7. Keep offline backups, and don't rely on a ransom note's promise to return data.

## What I learned

- Exposed services get found fast. The first MySQL connection came about 22 minutes after the rule change.
- One log is not enough. The logons were in Defender, the database activity was in the MySQL log, and the exposure was in the Azure log.
- Defender shortened my machine's name, so searching for the full name returned nothing until I used `corp-cyber-fed1`.
