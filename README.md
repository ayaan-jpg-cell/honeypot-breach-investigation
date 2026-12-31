# Honeypot Breach Investigation: MySQL Ransom Attack and RDP Compromise

**Analyst:** Ayaan Sheikh<br>
**Date:** October 27 to 28, 2026<br>
**Tools:** Microsoft Azure, Microsoft Defender for Endpoint, Microsoft Sentinel, Log Analytics, KQL, MySQL

## Summary

As the final project of my LOG(N) Pacific internship, I built a Windows 11 virtual machine running MySQL, connected its logs to Microsoft Sentinel, and deliberately exposed it to the internet with weak passwords. Then I investigated what happened.

It was compromised **twice in under nine hours**, by two different attackers:

1. **MySQL ransom attack.** An automated bot logged in with the password `root`, copied every table, deleted the databases, and left a ransom note demanding 0.0105 Bitcoin. The main attack took about 90 seconds.
2. **Windows login.** A different attacker guessed the local administrator password after 93 failed logons. I isolated the machine about four minutes later, and found no activity from that account in the logs I had.

All of the data was made-up lab data.

| Item | Finding |
|---|---|
| Host | `corp-cyber-fed123`, shown as `corp-cyber-fed1` in Defender |
| Exposed | October 27, 22:55:25 UTC |
| First compromise | October 28, 05:26:57 UTC, MySQL `root` account |
| Second compromise | October 28, 07:35:29 UTC, Windows `administrator` account |
| Isolated | October 28, 07:39:13 UTC, in Microsoft Defender |
| Root cause | Weak passwords on services open to the whole internet |
| Severity | High |

## How I used each tool

- **Microsoft Azure:** hosted the virtual machine and controlled its network security rules
- **Microsoft Defender for Endpoint:** hunted through login events, collected the investigation package, and isolated the machine
- **Microsoft Sentinel and Log Analytics:** collected the MySQL logs in a custom table so I could search them with the Windows logs
- **KQL:** wrote the queries that traced both attacks
- **MySQL:** ran the database the attacker targeted

## Attack timeline

| Time (UTC) | What happened |
|---|---|
| Oct 27, 22:55:25 | Firewall rule opens the machine to all inbound traffic |
| 23:17:28 | First outside attempt on MySQL, from `46.151.182.191`, denied |
| Oct 28, 01:37:36 | First attempt on the Windows administrator account, from `102.163.62.51`, failed |
| 05:26:57 | **MySQL compromised:** `64.89.163.159` logs in as `root` |
| 06:16:33 | `64.89.163.97` logs in as `root` and opens 53 sessions in about 90 seconds |
| 06:16:41 | First ransom note is planted |
| 06:16:45 to 06:17:48 | Every table is read |
| 06:17:48 to 06:17:49 | The databases are deleted |
| 06:17:51 | The ransom note is created again |
| 06:18:03 to 06:18:04 | The logs needed for recovery are wiped, and `root` loses its access |
| About 07:01 | I start hunting through the logs and find the attack |
| 07:03 to 07:15 | 93 failed Windows logons from `80.94.95.83` |
| 07:35:29 | **Windows compromised:** `80.94.95.83` logs in as `administrator` |
| 07:39:13 | I isolate the machine in Defender |

## Investigation

### 1. When was the machine exposed?

I found the firewall change in the Azure activity log and used its time as the start of the incident.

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

*Account and subscription details are covered. Times in the screenshots are Central time, five hours behind UTC.*

### 2. Who tried to get into MySQL?

I pulled the IP address out of each raw log entry, then counted attempts and denials.

```kql
MySQLAudit_CL
| where TimeGenerated between (datetime(2026-10-27T22:55:25Z) .. datetime(2026-10-28T07:39:13Z))
| where _ResourceId has "corp-cyber-fed123"
| where RawData has "Connect"
| extend IP = extract(@"@'?(\d+\.\d+\.\d+\.\d+)", 1, RawData)
| summarize Attempts = count(), Denied = countif(RawData has "Access denied"), First = min(TimeGenerated), Last = max(TimeGenerated) by IP
| order by First asc
```

![MySQL connection attempts grouped by IP](images/02-mysql-connections-by-ip.png)

The successful attackers tried an empty password first, then `root`, and got in on the second try.

### 3. What did they do to the database?

I searched the query log for commands that delete data, change access, or hide activity.

```kql
MySQLAudit_CL
| where TimeGenerated between (datetime(2026-10-27T22:55:25Z) .. datetime(2026-10-28T07:39:13Z))
| where _ResourceId has "corp-cyber-fed123"
| where RawData has_any ("DROP", "REVOKE", "GRANT", "SHUTDOWN", "RESET MASTER", "PURGE")
| project TimeGenerated, RawData
| order by TimeGenerated asc
```

![High-risk MySQL commands](images/04-mysql-destructive-commands.png)

The attacker:

- read every table with `SELECT *`, so the data has to be treated as stolen
- deleted the `cr_corp_01`, `sakila`, and `world` databases
- ran `RESET MASTER` and `PURGE BINARY LOGS` to block recovery
- removed the `root` account's privileges and sent a `SHUTDOWN` command

On the server, I found the ransom note they left behind.

![Ransom note inside MySQL](images/05-ransom-note.png)

### 4. Did anyone get into Windows?

Yes, a separate attacker. `80.94.95.83` failed 93 times across several usernames, then got in as `administrator`.

```kql
DeviceLogonEvents
| where TimeGenerated between (datetime(2026-10-27T22:55:25Z) .. datetime(2026-10-28T07:39:13Z))
| where DeviceName == "corp-cyber-fed1" and RemoteIPType == "Public"
| summarize Failed = countif(ActionType == "LogonFailed"), Success = countif(ActionType == "LogonSuccess"), Accounts = make_set(AccountName) by RemoteIP
```

![Windows logons grouped by IP](images/03-windows-logons-by-ip.png)

I found no attacker programs or persistence before I isolated the machine.

### 5. Were the two attacks connected?

I combined both logs into one timeline to check. I found no sign that they were. The IP ranges were different, and nothing in the MySQL log reached Windows itself.

```kql
let Start = datetime(2026-10-27T22:55:25Z);
let End = datetime(2026-10-28T07:39:13Z);
union
  (DeviceLogonEvents
   | where TimeGenerated between (Start .. End) and DeviceName == "corp-cyber-fed1" and RemoteIPType == "Public"
   | project TimeGenerated, Source = "Windows", Detail = strcat(ActionType, " ", AccountName, " from ", RemoteIP)),
  (MySQLAudit_CL
   | where TimeGenerated between (Start .. End) and _ResourceId has "corp-cyber-fed123" and RawData has_any ("Connect", "DROP", "RECOVER_YOUR_DATA")
   | project TimeGenerated, Source = "MySQL", Detail = RawData)
| order by TimeGenerated asc
```

![Combined Windows and MySQL timeline](images/06-combined-timeline.png)

## Response

**Done:**

- Isolated the machine in Microsoft Defender
- Collected a Defender investigation package during the incident
- Reset the MySQL `root` account

**Recommended next:** rebuild the machine, restore the databases from backup, and don't pay the ransom.

## MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Credential Access | T1110.001 Password Guessing | MySQL `root` password guessed on the second try |
| Credential Access | T1110.003 Password Spraying | 93 failed Windows logons across several usernames |
| Initial Access | T1078 Valid Accounts | Logins as MySQL `root` and Windows `administrator` |
| Impact | T1485 Data Destruction | Three databases deleted |
| Impact | T1490 Inhibit System Recovery | MySQL binary logs purged |
| Impact | T1657 Financial Theft | Demand for 0.0105 Bitcoin |

## Indicators of compromise

| Type | Indicator | Role |
|---|---|---|
| IP | `64.89.163.159` | First successful MySQL login |
| IP | `64.89.163.97` | Copied and deleted the data, left the note |
| IP | `80.94.95.83` | Guessed the Windows administrator password |
| IP | `102.163.62.51` | Failed Windows logons |
| Database | `RECOVER_YOUR_DATA` | Held the ransom note |
| Email | `ak+29tqk@onionmail[.]org` | Ransom contact |
| URL | `hxxps://cuq[.]in/844` | Link in the ransom note |

## What I couldn't determine

- Whether the Windows attacker did anything in the last minute before isolation, because my process logs end at 07:37:57
- Whether the attacker kept the copied data
- What changed on the machine before and after the breach, because I didn't have a clean "before" package to compare

## Recommendations

1. Never open MySQL (3306) or RDP (3389) to the whole internet. Use Azure Bastion or an allow list.
2. Remove remote `root` access and weak local administrator accounts.
3. Keep database backups off the server, since the attacker wiped the logs needed for recovery.
4. Fix the MySQL login detection. It counted 71 failed connections as successful because it didn't recognize one type of error.
5. Alert on `DROP`, `RESET MASTER`, and `REVOKE`, and on many failed logons followed by a success from the same IP.
