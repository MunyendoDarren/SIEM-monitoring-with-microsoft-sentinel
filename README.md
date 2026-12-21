# SIEM Monitoring with Microsoft Sentinel: Hands-On Lab

Build a small cloud SIEM from scratch, ingest real Windows security logs, simulate attacker behaviour, and
detect it with KQL queries, analytics rules, incidents and automation. Everything is mapped to MITRE ATT&CK.

**Level:** Beginner to intermediate | **Time:** 3 to 4 hours | **Cost:** a few dollars if you clean up the same day

## What you will learn
- Deploy a Log Analytics workspace and enable Microsoft Sentinel
- Collect Windows Security Events with the Azure Monitor Agent (AMA) and a Data Collection Rule
- Write KQL to hunt for brute force, privilege escalation and defense evasion
- Create scheduled analytics rules that raise incidents with entity mapping
- Investigate an incident end to end and document findings
- Add a workbook dashboard and basic automation
- Enrich detections with threat intelligence (links to the VirusTotal IP reputation project)

## Architecture
```
Windows Server 2022 VM (no public IP)
   | Azure Monitor Agent + Data Collection Rule (Security Events)
   v
Log Analytics workspace  --->  Microsoft Sentinel
                                 |- Hunting queries (KQL)
                                 |- Analytics rules -> Incidents
                                 |- Workbook dashboard
                                 |- Automation rule / playbook
```
The VM has **no public IP and no inbound rules**. Attacks are simulated locally through Azure Run Command,
so nothing is exposed to the internet.

## Prerequisites
- Azure account with a subscription where you are **Owner** (a free account works)
- Azure CLI installed (or use Azure Cloud Shell)
- Basic familiarity with Windows event logs

## Cost warning
A Standard_B2s VM and a small workspace cost very little for a few hours. Microsoft Sentinel has offered
free trials on new workspaces, but pricing changes, so check the current Azure pricing page. **Run Part 10
(cleanup) when you finish** and set a budget alert in Cost Management.

## Portal note
Microsoft is moving Sentinel from the Azure portal to the Microsoft Defender portal (security.microsoft.com).
The Azure portal experience is scheduled to retire on **31 March 2027**, and some newly onboarded workspaces
are already sent to the Defender portal. The concepts and KQL in this lab are identical in both; menu names
differ slightly (for example Analytics may appear under Configuration, Hunting under Investigation & response).

---

## Part 1: Deploy the infrastructure (15 min)
```bash
export VM_PASSWORD='ChooseAStrongPassw0rd!'     # never commit this
bash scripts/deploy_lab.sh
```
This creates a resource group, a Log Analytics workspace and a Windows Server VM with no public exposure.
Edit the variables at the top of the script if you want a different region or names.

## Part 2: Enable Microsoft Sentinel (5 min)
1. Open Microsoft Sentinel and choose **Create**.
2. Select the workspace `law-sentinel-lab` and add Sentinel to it.
3. Take a screenshot of the Sentinel overview page.

## Part 3: Connect data sources (20 min)
**Windows Security Events via AMA**
1. Sentinel > **Content hub** > search "Windows Security Events" > **Install**.
2. Open **Data connectors** > *Windows Security Events via AMA* > **Open connector page**.
3. **Create data collection rule** > select your VM > choose **All Security Events** > create.
4. Wait 5 to 15 minutes, then verify in **Logs**:
```kql
Heartbeat | summarize LastSeen=max(TimeGenerated) by Computer
SecurityEvent | summarize count() by EventID | order by count_ desc
```

**Azure Activity (free to ingest)**
Connect the *Azure Activity* connector so subscription-level actions (VM created, resource deleted) appear
in the `AzureActivity` table.

**Optional: Microsoft Entra ID sign-in logs**
Connect *Microsoft Entra ID* (Sign-in and Audit logs) to practise identity detections. This may require a
P1/P2 license for some log types.

## Part 4: Simulate attacker behaviour (10 min)
Only run this on your own lab VM.
```bash
az vm run-command invoke -g rg-sentinel-lab -n vm-win-lab \
  --command-id RunPowerShellScript \
  --scripts @scripts/simulate_attacks.ps1 --parameters "Mode=Simulate"
```
The script generates:

| Step | Behaviour | Event ID | MITRE ATT&CK |
|------|-----------|----------|--------------|
| 1 | Password spray against several account names | 4625 | T1110.003 |
| 2 | Brute force against one account | 4625 | T1110.001 |
| 3 | Successful logon after many failures | 4624 | T1078 |
| 4 | New local account created | 4720 | T1136.001 |
| 5 | Account added to local Administrators | 4732 | T1098 |
| 6 | Security log cleared (optional) | 1102 | T1070.001 |

To also test log clearing add `"ClearLog=yes"` to `--parameters` (it only clears the lab VM's local log).
Wait 5 to 10 minutes for events to reach the workspace.

## Part 5: Hunt with KQL (30 min)
Open **Logs** and run each query in `kql/hunting-queries.kql`. For every query record:
what it detects, what you found, and any false positives you would expect in production.

## Part 6: Create analytics rules (30 min)
For each file in `analytics-rules/`:
1. Sentinel > **Analytics** > **Create** > **Scheduled query rule**.
2. Copy the name, severity, MITRE tactics and techniques, query, frequency and period from the YAML file.
3. Under **Entity mapping** add the entities listed in the file (Host, IP, Account).
4. Enable **Alert grouping** so related alerts form one incident, then create the rule.

Re-run the simulation after the rules are enabled so they fire. Rules run on a schedule, so incidents can
take up to the rule frequency to appear.

## Part 7: Investigate an incident (30 min)
1. Open **Incidents** and pick the brute force incident.
2. Review the alerts, entities and timeline in the investigation view.
3. Pivot with KQL: which account was targeted, did a success follow, what happened afterwards on the host?
4. Complete `templates/incident-report-template.md` with your findings, verdict and recommended actions.
5. Close the incident with a classification (True Positive) and a comment.

## Part 8: Build a workbook dashboard (20 min)
Sentinel > **Workbooks** > **Add workbook** > **Edit** > add query tiles using the queries labelled
`WORKBOOK` in `kql/hunting-queries.kql` (failed logons over time, top attacking IPs, most targeted accounts,
privileged group changes). Save it as "SOC Overview" and screenshot it.

## Part 9: Automation (20 min)
1. **Automation rule:** Sentinel > **Automation** > **Create** > Automation rule. Trigger: when an incident is
   created, condition: severity is High, actions: assign owner and add tag `lab-escalate`.
2. **Playbook (optional):** create a Logic App with the *Microsoft Sentinel incident* trigger and an action
   that emails you or posts to Teams with the incident title, severity and link. Attach it to the
   automation rule (Sentinel needs permission on the playbook's resource group).

## Part 10: Threat intelligence bonus (20 min)
Connect this lab to the VirusTotal IP reputation analyzer:
1. Run the analyzer on the attacker IPs from your logs and keep the HIGH and MEDIUM ones.
2. Create a CSV with a header `IpAddress` and upload it in Sentinel > **Watchlists** with alias `VT_HighRisk`
   and `IpAddress` as the search key.
3. Run the `Failed logons from VT high-risk IPs` query in the KQL file.

## Part 11: Cleanup (do not skip)
```bash
az vm run-command invoke -g rg-sentinel-lab -n vm-win-lab --command-id RunPowerShellScript \
  --scripts @scripts/simulate_attacks.ps1 --parameters "Mode=Cleanup"    # optional
az group delete -n rg-sentinel-lab --yes --no-wait
```
Also delete any Logic Apps or workbooks outside that resource group, and confirm in Cost Management that
nothing is still running.

---

## Deliverables checklist (for your GitHub repo)
- [ ] Screenshot: Sentinel overview and connected data connectors
- [ ] Screenshot: `SecurityEvent` results showing 4625, 4720, 4732
- [ ] Screenshot: each analytics rule enabled
- [ ] Screenshot: an incident with its entity graph
- [ ] Completed incident report
- [ ] Screenshot: SOC Overview workbook
- [ ] Short reflection: what would you tune to reduce false positives?

## Troubleshooting
| Problem | Fix |
|---------|-----|
| No `SecurityEvent` data | Confirm the DCR is associated with the VM and the AMA extension is installed; allow 15 minutes |
| `IpAddress` shows `-` or `::1` | Expected for local logons in this lab; real remote attempts show the source IP |
| Rule never fires | Check the query returns rows in Logs, then compare lookback period against when you ran the simulation |
| Run Command times out | Rerun; the VM needs to be fully started and the agent healthy |

## MITRE ATT&CK coverage
Credential Access (T1110), Initial Access / Persistence (T1078), Persistence (T1136, T1098),
Defense Evasion (T1070.001).

## Resume bullets
- Deployed and configured Microsoft Sentinel, ingesting Windows Security Events through Azure Monitor Agent and Data Collection Rules.
- Authored KQL hunting queries and scheduled analytics rules mapped to MITRE ATT&CK to detect brute force, privilege escalation and log clearing.
- Investigated and documented simulated attack incidents, built a SOC dashboard workbook and automated incident triage.
- Enriched detections with VirusTotal threat intelligence using a Sentinel watchlist.

## Disclaimer
For education in your own environment only. Never run attack simulations against systems you do not own
or have written permission to test.
