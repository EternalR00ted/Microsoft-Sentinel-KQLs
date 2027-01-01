# Ansible Galaxy Use Since the December 2026 Breach

One read-only hunt for Defender. It lists every device that used Ansible Galaxy since December 7, 2026. That's the day an attacker ran code on Galaxy's own servers. It also flags the attacker's uploads if one ever landed on a device.

Facts in this README were checked on December 31, 2026.

## Why this matters

- On December 7, an attacker uploaded 14 collection versions that ran code on Galaxy's production servers. The import logs exposed an AWS key pair, the production database password and API tokens for 12 Galaxy admins. One working admin token was enough to push a malicious update to any collection. ([Lava](https://lava.security/blog/ansible-galaxy-zero-day-breach))
- Lava found it on December 26 and Galaxy went offline that day. Downloads came back on December 30. Uploads are still off. ([Ansible forum](https://forum.ansible.com/t/galaxy-ansible-com-is-in-limited-functionality-mode/47041))
- No tampered collection has turned up so far. The Ansible team checked every stored collection and role. StepSecurity [reviewed 1,026 versions](https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure) published in the window, and says that still isn't an all-clear.

Treat a hit as something to verify.

## The query

| File | Run it in | What it tells you |
|---|---|---|
| `Ansible Galaxy use since the breach (hunt).kql` | Defender portal, Advanced hunting | Which devices used Galaxy, what they pulled, and if one of the attacker's uploads is on them |

Status: Testing. It hasn't run in a tenant yet. [How this was checked](#how-this-was-checked) has the details.

Run it soon. Advanced hunting goes back 30 days by default, so December 7 drops out on January 6, 2027. Since November 15, 2026, Microsoft 365 E5 tenants [get up to 90 days](https://learn.microsoft.com/en-us/defender-xdr/integrated-security-operations-data-billing-retention) for these tables. That moves it to March 7, 2027.

## Reading the result

You get one row per finding and device. `Evidence` holds the commands, file paths or connections behind it.

| Finding | What it means | What to do |
|---|---|---|
| 1. Attacker's upload | Something on the device names one of the attacker's 6 collections or the payload file, or matches one of the 14 hashes. | Escalate. The payload was built for Galaxy's servers, so the likely source is a mirror that copied everything. |
| 2. Git command injection | `ansible-galaxy` got a Git source with a `core.sshCommand` option in it. That runs a command on the device. It's [CVE-2026-16493](https://access.redhat.com/security/cve/CVE-2026-16493), a separate flaw from the breach. | Escalate. Find out where the Git source came from. |
| 3. Collection or role pulled | Someone ran an install or a download, or the record of one is on disk. | Check what was pulled. The next section has the steps. |
| 4. Galaxy network traffic | Something connected to Galaxy, or `ansible-galaxy` connected to anything. `Evidence` names the process. | A browser means a person. Ask if they ever signed in to Galaxy with GitHub. Nexus or Artifactory means a mirror, and everything it cached since December 7 needs checking. |
| 5. Other ansible-galaxy command | Listing, searching, building or publishing. | Low priority. Anyone who publishes needs a new token, because Galaxy cancelled all of them. |
| 6. Ansible installed | Defender's software inventory lists Ansible. | It's context. It tells you where to look when the other rows are empty. |

Patching doesn't close finding 2 yet. On December 31, 2026, [the code it abuses](https://github.com/ansible/ansible/blob/89219f0982e82dfcdc2b47c58cd5d3f49ac37c44/lib/ansible/galaxy/collection/concrete_artifact_manager.py#L448-L453) had no guard in Ansible's development branch or in any stable branch from 2.18 to 2.22. Only install from Git sources you trust.

## Checking what was pulled

Run this on the device as the user who ran Ansible. It lists the collections and roles in the default folders with their versions. For collections it also shows which server they came from.

```
find ~/.ansible/collections /usr/share/ansible/collections -path '*.info/GALAXY.yml' -exec grep -HE '^(server|version|download_url):' {} + 2>/dev/null
find ~/.ansible/roles /usr/share/ansible/roles /etc/ansible/roles -path '*/meta/.galaxy_install_info' -exec grep -H . {} + 2>/dev/null
```

Add your own folders if your projects install somewhere else.

- `server` tells you if a collection came from public Galaxy or a private hub.
- Compare each collection with its release tag on GitHub, or with a copy you saved before December 7.
- `ansible-galaxy collection verify` won't settle it. It checks your files against [Galaxy's own copy](https://docs.ansible.com/projects/ansible/latest/collections_guide/collections_verifying.html).
- A fresh download won't settle it either. It shows what Galaxy serves now.
- Roles come from GitHub. Galaxy only tells `ansible-galaxy` [which repo to use](https://github.com/ansible/ansible/blob/89219f0982e82dfcdc2b47c58cd5d3f49ac37c44/lib/ansible/galaxy/role.py#L223). Check that it's the repo you expect.
- If something doesn't match and you can't explain it, treat the device as compromised. Rotate every credential the automation could reach.

Anyone who ever signed in to Galaxy with GitHub should revoke the "Ansible Galaxy" app in GitHub, under Settings > Applications > Authorized OAuth Apps. The attacker went after those tokens.

## Known blind spots

- **Devices without Defender.** Ansible runs on Linux, macOS or WSL. A server that isn't onboarded never shows up here. Search your proxy or firewall logs for `galaxy.ansible.com` and `ansible-galaxy-ng.s3.dualstack.us-east-1.amazonaws.com`.
- **WSL.** It only shows up if the [Defender plug-in for WSL](https://learn.microsoft.com/en-us/defender-endpoint/mde-plugin-wsl) is installed.
- **Hosted CI runners.** They aren't onboarded to your Defender. Search their job logs for `ansible-galaxy`.
- **Names of what was pulled.** Only an install from a Galaxy server writes `GALAXY.yml`. A `download`, a Git source or a local file gives you the command without that record.
- **Hashes.** Microsoft says SHA256 is [usually blank](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) in `DeviceFileEvents`. The names do most of the work in finding 1.
- **Finding 2 knows one trick.** It looks for `core.sshCommand`, the one in the public write-ups. Red Hat also mentions Git's `ext::` transport.
- **pip installs of Ansible.** On Linux, the software inventory [only lists packages from the system package manager](https://learn.microsoft.com/en-us/defender-vulnerability-management/tvm-software-inventory), so finding 6 misses them.
- **Sentinel.** To run it there, replace every `Timestamp` with `TimeGenerated`. Finding 6 comes back empty, because the TVM tables [aren't ingested into Sentinel](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwareinventory-table).

## How this was checked

Testing. It hasn't run in a tenant yet.

- **Syntax.** The query parses under the KQL parser [Microsoft publishes](https://github.com/microsoft/Kusto-Query-Language/tree/master/grammar). The same parser rejected 12 copies that were broken on purpose.
- **Columns.** Every column was checked against Microsoft Learn's schema pages for the 4 tables.
- **Matching.** A script ran the text of the `.kql` file against sample events. 54 checks pass. 27 bugs planted in copies of the query were all caught.
- **Hashes.** The 14 hashes match StepSecurity's table character for character.
- **File names.** [`GALAXY.yml`](https://github.com/ansible/ansible/blob/89219f0982e82dfcdc2b47c58cd5d3f49ac37c44/lib/ansible/galaxy/dependency_resolution/dataclasses.py#L537) and [`.galaxy_install_info`](https://github.com/ansible/ansible/blob/89219f0982e82dfcdc2b47c58cd5d3f49ac37c44/lib/ansible/galaxy/role.py#L52) come from Ansible's source.

The script stands in for Defender. It can't show how Defender records any of this on a real Linux box. What's still open is how often the `GALAXY.yml` write gets recorded.

If it errors or floods in your tenant, please open an issue.

## Credit

| Who | What was used | Link |
|---|---|---|
| Lava | They found the breach. Their write-up has the collection names and the timeline. | [Ansible Registry Breach: Full Technical Details](https://lava.security/blog/ansible-galaxy-zero-day-breach) |
| StepSecurity | The 14 hashes, the payload file name, the download host and the idea of reading `GALAXY.yml`. | [Ansible Galaxy Compromise](https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure) |
| Stéphane Robert | The tip to check the `server` line in `GALAXY.yml`. | [Ansible Galaxy breach](https://www.stephane-robert.info/en/post/ansible-galaxy-compromised/) |
| Microsoft | The KQL parser the query was checked with. | [Kusto-Query-Language](https://github.com/microsoft/Kusto-Query-Language) |

## Sources

- [Ansible forum, Galaxy.ansible.com is in limited functionality mode](https://forum.ansible.com/t/galaxy-ansible-com-is-in-limited-functionality-mode/47041) (what's back, the tampering check, cancelled tokens)
- [Red Hat, CVE-2026-16493](https://access.redhat.com/security/cve/CVE-2026-16493) (the Git command injection and its mitigations)
- [Red Hat, Network ports and protocols](https://docs.redhat.com/en/documentation/red_hat_ansible_automation_platform/2.5/html/planning_your_installation/ref-network-ports-protocols_planning) (the S3 download host)
- [Ansible, Galaxy User Guide](https://docs.ansible.com/ansible-core/devel/galaxy/user_guide.html) (the default role folders)
- [Microsoft Learn, Data ingestion, retention, and billing for ISOC](https://learn.microsoft.com/en-us/defender-xdr/integrated-security-operations-data-billing-retention) (30 and 90 days, and the tables it covers)
- [Microsoft Learn, Learn the advanced hunting query language](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language#work-with-multiple-queries-in-the-editor) (a blank line ends a query in the editor)
- [MITRE ATT&CK, T1195.001](https://attack.mitre.org/techniques/T1195/001/) (Compromise Software Dependencies and Development Tools)
