# Ansible Galaxy Use Since the December 2026 Breach

Two read-only hunts for Defender. The first lists every device that used Ansible Galaxy since December 7, 2026. That's the day an attacker ran code on Galaxy's own servers. It also flags the attacker's uploads if one ever landed on a device. The second tells you if a pulled VMware collection is the real one.

Facts in this README were checked on December 31, 2026 and January 1, 2027.

## Why this matters

- On December 7, an attacker uploaded 14 collection versions that ran code on Galaxy's production servers. The import logs exposed an AWS key pair, the production database password and API tokens for 12 Galaxy admins. One working admin token was enough to push a malicious update to any collection. ([Lava](https://lava.security/blog/ansible-galaxy-zero-day-breach))
- Lava found it on December 26 and Galaxy went offline that day. Downloads came back on December 30. Uploads are still off. ([Ansible forum](https://forum.ansible.com/t/galaxy-ansible-com-is-in-limited-functionality-mode/47041))
- No tampered collection has turned up so far. The Ansible team checked every stored collection and role. StepSecurity [reviewed 1,026 versions](https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure) published in the window, and says that still isn't an all-clear.

Treat a hit as something to verify.

## The queries

| File | Run it in | What it tells you |
|---|---|---|
| `Ansible Galaxy use since the breach (hunt).kql` | Defender portal, Advanced hunting | Which devices used Galaxy, what they pulled, and if one of the attacker's uploads is on them |
| `Check pulled VMware collections against known-good copies (hunt).kql` | Defender portal, Advanced hunting | If the `community.vmware` or `vmware.vmware` copy on a device is the real one |

Start with the first one. Run the second if either VMware collection shows up.

Status: Testing. Both were checked offline. [How this was checked](#how-this-was-checked) has the details.

Run them soon. Advanced hunting goes back 30 days by default, so December 7 drops out on January 6, 2027. Since November 15, 2026, Microsoft 365 E5 tenants [get up to 90 days](https://learn.microsoft.com/en-us/defender-xdr/integrated-security-operations-data-billing-retention) for these tables. That moves it to March 7, 2027.

## Reading the result

The first hunt gives you one row per finding and device. `Evidence` holds the commands, file paths or connections behind it.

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

## Checking the VMware collections

`community.vmware` and the `vmware.vmware` collection it needs log in to vCenter and ESXi. A bad copy would run with those credentials. The second hunt tells you if the copies on your devices are the real ones.

It works off one file. `FILES.json` lists the checksum of every file in a collection. `ansible-galaxy` [won't install a file that doesn't match it](https://github.com/ansible/ansible/blob/89219f0982e82dfcdc2b47c58cd5d3f49ac37c44/lib/ansible/galaxy/collection/__init__.py#L1612-L1625). So one good checksum on `FILES.json` clears everything that was installed.

| Result | What it means | What to do |
|---|---|---|
| OK, matches ... | That copy is the real one. | Nothing. |
| Version pulled, see FolderPath | It's the install record. The folder name has the version. | Check which `vmware.vmware` came along. A fresh install of `community.vmware` brings the newest one. |
| No hash recorded, check on the device | Defender saw the file but has no checksum for it. | Run the command below on the device. |
| DOES NOT MATCH, escalate | The checksum isn't in the list. | Make sure the version is in the list first. If it is, escalate. Keep the files and rotate the vCenter and ESXi credentials that account uses. |

No `FILES.json` row for a device means the same as no hash.

```
sudo find / -path '*/ansible_collections/*/vmware/FILES.json' -exec sha256sum {} + 2>/dev/null
```

Compare what it prints with `KnownGood` at the top of the query.

`KnownGood` has 7 versions. For `community.vmware` it's the newest release of each maintained line, 6.5.0 and 7.0.0. For `vmware.vmware` it's every version those two accept, 2.10.0 to 2.14.0. Version 2.14.0 came out on December 14, inside the breach window. Galaxy's checksum for it matches the copy the [alai mirror](https://alai.sh/alai-index/) took within 13 minutes, and the plugin code that changed in it matches GitHub.

To check another collection:

1. Open [this Galaxy API page](https://galaxy.ansible.com/api/pulp/api/v3/content/ansible/collection_versions/?namespace=community&name=vmware&version=7.0.0&fields=version,sha256,manifest) with your own namespace, name and version. `chksum_sha256` is the checksum of `FILES.json`. That's the one `KnownGood` needs.
2. Don't take Galaxy's word for it. `sha256` on that page is the checksum of the whole archive. Find your collection in alai's [collections.json](https://index.alai.sh/collections.json). The `sha256` there is the name of its index file, at `https://index.alai.sh/index/<first 2 characters>/<sha256>.jsonl`. The line for your version should show the same archive checksum.
3. Add the row to `KnownGood`, and add the collection's folders to the two `FolderPath` lines.

## Known blind spots

- **Devices without Defender.** Ansible runs on Linux, macOS or WSL. A server that isn't onboarded never shows up here. Search your proxy or firewall logs for `galaxy.ansible.com` and `ansible-galaxy-ng.s3.dualstack.us-east-1.amazonaws.com`.
- **WSL.** It only shows up if the [Defender plug-in for WSL](https://learn.microsoft.com/en-us/defender-endpoint/mde-plugin-wsl) is installed.
- **Hosted CI runners.** They aren't onboarded to your Defender. Search their job logs for `ansible-galaxy`.
- **Names of what was pulled.** Only an install from a Galaxy server writes `GALAXY.yml`. A `download`, a Git source or a local file gives you the command without that record.
- **Hashes.** Microsoft says SHA256 is [usually blank](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) in `DeviceFileEvents`. The names do most of the work in finding 1. The VMware check needs that column, so expect some `No hash recorded` rows.
- **Finding 2 knows one trick.** It looks for `core.sshCommand`, the one in the public write-ups. Red Hat also mentions Git's `ext::` transport.
- **pip installs of Ansible.** On Linux, the software inventory [only lists packages from the system package manager](https://learn.microsoft.com/en-us/defender-vulnerability-management/tvm-software-inventory), so finding 6 misses them.
- **Sentinel.** To run it there, replace every `Timestamp` with `TimeGenerated`. Finding 6 comes back empty, because the TVM tables [aren't ingested into Sentinel](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwareinventory-table).

## How this was checked

Testing. Both were checked offline.

- **Syntax.** Both parse under the KQL parser [Microsoft publishes](https://github.com/microsoft/Kusto-Query-Language/tree/master/grammar). For the first one, the same parser rejected 12 copies that were broken on purpose.
- **Columns.** Every column was checked against Microsoft Learn's schema pages.
- **Matching.** A script ran the text of each `.kql` file against sample events. The first passes 54 checks and the second passes 20. 40 bugs planted in copies of the two were all caught.
- **Attacker hashes.** The 14 hashes match StepSecurity's table character for character.
- **Known-good checksums.** For all 7 versions, Galaxy's archive checksum matches the alai mirror's. The mirror's record for `community.vmware` was last changed on October 27, 2026, before the breach.
- **File names.** [`GALAXY.yml`](https://github.com/ansible/ansible/blob/89219f0982e82dfcdc2b47c58cd5d3f49ac37c44/lib/ansible/galaxy/dependency_resolution/dataclasses.py#L537) and [`.galaxy_install_info`](https://github.com/ansible/ansible/blob/89219f0982e82dfcdc2b47c58cd5d3f49ac37c44/lib/ansible/galaxy/role.py#L52) come from Ansible's source.

The script stands in for Defender. It can't show how Defender records any of this on a real Linux box. What's still open is how often the `GALAXY.yml` write and the `FILES.json` checksum get recorded.

If it errors or floods in your tenant, please open an issue.

## Credit

| Who | What was used | Link |
|---|---|---|
| Lava | They found the breach. Their write-up has the collection names and the timeline. | [Ansible Registry Breach: Full Technical Details](https://lava.security/blog/ansible-galaxy-zero-day-breach) |
| StepSecurity | The 14 hashes, the payload file name, the download host and the idea of reading `GALAXY.yml`. | [Ansible Galaxy Compromise](https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure) |
| Stéphane Robert | The tip to check the `server` line in `GALAXY.yml`. | [Ansible Galaxy breach](https://www.stephane-robert.info/en/post/ansible-galaxy-compromised/) |
| alai | The mirror that confirms the known-good checksums. It keeps its own copy of every version. | [alai-index](https://alai.sh/alai-index/) |
| Microsoft | The KQL parser the queries were checked with. | [Kusto-Query-Language](https://github.com/microsoft/Kusto-Query-Language) |

## Sources

- [Ansible forum, Galaxy.ansible.com is in limited functionality mode](https://forum.ansible.com/t/galaxy-ansible-com-is-in-limited-functionality-mode/47041) (what's back, the tampering check, cancelled tokens)
- [Galaxy, community.vmware versions](https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/community/vmware/versions/?limit=12) and [vmware.vmware versions](https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/vmware/vmware/versions/?limit=5) (release dates)
- [community.vmware README](https://github.com/ansible-collections/community.vmware#releases-and-maintenance) (which releases are maintained)
- [alai, Index format](https://alai.sh/alai-index/index-format/) (the fields in an index file)
- [Red Hat, CVE-2026-16493](https://access.redhat.com/security/cve/CVE-2026-16493) (the Git command injection and its mitigations)
- [Red Hat, Network ports and protocols](https://docs.redhat.com/en/documentation/red_hat_ansible_automation_platform/2.5/html/planning_your_installation/ref-network-ports-protocols_planning) (the S3 download host)
- [Ansible, Galaxy User Guide](https://docs.ansible.com/ansible-core/devel/galaxy/user_guide.html) (the default role folders)
- [Microsoft Learn, Data ingestion, retention, and billing for ISOC](https://learn.microsoft.com/en-us/defender-xdr/integrated-security-operations-data-billing-retention) (30 and 90 days, and the tables it covers)
- [Microsoft Learn, Learn the advanced hunting query language](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language#work-with-multiple-queries-in-the-editor) (a blank line ends a query in the editor)
- [MITRE ATT&CK, T1195.001](https://attack.mitre.org/techniques/T1195/001/) (Compromise Software Dependencies and Development Tools)
