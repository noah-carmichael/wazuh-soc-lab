# Wazuh Home SOC Lab

A small, self-hosted security monitoring lab built on Wazuh 4.14.11. Two endpoints (a Windows 10 laptop and an Ubuntu Server VM) report to a single Wazuh server running in Docker. I used it to see the defensive side of machines I already use: what gets logged, what a scanner can and can't tell you, and what a fix actually changes.

## Overview and results

| Area | What I did | Measured result |
|---|---|---|
| File integrity monitoring | Watched a test folder on each endpoint (`C:\LabTest` on Windows, `~/labtest` on Ubuntu) | Create, modify and delete events appeared in the dashboard on both |
| Windows failed-logon detection | 10 failed `runas` logons against a throwaway account | Wazuh raised rule 60122 (single failure) and rule 60204 (multiple failures) |
| Windows hardening | Set a lockout policy and password rules from failed checks | 6 checks went from Failed to Passed; SCA score 27% to 29%; repeat test locked the account and Wazuh alerted |
| Windows vulnerabilities | Updated .NET 8, VS Code and Pillow | Findings 3,488 to 3,312 (Critical 105 to 99, High 2,464 to 2,323) |
| Ubuntu vulnerabilities | Updated the kernel and removed old kernels | Total unchanged at 630; triage notes below |
| SSH brute force | 10 failed logins from the host to the VM, with a packet capture | Rules 5710 and 5712 fired (MITRE T1110, Credential Access / Brute Force); each attempt matched across capture, `auth.log` and alert |

## Lab Architecture

| Host | Role | Network | Address |
|---|---|---|---|
| StarPad (my Arch Linux laptop) | Wazuh server (Docker, single node) | `WazuhLab` hotspot and VirtualBox `vboxnet0` | 10.42.0.1 and 192.168.56.1 |
| win10-laptop | Windows 10 Home endpoint (agent 001) | `WazuhLab` hotspot | 10.42.0.x (DHCP) |
| ubuntu-lab | Ubuntu Server 26.04.1 LTS VM (agent 002) | VirtualBox host-only, plus a NAT adapter for internet | 192.168.56.10 (static, netplan) |


| Port | Used for |
|---|---|
| 1514/tcp | Agent events |
| 1515/tcp | Agent enrollment |
| 55000/tcp | Wazuh API |
| 9200/tcp | Indexer |
| 443/tcp | Dashboard |

## Tests, simulations, and modifications

### 1. File integrity monitoring (both endpoints)
Added a watched directory to each agent's `ossec.conf` (`<directories realtime="yes" check_all="yes">`), then created, edited and deleted files in it. The events showed up in the dashboard's FIM view.

### 2. Windows failed-logon detection
Created a throwaway local account, then ran `runas /user:labtest cmd` with a wrong password 10 times. Wazuh alerted on each failure (rule 60122) and raised the multiple-failure alert (rule 60204) once the count crossed its threshold. Windows Lockout threshold was "Never", so the guesses were unlimited.

### 3. Windows hardening from a baseline
Baseline SCA scan: CIS Microsoft Windows 10 Enterprise Benchmark v4.0.0, 117 passed, 302 failed, 5 not applicable, score 27%.

Fixed one related group of failed checks (local account and password policy) with `net accounts`: password history 24, minimum age 1 day, minimum length 14, lockout threshold 5, lockout duration 15 minutes, reset counter 15 minutes. After a rescan, those six checks (15500, 15502, 15503, 15506, 15507, 15508) passed and the score read 29%. I then repeated the failed-logon test: the account locked out and Wazuh raised a lockout alert, ID: 60115.

Before changing anything I made sure a Windows restore point existed.

### 4. Vulnerability detection and remediation

Windows (win10-laptop). Baseline: 105 Critical, 2,464 High, 884 Medium, 33 Low (3,488 total). Updated .NET 8 (8.0.22 to 8.0.34), Visual Studio Code, and Pillow (to 13.0.0). After the rescan: 99 Critical, 2,323 High, 855 Medium, 33 Low (3,312 total). VS Code and .NET Host dropped out of the top five packages.

Note: 2,871 of the findings belong to the Windows 10 build itself. Windows 10 is out of support, the proper fix is migration to Windows 11 (which I did not do)

Ubuntu (ubuntu-lab). All 630 findings sat on the kernel package. I upgraded the kernel (7.0.0-44 to 7.0.0-48), rebooted, and purged the old kernel packages. The total stayed at 630, but the types shifted slightly (Critical 10 to 21, High 170 to 164, Medium 238 to 233, Low 32, 180 pending evaluation). So the update did not reduce the count, I am unsure why.

(Ubuntu SCA didn't run: the agent only ships a CIS policy for 22.04 and the VM runs 26.04)

### 5. SSH brute force with a packet capture
From the host, I ran 10 failed SSH logins against the VM while capturing on `vboxnet0`:

```
sudo tcpdump -i vboxnet0 -nn -w ssh-test.pcap port 22
```

- Wazuh raised rule 5710 (non-existent user) for each attempt and rule 5712 (level 10, `rule.frequency` 8) once eight failures occurred within its window, tagged Brute Force.
- The capture held 416 packets across about 11 connections: every attempt is a new TCP connection (SYN, SYN-ACK, then the SSH key exchange and authentication) from a different source port.
- The same attempt can be followed through three sources by its source port. Port 46210 appears in the alert's `full_log`, in the capture's SYN, and in `auth.log` (`Invalid user fakeuser from 192.168.56.1 port 46210`). Port 49688 shows the same in `auth.log` and the capture. The successful login (port 54482) shows as `Accepted password for noah` in `auth.log` and a matching SYN.

Detection only, no blocking.

## Issues and Solutions!
- Wi-Fi client isolation: Neither my apartment Wi-Fi nor my phone's hotspot allowed laptop-to-laptop traffic (well, my phone did the first time, but I was unable to diagnose why I was unable to reproduce that success). `ip neigh` showed `FAILED`, and `tcpdump` on the server saw only ARP and SSDP. Fix: host my own access point on the server with `nmcli device wifi hotspot`, so the laptop and server are on a network I control.
- Changing addresses: DHCP leases changed between sessions, which is why I enrolled the Windows agent by hostname.
- Docker error after a kernel update: `veth: operation not supported` came from running a kernel whose modules had been replaced; a reboot fixed it.
- VM networking: The VM has two adapters: NAT for internet, host-only (static address) for talking to the server.

## Limitations
- Only two endpoints
- The Windows score is limited by edition (Home versus Enterprise)
- The Ubuntu kernel findings
- Detection only on SSH (no blocking yet)

## Safety and secrets
- Attacks were simulated only against my own machines, by specific address.
- A restore point existed before any Windows hardening. A throwaway account was used for the lockout test so my real account wasn't at risk.
- Default indexer passwords were changed. Credentials, certificates, API keys and `.env` files are excluded from this repo (see `.gitignore`).
- Addresses in this document are private lab addresses (RFC 1918).

## Evidence in this repo
`docs/` holds the screenshots and excerpts referenced above: baseline and post-fix SCA, vulnerability dashboards before and after, the failed-logon and lockout alerts, the rule 5712 detail, and the SSH capture excerpt with the matching `auth.log` lines. Full packet captures aren't committed.


Capture timestamps are local time and auth.log is UTC (5 hours ahead)



# wazuh-report
 
A Python tool that turns Wazuh data into prioritized engineering tickets and a slide deck using AI, then checks on the next scan whether each fix moved its number.
 
**How it works**
- `collect` pulls findings, failed configuration checks and alerts from the Wazuh API and indexer into SQLite (one stored run per scan).
- Rule-based detectors compute the candidates for five topics: patching, configuration, detection, OS lifecycle and data quality. Every figure comes from the data.
- A local model (Ollama) picks one candidate per topic from the ranked shortlist and writes a short rationale. If it is unavailable or answers badly, the rule-based pick is used.
- `report` writes markdown tickets (each with a baseline number) and a PowerPoint deck. `verify` re-measures old tickets against the newest scan.
 
**Run it**
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m wazuh_report demo                       # sample data, no Wazuh needed
 
cp .env.example .env                              # add your Wazuh passwords (git-ignored)
python -m wazuh_report collect
python -m wazuh_report report --narrator ollama --model <model>   # drop the flags for no AI
python -m wazuh_report verify
```
