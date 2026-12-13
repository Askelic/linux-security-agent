# Linux Security Auditor AI Agent

An interactive, CLI-based **AI Security Operations & Workstation Hardening Agent** built with Python and the Google GenAI SDK (`google-genai`). Designed for Linux administrators and security analysts, it combines local read-only system diagnostics, live NIST NVD CVE threat intelligence, baseline report diffing, and policy-controlled remediation with mandatory **Human-in-the-Loop** approval.

---

## Key Capabilities

### 1. Diagnostic & Threat Intelligence Tools (Read-Only)
The agent selectively invokes targeted tools based on user prompts or executes a comprehensive workstation audit on demand:
* **Network Exposure (`check_open_ports`):** Inspects listening TCP/UDP sockets and owning processes (`ss -tulnp`).
* **Active Connections (`check_active_connections`):** Monitors established inbound/outbound network sessions (`ss -tupn state established`).
* **Process & Resource Triage (`check_processes`):** Identifies top CPU/RAM-consuming processes and system uptime.
* **Patch Management (`check_updates`):** Lists pending OS and security package upgrades (`apt list --upgradable`).
* **Hardening & Access Config (`check_security_config`):** Audits UFW firewall status, Fail2ban service state, active `sshd_config` directives, and recent login sessions (`last`).
* **Log Analysis (`check_security_logs`):** Queries `journalctl` for high-priority system errors, `sudo` invocations, and SSH authentication events.
* **Filesystem & Sensitive Permissions (`check_disk_and_perms`):** Checks disk utilization (`df -h`) and permission integrity on `/etc/shadow` and `/etc/passwd`.
* **Persistence Detection (`check_cron_and_timers`):** Audits user crontabs, `/etc/cron.d`, `/etc/cron.daily`, and active `systemd` timers.
* **Privilege Escalation Audit (`check_users_and_privileges`):** Detects UID `0` accounts, `sudo` group members, and SUID binaries under `/usr/bin` and `/usr/local/bin`.
* **Hardware & File Integrity (`check_hardware_and_integrity`):** Enumerates connected USB devices (`lsusb`) and computes SHA-256 hashes for critical system files (`/etc/passwd`, `/etc/group`, `/etc/hosts`, `/etc/ssh/sshd_config`).
* **Live CVE Threat Intelligence (`check_linux_cves`):** Queries the official **NIST NVD API v2.0** for recent CVEs matching the local kernel or specified packages, displaying publication dates and CVSS severity scores.

### 2. Baseline Comparison & Reporting
* **Report Diffing (`get_latest_report`):** Loads the most recent audit report from `reports/` to highlight configuration drift, newly opened ports, or newly pending updates.
* **Safe Markdown Export (`save_audit_report`):** Saves structured security assessments with severity ratings (1–10) and remediation steps into `reports/`.

### 3. Security Architecture (Defense-in-Depth)
Because connecting an LLM to local system tools introduces automation and prompt-injection risks, the agent enforces strict guardrails:
* **No Arbitrary Shell Execution:** The agent has no generic `run_shell` tool. All subprocess calls use argument lists (`shell=False`) to eliminate command chaining (`;`, `&&`, `|`).
* **Human-in-the-Loop Remediation:** Any state-changing action (enabling UFW, updating packages, disabling unused services) is restricted to an explicit allowlist and requires manual `YES` confirmation in the terminal before execution.
* **Least Privilege:** Diagnostic sensors run strictly as a standard unprivileged user; `sudo` is invoked only inside validated remediation actions and still requires OS-level password authentication.
* **Path Traversal & Overwrite Protection:** Report filenames are sanitized with `os.path.basename()` and timestamped if a collision occurs.
* **Hardcoded Integrity Targets:** File hashing uses a fixed list of system files, preventing arbitrary file reads (such as `.env` or SSH keys) via indirect prompt injection.

---

## Project Structure

```text
linux-security-agent/
├── agent.py            # Main AI agent, diagnostic tools, NVD CVE client, and remediation controls
├── requirements.txt    # Python dependencies
├── .env.example        # Environment variable template
├── .gitignore          # Excludes .env, venv/, reports/, and cache files
└── reports/            # Local directory for generated Markdown audit reports (git-ignored)
```

---

## Installation & Setup (Ubuntu / Debian)

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/](https://github.com/)<your-username>/linux-security-agent.git
   cd linux-security-agent
   ```

2. **Create and activate a Python virtual environment:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure your Gemini API key:**
   ```bash
   cp .env.example .env
   ```
   Open `.env` and replace the placeholder with your actual key from [Google AI Studio](https://aistudio.google.com/):
   ```text
   GEMINI_API_KEY="AIzaSy..."
   ```

5. **Run the agent (always as a standard user, never with `sudo`):**
   ```bash
   python3 agent.py
   ```

---

## Example Prompts

* **Targeted diagnostics:**
  * `Check open ports and tell me if anything unnecessary is exposed.`
  * `Check recent CVEs for openssh and sudo.`
  * `Inspect scheduled cron jobs and SUID binaries for persistence risks.`
* **Full workstation audit:**
  * `Run a full security audit of my system and rate it from 1 to 10.`
* **Reporting & baseline comparison:**
  * `Save this audit report as audit_2026_12_13.md.`
  * `Compare the current system state with my latest saved report.`
* **Controlled remediation:**
  * `Enable the UFW firewall.` *(Triggers terminal approval prompt)*

---

## Disclaimer

This tool is intended for defensive system administration, workstation hardening, and educational security auditing on systems you own or have explicit authorization to test.
