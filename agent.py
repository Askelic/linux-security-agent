import os
import re
import json
import hashlib
import subprocess
import urllib.request
import urllib.parse
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
from google import genai
from google.genai import types

load_dotenv()

# --- HELPER FUNCTION FOR SAFE COMMAND EXECUTION ---
def run_cmd(cmd: list[str]) -> str:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        output = result.stdout.strip()
        err = result.stderr.strip()
        return output if output else (err if err else "No output.")
    except FileNotFoundError:
        return f"Tool '{cmd[0]}' is not installed on this system."
    except Exception as e:
        return f"Error: {str(e)}"

# --- 1. READ-ONLY DIAGNOSTIC & THREAT INTELLIGENCE TOOLS ---

def check_open_ports() -> str:
    """Checks open TCP/UDP listening network ports and associated processes."""
    print("[TOOL] Checking open network ports (ss -tulnp)...")
    return run_cmd(["ss", "-tulnp"])

def check_active_connections() -> str:
    """Checks currently active (ESTABLISHED) outbound/inbound network connections."""
    print("[TOOL] Checking active network connections (ss -tupn)...")
    return run_cmd(["ss", "-tupn", "state", "established"])

def check_processes() -> str:
    """Checks top processes by CPU and RAM usage along with system load uptime."""
    print("[TOOL] Checking running processes and resource usage (ps / uptime)...")
    uptime = run_cmd(["uptime"])
    cpu_top = "\n".join(run_cmd(["ps", "aux", "--sort=-%cpu"]).splitlines()[:12])
    ram_top = "\n".join(run_cmd(["ps", "aux", "--sort=-%mem"]).splitlines()[:12])
    return f"UPTIME:\n{uptime}\n\nTOP CPU PROCESSES:\n{cpu_top}\n\nTOP RAM PROCESSES:\n{ram_top}"

def check_updates() -> str:
    """Checks available system and security package updates (apt list --upgradable)."""
    print("[TOOL] Checking available package updates (apt)...")
    return run_cmd(["apt", "list", "--upgradable"])

def check_security_config() -> str:
    """Checks UFW firewall status, Fail2ban service status, SSH configuration, and recent logins."""
    print("[TOOL] Checking firewall, SSH configuration, and recent logins...")
    ufw_status = run_cmd(["systemctl", "is-active", "ufw"])
    fail2ban_status = run_cmd(["systemctl", "is-active", "fail2ban"])
    recent_logins = run_cmd(["last", "-n", "8"])

    ssh_config = "SSH server is not installed."
    if os.path.exists("/etc/ssh/sshd_config"):
        try:
            with open("/etc/ssh/sshd_config", "r") as f:
                active_lines = [
                    line.strip() for line in f
                    if line.strip() and not line.strip().startswith("#")
                ]
            ssh_config = "\n".join(active_lines) if active_lines else "All settings are default."
        except PermissionError:
            ssh_config = "Permission denied reading /etc/ssh/sshd_config."

    return (
        f"UFW Firewall: {ufw_status}\n"
        f"Fail2ban: {fail2ban_status}\n\n"
        f"ACTIVE SSH SETTINGS:\n{ssh_config}\n\n"
        f"RECENT LOGINS:\n{recent_logins}"
    )

def check_security_logs() -> str:
    """Reads recent system errors and authentication/sudo logs from journalctl."""
    print("[TOOL] Reading system errors and security logs (journalctl)...")
    sys_errors = run_cmd(["journalctl", "-p", "err", "-n", "25", "--no-pager"])
    sudo_logs = run_cmd(["journalctl", "_COMM=sudo", "-n", "15", "--no-pager"])
    ssh_logs = run_cmd(["journalctl", "_COMM=sshd", "-n", "15", "--no-pager"])
    return (
        f"RECENT SYSTEM ERRORS (priority err):\n{sys_errors}\n\n"
        f"RECENT SUDO ACTIVITY:\n{sudo_logs}\n\n"
        f"RECENT SSH LOGS:\n{ssh_logs}"
    )

def check_disk_and_perms() -> str:
    """Checks available disk space and file permissions on /etc/shadow and /etc/passwd."""
    print("[TOOL] Checking disk space and sensitive file permissions...")
    check_disk = run_cmd(["df", "-h"])
    check_perms_shadow = run_cmd(["ls", "-l", "/etc/shadow"])
    check_perms_passwd = run_cmd(["ls", "-l", "/etc/passwd"])
    return (
        f"DISK USAGE:\n{check_disk}\n\n"
        f"SHADOW FILE PERMISSIONS:\n{check_perms_shadow}\n\n"
        f"PASSWD FILE PERMISSIONS:\n{check_perms_passwd}"
    )

def check_cron_and_timers() -> str:
    """Checks user and system scheduled tasks (crontab, /etc/cron.*, and systemd timers) for persistence."""
    print("[TOOL] Checking scheduled cron jobs and systemd timers...")
    user_cron = run_cmd(["crontab", "-l"])
    sys_cron = run_cmd(["ls", "-la", "/etc/cron.d", "/etc/cron.daily"])
    check_timers = run_cmd(["systemctl", "list-timers", "--no-pager"])
    return (
        f"USER CRONTAB:\n{user_cron}\n\n"
        f"SYSTEM CRON DIRECTORIES:\n{sys_cron}\n\n"
        f"SCHEDULED SYSTEMD TIMERS:\n{check_timers}"
    )

def check_users_and_privileges() -> str:
    """Checks accounts with root (UID 0) privileges, sudo group members, and SUID binaries."""
    print("[TOOL] Checking user privileges, UID 0 accounts, and SUID binaries...")
    uid_zero = run_cmd(["awk", "-F:", "($3 == 0) {print $1}", "/etc/passwd"])
    sudo_group = run_cmd(["getent", "group", "sudo"])
    suid_files = run_cmd(["find", "/usr/bin", "/usr/local/bin", "-perm", "-4000", "-type", "f"])
    return (
        f"ACCOUNTS WITH UID 0 (ROOT):\n{uid_zero}\n\n"
        f"SUDO GROUP MEMBERS:\n{sudo_group}\n\n"
        f"SUID BINARIES (/usr/bin):\n{suid_files}"
    )

def check_hardware_and_integrity() -> str:
    """Checks connected USB devices (lsusb) and computes SHA-256 hashes of critical system files."""
    print("[TOOL] Checking connected USB devices and SHA-256 integrity of system files...")
    usb_devices = run_cmd(["lsusb"])

    # Hardcoded list prevents arbitrary file read via prompt injection
    protected_files = ["/etc/passwd", "/etc/group", "/etc/hosts", "/etc/ssh/sshd_config"]
    hashes = []
    for path in protected_files:
        if os.path.exists(path):
            try:
                with open(path, "rb") as f:
                    digest = hashlib.sha256(f.read()).hexdigest()
                hashes.append(f"{path}: {digest}")
            except PermissionError:
                hashes.append(f"{path}: Permission denied")
        else:
            hashes.append(f"{path}: File does not exist")

    return (
        f"CONNECTED USB DEVICES:\n{usb_devices}\n\n"
        f"SHA-256 SYSTEM FILE INTEGRITY:\n" + "\n".join(hashes)
    )

def check_linux_cves(keyword: str = "linux kernel") -> str:
    """Fetches local kernel/OS version and queries the NIST NVD API for recent CVE vulnerabilities (last 90 days).
    
    Args:
        keyword: Search term for the NVD database (e.g., 'linux kernel', 'openssh', 'sudo', 'polkit', 'ubuntu').
    """
    print(f"[TOOL] Checking kernel version and querying NIST NVD for recent CVEs matching: '{keyword}'...")
    kernel_ver = run_cmd(["uname", "-srmo"])
    os_info = run_cmd(["grep", "-E", "^(PRETTY
