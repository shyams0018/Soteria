# app.py
"""
Soteria - lightweight local Flask app to help users perform basic, safe penetration checks
against their home LAN. Uses Nmap installed on the host. Parses XML output to present
results in user-friendly terms and provide remediation suggestions.

Run (in VS Code terminal with your venv active):
    python app.py
Open http://127.0.0.1:5000

Legal: Only scan networks/devices you own or have explicit permission to test.
"""

from flask import Flask, render_template, request, redirect, url_for, flash
import subprocess
import xml.etree.ElementTree as ET
import datetime
import shlex
import os

app = Flask(__name__)
app.secret_key = os.urandom(24)

# ---- Basic vulnerability knowledge base (simple mapping) ----
VULN_DB = {
    "21": {
        "service": "FTP (unencrypted)",
        "risk": "FTP transmits credentials and data unencrypted.",
        "fix": "Disable FTP or use SFTP/FTPS. If you must run FTP, ensure it's behind a secure firewall and uses strong credentials."
    },
    "23": {
        "service": "Telnet",
        "risk": "Telnet sends everything in plaintext (including passwords).",
        "fix": "Replace Telnet with SSH (port 22) and use key-based authentication."
    },
    "22": {
        "service": "SSH",
        "risk": "SSH is secure if configured properly. Weak passwords or outdated ciphers are risky.",
        "fix": "Disable password authentication where possible, use key auth, update server, and limit allowed users/IPs."
    },
    "80": {
        "service": "HTTP (web server)",
        "risk": "HTTP is unencrypted; sensitive data or login forms can be exposed.",
        "fix": "Use HTTPS (TLS). Obtain a certificate and enable HTTP→HTTPS redirects."
    },
    "443": {
        "service": "HTTPS",
        "risk": "HTTPS is good but can be misconfigured (expired certs, weak TLS).",
        "fix": "Ensure certificate is valid, TLS versions/ciphers are modern, and consider HSTS."
    },
    "445": {
        "service": "SMB (Windows file sharing)",
        "risk": "Exposed SMB can enable lateral movement or ransomware.",
        "fix": "Disable SMBv1, restrict access to LAN only, and require strong authentication."
    },
    "3389": {
        "service": "RDP (Windows Remote Desktop)",
        "risk": "Exposed RDP can be brute-forced or exploited.",
        "fix": "Use VPN for remote RDP, enable NLA, and use strong passwords/MFA."
    }
}

# ---- Nmap helpers (Windows + VS Code friendly) ----
# Hardcode your known Nmap location so PATH is not required.
# If you later install 64-bit Nmap, change this to:
#   r"C:\Program Files\Nmap\nmap.exe"
NMAP_PATH = r"C:\Program Files (x86)\Nmap\nmap.exe"

def check_nmap_available():
    return os.path.exists(NMAP_PATH)

def run_nmap_scan(target: str, options: str):
    """
    Run Nmap with given options against target and return XML output.
    Returns: (success: bool, xml_or_error: str)
    """
    if not check_nmap_available():
        return False, f"nmap not found at {NMAP_PATH}. Verify the path."

    # Build an arg list (safer on Windows than shell strings)
    # Example: [nmap.exe, -oX, -, -sT, -Pn, 192.168.1.5]
    args = [NMAP_PATH, "-oX", "-"] + options.split() + [target]

    try:
        completed = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    except subprocess.TimeoutExpired:
        return False, "nmap timed out. Try scanning a smaller range or fewer options."

    if completed.returncode != 0 and not completed.stdout:
        return False, completed.stderr.decode(errors="ignore")

    xml_out = completed.stdout.decode(errors="ignore")
    return True, xml_out

def parse_nmap_xml(xml_string: str):
    """
    Parse Nmap XML and extract hosts -> open ports with service details.
    Returns a list of host dicts:
    [
      { "ip": "...", "hostname": "...", "ports": [ { "port": "80", "service": "http", ... } ], "os": "..." },
      ...
    ]
    """
    results = []
    try:
        root = ET.fromstring(xml_string)
    except ET.ParseError:
        return results

    for host in root.findall("host"):
        addr = host.find("address")
        ip = addr.get("addr") if addr is not None else "unknown"

        hn = None
        hostnames = host.find("hostnames")
        if hostnames is not None:
            hn_elem = hostnames.find("hostname")
            if hn_elem is not None:
                hn = hn_elem.get("name")

        ports_list = []
        ports = host.find("ports")
        if ports is not None:
            for p in ports.findall("port"):
                portid = p.get("portid")
                state = p.find("state").get("state") if p.find("state") is not None else "unknown"
                service_elem = p.find("service")
                service_name = service_elem.get("name") if service_elem is not None and "name" in service_elem.attrib else ""
                product = service_elem.get("product") if service_elem is not None and "product" in service_elem.attrib else ""
                version = service_elem.get("version") if service_elem is not None and "version" in service_elem.attrib else ""
                ports_list.append({
                    "port": portid,
                    "state": state,
                    "service": service_name,
                    "product": product,
                    "version": version
                })

        osname = None
        os_elem = host.find("os")
        if os_elem is not None:
            osmatch = os_elem.find("osmatch")
            if osmatch is not None:
                osname = osmatch.get("name")

        results.append({
            "ip": ip,
            "hostname": hn,
            "ports": ports_list,
            "os": osname
        })
    return results

def annotate_vulnerabilities(parsed_hosts):
    """
    Add human-friendly risk explanation and fixes based on VULN_DB.
    """
    for h in parsed_hosts:
        for p in h.get("ports", []):
            port = p["port"]
            if port in VULN_DB:
                entry = VULN_DB[port]
                p["explanation"] = entry["risk"]
                p["remediation"] = entry["fix"]
            else:
                p["explanation"] = f"Service '{p.get('service') or 'unknown'}' on port {port} could be misconfigured or outdated."
                p["remediation"] = "Check service configuration, ensure patched/up-to-date, and restrict access via firewall."
    return parsed_hosts

# ---- Flask routes ----

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        target = request.form.get("target", "").strip()
        scan_type = request.form.get("scan_type", "quick")

        if not target:
            flash("Please supply a target (IP or CIDR or hostname). Example: 192.168.1.0/24 or 192.168.1.5", "warning")
            return redirect(url_for("index"))

        # Choose Nmap options
        if scan_type == "quick":
            options = "-sS -F"          # Fast SYN scan (on Windows may require Administrator)
        elif scan_type == "intense":
            options = "-A -T4"          # Aggressive: OS/service/version
        elif scan_type == "top-ports":
            options = "--top-ports 100 -sV"
        elif scan_type == "tcp-connect":
            options = "-sT -Pn"         # Works without admin
        else:
            options = "-sS -F"

        # Friendly note for Windows users about SYN scans
        if "-sS" in options:
            if os.name == "nt":
                flash("Note: SYN scan (-sS) may require running PowerShell/VS Code as Administrator on Windows; otherwise results may be limited. Use 'TCP Connect' scan if not running elevated.", "info")
            else:
                # On Unix, warn when not root (guard getattr for compatibility)
                if getattr(os, "geteuid", lambda: 0)() != 0:
                    flash("Note: SYN scan (-sS) typically requires root privileges on Unix-like systems.", "info")

        success, xml_or_err = run_nmap_scan(target, options)
        timestamp = datetime.datetime.now().isoformat(timespec="seconds")

        if not success:
            flash(f"Scan failed: {xml_or_err}", "danger")
            return redirect(url_for("index"))

        parsed = parse_nmap_xml(xml_or_err)
        annotated = annotate_vulnerabilities(parsed)
        return render_template("results.html", hosts=annotated, target=target, scan_type=scan_type, timestamp=timestamp)

    return render_template("index.html")

@app.route("/about")
def about():
    return render_template("about.html")

@app.route("/health")
def health():
    return {"status": "ok", "nmap_path": NMAP_PATH, "nmap_installed": check_nmap_available()}

if __name__ == "__main__":
    # Dev server only; don't expose publicly.
    app.run(host="127.0.0.1", port=5000, debug=True)
