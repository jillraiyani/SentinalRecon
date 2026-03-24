import subprocess
import argparse
import os
import re
import requests
from urllib.parse import urljoin, urlparse, parse_qs, urlencode
from bs4 import BeautifulSoup

# --- Configuration & External Tool Paths ---
SUBFINDER_PATH = 'subfinder'
HTTPX_PATH = 'httpx'
FFUF_PATH = 'ffuf'
# UPDATE THIS PATH to your actual wordlist location for directory brute-forcing
WORDLIST_PATH = '/usr/share/wordlists/dirb/common.txt'
API_TIMEOUT = 10  # Timeout for custom HTTP requests

# --- Payloads and Severity Mapping ---
# Severity mapping for simple, educational checks
VULN_SEVERITY = {
    'Possible XSS': 'High',
    'Possible SQLi': 'Critical',
    'Directory Discovery': 'Medium'  # For ffuf results, if we were parsing them
}

XSS_PAYLOADS = [
    "'';!--\"<XSS>=&{()}",  # Basic, non-executable test string
    "<script>alert('XSS-TEST')</script>"  # Executable example
]
SQLI_PAYLOADS = [
    "' OR 1=1 --",  # Common bypass
    "1 AND 1=1",
    "1' and 1=1 and '",
]

# --- Core Utility Functions ---


def run_external_command(command, output_path=None):
    """Executes a shell command for tools like subfinder, httpx, ffuf."""
    print(f"\n[+] Executing: {' '.join(command)}")
    try:
        # Use subprocess.run for simple execution and output capture
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=True
        )
        if output_path:
            with open(output_path, 'w') as f:
                f.write(result.stdout)
            print(f"[+] Output saved to {output_path}")
        return True, result.stdout
    except subprocess.CalledProcessError as e:
        print(
            f"[-] ERROR command failed (Code {e.returncode}). Stderr: {e.stderr.strip()}")
        return False, None
    except FileNotFoundError:
        tool_name = command[0]
        print(
            f"[-] ERROR: Required tool '{tool_name}' not found. Check if the tool is installed and in your PATH.")
        return False, None


def get_live_hosts_from_file(filepath):
    """Reads live hosts from the httpx output file."""
    if not os.path.exists(filepath):
        return []
    with open(filepath, 'r') as f:
        # httpx outputs URLs one per line by default for silent output
        return [line.strip() for line in f if line.strip()]

# --- Stage 1: Reconnaissance (Subdomains & Live Hosts) ---


def stage_recon(target, output_dir):
    """Performs subdomain enumeration and live host probing."""
    print("\n--- Stage 1: Reconnaissance (Subdomains & Live Hosts) ---")

    subdomains_path = os.path.join(output_dir, f"{target}_subdomains.txt")
    live_hosts_path = os.path.join(output_dir, f"{target}_live_hosts.txt")

    # 1. Subdomain Enumeration
    subfinder_command = [SUBFINDER_PATH, '-d', target, '-o', subdomains_path]
    success, _ = run_external_command(subfinder_command)

    if not success:
        return []

    # 2. Live Host Probing (Using a shell pipe for efficiency)
    shell_command = f"{SUBFINDER_PATH} -d {target} -silent | {HTTPX_PATH} -threads 50 -silent -o {live_hosts_path}"
    print(f"\n[+] Executing Piped Command: {shell_command}")

    try:
        # Running the piped command directly through the shell
        subprocess.run(shell_command, shell=True, check=True,
                       text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        print(
            f"[+] Live hosts probing finished. Output saved to {live_hosts_path}")
        return get_live_hosts_from_file(live_hosts_path)
    except subprocess.CalledProcessError as e:
        print(f"[-] ERROR in Piped Httpx command. Stderr: {e.stderr.strip()}")
        return []
    except FileNotFoundError:
        print(f"[-] ERROR: One of the piped tools (subfinder/httpx) not found in PATH.")
        return []

# --- Stage 2: Directory Brute-forcing and Parameter Discovery ---


def stage_bruteforce_and_params(live_hosts, target, output_dir):
    """Enumerates hidden directories and discovers URL parameters."""
    print("\n--- Stage 2: Directory Brute-forcing and Parameter Discovery ---")

    targets_with_params = []

    for host in live_hosts:
        hostname = urlparse(host).netloc
        ffuf_path = os.path.join(output_dir, f"{hostname}_ffuf_results.json")

        # 1. Directory Brute-forcing with ffuf
        if os.path.exists(WORDLIST_PATH):
            ffuf_command = [
                FFUF_PATH, '-w', WORDLIST_PATH, '-u', f'{host}FUZZ',
                '-mc', '200,301,302',  # Filter by interesting response codes
                '-ot', 'json', '-o', ffuf_path  # Output raw findings to a file
            ]
            # No need to check success, we just run it in the background
            run_external_command(ffuf_command)
        else:
            print(
                f"[-] Skipping FFUF for {host}. Wordlist not found at: {WORDLIST_PATH}")

        # 2. Parameter Discovery (Simple crawling)
        try:
            print(f"[+] Discovering parameters on {host}...")
            response = requests.get(host, timeout=API_TIMEOUT)
            soup = BeautifulSoup(response.text, 'html.parser')

            # Find links with query parameters and form inputs
            base_urls_and_params = set()

            # Links
            for a in soup.find_all('a', href=True):
                url = urljoin(host, a['href'])
                parsed_url = urlparse(url)
                query_params = parse_qs(parsed_url.query)
                if query_params:
                    # Store only the base URL and the parameter keys found
                    base_url = parsed_url._replace(query='').geturl()
                    param_keys = tuple(sorted(list(query_params.keys())))
                    base_urls_and_params.add((base_url, param_keys))

            # Form Inputs
            for form in soup.find_all('form'):
                form_params = []
                for input_field in form.find_all('input', {'name': True}):
                    form_params.append(input_field['name'])

                if form_params:
                    # Use the form action URL as the base
                    action_url = urljoin(host, form.get('action', host))
                    parsed_action = urlparse(action_url)
                    base_url = parsed_action._replace(query='').geturl()
                    param_keys = tuple(sorted(form_params))
                    base_urls_and_params.add((base_url, param_keys))

            targets_with_params.extend(list(base_urls_and_params))

        except requests.RequestException as e:
            print(f"[-] Error connecting to {host}: {e}")

    # Deduplicate the list
    targets_with_params = list(set(targets_with_params))

    print(
        f"\n[+] Discovered {len(targets_with_params)} unique parameter sets for testing.")
    return targets_with_params

# --- Stage 3: Custom Vulnerability Scans (XSS & SQLi) ---


def check_for_xss(url, param_key, payload):
    """Injects an XSS payload and checks for successful reflection."""
    original_query = parse_qs(urlparse(url).query)
    original_query[param_key] = [payload]
    test_url = urlparse(url)._replace(
        query=urlencode(original_query, doseq=True)).geturl()

    try:
        response = requests.get(test_url, timeout=API_TIMEOUT)
        if payload in response.text:
            print(
                f"    [!!!] XSS POSSIBLE: Payload reflected for param {param_key}.")
            return True
    except requests.RequestException:
        pass
    return False


def check_for_sqli(url, param_key, payload):
    """Checks for SQL Injection by injecting a payload and looking for error or structural changes."""
    original_query = parse_qs(urlparse(url).query)

    # Test 1: Inject the payload for error/difference checking
    original_query[param_key] = [payload]
    test_url_1 = urlparse(url)._replace(
        query=urlencode(original_query, doseq=True)).geturl()

    try:
        # Get baseline response (can be the original URL without change)
        baseline_response = requests.get(url, timeout=API_TIMEOUT)

        # Check 1: Response with test payload for structural difference
        response_1 = requests.get(test_url_1, timeout=API_TIMEOUT)

        # Basic check 1: Look for common SQL error strings
        sql_error_patterns = [
            r"SQL syntax", r"mysql_fetch_array", r"ORA-\d{5}", r"Unclosed quotation mark"]
        if any(re.search(pattern, response_1.text, re.IGNORECASE) for pattern in sql_error_patterns):
            print(
                f"    [!!!] SQLI ERROR: Database error detected for param {param_key}.")
            return True

        # Basic check 2: Simple boolean logic test (a change in length)
        if len(baseline_response.text) != len(response_1.text):
            print(
                f"    [!!!] SQLI POSSIBLE: Response length changed after injection for param {param_key}.")
            return True

    except requests.RequestException:
        pass
    return False


def stage_vulnerability_scan(targets_with_params, output_dir):
    """Runs targeted XSS and SQLi checks and categorizes results by severity."""
    print("\n--- Stage 3: Custom Vulnerability Scans (XSS & SQLi) ---")

    # Store all results temporarily before sorting
    all_results = []

    for base_url, params in targets_with_params:

        # Create a URL for testing purposes
        initial_query = {param: 'test' for param in params}
        test_url = urlparse(base_url)._replace(
            query=urlencode(initial_query, doseq=True)).geturl()
        print(f"\n[+] Scanning URL: {test_url} (Params: {', '.join(params)})")

        for p in params:

            # --- XSS Checks ---
            vuln_type = 'Possible XSS'
            for payload in XSS_PAYLOADS:
                if check_for_xss(test_url, p, payload):
                    all_results.append({
                        'type': vuln_type,
                        'severity': VULN_SEVERITY[vuln_type],
                        'url': test_url,
                        'param': p,
                        'payload': payload
                    })
                    break  # Stop checking this param/vuln type if one is found

            # --- SQLi Checks ---
            vuln_type = 'Possible SQLi'
            for payload in SQLI_PAYLOADS:
                if check_for_sqli(test_url, p, payload):
                    all_results.append({
                        'type': vuln_type,
                        'severity': VULN_SEVERITY[vuln_type],
                        'url': test_url,
                        'param': p,
                        'payload': payload
                    })
                    break  # Stop checking this param/vuln type if one is found

    # 1. Group results by severity
    grouped_results = {
        'Critical': [],
        'High': [],
        'Medium': [],
        'Low': [],
        'Info': []
    }

    for result in all_results:
        severity = result.get('severity', 'Info')
        if severity in grouped_results:
            grouped_results[severity].append(result)

    # 2. Write results to separate, severity-based files

    severity_order = ['Critical', 'High', 'Medium', 'Low', 'Info']
    print("\n[+] Writing structured results by severity...")
    total_findings = 0

    for severity_level in severity_order:
        results_list = grouped_results[severity_level]
        if not results_list:
            continue

        total_findings += len(results_list)
        filename = f"{severity_level.lower()}_findings.txt"
        results_path = os.path.join(output_dir, filename)

        with open(results_path, 'w') as f:
            f.write(f"--- {severity_level.upper()} POTENTIAL FINDINGS ---\n\n")

            for i, r in enumerate(results_list, 1):
                f.write(f"Finding #{i} [{r['type']}]\n")
                f.write(f"  URL Base: {r['url'].split('?')[0]}\n")
                f.write(f"  Parameter: {r['param']}\n")
                f.write(f"  Severity: {r['severity']}\n")
                f.write(f"  Payload Used: {r['payload']}\n")
                f.write(f"  Test URL (may be long): {r['url']}\n")
                f.write("-" * 30 + "\n")

        print(
            f"    -> Wrote {len(results_list)} {severity_level} findings to {filename}")

    if total_findings == 0:
        print("    -> No potential vulnerabilities found in automated custom checks.")

    print(f"\n[***] CUSTOM VULNERABILITY SCAN COMPLETE.")


# --- Main Execution ---

def main():
    parser = argparse.ArgumentParser(
        description="Ultimate Automated Bug Bounty Framework.")
    parser.add_argument('target', help='The target domain (e.g., example.com)')
    args = parser.parse_args()

    target = args.target.strip()
    # Unique directory name using PID to avoid collisions
    output_dir = f"bounty_output_{target}_{os.getpid()}"

    # Create the output directory
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)
        print(f"\n[+] Created output directory: {output_dir}")

    # 1. Reconnaissance
    live_hosts = stage_recon(target, output_dir)
    if not live_hosts:
        print("\n[---] Execution Halted: No live hosts found during reconnaissance.")
        return

    # 2. Directory Brute-forcing and Parameter Discovery
    targets_with_params = stage_bruteforce_and_params(
        live_hosts, target, output_dir)

    # 3. Custom Vulnerability Scans (XSS & SQLi)
    # This stage will only run if parameters were found
    if targets_with_params:
        stage_vulnerability_scan(targets_with_params, output_dir)
    else:
        print(
            "[---] Skipping Parameter and Vulnerability Scans: No parameterized URLs found.")

    print(
        f"\n\n[***] ALL STAGES COMPLETE. Detailed results are saved in the {output_dir} directory.")
    print("[!] Remember to check: ffuf output, subfinder output, and manually verify all reported vulnerabilities.")


if __name__ == "__main__":
    main()
