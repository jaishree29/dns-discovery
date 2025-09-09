import socket
import ssl
import dns.resolver
import requests
import ipaddress
import csv
import asyncio
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from aioquic.asyncio import connect
    from aioquic.quic.configuration import QuicConfiguration
    AIOQUIC_AVAILABLE = True
except ImportError:
    AIOQUIC_AVAILABLE = False

# --- Configuration ---
STANDARD_DNS_PORT = 53
DOT_PORT = 853
DOQ_PORT = 853
DOH_PORT = 443
CONNECTION_TIMEOUT = 3
MAX_WORKERS = 200
IP_SCAN_BATCH_SIZE = 50

# --- Data and Output File Paths ---
IP_DATA_FILE = 'indian_ips_test.txt'
DOMAIN_DATA_FILE = 'test_dns_sample.txt'
# IP_DATA_FILE = 'indian_ips.txt'
# DOMAIN_DATA_FILE = 'indian_domains.txt'
OUTPUT_CSV_FILE = 'scan_results.csv'

# --- Data Loading ---
def load_ip_ranges(filepath):
    """Loads IP address ranges from a text file."""
    print(f"[*] Loading IP ranges from {filepath}...")
    try:
        with open(filepath, 'r') as f:
            ranges = [line.strip() for line in f if line.strip() and not line.startswith('#')]
        print(f"[+] Loaded {len(ranges)} IP ranges.")
        return ranges
    except FileNotFoundError:
        print(f"[!] Error: IP data file not found at '{filepath}'.")
        return []

def load_domains(filepath):
    """Loads domain names from a text file."""
    print(f"[*] Loading domains from {filepath}...")
    try:
        with open(filepath, 'r') as f:
            domains = [line.strip() for line in f if line.strip() and not line.startswith('#')]
        print(f"[+] Loaded {len(domains)} domains.")
        return domains
    except FileNotFoundError:
        print(f"[!] Error: Domain data file not found at '{filepath}'.")
        return []

found_servers = {}

def check_standard_dns(ip_address):
    """Checks for standard DNS over UDP support on port 53."""
    resolver = dns.resolver.Resolver()
    resolver.nameservers = [str(ip_address)]
    resolver.port = STANDARD_DNS_PORT
    try:
        resolver.resolve('google.com', 'A', lifetime=CONNECTION_TIMEOUT)
        return True
    except Exception:
        return False

def check_dot_support(ip_address):
    """Attempts to establish a TLS connection on port 853 for DoT."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((str(ip_address), DOT_PORT), timeout=CONNECTION_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=str(ip_address)) as ssock:
                return True
    except (socket.timeout, ConnectionRefusedError, ssl.SSLError, OSError):
        return False
    except Exception:
        return False

async def check_doq_support_async(ip_address):
    """Async check for a QUIC listener on port 853 for DoQ."""
    if not AIOQUIC_AVAILABLE:
        return False
    config = QuicConfiguration(is_client=True, verify_mode=ssl.CERT_NONE)
    try:
        async with await asyncio.wait_for(connect(str(ip_address), DOQ_PORT, configuration=config), timeout=CONNECTION_TIMEOUT):
            return True
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        return False
    except Exception:
        return False

def check_doq_support(ip_address):
    """Synchronous wrapper for the async DoQ check."""
    try:
        return asyncio.run(check_doq_support_async(ip_address))
    except Exception:
        return False

def check_doh_support(ip_address):
    """Checks for a potential DoH endpoint on port 443 by making a test query."""
    doh_url = f"https://{ip_address}/dns-query"
    headers = {'accept': 'application/dns-json'}
    try:
        response = requests.get(doh_url, headers=headers, timeout=CONNECTION_TIMEOUT, verify=False)
        if response.status_code in [200, 400, 405]:
            return True
    except requests.exceptions.RequestException:
        return False
    return False

def scan_ip(ip):
    """Scans a single IP for all supported DNS types."""
    results = {
        "StandardDNS_53": check_standard_dns(ip),
        "DoT_853": check_dot_support(ip),
        "DoH_443": check_doh_support(ip),
        "DoQ_853": check_doq_support(ip)
    }
    if any(results.values()):
        return str(ip), results
    return None, None

def update_found_servers(ip, results, method):
    """Updates the global dictionary of found servers and prints in real-time."""
    if not ip or not results:
        return
    supported_services = {service for service, supported in results.items() if supported}
    if supported_services:
        if ip not in found_servers:
            found_servers[ip] = {'services': set(), 'methods': set()}
        
        new_services_found = supported_services - found_servers[ip]['services']
        
        found_servers[ip]['services'].update(supported_services)
        found_servers[ip]['methods'].add(method)

        if new_services_found:
            services_str = ", ".join(sorted(list(found_servers[ip]['services'])))
            print(f"[+] Found: {ip:<15} | Services: {services_str}")

def write_results_to_csv(filepath, server_data):
    """Writes the final discovered server data to a CSV file."""
    print(f"\n[*] Writing final results to '{filepath}'...")
    header = ['IP Address', 'StandardDNS_53', 'DoT_853', 'DoH_443', 'DoQ_853', 'Found_Via']
    
    with open(filepath, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(header)
        for ip, data in sorted(server_data.items()):
            row = {
                'IP Address': ip,
                'StandardDNS_53': 'Yes' if 'StandardDNS_53' in data['services'] else 'No',
                'DoT_853': 'Yes' if 'DoT_853' in data['services'] else 'No',
                'DoH_443': 'Yes' if 'DoH_443' in data['services'] else 'No',
                'DoQ_853': 'Yes' if 'DoQ_853' in data['services'] else 'No',
                'Found_Via': ", ".join(sorted(list(data['methods'])))
            }
            writer.writerow(list(row.values()))
    print(f"[+] Successfully saved results to {filepath}")

# --- Main Execution ---
if __name__ == "__main__":
    if not AIOQUIC_AVAILABLE:
        print("[!] Warning: 'aioquic' library not found. DoQ scanning will be disabled.")
        print("      Please install it using: pip install aioquic")

    requests.packages.urllib3.disable_warnings(requests.packages.urllib3.exceptions.InsecureRequestWarning)
    
    print("Starting Advanced DNS Server Discovery Script...")

    # --- Method 1: Wide Net IP Scan (with Batching) ---
    print("\n--- [Method 1: Scanning IP List from File] ---")
    ip_ranges = load_ip_ranges(IP_DATA_FILE)
    if ip_ranges:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            
            def process_batch(ip_batch):
                """Submits a batch of IPs to the executor and processes results."""
                future_to_ip = {executor.submit(scan_ip, ip): ip for ip in ip_batch}
                for future in as_completed(future_to_ip):
                    ip, results = future.result()
                    update_found_servers(ip, results, "IP Scan")

            batch = []
            total_ips_processed = 0
            for cidr in ip_ranges:
                try:
                    net = ipaddress.ip_network(cidr)
                    print(f"[*] Queuing range: {cidr} ({net.num_addresses} addresses)")
                    for ip in net.hosts():
                        batch.append(ip)
                        if len(batch) >= IP_SCAN_BATCH_SIZE:
                            process_batch(batch)
                            total_ips_processed += len(batch)
                            print(f"    -> Processed {total_ips_processed} total IPs...")
                            batch = [] # Reset for the next batch
                except ValueError:
                    print(f"[!] Skipping invalid IP/CIDR range: {cidr}")
                except Exception as e:
                    print(f"[!] An error occurred while processing {cidr}: {e}")

            if batch:
                process_batch(batch)
                total_ips_processed += len(batch)
                print(f"    -> Processed {total_ips_processed} total IPs...")

    # --- Method 2: Targeted Domain Scan ---
    print("\n--- [Method 2: Scanning Domains from File] ---")
    domains_to_scan = load_domains(DOMAIN_DATA_FILE)
    if domains_to_scan:
        ips_from_domains = set()
        print("[*] Resolving domains to IP addresses...")
        for domain in domains_to_scan:
            try:
                answers = dns.resolver.resolve(domain, 'A')
                for rdata in answers:
                    ips_from_domains.add(rdata.to_text())
            except Exception:
                pass 
        
        print(f"[*] Scanning {len(ips_from_domains)} unique IPs resolved from domains...")
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            future_to_ip = {executor.submit(scan_ip, ip): ip for ip in ips_from_domains}
            for future in as_completed(future_to_ip):
                ip, results = future.result()
                update_found_servers(ip, results, "Domain Scan")

    # --- Final Report ---
    print("\n\n--- Discovery Complete ---")
    if found_servers:
        print("\nFinal Summary of Found Servers:")
        for ip, data in sorted(found_servers.items()):
            services_str = ", ".join(sorted(list(data['services'])))
            methods_str = ", ".join(sorted(list(data['methods'])))
            print(f"  -> IP: {ip:<15} | Services: {services_str:<30} | Found via: {methods_str}")
        
        write_results_to_csv(OUTPUT_CSV_FILE, found_servers)
    else:
        print("\nNo DNS servers were found with the provided datasets.")

