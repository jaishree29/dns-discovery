import dns.resolver
import socket
import ssl
import requests
import asyncio
import csv
import time
from collections import defaultdict
from typing import Optional, cast


# --- Configuration ---
DOMAIN_DATA_FILE = 'test_dns_sample.txt'
OUTPUT_CSV_FILE = 'domain_scan_results.csv'
TIMEOUT = 3
MAX_DOMAINS_TO_SCAN = 10
CONCURRENT_SCANS = 10

# --- Port Definitions ---
DNS_PORT = 53
DOT_PORT = 853
DOH_PORT = 443

# --- Helper Functions ---

def check_standard_dns(ip: str) -> bool:
    """Check for standard DNS with improved error handling and multiple test queries."""
    resolver = dns.resolver.Resolver()
    resolver.nameservers = [ip]
    resolver.timeout = TIMEOUT
    resolver.lifetime = TIMEOUT

    # Multiple test domains for better reliability
    test_domains = ['google.com', 'cloudflare.com', 'example.com']

    for domain in test_domains:
        try:
            resolver.resolve(domain, 'A')
            return True
        except Exception:
            continue
    return False


def check_dot(ip: str, domain_for_sni: str) -> bool:
    """Check for DoT with improved error handling and SNI fallback."""
    try:
        context = ssl.create_default_context()
        # Trying with SNI first
        with socket.create_connection((ip, DOT_PORT), timeout=TIMEOUT) as sock:
            try:
                with context.wrap_socket(sock, server_hostname=domain_for_sni) as ssock:
                    return True
            except ssl.SSLError:
                # Fallback: trying without SNI
                pass

        # Trying without SNI if the first attempt failed
        with socket.create_connection((ip, DOT_PORT), timeout=TIMEOUT) as sock:
            context_no_verify = ssl.create_default_context()
            context_no_verify.check_hostname = False
            context_no_verify.verify_mode = ssl.CERT_NONE
            with context_no_verify.wrap_socket(sock) as ssock:
                return True

    except (socket.timeout, ssl.SSLError, ConnectionRefusedError, OSError, Exception):
        return False

    return False


def check_doh(ip: str, domain: str) -> bool:
    """Check for DoH with improved detection methods."""
    # Common DoH endpoints to test
    endpoints = [
        '/dns-query',
        '/resolve',
        '/api/v1/doh',
        '/'
    ]

    headers_list = [
        {'Host': domain, 'Accept': 'application/dns-json'},
        {'Host': domain, 'Accept': 'application/dns-message'},
        {'Host': domain},
        {'Accept': 'application/dns-json'},
        {'Accept': 'application/dns-message'}
    ]

    for endpoint in endpoints:
        for headers in headers_list:
            try:
                response = requests.get(
                    f"https://{ip}{endpoint}", 
                    headers=headers, 
                    timeout=TIMEOUT, 
                    verify=False, 
                    allow_redirects=False
                )
                # Considering various response codes as positive indicators
                if response.status_code in [200, 400, 405, 415, 501]:
                    return True
            except requests.exceptions.RequestException:
                continue

    return False


async def scan_single_ip(ip: str, associated_domains: list):
    """
    Scans a single, unique IP address for DNS, DoT, and DoH services.
    Returns a dictionary with the IP and the services found.
    """
    print(f"[*] Scanning unique IP: {ip}")
    services = set()
    domain_for_sni = associated_domains[0] if associated_domains else ip

    # Checking each service
    try:
        if check_standard_dns(ip): 
            services.add('Standard_DNS')
            print(f"    -> {ip}: Standard DNS found")
    except Exception as e:
        print(f"    -> {ip}: Standard DNS check failed: {e}")

    try:
        if check_dot(ip, domain_for_sni): 
            services.add('DoT')
            print(f"    -> {ip}: DoT found")
    except Exception as e:
        print(f"    -> {ip}: DoT check failed: {e}")

    try:
        if check_doh(ip, domain_for_sni): 
            services.add('DoH')
            print(f"    -> {ip}: DoH found")
    except Exception as e:
        print(f"    -> {ip}: DoH check failed: {e}")

    return {'ip': ip, 'services': services}


def write_results_to_csv(filepath, ip_scan_results, ip_to_domain_map, ip_sources):
    """Writes the final, mapped results to a CSV file."""
    print(f"\n[*] Writing final report to '{filepath}'...")
    # a dictionary for scan results
    results_lookup = {res['ip']: res['services'] for res in ip_scan_results if res}

    with open(filepath, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow([
            'Queried_Domain', 'IP_Address', 'IP_Source', 'Supports_Standard_DNS',
            'Supports_DoT', 'Supports_DoH'
        ])

        for ip, domains in ip_to_domain_map.items():
            services = results_lookup.get(ip, set())
            for domain in domains:
                writer.writerow([
                    domain,
                    ip,
                    ip_sources.get(ip, 'N/A'),
                    'Yes' if 'Standard_DNS' in services else 'No',
                    'Yes' if 'DoT' in services else 'No',
                    'Yes' if 'DoH' in services else 'No',
                ])
    print(f"[+] Successfully saved report to '{filepath}'")


async def main():
    print("--- Starting Efficient Domain DNS Service Analyzer (v4) ---")
    try:
        with open(DOMAIN_DATA_FILE, 'r') as f:
            domains = [line.strip() for line in f if line.strip() and not line.startswith('#')]
        print(f"[+] Loaded {len(domains)} total domains from '{DOMAIN_DATA_FILE}'.")
    except FileNotFoundError:
        print(f"[!] Error: Domain file '{DOMAIN_DATA_FILE}' not found.")
        return

    domains_to_scan = domains[:MAX_DOMAINS_TO_SCAN]
    print(f"[*] This run will analyze the first {len(domains_to_scan)} domains.")

    # --- Discovery ---
    print("\n--- Discovering all unique IP addresses ---")
    ip_to_domain_map = defaultdict(list)
    ip_sources = {}
    for domain in domains_to_scan:
        print(f"  -> Resolving: {domain}")
        try:
            direct_ips = {rdata.to_text() for rdata in dns.resolver.resolve(domain, 'A')}
            for ip in direct_ips:
                ip_to_domain_map[ip].append(domain)
                ip_sources[ip] = 'Direct'
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout):
            pass
        # Getting Name Server IPs here
        try:
            ns_records = dns.resolver.resolve(domain, 'NS')
            for ns in ns_records:
                ns_domain = ns.to_text()
                try:
                    ns_ips = {rdata.to_text() for rdata in dns.resolver.resolve(ns_domain, 'A')}
                    for ip in ns_ips:
                        ip_to_domain_map[ip].append(domain)
                        if ip not in ip_sources: ip_sources[ip] = f"NS ({ns_domain})"
                except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout):
                    continue
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout):
            pass

    unique_ips_to_scan = list(ip_to_domain_map.keys())
    print(f"\n[+] Discovery complete. Found {len(unique_ips_to_scan)} unique IPs to scan.")

    # Scanning ---
    print("\n--- Scanning each unique IP address once ---")
    semaphore = asyncio.Semaphore(CONCURRENT_SCANS)

    async def throttled_scan(ip):
        async with semaphore:
            return await scan_single_ip(ip, ip_to_domain_map[ip])

    tasks = [throttled_scan(ip) for ip in unique_ips_to_scan]
    results_or_exceptions = await asyncio.gather(*tasks, return_exceptions=True)

    ip_scan_results = []
    for i, res in enumerate(results_or_exceptions):
        if isinstance(res, Exception):
            print(f"[!] Error scanning IP '{unique_ips_to_scan[i]}': {res}")
        else:
            ip_scan_results.append(res)

    # --- Final Report ---
    write_results_to_csv(OUTPUT_CSV_FILE, ip_scan_results, ip_to_domain_map, ip_sources)


if __name__ == "__main__":
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    asyncio.run(main())
