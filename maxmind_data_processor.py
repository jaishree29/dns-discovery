import csv
import os

# --- Configuration ---
LOCATIONS_FILE = 'GeoLite2-Country-Locations-en.csv'
BLOCKS_FILE = 'GeoLite2-Country-Blocks-IPv4.csv'
COUNTRY_TO_FIND = 'India'
OUTPUT_FILE = 'indian_ips.txt'

def find_country_id(locations_file, country_name):
    """Finds the geoname_id for a specific country."""
    print(f"[*] Searching for '{country_name}' in {locations_file}...")
    try:
        with open(locations_file, 'r', encoding='utf-8') as f:
            reader = csv.reader(f)
            # The header is: geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name
            next(reader) 
            for row in reader:
                if row[5] == country_name:
                    geoname_id = row[0]
                    print(f"[+] Found '{country_name}' with geoname_id: {geoname_id}")
                    return geoname_id
    except FileNotFoundError:
        print(f"[!] Error: Locations file '{locations_file}' not found.")
        return None
    print(f"[!] '{country_name}' not found in the locations file.")
    return None

def extract_ip_ranges(blocks_file, country_id):
    """Extracts all IP ranges (CIDR notation) for a given country_id."""
    if not country_id:
        return []
        
    print(f"[*] Extracting IP ranges for ID {country_id} from {blocks_file}...")
    ip_ranges = []
    try:
        with open(blocks_file, 'r', encoding='utf-8') as f:
            reader = csv.reader(f)
            # The header is: network,geoname_id,registered_country_geoname_id,...
            next(reader) 
            for row in reader:
                # Checking both geoname_id and registered_country_geoname_id for completeness.
                if row[1] == country_id or row[2] == country_id:
                    ip_ranges.append(row[0])
    except FileNotFoundError:
        print(f"[!] Error: Blocks file '{blocks_file}' not found.")
        return []
    
    print(f"[+] Extracted {len(ip_ranges)} IP ranges.")
    return ip_ranges

if __name__ == "__main__":
    if not (os.path.exists(LOCATIONS_FILE) and os.path.exists(BLOCKS_FILE)):
        print("\n[!] Error: Please make sure you run this script in the same folder")
        print(f"    where '{LOCATIONS_FILE}' and '{BLOCKS_FILE}' are located.")
    else:
        # Finding the ID for India.
        india_id = find_country_id(LOCATIONS_FILE, COUNTRY_TO_FIND)
        
        # Extracting all IP ranges corresponding to that ID.
        indian_ranges = extract_ip_ranges(BLOCKS_FILE, india_id)

        # Saving the ranges to the output file.
        if indian_ranges:
            with open(OUTPUT_FILE, 'w', encoding='utf-8') as f:
                for ip_range in indian_ranges:
                    f.write(ip_range + '\n')
            print(f"\n[*] Successfully saved all Indian IP ranges to '{OUTPUT_FILE}'.")
        else:
            print("\n[!] No IP ranges were found or saved.")
