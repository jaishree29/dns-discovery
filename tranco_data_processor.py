import requests
import zipfile
import io
import os
import csv

# --- Configuration ---
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
OUTPUT_FILE = "top-1m-domains.txt"

def download_and_extract_tranco_list():
    """
    Downloads the Tranco Top 1 Million list, unzips it,
    and extracts the domain names into a text file.
    """
    print(f"[*] Downloading the latest Tranco Top 1 Million list from {TRANCO_URL}...")
    
    try:
        # Making the request to download the file
        response = requests.get(TRANCO_URL)
        response.raise_for_status()  # This will raise an error for bad status codes (4xx or 5xx)
        
        print("[*] Download complete. Extracting domains...")
        
        with zipfile.ZipFile(io.BytesIO(response.content)) as z:
            csv_filename = z.namelist()[0]
            
            with z.open(csv_filename) as csv_file:
                # Decoding the file from bytes to text
                csv_reader = csv.reader(io.TextIOWrapper(csv_file, 'utf-8'))
                
                domains = [row[1] for row in csv_reader]

                print(f"[+] Successfully extracted {len(domains)} domains.")
                return domains

    except requests.exceptions.RequestException as e:
        print(f"[!] Error: Failed to download the Tranco list. {e}")
        return None
    except Exception as e:
        print(f"[!] An error occurred during extraction: {e}")
        return None

if __name__ == "__main__":
    domains_list = download_and_extract_tranco_list()
    
    if domains_list:
        print(f"[*] Saving domains to '{OUTPUT_FILE}'...")
        try:
            with open(OUTPUT_FILE, 'w', encoding='utf-8') as f:
                for domain in domains_list:
                    f.write(domain + '\n')
            
            print(f"\n[*] Success! The comprehensive domain list is saved in '{OUTPUT_FILE}'.")
        except Exception as e:
            print(f"[!] Error: Could not save the domain list to the file. {e}")
