#!/usr/bin/env python3
"""
Cipher Suite Enumerator for TLS
Tests which ciphers a server accepts for a given TLS version
"""

import subprocess
import json
import sys
import argparse
from datetime import datetime

def get_ciphers_for_version(tls_version):
    """Get list of ciphers for specified TLS version"""
    tls_flag = {
        '1.0': '-tls1',
        '1.1': '-tls1_1',
        '1.2': '-tls1_2',
        '1.3': '-tls1_3'
    }
    
    if tls_version not in tls_flag:
        print(f"Error: TLS {tls_version} not supported. Use 1.0, 1.1, 1.2, or 1.3")
        return []
    
    try:
        result = subprocess.run(
            ["openssl", "ciphers", tls_flag[tls_version], "ALL:COMPLEMENTOFALL"],
            capture_output=True, text=True, timeout=10
        )
        ciphers = result.stdout.strip().split(":")
        print(f"Found {len(ciphers)} ciphers for TLS {tls_version}")
        return ciphers
    except subprocess.TimeoutExpired:
        print("Error: OpenSSL command timed out")
        return []
    except FileNotFoundError:
        print("Error: OpenSSL not found. Install openssl first.")
        return []

def test_cipher(hostname, port, cipher, tls_version, timeout=3):
    """Test if server accepts a specific cipher"""
    tls_flag = {
        '1.0': '-tls1',
        '1.1': '-tls1_1',
        '1.2': '-tls1_2',
        '1.3': '-tls1_3'
    }
    
    cmd = f"openssl s_client -connect {hostname}:{port} -cipher {cipher} {tls_flag[tls_version]} 2>&1"
    
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        
        if "ServerHello" in result.stdout and "Cipher is" in result.stdout:
            return "Accepted"
        elif "no shared cipher" in result.stdout:
            return "Rejected (no shared cipher)"
        elif "wrong version number" in result.stdout:
            return "Rejected (wrong TLS version)"
        elif "sslv3 alert handshake failure" in result.stdout:
            return "Rejected (handshake failed)"
        else:
            if "CONNECTED" in result.stdout and "Cipher is" not in result.stdout:
                return "Rejected (connection but no cipher)"
            return "Rejected (unknown)"
            
    except subprocess.TimeoutExpired:
        return "Rejected (timeout)"
    except Exception as e:
        return f"Error: {str(e)[:50]}"

def scan_ciphers(hostname, port, tls_version, max_ciphers=None):
    """Main scanning function"""
    print(f"\n{'='*60}")
    print(f"Scanning: {hostname}:{port}")
    print(f"TLS Version: {tls_version}")
    print(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")
    
    ciphers = get_ciphers_for_version(tls_version)
    if not ciphers:
        return {}
    
    if max_ciphers and max_ciphers < len(ciphers):
        ciphers = ciphers[:max_ciphers]
        print(f"Limited to first {max_ciphers} ciphers\n")
    
    results = {}
    accepted_count = 0
    current = 0
    
    for cipher in ciphers:
        current += 1
        print(f"[{current}/{len(ciphers)}] Testing: {cipher[:50]}...", end=" ", flush=True)
        
        status = test_cipher(hostname, port, cipher, tls_version)
        results[cipher] = status
        
        if "Accepted" in status:
            accepted_count += 1
            print("✓ ACCEPTED")
        else:
            print("✗ REJECTED")
    

    print(f"\n{'='*60}")
    print(f"SUMMARY")
    print(f"{'='*60}")
    print(f"Total ciphers tested: {len(ciphers)}")
    print(f"Accepted: {accepted_count}")
    print(f"Rejected: {len(ciphers) - accepted_count}")
    
    if accepted_count > 0:
        print(f"\nAccepted ciphers:")
        for cipher, status in results.items():
            if "Accepted" in status:
                print(f"  - {cipher}")
    
    return results

def save_results(results, hostname, port, tls_version):
    """Save results to JSON file"""
    filename = f"scan_{hostname}_{port}_tls{tls_version}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    
    output = {
        "target": hostname,
        "port": port,
        "tls_version": tls_version,
        "timestamp": datetime.now().isoformat(),
        "results": results
    }
    
    with open(filename, 'w') as f:
        json.dump(output, f, indent=2)
    
    print(f"\nResults saved to: {filename}")
    return filename

def main():
    parser = argparse.ArgumentParser(
        description="Test which TLS ciphers a server accepts",
        epilog="Example: python cipher_enumerator.py -u example.com -p 443 -t 1.2"
    )
    
    parser.add_argument("-u", "--url", required=True, help="Target URL or IP address")
    parser.add_argument("-p", "--port", type=int, default=443, help="Port (default: 443)")
    parser.add_argument("-t", "--tls-version", required=True, choices=['1.0', '1.1', '1.2', '1.3'], help="TLS version to test")
    parser.add_argument("-m", "--max-ciphers", type=int,  help="Maximum number of ciphers to test (default: all)")
    parser.add_argument("-o", "--output", action="store_true", help="Save results to JSON file")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show detailed output")
    

    if len(sys.argv) == 1:
        print("=== Cipher Suite Enumerator ===\n")
        url = input("Enter URL (e.g., example.com): ").strip()
        port = input("Enter port (default 443): ").strip()
        port = int(port) if port else 443
        
        print("\nTLS versions:")
        print("  1.0 - TLS 1.0")
        print("  1.1 - TLS 1.1")
        print("  1.2 - TLS 1.2")
        print("  1.3 - TLS 1.3")
        tls_version = input("Enter TLS version (1.0/1.1/1.2/1.3): ").strip()
        
        max_ciphers = input("Max ciphers to test (press Enter for all): ").strip()
        max_ciphers = int(max_ciphers) if max_ciphers else None
        
        save_output = input("Save results to JSON? (y/n): ").strip().lower() == 'y'
        

        results = scan_ciphers(url, port, tls_version, max_ciphers)
        
        if save_output and results:
            save_results(results, url, port, tls_version)
    else:

        args = parser.parse_args()
        results = scan_ciphers(args.url, args.port, args.tls_version, args.max_ciphers)
        
        if args.output and results:
            save_results(results, args.url, args.port, args.tls_version)
        
        if args.verbose and results:
            print(f"\n{'='*60}")
            print(f"DETAILED RESULTS")
            print(f"{'='*60}")
            for cipher, status in results.items():
                print(f"{cipher}: {status}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        sys.exit(1)