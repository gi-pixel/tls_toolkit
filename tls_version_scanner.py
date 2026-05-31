#!/usr/bin/env python3
"""
TLS Version Scanner
Checks which TLS versions a server supports
"""

import socket
import ssl
import sys
from datetime import datetime

def check_tls_version(hostname, port, tls_version, timeout=5):
    """
    Check if a specific TLS version is supported
    Returns: (supported, version_used, error_message)
    """
    
    version_map = {
        '1.0': {
            'min': ssl.TLSVersion.TLSv1,
            'max': ssl.TLSVersion.TLSv1,
            'name': 'TLS 1.0'
        },
        '1.1': {
            'min': ssl.TLSVersion.TLSv1_1,
            'max': ssl.TLSVersion.TLSv1_1,
            'name': 'TLS 1.1'
        },
        '1.2': {
            'min': ssl.TLSVersion.TLSv1_2,
            'max': ssl.TLSVersion.TLSv1_2,
            'name': 'TLS 1.2'
        },
        '1.3': {
            'min': ssl.TLSVersion.TLSv1_3,
            'max': ssl.TLSVersion.TLSv1_3,
            'name': 'TLS 1.3'
        }
    }
    
    if tls_version not in version_map:
        return False, None, f"Unknown TLS version: {tls_version}"
    
    config = version_map[tls_version]
    
    try:
        context = ssl.create_default_context()
        context.minimum_version = config['min']
        context.maximum_version = config['max']
        
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                negotiated_version = ssock.version()
                return True, negotiated_version, None
                
    except ssl.SSLError as e:
        error_str = str(e).lower()
        if "wrong version" in error_str or "protocol" in error_str:
            return False, None, "TLS version not supported"
        elif "certificate" in error_str:
            return True, config['name'], "Certificate warning (connection succeeded)"
        else:
            return False, None, f"SSL error: {str(e)[:50]}"
            
    except socket.timeout:
        return False, None, "Connection timeout"
        
    except socket.error as e:
        return False, None, f"Socket error: {str(e)[:50]}"
        
    except Exception as e:
        return False, None, f"Unexpected error: {str(e)[:50]}"

def scan_all_versions(hostname, port, timeout=5):
    """Scan all TLS versions"""
    
    versions = ['1.0', '1.1', '1.2', '1.3']
    results = {}
    
    print(f"\n{'='*60}")
    print(f"TLS Version Scanner")
    print(f"Target: {hostname}:{port}")
    print(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")
    
    for version in versions:
        print(f"Testing TLS {version}...", end=" ", flush=True)
        
        supported, negotiated, error = check_tls_version(hostname, port, version, timeout)
        
        results[version] = {
            'supported': supported,
            'negotiated': negotiated,
            'error': error
        }
        
        if supported:
            print(f" SUPPORTED (negotiated: {negotiated})")
        else:
            print(f" NOT SUPPORTED")
            if error and "warning" not in str(error).lower():
                print(f"   Reason: {error}")
    
    return results

def get_security_score(results):
    """Calculate security score based on supported versions"""
    
    score = 100
    recommendations = []
    
    if results.get('1.0', {}).get('supported', False):
        score -= 30
        recommendations.append("TLS 1.0 is deprecated and insecure. DISABLE IT.")
    
    if results.get('1.1', {}).get('supported', False):
        score -= 20
        recommendations.append("TLS 1.1 is deprecated. DISABLE IT.")
    
    if not results.get('1.2', {}).get('supported', False):
        score -= 20
        recommendations.append("TLS 1.2 is recommended. ENABLE IT.")
    
    if not results.get('1.3', {}).get('supported', False):
        score -= 15
        recommendations.append("TLS 1.3 is the latest standard. ENABLE IT FOR BETTER SECURITY.")
    
    return max(0, score), recommendations

def print_report(hostname, port, results):
    """Print formatted report"""
    
    print(f"\n{'='*60}")
    print(f"REPORT")
    print(f"{'='*60}\n")
    
    # Table of results
    print(f"{'Version':<10} {'Status':<15} {'Details':<30}")
    print(f"{'-'*55}")
    
    for version in ['1.0', '1.1', '1.2', '1.3']:
        status = "✓ SUPPORTED" if results[version]['supported'] else "✗ NOT SUPPORTED"
        details = results[version]['negotiated'] if results[version]['supported'] else ""
        if not details and results[version]['error']:
            details = results[version]['error'][:27]
        print(f"TLS {version:<7} {status:<15} {details:<30}")
    
    # Security score
    score, recommendations = get_security_score(results)
    
    print(f"\n{'='*60}")
    print(f"SECURITY SCORE: {score}/100")
    print(f"{'='*60}")
    
    # Grade
    if score >= 90:
        grade = "A+"
        grade_msg = "Excellent - Modern TLS configuration"
    elif score >= 80:
        grade = "A"
        grade_msg = "Good - Minor improvements needed"
    elif score >= 60:
        grade = "B"
        grade_msg = "Fair - Deprecated versions detected"
    elif score >= 40:
        grade = "C"
        grade_msg = "Poor - Significant security gaps"
    else:
        grade = "F"
        grade_msg = "Critical - Immediate action required"
    
    print(f"Grade: {grade} - {grade_msg}")
    
    # Recommendations
    if recommendations:
        print(f"\n{'='*60}")
        print(f"RECOMMENDATIONS")
        print(f"{'='*60}")
        for i, rec in enumerate(recommendations, 1):
            print(f"{i}. {rec}")
    else:
        print(f"\n No recommendations - Configuration is optimal")
    
    print(f"\n{'='*60}")

def save_results(hostname, port, results, score, grade):
    """Save results to file"""
    
    filename = f"tls_scan_{hostname}_{port}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    
    with open(filename, 'w') as f:
        f.write(f"TLS Version Scan Report\n")
        f.write(f"{'='*50}\n")
        f.write(f"Target: {hostname}:{port}\n")
        f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        
        for version in ['1.0', '1.1', '1.2', '1.3']:
            f.write(f"TLS {version}: {'SUPPORTED' if results[version]['supported'] else 'NOT SUPPORTED'}\n")
        
        f.write(f"\nSecurity Score: {score}/100\n")
        f.write(f"Grade: {grade}\n")
    
    print(f"\nResults saved to: {filename}")

def main():
    print("\n" + "="*60)
    print(" TLS VERSION SCANNER")
    print("="*60)
    print("\nThis tool checks which TLS versions a server supports.")
    print("Use it to audit your own servers or test with permission.\n")
    
    # Get target
    while True:
        url = input("Enter URL or IP address (e.g., example.com or 1.1.1.1): ").strip()
        if url:
            break
        print("Please enter a valid URL or IP address.\n")
    
    # Get port
    port_input = input("Enter port (default 443): ").strip()
    port = int(port_input) if port_input else 443
    
    # Get timeout
    timeout_input = input("Connection timeout in seconds (default 5): ").strip()
    timeout = int(timeout_input) if timeout_input else 5
    
    # Save option
    save_choice = input("Save results to file? (y/n, default n): ").strip().lower()
    save_results_flag = save_choice == 'y'
    
    # Run scan
    results = scan_all_versions(url, port, timeout)
    
    # Generate and print report
    score, _ = get_security_score(results)
    
    # Get grade for saving
    if score >= 90:
        grade = "A+"
    elif score >= 80:
        grade = "A"
    elif score >= 60:
        grade = "B"
    elif score >= 40:
        grade = "C"
    else:
        grade = "F"
    
    print_report(url, port, results)
    
    if save_results_flag:
        save_results(url, port, results, score, grade)
    
    print("\nScan complete!")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        sys.exit(1)