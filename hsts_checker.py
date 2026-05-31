#!/usr/bin/env python3
"""
HSTS Checker
Checks if a website has proper HSTS (HTTP Strict Transport Security) headers
"""

import requests
import sys
from datetime import datetime
from urllib.parse import urlparse
import re

def check_hsts(url, timeout=10, follow_redirects=True):
    """
    Check HSTS headers for a given URL
    Returns: (has_hsts, hsts_directive, redirect_chain, error)
    """
    
    # Ensure URL has scheme
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    try:
        # Make request
        response = requests.get(
            url, 
            timeout=timeout, 
            verify=True,
            allow_redirects=follow_redirects
        )
        
        # Get HSTS header
        hsts_header = response.headers.get('Strict-Transport-Security', '')
        
        # Track redirect chain
        redirect_chain = []
        for resp in response.history:
            redirect_chain.append({
                'url': resp.url,
                'status': resp.status_code,
                'hsts': resp.headers.get('Strict-Transport-Security', 'Not present')
            })
        
        # Add final response
        redirect_chain.append({
            'url': response.url,
            'status': response.status_code,
            'hsts': hsts_header if hsts_header else 'Not present'
        })
        
        if hsts_header:
            # Parse HSTS directives
            directives = parse_hsts_directives(hsts_header)
            return True, directives, redirect_chain, None
        else:
            return False, None, redirect_chain, None
            
    except requests.exceptions.SSLError as e:
        return False, None, [], f"SSL Error: {str(e)[:100]}"
    except requests.exceptions.ConnectionError as e:
        return False, None, [], f"Connection Error: {str(e)[:100]}"
    except requests.exceptions.Timeout:
        return False, None, [], "Timeout: Server didn't respond"
    except Exception as e:
        return False, None, [], f"Error: {str(e)[:100]}"

def parse_hsts_directives(header):
    """Parse HSTS header into directives"""
    
    directives = {
        'raw': header,
        'max-age': None,
        'includeSubDomains': False,
        'preload': False,
        'errors': []
    }
    
    # Extract max-age
    max_age_match = re.search(r'max-age=(\d+)', header)
    if max_age_match:
        directives['max-age'] = int(max_age_match.group(1))
    else:
        directives['errors'].append("Missing max-age directive")
    
    # Check for includeSubDomains
    if 'includeSubDomains' in header:
        directives['includeSubDomains'] = True
    
    # Check for preload (not official but commonly used)
    if 'preload' in header:
        directives['preload'] = True
    
    return directives

def evaluate_hsts(directives):
    """Evaluate HSTS configuration and return score/grade"""
    
    if not directives:
        return 0, "F", "No HSTS header found"
    
    score = 0
    issues = []
    good_points = []
    
    # Check max-age
    if directives['max-age']:
        if directives['max-age'] >= 31536000:  # 1 year
            score += 50
            good_points.append(f"max-age: {directives['max-age']} seconds (≥ 1 year - EXCELLENT)")
        elif directives['max-age'] >= 2592000:  # 30 days
            score += 30
            good_points.append(f"max-age: {directives['max-age']} seconds (≥ 30 days - GOOD)")
        elif directives['max-age'] >= 86400:  # 1 day
            score += 15
            issues.append(f"max-age: {directives['max-age']} seconds (< 30 days - too short)")
        else:
            issues.append(f"max-age: {directives['max-age']} seconds (CRITICALLY LOW)")
    else:
        issues.append("No max-age directive (INVALID HSTS)")
    
    # Check includeSubDomains
    if directives['includeSubDomains']:
        score += 30
        good_points.append("includeSubDomains: YES - Protects all subdomains")
    else:
        issues.append("includeSubDomains: NO - Subdomains remain vulnerable to SSL stripping")
    
    # Check preload
    if directives['preload']:
        score += 20
        good_points.append("preload: YES - Ready for browser preload lists")
    
    # Determine grade
    if score >= 90:
        grade = "A+"
        message = "Excellent HSTS configuration"
    elif score >= 70:
        grade = "A"
        message = "Good HSTS, minor improvements possible"
    elif score >= 50:
        grade = "B"
        message = "Fair HSTS, needs improvement"
    elif score >= 30:
        grade = "C"
        message = "Poor HSTS configuration"
    else:
        grade = "F"
        message = "Missing or critically flawed HSTS"
    
    return score, grade, message, issues, good_points

def check_preload_status(domain):
    """Check if domain is in HSTS preload list (basic check)"""
    
    preload_url = f"https://hstspreload.org/api/v2/status?domain={domain}"
    
    try:
        response = requests.get(preload_url, timeout=5)
        if response.status_code == 200:
            data = response.json()
            if data.get('status') == 'preloaded':
                return True, "Domain is in Chrome HSTS preload list"
            else:
                return False, f"Domain not preloaded. {data.get('message', '')[:100]}"
    except:
        return False, "Could not verify preload status (offline check)"
    
    return False, "Unknown"

def print_report(url, has_hsts, directives, redirect_chain, error):
    """Print formatted report"""
    
    print(f"\n{'='*60}")
    print(f"HSTS CHECKER REPORT")
    print(f"{'='*60}")
    print(f"Target: {url}")
    print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")
    
    # Error case
    if error:
        print(f" ERROR: {error}")
        print("\nPossible causes:")
        print("  - Site may not support HTTPS")
        print("  - Certificate may be invalid/self-signed")
        print("  - Network connectivity issues")
        return
    
    # HSTS Status
    if has_hsts:
        print(" HSTS STATUS: ENABLED")
    else:
        print("HSTS STATUS: DISABLED")
        print("\n WARNING: This site does not use HSTS!")
        print("   Attackers can force HTTP connections and intercept traffic.")
        print("\n   What to do:")
        print("   1. Add to nginx/apache config: add_header Strict-Transport-Security 'max-age=31536000; includeSubDomains; preload' always;")
        print("   2. Test with: curl -I https://yourdomain.com | grep -i strict")
        return
    
    # Redirect Chain
    if len(redirect_chain) > 1:
        print(f"\nREDIRECT CHAIN ({len(redirect_chain)-1} redirects):")
        for i, hop in enumerate(redirect_chain):
            hsts_status = "GOOD" if hop['hsts'] != 'Not present' else "ERROR"
            print(f"   {i+1}. {hop['url']} [{hop['status']}] HSTS: {hsts_status}")
    else:
        print(f"\nREDIRECT CHAIN: No redirects (direct connection)")
    
    # HSTS Directives
    print(f"\n HSTS DIRECTIVES:")
    print(f"   Raw header: {directives['raw']}")
    print(f"   max-age: {directives['max-age']} seconds")
    
    if directives['max-age']:
        days = directives['max-age'] / 86400
        print(f"            ({days:.1f} days)")
    
    print(f"   includeSubDomains: {'YES' if directives['includeSubDomains'] else 'NO'}")
    print(f"   preload: {'YES' if directives['preload'] else 'NO'}")
    
    # Evaluation
    score, grade, message, issues, good_points = evaluate_hsts(directives)
    
    print(f"\n{'='*60}")
    print(f"EVALUATION")
    print(f"{'='*60}")
    print(f"Score: {score}/100")
    print(f"Grade: {grade}")
    print(f"Summary: {message}")
    
    if good_points:
        print(f"\nGOOD:")
        for point in good_points:
            print(f"   - {point}")
    
    if issues:
        print(f"\n ISSUES TO FIX:")
        for issue in issues:
            print(f"   - {issue}")
    
    print(f"\n{'='*60}")
    print(f"PRELOAD STATUS (hstspreload.org)")
    print(f"{'='*60}")
    
    domain = url.split('//')[-1].split('/')[0].split(':')[0]
    is_preloaded, preload_msg = check_preload_status(domain)
    
    if is_preloaded:
        print(f"{preload_msg}")
    else:
        print(f"{preload_msg}")
        if has_hsts and directives['max-age'] and directives['max-age'] >= 31536000 and directives['includeSubDomains']:
            print("\n   To submit for preloading:")
            print(f"   1. Visit: https://hstspreload.org")
            print(f"   2. Enter: {domain}")
            print("   3. Submit for inclusion")

def save_results(url, has_hsts, directives, score, grade, redirect_chain, filename=None):
    """Save results to file"""
    
    if not filename:
        domain = url.split('//')[-1].split('/')[0].split(':')[0]
        filename = f"hsts_scan_{domain}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    
    with open(filename, 'w') as f:
        f.write(f"HSTS SCAN REPORT\n")
        f.write(f"{'='*50}\n")
        f.write(f"Target: {url}\n")
        f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        
        f.write(f"HSTS Enabled: {'YES' if has_hsts else 'NO'}\n")
        
        if has_hsts and directives:
            f.write(f"\nDirectives:\n")
            f.write(f"  Raw: {directives['raw']}\n")
            f.write(f"  max-age: {directives['max-age']}\n")
            f.write(f"  includeSubDomains: {directives['includeSubDomains']}\n")
            f.write(f"  preload: {directives['preload']}\n")
            f.write(f"\nScore: {score}/100\n")
            f.write(f"Grade: {grade}\n")
        
        if redirect_chain:
            f.write(f"\nRedirect Chain:\n")
            for i, hop in enumerate(redirect_chain):
                f.write(f"  {i+1}. {hop['url']} [{hop['status']}]\n")
    
    print(f"\n Results saved to: {filename}")

def main():
    print("\n" + "="*60)
    print(" HSTS CHECKER")
    print("="*60)
    print("\nThis tool checks if a website has proper HSTS (HTTP Strict Transport Security).")
    print("HSTS forces browsers to always use HTTPS, preventing SSL stripping attacks.\n")
    
    # Get URL
    while True:
        url = input("Enter URL (e.g., example.com or https://google.com): ").strip()
        if url:
            break
        print("Please enter a valid URL.\n")
    
    # Options
    print("\nOptions:")
    follow_redirects = input("Follow redirects? (y/n, default y): ").strip().lower()
    follow_redirects = follow_redirects != 'n'
    
    timeout = input("Timeout in seconds (default 10): ").strip()
    timeout = int(timeout) if timeout else 10
    
    save_choice = input("Save results to file? (y/n, default y): ").strip().lower()
    save_results_flag = save_choice != 'n'
    
    # Verbose option for redirect chain
    show_redirects = input("Show full redirect chain? (y/n, default y): ").strip().lower()
    show_redirects = show_redirects != 'n'
    
    print("\n" + "="*60)
    print(" SCANNING...")
    print("="*60)
    
    # Run check
    has_hsts, directives, redirect_chain, error = check_hsts(url, timeout, follow_redirects)
    
    # Print report
    print_report(url, has_hsts, directives if has_hsts else None, 
                 redirect_chain if show_redirects else [], error)
    
    # Save if requested
    if save_results_flag and not error:
        if has_hsts and directives:
            score, grade, _, _, _ = evaluate_hsts(directives)
            save_results(url, has_hsts, directives, score, grade, 
                        redirect_chain if show_redirects else [])
        else:
            save_results(url, has_hsts, None, 0, "F", 
                        redirect_chain if show_redirects else [])
    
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