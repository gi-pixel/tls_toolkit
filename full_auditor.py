#!/usr/bin/env python3
"""
Full TLS Auditor - Complete TLS/SSL Security Assessment Tool
Combines version scanning, cipher enumeration, HSTS checking, and certificate analysis
"""

import ssl
import socket
import sys
import subprocess
import json
import re
from datetime import datetime
from urllib.parse import urlparse
import requests
import argparse

class TLSAuditor:
    def __init__(self, target, port=443, timeout=10, verbose=False):
        self.target = target
        self.port = port
        self.timeout = timeout
        self.verbose = verbose
        self.results = {
            'target': target,
            'port': port,
            'timestamp': datetime.now().isoformat(),
            'tls_versions': {},
            'ciphers': {'accepted': [], 'rejected': [], 'total_tested': 0},
            'hsts': {'enabled': False, 'directives': None},
            'certificate': {},
            'vulnerabilities': {},
            'security_score': 0,
            'grade': 'F',
            'recommendations': []
        }
    
    def log(self, message, level="INFO"):
        """Log message if verbose mode is enabled"""
        if self.verbose:
            print(f"[{level}] {message}")
    
    def check_tls_version(self, version):
        """Check if specific TLS version is supported"""
        version_map = {
            '1.0': {'min': ssl.TLSVersion.TLSv1, 'max': ssl.TLSVersion.TLSv1, 'name': 'TLS 1.0'},
            '1.1': {'min': ssl.TLSVersion.TLSv1_1, 'max': ssl.TLSVersion.TLSv1_1, 'name': 'TLS 1.1'},
            '1.2': {'min': ssl.TLSVersion.TLSv1_2, 'max': ssl.TLSVersion.TLSv1_2, 'name': 'TLS 1.2'},
            '1.3': {'min': ssl.TLSVersion.TLSv1_3, 'max': ssl.TLSVersion.TLSv1_3, 'name': 'TLS 1.3'}
        }
        
        if version not in version_map:
            return False, None
        
        config = version_map[version]
        
        try:
            context = ssl.create_default_context()
            context.minimum_version = config['min']
            context.maximum_version = config['max']
            
            with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    negotiated = ssock.version()
                    return True, negotiated
        except:
            return False, None
    
    def scan_tls_versions(self):
        """Scan all TLS versions"""
        print("\n" + "="*60)
        print(" SCANNING TLS VERSIONS")
        print("="*60)
        
        versions = ['1.0', '1.1', '1.2', '1.3']
        
        for version in versions:
            print(f"Testing TLS {version}...", end=" ", flush=True)
            supported, negotiated = self.check_tls_version(version)
            
            self.results['tls_versions'][version] = {
                'supported': supported,
                'negotiated': negotiated if supported else None
            }
            
            if supported:
                print(f"✓ SUPPORTED (negotiated: {negotiated})")
            else:
                print(f"✗ NOT SUPPORTED")
        
        score_before = len(self.results['recommendations'])
        
        if self.results['tls_versions']['1.0']['supported']:
            self.results['recommendations'].append("DISABLE TLS 1.0 - Deprecated and insecure (POODLE attack)")
        
        if self.results['tls_versions']['1.1']['supported']:
            self.results['recommendations'].append("DISABLE TLS 1.1 - Deprecated, upgrade to 1.2 or 1.3")
        
        if not self.results['tls_versions']['1.2']['supported']:
            self.results['recommendations'].append("ENABLE TLS 1.2 - Minimum required for compliance (PCI DSS)")
        
        if not self.results['tls_versions']['1.3']['supported']:
            self.results['recommendations'].append("ENABLE TLS 1.3 - Latest standard with better security and performance")
        
        if len(self.results['recommendations']) > score_before:
            self.log(f"Found {len(self.results['recommendations']) - score_before} TLS version issues", "WARNING")
    
    def check_ciphers(self, max_ciphers=50):
        """Check supported ciphers using openssl"""
        print("\n" + "="*60)
        print(" SCANNING CIPHER SUITES")
        print("="*60)
        
        try:
            subprocess.run(["openssl", "version"], capture_output=True, check=True)
        except:
            print("⚠️  OpenSSL not found. Skipping cipher scan.")
            self.results['recommendations'].append("Install openssl for detailed cipher analysis")
            return
        
        try:
            result = subprocess.run(
                ["openssl", "ciphers", "-tls1_2", "ALL:COMPLEMENTOFALL"],
                capture_output=True, text=True, timeout=10
            )
            ciphers = result.stdout.strip().split(":")[:max_ciphers]
        except:
            print("  Could not retrieve cipher list")
            return
        
        print(f"Testing {len(ciphers)} ciphers (this may take a moment)...\n")
        
        accepted = []
        rejected = []
        
        for i, cipher in enumerate(ciphers, 1):
            print(f"[{i}/{len(ciphers)}] Testing: {cipher[:40]}...", end=" ", flush=True)
            
            cmd = f"openssl s_client -connect {self.target}:{self.port} -cipher {cipher} -tls1_2 2>&1"
            
            try:
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=3)
                
                if "ServerHello" in result.stdout and "Cipher is" in result.stdout:
                    print("✓ ACCEPTED")
                    accepted.append(cipher)
                else:
                    print("✗ REJECTED")
                    rejected.append(cipher)
            except subprocess.TimeoutExpired:
                print("✗ TIMEOUT")
                rejected.append(cipher)
            except:
                print("✗ ERROR")
                rejected.append(cipher)
        
        self.results['ciphers']['accepted'] = accepted
        self.results['ciphers']['rejected'] = rejected[:20]  
        self.results['ciphers']['total_tested'] = len(ciphers)
        
        print(f"\n✓ Accepted: {len(accepted)} ciphers")
        print(f"✗ Rejected: {len(rejected)} ciphers")
        
        weak_ciphers = ['3DES', 'RC4', 'DES', 'NULL', 'EXPORT', 'MD5']
        found_weak = []
        
        for cipher in accepted:
            for weak in weak_ciphers:
                if weak in cipher:
                    found_weak.append(cipher)
                    break
        
        if found_weak:
            self.results['recommendations'].append(f"REMOVE weak ciphers: {', '.join(found_weak[:3])}")
            print(f"\nWARNING: {len(found_weak)} weak ciphers detected")
    
    def check_hsts(self):
        """Check HSTS headers"""
        print("\n" + "="*60)
        print(" CHECKING HSTS")
        print("="*60)
        
        url = f"https://{self.target}"
        
        try:
            response = requests.get(url, timeout=self.timeout, verify=True, allow_redirects=True)
            hsts_header = response.headers.get('Strict-Transport-Security', '')
            
            if hsts_header:
                self.results['hsts']['enabled'] = True
                self.results['hsts']['directives'] = hsts_header
                print("✓ HSTS is ENABLED")
                print(f"  Header: {hsts_header}")
                
                if 'max-age=' in hsts_header:
                    import re
                    max_age = re.search(r'max-age=(\d+)', hsts_header)
                    if max_age:
                        days = int(max_age.group(1)) / 86400
                        if days < 365:
                            self.results['recommendations'].append(f"HSTS max-age is {days:.0f} days (< 365 days) - Increase to 1 year minimum")
                        print(f"  max-age: {days:.0f} days")
                
                if 'includeSubDomains' not in hsts_header:
                    self.results['recommendations'].append("Add includeSubDomains to HSTS to protect all subdomains")
                else:
                    print("  includeSubDomains: YES")
                
                if 'preload' not in hsts_header:
                    self.results['recommendations'].append("Add preload directive and submit to hstspreload.org")
                else:
                    print("  preload: YES")
            else:
                self.results['hsts']['enabled'] = False
                print(" HSTS is DISABLED")
                self.results['recommendations'].append("Enable HSTS to prevent SSL stripping attacks")
        
        except Exception as e:
            print(f"Could not check HSTS: {str(e)[:50]}")
            self.results['recommendations'].append("Configure HTTPS properly to enable HSTS")
    
    def check_certificate(self):
        """Check SSL certificate"""
        print("\n" + "="*60)
        print(" ANALYZING CERTIFICATE")
        print("="*60)
        
        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.target, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cert = ssock.getpeercert()
                    
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    not_before = datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
                    days_left = (not_after - datetime.now()).days
                    
                    self.results['certificate'] = {
                        'subject': dict(cert.get('subject', [])[0]),
                        'issuer': dict(cert.get('issuer', [])[0]),
                        'not_before': not_before.isoformat(),
                        'not_after': not_after.isoformat(),
                        'days_until_expiry': days_left,
                        'expired': days_left < 0,
                        'expires_soon': 0 < days_left <= 30,
                        'san': cert.get('subjectAltName', [])
                    }
                    
                    cn = dict(cert.get('subject', [])[0]).get('commonName', 'Unknown')
                    issuer = dict(cert.get('issuer', [])[0]).get('commonName', 'Unknown')
                    
                    print(f"Common Name: {cn}")
                    print(f"Issuer: {issuer}")
                    print(f"Expires: {not_after.strftime('%Y-%m-%d')}")
                    
                    if days_left < 0:
                        print(f"STATUS: EXPIRED on {not_after.strftime('%Y-%m-%d')}")
                        self.results['recommendations'].append("RENEW CERTIFICATE - Currently expired")
                    elif days_left <= 30:
                        print(f"STATUS: Expires in {days_left} days")
                        self.results['recommendations'].append(f"RENEW CERTIFICATE - Expires in {days_left} days")
                    else:
                        print(f"✓ STATUS: Valid for {days_left} days")
                    
                    san_list = [item[1] for item in cert.get('subjectAltName', []) if item[0] == 'DNS']
                    if san_list:
                        print(f"Subject Alternative Names: {', '.join(san_list[:3])}")
                        if len(san_list) > 3:
                            print(f"  ... and {len(san_list)-3} more")
        
        except Exception as e:
            print(f" Could not retrieve certificate: {str(e)[:100]}")
            self.results['recommendations'].append("Fix SSL certificate configuration")
    
    def check_vulnerabilities(self):
        """Check for known TLS vulnerabilities (simplified)"""
        print("\n" + "="*60)
        print(" CHECKING VULNERABILITIES")
        print("="*60)
        
        vulns = {
            'POODLE': False,
            'BEAST': False,
            'Heartbleed': False,
            'CRIME': False,
            'FREAK': False,
            'LOGJAM': False,
            'SWEET32': False
        }
        
        if self.results['tls_versions'].get('1.0', {}).get('supported', False):
            vulns['POODLE'] = True
            print("POODLE: TLS 1.0 is enabled (vulnerable)")
            self.results['recommendations'].append("Disable TLS 1.0 to fix POODLE")
        
        if self.results['tls_versions'].get('1.0', {}).get('supported', False):
            vulns['BEAST'] = True
            print(" BEAST: TLS 1.0 is enabled")
            self.results['recommendations'].append("Disable TLS 1.0 to fix BEAST")
        
        for cipher in self.results['ciphers']['accepted']:
            if '3DES' in cipher or 'DES' in cipher:
                vulns['SWEET32'] = True
                print(" SWEET32: 3DES/DES ciphers detected")
                self.results['recommendations'].append("Remove 3DES/DES ciphers to fix SWEET32")
                break
        

        vulns['CRIME'] = False
        
        
        if not any(vulns.values()):
            print("✓ No common TLS vulnerabilities detected")
        
        self.results['vulnerabilities'] = vulns
    
    def calculate_grade(self):
        """Calculate final security grade"""
        print("\n" + "="*60)
        print(" CALCULATING GRADE")
        print("="*60)
        
        score = 100
        
        if self.results['tls_versions'].get('1.0', {}).get('supported', False):
            score -= 30
        if self.results['tls_versions'].get('1.1', {}).get('supported', False):
            score -= 20
        
        if not self.results['tls_versions'].get('1.2', {}).get('supported', False):
            score -= 25
        if not self.results['tls_versions'].get('1.3', {}).get('supported', False):
            score -= 15
        
        if not self.results['hsts']['enabled']:
            score -= 15
        
        cert = self.results['certificate']
        if cert.get('expired', False):
            score -= 50
        elif cert.get('expires_soon', False):
            score -= 15
        
        weak_count = sum(1 for c in self.results['ciphers']['accepted'] 
                        if any(w in c for w in ['3DES', 'RC4', 'DES', 'MD5']))
        if weak_count > 0:
            score -= min(20, weak_count * 2)
        
        score = max(0, score)
        self.results['security_score'] = score
        
        if score >= 95:
            grade = "A+"
            message = "Excellent - Perfect TLS configuration"
        elif score >= 90:
            grade = "A"
            message = "Very good - Minor improvements possible"
        elif score >= 80:
            grade = "B"
            message = "Good - Some issues to address"
        elif score >= 70:
            grade = "C"
            message = "Fair - Significant improvements needed"
        elif score >= 50:
            grade = "D"
            message = "Poor - Critical issues present"
        else:
            grade = "F"
            message = "FAIL - Immediate action required"
        
        self.results['grade'] = grade
        
        print(f"Score: {score}/100")
        print(f"Grade: {grade}")
        print(f"Summary: {message}")
    
    def print_summary(self):
        """Print final summary"""
        print("\n" + "="*60)
        print(" FINAL REPORT")
        print("="*60)
        print(f"Target: {self.target}:{self.port}")
        print(f"Scan Time: {self.results['timestamp']}")
        print(f"Grade: {self.results['grade']} ({self.results['security_score']}/100)")
        
        print(f"\n{'='*60}")
        print(" RECOMMENDATIONS")
        print("="*60)
        
        if self.results['recommendations']:
            for i, rec in enumerate(self.results['recommendations'], 1):
                print(f"{i}. {rec}")
        else:
            print("✓ No recommendations - Configuration is optimal")
    
    def save_results(self, format='json'):
        """Save results to file"""
        filename = f"tls_audit_{self.target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        if format == 'json':
            filename += '.json'
            with open(filename, 'w') as f:
                json_results = self.results.copy()
                json_results['certificate']['not_before'] = str(json_results['certificate'].get('not_before', ''))
                json_results['certificate']['not_after'] = str(json_results['certificate'].get('not_after', ''))
                json.dump(json_results, f, indent=2, default=str)
            print(f"\nResults saved to: {filename}")
        
        elif format == 'txt':
            filename += '.txt'
            with open(filename, 'w') as f:
                f.write(f"TLS AUDIT REPORT\n")
                f.write(f"{'='*50}\n")
                f.write(f"Target: {self.target}:{self.port}\n")
                f.write(f"Date: {self.results['timestamp']}\n")
                f.write(f"Grade: {self.results['grade']}\n\n")
                f.write(f"Recommendations:\n")
                for rec in self.results['recommendations']:
                    f.write(f"  - {rec}\n")
            print(f"\n Results saved to: {filename}")
    
    def run_full_audit(self):
        """Run all checks"""
        print("\n" + 60)
        print(" FULL TLS SECURITY AUDIT")
        print(60)
        print(f"Target: {self.target}:{self.port}")
        print(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        self.scan_tls_versions()
        self.check_ciphers()
        self.check_hsts()
        self.check_certificate()
        self.check_vulnerabilities()
        self.calculate_grade()
        self.print_summary()
        
        return self.results

def interactive():
    """Interactive mode"""
    print("\n" + "="*60)
    print(" TLS COMPLETE AUDITOR - Professional Edition")
    print(60)
    print("\nThis tool performs a comprehensive TLS/SSL security audit.")
    print("Use only on servers you own or have permission to test.\n")
    
    while True:
        target = input("Enter target (hostname or IP): ").strip()
        if target:
            break
        print("Please enter a valid target.\n")
    
    port_input = input("Enter port (default 443): ").strip()
    port = int(port_input) if port_input else 443
    
    timeout_input = input("Timeout in seconds (default 10): ").strip()
    timeout = int(timeout_input) if timeout_input else 10
    
    verbose = input("Verbose output? (y/n, default n): ").strip().lower() == 'y'
    
    max_ciphers = input("Max ciphers to test (default 50, 0 for all): ").strip()
    max_ciphers = int(max_ciphers) if max_ciphers and max_ciphers != '0' else 50
    if max_ciphers == 0:
        max_ciphers = None
    
    save_format = input("Save results? (json/txt/none, default json): ").strip().lower()
    if save_format not in ['json', 'txt', 'none']:
        save_format = 'json'
    
    auditor = TLSAuditor(target, port, timeout, verbose)
    
    if max_ciphers:
        original_check_ciphers = auditor.check_ciphers
        def limited_check_ciphers():
            return original_check_ciphers(max_ciphers)
        auditor.check_ciphers = limited_check_ciphers.__get__(auditor)
    
    results = auditor.run_full_audit()
    
    if save_format != 'none':
        auditor.save_results(save_format)
    
    print("\nAudit complete!")

def main():
    if len(sys.argv) == 1:
        interactive()
    else:

        parser = argparse.ArgumentParser(description="Full TLS Security Auditor")
        parser.add_argument("-u", "--url", required=True, help="Target hostname or IP")
        parser.add_argument("-p", "--port", type=int, default=443, help="Port (default: 443)")
        parser.add_argument("-t", "--timeout", type=int, default=10, help="Timeout in seconds")
        parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
        parser.add_argument("-o", "--output", choices=['json', 'txt'], default='json', help="Output format")
        parser.add_argument("--max-ciphers", type=int, default=50, help="Max ciphers to test (0 for all)")
        
        args = parser.parse_args()
        
        auditor = TLSAuditor(args.url, args.port, args.timeout, args.verbose)
        
        if args.max_ciphers:
            max_ciphers = args.max_ciphers if args.max_ciphers > 0 else None
            original_check_ciphers = auditor.check_ciphers
            def limited_check_ciphers():
                return original_check_ciphers(max_ciphers)
            auditor.check_ciphers = limited_check_ciphers.__get__(auditor)
        
        results = auditor.run_full_audit()
        
        if args.output:
            auditor.save_results(args.output)
        
        if auditor.results['security_score'] < 50:
            sys.exit(1) 
        elif auditor.results['security_score'] < 80:
            sys.exit(2)  
        else:
            sys.exit(0)  
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Audit interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        sys.exit(1)