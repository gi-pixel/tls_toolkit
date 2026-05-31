#!/usr/bin/env python3
"""
Certificate Expiry Monitor
Checks SSL/TLS certificate expiration dates and alerts before expiry
"""

import ssl
import socket
import sys
from datetime import datetime, timedelta
import json
import smtplib
import argparse
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

def get_certificate(hostname, port=443, timeout=10):
    """
    Retrieve SSL certificate from server
    Returns: certificate dict or None
    """
    
    try:
        context = ssl.create_default_context()
        
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                return cert
                
    except socket.timeout:
        return None, "Connection timeout"
    except socket.gaierror:
        return None, "DNS resolution failed"
    except ssl.SSLError as e:
        return None, f"SSL error: {str(e)[:100]}"
    except ConnectionRefusedError:
        return None, "Connection refused (port may be closed)"
    except Exception as e:
        return None, f"Error: {str(e)[:100]}"

def parse_certificate(cert):
    """Parse certificate and extract important information"""
    
    if not cert:
        return None
    
    subject = {}
    for item in cert.get('subject', []):
        for key, value in item:
            subject[key] = value
    
    issuer = {}
    for item in cert.get('issuer', []):
        for key, value in item:
            issuer[key] = value
    
    not_before = datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
    
    now = datetime.now()
    days_until_expiry = (not_after - now).days
    is_expired = days_until_expiry < 0
    
    expires_soon = 0 < days_until_expiry <= 30
    
    san = []
    for item in cert.get('subjectAltName', []):
        if item[0] == 'DNS':
            san.append(item[1])
    
    version = cert.get('version', 'Unknown')
    
    serial = cert.get('serialNumber', 'Unknown')
    
    return {
        'subject': subject,
        'issuer': issuer,
        'not_before': not_before,
        'not_after': not_after,
        'days_until_expiry': days_until_expiry,
        'is_expired': is_expired,
        'expires_soon': expires_soon,
        'san': san,
        'version': version,
        'serial': serial
    }

def get_security_grade(parsed_cert):
    """Assign security grade based on certificate characteristics"""
    
    score = 100
    issues = []
    
    if parsed_cert['is_expired']:
        score -= 100
        issues.append("CERTIFICATE EXPIRED - CRITICAL")
    elif parsed_cert['days_until_expiry'] < 7:
        score -= 50
        issues.append(f"Expires in {parsed_cert['days_until_expiry']} days - URGENT")
    elif parsed_cert['days_until_expiry'] < 30:
        score -= 20
        issues.append(f"Expires in {parsed_cert['days_until_expiry']} days - Renew soon")
    elif parsed_cert['days_until_expiry'] < 90:
        score -= 10
        issues.append(f"Expires in {parsed_cert['days_until_expiry']} days - Plan renewal")
    

    if 'RSA' in str(parsed_cert['subject']):
        issues.append("Consider upgrading to ECC for better performance")
    

    if score >= 95:
        grade = "A+"
        message = "Excellent - Certificate healthy"
    elif score >= 90:
        grade = "A"
        message = "Good certificate configuration"
    elif score >= 80:
        grade = "B"
        message = "Fair - Consider renewal soon"
    elif score >= 70:
        grade = "C"
        message = "Poor - Certificate needs attention"
    elif score >= 50:
        grade = "D"
        message = "Bad - Certificate expiring very soon"
    else:
        grade = "F"
        message = "CRITICAL - Certificate expired or invalid"
    
    return score, grade, message, issues

def format_certificate_info(parsed_cert):
    """Format certificate info for display"""
    
    if not parsed_cert:
        return "No certificate data available"
    
    lines = []
    lines.append(f"\nCERTIFICATE INFORMATION")
    lines.append(f"{'='*50}")
    

    cn = parsed_cert['subject'].get('commonName', 'Unknown')
    lines.append(f"Common Name (CN): {cn}")
    
    org = parsed_cert['subject'].get('organizationName', 'N/A')
    lines.append(f"Organization: {org}")
    
    issuer_cn = parsed_cert['issuer'].get('commonName', 'Unknown')
    lines.append(f"Issuer: {issuer_cn}")
    
    lines.append(f"\nVALIDITY")
    lines.append(f"Not Before: {parsed_cert['not_before'].strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"Not After:  {parsed_cert['not_after'].strftime('%Y-%m-%d %H:%M:%S')}")
    
    if parsed_cert['is_expired']:
        lines.append(f"STATUS: EXPIRED on {parsed_cert['not_after'].strftime('%Y-%m-%d')}")
    else:
        days = parsed_cert['days_until_expiry']
        if days <= 30:
            lines.append(f"STATUS: Expires in {days} days")
        else:
            lines.append(f" STATUS: Valid for {days} days")
    
    if parsed_cert['san']:
        lines.append(f"\n SUBJECT ALTERNATIVE NAMES")
        for name in parsed_cert['san'][:5]:  
            lines.append(f"   - {name}")
        if len(parsed_cert['san']) > 5:
            lines.append(f"   ... and {len(parsed_cert['san']) - 5} more")
    
    lines.append(f"\n🔧 TECHNICAL DETAILS")
    lines.append(f"Version: {parsed_cert['version']}")
    lines.append(f"Serial: {parsed_cert['serial'][:20]}...")
    
    return '\n'.join(lines)

def send_alert(hostname, parsed_cert, email_config):
    """Send email alert for expiring certificates"""
    
    if not email_config:
        return False
    
    subject = f" SSL Certificate Alert: {hostname}"
    
    if parsed_cert['is_expired']:
        subject = f"CRITICAL: SSL Certificate EXPIRED - {hostname}"
        body = f"The SSL certificate for {hostname} has EXPIRED on {parsed_cert['not_after'].strftime('%Y-%m-%d')}\n\nImmediate action required!"
    elif parsed_cert['days_until_expiry'] <= 7:
        body = f"The SSL certificate for {hostname} expires in {parsed_cert['days_until_expiry']} days on {parsed_cert['not_after'].strftime('%Y-%m-%d')}\n\nURGENT: Renew immediately!"
    else:
        body = f"The SSL certificate for {hostname} expires in {parsed_cert['days_until_expiry']} days on {parsed_cert['not_after'].strftime('%Y-%m-%d')}\n\nPlan renewal soon."
    
    try:
        msg = MIMEMultipart()
        msg['From'] = email_config['from_email']
        msg['To'] = email_config['to_email']
        msg['Subject'] = subject
        
        msg.attach(MIMEText(body, 'plain'))
        
        server = smtplib.SMTP(email_config['smtp_server'], email_config['smtp_port'])
        server.starttls()
        server.login(email_config['username'], email_config['password'])
        server.send_message(msg)
        server.quit()
        
        return True
    except Exception as e:
        print(f"Email failed: {e}")
        return False

def save_results(hostname, port, parsed_cert, score, grade, filename=None):
    """Save results to JSON file"""
    
    if not filename:
        filename = f"cert_monitor_{hostname}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    
    if parsed_cert:
        data = {
            'hostname': hostname,
            'port': port,
            'scan_time': datetime.now().isoformat(),
            'certificate': {
                'subject': str(parsed_cert['subject']),
                'issuer': str(parsed_cert['issuer']),
                'not_before': parsed_cert['not_before'].isoformat(),
                'not_after': parsed_cert['not_after'].isoformat(),
                'days_until_expiry': parsed_cert['days_until_expiry'],
                'is_expired': parsed_cert['is_expired'],
                'expires_soon': parsed_cert['expires_soon'],
                'san': parsed_cert['san']
            },
            'security_score': score,
            'security_grade': grade
        }
    else:
        data = {
            'hostname': hostname,
            'port': port,
            'scan_time': datetime.now().isoformat(),
            'error': 'Could not retrieve certificate'
        }
    
    with open(filename, 'w') as f:
        json.dump(data, f, indent=2)
    
    print(f"\n Results saved to: {filename}")

def interactive_mode():
    """Run in interactive mode"""
    
    print("\n" + "="*60)
    print(" CERTIFICATE EXPIRY MONITOR")
    print("="*60)
    print("\nThis tool checks SSL/TLS certificate expiration dates.")
    print("Use it to monitor your own certificates and get alerts.\n")
    

    while True:
        hostname = input("Enter hostname (e.g., example.com): ").strip()
        if hostname:
            break
        print("Please enter a valid hostname.\n")
    
    port_input = input("Enter port (default 443): ").strip()
    port = int(port_input) if port_input else 443
    
    timeout_input = input("Timeout in seconds (default 10): ").strip()
    timeout = int(timeout_input) if timeout_input else 10
    
    save_choice = input("Save results to JSON? (y/n, default y): ").strip().lower()
    save_results_flag = save_choice != 'n'
    
    print("\nConfigure email alerts for expiring certificates (optional)")
    email_alerts = input("Enable email alerts? (y/n, default n): ").strip().lower() == 'y'
    
    email_config = None
    if email_alerts:
        print("\nEmail Configuration:")
        from_email = input("From email address: ").strip()
        to_email = input("To email address: ").strip()
        smtp_server = input("SMTP server (e.g., smtp.gmail.com): ").strip()
        smtp_port = int(input("SMTP port (default 587): ").strip() or "587")
        username = input("SMTP username: ").strip()
        password = input("SMTP password: ").strip()
        
        email_config = {
            'from_email': from_email,
            'to_email': to_email,
            'smtp_server': smtp_server,
            'smtp_port': smtp_port,
            'username': username,
            'password': password
        }
    
    print("\n" + "="*60)
    print(" FETCHING CERTIFICATE...")
    print("="*60)
    
    cert = get_certificate(hostname, port, timeout)
    
    if isinstance(cert, tuple) and len(cert) == 2 and cert[1]:
        print(f"\n ERROR: {cert[1]}")
        return
    
    if not cert:
        print("\nERROR: Could not retrieve certificate")
        return
    
    parsed_cert = parse_certificate(cert)
    
    if not parsed_cert:
        print("\nERROR: Could not parse certificate")
        return
    
    print(format_certificate_info(parsed_cert))
    
    score, grade, message, issues = get_security_grade(parsed_cert)
    
    print(f"\n{'='*60}")
    print(" SECURITY ASSESSMENT")
    print(f"{'='*60}")
    print(f"Score: {score}/100")
    print(f"Grade: {grade}")
    print(f"Summary: {message}")
    
    if issues:
        print(f"\n ISSUES:")
        for issue in issues:
            print(f"   - {issue}")
    
    if email_config and (parsed_cert['expires_soon'] or parsed_cert['is_expired']):
        if send_alert(hostname, parsed_cert, email_config):
            print("\nEmail alert sent successfully")
        else:
            print("\n Email alert failed")
    
    if save_results_flag:
        save_results(hostname, port, parsed_cert, score, grade)
    
    print("\nScan complete!")

def main():
    if len(sys.argv) == 1:
        interactive_mode()
    else:
        parser = argparse.ArgumentParser(description="SSL Certificate Expiry Monitor")
        parser.add_argument("-u", "--url", required=True, help="Hostname to check")
        parser.add_argument("-p", "--port", type=int, default=443, help="Port (default: 443)")
        parser.add_argument("-t", "--timeout", type=int, default=10, help="Timeout in seconds")
        parser.add_argument("-o", "--output", help="Save results to JSON file")
        parser.add_argument("--alert-days", type=int, default=30, help="Alert if expires within N days")
        
        args = parser.parse_args()
        
        cert = get_certificate(args.url, args.port, args.timeout)
        
        if not cert:
            print(f"ERROR: Could not retrieve certificate for {args.url}")
            sys.exit(1)
        
        parsed_cert = parse_certificate(cert)
        
        if parsed_cert and not parsed_cert['is_expired']:
            days = parsed_cert['days_until_expiry']
            print(f"{args.url}: {days} days until expiry")
            
            if days <= args.alert_days:
                print(f"ALERT: Certificate expires in {days} days")
                sys.exit(2)  
            sys.exit(0)  
        elif parsed_cert and parsed_cert['is_expired']:
            print(f"ALERT: Certificate for {args.url} has EXPIRED")
            sys.exit(3) 
        else:
            sys.exit(1) 

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Monitor interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        sys.exit(1)