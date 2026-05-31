#!/usr/bin/env python3
import ssl
import socket
from datetime import datetime

def inspect_certificate(hostname, port=443):
    context = ssl.create_default_context()
    
    with socket.create_connection((hostname, port), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert()
            
            print(f"\n Certificate for: {hostname}")
            print(f"{'='*50}")
            
            issuer = dict(x[0] for x in cert['issuer'])
            print(f"Issuer (CA): {issuer.get('organizationName', 'N/A')} - {issuer.get('commonName', 'N/A')}")
            
            subject = dict(x[0] for x in cert['subject'])
            print(f"Common Name (CN): {subject.get('commonName', 'N/A')}")
            
            expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
            days_left = (expiry_date - datetime.now()).days
            print(f"Expires: {expiry_date.strftime('%Y-%m-%d')} (in {days_left} days)")
            
            san = [item[1] for item in cert.get('subjectAltName', [])]
            if san:
                print(f"SANs: {', '.join(san[:3])}{'...' if len(san) > 3 else ''}")

if __name__ == "__main__":
    inspect_certificate("api.github.com")