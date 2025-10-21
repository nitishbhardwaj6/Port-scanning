import socket
import threading
import time
from datetime import datetime
import sys
import re

class AdvancedPortScanner:
    def __init__(self, timeout=3):
        self.timeout = timeout
        self.open_ports = []
        self.scanned_ports = 0
        self.total_ports = 0
        self.target = ""
        
    def get_security_assessment(self, port):
        """Assess security risk of open ports"""
        high_risk_ports = {
            21: "FTP - Plain text credentials, use SFTP/FTPS",
            23: "Telnet - Plain text credentials, use SSH",
            135: "RPC - Known vulnerabilities, restrict access",
            139: "NetBIOS - Information disclosure risk",
            445: "SMB - Target for ransomware attacks, keep patched",
            1433: "SQL Server - Strong passwords required",
            1434: "SQL Browser - Disable if not needed",
            3389: "RDP - Target for brute force attacks, use VPN",
            5900: "VNC - Plain text by default, use encryption",
            6379: "Redis - Often misconfigured without authentication"
        }
        
        medium_risk_ports = {
            22: "SSH - Secure but can be brute forced",
            25: "SMTP - Can be used for spam if misconfigured",
            53: "DNS - Can be used for amplification attacks",
            110: "POP3 - Use POP3S with encryption",
            143: "IMAP - Use IMAPS with encryption",
            993: "IMAPS - Generally secure",
            995: "POP3S - Generally secure",
            3306: "MySQL - Strong passwords required",
            5432: "PostgreSQL - Strong passwords required"
        }
        
        low_risk_ports = {
            80: "HTTP - Generally safe but use HTTPS",
            443: "HTTPS - Secure web traffic",
            3000: "Development - Usually safe in dev environment",
            5000: "Development - Usually safe in dev environment",
            8000: "Development - Usually safe in dev environment",
            8080: "Development/Proxy - Usually safe"
        }
        
        if port in high_risk_ports:
            return "🔴 HIGH RISK", high_risk_ports[port]
        elif port in medium_risk_ports:
            return "🟡 MEDIUM RISK", medium_risk_ports[port]
        elif port in low_risk_ports:
            return "🟢 LOW RISK", low_risk_ports[port]
        else:
            return "⚪ UNKNOWN RISK", "Unknown service - assess manually"
    
    def get_service_details(self, port):
        """Get detailed service information"""
        service_info = {
            # System Ports
            21: "FTP (File Transfer Protocol) - File transfers",
            22: "SSH (Secure Shell) - Secure remote access",
            23: "Telnet - Remote administration (insecure)",
            25: "SMTP (Simple Mail Transfer) - Email sending",
            53: "DNS (Domain Name System) - Domain resolution",
            80: "HTTP (Hypertext Transfer) - Web traffic",
            110: "POP3 (Post Office Protocol) - Email retrieval",
            135: "RPC Endpoint Mapper - Windows services",
            139: "NetBIOS Session Service - File sharing",
            143: "IMAP (Internet Message Access) - Email",
            443: "HTTPS (HTTP Secure) - Encrypted web traffic",
            445: "SMB over TCP - Windows file/printer sharing",
            993: "IMAPS (Secure IMAP) - Encrypted email",
            995: "POP3S (Secure POP3) - Encrypted email",
            
            # Database Ports
            1433: "Microsoft SQL Server - Database",
            1434: "SQL Server Browser - Database discovery",
            3306: "MySQL - Database service",
            5432: "PostgreSQL - Database service",
            27017: "MongoDB - NoSQL database",
            6379: "Redis - In-memory database",
            
            # Remote Access
            3389: "RDP (Remote Desktop) - Windows remote access",
            5900: "VNC (Virtual Network Computing) - Remote control",
            
            # Development Ports
            3000: "Node.js/React - Development server",
            4200: "Angular - Development server",
            5000: "Flask/Python - Development server",
            8000: "Django/Python - Development server",
            8080: "Tomcat/Proxy - Web server/development",
            8443: "HTTPS Alternative - Secure web",
            9000: "PHP/Web - Development server"
        }
        return service_info.get(port, "Custom or unknown service")
    
    def scan_port(self, port):
        """Scan a single port with detailed analysis"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.target, port))
            
            if result == 0:
                # Port is open - gather detailed information
                service_info = self.get_service_details(port)
                risk_level, risk_details = self.get_security_assessment(port)
                banner = self.get_banner(sock, port)
                
                self.open_ports.append({
                    'port': port,
                    'service': service_info,
                    'risk': risk_level,
                    'risk_details': risk_details,
                    'banner': banner
                })
                
                # Display immediate results
                self.display_port_result(port, service_info, risk_level, banner)
            
            sock.close()
        except Exception as e:
            pass
        
        self.scanned_ports += 1
        self.print_progress()
    
    def get_banner(self, sock, port):
        """Try to grab service banner"""
        try:
            if port == 80 or port == 8080 or port == 8443:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                response = sock.recv(1024).decode('utf-8', errors='ignore')
                return self.parse_http_response(response)
            elif port == 22:
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
                return banner.strip() if banner else "SSH Service"
            elif port == 21:
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
                return banner.strip() if banner else "FTP Service"
            else:
                sock.settimeout(2)
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
                return banner.strip() if banner else None
        except:
            return None
    
    def parse_http_response(self, response):
        """Parse HTTP response for server info"""
        lines = response.split('\n')
        for line in lines:
            if line.lower().startswith('server:'):
                return line.strip()
        return "HTTP Service (No Server Banner)"
    
    def display_port_result(self, port, service, risk, banner):
        """Display individual port results"""
        print(f"\n{'='*60}")
        print(f" PORT {port} OPEN")
        print(f"{'='*60}")
        print(f" Status: {risk}")
        print(f" Service: {service}")
        if banner:
            print(f" Banner: {banner}")
        print(f" Recommendation: {self.get_recommendation(port, risk)}")
    
    def get_recommendation(self, port, risk):
        """Get security recommendations"""
        recommendations = {
            21: "Use SFTP/FTPS instead of FTP",
            22: "Use key-based authentication, disable root login",
            23: "Disable Telnet, use SSH instead",
            135: "Restrict to trusted networks only",
            445: "Keep system updated, use SMB signing",
            3389: "Use VPN, enable Network Level Authentication",
            80: "Redirect to HTTPS (port 443)",
            1433: "Use strong passwords, enable encryption"
        }
        return recommendations.get(port, "Ensure proper authentication and keep service updated")
    
    def print_progress(self):
        """Print scanning progress"""
        if self.total_ports > 0:
            progress = (self.scanned_ports / self.total_ports) * 100
            sys.stdout.write(f"\r📈 Progress: {self.scanned_ports}/{self.total_ports} ports ({progress:.1f}%)")
            sys.stdout.flush()
    
    def scan_ports(self, ports):
        """Main scanning function"""
        self.total_ports = len(ports)
        
        print(f"\n Starting scan on: {self.target}")
        print(f" Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f" Scanning {self.total_ports} ports...")
        print("=" * 60)
        
        threads = []
        for port in ports:
            while threading.active_count() > 100:  # Limit threads
                time.sleep(0.1)
            
            thread = threading.Thread(target=self.scan_port, args=(port,))
            thread.daemon = True
            thread.start()
            threads.append(thread)
        
        # Wait for completion
        for thread in threads:
            thread.join()
        
        self.print_final_summary()
    
    def print_final_summary(self):
        """Print comprehensive scan summary"""
        print(f"\n\n{'='*80}")
        print(" COMPREHENSIVE SCAN SUMMARY")
        print(f"{'='*80}")
        print(f" Target: {self.target}")
        print(f" Scan completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f" Total ports scanned: {self.total_ports}")
        print(f" Open ports found: {len(self.open_ports)}")
        print(f"{'='*80}")
        
        if self.open_ports:
            # Count risk levels
            risk_counts = {'🔴 HIGH RISK': 0, '🟡 MEDIUM RISK': 0, '🟢 LOW RISK': 0, '⚪ UNKNOWN RISK': 0}
            for port_info in self.open_ports:
                risk_level = port_info['risk']
                if risk_level in risk_counts:
                    risk_counts[risk_level] += 1
            
            print("\n📈 SECURITY OVERVIEW:")
            for risk, count in risk_counts.items():
                if count > 0:
                    print(f"   {risk}: {count} ports")
            
            print(f"\n🔓 OPEN PORTS DETAILS:")
            print("-" * 80)
            
            for port_info in sorted(self.open_ports, key=lambda x: x['port']):
                print(f"Port {port_info['port']}/TCP:")
                print(f"  Status:    {port_info['risk']}")
                print(f"  Service:   {port_info['service']}")
                print(f"  Risk Info: {port_info['risk_details']}")
                if port_info['banner']:
                    print(f"  Banner:    {port_info['banner']}")
                print()
        else:
            print("🎉 No open ports found! Your system appears secure.")
        
        print(f"{'='*80}")
        print("💡 SECURITY RECOMMENDATIONS:")
        print("• Close unnecessary open ports")
        print("• Use firewalls to restrict access")
        print("• Keep services updated with latest patches")
        print("• Use strong authentication mechanisms")
        print(f"{'='*80}")

def validate_ip(ip):
    """Validate IP address format"""
    try:
        socket.inet_aton(ip)
        return True
    except socket.error:
        return False

def validate_domain(domain):
    """Basic domain validation"""
    if len(domain) > 255:
        return False
    if domain.endswith("."):
        domain = domain[:-1]
    allowed = re.compile("^[a-zA-Z0-9.-]+$", re.IGNORECASE)
    return allowed.match(domain) is not None

def parse_custom_ports(ports_string):
    """Parse custom port ranges"""
    ports = set()
    parts = ports_string.split(',')
    
    for part in parts:
        part = part.strip()
        if '-' in part:
            try:
                start, end = part.split('-')
                start = int(start.strip())
                end = int(end.strip())
                ports.update(range(start, end + 1))
            except ValueError:
                continue
        else:
            try:
                ports.add(int(part))
            except ValueError:
                continue
    
    return sorted(ports)

def get_target_input():
    """Get target from user with validation"""
    print("\n" + "="*60)
    print("🎯 ADVANCED PORT SCANNER")
    print("="*60)
    
    while True:
        print("\nChoose target type:")
        print("1. Localhost (Your own computer)")
        print("2. IP Address (e.g., 192.168.1.1)")
        print("3. Website Domain (e.g., google.com)")
        print("4. Test Site (scanme.nmap.org)")
        
        choice = input("\nEnter choice (1-4): ").strip()
        
        if choice == "1":
            return "localhost"
        elif choice == "2":
            ip = input("Enter IP address: ").strip()
            if validate_ip(ip):
                return ip
            else:
                print("❌ Invalid IP address format")
        elif choice == "3":
            domain = input("Enter website domain: ").strip()
            if validate_domain(domain):
                return domain
            else:
                print("❌ Invalid domain format")
        elif choice == "4":
            return "scanme.nmap.org"
        else:
            print("❌ Invalid choice, please try again")

def get_scan_type():
    """Get scan type from user"""
    while True:
        print("\nChoose scan type:")
        print("1. Quick Scan (Common ports - Fast)")
        print("2. Standard Scan (Top 1000 ports)")
        print("3. Router Scan (Common router ports)")
        print("4. Web Server Scan (Web services only)")
        print("5. Custom Ports (You specify ports)")
        
        choice = input("\nEnter choice (1-5): ").strip()
        
        if choice == "1":
            return [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 3306, 3389, 5432, 8080, 8443]
        elif choice == "2":
            return list(range(1, 1001))
        elif choice == "3":
            return [80, 443, 22, 23, 53, 161, 8080, 8443, 21, 1990, 10000, 7547]
        elif choice == "4":
            return [80, 443, 8080, 8443, 3000, 5000, 8000, 9000]
        elif choice == "5":
            ports_input = input("Enter ports (e.g., 80,443,1000-2000): ").strip()
            ports = parse_custom_ports(ports_input)
            if ports:
                return ports
            else:
                print("❌ No valid ports entered. Please try again.")
        else:
            print("❌ Invalid choice. Please try again.")

def main():
    """Main function to run the port scanner"""
    try:
        # Get target
        target = get_target_input()
        
        # Get scan type
        ports_to_scan = get_scan_type()
        
        # Create scanner and start scan
        scanner = AdvancedPortScanner(timeout=2)
        scanner.target = target
        
        print(f"\n Starting scan configuration...")
        print(f" Target: {target}")
        print(f" Ports to scan: {len(ports_to_scan)}")
        print(f"⏱  Timeout: {scanner.timeout} seconds")
        
        # Resolve hostname to IP for display
        try:
            ip_address = socket.gethostbyname(target)
            print(f"🌐 IP Address: {ip_address}")
        except:
            print("🌐 IP Address: Could not resolve")
        
        input("\nPress Enter to start scanning...")
        
        # Start the scan
        scanner.scan_ports(ports_to_scan)
        
    except KeyboardInterrupt:
        print("\n\n❌ Scan interrupted by user")
    except Exception as e:
        print(f"\n❌ Error: {e}")
        print("Please check your input and try again.")

if __name__ == "__main__":
    main()