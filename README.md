🔍 Advanced Port Scanner
A powerful, multi-threaded port scanner with security assessment capabilities. Built with Python, this tool helps you discover open ports and assess their security risks with detailed analysis.

https://img.shields.io/badge/Port-Scanner-blue
https://img.shields.io/badge/Python-3.6%252B-green
https://img.shields.io/badge/Multi--Threaded-Yes-brightgreen

✨ Features
🎯 Multiple Target Types: Scan localhost, IP addresses, domains, or test sites

🔍 Various Scan Types: Quick, standard, router, web server, and custom scans

📊 Security Assessment: Risk level analysis (High/Medium/Low) for each port

🛡️ Security Recommendations: Actionable advice for securing open ports

🚀 Multi-threaded: Fast scanning with configurable thread limits

📋 Banner Grabbing: Service identification and version detection

📈 Real-time Progress: Live progress tracking during scans

💡 Detailed Reporting: Comprehensive summaries with risk analysis

🚀 Quick Start
Prerequisites
Python 3.6 or higher

No external dependencies required!

Installation
Clone or download the script:

bash
git clone <repository-url>
cd port-scanner
Or simply download port_scanner.py to your local directory

Run the scanner:

bash
python port_scanner.py
🎯 Usage
Basic Usage
bash
python port_scanner.py
Follow the interactive menu to:

Choose your target (localhost, IP, domain, or test site)

Select scan type (quick, standard, router, web server, or custom)

View real-time results and security analysis

Target Options
localhost: Scan your own computer

IP Address: Scan any IP (e.g., 192.168.1.1)

Website Domain: Scan domains (e.g., google.com)

Test Site: Use scanme.nmap.org for testing

Scan Types
Type	Description	Ports
Quick Scan	Common services	21,22,23,25,53,80,110,143,443,993,995,3306,3389,5432,8080,8443
Standard Scan	Top 1000 ports	1-1000
Router Scan	Router management ports	80,443,22,23,53,161,8080,8443,21,1990,10000,7547
Web Server Scan	Web services	80,443,8080,8443,3000,5000,8000,9000
Custom Ports	Your choice	Any ports/ranges
📊 Sample Output
text
🎯 PORT 80 OPEN
============================================================
📊 Status: 🟢 LOW RISK
🔧 Service: HTTP (Hypertext Transfer) - Web traffic
📋 Banner: Server: nginx/1.18.0
💡 Recommendation: Redirect to HTTPS (port 443)

🎯 PORT 22 OPEN
============================================================
📊 Status: 🟡 MEDIUM RISK
🔧 Service: SSH (Secure Shell) - Secure remote access
📋 Banner: SSH-2.0-OpenSSH_8.2p1
💡 Recommendation: Use key-based authentication, disable root login
🔒 Security Risk Levels
🔴 HIGH RISK: Immediate attention required (FTP, Telnet, SMB, etc.)

🟡 MEDIUM RISK: Security improvements recommended (SSH, databases, etc.)

🟢 LOW RISK: Generally safe (HTTP, HTTPS, development ports)

⚪ UNKNOWN RISK: Manual assessment recommended

⚙️ Configuration
Timeout Settings
Modify the timeout in the code for different network conditions:

python
scanner = AdvancedPortScanner(timeout=2)  # Increase for slow networks
Thread Limits
Adjust concurrent threads for performance:

python
while threading.active_count() > 100:  # Change this value
    time.sleep(0.1)
🛡️ Legal and Ethical Use
✅ Permitted Usage
Scanning your own systems and networks

Scanning systems you have explicit permission to test

Educational and research purposes

Network administration and security auditing

❌ Prohibited Usage
Scanning systems without authorization

Malicious activities or attacks

Violating laws or terms of service

Disrupting network services

Recommended Test Targets
localhost (your own machine)

scanme.nmap.org (official test site)

Your home router (e.g., 192.168.1.1)

Systems you own or manage

🐛 Troubleshooting
Common Issues
"No open ports found" on router

Routers often have strong firewalls

Try accessing the web interface manually: http://192.168.1.1

"Could not resolve hostname"

Check your internet connection

Verify the domain name spelling

Scan is very slow

Increase timeout value: timeout=5

Reduce thread count for resource-constrained systems

Program hangs

Press Ctrl+C to interrupt

Check firewall settings

Verify network connectivity

Performance Tips
Use Quick Scan for fastest results

For local networks, use timeout=1-2

For internet targets, use timeout=3-5

Adjust thread count based on your system capabilities

📁 Project Structure
text
port-scanner/
│
├── port_scanner.py    # Main scanner application
├── requirements.txt   # No external dependencies
└── README.md         # This file
🛠️ Technical Details
Built With
Python Standard Library - No external dependencies

socket - Network connections and port scanning

threading - Concurrent port scanning

re - Input validation and parsing

Supported Protocols
TCP port scanning

Service banner grabbing

HTTP/HTTPS service detection

Common service identification

🤝 Contributing
Contributions are welcome! Please feel free to submit pull requests for:

Bug fixes

New features

Documentation improvements

Performance enhancements

📄 License
This project is for educational and authorized security testing purposes only. Users are responsible for complying with all applicable laws and regulations.

⚠️ Disclaimer
This tool is provided for educational and authorized testing purposes only. The developers are not responsible for any misuse or damage caused by this program. Always ensure you have proper authorization before scanning any network or system.

