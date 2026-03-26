#!/usr/bin/env python3
"""
Network Infrastructure Scanner - Main Terminal Interface
Author: Network Scanner Tool
Description: Professional network scanner with CMD-like interface
Version: 2.0 - Added web scanning, vulnerability detection, service detection
"""

import sys
import os
import cmd
import argparse
import threading
from datetime import datetime
from typing import List, Dict, Any, Optional
import json
import socket

# Добавляем текущую директорию в путь
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from scanner import NetworkScanner, ScanResult
from database import PortDatabase
from mac_vendor import MACVendorDB


class NetworkScannerTerminal(cmd.Cmd):
    """Terminal interface for network scanner with CMD-like commands"""
    
    intro = """
    ╔══════════════════════════════════════════════════════════════════════════════╗
    ║     Network Infrastructure Scanner - Professional Security Tool v2.0         ║
    ║                        Type 'help' for commands                               ║
    ╚══════════════════════════════════════════════════════════════════════════════╝
    """
    prompt = "netscan> "
    
    def __init__(self):
        super().__init__()
        self.scanner = NetworkScanner()
        self.port_db = PortDatabase()
        self.mac_db = MACVendorDB()
        self.current_scan = None
        self.current_web_scan = None
        self.scan_history = []
        
    def do_scan(self, arg):
        """
        Perform network scan
        Usage: scan <target> [options]
        Options:
            -p, --ports <ports>    Port range (e.g., 1-1000, 80,443,8080)
            -t, --timeout <sec>    Timeout in seconds (default: 2)
            -T, --threads <num>    Number of threads (default: 100)
            -sS, --syn             SYN scan (stealth)
            -sT, --connect         TCP Connect scan
            -O, --os               OS detection
            -sV, --version         Version detection
            
        Examples:
            scan 192.168.1.1
            scan 192.168.1.0/24 -p 1-1000
            scan example.com -p 80,443,8080 -sV
        """
        if not arg:
            print("Error: Target required. Use 'help scan' for usage.")
            return
        
        # Парсим аргументы
        args = self._parse_scan_args(arg.split())
        if not args:
            return
        
        target = args['target']
        ports = args.get('ports', '1-1000')
        timeout = args.get('timeout', 2)
        threads = args.get('threads', 100)
        scan_type = 'syn' if args.get('syn') else 'connect'
        os_detection = args.get('os', False)
        version_detection = args.get('version', False)
        
        print(f"\n[*] Starting scan on {target}")
        print(f"[*] Ports: {ports}")
        print(f"[*] Scan type: {scan_type.upper()}")
        print(f"[*] Threads: {threads}")
        print("-" * 60)
        
        try:
            # Выполняем сканирование
            result = self.scanner.scan(
                target=target,
                ports=ports,
                timeout=timeout,
                threads=threads,
                scan_type=scan_type,
                os_detection=os_detection,
                version_detection=version_detection
            )
            
            self.current_scan = result
            self.scan_history.append(result)
            
            # Отображаем результаты
            self._display_scan_results(result)
            
        except Exception as e:
            print(f"[-] Scan failed: {e}")
    
    def do_webscan(self, arg):
        """
        Scan website for vulnerabilities and directories
        Usage: webscan <url> [options]
        Options:
            -d, --dirs      Enumerate directories
            -s, --sql       Test SQL injection
            -x, --xss       Test XSS
            -l, --lfi       Test LFI
            -a, --all       Perform all tests (dirs, sql, xss, lfi)
        
        Examples:
            webscan example.com -a
            webscan http://192.168.1.1/admin -d -s
            webscan https://target.com -d -s -x
        """
        if not arg:
            print("Error: URL required. Use 'help webscan' for usage.")
            return
        
        # Parse arguments
        parts = arg.split()
        url = parts[0]
        
        # Check for options
        scan_dirs = '-d' in arg or '--dirs' in arg or '-a' in arg or '--all' in arg
        scan_sql = '-s' in arg or '--sql' in arg or '-a' in arg or '--all' in arg
        scan_xss = '-x' in arg or '--xss' in arg or '-a' in arg or '--all' in arg
        scan_lfi = '-l' in arg or '--lfi' in arg or '-a' in arg or '--all' in arg
        
        # If no specific options, default to directory enumeration only
        if not (scan_dirs or scan_sql or scan_xss or scan_lfi):
            scan_dirs = True
            print("[*] No options specified, performing directory enumeration only")
            print("[*] Use -a for full vulnerability scan\n")
        
        try:
            from web_scanner import WebScanner
            
            scanner = WebScanner()
            results = scanner.scan_website(url, scan_dirs, scan_sql, scan_xss, scan_lfi)
            
            self._display_web_results(results)
            self.current_web_scan = results
            
        except ImportError as e:
            print(f"[-] Web scanner module not available: {e}")
            print("[*] Make sure web_scanner.py exists and beautifulsoup4 is installed")
        except Exception as e:
            print(f"[-] Web scan failed: {e}")
    
    def do_vulnscan(self, arg):
        """
        Scan for CVEs and vulnerabilities
        Usage: vulnscan [service|port|last]
        
        Examples:
            vulnscan apache          - Search CVEs for Apache
            vulnscan 80              - Search CVEs for service on port 80
            vulnscan last            - Scan last discovered services
            vulnscan all             - Scan all services in current scan
        """
        if not arg:
            print("Error: Service name, port, or 'last' required")
            print("Usage: vulnscan <service|port|last>")
            return
        
        try:
            from vulnerability import VulnerabilityScanner
            
            vuln_scanner = VulnerabilityScanner()
            
            # Check if scanning last scan results
            if arg == 'last' and self.current_scan:
                print("\n[*] Scanning last scan results for vulnerabilities...")
                port_vulns = vuln_scanner.scan_ports_cves(
                    self.current_scan.open_ports,
                    self.current_scan.port_versions
                )
                
                report = vuln_scanner.generate_report(port_vulns)
                print(report)
                
                # Save to current scan
                self.current_scan.additional_info['vulnerabilities'] = port_vulns
            
            elif arg == 'all' and self.current_scan:
                print("\n[*] Scanning all open ports for vulnerabilities...")
                port_vulns = {}
                
                for port in self.current_scan.open_ports:
                    service = self.port_db.get_service(port)
                    if service:
                        print(f"[*] Checking port {port} ({service['name']})...")
                        cves = vuln_scanner.scan_service_cves(service['name'])
                        if cves:
                            port_vulns[port] = cves
                            print(f"    [!] Found {len(cves)} potential vulnerabilities")
                        else:
                            print(f"    [✓] No known vulnerabilities found")
                
                report = vuln_scanner.generate_report(port_vulns)
                print(report)
                
                # Save to current scan
                self.current_scan.additional_info['vulnerabilities'] = port_vulns
            
            # Check if arg is a port number
            elif arg.isdigit():
                port = int(arg)
                if self.current_scan and port in self.current_scan.open_ports:
                    service = self.port_db.get_service(port)
                    if service:
                        print(f"\n[*] Checking port {port} ({service['name']})...")
                        cves = vuln_scanner.scan_service_cves(service['name'])
                        if cves:
                            print(f"\n[!] Known vulnerabilities for {service['name']}:")
                            print("-" * 60)
                            for cve in cves:
                                severity_symbol = vuln_scanner._get_severity_symbol(cve.get('severity', 'UNKNOWN'))
                                print(f"  {severity_symbol} {cve['cve']} (CVSS: {cve.get('cvss', 'N/A')})")
                                print(f"     {cve['description'][:150]}")
                                if 'solution' in cve:
                                    print(f"     Solution: {cve['solution'][:100]}")
                        else:
                            print(f"[+] No known vulnerabilities found for {service['name']}")
                    else:
                        print(f"[-] Unknown service on port {port}")
                else:
                    print(f"[-] Port {port} not found in last scan")
            
            # Treat as service name
            else:
                print(f"\n[*] Searching CVEs for: {arg}")
                cves = vuln_scanner.scan_service_cves(arg)
                if cves:
                    print(f"\n[!] Known vulnerabilities for {arg}:")
                    print("-" * 60)
                    for cve in cves:
                        severity_symbol = vuln_scanner._get_severity_symbol(cve.get('severity', 'UNKNOWN'))
                        print(f"  {severity_symbol} {cve['cve']} (CVSS: {cve.get('cvss', 'N/A')})")
                        print(f"     {cve['description'][:150]}")
                else:
                    print(f"[+] No known vulnerabilities found for {arg}")
                
        except ImportError as e:
            print(f"[-] Vulnerability scanner module not available: {e}")
            print("[*] Make sure vulnerability.py exists and requests is installed")
        except Exception as e:
            print(f"[-] Vulnerability scan failed: {e}")
    
    def do_servicedetect(self, arg):
        """
        Detect service versions on open ports
        Usage: servicedetect [port|last|all]
        
        Examples:
            servicedetect 80          - Detect service on port 80
            servicedetect last        - Detect versions on last scan results
            servicedetect all         - Detect on all open ports
        """
        try:
            from service_detector import ServiceDetector
            
            detector = ServiceDetector()
            
            if arg == 'last' and self.current_scan:
                print("\n[*] Detecting service versions on last scan...")
                print("-" * 60)
                
                for port in self.current_scan.open_ports:
                    print(f"\n[*] Checking port {port}/tcp...")
                    result = detector.detect_service(self.current_scan.target, port)
                    
                    print(f"    Service: {result['service']}")
                    if result['version']:
                        print(f"    Version: {result['version']}")
                        self.current_scan.port_versions[port] = result['version']
                    else:
                        print(f"    Version: Unknown")
                    
                    if result['banner']:
                        banner_preview = result['banner'][:100].replace('\n', ' ')
                        print(f"    Banner: {banner_preview}...")
                    
                    if result.get('ssl_info'):
                        print(f"    SSL Certificate:")
                        ssl_info = result['ssl_info']
                        if 'subject' in ssl_info:
                            print(f"        Subject: {ssl_info['subject'].get('commonName', 'N/A')}")
                        if 'issuer' in ssl_info:
                            print(f"        Issuer: {ssl_info['issuer'].get('commonName', 'N/A')}")
                        if 'notAfter' in ssl_info:
                            print(f"        Expires: {ssl_info['notAfter']}")
            
            elif arg == 'all' and self.current_scan:
                print("\n[*] Detecting service versions on all open ports...")
                print("-" * 60)
                
                for port in self.current_scan.open_ports:
                    print(f"\n[*] Checking port {port}/tcp...")
                    result = detector.detect_service(self.current_scan.target, port)
                    
                    print(f"    Service: {result['service']}")
                    if result['version']:
                        print(f"    Version: {result['version']}")
                        self.current_scan.port_versions[port] = result['version']
                    else:
                        print(f"    Version: Unknown")
                    
                    if result['banner']:
                        banner_preview = result['banner'][:100].replace('\n', ' ')
                        print(f"    Banner: {banner_preview}...")
            
            elif arg.isdigit():
                port = int(arg)
                if self.current_scan:
                    print(f"\n[*] Detecting service on port {port}...")
                    print("-" * 60)
                    
                    result = detector.detect_service(self.current_scan.target, port)
                    
                    print(f"\n[+] Service Information:")
                    print(f"    Service: {result['service']}")
                    print(f"    Version: {result['version'] or 'Unknown'}")
                    
                    if result['banner']:
                        print(f"\n[+] Banner:")
                        print(f"    {result['banner'][:200]}")
                    
                    if result.get('ssl_info'):
                        print(f"\n[+] SSL/TLS Information:")
                        ssl_info = result['ssl_info']
                        if 'subject' in ssl_info:
                            print(f"    Subject: {ssl_info['subject'].get('commonName', 'N/A')}")
                            print(f"    Organization: {ssl_info['subject'].get('organizationName', 'N/A')}")
                        if 'issuer' in ssl_info:
                            print(f"    Issuer: {ssl_info['issuer'].get('commonName', 'N/A')}")
                        if 'notBefore' in ssl_info:
                            print(f"    Valid From: {ssl_info['notBefore']}")
                        if 'notAfter' in ssl_info:
                            print(f"    Valid Until: {ssl_info['notAfter']}")
                    
                    # Save to current scan
                    if result['version']:
                        self.current_scan.port_versions[port] = result['version']
                else:
                    print("[-] No scan results. Perform a scan first.")
            
            else:
                print("[-] Invalid argument. Use 'servicedetect last', 'servicedetect all', or 'servicedetect <port>'")
                
        except ImportError as e:
            print(f"[-] Service detector module not available: {e}")
            print("[*] Make sure service_detector.py exists")
        except Exception as e:
            print(f"[-] Service detection failed: {e}")
    
    def do_host(self, arg):
        """
        Get detailed information about a host
        Usage: host <ip>
        """
        if not arg:
            print("Error: IP address required")
            return
        
        try:
            info = self.scanner.get_host_info(arg)
            print(f"\n[+] Host Information for {arg}:")
            print(f"    Hostname: {info.get('hostname', 'Unknown')}")
            print(f"    IP Address: {info.get('ip', 'Unknown')}")
            print(f"    MAC Address: {info.get('mac', 'Unknown')}")
            if info.get('mac'):
                vendor = self.mac_db.get_vendor(info['mac'])
                print(f"    Vendor: {vendor}")
            print(f"    Status: {info.get('status', 'Unknown')}")
        except Exception as e:
            print(f"[-] Error: {e}")
    
    def do_ports(self, arg):
        """
        Display port information or search for services
        Usage: 
            ports list               - Show all common ports
            ports list -a            - Show all ports
            ports search <service>   - Search ports by service name
            ports info <port>        - Get detailed port information
        """
        if not arg:
            self.do_ports("list")
            return
        
        parts = arg.split()
        command = parts[0].lower()
        
        if command == "list":
            show_all = '-a' in arg or '--all' in arg
            
            print("\n[+] Common Ports and Services:")
            print("-" * 70)
            print(f"{'PORT':<10} {'SERVICE':<20} {'DESCRIPTION':<40}")
            print("-" * 70)
            
            if show_all:
                ports_to_show = sorted(self.port_db.get_all_services().keys())[:50]
            else:
                ports_to_show = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 
                                 445, 993, 995, 1433, 1723, 3306, 3389, 5432, 5900, 6379, 
                                 8080, 8443, 27017]
            
            for port in ports_to_show:
                service = self.port_db.get_service(port)
                if service:
                    desc = service.get('description', '')[:38]
                    print(f"{port}/tcp{'':<4} {service['name']:<20} {desc:<40}")
            
            print("-" * 70)
            print(f"\n[*] Showing {len(ports_to_show)} ports. Use 'ports list -a' for all ports.")
            
        elif command == "search" and len(parts) > 1:
            service_name = ' '.join(parts[1:])
            ports = self.port_db.search_service(service_name)
            if ports:
                print(f"\n[+] Ports for service '{service_name}':")
                print("-" * 50)
                for port in ports:
                    service = self.port_db.get_service(port)
                    print(f"    {port}/tcp - {service['name']}")
                    if service.get('description'):
                        print(f"        {service['description']}")
            else:
                print(f"[-] No ports found for service '{service_name}'")
        
        elif command == "info" and len(parts) > 1:
            try:
                port = int(parts[1])
                info = self.port_db.get_service(port)
                if info:
                    print(f"\n[+] Information for port {port}:")
                    print(f"    Service: {info['name']}")
                    print(f"    Protocol: {info.get('protocol', 'tcp')}")
                    print(f"    Description: {info.get('description', 'N/A')}")
                    if 'vulnerabilities' in info and info['vulnerabilities']:
                        print(f"    Common vulnerabilities:")
                        for vuln in info['vulnerabilities']:
                            print(f"        - {vuln}")
                else:
                    print(f"[-] No information available for port {port}")
            except ValueError:
                print("[-] Invalid port number")
        else:
            print("[-] Invalid command. Use: ports list, ports search <service>, or ports info <port>")
    
    def do_export(self, arg):
        """
        Export scan results to file
        Usage: export <format> <filename>
        Formats: txt, json, csv, html
        
        Examples:
            export json scan_results.json
            export csv ports.csv
            export html report.html
            export txt results.txt
        """
        if not arg:
            print("Error: Format and filename required")
            return
        
        parts = arg.split()
        if len(parts) < 2:
            print("Error: Format and filename required")
            return
        
        format_type = parts[0].lower()
        filename = parts[1]
        
        if not self.current_scan:
            print("[-] No scan results to export. Perform a scan first.")
            return
        
        try:
            if format_type == "json":
                with open(filename, 'w') as f:
                    json.dump(self.current_scan.to_dict(), f, indent=2)
                print(f"[+] Results exported to {filename}")
            
            elif format_type == "txt":
                with open(filename, 'w') as f:
                    f.write(str(self.current_scan))
                print(f"[+] Results exported to {filename}")
            
            elif format_type == "csv":
                import csv
                with open(filename, 'w', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(['Port', 'State', 'Service', 'Version', 'Vulnerabilities'])
                    for port in self.current_scan.open_ports:
                        service = self.port_db.get_service(port)
                        service_name = service['name'] if service else 'unknown'
                        version = self.current_scan.port_versions.get(port, '')
                        
                        vulns = ''
                        if 'vulnerabilities' in self.current_scan.additional_info:
                            port_vulns = self.current_scan.additional_info['vulnerabilities'].get(port, [])
                            vulns = ', '.join([v['cve'] for v in port_vulns])
                        
                        writer.writerow([port, 'open', service_name, version, vulns])
                print(f"[+] Results exported to {filename}")
            
            elif format_type == "html":
                self._export_html(filename)
                print(f"[+] HTML report exported to {filename}")
            
            else:
                print(f"[-] Unsupported format: {format_type}")
                
        except Exception as e:
            print(f"[-] Export failed: {e}")
    
    def _export_html(self, filename: str):
        """Export scan results as HTML report"""
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Network Scan Report - {self.current_scan.target}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: auto; background: white; padding: 20px; border-radius: 10px; }}
        h1 {{ color: #333; border-bottom: 2px solid #007bff; padding-bottom: 10px; }}
        h2 {{ color: #555; margin-top: 20px; }}
        .info {{ background: #e9ecef; padding: 15px; border-radius: 5px; margin: 15px 0; }}
        table {{ width: 100%; border-collapse: collapse; margin: 15px 0; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #007bff; color: white; }}
        tr:nth-child(even) {{ background-color: #f2f2f2; }}
        .vuln-critical {{ color: #dc3545; font-weight: bold; }}
        .vuln-high {{ color: #fd7e14; font-weight: bold; }}
        .vuln-medium {{ color: #ffc107; }}
        .vuln-low {{ color: #28a745; }}
        .footer {{ text-align: center; margin-top: 30px; color: #777; font-size: 12px; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Network Infrastructure Scan Report</h1>
        
        <div class="info">
            <strong>Target:</strong> {self.current_scan.target}<br>
            <strong>Hostname:</strong> {self.current_scan.hostname}<br>
            <strong>Scan Time:</strong> {self.current_scan.scan_time}<br>
            <strong>Status:</strong> {self.current_scan.status}<br>
            <strong>Open Ports:</strong> {len(self.current_scan.open_ports)}<br>
        </div>
        
        <h2>Open Ports and Services</h2>
        <table>
            <tr>
                <th>Port</th>
                <th>Service</th>
                <th>Version</th>
                <th>Vulnerabilities</th>
            </tr>
"""
        
        for port in self.current_scan.open_ports:
            service = self.port_db.get_service(port)
            service_name = service['name'] if service else 'unknown'
            version = self.current_scan.port_versions.get(port, '')
            
            vulns_html = ''
            if 'vulnerabilities' in self.current_scan.additional_info:
                port_vulns = self.current_scan.additional_info['vulnerabilities'].get(port, [])
                for vuln in port_vulns:
                    severity_class = f"vuln-{vuln.get('severity', 'unknown').lower()}"
                    vulns_html += f'<span class="{severity_class}">{vuln["cve"]}</span><br>'
            
            html_content += f"""
            <tr>
                <td>{port}/tcp</td>
                <td>{service_name}</td>
                <td>{version}</td>
                <td>{vulns_html}</td>
            </tr>
"""
        
        html_content += f"""
        </table>
        
        <div class="footer">
            Generated by Network Infrastructure Scanner v2.0<br>
            Report contains information about {len(self.current_scan.open_ports)} open ports
        </div>
    </div>
</body>
</html>
"""
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
    
    def do_history(self, arg):
        """Show scan history"""
        if not self.scan_history:
            print("[-] No scan history available")
            return
        
        print("\n[+] Scan History:")
        print("-" * 70)
        for i, scan in enumerate(self.scan_history, 1):
            print(f"{i:3}. Target: {scan.target:<20} | Time: {scan.scan_time:<25} | Open ports: {len(scan.open_ports)}")
        print("-" * 70)
        
        if arg == 'detail' and self.scan_history:
            print("\n[*] Type 'history load <number>' to load a specific scan")
    
    def do_load(self, arg):
        """
        Load a previous scan from history
        Usage: load <number>
        Example: load 1
        """
        if not arg or not arg.isdigit():
            print("Error: Scan number required. Use 'history' to see available scans.")
            return
        
        index = int(arg) - 1
        if 0 <= index < len(self.scan_history):
            self.current_scan = self.scan_history[index]
            print(f"[+] Loaded scan from {self.current_scan.scan_time}")
            self._display_scan_results(self.current_scan)
        else:
            print("[-] Invalid scan number")
    
    def do_info(self, arg):
        """
        Show detailed information about current scan
        Usage: info
        """
        if not self.current_scan:
            print("[-] No scan results available. Perform a scan first.")
            return
        
        print("\n[+] Current Scan Information:")
        print("-" * 60)
        print(f"Target: {self.current_scan.target}")
        print(f"Hostname: {self.current_scan.hostname}")
        print(f"Status: {self.current_scan.status}")
        print(f"MAC Address: {self.current_scan.mac_address}")
        if self.current_scan.mac_address:
            vendor = self.mac_db.get_vendor(self.current_scan.mac_address)
            print(f"Vendor: {vendor}")
        print(f"Open Ports: {len(self.current_scan.open_ports)}")
        print(f"Scan Time: {self.current_scan.scan_time}")
        
        if self.current_scan.os_info:
            print(f"OS Detection: {self.current_scan.os_info}")
        
        if self.current_scan.port_versions:
            print(f"Version Detection: {len(self.current_scan.port_versions)} services identified")
        
        if 'vulnerabilities' in self.current_scan.additional_info:
            total_vulns = sum(len(v) for v in self.current_scan.additional_info['vulnerabilities'].values())
            print(f"Vulnerabilities: {total_vulns} potential CVEs found")
        
        print("-" * 60)
    
    def do_clear(self, arg):
        """Clear the terminal screen"""
        os.system('cls' if os.name == 'nt' else 'clear')
    
    def do_exit(self, arg):
        """Exit the scanner"""
        print("\n[*] Shutting down Network Scanner...")
        print("[*] Goodbye!")
        return True
    
    def do_quit(self, arg):
        """Exit the scanner"""
        return self.do_exit(arg)
    
    def do_help(self, arg):
        """Show detailed help"""
        if arg:
            # Show help for specific command
            cmd.Cmd.do_help(self, arg)
        else:
            # Show all commands
            print(self.get_help_text())
    
    def get_help_text(self):
        """Return formatted help text"""
        return """
╔══════════════════════════════════════════════════════════════════════════════╗
║                           AVAILABLE COMMANDS                                  ║
╠══════════════════════════════════════════════════════════════════════════════╣
║ Network Scanning:                                                            ║
║   scan                     - Perform network port scan                        ║
║   servicedetect            - Detect service versions on open ports           ║
║   host                     - Get detailed host information                   ║
║                                                                              ║
║ Web Application Security:                                                    ║
║   webscan                  - Scan website for vulnerabilities                ║
║   vulnscan                 - Search for CVEs and vulnerabilities             ║
║                                                                              ║
║ Information & Database:                                                      ║
║   ports                    - Show port database information                  ║
║   info                     - Show current scan details                       ║
║   history                  - Show scan history                               ║
║   load                     - Load previous scan from history                 ║
║                                                                              ║
║ Export & Management:                                                         ║
║   export                   - Export scan results (json/csv/html/txt)        ║
║   clear                    - Clear the terminal screen                       ║
║   exit/quit                - Exit the scanner                                ║
║                                                                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║ COMMAND EXAMPLES:                                                            ║
╠══════════════════════════════════════════════════════════════════════════════╣
║   scan 192.168.1.1 -p 1-1000 -sV                                            ║
║   webscan example.com -a                                                     ║
║   vulnscan last                                                              ║
║   servicedetect all                                                          ║
║   export html report.html                                                    ║
║   ports search mysql                                                         ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""
    
    def _parse_scan_args(self, args_list):
        """Parse scan command arguments"""
        parser = argparse.ArgumentParser(prog='scan', add_help=False)
        parser.add_argument('target', help='Target IP or hostname')
        parser.add_argument('-p', '--ports', help='Port range (e.g., 1-1000, 80,443)')
        parser.add_argument('-t', '--timeout', type=int, help='Timeout in seconds')
        parser.add_argument('-T', '--threads', type=int, help='Number of threads')
        parser.add_argument('-sS', '--syn', action='store_true', help='SYN scan (stealth)')
        parser.add_argument('-sT', '--connect', action='store_true', help='TCP Connect scan')
        parser.add_argument('-O', '--os', action='store_true', help='OS detection')
        parser.add_argument('-sV', '--version', action='store_true', help='Version detection')
        
        try:
            args = parser.parse_args(args_list)
            return {
                'target': args.target,
                'ports': args.ports,
                'timeout': args.timeout,
                'threads': args.threads,
                'syn': args.syn,
                'connect': args.connect,
                'os': args.os,
                'version': args.version
            }
        except SystemExit:
            return None
    
    def _display_scan_results(self, result):
        """Display scan results in formatted way"""
        print("\n" + "=" * 80)
        print(f"SCAN RESULTS - {result.target}")
        print("=" * 80)
        
        # Host information
        print(f"\n[+] Host: {result.target}")
        if result.hostname and result.hostname != result.target:
            print(f"[+] Hostname: {result.hostname}")
        print(f"[+] Status: {result.status}")
        print(f"[+] Scan time: {result.scan_time}")
        print(f"[+] Open ports: {len(result.open_ports)}")
        
        # MAC Address info if available
        if result.mac_address:
            vendor = self.mac_db.get_vendor(result.mac_address)
            print(f"[+] MAC Address: {result.mac_address}")
            print(f"[+] Vendor: {vendor}")
        
        # OS detection if available
        if result.os_info:
            print(f"[+] OS Detection: {result.os_info}")
        
        # Ports table
        if result.open_ports:
            print("\n[+] Open Ports:")
            print("-" * 80)
            print(f"{'PORT':<10} {'STATE':<10} {'SERVICE':<20} {'VERSION':<30}")
            print("-" * 80)
            
            for port in result.open_ports:
                service_info = self.port_db.get_service(port)
                service_name = service_info['name'] if service_info else 'unknown'
                
                version = result.port_versions.get(port, '')
                if version:
                    version_display = version[:30]
                else:
                    version_display = ''
                
                print(f"{port}/tcp{'':<4} open{'':<6} {service_name:<20} {version_display:<30}")
            
            print("-" * 80)
        
        print("=" * 80)
        
        # Suggest next steps
        if result.open_ports:
            print("\n[*] Next steps:")
            print("    - Use 'servicedetect last' to detect service versions")
            print("    - Use 'vulnscan last' to check for known vulnerabilities")
            print("    - Use 'export html report.html' to generate a report")
            print("    - Use 'webscan' for web application testing")
    
    def _display_web_results(self, results):
        """Display web scan results"""
        print("\n" + "=" * 80)
        print(f"WEB SCAN RESULTS - {results['url']}")
        print("=" * 80)
        
        print(f"\n[+] Status: {results.get('status_code', 'N/A')}")
        print(f"[+] Title: {results.get('title', 'N/A')}")
        
        if results.get('technologies'):
            print(f"[+] Technologies: {', '.join(results['technologies'])}")
        
        # Security headers check
        if results.get('headers'):
            security_headers = ['X-Frame-Options', 'X-XSS-Protection', 'X-Content-Type-Options', 'Strict-Transport-Security']
            missing_headers = [h for h in security_headers if h not in results['headers']]
            if missing_headers:
                print(f"\n[!] Missing security headers: {', '.join(missing_headers)}")
        
        # Directories found
        if results.get('directories'):
            print(f"\n[+] Found directories ({len(results['directories'])}):")
            for dir_info in results['directories'][:15]:  # Show first 15
                status_symbol = '✓' if dir_info['status'] == 200 else '!'
                print(f"    {status_symbol} {dir_info['path']:<30} (HTTP {dir_info['status']})")
            if len(results['directories']) > 15:
                print(f"    ... and {len(results['directories']) - 15} more")
        
        # Forms found
        if results.get('forms'):
            print(f"\n[+] Found {len(results['forms'])} form(s):")
            for form in results['forms'][:5]:
                print(f"    Action: {form['action']}")
                print(f"    Method: {form['method']}")
                print(f"    Fields: {len(form['fields'])}")
        
        # SQL vulnerabilities
        if results.get('sql_vulnerabilities'):
            print(f"\n[!] SQL INJECTION VULNERABILITIES FOUND:")
            for vuln in results['sql_vulnerabilities']:
                print(f"    🔴 Type: {vuln['type']}")
                print(f"       Payload: {vuln['payload']}")
                if 'parameter' in vuln:
                    print(f"       Parameter: {vuln['parameter']}")
        
        # XSS vulnerabilities
        if results.get('xss_vulnerabilities'):
            print(f"\n[!] XSS VULNERABILITIES FOUND:")
            for vuln in results['xss_vulnerabilities']:
                print(f"    🟠 Type: {vuln['type']}")
                print(f"       Payload: {vuln['payload']}")
        
        # LFI vulnerabilities
        if results.get('lfi_vulnerabilities'):
            print(f"\n[!] LFI VULNERABILITIES FOUND:")
            for vuln in results['lfi_vulnerabilities']:
                print(f"    🟡 Type: {vuln['type']}")
                print(f"       Parameter: {vuln['parameter']}")
                print(f"       Payload: {vuln['payload']}")
        
        # Robots.txt
        if results.get('robots_txt'):
            print(f"\n[+] robots.txt found:")
            print(f"    {results['robots_txt'][:200]}...")
        
        # Backup files
        if results.get('backup_files'):
            print(f"\n[!] Potential backup files found:")
            for backup in results['backup_files']:
                print(f"    📁 {backup}")
        
        print("\n" + "=" * 80)
        
        # Recommendations
        if results.get('sql_vulnerabilities') or results.get('xss_vulnerabilities'):
            print("\n[*] Recommendations:")
            print("    - Implement input validation and sanitization")
            print("    - Use parameterized queries for database operations")
            print("    - Implement Content Security Policy (CSP)")
            print("    - Consider using a Web Application Firewall (WAF)")
        elif results.get('directories'):
            print("\n[*] Recommendations:")
            print("    - Review exposed directories for sensitive information")
            print("    - Implement proper access controls")
            print("    - Remove unnecessary files and directories")
    
    def default(self, line):
        """Handle unknown commands"""
        if line.strip():
            print(f"Unknown command: {line}")
            print("Type 'help' for available commands")
    
    def emptyline(self):
        """Handle empty line"""
        pass
    
    def preloop(self):
        """Called before the loop starts"""
        # Check for admin privileges
        if os.name == 'nt':
            import ctypes
            if not ctypes.windll.shell32.IsUserAnAdmin():
                print("[!] Warning: Some scan types (SYN) require administrator privileges")
                print("[!] Run as administrator for full functionality\n")
        else:
            if os.geteuid() != 0:
                print("[!] Warning: Some scan types (SYN) require root privileges")
                print("[!] Run with sudo for full functionality\n")
        
        # Check for required modules
        missing_modules = []
        try:
            import requests
        except ImportError:
            missing_modules.append('requests')
        
        try:
            import bs4
        except ImportError:
            missing_modules.append('beautifulsoup4')
        
        if missing_modules:
            print(f"[!] Missing required modules: {', '.join(missing_modules)}")
            print("[*] Install with: pip install -r requirements.txt\n")


if __name__ == "__main__":
    try:
        terminal = NetworkScannerTerminal()
        terminal.cmdloop()
        
    except KeyboardInterrupt:
        print("\n\n[*] Scanner terminated by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n[-] Fatal error: {e}")
        sys.exit(1)