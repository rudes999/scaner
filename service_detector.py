#!/usr/bin/env python3
"""
Service Version Detector
Enhanced service detection with banner grabbing and fingerprinting
"""

import socket
import ssl
import re
from typing import Dict, Optional, Tuple
import struct
import binascii


class ServiceDetector:
    """Advanced service detection with version fingerprinting"""
    
    def __init__(self):
        self.service_probes = {
            21: self._probe_ftp,
            22: self._probe_ssh,
            23: self._probe_telnet,
            25: self._probe_smtp,
            80: self._probe_http,
            110: self._probe_pop3,
            111: self._probe_rpc,
            135: self._probe_windows_rpc,
            139: self._probe_smb,
            143: self._probe_imap,
            443: self._probe_https,
            445: self._probe_smb,
            3306: self._probe_mysql,
            3389: self._probe_rdp,
            5432: self._probe_postgresql,
            5900: self._probe_vnc,
            6379: self._probe_redis,
            27017: self._probe_mongodb,
        }
    
    def detect_service(self, target: str, port: int, timeout: int = 5) -> Dict:
        """
        Detect service and version on given port
        
        Returns:
            Dictionary with service name, version, and additional info
        """
        result = {
            'port': port,
            'service': 'unknown',
            'version': '',
            'banner': '',
            'cpe': '',  # Common Platform Enumeration
            'fingerprint': ''
        }
        
        try:
            if port in self.service_probes:
                result = self.service_probes[port](target, port, timeout)
            else:
                # Generic banner grabbing
                result = self._generic_banner_grab(target, port, timeout)
        except Exception as e:
            result['banner'] = f"Error: {str(e)}"
        
        return result
    
    def _generic_banner_grab(self, target: str, port: int, timeout: int) -> Dict:
        """Generic banner grabbing for unknown services"""
        result = {
            'port': port,
            'service': 'unknown',
            'version': '',
            'banner': '',
            'cpe': '',
            'fingerprint': ''
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target, port))
            
            # Send generic probe
            sock.send(b"\r\n")
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            result['banner'] = banner.strip()
            
            # Try to identify service from banner
            result['service'], result['version'] = self._parse_banner(banner)
            sock.close()
            
        except socket.timeout:
            result['banner'] = "Timeout - service might be listening but not responding"
        except Exception as e:
            result['banner'] = f"Error: {str(e)}"
        
        return result
    
    def _probe_ftp(self, target: str, port: int, timeout: int) -> Dict:
        """FTP service probe"""
        result = self._generic_banner_grab(target, port, timeout)
        
        # Parse FTP banner
        banner = result['banner']
        if 'vsFTPd' in banner:
            match = re.search(r'vsFTPd (\d+\.\d+\.\d+)', banner)
            if match:
                result['version'] = match.group(1)
        elif 'ProFTPD' in banner:
            match = re.search(r'ProFTPD (\d+\.\d+\.\d+)', banner)
            if match:
                result['version'] = match.group(1)
        elif 'Microsoft FTP Service' in banner:
            result['version'] = 'Microsoft IIS FTP'
        
        result['service'] = 'ftp'
        return result
    
    def _probe_ssh(self, target: str, port: int, timeout: int) -> Dict:
        """SSH service probe"""
        result = {
            'port': port,
            'service': 'ssh',
            'version': '',
            'banner': '',
            'cpe': '',
            'fingerprint': ''
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target, port))
            
            # Receive SSH banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            result['banner'] = banner.strip()
            
            # Parse SSH version
            match = re.search(r'SSH-(\d+\.\d+)-([^\s]+)', banner)
            if match:
                result['version'] = match.group(2)
            
            sock.close()
            
        except Exception as e:
            result['banner'] = f"Error: {str(e)}"
        
        return result
    
    def _probe_http(self, target: str, port: int, timeout: int) -> Dict:
        """HTTP service probe with version detection"""
        result = {
            'port': port,
            'service': 'http',
            'version': '',
            'banner': '',
            'cpe': '',
            'fingerprint': '',
            'server': ''
        }
        
        try:
            import socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target, port))
            
            # Send HTTP request
            request = f"HEAD / HTTP/1.0\r\nHost: {target}\r\n\r\n"
            sock.send(request.encode())
            
            # Receive response
            response = b''
            while True:
                try:
                    data = sock.recv(1024)
                    if not data:
                        break
                    response += data
                except socket.timeout:
                    break
            
            sock.close()
            
            # Parse headers
            headers = response.decode('utf-8', errors='ignore')
            result['banner'] = headers[:500]
            
            # Extract Server header
            match = re.search(r'Server: (.+?)\r\n', headers, re.IGNORECASE)
            if match:
                result['server'] = match.group(1)
                result['version'] = result['server']
            
            # Detect specific web servers
            if 'Apache' in headers:
                result['service'] = 'http (Apache)'
                match = re.search(r'Apache/(\d+\.\d+\.\d+)', headers)
                if match:
                    result['version'] = match.group(1)
            elif 'nginx' in headers:
                result['service'] = 'http (nginx)'
                match = re.search(r'nginx/(\d+\.\d+\.\d+)', headers)
                if match:
                    result['version'] = match.group(1)
            elif 'IIS' in headers:
                result['service'] = 'http (Microsoft IIS)'
                match = re.search(r'Microsoft-IIS/(\d+\.\d+)', headers)
                if match:
                    result['version'] = match.group(1)
            
        except Exception as e:
            result['banner'] = f"Error: {str(e)}"
        
        return result
    
    def _probe_https(self, target: str, port: int, timeout: int) -> Dict:
        """HTTPS service probe with SSL/TLS information"""
        result = {
            'port': port,
            'service': 'https',
            'version': '',
            'banner': '',
            'cpe': '',
            'fingerprint': '',
            'ssl_info': {}
        }
        
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target, port))
            
            ssl_sock = context.wrap_socket(sock, server_hostname=target)
            
            # Get SSL certificate info
            cert = ssl_sock.getpeercert()
            result['ssl_info'] = {
                'subject': dict(x[0] for x in cert['subject']),
                'issuer': dict(x[0] for x in cert['issuer']),
                'version': cert.get('version'),
                'notBefore': cert.get('notBefore'),
                'notAfter': cert.get('notAfter')
            }
            
            # Send HTTP request
            request = f"HEAD / HTTP/1.0\r\nHost: {target}\r\n\r\n"
            ssl_sock.send(request.encode())
            
            response = ssl_sock.recv(1024).decode('utf-8', errors='ignore')
            result['banner'] = response[:500]
            
            # Extract Server header
            match = re.search(r'Server: (.+?)\r\n', response, re.IGNORECASE)
            if match:
                result['version'] = match.group(1)
            
            ssl_sock.close()
            
        except Exception as e:
            result['banner'] = f"Error: {str(e)}"
        
        return result
    
    def _probe_mysql(self, target: str, port: int, timeout: int) -> Dict:
        """MySQL database probe"""
        result = {
            'port': port,
            'service': 'mysql',
            'version': '',
            'banner': '',
            'cpe': '',
            'fingerprint': ''
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target, port))
            
            # Receive MySQL greeting
            data = sock.recv(1024)
            result['banner'] = binascii.hexlify(data).decode()[:100]
            
            # Parse MySQL version (packet format)
            if len(data) > 5:
                version_start = data.find(b'\x00', 5) + 1
                if version_start > 5:
                    version_end = data.find(b'\x00', version_start)
                    if version_end > version_start:
                        version = data[version_start:version_end].decode('utf-8', errors='ignore')
                        result['version'] = version
            
            sock.close()
            
        except Exception as e:
            result['banner'] = f"Error: {str(e)}"
        
        return result
    
    def _probe_postgresql(self, target: str, port: int, timeout: int) -> Dict:
        """PostgreSQL database probe"""
        result = {
            'port': port,
            'service': 'postgresql',
            'version': '',
            'banner': '',
            'cpe': '',
            'fingerprint': ''
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target, port))
            
            # Send PostgreSQL SSL request
            ssl_request = bytes([0, 0, 0, 8, 4, 210, 22, 0])
            sock.send(ssl_request)
            
            response = sock.recv(1024)
            result['banner'] = binascii.hexlify(response).decode()[:100]
            
            sock.close()
            
        except Exception as e:
            result['banner'] = f"Error: {str(e)}"
        
        return result
    
    def _probe_redis(self, target: str, port: int, timeout: int) -> Dict:
        """Redis service probe"""
        result = self._generic_banner_grab(target, port, timeout)
        result['service'] = 'redis'
        
        if '+OK' in result['banner'] or '-ERR' in result['banner']:
            result['version'] = 'Redis detected'
        
        return result
    
    def _probe_mongodb(self, target: str, port: int, timeout: int) -> Dict:
        """MongoDB service probe"""
        result = {
            'port': port,
            'service': 'mongodb',
            'version': '',
            'banner': '',
            'cpe': '',
            'fingerprint': ''
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target, port))
            
            # MongoDB wire protocol - isMaster command
            ismaster = bytes.fromhex('3a000000eaffffff64625f6b65796e657400000000000000000000000000000000000000000000000000000000000000000069734d6173746572000100000000')
            sock.send(ismaster)
            
            response = sock.recv(1024)
            result['banner'] = binascii.hexlify(response).decode()[:100]
            
            # Parse version from response
            if b'mongodb' in response.lower():
                match = re.search(r'(\d+\.\d+\.\d+)', response.decode(errors='ignore'))
                if match:
                    result['version'] = match.group(1)
            
            sock.close()
            
        except Exception as e:
            result['banner'] = f"Error: {str(e)}"
        
        return result
    
    def _probe_smb(self, target: str, port: int, timeout: int) -> Dict:
        """SMB/CIFS service probe"""
        result = {
            'port': port,
            'service': 'smb',
            'version': '',
            'banner': '',
            'cpe': '',
            'fingerprint': ''
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target, port))
            
            # SMB negotiation request (simplified)
            sock.send(b'\x00\x00\x00\x85\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xfe\x00\x00\x00\x00\x00\x62\x00\x02\x50\x43\x20\x4e\x45\x54\x57\x4f\x52\x4b\x20\x50\x52\x4f\x47\x52\x41\x4d\x20\x31\x2e\x30\x00\x02\x4c\x41\x4e\x4d\x41\x4e\x31\x2e\x30\x00\x02\x57\x69\x6e\x64\x6f\x77\x73\x20\x66\x6f\x72\x20\x57\x6f\x72\x6b\x67\x72\x6f\x75\x70\x73\x20\x33\x2e\x31\x61\x00\x02\x4c\x4d\x31\x2e\x32\x58\x30\x30\x32\x00\x02\x4c\x41\x4e\x4d\x41\x4e\x32\x2e\x31\x00\x02\x4e\x54\x20\x4c\x4d\x20\x30\x2e\x31\x32\x00')
            
            response = sock.recv(1024)
            result['banner'] = binascii.hexlify(response).decode()[:200]
            
            # Try to detect SMB version
            if b'Windows' in response:
                result['version'] = 'Windows SMB'
            elif b'Samba' in response:
                result['version'] = 'Samba'
            
            sock.close()
            
        except Exception as e:
            result['banner'] = f"Error: {str(e)}"
        
        return result
    
    def _probe_rdp(self, target: str, port: int, timeout: int) -> Dict:
        """RDP service probe"""
        result = {
            'port': port,
            'service': 'rdp',
            'version': '',
            'banner': '',
            'cpe': '',
            'fingerprint': ''
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target, port))
            
            # RDP connection request
            rdp_request = bytes.fromhex('030000130ed000001234000200080000000000')
            sock.send(rdp_request)
            
            response = sock.recv(1024)
            result['banner'] = binascii.hexlify(response).decode()[:200]
            
            # Parse RDP version
            if len(response) > 11:
                rdp_version = response[11]
                if rdp_version == 0:
                    result['version'] = 'RDP 4.0'
                elif rdp_version == 1:
                    result['version'] = 'RDP 5.0'
                elif rdp_version == 2:
                    result['version'] = 'RDP 5.1'
                elif rdp_version == 3:
                    result['version'] = 'RDP 5.2'
                elif rdp_version == 4:
                    result['version'] = 'RDP 6.0'
                elif rdp_version == 5:
                    result['version'] = 'RDP 6.1'
                elif rdp_version == 6:
                    result['version'] = 'RDP 7.0'
                elif rdp_version == 8:
                    result['version'] = 'RDP 8.0'
            
            sock.close()
            
        except Exception as e:
            result['banner'] = f"Error: {str(e)}"
        
        return result
    
    def _probe_vnc(self, target: str, port: int, timeout: int) -> Dict:
        """VNC service probe"""
        result = self._generic_banner_grab(target, port, timeout)
        result['service'] = 'vnc'
        
        # Parse VNC version
        if 'RFB' in result['banner']:
            match = re.search(r'RFB (\d+\.\d+)', result['banner'])
            if match:
                result['version'] = match.group(1)
        
        return result
    
    def _probe_telnet(self, target: str, port: int, timeout: int) -> Dict:
        """Telnet service probe"""
        result = self._generic_banner_grab(target, port, timeout)
        result['service'] = 'telnet'
        return result
    
    def _probe_smtp(self, target: str, port: int, timeout: int) -> Dict:
        """SMTP service probe"""
        result = self._generic_banner_grab(target, port, timeout)
        result['service'] = 'smtp'
        
        # Parse SMTP banner
        banner = result['banner']
        if 'ESMTP' in banner:
            result['version'] = 'ESMTP'
        
        return result
    
    def _probe_pop3(self, target: str, port: int, timeout: int) -> Dict:
        """POP3 service probe"""
        result = self._generic_banner_grab(target, port, timeout)
        result['service'] = 'pop3'
        return result
    
    def _probe_imap(self, target: str, port: int, timeout: int) -> Dict:
        """IMAP service probe"""
        result = self._generic_banner_grab(target, port, timeout)
        result['service'] = 'imap'
        return result
    
    def _probe_rpc(self, target: str, port: int, timeout: int) -> Dict:
        """RPC service probe"""
        result = self._generic_banner_grab(target, port, timeout)
        result['service'] = 'rpcbind'
        return result
    
    def _probe_windows_rpc(self, target: str, port: int, timeout: int) -> Dict:
        """Windows RPC service probe"""
        result = self._generic_banner_grab(target, port, timeout)
        result['service'] = 'windows-rpc'
        return result
    
    def _parse_banner(self, banner: str) -> Tuple[str, str]:
        """Parse service banner to identify service and version"""
        service = 'unknown'
        version = ''
        
        # Common service patterns
        patterns = {
            'ssh': r'SSH-',
            'ftp': r'FTP|vsFTPd|ProFTPD',
            'http': r'HTTP|Apache|nginx|IIS',
            'smtp': r'SMTP|ESMTP',
            'pop3': r'POP3',
            'imap': r'IMAP',
            'mysql': r'mysql|MariaDB',
            'postgres': r'PostgreSQL',
            'redis': r'redis',
            'mongodb': r'MongoDB',
            'vnc': r'RFB|VNC',
            'telnet': r'telnet',
            'rdp': r'RDP'
        }
        
        for svc, pattern in patterns.items():
            if re.search(pattern, banner, re.IGNORECASE):
                service = svc
                break
        
        return service, version