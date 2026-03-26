#!/usr/bin/env python3
"""
Port Database Module
Contains information about common ports and services
"""

from typing import Dict, List, Optional


class PortDatabase:
    """Database of common ports and services"""
    
    def __init__(self):
        self.ports_db = self._initialize_database()
    
    def _initialize_database(self) -> Dict[int, Dict]:
        """Initialize the port database"""
        return {
            # Web services
            80: {
                'name': 'http',
                'description': 'HTTP web server',
                'protocol': 'tcp',
                'vulnerabilities': ['Directory traversal', 'XSS', 'SQL injection']
            },
            443: {
                'name': 'https',
                'description': 'HTTPS encrypted web server',
                'protocol': 'tcp',
                'vulnerabilities': ['SSL/TLS vulnerabilities', 'Certificate issues']
            },
            8080: {
                'name': 'http-proxy',
                'description': 'HTTP proxy or alternate web server',
                'protocol': 'tcp',
                'vulnerabilities': ['Default credentials', 'Information disclosure']
            },
            8443: {
                'name': 'https-alt',
                'description': 'Alternate HTTPS port',
                'protocol': 'tcp',
                'vulnerabilities': ['SSL/TLS vulnerabilities']
            },
            
            # Remote access
            22: {
                'name': 'ssh',
                'description': 'SSH remote administration',
                'protocol': 'tcp',
                'vulnerabilities': ['Weak passwords', 'SSH vulnerabilities']
            },
            23: {
                'name': 'telnet',
                'description': 'Telnet remote administration (insecure)',
                'protocol': 'tcp',
                'vulnerabilities': ['Plaintext passwords', 'Man-in-the-middle']
            },
            3389: {
                'name': 'rdp',
                'description': 'Remote Desktop Protocol',
                'protocol': 'tcp',
                'vulnerabilities': ['BlueKeep vulnerability', 'Weak passwords']
            },
            5900: {
                'name': 'vnc',
                'description': 'VNC remote desktop',
                'protocol': 'tcp',
                'vulnerabilities': ['Weak authentication', 'Default passwords']
            },
            
            # File sharing
            21: {
                'name': 'ftp',
                'description': 'File Transfer Protocol',
                'protocol': 'tcp',
                'vulnerabilities': ['Anonymous access', 'Plaintext passwords']
            },
            445: {
                'name': 'smb',
                'description': 'SMB file sharing (Windows)',
                'protocol': 'tcp',
                'vulnerabilities': ['EternalBlue', 'SMB relay attacks']
            },
            139: {
                'name': 'netbios-ssn',
                'description': 'NetBIOS session service',
                'protocol': 'tcp',
                'vulnerabilities': ['Information disclosure']
            },
            2049: {
                'name': 'nfs',
                'description': 'Network File System',
                'protocol': 'tcp',
                'vulnerabilities': ['Insecure exports', 'No authentication']
            },
            
            # Email services
            25: {
                'name': 'smtp',
                'description': 'SMTP mail server',
                'protocol': 'tcp',
                'vulnerabilities': ['Open relay', 'User enumeration']
            },
            110: {
                'name': 'pop3',
                'description': 'POP3 email retrieval',
                'protocol': 'tcp',
                'vulnerabilities': ['Plaintext passwords']
            },
            143: {
                'name': 'imap',
                'description': 'IMAP email retrieval',
                'protocol': 'tcp',
                'vulnerabilities': ['Plaintext passwords']
            },
            993: {
                'name': 'imaps',
                'description': 'IMAP over SSL',
                'protocol': 'tcp',
                'vulnerabilities': ['SSL/TLS vulnerabilities']
            },
            995: {
                'name': 'pop3s',
                'description': 'POP3 over SSL',
                'protocol': 'tcp',
                'vulnerabilities': ['SSL/TLS vulnerabilities']
            },
            
            # Database services
            3306: {
                'name': 'mysql',
                'description': 'MySQL database',
                'protocol': 'tcp',
                'vulnerabilities': ['Weak passwords', 'SQL injection']
            },
            5432: {
                'name': 'postgresql',
                'description': 'PostgreSQL database',
                'protocol': 'tcp',
                'vulnerabilities': ['Weak passwords', 'SQL injection']
            },
            1433: {
                'name': 'mssql',
                'description': 'Microsoft SQL Server',
                'protocol': 'tcp',
                'vulnerabilities': ['Weak passwords', 'SQL injection']
            },
            27017: {
                'name': 'mongodb',
                'description': 'MongoDB NoSQL database',
                'protocol': 'tcp',
                'vulnerabilities': ['No authentication', 'MongoDB injection']
            },
            6379: {
                'name': 'redis',
                'description': 'Redis key-value store',
                'protocol': 'tcp',
                'vulnerabilities': ['No authentication', 'Remote code execution']
            },
            
            # Network services
            53: {
                'name': 'dns',
                'description': 'DNS server',
                'protocol': 'udp/tcp',
                'vulnerabilities': ['DNS spoofing', 'Zone transfer']
            },
            67: {
                'name': 'dhcp',
                'description': 'DHCP server',
                'protocol': 'udp',
                'vulnerabilities': ['DHCP starvation', 'Rogue DHCP']
            },
            123: {
                'name': 'ntp',
                'description': 'NTP time service',
                'protocol': 'udp',
                'vulnerabilities': ['NTP amplification DDoS']
            },
            161: {
                'name': 'snmp',
                'description': 'SNMP network management',
                'protocol': 'udp',
                'vulnerabilities': ['Default community strings', 'Information disclosure']
            },
            
            # Windows services
            135: {
                'name': 'rpc',
                'description': 'RPC endpoint mapper',
                'protocol': 'tcp',
                'vulnerabilities': ['Remote code execution']
            },
            137: {
                'name': 'netbios-ns',
                'description': 'NetBIOS name service',
                'protocol': 'udp',
                'vulnerabilities': ['Information disclosure']
            },
            138: {
                'name': 'netbios-dgm',
                'description': 'NetBIOS datagram service',
                'protocol': 'udp',
                'vulnerabilities': ['Information disclosure']
            },
            
            # Proxy and VPN
            1080: {
                'name': 'socks',
                'description': 'SOCKS proxy',
                'protocol': 'tcp',
                'vulnerabilities': ['Open proxy']
            },
            1723: {
                'name': 'pptp',
                'description': 'PPTP VPN',
                'protocol': 'tcp',
                'vulnerabilities': ['Weak encryption', 'PPTP vulnerabilities']
            },
            1194: {
                'name': 'openvpn',
                'description': 'OpenVPN',
                'protocol': 'udp',
                'vulnerabilities': ['SSL/TLS vulnerabilities']
            },
            
            # Other common services
            111: {
                'name': 'rpcbind',
                'description': 'RPC port mapper',
                'protocol': 'tcp/udp',
                'vulnerabilities': ['Information disclosure']
            },
            514: {
                'name': 'syslog',
                'description': 'Syslog logging service',
                'protocol': 'udp',
                'vulnerabilities': ['Log injection']
            },
            873: {
                'name': 'rsync',
                'description': 'Rsync file synchronization',
                'protocol': 'tcp',
                'vulnerabilities': ['Insecure shares', 'Anonymous access']
            },
            1521: {
                'name': 'oracle',
                'description': 'Oracle database',
                'protocol': 'tcp',
                'vulnerabilities': ['Weak passwords', 'SQL injection']
            },
            2222: {
                'name': 'ssh-alt',
                'description': 'Alternate SSH port',
                'protocol': 'tcp',
                'vulnerabilities': ['Weak passwords']
            },
            8081: {
                'name': 'http-alt',
                'description': 'Alternate HTTP port',
                'protocol': 'tcp',
                'vulnerabilities': ['Web application vulnerabilities']
            },
            9200: {
                'name': 'elasticsearch',
                'description': 'Elasticsearch',
                'protocol': 'tcp',
                'vulnerabilities': ['Remote code execution', 'Information disclosure']
            },
            27018: {
                'name': 'mongodb-shard',
                'description': 'MongoDB shard server',
                'protocol': 'tcp',
                'vulnerabilities': ['No authentication']
            },
             # Альтернативные веб-порты
            3000: {
                'name': 'rails-dev',
                'description': 'Ruby on Rails / Node.js development server',
                'protocol': 'tcp',
                'vulnerabilities': ['Development mode enabled', 'Debug information disclosure']
            },
            5000: {
                'name': 'flask-dev',
                'description': 'Flask / Python development server',
                'protocol': 'tcp',
                'vulnerabilities': ['Debug mode enabled', 'Console access']
            },
            8000: {
                'name': 'python-http',
                'description': 'Python HTTP server / Django',
                'protocol': 'tcp',
                'vulnerabilities': ['Directory listing', 'Source code disclosure']
            },
            8080: {
                'name': 'http-alt',
                'description': 'Alternative HTTP port (Tomcat, Jenkins, Proxy)',
                'protocol': 'tcp',
                'vulnerabilities': ['Default credentials', 'Information disclosure']
            },
            8443: {
                'name': 'https-alt',
                'description': 'Alternative HTTPS port',
                'protocol': 'tcp',
                'vulnerabilities': ['SSL/TLS vulnerabilities', 'Self-signed certificates']
            },
            8888: {
                'name': 'http-alt',
                'description': 'Jupyter Notebook / Alternative HTTP',
                'protocol': 'tcp',
                'vulnerabilities': ['No authentication', 'Token exposure']
            },
            9000: {
                'name': 'php-fpm',
                'description': 'PHP-FPM / Web application',
                'protocol': 'tcp',
                'vulnerabilities': ['Configuration exposure', 'Remote execution']
            },
            9200: {
                'name': 'elasticsearch',
                'description': 'Elasticsearch HTTP API',
                'protocol': 'tcp',
                'vulnerabilities': ['Remote code execution', 'Data exposure']
            },
            
            # Прокси
            3128: {
                'name': 'squid',
                'description': 'Squid HTTP proxy',
                'protocol': 'tcp',
                'vulnerabilities': ['Open proxy', 'Cache poisoning']
            },
            8081: {
                'name': 'http-proxy',
                'description': 'HTTP proxy / Alternative port',
                'protocol': 'tcp',
                'vulnerabilities': ['Open proxy', 'Default credentials']
            },
            
            # Игровые серверы
            25565: {
                'name': 'minecraft',
                'description': 'Minecraft Java Edition server',
                'protocol': 'tcp',
                'vulnerabilities': ['Server list spoofing', 'DoS attacks']
            },
            27015: {
                'name': 'steam',
                'description': 'Steam / Source engine server',
                'protocol': 'tcp',
                'vulnerabilities': ['Server query exposure']
            },
            
            # Контейнеры
            2375: {
                'name': 'docker',
                'description': 'Docker REST API (unencrypted)',
                'protocol': 'tcp',
                'vulnerabilities': ['Remote code execution', 'No authentication']
            },
            6443: {
                'name': 'kubernetes',
                'description': 'Kubernetes API server',
                'protocol': 'tcp',
                'vulnerabilities': ['Unauthorized access', 'Misconfiguration']
            },
            
            # Дополнительные почтовые
            465: {
                'name': 'smtps',
                'description': 'SMTP over SSL',
                'protocol': 'tcp',
                'vulnerabilities': ['SSL/TLS vulnerabilities']
            },
            587: {
                'name': 'smtp-submit',
                'description': 'SMTP mail submission',
                'protocol': 'tcp',
                'vulnerabilities': ['Open relay', 'Weak authentication']
            },
            
            # VNC
            5800: {
                'name': 'vnc-http',
                'description': 'VNC over HTTP',
                'protocol': 'tcp',
                'vulnerabilities': ['Weak authentication']
            },
            
            # Промышленные протоколы
            502: {
                'name': 'modbus',
                'description': 'Modbus industrial protocol',
                'protocol': 'tcp',
                'vulnerabilities': ['No authentication', 'Man-in-the-middle']
            },
        }
    
    def get_service(self, port: int) -> Optional[Dict]:
        """Get service information for a specific port"""
        return self.ports_db.get(port)
    
    def search_service(self, service_name: str) -> List[int]:
        """Search for ports by service name"""
        ports = []
        service_name_lower = service_name.lower()
        
        for port, info in self.ports_db.items():
            if service_name_lower in info['name'].lower():
                ports.append(port)
        
        return ports
    
    def get_all_services(self) -> Dict[int, Dict]:
        """Get all services"""
        return self.ports_db
    
    def add_service(self, port: int, name: str, description: str = "", vulnerabilities: List[str] = None):
        """Add custom service to database"""
        self.ports_db[port] = {
            'name': name,
            'description': description,
            'protocol': 'tcp',
            'vulnerabilities': vulnerabilities or []
        }