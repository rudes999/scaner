# requests>=2.28.0
# ipaddress>=1.0.23
# beautifulsoup4>=4.11.0
# getmac>=0.8.2


#!/usr/bin/env python3
"""
Network Scanner Core Module
Handles network discovery, port scanning, and OS detection
"""

import re
import platform
import subprocess
import socket
import threading
import queue
import ipaddress
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime
import time
import struct
import os

try:
    from getmac import get_mac_address
    GETMAC_AVAILABLE = True
except ImportError:
    GETMAC_AVAILABLE = False

class ScanResult:
    """Class to store scan results"""
    
    def __init__(self, target: str):
        self.target = target
        self.hostname = ""
        self.status = "down"
        self.mac_address = ""
        self.open_ports = []
        self.port_versions = {}
        self.os_info = None
        self.scan_time = datetime.now().isoformat()
        self.additional_info = {}
    
    def to_dict(self) -> Dict:
        """Convert scan results to dictionary"""
        return {
            'target': self.target,
            'hostname': self.hostname,
            'status': self.status,
            'mac_address': self.mac_address,
            'open_ports': self.open_ports,
            'port_versions': self.port_versions,
            'os_info': self.os_info,
            'scan_time': self.scan_time,
            'additional_info': self.additional_info
        }
    
    def __str__(self) -> str:
        """String representation of scan results"""
        result = f"""
Scan Results for {self.target}
{'=' * 50}
Hostname: {self.hostname}
Status: {self.status}
MAC Address: {self.mac_address}
Open Ports: {len(self.open_ports)}
"""
        if self.open_ports:
            result += "\nOpen Ports:\n"
            for port in self.open_ports:
                version = self.port_versions.get(port, "")
                result += f"  {port}/tcp - open{ (' - ' + version) if version else ''}\n"
        
        if self.os_info:
            result += f"\nOS Detection: {self.os_info}\n"
        
        return result


class NetworkScanner:
    """Main network scanner class"""
    
    def __init__(self):
        self.common_ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 
                             993, 995, 1723, 3306, 3389, 5900, 8080]
        
        # OS detection signatures
        self.os_signatures = {
            'windows': [135, 139, 445, 3389],
            'linux': [22, 111, 3306],
            'macos': [22, 88, 548, 631],
            'freebsd': [22, 111]
        }
    
    def scan(self, target: str, ports: str = "1-1000", timeout: int = 2, 
             threads: int = 100, scan_type: str = "connect", 
             os_detection: bool = False, version_detection: bool = False) -> ScanResult:
        """
        Perform network scan on target
        
        Args:
            target: IP address or hostname
            ports: Port range (e.g., "1-1000", "80,443,8080")
            timeout: Timeout in seconds
            threads: Number of threads for scanning
            scan_type: "connect" or "syn"
            os_detection: Enable OS detection
            version_detection: Enable version detection
        
        Returns:
            ScanResult object
        """
        result = ScanResult(target)
        
        # Resolve hostname
        try:
            result.hostname = socket.gethostbyaddr(target)[0]
        except:
            result.hostname = target
        
        # Check if host is up
        if not self._is_host_up(target, timeout):
            return result
        
        result.status = "up"
        
        # Get MAC address (for local network)
        result.mac_address = self._get_mac_address(target)
        
        # Parse ports
        port_list = self._parse_ports(ports)
        
        # Perform port scan
        if scan_type == "syn" and self._has_admin_privileges():
            open_ports = self._syn_scan(target, port_list, timeout, threads)
        else:
            open_ports = self._tcp_connect_scan(target, port_list, timeout, threads)
        
        result.open_ports = open_ports
        
        # Version detection
        if version_detection and open_ports:
            result.port_versions = self._detect_versions(target, open_ports, timeout)
        
        # OS detection
        if os_detection:
            result.os_info = self._detect_os(target, open_ports)
        
        return result
    
    def scan_from_arp(self) -> List[Dict]:
        """
        Получение всех устройств из ARP таблицы
        Это самый быстрый способ!
        """
        results = []
        
        try:
            if platform.system().lower() == "windows":
                result = subprocess.run(
                    ['arp', '-a'],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    encoding='cp866'
                )
                
                for line in result.stdout.split('\n'):
                    # Ищем IP и MAC
                    ip_match = re.search(r'\d+\.\d+\.\d+\.\d+', line)
                    mac_match = re.search(r'([0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2}', line, re.IGNORECASE)
                    
                    if ip_match and mac_match:
                        ip = ip_match.group()
                        mac = mac_match.group(0).upper().replace('-', ':')
                        
                        # Пропускаем broadcast и multicast
                        if ip.endswith('.255') or ip == '255.255.255.255':
                            continue
                        
                        # Пропускаем свой IP
                        if ip == self._get_my_ip():
                            continue
                        
                        manufacturer = self.mac_db.get_vendor(mac)
                        
                        results.append({
                            'ip': ip,
                            'mac': mac,
                            'manufacturer': manufacturer,
                            'status': 'up'
                        })
        except Exception as e:
            print(f"ARP scan error: {e}")
        
        return results

    def _get_my_ip(self) -> str:
        """Получение IP адреса текущего компьютера"""
        try:
            hostname = socket.gethostname()
            return socket.gethostbyname(hostname)
        except:
            return "127.0.0.1"
    
    def _is_host_up(self, target: str, timeout: int) -> bool:
        try:
            if platform.system().lower() == "windows":
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                startupinfo.wShowWindow = subprocess.SW_HIDE
                
                response = subprocess.run(
                    ['ping', '-n', '1', '-w', str(timeout * 1000), target],
                    capture_output=True,
                    timeout=timeout + 1,
                    startupinfo=startupinfo,
                    creationflags=0x08000000
                )
            else:
                response = subprocess.run(
                    ['ping', '-c', '1', '-W', str(timeout), target],
                    capture_output=True,
                    timeout=timeout + 1
                )
            return response.returncode == 0
        except:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((target, 80))
                sock.close()
                return result == 0
            except:
                return False
    
    def _get_mac_address(self, ip: str) -> str:
        """
        Get MAC address for IP using multiple methods
        Returns MAC address in format XX:XX:XX:XX:XX:XX or empty string
        """
        # Проверяем, что это действительно IP-адрес, а не MAC
        if re.match(r'^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$', ip):
            return ip  # Это уже MAC, возвращаем как есть
        
        try:
            # Метод 1: Используем getmac библиотеку
            try:
                from getmac import get_mac_address
                mac = get_mac_address(ip=ip)
                if mac and self._is_valid_mac(mac):
                    return mac.upper()
            except ImportError:
                pass
            except Exception:
                pass
            
            # Метод 2: Проверяем, не свой ли это IP
            try:
                hostname = socket.gethostname()
                local_ip = socket.gethostbyname(hostname)
                
                if ip == local_ip or ip == "127.0.0.1":
                    # Это свой компьютер, получаем MAC через другой метод
                    mac = self._get_own_mac()
                    if mac and self._is_valid_mac(mac):
                        return mac.upper()
            except:
                pass
            
            # Метод 3: Через системную ARP-таблицу
            mac = self._get_mac_from_arp(ip)
            if mac and self._is_valid_mac(mac):
                return mac
            
            # Метод 4: Пробуем через ping (обновляет ARP-таблицу)
            mac = self._get_mac_with_ping(ip)
            if mac and self._is_valid_mac(mac):
                return mac
            
        except Exception:
            pass
        
        return ""
    
    def get_all_arp_devices(self) -> List[Dict]:
        """
        Получение всех устройств из ARP таблицы
        Это самый быстрый и точный способ для локальной сети
        """
        devices = []
        
        try:
            if platform.system().lower() == "windows":
                result = subprocess.run(
                    ['arp', '-a'],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    encoding='cp866'
                )
                
                for line in result.stdout.split('\n'):
                    # Ищем IP адрес
                    ip_match = re.search(r'\d+\.\d+\.\d+\.\d+', line)
                    # Ищем MAC адрес
                    mac_match = re.search(r'([0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2}', line, re.IGNORECASE)
                    
                    if ip_match and mac_match:
                        ip = ip_match.group()
                        mac = mac_match.group(0).upper().replace('-', ':')
                        
                        # Пропускаем широковещательные адреса
                        if ip.endswith('.255') or ip == '255.255.255.255':
                            continue
                        
                        # Пропускаем свой IP
                        try:
                            my_ip = socket.gethostbyname(socket.gethostname())
                            if ip == my_ip:
                                continue
                        except:
                            pass
                        
                        # Определяем производителя
                        manufacturer = self.mac_db.get_vendor(mac)
                        
                        devices.append({
                            'ip': ip,
                            'mac': mac,
                            'manufacturer': manufacturer,
                            'status': 'up'
                        })
                        
            else:
                # Linux/Mac
                result = subprocess.run(
                    ['arp', '-n'],
                    capture_output=True,
                    text=True,
                    timeout=3
                )
                
                for line in result.stdout.split('\n'):
                    parts = line.split()
                    if len(parts) >= 3:
                        ip = parts[0]
                        mac = parts[2].upper()
                        
                        # Пропускаем неполные адреса
                        if ip == 'Address' or ip == '?':
                            continue
                        
                        if ip.endswith('.255') or ip == '255.255.255.255':
                            continue
                        
                        try:
                            my_ip = socket.gethostbyname(socket.gethostname())
                            if ip == my_ip:
                                continue
                        except:
                            pass
                        
                        # Проверяем, что MAC корректный
                        if re.match(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$', mac, re.IGNORECASE):
                            manufacturer = self.mac_db.get_vendor(mac)
                            
                            devices.append({
                                'ip': ip,
                                'mac': mac,
                                'manufacturer': manufacturer,
                                'status': 'up'
                            })
                        
        except Exception as e:
            print(f"ARP scan error: {e}")
        
        return devices

    def scan_subnet_arp(self, subnet: str = None) -> List[Dict]:
        """
        Сканирование всей подсети через ARP запросы
        Это самый быстрый и надежный способ найти все устройства
        """
        if subnet is None:
            # Получаем текущую подсеть
            my_ip = self._get_my_ip()
            if my_ip and my_ip != "127.0.0.1":
                # Определяем подсеть (например, 192.168.25.0/24)
                ip_parts = my_ip.split('.')
                subnet = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
        
        devices = []
        
        try:
            # Генерируем все IP в подсети
            network = ipaddress.ip_network(subnet, strict=False)
            
            # Создаем очередь для IP
            ip_queue = queue.Queue()
            for ip in network.hosts():
                ip_queue.put(str(ip))
            
            results_lock = threading.Lock()
            
            def arp_worker():
                """Рабочий поток для ARP сканирования"""
                while True:
                    try:
                        ip = ip_queue.get_nowait()
                    except queue.Empty:
                        break
                    
                    # Пропускаем свой IP
                    if ip == self._get_my_ip():
                        ip_queue.task_done()
                        continue
                    
                    # Пингуем для обновления ARP таблицы
                    if self._is_host_up(ip, 1):
                        # Получаем MAC
                        mac = self._get_mac_address(ip)
                        if mac and self._is_valid_mac(mac):
                            manufacturer = self.mac_db.get_vendor(mac)
                            
                            with results_lock:
                                devices.append({
                                    'ip': ip,
                                    'mac': mac,
                                    'manufacturer': manufacturer,
                                    'status': 'up'
                                })
                    
                    ip_queue.task_done()
            
            # Запускаем потоки
            threads = []
            for _ in range(100):  # 100 потоков для быстрого сканирования
                t = threading.Thread(target=arp_worker)
                t.daemon = True
                t.start()
                threads.append(t)
            
            # Ждем завершения
            ip_queue.join()
            for t in threads:
                t.join(timeout=1)
            
        except Exception as e:
            print(f"Subnet scan error: {e}")
        
        return devices
    
    def _is_valid_mac(self, mac: str) -> bool:
        """Проверяет, является ли строка корректным MAC-адресом"""
        # MAC должен быть в формате XX:XX:XX:XX:XX:XX или XX-XX-XX-XX-XX-XX
        pattern = r'^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$'
        return bool(re.match(pattern, mac, re.IGNORECASE))
    
    def _get_mac_from_arp(self, ip: str) -> str:
        """Получение MAC из ARP-таблицы системы"""
        try:
            if platform.system().lower() == "windows":
                # Windows: arp -a
                result = subprocess.run(
                    ['arp', '-a', ip],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    encoding='cp866'
                )
                
                # Парсим вывод Windows
                for line in result.stdout.split('\n'):
                    if ip in line:
                        # Ищем MAC в формате XX-XX-XX-XX-XX-XX или XX:XX:XX:XX:XX:XX
                        mac_match = re.search(r'([0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2}', line, re.IGNORECASE)
                        if mac_match:
                            mac = mac_match.group(0).upper()
                            # Преобразуем в формат XX:XX:XX:XX:XX:XX
                            mac = mac.replace('-', ':')
                            return mac
            else:
                # Linux/Mac: arp -n
                result = subprocess.run(
                    ['arp', '-n', ip],
                    capture_output=True,
                    text=True,
                    timeout=3
                )
                
                for line in result.stdout.split('\n'):
                    if ip in line:
                        mac_match = re.search(r'([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', line, re.IGNORECASE)
                        if mac_match:
                            return mac_match.group(0).upper()
        except Exception as e:
            print(f"Debug ARP error: {e}")
        
        return ""
    
    def _get_mac_with_ping(self, ip: str) -> str:
        try:
            if platform.system().lower() == "windows":
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                startupinfo.wShowWindow = subprocess.SW_HIDE
                
                subprocess.run(
                    ['ping', '-n', '1', '-w', '1000', ip],
                    capture_output=True,
                    timeout=2,
                    startupinfo=startupinfo,
                    creationflags=0x08000000
                )
            else:
                subprocess.run(
                    ['ping', '-c', '1', '-W', '1', ip],
                    capture_output=True,
                    timeout=2
                )
            
            time.sleep(0.2)
            return self._get_mac_from_arp(ip)
        except:
            pass
        return ""
    
    def _get_own_mac(self) -> str:
        """Получение MAC-адреса своего компьютера"""
        import uuid
        try:
            # Метод 1: Через UUID
            mac = uuid.getnode()
            if mac:
                # Преобразуем в формат XX:XX:XX:XX:XX:XX
                mac_hex = ':'.join(('%012X' % mac)[i:i+2] for i in range(0, 12, 2))
                return mac_hex.upper()
        except:
            pass
        
        try:
            # Метод 2: Через WMI на Windows
            result = subprocess.run(
                ['getmac', '/v', '/fo', 'list'],
                capture_output=True,
                text=True,
                timeout=3
            )
            
            for line in result.stdout.split('\n'):
                if 'Physical Address' in line:
                    mac_match = re.search(r'([0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2}', line, re.IGNORECASE)
                    if mac_match:
                        mac = mac_match.group(0).upper()
                        mac = mac.replace('-', ':')
                        return mac
        except:
            pass
        
        return ""
    
    def _parse_ports(self, ports: str) -> List[int]:
        """Parse port string into list of integers"""
        port_list = []
        
        if '-' in ports:
            start, end = map(int, ports.split('-'))
            port_list = list(range(start, min(end + 1, 65536)))
        elif ',' in ports:
            port_list = [int(p.strip()) for p in ports.split(',')]
        else:
            port_list = [int(ports)]
        
        return port_list
    
    def _tcp_connect_scan(self, target: str, ports: List[int], timeout: int, threads: int) -> List[int]:
        """Perform TCP Connect scan"""
        open_ports = []
        port_queue = queue.Queue()
        
        for port in ports:
            port_queue.put(port)
        
        def worker():
            while not port_queue.empty():
                try:
                    port = port_queue.get_nowait()
                except:
                    break
                
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(timeout)
                    result = sock.connect_ex((target, port))
                    sock.close()
                    
                    if result == 0:
                        open_ports.append(port)
                except:
                    pass
        
        # Create threads
        thread_list = []
        for _ in range(min(threads, len(ports))):
            t = threading.Thread(target=worker)
            t.start()
            thread_list.append(t)
        
        # Wait for all threads
        for t in thread_list:
            t.join()
        
        return sorted(open_ports)
    
    def _syn_scan(self, target: str, ports: List[int], timeout: int, threads: int) -> List[int]:
        """Perform SYN scan (requires admin privileges)"""
        # Note: Full SYN scan implementation requires raw sockets
        # This is a simplified version using connect scan with message
        return self._tcp_connect_scan(target, ports, timeout, threads)
    
    def _detect_versions(self, target: str, ports: List[int], timeout: int) -> Dict[int, str]:
        """Detect service versions on open ports"""
        versions = {}
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                sock.connect((target, port))
                
                # Send probe based on port
                probes = {
                    80: "HEAD / HTTP/1.0\r\n\r\n",
                    443: "HEAD / HTTP/1.0\r\n\r\n",
                    22: "SSH-2.0-Client\r\n",
                    21: "HELP\r\n",  # FTP probe
                    25: "HELO\r\n",
                    3306: "\x00",
                    21: "HELP\r\n",  # FTP
                    21: "USER anonymous\r\n",  # FTP anonymous login
                }
                
                # Специальные пробы для разных протоколов
                if port == 21:
                    # FTP - пробуем получить баннер
                    sock.send(b"HELP\r\n")
                    banner = sock.recv(1024).decode('utf-8', errors='ignore')
                    
                    # Парсим версию FTP
                    if "vsFTPd" in banner:
                        version_match = re.search(r'vsFTPd (\d+\.\d+\.\d+)', banner)
                        if version_match:
                            versions[port] = f"vsFTPd {version_match.group(1)}"
                        else:
                            versions[port] = "vsFTPd"
                    elif "ProFTPD" in banner:
                        version_match = re.search(r'ProFTPD (\d+\.\d+\.\d+)', banner)
                        if version_match:
                            versions[port] = f"ProFTPD {version_match.group(1)}"
                        else:
                            versions[port] = "ProFTPD"
                    elif "FileZilla" in banner:
                        versions[port] = "FileZilla Server"
                    elif "Microsoft FTP Service" in banner:
                        versions[port] = "Microsoft IIS FTP"
                    else:
                        versions[port] = banner.strip()[:50]
                        
                elif port == 80 or port == 443:
                    # HTTP/HTTPS - пробуем получить Server заголовок
                    if port == 443:
                        # HTTPS нужно через SSL
                        import ssl
                        context = ssl.create_default_context()
                        context.check_hostname = False
                        context.verify_mode = ssl.CERT_NONE
                        ssl_sock = context.wrap_socket(sock, server_hostname=target)
                        request = f"HEAD / HTTP/1.0\r\nHost: {target}\r\n\r\n"
                        ssl_sock.send(request.encode())
                        response = ssl_sock.recv(4096).decode('utf-8', errors='ignore')
                        ssl_sock.close()
                    else:
                        request = f"HEAD / HTTP/1.0\r\nHost: {target}\r\n\r\n"
                        sock.send(request.encode())
                        response = sock.recv(4096).decode('utf-8', errors='ignore')
                    
                    # Ищем Server заголовок
                    server_match = re.search(r'Server: (.+?)\r\n', response, re.IGNORECASE)
                    if server_match:
                        versions[port] = server_match.group(1).strip()
                    else:
                        # Если Server не найден, ищем другой заголовок
                        powered_match = re.search(r'X-Powered-By: (.+?)\r\n', response, re.IGNORECASE)
                        if powered_match:
                            versions[port] = powered_match.group(1).strip()
                        else:
                            versions[port] = "Unknown"
                            
                else:
                    # Generic probe
                    probe = probes.get(port, "\r\n")
                    sock.send(probe.encode())
                    banner = sock.recv(1024).decode('utf-8', errors='ignore')
                    versions[port] = banner.strip()[:50]
                
                sock.close()
                
            except Exception as e:
                versions[port] = f"Error: {str(e)[:50]}"
        
        return versions
    
    def _detect_os(self, target: str, open_ports: List[int]) -> str:
        """Detect operating system based on open ports"""
        for os_name, ports in self.os_signatures.items():
            matches = sum(1 for port in ports if port in open_ports)
            if matches >= len(ports) * 0.7:  # 70% match
                return os_name.capitalize()
        return "Unknown"
    
    def _has_admin_privileges(self) -> bool:
        """Check if running with admin/root privileges"""
        if platform.system().lower() == "windows":
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.geteuid() == 0
    
    def get_host_info(self, ip: str) -> Dict[str, Any]:
        """Get detailed host information"""
        info = {
            'ip': ip,
            'hostname': '',
            'mac': '',
            'status': 'unknown'
        }
        
        try:
            info['hostname'] = socket.gethostbyaddr(ip)[0]
        except:
            pass
        
        info['mac'] = self._get_mac_address(ip)
        info['status'] = 'up' if self._is_host_up(ip, 2) else 'down'
        
        return info
    
    def scan_network(self, network: str, timeout: int = 2) -> List[str]:
        """Scan network for live hosts"""
        live_hosts = []
        
        try:
            network_obj = ipaddress.ip_network(network, strict=False)
            hosts = list(network_obj.hosts())
            
            def check_host(ip):
                if self._is_host_up(str(ip), timeout):
                    live_hosts.append(str(ip))
            
            # Create threads for scanning
            threads = []
            for host in hosts:
                t = threading.Thread(target=check_host, args=(host,))
                t.start()
                threads.append(t)
                
                # Limit thread creation
                if len(threads) >= 100:
                    for t in threads:
                        t.join()
                    threads = []
            
            # Wait for remaining threads
            for t in threads:
                t.join()
            
        except Exception as e:
            print(f"[-] Network scan failed: {e}")
        
        return live_hosts