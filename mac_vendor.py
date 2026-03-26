#!/usr/bin/env python3
"""
MAC Vendor Database Module
Uses external API with local cache and extended local database
"""

import requests
import json
import re
from typing import Optional, Dict
import time
import os


class MACVendorDB:
    """MAC address vendor lookup using local database + external API"""
    
    def __init__(self, cache_file="mac_cache.json"):
        self.cache_file = cache_file
        self.cache = self._load_cache()
        self.api_url = "https://api.macvendors.com/"
        
        # Расширенная локальная база производителей
        self.local_db = self._load_local_database()
    
    def _load_local_database(self) -> Dict[str, str]:
        """Загрузка расширенной локальной базы производителей"""
        return {
            # Apple
            "00:00:00": "Apple, Inc.",
            "00:03:93": "Apple, Inc.",
            "00:05:02": "Apple, Inc.",
            "00:0A:27": "Apple, Inc.",
            "00:0A:95": "Apple, Inc.",
            "00:0D:93": "Apple, Inc.",
            "00:11:24": "Apple, Inc.",
            "00:14:51": "Apple, Inc.",
            "00:16:CB": "Apple, Inc.",
            "00:17:F2": "Apple, Inc.",
            "00:1B:63": "Apple, Inc.",
            "00:1E:52": "Apple, Inc.",
            "00:1F:5B": "Apple, Inc.",
            "00:21:E9": "Apple, Inc.",
            "00:23:6C": "Apple, Inc.",
            "00:24:36": "Apple, Inc.",
            "00:25:00": "Apple, Inc.",
            "00:26:08": "Apple, Inc.",
            "00:26:B0": "Apple, Inc.",
            "00:27:AF": "Apple, Inc.",
            "04:0C:CE": "Apple, Inc.",
            "08:00:07": "Apple, Inc.",
            "08:66:98": "Apple, Inc.",
            "0C:15:0A": "Apple, Inc.",
            "10:40:F3": "Apple, Inc.",
            "14:10:9F": "Apple, Inc.",
            "18:3E:EF": "Apple, Inc.",
            "1C:AB:A7": "Apple, Inc.",
            "20:76:93": "Apple, Inc.",
            "24:AB:81": "Apple, Inc.",
            "28:37:37": "Apple, Inc.",
            "2C:F0:5D": "Apple, Inc.",
            "30:F7:C5": "Apple, Inc.",
            "34:12:98": "Apple, Inc.",
            "38:0F:4A": "Apple, Inc.",
            "3C:07:54": "Apple, Inc.",
            "40:6C:8F": "Apple, Inc.",
            "44:2A:60": "Apple, Inc.",
            "48:43:7C": "Apple, Inc.",
            "4C:32:75": "Apple, Inc.",
            "50:1A:A5": "Apple, Inc.",
            "54:AE:27": "Apple, Inc.",
            "58:55:CA": "Apple, Inc.",
            "5C:96:9D": "Apple, Inc.",
            "60:33:4B": "Apple, Inc.",
            "64:20:9C": "Apple, Inc.",
            "68:5B:35": "Apple, Inc.",
            "6C:40:8F": "Apple, Inc.",
            "70:56:81": "Apple, Inc.",
            "74:E1:B6": "Apple, Inc.",
            "78:31:C1": "Apple, Inc.",
            "7C:04:D0": "Apple, Inc.",
            "80:BE:05": "Apple, Inc.",
            "84:38:38": "Apple, Inc.",
            "88:66:5A": "Apple, Inc.",
            "8C:2D:AA": "Apple, Inc.",
            "90:27:E4": "Apple, Inc.",
            "94:94:26": "Apple, Inc.",
            "98:00:6A": "Apple, Inc.",
            "9C:F3:87": "Apple, Inc.",
            "A0:99:9B": "Apple, Inc.",
            "A4:2B:8C": "Apple, Inc.",
            "A8:66:7F": "Apple, Inc.",
            "AC:7A:08": "Apple, Inc.",
            "B0:65:BD": "Apple, Inc.",
            "B4:7C:9C": "Apple, Inc.",
            "B8:4D:12": "Apple, Inc.",
            "BC:52:B7": "Apple, Inc.",
            "C0:2B:51": "Apple, Inc.",
            "C4:2C:03": "Apple, Inc.",
            "C8:2A:14": "Apple, Inc.",
            "CC:08:E0": "Apple, Inc.",
            "D0:23:DB": "Apple, Inc.",
            "D4:9A:20": "Apple, Inc.",
            "D8:96:85": "Apple, Inc.",
            "DC:2B:61": "Apple, Inc.",
            "E0:2A:82": "Apple, Inc.",
            "E4:CE:8F": "Apple, Inc.",
            "E8:06:88": "Apple, Inc.",
            "EC:35:86": "Apple, Inc.",
            "F0:18:98": "Apple, Inc.",
            "F4:5C:89": "Apple, Inc.",
            "F8:1E:DF": "Apple, Inc.",
            "FC:25:3F": "Apple, Inc.",
            
            # Cisco
            "00:00:0C": "Cisco Systems, Inc.",
            "00:01:42": "Cisco Systems, Inc.",
            "00:01:63": "Cisco Systems, Inc.",
            "00:02:16": "Cisco Systems, Inc.",
            "00:02:8A": "Cisco Systems, Inc.",
            "00:02:FD": "Cisco Systems, Inc.",
            "00:03:6B": "Cisco Systems, Inc.",
            "00:03:E3": "Cisco Systems, Inc.",
            "00:04:27": "Cisco Systems, Inc.",
            "00:04:9A": "Cisco Systems, Inc.",
            "00:05:9A": "Cisco Systems, Inc.",
            "00:07:0D": "Cisco Systems, Inc.",
            "00:09:11": "Cisco Systems, Inc.",
            "00:0A:41": "Cisco Systems, Inc.",
            "00:0B:45": "Cisco Systems, Inc.",
            "00:0C:85": "Cisco Systems, Inc.",
            "00:0D:28": "Cisco Systems, Inc.",
            "00:0E:38": "Cisco Systems, Inc.",
            "00:0F:34": "Cisco Systems, Inc.",
            "00:10:7A": "Cisco Systems, Inc.",
            "00:11:5C": "Cisco Systems, Inc.",
            "00:12:44": "Cisco Systems, Inc.",
            "00:13:5F": "Cisco Systems, Inc.",
            "00:14:6C": "Cisco Systems, Inc.",
            "00:15:2B": "Cisco Systems, Inc.",
            "00:16:46": "Cisco Systems, Inc.",
            "00:17:94": "Cisco Systems, Inc.",
            "00:18:74": "Cisco Systems, Inc.",
            "00:19:AA": "Cisco Systems, Inc.",
            "00:1A:6C": "Cisco Systems, Inc.",
            "00:1B:0C": "Cisco Systems, Inc.",
            "00:1C:0E": "Cisco Systems, Inc.",
            "00:1D:45": "Cisco Systems, Inc.",
            "00:1E:7A": "Cisco Systems, Inc.",
            "00:1F:9E": "Cisco Systems, Inc.",
            
            # Intel
            "00:01:03": "Intel Corporation",
            "00:01:80": "Intel Corporation",
            "00:02:B3": "Intel Corporation",
            "00:03:47": "Intel Corporation",
            "00:04:23": "Intel Corporation",
            "00:05:1C": "Intel Corporation",
            "00:07:E9": "Intel Corporation",
            "00:08:2D": "Intel Corporation",
            "00:09:6B": "Intel Corporation",
            "00:0A:CD": "Intel Corporation",
            "00:0B:6A": "Intel Corporation",
            "00:0C:41": "Intel Corporation",
            "00:0D:56": "Intel Corporation",
            "00:0E:0C": "Intel Corporation",
            "00:0F:FE": "Intel Corporation",
            "00:10:B5": "Intel Corporation",
            "00:11:2F": "Intel Corporation",
            "00:12:F0": "Intel Corporation",
            "00:13:20": "Intel Corporation",
            "00:14:22": "Intel Corporation",
            "00:15:00": "Intel Corporation",
            "00:16:6F": "Intel Corporation",
            "00:17:42": "Intel Corporation",
            "00:18:DE": "Intel Corporation",
            "00:19:D1": "Intel Corporation",
            "00:1A:70": "Intel Corporation",
            "00:1B:21": "Intel Corporation",
            "00:1C:42": "Intel Corporation",
            "00:1D:09": "Intel Corporation",
            "00:1E:37": "Intel Corporation",
            "00:1F:3C": "Intel Corporation",
            "00:21:5A": "Intel Corporation",
            
            # VMware
            "00:0C:29": "VMware, Inc.",
            "00:50:56": "VMware, Inc.",
            "00:05:69": "VMware, Inc.",
            "00:0C:29": "VMware, Inc.",
            
            # Microsoft
            "00:0D:3A": "Microsoft Corporation",
            "00:15:5D": "Microsoft Corporation",
            "00:50:F2": "Microsoft Corporation",
            "08:00:27": "Oracle Corporation (VirtualBox)",
            
            # Broadcom
            "00:0F:20": "Broadcom Corporation",
            "00:10:18": "Broadcom Corporation",
            "00:1A:6E": "Broadcom Corporation",
            
            # Realtek
            "00:04:AC": "Realtek Semiconductor Corp.",
            "00:0E:2E": "Realtek Semiconductor Corp.",
            "00:1B:FC": "Realtek Semiconductor Corp.",
            "00:E0:4C": "Realtek Semiconductor Corp.",
            
            # Qualcomm
            "00:0A:F5": "Qualcomm Technologies, Inc.",
            "00:0B:86": "Qualcomm Technologies, Inc.",
            "00:1A:7D": "Qualcomm Technologies, Inc.",
            
            # Samsung
            "00:01:4A": "Samsung Electronics Co.,Ltd",
            "00:13:77": "Samsung Electronics Co.,Ltd",
            "00:16:32": "Samsung Electronics Co.,Ltd",
            "00:18:6B": "Samsung Electronics Co.,Ltd",
            "00:1A:8C": "Samsung Electronics Co.,Ltd",
            
            # Huawei
            "00:18:82": "Huawei Technologies Co., Ltd",
            "00:1A:8B": "Huawei Technologies Co., Ltd",
            "00:1E:10": "Huawei Technologies Co., Ltd",
            "00:22:AA": "Huawei Technologies Co., Ltd",
            
            # ZTE
            "00:1A:6B": "ZTE Corporation",
            "00:1C:0A": "ZTE Corporation",
            
            # TP-Link
            "00:0A:EB": "TP-Link Technologies Co., Ltd.",
            "00:1D:0F": "TP-Link Technologies Co., Ltd.",
            "00:25:86": "TP-Link Technologies Co., Ltd.",
            "14:CC:20": "TP-Link Technologies Co., Ltd.",
            "20:DC:E6": "TP-Link Technologies Co., Ltd.",
            "28:6C:07": "TP-Link Technologies Co., Ltd.",
            "30:46:9A": "TP-Link Technologies Co., Ltd.",
            "38:83:45": "TP-Link Technologies Co., Ltd.",
            "40:16:7E": "TP-Link Technologies Co., Ltd.",
            "50:C7:BF": "TP-Link Technologies Co., Ltd.",
            "60:32:B1": "TP-Link Technologies Co., Ltd.",
            "70:4D:7B": "TP-Link Technologies Co., Ltd.",
            "80:3F:5D": "TP-Link Technologies Co., Ltd.",
            "90:2B:34": "TP-Link Technologies Co., Ltd.",
            "A0:F3:C1": "TP-Link Technologies Co., Ltd.",
            "B8:2A:72": "TP-Link Technologies Co., Ltd.",
            "C0:25:5C": "TP-Link Technologies Co., Ltd.",
            "D0:17:C2": "TP-Link Technologies Co., Ltd.",
            "E4:F3:F5": "TP-Link Technologies Co., Ltd.",
            "F0:FE:6B": "TP-Link Technologies Co., Ltd.",
            
            # D-Link
            "00:17:9A": "D-Link Corporation",
            "00:1C:F0": "D-Link Corporation",
            "00:22:B0": "D-Link Corporation",
            "00:24:01": "D-Link Corporation",
            "1C:AF:F7": "D-Link Corporation",
            "24:7E:82": "D-Link Corporation",
            "34:26:0D": "D-Link Corporation",
            "3C:CD:93": "D-Link Corporation",
            "54:75:6E": "D-Link Corporation",
            "78:44:76": "D-Link Corporation",
            "7C:DD:90": "D-Link Corporation",
            "84:1B:5E": "D-Link Corporation",
            "94:10:3E": "D-Link Corporation",
            "B0:C4:E7": "D-Link Corporation",
            "C0:56:E3": "D-Link Corporation",
            "E0:B9:4D": "D-Link Corporation",
            
            # Asus
            "00:0C:6E": "ASUSTek Computer Inc.",
            "00:17:31": "ASUSTek Computer Inc.",
            "00:1A:92": "ASUSTek Computer Inc.",
            "00:1F:1F": "ASUSTek Computer Inc.",
            "00:22:15": "ASUSTek Computer Inc.",
            "04:D4:C4": "ASUSTek Computer Inc.",
            "0C:9D:92": "ASUSTek Computer Inc.",
            "14:DA:E9": "ASUSTek Computer Inc.",
            "1C:1B:0D": "ASUSTek Computer Inc.",
            "20:16:E8": "ASUSTek Computer Inc.",
            "24:05:0F": "ASUSTek Computer Inc.",
            "28:D2:44": "ASUSTek Computer Inc.",
            "2C:56:DC": "ASUSTek Computer Inc.",
            "30:5A:3A": "ASUSTek Computer Inc.",
            "34:97:F6": "ASUSTek Computer Inc.",
            "38:2C:4A": "ASUSTek Computer Inc.",
            "3C:7C:3F": "ASUSTek Computer Inc.",
            "40:16:9F": "ASUSTek Computer Inc.",
            "44:39:C4": "ASUSTek Computer Inc.",
            "48:02:2A": "ASUSTek Computer Inc.",
            "4C:ED:FB": "ASUSTek Computer Inc.",
            "50:3E:AA": "ASUSTek Computer Inc.",
            "54:04:A6": "ASUSTek Computer Inc.",
            "58:BD:A3": "ASUSTek Computer Inc.",
            "58:FB:84": "ASUSTek Computer Inc.",
            "5C:51:4F": "ASUSTek Computer Inc.",
            "60:30:D4": "ASUSTek Computer Inc.",
            "64:80:99": "ASUSTek Computer Inc.",
            "68:72:51": "ASUSTek Computer Inc.",
            "6C:4B:90": "ASUSTek Computer Inc.",
            "70:54:D2": "ASUSTek Computer Inc.",
            "74:D0:2B": "ASUSTek Computer Inc.",
            "78:92:9C": "ASUSTek Computer Inc.",
            "7C:10:C9": "ASUSTek Computer Inc.",
            "80:5A:04": "ASUSTek Computer Inc.",
            "84:2A:55": "ASUSTek Computer Inc.",
            "88:53:95": "ASUSTek Computer Inc.",
            "8C:AA:CE": "ASUSTek Computer Inc.",
            "90:27:2C": "ASUSTek Computer Inc.",
            "94:DE:80": "ASUSTek Computer Inc.",
            "98:28:A6": "ASUSTek Computer Inc.",
            "9C:5C:8E": "ASUSTek Computer Inc.",
            "A0:F3:C1": "ASUSTek Computer Inc.",
            "A4:2B:8C": "ASUSTek Computer Inc.",
            "A8:5E:45": "ASUSTek Computer Inc.",
            "AC:9E:17": "ASUSTek Computer Inc.",
            "B0:6E:BF": "ASUSTek Computer Inc.",
            "B4:6D:83": "ASUSTek Computer Inc.",
            "B8:3E:59": "ASUSTek Computer Inc.",
            "BC:AE:C5": "ASUSTek Computer Inc.",
            "C0:3F:D5": "ASUSTek Computer Inc.",
            "C4:43:8F": "ASUSTek Computer Inc.",
            "C8:60:00": "ASUSTek Computer Inc.",
            "CC:2D:21": "ASUSTek Computer Inc.",
            "D0:17:C2": "ASUSTek Computer Inc.",
            "D4:3D:7E": "ASUSTek Computer Inc.",
            "D8:50:E6": "ASUSTek Computer Inc.",
            "DC:85:DE": "ASUSTek Computer Inc.",
            "E0:3F:49": "ASUSTek Computer Inc.",
            "E4:6F:13": "ASUSTek Computer Inc.",
            "E8:94:F6": "ASUSTek Computer Inc.",
            "EC:9B:F3": "ASUSTek Computer Inc.",
            "F0:79:59": "ASUSTek Computer Inc.",
            "F4:6D:04": "ASUSTek Computer Inc.",
            "F8:32:E4": "ASUSTek Computer Inc.",
            "FC:45:96": "ASUSTek Computer Inc.",
            
            # Raspberry Pi
            "B8:27:EB": "Raspberry Pi Foundation",
            "DC:A6:32": "Raspberry Pi Foundation",
            "E4:5F:01": "Raspberry Pi Foundation",
            
            # Hon Hai / Foxconn (ваш MAC)
            "00:0F:FE": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "00:15:E9": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "00:18:82": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "00:1A:6B": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "00:1C:F0": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "00:23:24": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "00:24:8C": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "00:25:64": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "00:26:82": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "00:30:18": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "0C:96:E6": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "10:BF:48": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "14:AB:C5": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "18:28:61": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "1C:5F:2B": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "20:16:E8": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "24:4B:FE": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "28:2C:B2": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "2C:54:91": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "30:85:A9": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "34:23:87": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "38:0B:40": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "3C:A6:2F": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "40:6C:8F": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "44:37:E6": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "48:5B:39": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "4C:5E:0C": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "50:1A:A5": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "54:60:09": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "58:66:BA": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "5C:51:4F": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "60:67:20": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "64:BC:0C": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "68:DB:54": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "6C:96:CF": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "70:1C:E7": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "74:29:AF": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "78:2B:46": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "7C:61:93": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "80:AA:BE": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "84:1B:77": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "88:66:5A": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "8C:6D:50": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "90:2E:1F": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "94:A1:A2": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "98:FE:94": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "9C:F3:87": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "A0:51:0B": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "A4:3A:2C": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "A8:5E:45": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "AC:9C:E4": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "B0:6E:BF": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "B4:75:0E": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "B8:6B:23": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "BC:6E:E2": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "C0:56:E3": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "C4:1A:DF": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "C8:0E:14": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "CC:2D:21": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "D0:37:45": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "D4:61:DA": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "D8:50:E6": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "DC:2B:61": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "E0:94:67": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "E4:6F:13": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "E8:6A:64": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "EC:89:F5": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "F0:79:59": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "F4:8B:F9": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "F8:0F:41": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            "FC:98:47": "Hon Hai Precision Industry Co., Ltd. (Foxconn)",
            
            # Другие производители
            "00:1B:2F": "Dell Inc.",
            "00:21:70": "Dell Inc.",
            "00:24:E8": "Dell Inc.",
            "00:1C:23": "Hewlett Packard",
            "00:21:5A": "Hewlett Packard",
            "00:25:B3": "Hewlett Packard",
            "00:1A:4B": "Lenovo",
            "00:1C:25": "Lenovo",
            "00:24:7E": "Lenovo",
            "00:0F:B0": "Netgear",
            "00:1F:33": "Netgear",
            "00:26:F2": "Netgear",
            "00:0D:88": "Belkin International",
            "00:1A:70": "Acer Incorporated",
            "00:23:8B": "Acer Incorporated",
            "00:1A:E0": "Sony Corporation",
            "00:24:BE": "Sony Corporation",
            "00:19:CB": "LG Electronics",
            "00:1C:DF": "LG Electronics",
            "58:FB:84": "AzureWave Technologies Inc."
        }
    
    def _load_cache(self) -> Dict[str, str]:
        """Load cached MAC vendor mappings"""
        try:
            if os.path.exists(self.cache_file):
                with open(self.cache_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
        except:
            pass
        return {}
    
    def _save_cache(self):
        """Save cache to file"""
        try:
            with open(self.cache_file, 'w', encoding='utf-8') as f:
                json.dump(self.cache, f, ensure_ascii=False, indent=2)
        except:
            pass
    
    def _format_mac(self, mac: str) -> str:
        """Format MAC address to standard format"""
        # Удаляем разделители
        mac = re.sub(r'[^a-fA-F0-9]', '', mac)
        
        # Проверяем, что это MAC (12 hex символов)
        if len(mac) >= 12:
            # Возвращаем первые 6 символов (3 байта) для поиска по OUI
            return mac[:6].upper()
        return mac.upper()
    
    def _format_full_mac(self, mac: str) -> str:
        """Format full MAC address to XX:XX:XX:XX:XX:XX format"""
        # Удаляем разделители
        mac = re.sub(r'[^a-fA-F0-9]', '', mac)
        
        if len(mac) >= 12:
            # Форматируем как XX:XX:XX:XX:XX:XX
            formatted = ':'.join(mac[i:i+2] for i in range(0, 12, 2))
            return formatted.upper()
        return mac.upper()
    
    def get_vendor(self, mac: str) -> str:
        """
        Get vendor name from MAC address using local DB + API
        
        Args:
            mac: MAC address (any format)
        
        Returns:
            Vendor name or "Unknown"
        """
        if not mac or mac == 'N/A':
            return "Unknown"
        
        # Форматируем MAC для поиска OUI
        formatted_mac = self._format_mac(mac)
        
        # Проверяем кэш сначала
        if formatted_mac in self.cache:
            return self.cache[formatted_mac]
        
        # Проверяем локальную базу
        if formatted_mac in self.local_db:
            vendor = self.local_db[formatted_mac]
            self.cache[formatted_mac] = vendor
            self._save_cache()
            return vendor
        
        # Пробуем через API
        try:
            response = requests.get(
                self.api_url + formatted_mac,
                timeout=5
            )
            
            if response.status_code == 200:
                vendor = response.text.strip()
                if vendor and not vendor.startswith("Not Found"):
                    self.cache[formatted_mac] = vendor
                    self._save_cache()
                    return vendor
            
        except requests.exceptions.RequestException:
            pass
        except Exception:
            pass
        
        return "Unknown"
    
    def get_vendor_batch(self, mac_addresses: list) -> Dict[str, str]:
        """
        Get vendors for multiple MAC addresses
        
        Args:
            mac_addresses: List of MAC addresses
        
        Returns:
            Dictionary mapping MAC to vendor
        """
        results = {}
        
        for mac in mac_addresses:
            results[mac] = self.get_vendor(mac)
            # Rate limiting - avoid hitting API too fast
            time.sleep(0.1)
        
        return results
    
    def clear_cache(self):
        """Clear the MAC vendor cache"""
        self.cache = {}
        self._save_cache()
    
    def get_cache_stats(self) -> Dict:
        """Get cache statistics"""
        return {
            'size': len(self.cache),
            'cache_file': self.cache_file
        }
    
    def add_custom_vendor(self, oui: str, vendor: str):
        """Add custom vendor to local database"""
        oui = self._format_mac(oui)
        self.local_db[oui] = vendor
        self._save_cache()