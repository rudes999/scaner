#!/usr/bin/env python3
import sys
import re
import time
import threading
import socket
import ipaddress
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

from PyQt5.QtWidgets import *
from PyQt5.QtCore import *
from PyQt5.QtGui import *

from scanner import NetworkScanner
from database import PortDatabase
from mac_vendor import MACVendorDB


class WorkerSignals(QObject):
    log = pyqtSignal(str, str)
    progress = pyqtSignal(int, int)
    finished = pyqtSignal(object, str)
    stopped = pyqtSignal()


class ScanWorker(QRunnable):
    def __init__(self, func, stop_flag, *args, **kwargs):
        super().__init__()
        self.func = func
        self.stop_flag = stop_flag
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()

    def run(self):
        try:
            result = self.func(self.stop_flag, *self.args, **self.kwargs)
            if not self.stop_flag.is_set():
                self.signals.finished.emit(result, "success")
        except Exception as e:
            self.signals.log.emit(f"Ошибка: {e}", "error")
            self.signals.finished.emit([], "error")
        finally:
            if self.stop_flag.is_set():
                self.signals.stopped.emit()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.scanner = NetworkScanner()
        self.port_db = PortDatabase()
        self.mac_db = MACVendorDB()
        
        self.threadpool = QThreadPool()
        self.current_worker = None
        self.stop_flag = threading.Event()
        self.scanning = False
        
        self.init_ui()
        self.setup_styles()
        
        self.log("Сканер IT-инфраструктуры готов к работе", "success")
        self.log("Введите IP-адрес или диапазон для сканирования", "info")

    def init_ui(self):
        self.setWindowTitle("NetSpector - Network Infrastructure Scanner")
        self.setGeometry(100, 100, 1200, 850)
        self.setMinimumSize(900, 650)
        
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setSpacing(6)
        main_layout.setContentsMargins(8, 8, 8, 8)
        
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        main_layout.addWidget(self.tabs)
        
        self.setup_network_tab()
        self.setup_ports_tab()
        self.setup_full_tab()
        self.setup_vuln_tab()
        self.setup_ports_info_tab()
        
        splitter = QSplitter(Qt.Vertical)
        main_layout.addWidget(splitter)
        
        self.output = QTextEdit()
        self.output.setReadOnly(True)
        self.output.setFont(QFont("Consolas", 10))
        self.output.setLineWrapMode(QTextEdit.NoWrap)
        splitter.addWidget(self.output)
        
        bottom = QWidget()
        bottom_layout = QHBoxLayout(bottom)
        bottom_layout.setContentsMargins(0, 0, 0, 0)
        
        self.btn_save = QPushButton("Сохранить отчёт")
        self.btn_save.clicked.connect(self.save_results)
        bottom_layout.addWidget(self.btn_save)
        
        self.btn_clear = QPushButton("Очистить")
        self.btn_clear.clicked.connect(self.clear_output)
        bottom_layout.addWidget(self.btn_clear)
        
        self.btn_export_html = QPushButton("Экспорт в HTML")
        self.btn_export_html.clicked.connect(self.export_html)
        bottom_layout.addWidget(self.btn_export_html)
        
        self.btn_export_csv = QPushButton("Экспорт в CSV")
        self.btn_export_csv.clicked.connect(self.export_csv)
        bottom_layout.addWidget(self.btn_export_csv)
        
        bottom_layout.addStretch()
        
        self.btn_stop = QPushButton("Остановить")
        self.btn_stop.setEnabled(False)
        self.btn_stop.setStyleSheet("background-color: #d9534f;")
        self.btn_stop.clicked.connect(self.stop_scan)
        bottom_layout.addWidget(self.btn_stop)
        
        self.btn_exit = QPushButton("Выход")
        self.btn_exit.clicked.connect(self.close)
        bottom_layout.addWidget(self.btn_exit)
        
        splitter.addWidget(bottom)
        splitter.setSizes([550, 80])
        
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_label = QLabel("Готов к работе")
        self.status_bar.addWidget(self.status_label)
        
        self.progress_label = QLabel("")
        self.status_bar.addPermanentWidget(self.progress_label)
        
        self.progress = QProgressBar()
        self.progress.setMaximumWidth(200)
        self.progress.setVisible(False)
        self.status_bar.addPermanentWidget(self.progress)

    def setup_network_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(10)
        layout.setContentsMargins(20, 20, 20, 20)
        
        form_layout = QFormLayout()
        form_layout.setSpacing(8)
        
        self.net_ip = QLineEdit("192.168.1.1-254")
        form_layout.addRow("IP-диапазон:", self.net_ip)
        
        hint = QLabel("Пример: 192.168.1.1-254, 192.168.1.0/24, 10.0.0.1-100, 172.16.0.0/16")
        hint.setStyleSheet("color: gray; font-size: 9pt")
        form_layout.addRow("", hint)
        
        self.net_timeout = QDoubleSpinBox()
        self.net_timeout.setRange(0.1, 10.0)
        self.net_timeout.setValue(1.0)
        self.net_timeout.setSuffix(" сек")
        form_layout.addRow("Таймаут:", self.net_timeout)
        
        self.net_threads = QSpinBox()
        self.net_threads.setRange(1, 500)
        self.net_threads.setValue(200)
        self.net_threads.setSuffix(" потоков")
        form_layout.addRow("Количество потоков:", self.net_threads)
        
        layout.addLayout(form_layout)
        
        btn_layout = QHBoxLayout()
        btn = QPushButton("Начать сканирование")
        btn.clicked.connect(self.start_network_scan)
        btn_layout.addWidget(btn)
        btn_layout.addStretch()
        layout.addLayout(btn_layout)
        
        line = QFrame()
        line.setFrameShape(QFrame.HLine)
        layout.addWidget(line)
        
        opts_label = QLabel("Дополнительные опции:")
        opts_label.setStyleSheet("font-weight: bold; margin-top: 5px;")
        layout.addWidget(opts_label)
        
        self.net_os = QCheckBox("Определение ОС")
        self.net_version = QCheckBox("Определение версий служб")
        self.net_version.setChecked(True)
        self.net_detailed = QCheckBox("Детальный вывод (MAC, производитель)")
        self.net_detailed.setChecked(True)
        layout.addWidget(self.net_os)
        layout.addWidget(self.net_version)
        layout.addWidget(self.net_detailed)
        
        layout.addStretch()
        self.tabs.addTab(tab, "Сканирование сети")

    def setup_ports_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(10)
        layout.setContentsMargins(20, 20, 20, 20)
        
        form_layout = QFormLayout()
        form_layout.setSpacing(8)
        
        self.ports_target = QLineEdit("192.168.1.1")
        form_layout.addRow("IP-адрес:", self.ports_target)
        
        self.ports_range = QLineEdit("1-1024")
        form_layout.addRow("Диапазон портов:", self.ports_range)
        
        self.ports_all = QCheckBox("Все порты (1-65535)")
        self.ports_all.toggled.connect(self.toggle_all_ports)
        form_layout.addRow("", self.ports_all)
        
        hint = QLabel("Пример: 1-1024, 22,80,443, 1-1000,8080,3306")
        hint.setStyleSheet("color: gray; font-size: 9pt")
        form_layout.addRow("", hint)
        
        self.ports_timeout = QDoubleSpinBox()
        self.ports_timeout.setRange(0.1, 10.0)
        self.ports_timeout.setValue(0.5)
        self.ports_timeout.setSuffix(" сек")
        form_layout.addRow("Таймаут:", self.ports_timeout)
        
        self.ports_threads = QSpinBox()
        self.ports_threads.setRange(1, 1000)
        self.ports_threads.setValue(300)
        self.ports_threads.setSuffix(" потоков")
        form_layout.addRow("Количество потоков:", self.ports_threads)
        
        layout.addLayout(form_layout)
        
        btn_layout = QHBoxLayout()
        btn = QPushButton("Начать сканирование")
        btn.clicked.connect(self.start_ports_scan)
        btn_layout.addWidget(btn)
        btn_layout.addStretch()
        layout.addLayout(btn_layout)
        
        line = QFrame()
        line.setFrameShape(QFrame.HLine)
        layout.addWidget(line)
        
        opts_label = QLabel("Дополнительные опции:")
        opts_label.setStyleSheet("font-weight: bold; margin-top: 5px;")
        layout.addWidget(opts_label)
        
        self.ports_version = QCheckBox("Определение версий служб")
        self.ports_version.setChecked(True)
        self.ports_banner = QCheckBox("Захват баннера (может занять больше времени)")
        self.ports_banner.setChecked(False)
        layout.addWidget(self.ports_version)
        layout.addWidget(self.ports_banner)
        
        layout.addStretch()
        self.tabs.addTab(tab, "Сканирование портов")

    def setup_full_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(10)
        layout.setContentsMargins(20, 20, 20, 20)
        
        form_layout = QFormLayout()
        form_layout.setSpacing(8)
        
        self.full_ip = QLineEdit("192.168.1.1-254")
        form_layout.addRow("IP-диапазон:", self.full_ip)
        
        self.full_ports = QLineEdit("1-1024")
        form_layout.addRow("Диапазон портов:", self.full_ports)
        
        self.full_all_ports = QCheckBox("Все порты (1-65535)")
        self.full_all_ports.toggled.connect(self.toggle_full_all_ports)
        form_layout.addRow("", self.full_all_ports)
        
        self.full_timeout = QDoubleSpinBox()
        self.full_timeout.setRange(0.1, 10.0)
        self.full_timeout.setValue(0.5)
        self.full_timeout.setSuffix(" сек")
        form_layout.addRow("Таймаут:", self.full_timeout)
        
        self.full_threads = QSpinBox()
        self.full_threads.setRange(1, 500)
        self.full_threads.setValue(150)
        self.full_threads.setSuffix(" потоков")
        form_layout.addRow("Количество потоков:", self.full_threads)
        
        layout.addLayout(form_layout)
        
        btn_layout = QHBoxLayout()
        btn = QPushButton("Начать сканирование")
        btn.clicked.connect(self.start_full_scan)
        btn_layout.addWidget(btn)
        btn_layout.addStretch()
        layout.addLayout(btn_layout)
        
        line = QFrame()
        line.setFrameShape(QFrame.HLine)
        layout.addWidget(line)
        
        opts_label = QLabel("Дополнительные опции:")
        opts_label.setStyleSheet("font-weight: bold; margin-top: 5px;")
        layout.addWidget(opts_label)
        
        self.full_os = QCheckBox("Определение ОС")
        self.full_version = QCheckBox("Определение версий служб")
        self.full_version.setChecked(True)
        layout.addWidget(self.full_os)
        layout.addWidget(self.full_version)
        
        layout.addStretch()
        self.tabs.addTab(tab, "Полное сканирование")

    def setup_vuln_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(12)
        layout.setContentsMargins(20, 20, 20, 20)
        
        self.vuln_url = QLineEdit("http://192.168.1.1")
        layout.addWidget(QLabel("URL:"))
        layout.addWidget(self.vuln_url)
        
        btn_sql = QPushButton("Проверить SQL-инъекции")
        btn_sql.clicked.connect(self.check_sql)
        layout.addWidget(btn_sql)
        
        btn_dirs = QPushButton("Поиск директорий")
        btn_dirs.clicked.connect(self.check_dirs)
        layout.addWidget(btn_dirs)
        
        btn_cve = QPushButton("Проверить CVE по портам")
        btn_cve.clicked.connect(self.check_cves)
        layout.addWidget(btn_cve)
        
        line = QFrame()
        line.setFrameShape(QFrame.HLine)
        layout.addWidget(line)
        
        layout.addWidget(QLabel("Проверка порта:"))
        self.port_check = QLineEdit()
        self.port_check.setPlaceholderText("Введите номер порта")
        layout.addWidget(self.port_check)
        
        btn_port = QPushButton("Проверить CVE для порта")
        btn_port.clicked.connect(self.check_port_cve)
        layout.addWidget(btn_port)
        
        layout.addStretch()
        self.tabs.addTab(tab, "Проверка уязвимостей")

    def setup_ports_info_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        
        search_layout = QHBoxLayout()
        self.port_search = QLineEdit()
        self.port_search.setPlaceholderText("Поиск порта или службы...")
        self.port_search.returnPressed.connect(self.search_port)
        search_layout.addWidget(self.port_search)
        
        btn_search = QPushButton("Найти")
        btn_search.clicked.connect(self.search_port)
        search_layout.addWidget(btn_search)
        layout.addLayout(search_layout)
        
        self.ports_table = QTableWidget()
        self.ports_table.setColumnCount(3)
        self.ports_table.setHorizontalHeaderLabels(["Порт", "Служба", "Описание"])
        self.ports_table.horizontalHeader().setStretchLastSection(True)
        self.ports_table.setAlternatingRowColors(True)
        self.ports_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.ports_table.itemSelectionChanged.connect(self.on_port_select)
        layout.addWidget(self.ports_table)
        
        self.port_detail = QTextEdit()
        self.port_detail.setReadOnly(True)
        self.port_detail.setMaximumHeight(120)
        self.port_detail.setFont(QFont("Consolas", 9))
        layout.addWidget(self.port_detail)
        
        self.load_ports_info()
        self.tabs.addTab(tab, "База портов")

    def load_ports_info(self):
        common_ports = [21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,
                        1433,1723,3306,3389,5432,5900,6379,8080,8443,27017,3000,
                        5000,8000,8888,9000,9200,3128,25565,27015,2375,6443]
        
        self.ports_table.setRowCount(len(common_ports))
        
        for i, port in enumerate(common_ports):
            service = self.port_db.get_service(port)
            if service:
                self.ports_table.setItem(i, 0, QTableWidgetItem(f"{port}/tcp"))
                self.ports_table.setItem(i, 1, QTableWidgetItem(service['name']))
                self.ports_table.setItem(i, 2, QTableWidgetItem(service.get('description', '')[:80]))
        
        self.ports_table.resizeColumnsToContents()

    def toggle_all_ports(self, checked):
        if checked:
            self.ports_range.setText("1-65535")
            self.ports_range.setEnabled(False)
        else:
            self.ports_range.setText("1-1024")
            self.ports_range.setEnabled(True)

    def toggle_full_all_ports(self, checked):
        if checked:
            self.full_ports.setText("1-65535")
            self.full_ports.setEnabled(False)
        else:
            self.full_ports.setText("1-1024")
            self.full_ports.setEnabled(True)

    def search_port(self):
        query = self.port_search.text().strip()
        if not query:
            return
        
        for row in range(self.ports_table.rowCount()):
            port = self.ports_table.item(row, 0).text()
            service = self.ports_table.item(row, 1).text()
            if query in port or query.lower() in service.lower():
                self.ports_table.selectRow(row)
                self.ports_table.scrollToItem(self.ports_table.item(row, 0))
                break

    def on_port_select(self):
        selected = self.ports_table.selectedItems()
        if not selected:
            return
        
        port_text = self.ports_table.item(selected[0].row(), 0).text()
        port = int(port_text.split('/')[0])
        
        service = self.port_db.get_service(port)
        if service:
            detail = f"=== Информация о порте {port} ===\n"
            detail += f"Служба: {service['name']}\n"
            detail += f"Протокол: {service.get('protocol', 'tcp')}\n"
            detail += f"Описание: {service.get('description', 'Нет описания')}"
            
            if 'vulnerabilities' in service and service['vulnerabilities']:
                detail += "\n\nИзвестные уязвимости:\n  - " + "\n  - ".join(service['vulnerabilities'])
            
            self.port_detail.setText(detail)

    def log(self, message, tag="info"):
        colors = {
            "error": "#cc0000",
            "success": "#008800",
            "warning": "#cc8800",
            "info": "#0066cc",
            "progress": "#4CAF50"
        }
        color = colors.get(tag, "#000000")
        self.output.setTextColor(QColor(color))
        self.output.append(message)
        self.output.ensureCursorVisible()

    def clear_output(self):
        self.output.clear()

    def stop_scan(self):
        self.stop_flag.set()
        self.log("Остановка сканирования...", "warning")
        self.btn_stop.setEnabled(False)

    def start_scan(self, worker):
        self.stop_flag.clear()
        self.scanning = True
        self.btn_save.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.progress.setVisible(True)
        self.progress.setRange(0, 0)
        self.status_label.setText("Сканирование...")
        self.current_worker = worker
        worker.signals.log.connect(self.log)
        worker.signals.progress.connect(self.update_progress)
        worker.signals.finished.connect(self.scan_finished)
        worker.signals.stopped.connect(self.scan_stopped)
        self.threadpool.start(worker)

    def scan_finished(self, results, status):
        self.scanning = False
        self.btn_save.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.progress.setVisible(False)
        self.progress_label.setText("")
        self.status_label.setText("Готов к работе")
        self.last_results = results
        self.last_type = status
        if results:
            self.log(f"Сканирование завершено. Найдено {len(results)} устройств/портов.", "success")

    def scan_stopped(self):
        self.scanning = False
        self.btn_save.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.progress.setVisible(False)
        self.progress_label.setText("")
        self.status_label.setText("Сканирование остановлено")
        self.log("Сканирование остановлено пользователем", "warning")

    def update_progress(self, current, total):
        if total > 0:
            percent = int(current / total * 100)
            self.progress.setRange(0, total)
            self.progress.setValue(current)
            self.progress_label.setText(f"{current}/{total} ({percent}%)")

    def parse_ip_range(self, ip_range):
        ips = []
        ip_range = ip_range.strip()
        
        if '-' in ip_range:
            parts = ip_range.split('-')
            start = parts[0].strip()
            end = parts[1].strip()
            
            start_parts = start.split('.')
            if len(start_parts) == 4:
                base = '.'.join(start_parts[:3])
                start_num = int(start_parts[3])
                
                if '.' in end:
                    end_num = int(end.split('.')[3])
                else:
                    end_num = int(end)
                
                for i in range(start_num, min(end_num + 1, 255)):
                    ips.append(f"{base}.{i}")
        elif '/' in ip_range:
            try:
                network = ipaddress.ip_network(ip_range, strict=False)
                ips = [str(ip) for ip in network.hosts()]
            except:
                pass
        else:
            ips = [ip_range]
        
        return ips

    def parse_ports(self, port_range):
        ports = []
        port_range = port_range.strip()
        
        if '-' in port_range:
            try:
                start, end = map(int, port_range.split('-'))
                ports = list(range(start, min(end + 1, 65536)))
            except:
                pass
        elif ',' in port_range:
            for p in port_range.split(','):
                try:
                    ports.append(int(p.strip()))
                except:
                    pass
        else:
            try:
                ports = [int(port_range)]
            except:
                pass
        
        return ports

    def save_results(self):
        if not hasattr(self, 'last_results') or not self.last_results:
            QMessageBox.warning(self, "Нет данных", "Сначала выполните сканирование")
            return
        
        filename, _ = QFileDialog.getSaveFileName(
            self, "Сохранить отчёт", "", "TXT файлы (*.txt);;JSON файлы (*.json)"
        )
        
        if filename:
            try:
                import json
                with open(filename, 'w', encoding='utf-8') as f:
                    if filename.endswith('.json'):
                        json.dump(self.last_results, f, indent=2, ensure_ascii=False, default=str)
                    else:
                        f.write(str(self.last_results))
                self.log(f"Результаты сохранены в {filename}", "success")
            except Exception as e:
                QMessageBox.critical(self, "Ошибка", f"Не удалось сохранить: {e}")

    def export_html(self):
        if not hasattr(self, 'last_results') or not self.last_results:
            QMessageBox.warning(self, "Нет данных", "Сначала выполните сканирование")
            return
        
        filename, _ = QFileDialog.getSaveFileName(
            self, "Экспорт в HTML", "", "HTML файлы (*.html)"
        )
        
        if filename:
            try:
                html = f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><title>Отчёт о сканировании</title>
<style>
body {{ font-family: Arial; margin: 20px; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 10px; }}
th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
th {{ background-color: #4CAF50; color: white; }}
tr:nth-child(even) {{ background-color: #f2f2f2; }}
</style>
</head>
<body>
<h1>Отчёт о сканировании IT-инфраструктуры</h1>
<p>Дата: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
<p>Тип сканирования: {getattr(self, 'last_type', 'unknown')}</p>
<h2>Результаты</h2>
<table>
<tr><th>№</th><th>IP/Порт</th><th>MAC</th><th>Производитель/Служба</th><th>Детали</th></tr>"""
                
                for i, r in enumerate(self.last_results, 1):
                    if 'ip' in r:
                        html += f"<tr><td>{i}</td><td>{r.get('ip', 'N/A')}</td><td>{r.get('mac', 'N/A')}</td><td>{r.get('manufacturer', 'N/A')}</td><td>{', '.join(map(str, r.get('open_ports', [])))}</td></tr>"
                    elif 'port' in r:
                        html += f"<tr><td>{i}</td><td>{r.get('port', 'N/A')}/tcp</td><td>{r.get('status', 'N/A')}</td><td>{r.get('service', 'N/A')}</td><td>{r.get('version', '')}</td></tr>"
                    else:
                        html += f"<tr><td>{i}</td><td>{r}</td><td colspan='3'></td></tr>"
                
                html += "</table></body></html>"
                
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(html)
                self.log(f"HTML отчёт сохранён в {filename}", "success")
            except Exception as e:
                QMessageBox.critical(self, "Ошибка", f"Не удалось экспортировать: {e}")

    def export_csv(self):
        if not hasattr(self, 'last_results') or not self.last_results:
            QMessageBox.warning(self, "Нет данных", "Сначала выполните сканирование")
            return
        
        filename, _ = QFileDialog.getSaveFileName(
            self, "Экспорт в CSV", "", "CSV файлы (*.csv)"
        )
        
        if filename:
            try:
                import csv
                with open(filename, 'w', newline='', encoding='utf-8') as f:
                    writer = csv.writer(f)
                    if self.last_type == "ports":
                        writer.writerow(['Port', 'Status', 'Service', 'Version'])
                        for r in self.last_results:
                            writer.writerow([r.get('port', ''), r.get('status', ''), r.get('service', ''), r.get('version', '')])
                    else:
                        writer.writerow(['IP', 'MAC', 'Manufacturer', 'Open Ports', 'Services'])
                        for r in self.last_results:
                            writer.writerow([r.get('ip', ''), r.get('mac', ''), r.get('manufacturer', ''), 
                                           '|'.join(map(str, r.get('open_ports', []))), 
                                           '|'.join(r.get('services', []))])
                self.log(f"CSV отчёт сохранён в {filename}", "success")
            except Exception as e:
                QMessageBox.critical(self, "Ошибка", f"Не удалось экспортировать: {e}")

    def start_network_scan(self):
        def scan(stop_flag):
            ip_range = self.net_ip.text()
            timeout = self.net_timeout.value()
            threads = self.net_threads.value()
            detailed = self.net_detailed.isChecked()
            
            ips = self.parse_ip_range(ip_range)
            if not ips:
                self.log("Ошибка: не удалось распознать IP-диапазон", "error")
                return []
            
            self.log(f"Сканирование сети: {len(ips)} адресов, потоков: {threads}")
            self.log(f"Диапазон: {ip_range}")
            
            results = []
            results_lock = threading.Lock()
            processed = 0
            total = len(ips)
            
            def scan_ip(ip):
                nonlocal processed
                if stop_flag.is_set():
                    return None
                
                if self.scanner._is_host_up(ip, timeout):
                    mac = self.scanner._get_mac_address(ip) if detailed else ""
                    mac_pattern = r'^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$'
                    
                    if mac and re.match(mac_pattern, mac, re.IGNORECASE):
                        manufacturer = self.mac_db.get_vendor(mac)
                        result = {'ip': ip, 'mac': mac, 'manufacturer': manufacturer}
                        self.log(f"[+] {ip} - {mac} ({manufacturer})", "success")
                    else:
                        result = {'ip': ip, 'mac': 'N/A', 'manufacturer': 'Не определен'}
                        self.log(f"[+] {ip} - активен", "success")
                    
                    with results_lock:
                        results.append(result)
                
                with results_lock:
                    processed += 1
                    if processed % 50 == 0:
                        self.log(f"Прогресс: {processed}/{total}", "progress")
                
                return None
            
            with ThreadPoolExecutor(max_workers=threads) as executor:
                futures = [executor.submit(scan_ip, ip) for ip in ips]
                for future in as_completed(futures):
                    if stop_flag.is_set():
                        executor.shutdown(wait=False)
                        break
                    future.result()
            
            return results
        
        worker = ScanWorker(scan, self.stop_flag)
        self.start_scan(worker)

    def start_ports_scan(self):
        def scan(stop_flag):
            target = self.ports_target.text()
            port_range = self.ports_range.text()
            timeout = self.ports_timeout.value()
            threads = self.ports_threads.value()
            version_detect = self.ports_version.isChecked()
            banner_grab = self.ports_banner.isChecked()
            
            if not self.scanner._is_host_up(target, timeout):
                self.log(f"Хост {target} недоступен", "error")
                return []
            
            ports = self.parse_ports(port_range)
            if not ports:
                self.log("Ошибка: не удалось распознать диапазон портов", "error")
                return []
            
            self.log(f"Сканирование {target}, портов: {len(ports)}, потоков: {threads}")
            self.log(f"Таймаут: {timeout} сек, определение версий: {'вкл' if version_detect else 'выкл'}")
            
            results = []
            results_lock = threading.Lock()
            processed = 0
            total = len(ports)
            
            def scan_port(port):
                nonlocal processed
                if stop_flag.is_set():
                    return None
                
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((target, port))
                sock.close()
                
                with results_lock:
                    processed += 1
                    if processed % 100 == 0:
                        self.log(f"Прогресс: {processed}/{total}", "progress")
                
                if result == 0:
                    service_info = self.port_db.get_service(port)
                    service_name = service_info['name'] if service_info else 'unknown'
                    
                    version = ''
                    if version_detect:
                        try:
                            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                            sock.settimeout(timeout)
                            sock.connect((target, port))
                            if banner_grab:
                                sock.send(b"\r\n")
                                banner = sock.recv(1024).decode('utf-8', errors='ignore')
                                version = banner.strip()[:50]
                            sock.close()
                        except:
                            pass
                    
                    with results_lock:
                        results.append({'port': port, 'status': 'open', 'service': service_name, 'version': version})
                    self.log(f"[+] Порт {port} открыт: {service_name}" + (f" ({version})" if version else ""), "success")
                
                return None
            
            with ThreadPoolExecutor(max_workers=threads) as executor:
                futures = [executor.submit(scan_port, port) for port in ports]
                for future in as_completed(futures):
                    if stop_flag.is_set():
                        executor.shutdown(wait=False)
                        break
                    future.result()
            
            return results
        
        worker = ScanWorker(scan, self.stop_flag)
        self.start_scan(worker)

    def start_full_scan(self):
        def scan(stop_flag):
            ip_range = self.full_ip.text()
            port_range = self.full_ports.text()
            timeout = self.full_timeout.value()
            threads = self.full_threads.value()
            version_detect = self.full_version.isChecked()
            
            ips = self.parse_ip_range(ip_range)
            ports = self.parse_ports(port_range)
            
            if not ips or not ports:
                self.log("Ошибка: не удалось распознать IP-диапазон или порты", "error")
                return []
            
            self.log(f"Поиск живых хостов...")
            
            live_hosts = []
            for ip in ips:
                if stop_flag.is_set():
                    return []
                if self.scanner._is_host_up(ip, timeout):
                    live_hosts.append(ip)
                    self.log(f"[+] {ip} - активен", "success")
            
            if not live_hosts:
                self.log("Живые хосты не найдены", "warning")
                return []
            
            self.log(f"Сканирование портов на {len(live_hosts)} хостах...")
            self.log(f"Всего проверок: {len(live_hosts) * len(ports)}")
            
            all_results = []
            total_checks = len(live_hosts) * len(ports)
            processed = 0
            results_lock = threading.Lock()
            
            def scan_host(ip):
                nonlocal processed
                host_info = {'ip': ip, 'open_ports': [], 'services': []}
                
                for port in ports:
                    if stop_flag.is_set():
                        return None
                    
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(timeout)
                    result = sock.connect_ex((ip, port))
                    sock.close()
                    
                    with results_lock:
                        processed += 1
                        if processed % 100 == 0:
                            self.log(f"Прогресс: {processed}/{total_checks}", "progress")
                    
                    if result == 0:
                        service_info = self.port_db.get_service(port)
                        service_name = service_info['name'] if service_info else 'unknown'
                        host_info['open_ports'].append(port)
                        host_info['services'].append(service_name)
                        self.log(f"  {ip}:{port} открыт: {service_name}", "success")
                
                return host_info
            
            with ThreadPoolExecutor(max_workers=threads) as executor:
                futures = [executor.submit(scan_host, ip) for ip in live_hosts]
                for future in as_completed(futures):
                    if stop_flag.is_set():
                        executor.shutdown(wait=False)
                        break
                    result = future.result()
                    if result:
                        all_results.append(result)
            
            return all_results
        
        worker = ScanWorker(scan, self.stop_flag)
        self.start_scan(worker)

    def check_sql(self):
        self.log("Проверка SQL-инъекций (заглушка)", "info")

    def check_dirs(self):
        self.log("Поиск директорий (заглушка)", "info")

    def check_cves(self):
        if not hasattr(self, 'last_results') or not self.last_results:
            self.log("Сначала выполните сканирование портов!", "warning")
            return
        self.log("Проверка CVE (заглушка)", "info")

    def check_port_cve(self):
        port = self.port_check.text().strip()
        if port:
            self.log(f"Проверка CVE для порта {port} (заглушка)", "info")

    def setup_styles(self):
        self.setStyleSheet("""
            QMainWindow { background-color: #f0f0f0; }
            QTabWidget::pane { border: 1px solid #c0c0c0; background: white; }
            QTabBar::tab { padding: 8px 16px; background: #e0e0e0; margin-right: 2px; }
            QTabBar::tab:selected { background: white; border-bottom: 2px solid #4CAF50; }
            QPushButton { padding: 6px 12px; background: #4CAF50; color: white; border: none; border-radius: 4px; }
            QPushButton:hover { background: #45a049; }
            QLineEdit, QSpinBox, QDoubleSpinBox { padding: 4px; border: 1px solid #c0c0c0; border-radius: 3px; }
            QCheckBox { spacing: 8px; }
            QTableWidget { alternate-background-color: #f9f9f9; }
            QHeaderView::section { background-color: #e0e0e0; padding: 4px; border: 1px solid #c0c0c0; }
        """)


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = MainWindow()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()