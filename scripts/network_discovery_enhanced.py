from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP
from scapy.layers.dhcp import DHCP
from scapy.layers.dns import DNS
import json
import csv
from colorama import Fore, Style, init
import ipaddress
from datetime import datetime

import re
from collections import defaultdict, Counter
try:
    import requests
    from urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    requests = None

# Initialize colorama
init(autoreset=True)

def print_banner():
    print(f"{Fore.BLUE}{'='*80}")
    print(f"{Fore.BLUE}{'🌐  ADVANCED NETWORK DISCOVERY SUITE v2.0':^80}")
    print(f"{Fore.BLUE}{'Comprehensive Network Reconnaissance & Device Profiling':^80}")
    print(f"{Fore.BLUE}{'='*80}")

def print_status(message, status="INFO"):
    colors = {
        "INFO": Fore.BLUE,
        "SUCCESS": Fore.GREEN,
        "ERROR": Fore.RED,
        "WARNING": Fore.YELLOW,
        "SCANNING": Fore.MAGENTA
    }
    print(f"{colors.get(status, Fore.WHITE)}[{status}] {message}")

def print_separator():
    print(f"{Fore.YELLOW}{'─'*80}")

class AdvancedNetworkDiscovery:
    def __init__(self, pcap_file='../data/capture.pcap'):
        self.pcap_file = pcap_file
        self.devices = {}
        self.network_stats = {}
        self.discovery_methods = []
        self.traffic_patterns = defaultdict(lambda: {'packets': 0, 'bytes': 0, 'protocols': set(), 'ports': set()})
        self.mac_vendors = self.load_mac_vendors()
        self.service_signatures = self.load_service_signatures()
        self.os_fingerprints = self.load_os_fingerprints()
        
    def load_mac_vendors(self):
        """Load MAC vendor database"""
        return {
            '00:1a:2b': 'Cisco Systems, Inc.',
            '00:50:56': 'VMware, Inc.',
            '08:00:27': 'PCS Systemtechnik GmbH (VirtualBox)',
            '00:0c:29': 'VMware, Inc.',
            '00:1b:63': 'Apple Inc.',
            '00:23:df': 'Apple Inc.',
            'ac:de:48': 'Apple Inc.',
            '00:15:5d': 'Microsoft Corporation',
            '00:03:ff': 'Microsoft Corporation',
            '00:16:3e': 'Xensource, Inc.',
            '52:54:00': 'QEMU Virtual Machine',
            '00:21:70': 'Juniper Networks',
            '00:1f:12': 'Dell Inc.',
            '00:14:22': 'Dell Inc.',
            '00:1e:68': 'Cisco Systems',
            '00:26:b9': 'Cisco Systems',
            '00:0f:34': 'Cisco Systems',
            '00:17:59': 'Cisco Systems',
            '70:72:cf': 'Cisco Systems',
            '00:19:07': 'Cisco Systems',
            'b8:be:bf': 'Cisco Systems',
            '00:24:c4': 'Cisco Systems',
            '00:30:f2': 'Cisco Systems',
            '00:1c:0e': 'Cisco Systems',
            '00:22:90': 'Cisco Systems',
            '00:25:84': 'Cisco Systems',
            '6c:9c:ed': 'Cisco Systems',
            '88:43:e1': 'Cisco Systems',
            '00:07:eb': 'Cisco Systems',
            '00:12:44': 'Cisco Systems',
            '00:19:55': 'Cisco Systems',
            '00:1a:a1': 'Cisco Systems',
            '00:1c:57': 'Cisco Systems',
            '00:1e:13': 'Cisco Systems',
            '00:21:1b': 'Cisco Systems',
            '00:23:04': 'Cisco Systems',
            '00:25:45': 'Cisco Systems',
            '00:26:ca': 'Cisco Systems',
            '68:ef:bd': 'Cisco Systems',
            '00:04:c1': 'Cisco Systems',
            '00:06:c1': 'Cisco Systems',
            '00:09:43': 'Cisco Systems',
            '00:0a:8a': 'Cisco Systems',
            '00:0b:be': 'Cisco Systems',
            '00:0d:bc': 'Cisco Systems',
            '00:0f:8f': 'Cisco Systems',
            '00:11:20': 'Cisco Systems',
            '00:11:21': 'Cisco Systems',
            '00:13:1a': 'Cisco Systems',
            '00:13:5f': 'Cisco Systems',
            '00:13:7f': 'Cisco Systems',
            '00:15:62': 'Cisco Systems',
            '00:15:63': 'Cisco Systems',
            '00:15:f9': 'Cisco Systems',
            '00:17:95': 'Cisco Systems',
            '00:19:06': 'Cisco Systems',
            '00:1a:6c': 'Cisco Systems',
            '00:1b:0c': 'Cisco Systems',
            '00:1b:d4': 'Cisco Systems',
            '00:1b:d5': 'Cisco Systems',
            '00:1c:58': 'Cisco Systems',
            '00:1d:70': 'Cisco Systems',
            '00:1d:71': 'Cisco Systems',
            '00:1e:14': 'Cisco Systems',
            '00:1e:f6': 'Cisco Systems',
            '00:1f:26': 'Cisco Systems',
            '00:1f:27': 'Cisco Systems',
            '00:1f:ca': 'Cisco Systems',
            '00:21:d7': 'Cisco Systems',
            '00:21:d8': 'Cisco Systems',
            '00:22:bd': 'Cisco Systems',
            '00:22:be': 'Cisco Systems',
            '00:23:33': 'Cisco Systems',
            '00:23:34': 'Cisco Systems',
            '00:23:be': 'Cisco Systems',
            '00:24:13': 'Cisco Systems',
            '00:24:14': 'Cisco Systems',
            '00:24:50': 'Cisco Systems',
            '00:24:51': 'Cisco Systems',
            '00:24:97': 'Cisco Systems',
            '00:24:98': 'Cisco Systems',
            '00:24:c3': 'Cisco Systems',
            '00:25:83': 'Cisco Systems',
            '00:25:b4': 'Cisco Systems',
            '00:25:b5': 'Cisco Systems',
            '00:26:0a': 'Cisco Systems',
            '00:26:51': 'Cisco Systems',
            '00:26:52': 'Cisco Systems',
            '00:f2:8b': 'Cisco Systems'
        }
    
    def load_service_signatures(self):
        """Load service signature database for better device identification"""
        return {
            # Web services
            80: {'service': 'HTTP', 'type': 'web_server', 'risk': 5},
            443: {'service': 'HTTPS', 'type': 'web_server', 'risk': 3},
            8080: {'service': 'HTTP-Alt', 'type': 'web_server', 'risk': 5},
            8443: {'service': 'HTTPS-Alt', 'type': 'web_server', 'risk': 3},
            
            # Database services
            3306: {'service': 'MySQL', 'type': 'database_server', 'risk': 15},
            5432: {'service': 'PostgreSQL', 'type': 'database_server', 'risk': 15},
            1433: {'service': 'SQL Server', 'type': 'database_server', 'risk': 15},
            27017: {'service': 'MongoDB', 'type': 'database_server', 'risk': 15},
            6379: {'service': 'Redis', 'type': 'database_server', 'risk': 15},
            
            # Remote access
            22: {'service': 'SSH', 'type': 'server', 'risk': 5},
            23: {'service': 'Telnet', 'type': 'server', 'risk': 20},
            3389: {'service': 'RDP', 'type': 'workstation', 'risk': 10},
            5900: {'service': 'VNC', 'type': 'workstation', 'risk': 10},
            
            # File sharing
            21: {'service': 'FTP', 'type': 'server', 'risk': 15},
            139: {'service': 'NetBIOS', 'type': 'workstation', 'risk': 10},
            445: {'service': 'SMB', 'type': 'workstation', 'risk': 10},
            548: {'service': 'AFP', 'type': 'workstation', 'risk': 8},
            
            # Mail services
            25: {'service': 'SMTP', 'type': 'mail_server', 'risk': 8},
            110: {'service': 'POP3', 'type': 'mail_server', 'risk': 8},
            143: {'service': 'IMAP', 'type': 'mail_server', 'risk': 8},
            993: {'service': 'IMAPS', 'type': 'mail_server', 'risk': 5},
            995: {'service': 'POP3S', 'type': 'mail_server', 'risk': 5},
            
            # DNS and infrastructure
            53: {'service': 'DNS', 'type': 'server', 'risk': 5},
            67: {'service': 'DHCP', 'type': 'router', 'risk': 5},
            68: {'service': 'DHCP Client', 'type': 'client', 'risk': 3},
            
            # Printer services
            515: {'service': 'LPD', 'type': 'printer', 'risk': 5},
            631: {'service': 'IPP', 'type': 'printer', 'risk': 5},
            9100: {'service': 'Raw Print', 'type': 'printer', 'risk': 8},
            
            # Network management
            161: {'service': 'SNMP', 'type': 'network_device', 'risk': 10},
            162: {'service': 'SNMP Trap', 'type': 'network_device', 'risk': 10},
            
            # Media streaming
            554: {'service': 'RTSP', 'type': 'ip_camera', 'risk': 8},
            8008: {'service': 'HTTP Media', 'type': 'smart_tv', 'risk': 5},
            
            # Windows services
            135: {'service': 'RPC Endpoint', 'type': 'workstation', 'risk': 10},
            1024: {'service': 'Reserved', 'type': 'workstation', 'risk': 5},
            
            # Mobile services
            62078: {'service': 'iOS Service', 'type': 'smartphone', 'risk': 3},
            5555: {'service': 'Android Debug', 'type': 'tablet', 'risk': 15},
        }
    
    def load_os_fingerprints(self):
        """Load OS fingerprinting patterns"""
        return {
            'windows': {
                'ports': [135, 139, 445, 3389],
                'signatures': ['microsoft', 'windows', 'iis'],
                'ttl_range': (127, 128)
            },
            'linux': {
                'ports': [22, 80, 443],
                'signatures': ['apache', 'nginx', 'openssh'],
                'ttl_range': (63, 64)
            },
            'macos': {
                'ports': [22, 548, 5900],
                'signatures': ['apple', 'macos', 'afp'],
                'ttl_range': (63, 64)
            },
            'ios': {
                'ports': [62078],
                'signatures': ['ios', 'apple'],
                'ttl_range': (63, 64)
            },
            'android': {
                'ports': [5555],
                'signatures': ['android'],
                'ttl_range': (63, 64)
            }
        }
        
    def load_and_analyze_pcap(self):
        """Load PCAP and extract device information"""
        try:
            print_status(f"📂 Loading network capture: {self.pcap_file}", "INFO")
            packets = rdpcap(self.pcap_file)
            print_status(f"✅ Loaded {len(packets)} packets", "SUCCESS")
            return self.analyze_packets(packets)
        except FileNotFoundError:
            print_status(f"❌ PCAP file not found, creating test data", "WARNING")
            return self.create_test_network_data()
        except Exception as e:
            print_status(f"❌ Error loading PCAP: {e}", "ERROR")
            return self.create_test_network_data()
    
    def create_test_network_data(self):
        """Create comprehensive test network data"""
        print_status("🧪 Generating comprehensive test network scenario", "INFO")
        
        test_devices = [
            # Network infrastructure
            {'ip': '192.168.1.1', 'mac': '00:1a:2b:3c:4d:5e', 'type': 'router', 'os': 'Linux', 'services': [22, 80, 443, 8080]},
            {'ip': '192.168.1.2', 'mac': '00:1a:2b:3c:4d:5f', 'type': 'switch', 'os': 'IOS', 'services': [23, 80, 443]},
            
            # Workstations
            {'ip': '192.168.1.10', 'mac': '00:1a:2b:3c:4d:60', 'type': 'workstation', 'os': 'Windows 10', 'services': [135, 139, 445, 3389]},
            {'ip': '192.168.1.11', 'mac': '00:1a:2b:3c:4d:61', 'type': 'workstation', 'os': 'macOS', 'services': [22, 5900, 548]},
            {'ip': '192.168.1.12', 'mac': '00:1a:2b:3c:4d:62', 'type': 'workstation', 'os': 'Ubuntu Linux', 'services': [22, 631, 5353]},
            
            # Servers
            {'ip': '192.168.1.20', 'mac': '00:1a:2b:3c:4d:70', 'type': 'web_server', 'os': 'CentOS Linux', 'services': [22, 80, 443, 8080, 9000]},
            {'ip': '192.168.1.21', 'mac': '00:1a:2b:3c:4d:71', 'type': 'database_server', 'os': 'Ubuntu Server', 'services': [22, 3306, 5432, 27017]},
            {'ip': '192.168.1.22', 'mac': '00:1a:2b:3c:4d:72', 'type': 'mail_server', 'os': 'RHEL', 'services': [22, 25, 110, 143, 993, 995]},
            
            # IoT devices
            {'ip': '192.168.1.30', 'mac': '00:1a:2b:3c:4d:80', 'type': 'printer', 'os': 'Embedded', 'services': [80, 443, 515, 631, 9100]},
            {'ip': '192.168.1.31', 'mac': '00:1a:2b:3c:4d:81', 'type': 'ip_camera', 'os': 'Embedded', 'services': [80, 554, 8080]},
            {'ip': '192.168.1.32', 'mac': '00:1a:2b:3c:4d:82', 'type': 'smart_tv', 'os': 'Android TV', 'services': [80, 8008, 8080, 8443]},
            
            # Mobile devices
            {'ip': '192.168.1.40', 'mac': '00:1a:2b:3c:4d:90', 'type': 'smartphone', 'os': 'iOS', 'services': [62078]},
            {'ip': '192.168.1.41', 'mac': '00:1a:2b:3c:4d:91', 'type': 'tablet', 'os': 'Android', 'services': [5555]},
        ]
        
        for device in test_devices:
            self.add_device_detailed(device)
        
        return True
    
    def add_device_detailed(self, device_info):
        """Add detailed device information with enhanced analysis"""
        ip = device_info['ip']
        
        # Get vendor information
        vendor = self.identify_vendor(device_info.get('mac', 'Unknown'))
        
        # Calculate security metrics
        security_score = self.calculate_security_score(device_info)
        risk_level = self.assess_risk_level(device_info)
        
        # Determine network role
        network_role = self.determine_network_role(device_info)
        
        # Generate device name
        device_info['vendor'] = vendor  # Add vendor before name generation
        device_name = self.generate_device_name(device_info)
        
        self.devices[ip] = {
            'ip_address': ip,
            'mac_address': device_info.get('mac', 'Unknown'),
            'device_type': device_info.get('type', 'Unknown'),
            'operating_system': device_info.get('os', 'Unknown'),
            'device_name': device_name,
            'hostname': device_info.get('hostname', 'N/A'),
            'active_services': device_info.get('services', []),
            'open_ports': device_info.get('services', []),
            'protocols': device_info.get('protocols', []),
            'last_seen': device_info.get('last_seen', datetime.now()).isoformat() if device_info.get('last_seen') else datetime.now().isoformat(),
            'first_seen': device_info.get('first_seen', datetime.now()).isoformat() if device_info.get('first_seen') else datetime.now().isoformat(),
            'packet_count': device_info.get('packet_count', 0),
            'bytes_transferred': device_info.get('bytes', 0),
            'security_score': security_score,
            'risk_level': risk_level,
            'vendor': vendor,
            'network_role': network_role,
            'user_agents': device_info.get('user_agents', []),
            'dns_queries': device_info.get('dns_queries', []),
            'dhcp_info': device_info.get('dhcp_info', {}),
            'avg_ttl': device_info.get('avg_ttl', 0),
            'confidence_score': self.calculate_confidence_score(device_info)
        }
    
    def calculate_confidence_score(self, device_info):
        """Calculate confidence score for device identification"""
        confidence = 0
        
        # Base confidence from data availability
        if device_info.get('mac') and device_info.get('mac') != 'Unknown':
            confidence += 20
        
        if device_info.get('hostname'):
            confidence += 25
        
        if device_info.get('user_agents'):
            confidence += 20
        
        if device_info.get('dhcp_info'):
            confidence += 15
        
        if device_info.get('services'):
            confidence += 10 + min(len(device_info['services']) * 2, 20)
        
        if device_info.get('dns_queries'):
            confidence += 10
        
        # Bonus for consistent indicators
        if device_info.get('type') != 'unknown':
            confidence += 15
        
        if device_info.get('os') != 'Unknown':
            confidence += 10
        
        return min(100, confidence)
    
    def generate_device_name(self, device_info):
        """Generate descriptive device names with enhanced logic"""
        hostname = device_info.get('hostname')
        if hostname:
            return hostname
        
        device_type = device_info.get('type', 'unknown')
        os = device_info.get('os', 'Unknown')
        vendor = device_info.get('vendor', 'Unknown')
        ip = device_info.get('ip', 'Unknown')
        
        # Enhanced naming based on type and characteristics
        type_map = {
            'router': f'Router-{vendor.split()[0] if vendor != "Unknown Vendor" else "Generic"}',
            'switch': f'Switch-{vendor.split()[0] if vendor != "Unknown Vendor" else "Generic"}',
            'workstation': f'PC-{os.replace(" ", "")}-{ip.split(".")[-1]}',
            'web_server': f'WebServer-{os.split()[0] if os != "Unknown" else "Generic"}',
            'database_server': f'DbServer-{os.split()[0] if os != "Unknown" else "Generic"}',
            'mail_server': f'MailServer-{os.split()[0] if os != "Unknown" else "Generic"}',
            'printer': f'Printer-{vendor.split()[0] if vendor != "Unknown Vendor" else "NetworkPrinter"}',
            'ip_camera': f'Camera-{vendor.split()[0] if vendor != "Unknown Vendor" else "IPCam"}',
            'smart_tv': f'SmartTV-{vendor.split()[0] if vendor != "Unknown Vendor" else "TV"}',
            'smartphone': f'Phone-{os}-{ip.split(".")[-1]}',
            'tablet': f'Tablet-{os}-{ip.split(".")[-1]}',
            'iot_device': f'IoT-{vendor.split()[0] if vendor != "Unknown Vendor" else "Device"}',
            'network_device': f'NetDevice-{vendor.split()[0] if vendor != "Unknown Vendor" else "Generic"}',
            'server': f'Server-{os.split()[0] if os != "Unknown" else "Generic"}'
        }
        
        return type_map.get(device_type, f'Device-{device_type}-{ip.split(".")[-1]}')
    
    def calculate_security_score(self, device_info):
        """Enhanced security score calculation with comprehensive risk assessment"""
        score = 100  # Start with perfect score
        
        services = device_info.get('services', [])
        device_type = device_info.get('type', 'unknown')
        os = device_info.get('os', 'Unknown')
        protocols = device_info.get('protocols', [])
        
        # Service-based risk assessment
        for service in services:
            if service in self.service_signatures:
                sig = self.service_signatures[service]
                score -= sig['risk']
        
        # OS-based risk factors
        os_risks = {
            'Windows 7': 15,    # Unsupported
            'Windows XP': 25,   # Very unsupported
            'Unknown': 10,      # Unknown systems are risky
            'Embedded': 5,      # IoT devices often have security issues
        }
        
        for risky_os, penalty in os_risks.items():
            if risky_os.lower() in os.lower():
                score -= penalty
        
        # Device type specific risks
        type_risks = {
            'iot_device': 15,     # IoT devices often have poor security
            'ip_camera': 20,      # IP cameras are frequently vulnerable
            'printer': 10,        # Network printers can be entry points
            'unknown': 10,        # Unknown devices are potential risks
        }
        
        score -= type_risks.get(device_type, 0)
        
        # Protocol-based adjustments
        if 'ARP' in protocols and len(protocols) == 1:
            score -= 5  # Only ARP traffic might indicate reconnaissance
        
        # Bonus for security indicators
        security_services = {22, 443, 993, 995}  # SSH, HTTPS, IMAPS, POP3S
        security_bonus = len(security_services.intersection(set(services))) * 3
        score += security_bonus
        
        # Additional penalties for high-risk combinations
        if {21, 23}.intersection(set(services)):  # FTP + Telnet
            score -= 10  # Very insecure combination
        
        if len(services) > 20:
            score -= 15  # Too many open ports
        elif len(services) > 10:
            score -= 8
        
        return max(0, min(100, score))
    
    def assess_risk_level(self, device_info):
        """Enhanced risk level assessment with multiple factors"""
        security_score = self.calculate_security_score(device_info)
        device_type = device_info.get('type', 'unknown')
        services = device_info.get('services', [])
        os = device_info.get('os', 'Unknown')
        
        # Base risk from security score
        if security_score >= 85:
            base_risk = 'LOW'
        elif security_score >= 70:
            base_risk = 'MEDIUM'
        elif security_score >= 50:
            base_risk = 'HIGH'
        else:
            base_risk = 'CRITICAL'
        
        # Escalate risk for critical vulnerabilities
        critical_services = {21, 23, 1433, 3306, 5432}  # FTP, Telnet, Databases
        if critical_services.intersection(set(services)):
            if base_risk == 'LOW':
                base_risk = 'MEDIUM'
            elif base_risk == 'MEDIUM':
                base_risk = 'HIGH'
        
        # High-risk device types
        high_risk_types = {'ip_camera', 'iot_device', 'unknown'}
        if device_type in high_risk_types and base_risk == 'LOW':
            base_risk = 'MEDIUM'
        
        # Legacy OS escalation
        if any(legacy in os.lower() for legacy in ['xp', 'windows 7', 'embedded']):
            if base_risk in ['LOW', 'MEDIUM']:
                base_risk = 'HIGH'
        
        return base_risk
    
    def identify_vendor(self, mac_address):
        """Enhanced vendor identification from MAC address"""
        if not mac_address or mac_address == 'Unknown':
            return 'Unknown Vendor'
        
        # Clean and format MAC address
        mac_clean = mac_address.replace(':', '').replace('-', '').lower()
        if len(mac_clean) < 6:
            return 'Invalid MAC'
        
        # Check different prefix lengths (6, 7, 8 characters)
        for prefix_len in [8, 7, 6]:
            if len(mac_clean) >= prefix_len:
                prefix = mac_clean[:prefix_len]
                # Add colons for lookup
                if prefix_len == 6:
                    formatted_prefix = f"{prefix[:2]}:{prefix[2:4]}:{prefix[4:6]}"
                elif prefix_len == 7:
                    formatted_prefix = f"{prefix[:2]}:{prefix[2:4]}:{prefix[4:6]}:{prefix[6:7]}"
                else:  # 8
                    formatted_prefix = f"{prefix[:2]}:{prefix[2:4]}:{prefix[4:6]}:{prefix[6:8]}"
                
                if formatted_prefix in self.mac_vendors:
                    return self.mac_vendors[formatted_prefix]
        
        # Fallback to basic patterns
        oui = f"{mac_clean[:2]}:{mac_clean[2:4]}:{mac_clean[4:6]}"
        return self.mac_vendors.get(oui, 'Unknown Vendor')
    
    def determine_network_role(self, device_info):
        """Determine the device's role in the network"""
        device_type = device_info.get('type', '')
        services = device_info.get('services', [])
        
        if device_type in ['router', 'switch']:
            return 'Infrastructure'
        elif device_type in ['web_server', 'database_server', 'mail_server']:
            return 'Server'
        elif device_type in ['workstation']:
            return 'Client'
        elif device_type in ['printer', 'ip_camera', 'smart_tv']:
            return 'IoT Device'
        elif device_type in ['smartphone', 'tablet']:
            return 'Mobile Device'
        else:
            return 'Unknown'
    
    def analyze_packets(self, packets):
        """Enhanced packet analysis with deep device fingerprinting"""
        print_status("🔬 Performing deep packet analysis and device fingerprinting", "SCANNING")
        
        device_profiles = defaultdict(lambda: {
            'ips': set(), 'macs': set(), 'ports': set(), 'protocols': set(),
            'packet_count': 0, 'bytes': 0, 'first_seen': None, 'last_seen': None,
            'ttl_values': [], 'user_agents': set(), 'hostnames': set(),
            'dhcp_info': {}, 'dns_queries': set(), 'http_info': {},
            'tcp_window_sizes': [], 'tcp_options': set()
        })
        
        for i, pkt in enumerate(packets):
            try:
                # Basic IP analysis
                if IP in pkt:
                    src_ip = pkt[IP].src
                    dst_ip = pkt[IP].dst
                    ttl = pkt[IP].ttl
                    
                    # Update device profile
                    profile = device_profiles[src_ip]
                    profile['ips'].add(src_ip)
                    profile['packet_count'] += 1
                    profile['bytes'] += len(pkt)
                    profile['ttl_values'].append(ttl)
                    
                    # Track timing
                    timestamp = datetime.now()
                    if profile['first_seen'] is None:
                        profile['first_seen'] = timestamp
                    profile['last_seen'] = timestamp
                    
                    # MAC address extraction
                    if Ether in pkt:
                        profile['macs'].add(pkt[Ether].src)
                    
                    # Protocol analysis
                    if TCP in pkt:
                        profile['protocols'].add('TCP')
                        profile['ports'].add(pkt[TCP].dport)
                        profile['tcp_window_sizes'].append(pkt[TCP].window)
                        
                        # Extract TCP options for OS fingerprinting
                        if hasattr(pkt[TCP], 'options'):
                            for opt in pkt[TCP].options:
                                profile['tcp_options'].add(str(opt))
                    
                    elif UDP in pkt:
                        profile['protocols'].add('UDP')
                        profile['ports'].add(pkt[UDP].dport)
                    
                    elif ICMP in pkt:
                        profile['protocols'].add('ICMP')
                
                # DHCP analysis for device identification
                if DHCP in pkt:
                    src_ip = pkt[IP].src if IP in pkt else 'unknown'
                    profile = device_profiles[src_ip]
                    
                    # Extract DHCP options
                    dhcp_options = {}
                    if hasattr(pkt[DHCP], 'options'):
                        for opt in pkt[DHCP].options:
                            if len(opt) >= 2:
                                dhcp_options[opt[0]] = opt[1] if len(opt) > 1 else None
                    
                    profile['dhcp_info'].update(dhcp_options)
                    
                    # Extract hostname from DHCP
                    if 12 in dhcp_options:  # Hostname option
                        profile['hostnames'].add(dhcp_options[12].decode('utf-8', errors='ignore'))
                
                # DNS analysis
                if DNS in pkt and pkt[DNS].qr == 0:  # DNS query
                    src_ip = pkt[IP].src if IP in pkt else 'unknown'
                    if hasattr(pkt[DNS], 'qd') and pkt[DNS].qd:
                        query = pkt[DNS].qd.qname.decode('utf-8', errors='ignore')
                        device_profiles[src_ip]['dns_queries'].add(query)
                
                # HTTP analysis for device fingerprinting
                if TCP in pkt and (pkt[TCP].dport == 80 or pkt[TCP].sport == 80):
                    if hasattr(pkt, 'load') and pkt.load:
                        payload = pkt.load.decode('utf-8', errors='ignore')
                        
                        # Extract User-Agent
                        user_agent_match = re.search(r'User-Agent: ([^\r\n]+)', payload)
                        if user_agent_match:
                            src_ip = pkt[IP].src if IP in pkt else 'unknown'
                            device_profiles[src_ip]['user_agents'].add(user_agent_match.group(1))
                        
                        # Extract Host header
                        host_match = re.search(r'Host: ([^\r\n]+)', payload)
                        if host_match:
                            src_ip = pkt[IP].src if IP in pkt else 'unknown'
                            device_profiles[src_ip]['hostnames'].add(host_match.group(1))
                
                # ARP analysis
                if ARP in pkt:
                    src_ip = pkt[ARP].psrc
                    src_mac = pkt[ARP].hwsrc
                    device_profiles[src_ip]['ips'].add(src_ip)
                    device_profiles[src_ip]['macs'].add(src_mac)
                    device_profiles[src_ip]['protocols'].add('ARP')
                
            except Exception as e:
                continue  # Skip problematic packets
        
        # Convert profiles to device entries
        for ip, profile in device_profiles.items():
            if profile['packet_count'] > 0:  # Only process devices with activity
                device_info = self.create_device_from_profile(ip, profile)
                self.add_device_detailed(device_info)
        
        print_status(f"✅ Analyzed {len(packets)} packets, identified {len(device_profiles)} devices", "SUCCESS")
        return True
    
    def create_device_from_profile(self, ip, profile):
        """Create detailed device information from packet analysis profile"""
        device_info = {
            'ip': ip,
            'mac': list(profile['macs'])[0] if profile['macs'] else 'Unknown',
            'services': list(profile['ports']),
            'packet_count': profile['packet_count'],
            'bytes': profile['bytes'],
            'protocols': list(profile['protocols']),
            'first_seen': profile['first_seen'],
            'last_seen': profile['last_seen']
        }
        
        # Enhanced device type detection
        device_info['type'] = self.enhanced_device_type_detection(profile)
        
        # Enhanced OS detection
        device_info['os'] = self.enhanced_os_detection(profile)
        
        # Device name generation
        device_info['hostname'] = list(profile['hostnames'])[0] if profile['hostnames'] else None
        
        # Additional metadata
        device_info['user_agents'] = list(profile['user_agents'])
        device_info['dns_queries'] = list(profile['dns_queries'])
        device_info['dhcp_info'] = profile['dhcp_info']
        device_info['avg_ttl'] = sum(profile['ttl_values']) / len(profile['ttl_values']) if profile['ttl_values'] else 0
        
        return device_info
    
    def enhanced_device_type_detection(self, profile):
        """Enhanced device type detection using multiple indicators"""
        ports = profile['ports']
        protocols = profile['protocols']
        user_agents = profile['user_agents']
        dns_queries = profile['dns_queries']
        dhcp_info = profile['dhcp_info']
        
        # Score-based detection system
        type_scores = defaultdict(int)
        
        # Port-based scoring
        for port in ports:
            if port in self.service_signatures:
                sig = self.service_signatures[port]
                type_scores[sig['type']] += 10
        
        # Protocol-based scoring
        if 'ARP' in protocols:
            type_scores['network_device'] += 5
        if 'ICMP' in protocols:
            type_scores['router'] += 5
        
        # User-Agent based detection
        for ua in user_agents:
            ua_lower = ua.lower()
            if 'mobile' in ua_lower or 'iphone' in ua_lower or 'android' in ua_lower:
                type_scores['smartphone'] += 15
            elif 'smart-tv' in ua_lower or 'smarttv' in ua_lower:
                type_scores['smart_tv'] += 15
            elif 'printer' in ua_lower:
                type_scores['printer'] += 15
            elif 'windows' in ua_lower:
                type_scores['workstation'] += 10
            elif 'mac os' in ua_lower or 'macos' in ua_lower:
                type_scores['workstation'] += 10
            elif 'linux' in ua_lower:
                type_scores['server'] += 8
        
        # DNS query pattern analysis
        for query in dns_queries:
            query_lower = query.lower()
            if any(x in query_lower for x in ['update', 'firmware', 'config']):
                type_scores['iot_device'] += 5
            elif 'printer' in query_lower:
                type_scores['printer'] += 10
            elif any(x in query_lower for x in ['camera', 'nvr', 'surveillance']):
                type_scores['ip_camera'] += 10
        
        # DHCP-based detection
        if 12 in dhcp_info:  # Hostname option
            hostname = dhcp_info[12].decode('utf-8', errors='ignore').lower()
            if 'printer' in hostname:
                type_scores['printer'] += 15
            elif 'camera' in hostname:
                type_scores['ip_camera'] += 15
            elif any(x in hostname for x in ['router', 'gateway', 'switch']):
                type_scores['router'] += 15
            elif any(x in hostname for x in ['server', 'srv']):
                type_scores['server'] += 10
        
        # Return highest scoring type
        if type_scores:
            return max(type_scores.items(), key=lambda x: x[1])[0]
        
        # Fallback detection
        if {80, 443}.intersection(ports):
            return 'web_server'
        elif {22}.intersection(ports):
            return 'server'
        elif {135, 139, 445}.intersection(ports):
            return 'workstation'
        elif {515, 631, 9100}.intersection(ports):
            return 'printer'
        
        return 'unknown'
    
    def enhanced_os_detection(self, profile):
        """Enhanced OS detection using multiple fingerprinting techniques"""
        ports = profile['ports']
        ttl_values = profile['ttl_values']
        user_agents = profile['user_agents']
        tcp_options = profile['tcp_options']
        tcp_windows = profile['tcp_window_sizes']
        
        os_scores = defaultdict(int)
        
        # TTL-based detection
        avg_ttl = sum(ttl_values) / len(ttl_values) if ttl_values else 0
        if 127 <= avg_ttl <= 128:
            os_scores['Windows'] += 15
        elif 63 <= avg_ttl <= 64:
            os_scores['Linux/Unix'] += 10
            os_scores['macOS'] += 10
        elif avg_ttl == 255:
            os_scores['Cisco IOS'] += 15
        
        # Port-based OS detection
        if {135, 139, 445, 3389}.intersection(ports):
            os_scores['Windows'] += 20
        elif {22, 80, 443}.intersection(ports) and not {135, 139, 445}.intersection(ports):
            os_scores['Linux'] += 15
        elif {22, 548, 5900}.intersection(ports):
            os_scores['macOS'] += 15
        elif {62078}.intersection(ports):
            os_scores['iOS'] += 20
        elif {5555}.intersection(ports):
            os_scores['Android'] += 20
        
        # User-Agent based detection
        for ua in user_agents:
            ua_lower = ua.lower()
            if 'windows' in ua_lower:
                if 'windows nt 10' in ua_lower:
                    os_scores['Windows 10/11'] += 20
                elif 'windows nt 6' in ua_lower:
                    os_scores['Windows 7/8'] += 20
                else:
                    os_scores['Windows'] += 15
            elif 'mac os' in ua_lower or 'macos' in ua_lower:
                os_scores['macOS'] += 20
            elif 'linux' in ua_lower:
                if 'ubuntu' in ua_lower:
                    os_scores['Ubuntu Linux'] += 20
                elif 'centos' in ua_lower:
                    os_scores['CentOS Linux'] += 20
                elif 'debian' in ua_lower:
                    os_scores['Debian Linux'] += 20
                else:
                    os_scores['Linux'] += 15
            elif 'iphone' in ua_lower or 'ios' in ua_lower:
                os_scores['iOS'] += 20
            elif 'android' in ua_lower:
                os_scores['Android'] += 20
        
        # TCP window size analysis
        if tcp_windows:
            avg_window = sum(tcp_windows) / len(tcp_windows)
            if 8192 <= avg_window <= 65535:
                os_scores['Windows'] += 5
            elif avg_window > 65535:
                os_scores['Linux'] += 5
        
        # Return highest scoring OS
        if os_scores:
            return max(os_scores.items(), key=lambda x: x[1])[0]
        
        return 'Unknown'
    
    def infer_device_type(self, ports):
        """Infer device type from open ports"""
        port_signatures = {
            'router': {80, 443, 22, 23},
            'web_server': {80, 443, 8080},
            'database_server': {3306, 5432, 1433, 27017},
            'mail_server': {25, 110, 143, 993, 995},
            'printer': {515, 631, 9100},
            'workstation': {135, 139, 445, 3389}
        }
        
        for device_type, signature in port_signatures.items():
            if signature.intersection(ports):
                return device_type
        
        return 'unknown'
    
    def infer_operating_system(self, ports, ip):
        """Infer operating system from port patterns"""
        # Windows indicators
        if {135, 139, 445}.intersection(ports):
            return 'Windows'
        
        # Linux/Unix indicators
        if 22 in ports:
            return 'Linux/Unix'
        
        # macOS indicators
        if {548, 5900}.intersection(ports):
            return 'macOS'
        
        # Mobile device indicators
        if ip.startswith('192.168.1.4'):  # Assuming mobile range
            return 'Mobile OS'
        
        return 'Unknown'
    
    def perform_active_discovery(self, network_range="192.168.1.0/24"):
        """Perform active network discovery (simulation)"""
        print_status(f"🔍 Performing active discovery on {network_range}", "SCANNING")
        
        # Simulate ping sweep
        try:
            network = ipaddress.IPv4Network(network_range, strict=False)
            active_hosts = []
            
            # Simulate discovery of active hosts
            for i in range(1, min(50, network.num_addresses)):  # Limit for demo
                ip = str(network.network_address + i)
                if ip.endswith('.1') or ip.endswith('.10') or ip.endswith('.20'):
                    active_hosts.append(ip)
            
            print_status(f"✅ Found {len(active_hosts)} active hosts", "SUCCESS")
            return active_hosts
            
        except Exception as e:
            print_status(f"❌ Error in active discovery: {e}", "ERROR")
            return []
    
    def generate_network_topology(self):
        """Generate network topology analysis"""
        print_status("🗺️ Analyzing network topology", "INFO")
        
        topology = {
            'total_devices': len(self.devices),
            'device_types': {},
            'operating_systems': {},
            'security_distribution': {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0},
            'network_roles': {},
            'vendors': {}
        }
        
        for device in self.devices.values():
            # Count device types
            device_type = device['device_type']
            topology['device_types'][device_type] = topology['device_types'].get(device_type, 0) + 1
            
            # Count operating systems
            os = device['operating_system']
            topology['operating_systems'][os] = topology['operating_systems'].get(os, 0) + 1
            
            # Security distribution
            risk_level = device['risk_level']
            topology['security_distribution'][risk_level] += 1
            
            # Network roles
            role = device['network_role']
            topology['network_roles'][role] = topology['network_roles'].get(role, 0) + 1
            
            # Vendors
            vendor = device['vendor']
            topology['vendors'][vendor] = topology['vendors'].get(vendor, 0) + 1
        
        self.network_stats = topology
        return topology
    
    def display_comprehensive_results(self):
        """Display enhanced comprehensive discovery results"""
        print_separator()
        print_status("📊 ENHANCED NETWORK DISCOVERY REPORT", "SUCCESS")
        print_separator()
        
        total_devices = len(self.devices)
        print(f"{Fore.WHITE}🌐 Network Overview:")
        print(f"   {Fore.GREEN}Total devices discovered: {total_devices}")
        print(f"   {Fore.GREEN}Discovery timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        # Calculate average confidence
        if self.devices:
            avg_confidence = sum(d.get('confidence_score', 0) for d in self.devices.values()) / total_devices
            print(f"   {Fore.GREEN}Average identification confidence: {avg_confidence:.1f}%")
        
        # Device type distribution
        if self.network_stats.get('device_types'):
            print(f"\n{Fore.WHITE}📱 Device Type Distribution:")
            for device_type, count in sorted(self.network_stats['device_types'].items(), key=lambda x: x[1], reverse=True):
                percentage = (count / total_devices) * 100
                bar = '█' * max(1, int(percentage / 5))  # Adjusted bar scale
                print(f"   {Fore.CYAN}{device_type:>15}: {count:>2} ({percentage:>5.1f}%) {bar}")
        
        # Security assessment
        if self.network_stats.get('security_distribution'):
            print(f"\n{Fore.WHITE}🛡️ Security Risk Assessment:")
            risk_colors = {'LOW': Fore.GREEN, 'MEDIUM': Fore.YELLOW, 'HIGH': Fore.RED, 'CRITICAL': Fore.MAGENTA}
            
            for risk_level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:  # Show in priority order
                count = self.network_stats['security_distribution'].get(risk_level, 0)
                if count > 0:
                    percentage = (count / total_devices) * 100
                    color = risk_colors.get(risk_level, Fore.WHITE)
                    bar = '█' * max(1, int(percentage / 5))
                    print(f"   {color}{risk_level:>8} Risk: {count:>2} devices ({percentage:>5.1f}%) {bar}")
        
        # Operating system distribution
        if self.network_stats.get('operating_systems'):
            print(f"\n{Fore.WHITE}💻 Operating System Distribution:")
            for os, count in sorted(self.network_stats['operating_systems'].items(), key=lambda x: x[1], reverse=True):
                percentage = (count / total_devices) * 100
                print(f"   {Fore.BLUE}{os:>15}: {count:>2} ({percentage:>5.1f}%)")
        
        # Vendor distribution
        if self.network_stats.get('vendors'):
            print(f"\n{Fore.WHITE}🏢 Vendor Distribution:")
            top_vendors = sorted(self.network_stats['vendors'].items(), key=lambda x: x[1], reverse=True)[:5]
            for vendor, count in top_vendors:
                if vendor != 'Unknown Vendor':
                    percentage = (count / total_devices) * 100
                    # Truncate long vendor names
                    vendor_short = vendor[:20] + '...' if len(vendor) > 20 else vendor
                    print(f"   {Fore.MAGENTA}{vendor_short:>23}: {count:>2} ({percentage:>5.1f}%)")
        
        # Network roles
        if self.network_stats.get('network_roles'):
            print(f"\n{Fore.WHITE}🎭 Network Role Distribution:")
            for role, count in sorted(self.network_stats['network_roles'].items(), key=lambda x: x[1], reverse=True):
                percentage = (count / total_devices) * 100
                print(f"   {Fore.CYAN}{role:>15}: {count:>2} ({percentage:>5.1f}%)")
        
        # Critical alerts
        critical_devices = [d for d in self.devices.values() if d['risk_level'] == 'CRITICAL']
        high_risk_devices = [d for d in self.devices.values() if d['risk_level'] == 'HIGH']
        
        if critical_devices:
            print(f"\n{Fore.RED}🚨 CRITICAL RISK DEVICES (Immediate Attention Required):")
            for device in critical_devices[:3]:
                print(f"   {Fore.RED}• {device['ip_address']} ({device['device_name']}) - Score: {device['security_score']}/100")
                print(f"     {Fore.WHITE}  Type: {device['device_type']}, OS: {device['operating_system']}")
        
        if high_risk_devices and not critical_devices:
            print(f"\n{Fore.YELLOW}⚠️ HIGH-RISK DEVICES:")
            for device in high_risk_devices[:3]:
                print(f"   {Fore.YELLOW}• {device['ip_address']} ({device['device_name']}) - Score: {device['security_score']}/100")
        
        # Service analysis
        all_services = []
        for device in self.devices.values():
            all_services.extend(device.get('active_services', []))
        
        if all_services:
            service_counts = Counter(all_services)
            print(f"\n{Fore.WHITE}🔌 Most Common Services:")
            for service, count in service_counts.most_common(5):
                service_name = self.service_signatures.get(service, {}).get('service', f'Port {service}')
                print(f"   {Fore.CYAN}{service_name:>15} (Port {service}): {count} devices")
        
        # Detailed device listing with enhanced information
        print(f"\n{Fore.WHITE}📋 Detailed Device Inventory:")
        
        # Sort devices by risk level and then by IP
        risk_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        sorted_devices = sorted(self.devices.items(), 
                              key=lambda x: (risk_order.get(x[1]['risk_level'], 4), x[0]))
        
        for ip, device in sorted_devices:
            risk_color = {'LOW': Fore.GREEN, 'MEDIUM': Fore.YELLOW, 'HIGH': Fore.RED, 'CRITICAL': Fore.MAGENTA}.get(device['risk_level'], Fore.WHITE)
            confidence_color = Fore.GREEN if device.get('confidence_score', 0) >= 80 else Fore.YELLOW if device.get('confidence_score', 0) >= 60 else Fore.RED
            
            print(f"\n   {Fore.CYAN}🖥️  {device['device_name']} ({ip})")
            print(f"      {Fore.WHITE}├─ Type: {device['device_type']} | OS: {device['operating_system']}")
            print(f"      {Fore.WHITE}├─ MAC: {device['mac_address']} | Vendor: {device['vendor'][:30]}{'...' if len(device['vendor']) > 30 else ''}")
            print(f"      {Fore.WHITE}├─ Role: {device['network_role']} | Hostname: {device.get('hostname', 'N/A')}")
            print(f"      {risk_color}├─ Risk: {device['risk_level']} (Score: {device['security_score']}/100)")
            print(f"      {confidence_color}├─ Confidence: {device.get('confidence_score', 0)}/100")
            
            # Show packet statistics
            if device.get('packet_count', 0) > 0:
                bytes_mb = device.get('bytes_transferred', 0) / 1024 / 1024
                print(f"      {Fore.WHITE}├─ Traffic: {device['packet_count']} packets, {bytes_mb:.2f} MB")
            
            # Show active services
            if device['active_services']:
                services_info = []
                for port in sorted(device['active_services'][:8]):  # Show first 8 services
                    if port in self.service_signatures:
                        service_name = self.service_signatures[port]['service']
                        services_info.append(f"{service_name}({port})")
                    else:
                        services_info.append(str(port))
                
                services_str = ', '.join(services_info)
                if len(device['active_services']) > 8:
                    services_str += f" (+{len(device['active_services']) - 8} more)"
                print(f"      {Fore.WHITE}├─ Services: {services_str}")
            
            # Show protocols if available
            if device.get('protocols'):
                protocols_str = ', '.join(device['protocols'][:5])
                print(f"      {Fore.WHITE}├─ Protocols: {protocols_str}")
            
            # Show interesting findings
            findings = []
            if device.get('user_agents'):
                findings.append(f"User-Agent detected")
            if device.get('dns_queries'):
                findings.append(f"{len(device['dns_queries'])} DNS queries")
            if device.get('dhcp_info'):
                findings.append("DHCP info available")
            if device.get('avg_ttl', 0) > 0:
                findings.append(f"TTL: {device['avg_ttl']:.0f}")
            
            if findings:
                findings_str = ', '.join(findings[:3])
                print(f"      {Fore.WHITE}└─ Intel: {findings_str}")
            else:
                print(f"      {Fore.WHITE}└─ Last seen: {device['last_seen'][:19]}")
        
        # Summary statistics
        print(f"\n{Fore.WHITE}📈 Discovery Statistics:")
        print(f"   {Fore.GREEN}• Total network traffic analyzed")
        print(f"   {Fore.GREEN}• {len([d for d in self.devices.values() if d.get('hostname') != 'N/A'])} devices with hostnames")
        print(f"   {Fore.GREEN}• {len([d for d in self.devices.values() if d.get('user_agents')])} devices with User-Agent data")
        print(f"   {Fore.GREEN}• {len([d for d in self.devices.values() if d['vendor'] != 'Unknown Vendor'])} devices with identified vendors")
    
    def save_discovery_results(self):
        """Save enhanced discovery results with comprehensive data"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        # Save detailed JSON report
        json_file = f'../data/network_discovery_report_{timestamp}.json'
        report_data = {
            'discovery_timestamp': datetime.now().isoformat(),
            'total_devices': len(self.devices),
            'network_statistics': self.network_stats,
            'devices': self.devices,
            'discovery_metadata': {
                'pcap_file': self.pcap_file,
                'analysis_methods': ['packet_analysis', 'device_fingerprinting', 'service_detection'],
                'confidence_metrics': {
                    'high_confidence': len([d for d in self.devices.values() if d.get('confidence_score', 0) >= 80]),
                    'medium_confidence': len([d for d in self.devices.values() if 60 <= d.get('confidence_score', 0) < 80]),
                    'low_confidence': len([d for d in self.devices.values() if d.get('confidence_score', 0) < 60])
                }
            }
        }
        
        with open(json_file, 'w') as f:
            json.dump(report_data, f, indent=4, default=str)
        
        # Save enhanced CSV for analysis
        csv_file = f'../data/network_devices_enhanced_{timestamp}.csv'
        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            fieldnames = [
                'ip_address', 'device_name', 'hostname', 'device_type', 'operating_system',
                'mac_address', 'vendor', 'network_role', 'security_score', 'risk_level',
                'confidence_score', 'active_services', 'protocols', 'packet_count', 
                'bytes_transferred', 'avg_ttl', 'user_agents', 'dns_queries', 
                'first_seen', 'last_seen'
            ]
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            
            for device in self.devices.values():
                writer.writerow({
                    'ip_address': device['ip_address'],
                    'device_name': device['device_name'],
                    'hostname': device.get('hostname', 'N/A'),
                    'device_type': device['device_type'],
                    'operating_system': device['operating_system'],
                    'mac_address': device['mac_address'],
                    'vendor': device['vendor'],
                    'network_role': device['network_role'],
                    'security_score': device['security_score'],
                    'risk_level': device['risk_level'],
                    'confidence_score': device.get('confidence_score', 0),
                    'active_services': '; '.join(map(str, device['active_services'])),
                    'protocols': '; '.join(device.get('protocols', [])),
                    'packet_count': device.get('packet_count', 0),
                    'bytes_transferred': device.get('bytes_transferred', 0),
                    'avg_ttl': device.get('avg_ttl', 0),
                    'user_agents': '; '.join(device.get('user_agents', [])),
                    'dns_queries': '; '.join(device.get('dns_queries', [])),
                    'first_seen': device.get('first_seen', ''),
                    'last_seen': device['last_seen']
                })
        
        # Save security summary report
        security_file = f'../data/security_assessment_{timestamp}.json'
        security_data = {
            'assessment_timestamp': datetime.now().isoformat(),
            'total_devices': len(self.devices),
            'risk_summary': self.network_stats.get('security_distribution', {}),
            'critical_findings': [
                {
                    'ip': device['ip_address'],
                    'device_name': device['device_name'],
                    'risk_level': device['risk_level'],
                    'security_score': device['security_score'],
                    'critical_services': [s for s in device['active_services'] if s in [21, 23, 1433, 3306, 5432]],
                    'recommendations': self.generate_security_recommendations(device)
                }
                for device in self.devices.values() 
                if device['risk_level'] in ['HIGH', 'CRITICAL']
            ],
            'network_insights': {
                'total_services': sum(len(d['active_services']) for d in self.devices.values()),
                'unique_vendors': len(set(d['vendor'] for d in self.devices.values())),
                'identified_devices': len([d for d in self.devices.values() if d['device_type'] != 'unknown'])
            }
        }
        
        with open(security_file, 'w') as f:
            json.dump(security_data, f, indent=4, default=str)
        
        print_status(f"✅ Enhanced results saved:", "SUCCESS")
        print_status(f"   📊 Main report: {json_file}", "INFO")
        print_status(f"   📈 CSV data: {csv_file}", "INFO")
        print_status(f"   🛡️ Security assessment: {security_file}", "INFO")
    
    def generate_security_recommendations(self, device):
        """Generate security recommendations for a device"""
        recommendations = []
        services = device['active_services']
        device_type = device['device_type']
        os = device['operating_system']
        
        # Service-specific recommendations
        if 21 in services:
            recommendations.append("Disable FTP or replace with SFTP/FTPS")
        if 23 in services:
            recommendations.append("Replace Telnet with SSH")
        if 1433 in services or 3306 in services or 5432 in services:
            recommendations.append("Restrict database access to authorized networks only")
        if 3389 in services:
            recommendations.append("Implement Network Level Authentication for RDP")
        if 139 in services or 445 in services:
            recommendations.append("Review SMB/NetBIOS configuration and access controls")
        
        # Device type recommendations
        if device_type == 'ip_camera':
            recommendations.append("Change default credentials and update firmware")
        elif device_type == 'iot_device':
            recommendations.append("Isolate on separate network segment")
        elif device_type == 'printer':
            recommendations.append("Disable unnecessary network services")
        
        # OS-specific recommendations
        if 'windows 7' in os.lower() or 'xp' in os.lower():
            recommendations.append("Upgrade to supported operating system")
        elif 'embedded' in os.lower():
            recommendations.append("Check for firmware updates")
        
        # General recommendations
        if len(services) > 10:
            recommendations.append("Review and close unnecessary open ports")
        
        if device['security_score'] < 50:
            recommendations.append("Implement network segmentation and monitoring")
        
        return recommendations[:5]  # Limit to top 5 recommendations
    
    def run_comprehensive_discovery(self):
        """Run complete network discovery suite"""
        print_banner()
        
        # Load and analyze data
        if self.load_and_analyze_pcap():
            print_status("✅ Passive discovery completed", "SUCCESS")
        
        # Perform additional analysis
        self.generate_network_topology()
        
        # Display results
        self.display_comprehensive_results()
        
        # Save results
        self.save_discovery_results()
        
        return True

def main():
    """Main function with discovery options"""
    while True:
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}{'NETWORK DISCOVERY SUITE MENU':^60}")
        print(f"{Fore.CYAN}{'='*60}")
        print(f"{Fore.WHITE}1. 🔍 Run comprehensive discovery")
        print(f"{Fore.WHITE}2. 📁 Analyze custom PCAP file")
        print(f"{Fore.WHITE}3. 🧪 Generate test network scenario")
        print(f"{Fore.WHITE}4. ❌ Exit")
        print(f"{Fore.CYAN}{'='*60}")
        
        choice = input(f"{Fore.YELLOW}Select option (1-4): {Fore.WHITE}").strip()
        
        if choice == '1':
            discovery = AdvancedNetworkDiscovery()
            discovery.run_comprehensive_discovery()
        
        elif choice == '2':
            pcap_path = input(f"{Fore.YELLOW}Enter PCAP file path: {Fore.WHITE}").strip()
            if pcap_path:
                discovery = AdvancedNetworkDiscovery(pcap_path)
                discovery.run_comprehensive_discovery()
        
        elif choice == '3':
            print_status("🧪 Creating comprehensive test scenario...", "INFO")
            discovery = AdvancedNetworkDiscovery()
            discovery.create_test_network_data()
            discovery.generate_network_topology()
            discovery.display_comprehensive_results()
            discovery.save_discovery_results()
        
        elif choice == '4':
            print_status("👋 Network discovery complete! Stay secure!", "SUCCESS")
            break
        else:
            print_status("❌ Invalid option. Please try again.", "ERROR")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print_status("\n⚠️ Operation interrupted by user", "WARNING")
    except Exception as e:
        print_status(f"💥 Critical error: {e}", "ERROR")