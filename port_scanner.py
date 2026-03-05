#!/usr/bin/env python3
"""
TCP Port Scanner - Cyber Security Project
Created for Syntecxhub Cyber Security Internship
"""

import socket
import threading
import time
from datetime import datetime
from queue import Queue
import sys
import argparse
from colorama import init, Fore, Style

# Initialize colorama for colored terminal output
init(autoreset=True)

class PortScanner:
    def __init__(self, target, start_port=1, end_port=1024, threads=100, timeout=1):
        """
        Initialize the port scanner
        
        Args:
            target: The IP address or hostname to scan
            start_port: First port to scan (default: 1)
            end_port: Last port to scan (default: 1024)
            threads: Number of concurrent threads (default: 100)
            timeout: Connection timeout in seconds (default: 1)
        """
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.threads = threads
        self.timeout = timeout
        
        # Results storage
        self.open_ports = []
        self.closed_ports = []
        self.filtered_ports = []
        
        # Threading queue
        self.port_queue = Queue()
        
        # Statistics
        self.start_time = None
        self.end_time = None
        
        # Lock for thread-safe printing
        self.print_lock = threading.Lock()
        
        # Setup logging
        self.log_file = f"scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        
    def resolve_target(self):
        """Convert hostname to IP address"""
        try:
            ip = socket.gethostbyname(self.target)
            return ip
        except socket.gaierror:
            print(f"{Fore.RED}[!] Error: Could not resolve {self.target}")
            sys.exit(1)
    
    def scan_port(self, port):
        """
        Scan a single port
        Returns: 'open', 'closed', or 'filtered'
        """
        try:
            # Create socket object
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            # Try to connect
            result = sock.connect_ex((self.target_ip, port))
            
            if result == 0:
                # Port is open
                with self.print_lock:
                    print(f"{Fore.GREEN}[+] Port {port}: OPEN")
                self.open_ports.append(port)
                status = 'open'
            else:
                # Port is closed
                self.closed_ports.append(port)
                status = 'closed'
                
            sock.close()
            return status
            
        except socket.timeout:
            # No response - might be filtered
            self.filtered_ports.append(port)
            return 'filtered'
        except Exception as e:
            return f'error: {str(e)}'
    
    def worker(self):
        """Worker thread function"""
        while True:
            port = self.port_queue.get()
            if port is None:
                break
            self.scan_port(port)
            self.port_queue.task_done()
    
    def run_scan(self):
        """Execute the port scan"""
        self.target_ip = self.resolve_target()
        
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}         🔍 TCP PORT SCANNER - SYNTAXHUB PROJECT")
        print(f"{Fore.CYAN}{'='*60}")
        print(f"{Fore.YELLOW}Target: {self.target} ({self.target_ip})")
        print(f"{Fore.YELLOW}Port Range: {self.start_port}-{self.end_port}")
        print(f"{Fore.YELLOW}Threads: {self.threads}")
        print(f"{Fore.YELLOW}Timeout: {self.timeout}s")
        print(f"{Fore.CYAN}{'='*60}\n")
        
        self.start_time = time.time()
        
        # Create and start worker threads
        thread_list = []
        for _ in range(self.threads):
            t = threading.Thread(target=self.worker)
            t.start()
            thread_list.append(t)
        
        # Add ports to queue
        print(f"{Fore.BLUE}[*] Starting scan... Please wait...\n")
        for port in range(self.start_port, self.end_port + 1):
            self.port_queue.put(port)
        
        # Wait for all ports to be processed
        self.port_queue.join()
        
        # Stop workers
        for _ in range(self.threads):
            self.port_queue.put(None)
        for t in thread_list:
            t.join()
        
        self.end_time = time.time()
        
        # Show results
        self.display_results()
        self.save_results()
    
    def display_results(self):
        """Display scan results"""
        duration = self.end_time - self.start_time
        
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}                    📊 SCAN RESULTS")
        print(f"{Fore.CYAN}{'='*60}")
        
        print(f"\n{Fore.GREEN}✅ OPEN PORTS ({len(self.open_ports)}):")
        if self.open_ports:
            for port in sorted(self.open_ports):
                service = self.get_service_name(port)
                print(f"   {Fore.GREEN}• Port {port} - {service}")
        else:
            print(f"   {Fore.RED}No open ports found")
        
        print(f"\n{Fore.RED}❌ CLOSED PORTS ({len(self.closed_ports)})")
        print(f"\n{Fore.YELLOW}⏱️  FILTERED/TIMEOUT ({len(self.filtered_ports)})")
        
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}Scan Duration: {duration:.2f} seconds")
        print(f"{Fore.CYAN}Log saved to: {self.log_file}")
        print(f"{Fore.CYAN}{'='*60}\n")
    
    def get_service_name(self, port):
        """Try to get service name for a port"""
        try:
            service = socket.getservbyport(port)
            return service.upper()
        except:
            return "Unknown Service"
    
    def save_results(self):
        """Save results to log file"""
        with open(self.log_file, 'w') as f:
            f.write(f"TCP Port Scan Results\n")
            f.write(f"{'='*50}\n")
            f.write(f"Target: {self.target} ({self.target_ip})\n")
            f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Port Range: {self.start_port}-{self.end_port}\n")
            f.write(f"Duration: {self.end_time - self.start_time:.2f} seconds\n\n")
            
            f.write(f"OPEN PORTS ({len(self.open_ports)}):\n")
            for port in sorted(self.open_ports):
                service = self.get_service_name(port)
                f.write(f"  Port {port} - {service}\n")
            
            f.write(f"\nCLOSED PORTS ({len(self.closed_ports)})\n")
            f.write(f"\nFILTERED/TIMEOUT ({len(self.filtered_ports)})\n")

def main():
    # Create argument parser
    parser = argparse.ArgumentParser(
        description='TCP Port Scanner - SyntaxHub Cyber Security Project',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python port_scanner.py -t 192.168.1.1
  python port_scanner.py -t google.com -p 1-1000
  python port_scanner.py -t 127.0.0.1 -p 80,443,8080 -T 50
        """
    )
    
    # Add arguments
    parser.add_argument('-t', '--target', required=True,
                       help='Target IP address or hostname (e.g., 192.168.1.1 or google.com)')
    parser.add_argument('-p', '--ports', default='1-1024',
                       help='Port range to scan (e.g., 1-1024 or 80,443,8080) [default: 1-1024]')
    parser.add_argument('-T', '--threads', type=int, default=100,
                       help='Number of threads to use [default: 100]')
    parser.add_argument('--timeout', type=float, default=1.0,
                       help='Connection timeout in seconds [default: 1.0]')
    
    # Parse arguments
    args = parser.parse_args()
    
    # Parse port range
    if '-' in args.ports:
        start, end = map(int, args.ports.split('-'))
    elif ',' in args.ports:
        # For specific ports, we'll handle differently
        ports = list(map(int, args.ports.split(',')))
        start, end = min(ports), max(ports)
        print(f"{Fore.YELLOW}[!] Note: Scanning full range {start}-{end}, will filter results")
    else:
        start = end = int(args.ports)
    
    # Validate inputs
    if start < 1 or end > 65535:
        print(f"{Fore.RED}[!] Error: Port numbers must be between 1 and 65535")
        sys.exit(1)
    
    if start > end:
        print(f"{Fore.RED}[!] Error: Start port cannot be greater than end port")
        sys.exit(1)
    
    # Create scanner and run
    try:
        scanner = PortScanner(
            target=args.target,
            start_port=start,
            end_port=end,
            threads=args.threads,
            timeout=args.timeout
        )
        scanner.run_scan()
    except KeyboardInterrupt:
        print(f"\n{Fore.RED}[!] Scan interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"{Fore.RED}[!] Error: {str(e)}")
        sys.exit(1)

if __name__ == "__main__":
    main()