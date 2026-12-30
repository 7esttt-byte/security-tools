#!/usr/bin/env python3
"""
Port Scanner
For authorized testing only
"""

import socket
import argparse
import threading
from queue import Queue
import time
from colorama import init, Fore, Style

init(autoreset=True)


class PortScanner:
    def __init__(self, target, ports, threads=100):
        self.target = target
        self.ports = ports
        self.threads = threads
        self.queue = Queue()
        self.open_ports = []
        self.lock = threading.Lock()

        # Common services
        self.services = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            445: "SMB",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            5900: "VNC",
            8080: "HTTP-Proxy",
        }

        # Add ports to queue
        for port in ports:
            self.queue.put(port)

    def scan_port(self, port):
        """Scan a single port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((self.target, port))

            if result == 0:
                service = self.services.get(port, "Unknown")
                with self.lock:
                    self.open_ports.append((port, service))
                    print(f"{Fore.GREEN}[+] Port {port}/tcp open - {service}")

            sock.close()
        except:
            pass

    def worker(self):
        """Worker thread"""
        while True:
            port = self.queue.get()
            if port is None:
                break
            self.scan_port(port)
            self.queue.task_done()

    def scan(self):
        """Start scanning"""
        print(f"{Fore.CYAN}[*] Starting port scan on {self.target}")
        print(f"{Fore.CYAN}[*] Scanning {len(self.ports)} ports with {self.threads} threads\n")

        start_time = time.time()

        # Start threads
        threads = []
        for _ in range(self.threads):
            t = threading.Thread(target=self.worker)
            t.start()
            threads.append(t)

        # Wait for completion
        self.queue.join()

        # Stop threads
        for _ in range(self.threads):
            self.queue.put(None)

        for t in threads:
            t.join()

        elapsed = time.time() - start_time

        print(f"\n{Fore.CYAN}[*] Scan completed in {elapsed:.2f} seconds")
        print(f"{Fore.CYAN}[*] Found {len(self.open_ports)} open ports")

        if self.open_ports:
            print(f"\n{Fore.GREEN}Open Ports:")
            for port, service in sorted(self.open_ports):
                print(f"  {port}/tcp - {service}")


def main():
    parser = argparse.ArgumentParser(description="Port Scanner")
    parser.add_argument("--target", required=True, help="Target IP or hostname")
    parser.add_argument("--ports", default="1-1000", help="Port range (e.g., 1-1000 or 80,443,8080)")
    parser.add_argument("--threads", type=int, default=100, help="Number of threads")
    args = parser.parse_args()

    # Parse ports
    if "-" in args.ports:
        start, end = map(int, args.ports.split("-"))
        ports = range(start, end + 1)
    else:
        ports = [int(p) for p in args.ports.split(",")]

    scanner = PortScanner(args.target, ports, args.threads)
    scanner.scan()


if __name__ == "__main__":
    main()
