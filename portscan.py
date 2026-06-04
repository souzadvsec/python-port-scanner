import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Tuple

class PortScanner:
    def __init__(self, target: str, timeout: float = 0.5, max_workers: int = 50):
        """
        Initializes the port scanner

        Args:
            target: IP address or hostname of the target
            timeout: Maximum wait time per port (in seconds)
            max_workers: Maximum number of threads for parallel scanning
        """
        self.target = target
        self.timeout = timeout
        self.max_workers = max_workers
        self.results = []

    def resolve_target(self) -> str:
        """Resolves hostname to IP, returns IP if already an IP address"""
        try:
            # If it's an IP, return directly
            socket.inet_aton(self.target)
            return self.target
        except socket.error:
            # If it's a hostname, resolve it
            try:
                return socket.gethostbyname(self.target)
            except socket.gaierror:
                raise ValueError(f"Could not resolve address: {self.target}")

    def scan_port(self, port: int) -> Tuple[int, bool, str]:
        """
        Scans a specific port

        Returns:
            Tuple (port, open, service)
        """
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                result = sock.connect_ex((self.target, port))

                if result == 0:
                    try:
                        service = socket.getservbyport(port)
                    except (OSError, socket.error):
                        service = "Unknown"
                    return (port, True, service)
                return (port, False, "")

        except socket.error as e:
            return (port, False, f"Error: {str(e)}")

    def scan_range(self, start_port: int = 1, end_port: int = 1024) -> List[Tuple[int, str]]:
        """
        Scans a range of ports using threads

        Args:
            start_port: Starting port (default: 1)
            end_port: Ending port (default: 1024)

        Returns:
            List of tuples (port, service) for open ports
        """
        open_ports = []

        print(f"\n{'='*60}")
        print(f"Scanning {self.target}")
        print(f"Ports: {start_port} - {end_port}")
        print(f"Timeout: {self.timeout}s | Threads: {self.max_workers}")
        print(f"{'='*60}")

        start_time = time.time()

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Submit all scanning tasks
            future_to_port = {
                executor.submit(self.scan_port, port): port
                for port in range(start_port, end_port + 1)
            }

            # Process results as they complete
            for i, future in enumerate(as_completed(future_to_port), 1):
                port, is_open, service = future.result()

                # Simple progress bar
                if i % 50 == 0 or i == (end_port - start_port + 1):
                    progress = (i / (end_port - start_port + 1)) * 100
                    print(f"\rProgress: {progress:.1f}% ({i}/{end_port - start_port + 1})", end="")

                if is_open:
                    open_ports.append((port, service))
                    print(f"\n[+] Port {port} open - Service: {service}")

        elapsed_time = time.time() - start_time

        print(f"\n{'='*60}")
        print(f"Scan completed in {elapsed_time:.2f} seconds")
        print(f"Open ports found: {len(open_ports)}")
        print(f"{'='*60}")

        return open_ports

    def scan_common_ports(self) -> List[Tuple[int, str]]:
        """Scans common ports"""
        common_ports = [
            21,    # FTP
            22,    # SSH
            23,    # Telnet
            25,    # SMTP
            53,    # DNS
            80,    # HTTP
            110,   # POP3
            143,   # IMAP
            443,   # HTTPS
            445,   # SMB
            3306,  # MySQL
            3389,  # RDP
            5432,  # PostgreSQL
            5900,  # VNC
            8080   # HTTP Proxy
        ]

        print(f"\n{'='*60}")
        print(f"Scanning common ports on {self.target}")
        print(f"{'='*60}")

        open_ports = []

        for port in common_ports:
            port_result = self.scan_port(port)
            if port_result[1]:  # If port is open
                open_ports.append((port_result[0], port_result[2]))
                print(f"[+] Port {port} open - Service: {port_result[2]}")

        return open_ports

def main():
    """Main function with interactive menu"""
    print("=== Advanced Port Scanner ===")

    # Target validation
    while True:
        target = input("\nEnter target address (IP or hostname): ").strip()

        # Basic validation
        if not target:
            print("Error: Address cannot be empty!")
            continue

        try:
            scanner = PortScanner(target)
            resolved_ip = scanner.resolve_target()
            print(f"Target resolved to: {resolved_ip}")
            break
        except ValueError as e:
            print(f"Error: {e}")
            print("Try again (e.g.: 192.168.1.1 or google.com)")

    # Options menu
    print("\n" + "="*60)
    print("SCAN OPTIONS:")
    print("1. Scan common ports (fast)")
    print("2. Scan custom range")
    print("3. Scan all ports (1-65535) - SLOW!")
    print("4. Exit")
    print("="*60)

    while True:
        try:
            choice = input("\nChoose an option (1-4): ").strip()

            if choice == "1":
                scanner.scan_common_ports()

            elif choice == "2":
                try:
                    start = int(input("Start port (1-65535): "))
                    end = int(input("End port (1-65535): "))

                    if 1 <= start <= 65535 and 1 <= end <= 65535 and start <= end:
                        # Limit to a reasonable maximum
                        if (end - start) > 10000:
                            confirm = input(f"⚠️  You are about to scan {end-start+1} ports. Continue? (y/n): ")
                            if confirm.lower() != 'y':
                                continue

                        scanner.scan_range(start, min(end, 65535))
                    else:
                        print("Error: Invalid port range!")

                except ValueError:
                    print("Error: Please enter valid numbers!")

            elif choice == "3":
                confirm = input("⚠️  WARNING: Scanning all ports may take a VERY long time. Continue? (y/n): ")
                if confirm.lower() == 'y':
                    scanner.scan_range(1, 1000)  # Limited for example
                    # For all ports: scanner.scan_range(1, 65535)

            elif choice == "4":
                print("Closing scanner...")
                break

            else:
                print("Invalid option! Choose 1-4")

        except KeyboardInterrupt:
            print("\n\nScan interrupted by user.")
            break
        except Exception as e:
            print(f"Unexpected error: {e}")

if __name__ == "__main__":
    # Legal disclaimer
    print("⚠️  LEGAL DISCLAIMER:")
    print("Use this scanner only on systems you own or have permission to test.")
    print("Unauthorized scanning is illegal in many countries.")
    print("="*60)

    main()