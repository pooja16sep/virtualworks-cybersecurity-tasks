"""Task 2: Port Status Checker

Checks whether TCP ports are open or closed on a host.
Only scan your own computer (localhost) or hosts you have permission to test.
"""
import socket

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    3306: "MySQL", 3389: "RDP", 8080: "HTTP-Alt",
}


def check_port(host, port, timeout=1.0):
    """Return 'Open' or 'Closed' for one port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((host, port))
        return "Open" if result == 0 else "Closed"
    except socket.timeout:
        return "Closed"
    except OSError:
        return "Error"


def scan(host, ports):
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        print("Could not resolve host. Check the name and try again.")
        return
    print(f"\nScanning {host} ({ip})\n")
    print(f"{'PORT':<8}{'SERVICE':<12}STATUS")
    print("-" * 28)
    open_count = 0
    for port in ports:
        status = check_port(ip, port)
        service = COMMON_PORTS.get(port, "Unknown")
        print(f"{port:<8}{service:<12}{status}")
        if status == "Open":
            open_count += 1
    print(f"\nDone. {open_count} of {len(ports)} ports open.")


if __name__ == "__main__":
    host = input("Enter host (press Enter for localhost): ").strip() or "127.0.0.1"
    choice = input("Scan (1) common ports or (2) custom ports? [1/2]: ").strip()

    if choice == "2":
        raw = input("Enter ports separated by commas (e.g. 22,80,443): ")
        try:
            ports = [int(p) for p in raw.split(",") if p.strip()]
            if any(p < 1 or p > 65535 for p in ports):
                raise ValueError
        except ValueError:
            print("Invalid input. Ports must be numbers from 1 to 65535.")
            raise SystemExit
    else:
        ports = sorted(COMMON_PORTS)

    scan(host, ports)
