# Python Port Scanner

A fast, multithreaded port scanner written in Python.

## Features

- Scans common ports or custom port ranges
- Uses ThreadPoolExecutor for parallel scanning (50 threads by default)
- Resolves hostnames to IPs automatically
- Identifies services running on open ports
- Interactive CLI with progress indicator

## Usage

`ash
python portscan.py
`

## Scan Modes

1. **Common ports** - Scans 15 well-known ports (FTP, SSH, HTTP, RDP, etc.)
2. **Custom range** - Scans a user-defined port range
3. **Full scan** - Scans all 65535 ports

## Legal Disclaimer

Use this tool only on systems you own or have explicit permission to test.
Unauthorized port scanning may be illegal in your country.

## Requirements

- Python 3.6+
- No external dependencies (uses standard library only)
