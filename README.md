# CyberLog Analyzer 🔐

A Python-based security log analysis tool that identifies suspicious login activity, validates log entries, and generates security reports.

## Features

- Security log file analysis
- Successful and failed login counting
- IP address validation
- Timestamp validation
- Suspicious IP detection
- Configurable failed login threshold
- TXT and CSV report generation
- Automated unit testing

## How It Works

1. Reads login activity from a log file.
2. Validates timestamps, IP addresses, and login status.
3. Counts successful and failed login attempts.
4. Identifies IP addresses with repeated failed login attempts.
5. Generates TXT and CSV reports.

## Technologies Used

- Python 3.12+
- CSV module
- IP Address validation (`ipaddress`)
- Command-line arguments (`argparse`)
- Unit testing (`unittest`)

## Installation

Clone the repository and open the project folder.

No external dependencies are required.

## Usage

Run the analyzer:

```bash
py main.py
```

Use a custom log file:

```bash
py main.py --file sample.log
```

Change the detection threshold:

```bash
py main.py --threshold 5
```

Run automated tests:

```bash
py -m unittest discover -s tests -v
```

## Example Output

```text
========== CYBERLOG ANALYZER ==========
Total valid entries: 8
Failed logins: 6
Successful logins: 2
Invalid entries: 0

========== SUSPICIOUS IP REPORT ==========
ALERT: 192.168.1.10 - 3 failed attempts
```

## Project Status

Completed – Core log analysis, suspicious IP detection, report generation, and automated tests implemented.

## Disclaimer

This project analyzes sample or authorized security logs. It does not perform real-time intrusion detection or block IP addresses.