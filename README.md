
# CyberLog Analyzer

A Python-based security log analysis tool that identifies suspicious login activity, detects repeated failed login patterns, assigns severity levels, and generates security reports.

## Features

- Security log file analysis
- Timestamp and IP address validation
- Failed and successful login tracking
- Suspicious IP detection
- Top 5 IP address ranking
- Brute-force pattern indicators
- LOW, MEDIUM, HIGH severity classification
- Configurable detection threshold
- TXT, CSV, and JSON report generation
- Command-line arguments
- Automated unit testing
- Error handling

## Technologies

- Python 3.12+
- CSV and JSON
- Argparse
- IP Address validation
- Counter collections
- Unit testing

## Project Structure

```text
Cyberlog-Analyzer/
├── main.py
├── analyzer.py
├── sample.log
├── README.md
├── requirements.txt
├── .gitignore
├── reports/
└── tests/
    ├── __init__.py
    └── test_analyzer.py
```

## Installation

Install Python 3.12 or later.

Clone the repository:

```bash
git clone https://github.com/bodigeshivani2-ship-on/CyberLog-Analyzer.git
cd CyberLog-Analyzer
```

No external Python packages are required.

## Usage

Run the analyzer:

```bash
py main.py
```

Use a custom log file:

```bash
py main.py --file sample.log
```

Change the failed login threshold:

```bash
py main.py --threshold 5
```

Choose a report output directory:

```bash
py main.py --output my_reports
```

Run automated tests:

```bash
py -m unittest discover -s tests -v
```

## Severity Rules

| Failed Attempts | Severity |
|---|---|
| 1-2 | LOW |
| 3-4 | MEDIUM |
| 5 or more | HIGH |

These are configurable demonstration rules, not proof of malicious activity.

## Reports

The application generates:

- report.txt
- report.csv
- report.json

## Disclaimer

This project is intended for educational purposes and authorized security log analysis. It identifies patterns in supplied logs. It does not prove an attack, perform real-time monitoring, block IP addresses, or replace a professional security monitoring system.
