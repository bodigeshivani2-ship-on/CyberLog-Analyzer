# 🔐 CyberLog Analyzer

**A Python-based cybersecurity log analysis tool for identifying suspicious login activity and detecting repeated failed login patterns.**

![Python](https://img.shields.io/badge/Python-3.12+-blue)
![Tests](https://img.shields.io/badge/Tests-10%20Passing-success)
![Status](https://img.shields.io/badge/Status-Completed-brightgreen)

## 📌 Project Overview

CyberLog Analyzer is a command-line application that analyzes security log files, tracks failed and successful login attempts, identifies suspicious IP addresses, and generates security reports.

It helps demonstrate fundamental cybersecurity concepts through practical Python programming.

## ✨ Features

- Security log file analysis
- IP address and timestamp validation
- Failed and successful login tracking
- Suspicious IP detection
- Top 5 IP address ranking
- LOW, MEDIUM, and HIGH severity classification
- Repeated failed-login pattern indicators
- Configurable detection threshold
- TXT, CSV, and JSON report generation
- Automated unit testing
- Command-line arguments and error handling

## 🛠️ Technologies Used

- Python 3.12+
- CSV and JSON
- Argparse
- Collections and Counter
- IP Address validation
- Unittest

## 📂 Project Structure

```text
Cyberlog-Analyzer/
├── main.py
├── analyzer.py
├── sample.log
├── requirements.txt
├── README.md
├── .gitignore
├── reports/
│   ├── report.txt
│   ├── report.csv
│   └── report.json
└── tests/
    ├── __init__.py
    └── test_analyzer.py
```

## ⚙️ Installation and Usage

Clone the repository:

```bash
git clone https://github.com/bodigeshivani2-ship-on/CyberLog-Analyzer.git
cd CyberLog-Analyzer
```

Run the application:

```bash
py main.py
```

Analyze a custom log file:

```bash
py main.py --file sample.log
```

Change the detection threshold:

```bash
py main.py --threshold 5
```

Choose a report directory:

```bash
py main.py --output my_reports
```

## 🚨 Severity Classification

| Failed Attempts | Severity |
|---|---|
| 1–2 | LOW |
| 3–4 | MEDIUM |
| 5 or more | HIGH |

These are demonstration thresholds used to identify suspicious patterns, not proof of malicious activity.

## 📊 Generated Reports

The application generates:

- `report.txt` – Readable security summary
- `report.csv` – IP-wise login activity
- `report.json` – Structured security analysis

## 🧪 Run Tests

```bash
py -m unittest discover -s tests -v
```

**Current test result: 10 tests passed.**

## 🎯 Learning Outcomes

Through this project, I practiced:

- Python programming and modular code organization
- File handling and data validation
- Dictionaries, sets, and Counter
- Sorting and data analysis
- Exception handling
- Unit testing
- Git and GitHub version control

## ⚠️ Disclaimer

This project is intended for educational purposes and authorized security log analysis. It identifies patterns in supplied logs; it does not prove an attack, perform real-time monitoring, block IP addresses, or replace a professional security monitoring system.

## 👩‍💻 Author

**Shivani Bodige**

BTech Computer Science Student | Aspiring Software Engineer

[GitHub](https://github.com/bodigeshivani2-ship-on) · [LinkedIn](https://www.linkedin.com/in/shivani-bodige-420b59418)