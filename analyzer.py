
import csv
import json
import ipaddress
from collections import Counter
from datetime import datetime
from pathlib import Path


def get_severity(attempts):
    if attempts >= 5:
        return "HIGH"
    elif attempts >= 3:
        return "MEDIUM"
    return "LOW"


def analyze_logs(log_file, threshold=3):
    if threshold < 1:
        raise ValueError("Threshold must be at least 1")

    log_file = Path(log_file)

    total_valid = 0
    invalid = 0
    failed = 0
    successful = 0

    failed_by_ip = Counter()
    successful_by_ip = Counter()

    with log_file.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            parts = line.strip().split()

            if len(parts) != 4:
                invalid += 1
                continue

            date_part, time_part, ip, status = parts

            try:
                datetime.strptime(
                    f"{date_part} {time_part}",
                    "%Y-%m-%d %H:%M:%S"
                )

                ipaddress.ip_address(ip)

                if status not in ["FAILED", "SUCCESS"]:
                    raise ValueError("Invalid status")

            except ValueError:
                invalid += 1
                continue

            total_valid += 1

            if status == "FAILED":
                failed += 1
                failed_by_ip[ip] += 1

            elif status == "SUCCESS":
                successful += 1
                successful_by_ip[ip] += 1

    suspicious_ips = {
        ip: attempts
        for ip, attempts in failed_by_ip.items()
        if attempts >= threshold
    }

    top_suspicious_ips = sorted(
        failed_by_ip.items(),
        key=lambda item: (-item[1], item[0])
    )[:5]

    severity_by_ip = {
        ip: get_severity(attempts)
        for ip, attempts in failed_by_ip.items()
    }

    # Identify repeated failed login activity
    brute_force_ips = {
        ip: attempts
        for ip, attempts in failed_by_ip.items()
        if attempts >= 5
    }

    return {
        "total_valid": total_valid,
        "failed": failed,
        "successful": successful,
        "invalid": invalid,
        "failed_by_ip": dict(failed_by_ip),
        "successful_by_ip": dict(successful_by_ip),
        "suspicious_ips": suspicious_ips,
        "top_suspicious_ips": top_suspicious_ips,
        "severity_by_ip": severity_by_ip,
        "brute_force_ips": brute_force_ips
    }


def generate_reports(results, output_dir="reports", threshold=3):
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    report_file = output_path / "report.txt"
    csv_file = output_path / "report.csv"
    json_file = output_path / "report.json"

    # TXT REPORT
    with report_file.open("w", encoding="utf-8") as file:
        file.write("========== CYBERLOG ANALYZER ==========\n")
        file.write(f"Total valid entries: {results['total_valid']}\n")
        file.write(f"Failed logins: {results['failed']}\n")
        file.write(f"Successful logins: {results['successful']}\n")
        file.write(f"Invalid entries: {results['invalid']}\n")

        file.write("\n========== SUSPICIOUS IP REPORT ==========\n")

        if results["suspicious_ips"]:
            for ip, attempts in results["suspicious_ips"].items():
                severity = results["severity_by_ip"][ip]

                file.write(
                    f"{ip} - {attempts} failed attempts "
                    f"- Severity: {severity}\n"
                )
        else:
            file.write("No suspicious IP addresses detected.\n")

        file.write("\n========== BRUTE-FORCE PATTERNS ==========\n")

        if results["brute_force_ips"]:
            for ip, attempts in results["brute_force_ips"].items():
                file.write(
                    f"WARNING: {ip} - {attempts} failed attempts\n"
                )
        else:
            file.write("No brute-force pattern detected.\n")

        file.write("\n========== TOP 5 IP ADDRESSES ==========\n")

        for ip, attempts in results["top_suspicious_ips"]:
            severity = results["severity_by_ip"][ip]

            file.write(
                f"{ip} - {attempts} attempts - {severity}\n"
            )

    # CSV REPORT
    with csv_file.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)

        writer.writerow([
            "IP Address",
            "Failed Attempts",
            "Successful Attempts",
            "Status",
            "Severity"
        ])

        all_ips = set(results["failed_by_ip"]) | set(
            results["successful_by_ip"]
        )

        for ip in sorted(all_ips):
            attempts = results["failed_by_ip"].get(ip, 0)
            successes = results["successful_by_ip"].get(ip, 0)

            status = (
                "SUSPICIOUS"
                if attempts >= threshold
                else "NORMAL"
            )

            severity = get_severity(attempts) if attempts else "NONE"

            writer.writerow([
                ip, attempts, successes, status, severity
            ])

    # JSON REPORT
    json_data = {
        "summary": {
            "total_valid": results["total_valid"],
            "failed": results["failed"],
            "successful": results["successful"],
            "invalid": results["invalid"]
        },
        "suspicious_ips": results["suspicious_ips"],
        "brute_force_ips": results["brute_force_ips"],
        "top_suspicious_ips": [
            {
                "ip": ip,
                "failed_attempts": attempts,
                "severity": results["severity_by_ip"][ip]
            }
            for ip, attempts in results["top_suspicious_ips"]
        ]
    }

    with json_file.open("w", encoding="utf-8") as file:
        json.dump(json_data, file, indent=4)

    return report_file, csv_file, json_file
