
import csv
import ipaddress
from collections import Counter
from datetime import datetime
from pathlib import Path


def analyze_logs(log_file, threshold=3):
    if threshold < 1:
        raise ValueError("Threshold must be at least 1")

    log_file = Path(log_file)

    total_valid = 0
    invalid = 0
    failed = 0
    successful = 0

    failed_by_ip = Counter()

    with log_file.open("r", encoding="utf-8") as file:
        for line in file:

            if not line.strip():
                continue

            parts = line.strip().split()

            if len(parts) != 4:
                invalid += 1
                continue

            date_part = parts[0]
            time_part = parts[1]
            ip = parts[2]
            status = parts[3]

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

    # Detect suspicious IP addresses
    suspicious_ips = {
        ip: attempts
        for ip, attempts in failed_by_ip.items()
        if attempts >= threshold
    }

    # Get top 5 IP addresses by failed attempts
    top_suspicious_ips = sorted(
        failed_by_ip.items(),
        key=lambda item: item[1],
        reverse=True
    )[:5]

    return {
        "total_valid": total_valid,
        "failed": failed,
        "successful": successful,
        "invalid": invalid,
        "failed_by_ip": failed_by_ip,
        "suspicious_ips": suspicious_ips,
        "top_suspicious_ips": top_suspicious_ips
    }


def generate_reports(results, output_dir="reports", threshold=3):
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    report_file = output_path / "report.txt"
    csv_file = output_path / "report.csv"

    with report_file.open("w", encoding="utf-8") as file:

        file.write("========== CYBERLOG ANALYZER ==========\n")
        file.write(f"Total valid entries: {results['total_valid']}\n")
        file.write(f"Failed logins: {results['failed']}\n")
        file.write(f"Successful logins: {results['successful']}\n")
        file.write(f"Invalid entries: {results['invalid']}\n")

        file.write("\n========== SUSPICIOUS IP REPORT ==========\n")

        if results["suspicious_ips"]:
            for ip, attempts in results["suspicious_ips"].items():
                file.write(
                    f"ALERT: {ip} - {attempts} failed attempts\n"
                )
        else:
            file.write("No suspicious IP addresses detected.\n")

        file.write("\n========== TOP 5 IP ADDRESSES ==========\n")

        if results["top_suspicious_ips"]:
            for ip, attempts in results["top_suspicious_ips"]:
                file.write(f"{ip} - {attempts} failed attempts\n")
        else:
            file.write("No failed login attempts found.\n")

    with csv_file.open("w", newline="", encoding="utf-8") as file:

        writer = csv.writer(file)

        writer.writerow(["IP Address", "Failed Attempts", "Status"])

        for ip, attempts in results["failed_by_ip"].items():

            status = (
                "SUSPICIOUS"
                if attempts >= threshold
                else "NORMAL"
            )

            writer.writerow([ip, attempts, status])

    return report_file, csv_file
