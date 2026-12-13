
import argparse
from pathlib import Path

from analyzer import analyze_logs, generate_reports


def main():
    parser = argparse.ArgumentParser(
        description="CyberLog Analyzer - Security Log Analysis Tool"
    )

    parser.add_argument(
        "--file",
        default="sample.log",
        help="Path to the log file"
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=3,
        help="Failed attempts required to flag an IP"
    )

    parser.add_argument(
        "--output",
        default="reports",
        help="Directory for generated reports"
    )

    args = parser.parse_args()

    if args.threshold < 1:
        parser.error("Threshold must be at least 1.")

    log_file = Path(args.file)

    try:
        results = analyze_logs(
            log_file,
            threshold=args.threshold
        )

        print("\n========== CYBERLOG ANALYZER ==========")
        print("Total valid entries:", results["total_valid"])
        print("Failed logins:", results["failed"])
        print("Successful logins:", results["successful"])
        print("Invalid entries:", results["invalid"])

        print("\n========== SUSPICIOUS IP REPORT ==========")

        if results["suspicious_ips"]:
            for ip, attempts in results["suspicious_ips"].items():
                severity = results["severity_by_ip"][ip]

                print(
                    f"ALERT: {ip} - {attempts} failed attempts "
                    f"- Severity: {severity}"
                )
        else:
            print("No suspicious IP addresses detected.")

        print("\n========== BRUTE-FORCE DETECTION ==========")

        if results["brute_force_ips"]:
            for ip, attempts in results["brute_force_ips"].items():
                print(
                    f"WARNING: {ip} - {attempts} failed attempts"
                )
        else:
            print("No brute-force pattern detected.")

        print("\n========== TOP 5 IP ADDRESSES ==========")

        if results["top_suspicious_ips"]:
            for rank, (ip, attempts) in enumerate(
                results["top_suspicious_ips"], start=1
            ):
                severity = results["severity_by_ip"][ip]

                print(
                    f"{rank}. {ip} - {attempts} failed attempts "
                    f"- Severity: {severity}"
                )
        else:
            print("No failed login attempts found.")

        reports = generate_reports(
            results,
            output_dir=args.output,
            threshold=args.threshold
        )

        print("\nReports generated successfully!")

        for report in reports:
            print("Report:", report)

    except FileNotFoundError:
        print(f"Error: Log file '{log_file}' was not found.")

    except PermissionError:
        print("Error: Permission denied while accessing a file.")

    except UnicodeError:
        print("Error: The log file could not be decoded as UTF-8.")

    except ValueError as error:
        print("Error:", error)


if __name__ == "__main__":
    main()
