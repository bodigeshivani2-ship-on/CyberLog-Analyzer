
import argparse
from pathlib import Path

from analyzer import analyze_logs, generate_reports


def main():

    parser = argparse.ArgumentParser(
        description="CyberLog Analyzer - Detect suspicious login activity"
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
        help="Number of failed attempts required to flag an IP"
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
                print(f"ALERT: {ip} - {attempts} failed attempts")

        else:
            print("No suspicious IP addresses detected.")

        print("\n========== TOP 5 IP ADDRESSES ==========")

        if results["top_suspicious_ips"]:

            for rank, (ip, attempts) in enumerate(
                results["top_suspicious_ips"], start=1
            ):
                print(f"{rank}. {ip} - {attempts} failed attempts")

        else:
            print("No failed login attempts found.")

        report_file, csv_file = generate_reports(
            results,
            threshold=args.threshold
        )

        print("\nReports generated successfully!")
        print("Text report:", report_file)
        print("CSV report:", csv_file)

    except FileNotFoundError:
        print(f"Error: Log file '{log_file}' was not found.")

    except PermissionError:
        print("Error: Permission denied while accessing the file.")

    except UnicodeError:
        print("Error: The log file could not be decoded as UTF-8.")

    except ValueError as error:
        print("Error:", error)


if __name__ == "__main__":
    main()
