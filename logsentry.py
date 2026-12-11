
import re
import json
from datetime import datetime, timedelta
from collections import Counter
import argparse
import csv
import time


FAILURE_THRESHOLD = 5
WINDOW_MINUTES = 2

SPRAY_THRESHOLD = 5
SPRAY_WINDOW_MINUTES = 2


pattern = r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) username=(?P<username>\w+) ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) status=(?P<status>SUCCESS|FAILED)"



def detect_brute_force(parsed_logs, field="ip"):
    failed_by_identifier = {}

    for record in parsed_logs:
        if record["status"] == "FAILED":
            identifier = record[field]

            if identifier not in failed_by_identifier:
                failed_by_identifier[identifier] = []

            failed_by_identifier[identifier].append(
                record["datetime"]
            )

    suspicious_identifiers = []

    window = timedelta(minutes=WINDOW_MINUTES)

    for identifier, timestamps in failed_by_identifier.items():
        timestamps.sort()

        for start in range(len(timestamps)):
            window_start = timestamps[start]
            window_end = window_start + window

            failures_in_window = 0

            for timestamp in timestamps:
                if window_start <= timestamp <= window_end:
                    failures_in_window += 1

            if failures_in_window >= FAILURE_THRESHOLD:
                suspicious_identifiers.append(identifier)
                break

    return suspicious_identifiers


def detect_password_spraying(parsed_logs):
    failed_by_ip = {}
    suspicious_ips = []

    # Group failed login records by IP
    for record in parsed_logs:
        if record["status"] == "FAILED":
            ip = record["ip"]

            if ip not in failed_by_ip:
                failed_by_ip[ip] = []

            failed_by_ip[ip].append(record)


    # Examine each IP separately
    for ip, records in failed_by_ip.items():
        records.sort(key=lambda record: record["datetime"])

        # Examine each record as a possible window start
        for start in range(len(records)):
            window_start = records[start]["datetime"]
            window_end = window_start + timedelta(
                minutes=SPRAY_WINDOW_MINUTES
            )

            usernames = set()

            # Collect distinct usernames within the window
            for record in records:
                if window_start <= record["datetime"] <= window_end:
                    usernames.add(record["username"])

            # Check the password-spraying threshold
            if len(usernames) >= SPRAY_THRESHOLD:
                suspicious_ips.append(ip)
                break

    return suspicious_ips

def parse_syslog_line(line):
     pattern = r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) (?P<hostname>\S+) (?P<service>\w+)\[(?P<pid>\d+)\]:"

     username_pattern = r"(?:Failed|Accepted) password for (?:invalid user )?(?P<username>\w+)"

     status_pattern = r"(?P<status>Failed|Accepted) password"

     ip_pattern = r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"

     match = re.match(pattern, line)
     username_match = re.search(username_pattern, line)
     status_match = re.search(status_pattern, line)
     ip_match = re.search(ip_pattern, line)

     if match and username_match and ip_match and status_match:
            record = match.groupdict()

            record["datetime"] = datetime.strptime(
                f"{record['timestamp']} 2026",
                "%b %d %H:%M:%S %Y"
           )

            record["username"] = username_match.group("username")
            record["ip"] = ip_match.group("ip")

            status = status_match.group("status")

            if status == "Accepted":
                record["status"] = "SUCCESS"
            else:
                record["status"] = "FAILED"

            return record
     return None

def load_logs(file_path, log_format):
    parsed_logs = []

    try:
        with open(file_path, "r") as file:
            if not file.read().strip():
               print("LogSentry: No log entries found.")
               return None

            file.seek(0)

            for line in file:
                if log_format == "custom":
                    match = re.search(pattern, line)

                    if match:
                        record = match.groupdict()

                        record["datetime"] = datetime.strptime(
                            record["timestamp"],
                            "%Y-%m-%d %H:%M:%S"
                        )

                    else:
                        record = None

                elif log_format == "syslog":
                    record = parse_syslog_line(line)

                else:
                    record = None

                if record is not None:
                    parsed_logs.append(record)

    except FileNotFoundError:
        print(f"Error: Log file '{file_path}' was not found.")
        return None

    return parsed_logs

def follow_log(file_path, log_format):
    parsed_logs = []
    emitted_alerts = set()
    file_position = 0

    try:
        print(f"LogSentry: Monitoring {file_path}...")
        print("Waiting for new log entries. Press Ctrl+C to stop.")

        with open(file_path, "r") as file:
            file_position = file.seek(0, 2)

        while True:
            with open(file_path, "r") as file:
                file.seek(file_position)
                new_lines = file.readlines()
                file_position = file.tell()

            for line in new_lines:
                if log_format == "custom":
                    match = re.search(pattern, line)

                    if match:
                        record = match.groupdict()
                        record["datetime"] = datetime.strptime(
                            record["timestamp"],
                            "%Y-%m-%d %H:%M:%S"
                        )
                    else:
                        record = None

                elif log_format == "syslog":
                    record = parse_syslog_line(line)

                else:
                    record = None

                if record is None:
                    print("LogSentry: Malformed log entry skipped.")
                    continue

                print(f"Parsed log entry: {record}")

                parsed_logs.append(record)
                alerts = create_alerts(parsed_logs)

                for alert in alerts:
                    alert_key = (
                        alert["rule_name"],
                        alert["ip"],
                        alert["user"]
                    )

                    if alert_key not in emitted_alerts:
                        emitted_alerts.add(alert_key)
                        print("\n------ NEW SECURITY ALERT ------")
                        print(alert)

            if not new_lines:
                time.sleep(1)

    except FileNotFoundError:
        print(f"Error: Log file '{file_path}' was not found.")

    except KeyboardInterrupt:
        print("\nLogSentry: Follow mode stopped.")

def parse_arguments():
    parser = argparse.ArgumentParser(
        description="LogSentry - Brute Force Login Detector"
    )

    parser.add_argument(
        "--format",
        choices=["custom", "syslog"],
        default="custom",
        help="Log format to parse"
    )
    parser.add_argument(
        "--follow",
        action="store_true",
        help="Continuously monitor the log file for new entries"
   )

    return parser.parse_args()



def create_alerts(parsed_logs):
    alerts = []

    # 1. Brute force by IP
    suspicious_ips = detect_brute_force(
        parsed_logs, field="ip"
    )

    for ip in suspicious_ips:
        failed_records = [
            record for record in parsed_logs
            if record["ip"] == ip
            and record["status"] == "FAILED"
        ]

        alert = {
            "time": failed_records[-1]["datetime"].strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "ip": ip,
            "user": "",
            "count": len(failed_records),
            "rule_name": "Brute Force by IP"
        }

        alerts.append(alert)

    # 2. Brute force by username
    suspicious_usernames = detect_brute_force(
        parsed_logs, field="username"
    )

    for username in suspicious_usernames:
        failed_records = [
            record for record in parsed_logs
            if record["username"] == username
            and record["status"] == "FAILED"
        ]

        alert = {
            "time": failed_records[-1]["datetime"].strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "ip": "",
            "user": username,
            "count": len(failed_records),
            "rule_name": "Brute Force by Username"
        }

        alerts.append(alert)

    # 3. Password spraying
    suspicious_spray_ips = detect_password_spraying(parsed_logs)

    for ip in suspicious_spray_ips:
        failed_records = [
            record for record in parsed_logs
            if record["ip"] == ip
            and record["status"] == "FAILED"
        ]

        usernames = {
            record["username"] for record in failed_records
        }

        alert = {
            "time": failed_records[-1]["datetime"].strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "ip": ip,
            "user": "",
            "count": len(usernames),
            "rule_name": "Password Spraying"
        }

        alerts.append(alert)

    return alerts

def export_csv(alerts, filename="alerts.csv"):
    if not alerts:
        print("LogSentry: No alerts to export.")
        return

    with open(filename, "w", newline="") as file:
        fieldnames = [
            "time",
            "ip",
            "user",
            "count",
            "rule_name"
        ]

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(alerts)

    print(f"LogSentry: Alerts exported to {filename}")


def export_json(alerts, filename="alerts.json"):
    if not alerts:
        print("LogSentry: No alerts to export.")
        return

    with open(filename, "w") as file:
        json.dump(alerts, file, indent=4)

    print(f"LogSentry: Alerts exported to {filename}")



def print_alert_summary(alerts):
    if not alerts:
        print("\nLogSentry: No alerts detected.")
        return

    print("\n------ Security Alert Summary ------")

    headers = ["TIME", "IP", "USER", "COUNT", "RULE"]

    print("-" * 105)
    print(
        f"{headers[0]:<20} "
        f"{headers[1]:<16} "
        f"{headers[2]:<12} "
        f"{headers[3]:<7} "
        f"{headers[4]}"
    )
    print("-" * 105)

    for alert in alerts:
        print(
            f"{alert['time']:<20} "
            f"{alert['ip']:<16} "
            f"{alert['user']:<12} "
            f"{alert['count']:<7} "
            f"{alert['rule_name']}"
        )

    print("-" * 105)


def main():
    args = parse_arguments()

    total_lines = 0
    successful_logins = 0
    failed_logins = 0
    malformed_lines = 0

    log_format = args.format

    if log_format == "custom":
       file_path = "sample_auth.log"
    else:
       file_path = "sample_auth_syslog.log"
    if args.follow:
        follow_log(file_path, log_format)
        return

    parsed_logs = load_logs(file_path, log_format)
    if parsed_logs is None:
        return

    with open(file_path, "r") as file:
        total_lines = sum(1 for line in file)

    successful_logins = sum(
    1 for record in parsed_logs
    if record["status"] == "SUCCESS"
    )

    failed_logins = sum(
    1 for record in parsed_logs
    if record["status"] == "FAILED"
   )

    malformed_lines = total_lines - len(parsed_logs)

    suspicious_ips = detect_brute_force(parsed_logs, field="ip")

    suspicious_usernames = detect_brute_force(parsed_logs, field="username")

    suspicious_spraying_ips = detect_password_spraying(parsed_logs)

    alerts = create_alerts(parsed_logs)

    print("\n------ Generated Alerts ------")
    print(alerts)

    export_csv(alerts)
    export_json(alerts)
    print_alert_summary(alerts)

    print("\n------ Brute Force Detection ------")

    if suspicious_ips:
        for ip in suspicious_ips:
            print(f"ALERT: {ip} has suspicious login activity")
    else:
        print("No suspicious activity detected.")

        
    
    failed_ips = Counter(
        record["ip"]
        for record in parsed_logs
        if record["status"] == "FAILED"
    )

    print("\n------ Suspicious Username Detection ------")

    if suspicious_usernames:
        for username in suspicious_usernames:
            print(f"ALERT: {username} has suspicious login activity")
    else:
        print("No suspicious usernames detected.")

    print("\n------ Password Spraying Detection ------")

    if suspicious_spraying_ips:
        for ip in suspicious_spraying_ips:
            print(f"ALERT: {ip} may be conducting password spraying")
    else:
        print("No password spraying detected.")

    print("\n------ Top 5 IPs by Failed Logins ------")

    for ip, count in failed_ips.most_common(5):
        print(f"{ip}: {count} failed logins")

    failed_usernames = Counter(
        record["username"]
        for record in parsed_logs
        if record["status"] == "FAILED"
    )

    print("\n------ Top 5 Usernames by Failed Logins ------")

    for username, count in failed_usernames.most_common(5):
        print(f"{username}: {count} failed logins")



    print("\n------ LogSentry Summary Report ------")
    print("Total lines:", total_lines)
    print("Valid records:", len(parsed_logs))
    print("Successful logins:", successful_logins)
    print("Failed logins:", failed_logins)
    print("Malformed lines:", malformed_lines)

    print(
        "Count check:",
        successful_logins + failed_logins == len(parsed_logs)
    )


if __name__ == "__main__":
    main()

