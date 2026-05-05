import csv
import os
import sys
import time
from datetime import datetime

import psutil

from config import LOG_FILE, REFRESH_SECONDS, SUSPICIOUS_PORTS
from utils import format_address, get_process_name, is_external_ip


def create_log_folder():
    if not os.path.exists("logs"):
        os.makedirs("logs")


def write_header_if_needed():
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, mode="w", newline="") as file:
            writer = csv.writer(file)
            writer.writerow([
                "Time",
                "Process",
                "Local IP",
                "Local Port",
                "Remote IP",
                "Remote Port",
                "Status",
                "Alert Reason"
            ])


def detect_alert(remote_ip, remote_port):
    reasons = []

    if remote_port in SUSPICIOUS_PORTS:
        reasons.append("Suspicious Port")

    if is_external_ip(remote_ip):
        reasons.append("External IP")

    if reasons:
        return ", ".join(reasons)

    return "Normal"


def get_alert_display(alert_reason):
    if alert_reason == "Normal":
        return ""

    if "Suspicious Port" in alert_reason and "External IP" in alert_reason:
        return "[Port+Ext]"

    if "Suspicious Port" in alert_reason:
        return "[Port]"

    if "External IP" in alert_reason:
        return "[External]"

    return "[Alert]"


def save_to_csv(row):
    with open(LOG_FILE, mode="a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(row)


def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")


def show_connections(show_only_alerts=False):
    create_log_folder()
    write_header_if_needed()

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    connections = psutil.net_connections(kind="inet")

    clear_screen()

    title = "NETWORK TRAFFIC MONITOR & ALERT SYSTEM"
    if show_only_alerts:
        title += " | ALERT-ONLY MODE"

    print("=" * 95)
    print(title)
    print(f"Last Scan: {timestamp}")
    print("=" * 95)

    print(
    f"{'Process':<15} "
    f"{'LIP':<13} "
    f"{'LP':<5} "
    f"{'RIP':<13} "
    f"{'RP':<5} "
    f"{'St':<5} "
    f"{'Alert'}"
)
    print("-" * 95)

    active_count = 0
    alert_count = 0
    displayed_count = 0
    process_count = {}

    for connection in connections:
        if connection.status not in ["ESTABLISHED", "LISTEN"]:
            continue

        local_ip, local_port = format_address(connection.laddr)
        remote_ip, remote_port = format_address(connection.raddr)

        process_name = get_process_name(connection.pid)
        alert_reason = detect_alert(remote_ip, remote_port)

        active_count += 1
        process_count[process_name] = process_count.get(process_name, 0) + 1

        if alert_reason != "Normal":
            alert_count += 1

        if show_only_alerts and alert_reason == "Normal":
            continue

        displayed_count += 1

        status = connection.status.replace("ESTABLISHED", "ESTAB")
        alert_display = get_alert_display(alert_reason)

        print(
            f"{process_name[:15]:<15} "
            f"{local_ip:<13} "
            f"{local_port:<5} "
            f"{remote_ip:<13} "
            f"{remote_port:<5} "
            f"{status:<5} "
            f"{alert_display}"

        )

        save_to_csv([
            timestamp,
            process_name,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            connection.status,
            alert_reason
        ])

    print("-" * 95)
    print(f"Active Connections Found: {active_count}")
    print(f"Alerts Detected: {alert_count}")
    print(f"Connections Displayed: {displayed_count}")
    print(f"Log File: {LOG_FILE}")

    print("\nTop Processes by Connections:")
    for process, count in sorted(process_count.items(), key=lambda item: item[1], reverse=True)[:5]:
        print(f"{process}: {count}")

    print("=" * 95)


def main():
    mode = "live"

    if len(sys.argv) > 1:
        mode = sys.argv[1].lower()

    if mode == "once":
        show_connections()

    elif mode == "live":
        while True:
            show_connections()
            print(f"\nRefreshing every {REFRESH_SECONDS} seconds... Press CTRL + C to stop.")
            time.sleep(REFRESH_SECONDS)

    elif mode == "alert":
        while True:
            show_connections(show_only_alerts=True)
            print(f"\nAlert-only mode. Refreshing every {REFRESH_SECONDS} seconds... Press CTRL + C to stop.")
            time.sleep(REFRESH_SECONDS)

    else:
        print("Invalid mode.")
        print("Use:")
        print("python src/monitor.py once")
        print("python src/monitor.py live")
        print("python src/monitor.py alert")


if __name__ == "__main__":
    main()
