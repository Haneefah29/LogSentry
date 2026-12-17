import streamlit as st
import pandas as pd
import logsentry
import ipaddress

def classify_ip(ip):
    address = ipaddress.ip_address(ip)

    private_networks = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    ]

    if any(address in network for network in private_networks):
        return "Private"

    elif address.is_global:
        return "Public"

    else:
        return "Special-use"

st.set_page_config(
    page_title="Logsentry Dashboard",
    page_icon="🔍",
    layout="wide"
)

st.title("🔍 Logsentry Security Dashboard")
st.write("Analyse authentication logs and identify suspicious login activity.")

uploaded_file = st.file_uploader(
    "Upload an authentication log file",
    type=["log", "txt"]
)


log_format = st.selectbox(
    "Select log format",
    ["custom", "syslog"]
)

if uploaded_file is not None:
    try:
        log_contents = uploaded_file.getvalue().decode("utf-8")
        st.success("Log file uploaded successfully!")

        lines = log_contents.splitlines()

        parsed_logs = []
        malformed_lines = 0

        for line in lines:
            if log_format == "custom":
                match = logsentry.re.match(logsentry.pattern, line)

                if match:
                    record = match.groupdict()
                    record["datetime"] = logsentry.datetime.strptime(
                        record["timestamp"],
                        "%Y-%m-%d %H:%M:%S"
                   )
                    parsed_logs.append(record)
                else:
                    malformed_lines += 1

            else:
                record = logsentry.parse_syslog_line(line)

                if record:
                     parsed_logs.append(record)
                else:
                    malformed_lines += 1

        st.write(f"Total lines in uploaded file: {len(lines)}")
        st.write(f"Valid records: {len(parsed_logs)}")
        st.write(f"Malformed lines: {malformed_lines}")

        alerts = logsentry.create_alerts(parsed_logs)

        total_logins = len(parsed_logs)

        failed_logins = sum(
            1 for record in parsed_logs if record["status"] == "FAILED"
        )

        successful_logins = sum(
            1 for record in parsed_logs if record["status"] == "SUCCESS"
        )

        total_alerts = len(alerts)

        st.subheader("Login Activity Summary")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Logins", total_logins)
        col2.metric("Successful Logins", successful_logins)
        col3.metric("Failed Logins", failed_logins)
        col4.metric("Security Alerts", total_alerts)

        st.subheader("Failed Logins OverTime")

        failed_records = [
            record for record in parsed_logs if record["status"] == "FAILED"
        ]

        failed_df = pd.DataFrame(failed_records)

        if not failed_df.empty:
            failed_over_time = (
                failed_df.set_index("datetime").resample("1min").size()
            )

            st.line_chart(failed_over_time)

        else:
            st.info("No failed login attempts found in this log file.")

        st.subheader("Flagged IP Addresses")

        alerts_df = pd.DataFrame(alerts)

        if not alerts_df.empty:
            flagged_ips = alerts_df[alerts_df["ip"] != ""]

            flagged_ips["IP Type"] = flagged_ips["ip"].apply(classify_ip)

            if not flagged_ips.empty:
                styled_ips = flagged_ips[
                    ["ip", "IP Type", "rule_name", "count", "time"]
                ].style.map(
                    lambda value: (
                        "background-color: #FFFF00; color: #000000; font-weight: bold"
                        if value == "Private"
                        else "background-color: #39FF14; color: #000000; font-weight: bold"
                        if value == "Public"
                        else "background-color: #D3D3D3; color: #000000; font-weight: bold"
                    ),
                    subset=["IP Type"]
                )

                st.dataframe(styled_ips, use_container_width=True)
            else:
                st.info("No suspicious IP addresses detected.")
        else:
            st.info("No security alerts detected.")

    except UnicodeDecodeError:
        st.error("Unable to read this file. Please upload a UTF-8 text log.")



        "C:\Users\hp\Desktop\LogSentry\screenshots\dashboard-overview.png"