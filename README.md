# LogSentry: Brute-Force Login Detector

A Python-based defensive security tool that analyses authentication logs, detects suspicious login activity, and generates alerts for potential brute-force attacks and password spraying.

LogSentry includes a command-line interface for log analysis and a Streamlit dashboard for visualising authentication activity.

## Features

- Parse custom authentication logs and Linux-style syslog entries.
- Detect brute-force login attempts by IP address and username.
- Detect password spraying across multiple accounts.
- Identify malformed log entries.
- Export alerts to CSV and JSON.
- Monitor continuously appended log files using follow mode.
- Display authentication statistics and failed-login trends through a Streamlit dashboard.
- Classify flagged IP addresses as Private, Public, or Special-use.

## Detection Rules

LogSentry identifies suspicious activity using the following rules:

- **Brute Force by IP:** Detects repeated failed login attempts from the same IP address.
- **Brute Force by Username:** Detects repeated failed login attempts against the same username.
- **Password Spraying:** Detects an IP address attempting to access multiple usernames.

Detection thresholds are configurable in the source code.

## Technologies Used

- Python
- Regular Expressions (`re`)
- File Handling
- `datetime` and `timedelta`
- `collections.Counter`
- `argparse`
- CSV and JSON
- Streamlit
- Pandas
- `ipaddress`
- Pytest

## Project Structure

```text
LogSentry/
├── README.md
├── incident.md
├── .gitignore
├── app.py
├── logsentry.py
├── test_logsentry.py
├── requirements.txt
├── sample_auth.log
├── sample_auth_syslog.log
└── screenshots/
    ├── dashboard-overview.png
    ├── failed-logins-chart.png
    └── flagged-ip-table.png
```

## Installation

Clone the repository:

```bash
git clone https://github.com/Haneefah29/LogSentry.git
cd LogSentry
```

Install the dependencies:

```bash
python -m pip install -r requirements.txt
```

## How to Run

### 1. Analyse a Custom Authentication Log

```bash
python logsentry.py sample_auth.log
```

### 2. Analyse a Syslog File

```bash
python logsentry.py sample_auth_syslog.log --format syslog
```

### 3. Export Alerts

```bash
python logsentry.py sample_auth.log --export csv
```

For JSON:

```bash
python logsentry.py sample_auth.log --export json
```

### 4. Enable Continuous Log Monitoring

Custom authentication log:

```bash
python logsentry.py sample_auth.log --follow
```

Syslog:

```bash
python logsentry.py sample_auth_syslog.log --format syslog --follow
```

Follow mode monitors newly appended log entries. Press `Ctrl + C` to stop monitoring.

### 5. Launch the Streamlit Dashboard

```bash
python -m streamlit run app.py
```

Upload an authentication log file, select its format, and view the analysis.

### 6. Run Automated Tests

```bash
python -m pytest -v
```

## Streamlit Dashboard

The dashboard provides:

- Total login attempts.
- Successful and failed login counts.
- Number of detected alerts.
- Failed login activity over time.
- A table of flagged IP addresses.
- IP address classification with colour-coded labels.

### Dashboard Screenshots

**Dashboard Overview**

![LogSentry Dashboard Overview](screenshots/dashboard-overview.png)

**Failed Login Activity**

![Failed Logins Over Time](screenshots/failed-logins-chart.png)

**Flagged IP Addresses**

![Flagged IP Addresses and IP Classifications](screenshots/flagged-ip-table.png)

## Continuous Log Monitoring

LogSentry supports follow mode for monitoring authentication logs as new entries are appended.

The feature:

- Processes newly appended entries.
- Supports custom authentication logs and syslog.
- Skips malformed entries.
- Applies the existing detection rules.
- Suppresses duplicate alerts during the same monitoring session.
- Uses periodic polling to check for new entries.

Press `Ctrl + C` to stop monitoring.

**Note:** Follow mode does not currently handle log rotation or replacement of the monitored file.

## Sample Results

### Custom Authentication Log

| Metric | Result |
|---|---:|
| Total lines | 73 |
| Valid records | 70 |
| Successful logins | 30 |
| Failed logins | 40 |
| Malformed lines | 3 |
| Detected alerts | 4 |

### Syslog Sample

| Metric | Result |
|---|---:|
| Total lines | 8 |
| Valid records | 7 |
| Successful logins | 1 |
| Failed logins | 6 |
| Malformed lines | 1 |

The dashboard visualises the custom authentication log results and highlights suspicious IP addresses.

These results are based on synthetic sample data. Detected patterns indicate suspicious activity but do not, by themselves, prove that an account or system was compromised.

## Incident Report

The incident report documents the suspicious activity identified in the custom sample log, its timeline, security findings, and defensive recommendations.

See [incident.md](incident.md).

## Ethical and Legal Notice

LogSentry is developed for educational and defensive cybersecurity purposes.

Only analyse logs from systems you own or have explicit permission to monitor. The sample authentication logs contain synthetic data and fictional activity.

This tool identifies suspicious authentication patterns; it does not establish that a successful compromise has occurred.

## Learning Objectives

This project demonstrates practical understanding of:

- Python programming and file handling.
- Regular expressions and log parsing.
- Authentication monitoring.
- Brute-force and password-spraying detection.
- Command-line interface development.
- CSV and JSON report generation.
- Continuous log monitoring.
- Automated testing with Pytest.
- Dashboard development with Streamlit.
- Data visualisation with Pandas.
- IP address classification.

## Author

**Hanifah Owolabi Yusuf**

GitHub: [Haneefah29](https://github.com/Haneefah29)