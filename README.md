# LogSentry: Brute-force Login Detector

## Overview

LogSentry is a beginner-friendly cybersecurity project developed using Python. It analyses authentication logs to extract login information, identify suspicious login patterns, and generate reports on authentication activity.

The project focuses on log parsing, brute-force detection, password-spraying detection, and basic defensive security analysis.

LogSentry supports both custom-generated authentication logs and realistic Linux SSH authentication logs (syslog format).

## Features

- Reads authentication logs line by line.
- Supports two log formats: custom authentication logs and Linux SSH/syslog logs.
- Selects the log format using command-line arguments.
- Extracts timestamps, usernames, IP addresses, and login statuses using regular expressions.
- Stores valid log entries as dictionaries.
- Counts successful and failed login attempts.
- Identifies and skips malformed log entries without crashing.
- Handles missing and empty log files with clear messages.
- Detects repeated failed login attempts against IP addresses.
- Detects repeated failed login attempts against usernames.
- Identifies potential password-spraying activity by tracking distinct usernames targeted by an IP address.
- Uses configurable failure thresholds and time windows.
- Displays the top five IP addresses and usernames by failed login attempts.
- Generates summary reports of analysed logs.
- Exports security alerts to CSV and JSON files.
- Displays formatted security alert summaries in the terminal.
- Continuously monitors authentication logs using the optional `--follow` mode.
- Parses incoming log entries in real time in both supported formats.
- Avoids repeatedly displaying the same alert during a monitoring session.
- Includes automated tests using pytest to verify detection behaviour.
- Provides an interactive Streamlit dashboard for analysing uploaded authentication logs.
- Displays total, successful, and failed login statistics, alongside security alert counts.
- Visualises failed login activity over time.
- Displays flagged IP addresses and their associated detection rules.
- Classifies IP addresses as Private, Public, or Special-use.
- Uses colour-coded classifications to distinguish IP address categories in the dashboard.
- Includes an incident report with security findings, an incident timeline, and defensive recommendations.

## Detection Rules

LogSentry currently implements two main detection approaches:

### 1. Brute-force Detection

Identifies an IP address or username with five or more failed login attempts within a two-minute window.

### 2. Password-spraying Detection

Identifies an IP address attempting to log in to at least five distinct usernames within a two-minute window.

These rules are configurable and serve as basic detection heuristics. An alert indicates potentially suspicious activity, not confirmation of a successful attack.

## Technologies

- Python
- Regular Expressions (`re`)
- File Handling
- `datetime` and `timedelta`
- `collections.Counter`
- `argparse`
- `csv` and `json`
- Dictionaries, Lists, and Sets
- pytest
- `time` (polling interval for continuous monitoring)
- Streamlit
- pandas
- ipaddress

## Project Structure

```text
LogSentry/
├── README.md
├── INCIDENT.md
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

## Configuration

Detection thresholds and time windows can be adjusted at the beginning of `logsentry.py`.

```python
FAILURE_THRESHOLD = 5
WINDOW_MINUTES = 2

SPRAY_THRESHOLD = 5
SPRAY_WINDOW_MINUTES = 2
```

- `FAILURE_THRESHOLD`: Minimum failed attempts required for brute-force detection.
- `WINDOW_MINUTES`: Time window for brute-force detection.
- `SPRAY_THRESHOLD`: Minimum number of distinct usernames required for password-spraying detection.
- `SPRAY_WINDOW_MINUTES`: Time window for password-spraying detection.

## How to Run

### 1. Clone the Repository

```bash
git clone https://github.com/Haneefah29/LogSentry.git
cd LogSentry
```

### 2. Install Dependencies

```bash
python -m pip install streamlit pandas pytest
```

### 3. Run the Command-Line Tool

Analyse a custom authentication log:

```bash
python logsentry.py
```

Analyse a Linux SSH syslog file:

```bash
python logsentry.py --format syslog
```

Enable continuous log monitoring:

```bash
python logsentry.py --follow
```

### 4. Run the Streamlit Dashboard

```bash
python -m streamlit run app.py
```

Streamlit will open the LogSentry dashboard in your browser.

Upload an authentication log file, select its format, and view login statistics, failed-login activity, security alerts, and IP address classifications.

### 5. Run Automated Tests

```bash
python -m pytest -v
```

### Continuous Log Monitoring (Follow Mode)

LogSentry supports continuous monitoring of authentication logs. Follow mode watches the selected log file for newly appended entries and analyses them in real time.

Existing log entries are not reprocessed when monitoring starts.

**Monitor custom authentication logs:**

```bash
python logsentry.py --follow
```

**Monitor Linux SSH/syslog authentication logs:**

```bash
python logsentry.py --format syslog --follow
```

**How Follow Mode Works:**

- Monitors the selected authentication log file for new entries.
- Parses incoming entries using the selected log format.
- Skips malformed entries without interrupting monitoring.
- Applies the existing brute-force and password-spraying detection rules.
- Generates security alerts when suspicious activity is detected.
- Avoids repeatedly displaying the same alert during a monitoring session.
- Uses a one-second polling interval when waiting for new entries.

Press `Ctrl+C` to stop continuous monitoring safely.

Follow mode currently monitors newly appended entries and does not automatically handle log rotation or file replacement.

### Parse custom authentication logs

```bash
python logsentry.py --format custom
```

### Parse Linux SSH/syslog authentication logs

```bash
python logsentry.py --format syslog
```

The custom format is selected by default, so this also works:

```bash
python logsentry.py
```

### Generated Reports

After analysing the logs, LogSentry generates:

- `alerts.csv` — security alerts in CSV format.
- `alerts.json` — security alerts in JSON format.

Each alert contains:

- Time
- IP address
- Username
- Count
- Rule name

The terminal also displays a formatted security alert summary.

These report files are generated when alerts are detected and are not tracked in Git.

## Running Automated Tests

LogSentry uses pytest to verify its detection logic.

Install pytest if it is not already installed:

```bash
python -m pip install pytest
```

Run the tests:

```bash
python -m pytest -v
```

The test suite currently contains seven tests covering brute-force detection, username-based detection, password-spraying detection, and multiple detection scenarios.

**Latest automated test result:** 7 passed.

**Manual testing:** Follow mode successfully detected simulated brute-force activity in both custom and Linux SSH/syslog formats.

## Sample Results

### Custom Authentication Logs

The custom test dataset contains 73 log lines:

- 70 valid authentication records.
- 30 successful login attempts.
- 40 failed login attempts.
- 3 malformed entries.

### Linux SSH/Syslog Logs

The synthetic syslog dataset contains 8 log lines:

- 7 valid authentication records.
- 1 successful login attempt.
- 6 failed login attempts.
- 1 malformed entry.

### Streamlit Dashboard

When analysing the custom authentication dataset, the dashboard displays:

- Total logins: 70.
- Successful logins: 30.
- Failed logins: 40.
- Security alerts: 4.
- Failed login activity visualised over time.
- Flagged IP addresses with their associated detection rules.
- Colour-coded IP classifications: Private, Public, and Special-use.

Both log formats were successfully processed, and malformed entries were skipped without crashing.

The detection system identified simulated brute-force and password-spraying patterns and generated the corresponding security reports.

These results demonstrate detection of suspicious activity in synthetic logs; they do not establish that any account was compromised.

## Dashboard Screenshots

### Dashboard Overview
![LogSentry Dashboard Overview](screenshots/dashboard-overview.png)

### Failed Login Activity
![Failed Logins Over Time](screenshots/failed-logins-chart.png)

### Flagged IP Addresses
![Flagged IP Addresses and IP Classifications](screenshots/flagged-ip-table.png)

## Ethics and Legal Notice

LogSentry is a defensive cybersecurity tool designed for analysing authentication logs and identifying suspicious login activity.

This project uses generated sample logs containing fictional usernames and synthetic IP addresses.

Users should only analyse log files they own or are explicitly authorised to access. Testing and analysis must only be conducted on systems owned by the user or with proper permission.

Unauthorised access, scanning, or attacks against computer systems are illegal and unethical.

This project is intended strictly for educational and defensive security purposes.

## Learning Objectives

Through this project, I practised:

- Python file handling and regular expressions.
- Dictionaries, lists, sets, and loops.
- Working with dates and timestamps.
- Counting and analysing authentication events.
- Implementing time-window-based detection logic.
- Parsing different authentication log formats.
- Handling malformed, missing, and empty log files.
- Exporting security alerts to CSV and JSON.
- Understanding brute-force and password-spraying patterns.
- Writing automated tests using pytest.
- Applying basic defensive security concepts.
- Implementing continuous log monitoring and real-time alert generation.
- Working with file positions and polling intervals.

## Author

**Hanifah Owolabi Yusuf**
