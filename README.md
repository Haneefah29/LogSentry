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
- Generates a summary report of analysed logs.
- Exports security alerts to CSV and JSON files.
- Displays a formatted security alert summary in the terminal.
- Includes automated tests using pytest to verify detection behaviour.
- Continuously monitors authentication logs for newly appended entries.
- Parses and analyses incoming log entries in real time.
- Supports live monitoring in both custom and Linux SSH/syslog formats.
- Avoids repeatedly displaying the same alert during a monitoring session.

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

## Project Structure

```text
LogSentry/
├── README.md
├── .gitignore
├── sample_auth.log
├── sample_auth_syslog.log
├── logsentry.py
└── test_logsentry.py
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

1. Clone or download this repository.
2. Make sure Python is installed.
3. Open the project folder in your terminal.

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

Both formats were successfully processed, and the parser skipped malformed entries without crashing.

The detection system also identified simulated brute-force and password-spraying patterns and generated the corresponding security reports.

## Ethics and Legal Notice

This project uses generated sample logs containing fictional usernames and synthetic IP addresses.

Scanning or attacking systems without ownership or explicit permission is illegal and unethical. All testing and analysis for this project are conducted using generated data or systems that I own or have permission to test.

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
