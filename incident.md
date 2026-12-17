# LogSentry Incident Report

## 1. Incident Overview

LogSentry analysed the sample authentication log (`sample_auth.log`) to identify suspicious login activity.

The analysis processed 73 log lines, of which 70 were valid authentication records and 3 were malformed.

The valid records contained:
- 30 successful login attempts.
- 40 failed login attempts.

LogSentry generated 4 security alerts, identifying activity consistent with brute-force login attempts and password spraying.

The purpose of this investigation is to document the suspicious activity and recommend defensive measures to reduce the risk of unauthorised access.

## 2. Security Findings

LogSentry identified the following suspicious authentication patterns:

### 2.1 Brute Force by IP

Two IP addresses triggered brute-force detection:

| IP Address | Failed Attempts |
|---|---:|
| 192.168.1.99 | 5 |
| 192.168.1.80 | 5 |

Both addresses exceeded the configured failure threshold.

### 2.2 Brute Force by Username

The username `amina` triggered a brute-force alert after 8 failed login attempts.

### 2.3 Password Spraying

The IP address `192.168.1.80` triggered a password-spraying alert after attempting authentication against 5 distinct usernames.

This suggests that the same source may have been testing multiple accounts rather than repeatedly targeting only one account.

## 3. Incident Timeline

The following timestamps represent the latest matching failed login records associated with each generated alert.

| Timestamp | IP Address | Activity |
|---|---|---|
| 2026-11-21 08:52:00 | 192.168.1.99 | Brute Force by IP |
| 2026-11-21 09:00:00 | Not specified | Brute Force by Username (`amina`) |
| 2026-11-21 09:01:20 | 192.168.1.80 | Brute Force by IP |
| 2026-11-21 09:01:20 | 192.168.1.80 | Password Spraying |

The alerts show suspicious authentication activity across multiple accounts and source IP addresses.

The available log data establishes the alert timestamps but does not independently establish when each activity first began or whether any account was successfully compromised.

## 4. Defensive Recommendations

Based on the suspicious authentication patterns identified, the following defensive measures are recommended:

### 4.1 Account Lockout Policies

Implement temporary account lockouts after a defined number of consecutive failed login attempts. This can help reduce repeated password-guessing attempts against individual accounts.

### 4.2 Rate Limiting

Apply rate limiting to authentication endpoints to restrict excessive login requests from the same IP address within a specified period.

### 4.3 Multi-Factor Authentication (MFA)

Enable multi-factor authentication to provide an additional layer of protection, even if an attacker obtains a user's password.

### 4.4 Continuous Log Monitoring

Monitor authentication logs continuously and configure alerts for repeated login failures, suspicious IP addresses, and password-spraying patterns.

### 4.5 Strong Password Policies

Encourage strong, unique passwords and prevent the reuse of commonly compromised passwords.

## 5. Conclusion

The analysis of `sample_auth.log` revealed suspicious authentication activity, including repeated failed login attempts and password-spraying behaviour.

LogSentry successfully identified these patterns and generated four security alerts using its configured detection rules.

Although the findings indicate potentially malicious login activity, the available logs do not confirm whether unauthorised access occurred.

Further investigation should include reviewing successful login events associated with the flagged accounts and IP addresses, checking for unusual account activity, and examining additional authentication records.

The recommended defensive measures should be implemented to strengthen authentication security and reduce the risk of brute-force attacks and password spraying.

