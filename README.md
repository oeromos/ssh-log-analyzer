# SSH Log Analyzer

A Python script that analyzes Linux SSH authentication logs to detect brute-force login attempts.

## What it does
- Counts failed SSH logins per IP address and flags IPs over a threshold
- Shows which usernames attackers are targeting
- Warns when an IP that failed repeatedly later logs in successfully
- Saves a summary to `report.txt`
- Splunk searches reproducing the same detections (see splunk_searches.md).

## How to run
1. Install Python 3
2. Put your log file in the same folder, named `auth.log`
3. Run: `python analyzer.py`

## Sample output
```
Failed logins by IP:
  ALERT: 203.0.113.45 failed 5 times (possible brute force)
  198.51.100.7 failed 1 times
  192.0.2.88 failed 2 times

Usernames targeted:
  root: 4
  admin: 2
  ubuntu: 1
  ose: 1

Suspicious successful logins:
  WARNING: ubuntu logged in from 203.0.113.45 after 5 failed attempts
```

## Skills practiced
Python, regular expressions, dictionaries, file input/output, log analysis

## Note
`auth.log` contains made-up sample data. The IP addresses are from ranges reserved for documentation.
