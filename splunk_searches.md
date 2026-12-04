# Splunk Searches

Same detections as analyzer.py, rebuilt in Splunk. Data loaded into index `ssh_lab` using the `linux_secure` source type.

## Failed logins per IP
```
index=ssh_lab "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count by src_ip
```

## Brute-force threshold (3 or more failures)
```
index=ssh_lab "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count by src_ip
| where count >= 3
```

## Failures followed by a successful login
```
index=ssh_lab ("Failed password" OR "Accepted password")
| rex "(?<status>Failed|Accepted) password for (?<user>\w+) from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count(eval(status="Failed")) as failed, count(eval(status="Accepted")) as accepted, values(user) as users by src_ip
| where failed >= 3 AND accepted >= 1
```

Note: this search confirms both events happened for the same IP but does not check their order. The Python script does check order.