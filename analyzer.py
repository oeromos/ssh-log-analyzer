import re

THRESHOLD = 3

with open("auth.log") as f:
    lines = f.readlines()

ip_counts = {}
user_counts = {}
suspicious = []

for line in lines:
    if "Failed password" in line:
        match = re.search(r"for (\w+) from (\d+\.\d+\.\d+\.\d+)", line)
        if match:
            user = match.group(1)
            ip = match.group(2)
            ip_counts[ip] = ip_counts.get(ip, 0) + 1
            user_counts[user] = user_counts.get(user, 0) + 1
    elif "Accepted password" in line:
        match = re.search(r"for (\w+) from (\d+\.\d+\.\d+\.\d+)", line)
        if match:
            user = match.group(1)
            ip = match.group(2)
            if ip_counts.get(ip, 0) >= THRESHOLD:
                suspicious.append(f"  WARNING: {user} logged in from {ip} after {ip_counts[ip]} failed attempts")

report = []
report.append("Failed logins by IP:")
for ip, count in ip_counts.items():
    if count >= THRESHOLD:
        report.append(f"  ALERT: {ip} failed {count} times (possible brute force)")
    else:
        report.append(f"  {ip} failed {count} times")
report.append("")
report.append("Usernames targeted:")
for user, count in user_counts.items():
    report.append(f"  {user}: {count}")
report.append("")
report.append("Suspicious successful logins:")
if suspicious:
    report.extend(suspicious)
else:
    report.append("  None")

text = "\n".join(report)
print(text)
with open("report.txt", "w") as out:
    out.write(text)