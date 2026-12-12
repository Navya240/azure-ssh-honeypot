# Azure SSH Honeypot & Live Attack Map

I built this project to see how fast automated bots find an exposed Port 22 server on the internet and to get hands-on practice setting up a cloud SIEM pipeline in Microsoft Azure.

Instead of using a sample dataset, I deployed a low-interaction SSH honeypot on an Ubuntu VM, streamed the logs into Azure Log Analytics, and mapped the live brute-force traffic in an Azure Workbook.

## Dashboard

![SSH Honeypot Global Attack Map](Dashboard.png)

## How I Built It

The setup works like a small end-to-end log pipeline:

```text
Internet Bots (Port 22)
        │
        ▼
Ubuntu VM (Docker: tiny-ssh-honeypot) ──► /var/log/syslog (LOG_DAEMON)
        │
        ▼
Azure Monitor Agent (AMA) + Data Collection Rule (DCR)
        │
        ▼
Azure Log Analytics Workspace (KQL Parsing & Geo-Enrichment)
        │
        ▼
Azure Workbook (Global Attack Map + Top Credentials)
```

* **The Honeypot (`vm-ssh-honeypot`):** I spun up an Ubuntu VM in Azure, moved my real SSH port to `22222` so I wouldn't lock myself out, and ran `tiny-ssh-honeypot` inside a Docker container on Port `22`. It rejects every login attempt and writes the attacker's IP, username, and password to `/var/log/syslog`.
* **Log Pipeline (AMA + DCR):** I connected the VM to a Log Analytics Workspace (`law-ssh-honeypot`) using the Azure Monitor Agent. To avoid ingesting noisy OS logs and wasting credits, I configured the Data Collection Rule to only grab `LOG_DAEMON` events at the `LOG_INFO` level.
* **Analysis & Dashboard:** I wrote KQL queries to pull the IPs and credentials out of the raw syslog text using regex, mapped the IPs to coordinates with `geo_info_from_ip_address()`, and pinned both panels into an Azure Workbook with 5-minute auto-refresh.

## What I Caught

After leaving the VM running, it logged over **5,000 automated brute-force attempts** from around the world.

| Region | Attempts |
| :--- | :--- |
| China | 3.26K |
| France | 876 |
| Vietnam | 214 |
| United States | 149 |
| Romania | 139 |
| Bulgaria | 75 |
| Belgium | 44 |

Most bots didn't get creative—they just hammered the usual defaults:
* `root` / `root`
* `root` / `admin`
* `test` / `test`
* `admin` / `1234`
* `admin` / `admin`
* `root` / `123456`
* `user` / `user`
* `root` / `toor`
* `admin` / `admin123`

## KQL Queries

### Global Attack Map
```kql
Syslog
| where ProcessName contains "tiny-ssh-honeypot" or SyslogMessage contains "tiny-ssh-honeypot"
| extend AttackerIP = extract(@"\[([0-9\.]+):[0-9]+ =>", 1, SyslogMessage)
| where isnotempty(AttackerIP)
| extend Geo = geo_info_from_ip_address(AttackerIP)
| extend Latitude = toreal(Geo.latitude), Longitude = toreal(Geo.longitude), Country = tostring(Geo.country), City = tostring(Geo.city)
| where isnotempty(Latitude) and isnotempty(Longitude)
| summarize Attempts = count() by Latitude, Longitude, Country, City
```

### Top Attempted Usernames & Passwords
```kql
Syslog
| where ProcessName contains "tiny-ssh-honeypot" or SyslogMessage contains "tiny-ssh-honeypot"
| where SyslogMessage contains "login attempt for user:"
| extend Username = extract(@"login attempt for user: ([^ ]+)", 1, SyslogMessage)
| extend Password = extract(@"\(password: (.*)\)", 1, SyslogMessage)
| summarize Attempts = count() by Username, Password
| top 20 by Attempts desc
```

## Takeaways & Limitations

* **Why SSH hardening matters:** Bots found the public IP almost immediately. On any real server, password auth and root logins should be turned off (`PasswordAuthentication no`, `PermitRootLogin no`) in favor of SSH keys, and Port 22 shouldn't be left open to `0.0.0.0/0`.
* **Small hiccup I ran into:** After stopping and deallocating the VM to pause compute charges, my workbook came up completely blank the next day. The data wasn't gone—both panels were still filtered to `Last 24 hours`, so bumping the time range to `Last 7 days` brought everything back.
* **Limitations:** Because `tiny-ssh-honeypot` is a low-interaction honeypot, it rejects every login and doesn't show what commands an attacker would run if they actually got a shell. Also, the countries on the map are just where the traffic originated—many of those IPs are likely VPNs, proxies, or other compromised machines rather than the attacker's real location.
