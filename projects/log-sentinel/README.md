# log-sentinel

> **Parse Linux auth.log and flag brute-force IPs; export a SOC-ready report.**

[![Python](https://img.shields.io/badge/Python-3.8+-3776AB?logo=python&logoColor=white)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-passing-brightgreen)](test_log_sentinel.py)

## ⚠️ Ethical Use Notice

**This tool is for authorized log analysis only.** Only analyze logs from systems you own or have explicit written permission to monitor. Unauthorized access to authentication logs may violate privacy laws and organizational policies.

---

## Features

- 🔍 **Parse auth.log** — Extract SSH, su, sudo authentication events
- 🚨 **Detect brute-force** — Sliding-window detection with configurable thresholds
- 📊 **Multi-format reports** — JSON, CSV, and HTML output
- 🛡️ **Allowlist support** — Ignore known/trusted IPs
- 📈 **Statistics** — Top targeted users, top attacking IPs, event summaries
- ⚡ **Fast & lightweight** — Pure Python, no external dependencies

---

## Installation

```bash
git clone https://github.com/adhilqather/log-sentinel
cd log-sentinel
pip install -r requirements.txt
```

---

## Usage

```bash
# Basic usage
python log_sentinel.py /var/log/auth.log

# Custom threshold and window
python log_sentinel.py auth.log --threshold 10 --window 5

# Whitelist trusted IPs
python log_sentinel.py auth.log --whitelist 192.168.1.1,10.0.0.1

# Output formats
python log_sentinel.py auth.log --format json
python log_sentinel.py auth.log --format csv
python log_sentinel.py auth.log --format html
python log_sentinel.py auth.log --format all

# Specify output file
python log_sentinel.py auth.log -o report.html
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `-t, --threshold` | Minimum attempts to trigger alert | 5 |
| `-w, --window` | Time window in minutes | 10 |
| `--whitelist` | Comma-separated IPs to ignore | — |
| `-o, --output` | Output file path | auto-generated |
| `-f, --format` | Output format: json, csv, html, all | html |
| `--year` | Log year (for timestamp parsing) | current year |

---

## Example Output

### HTML Report
![HTML Report](docs/report-preview.png)

### JSON Summary
```json
{
  "summary": {
    "total_events_parsed": 142,
    "failed_ssh_attempts": 89,
    "invalid_user_attempts": 34,
    "accepted_ssh_logins": 12,
    "failed_su_attempts": 7,
    "brute_force_alerts": 3
  },
  "brute_force_alerts": [
    {
      "ip": "203.0.113.45",
      "attempt_count": 47,
      "unique_users_targeted": 12,
      "users": ["root", "admin", "ubuntu", "..."],
      "first_attempt": "2024-01-15T10:00:01",
      "last_attempt": "2024-01-15T10:09:55"
    }
  ]
}
```

---

## Supported Log Formats

- **OpenSSH** — Failed/accepted passwords, invalid users
- **su** — Failed privilege escalation
- **sudo** — Failed sudo attempts (basic parsing)

---

## Testing

```bash
pytest test_log_sentinel.py -v
```

---

## Project Structure

```
log-sentinel/
├── log_sentinel.py       # Main script
├── test_log_sentinel.py  # Unit tests
├── requirements.txt      # Dependencies (empty - stdlib only)
├── LICENSE              # MIT License
├── .gitignore
└── README.md
```

---

## Detection Logic

The brute-force detector uses a **sliding time window**:

1. Groups failed attempts by source IP
2. For each attempt, checks how many attempts from that IP fall within the window
3. Triggers alert if count ≥ threshold
4. Reports unique usernames targeted, time range, and sample events

This catches both:
- **Vertical attacks** — Many attempts on one user (credential stuffing)
- **Horizontal attacks** — Few attempts across many users (user enumeration)

---

## Use Cases

- 🏢 **SOC analysts** — Quick triage of authentication logs
- 🔒 **Blue teamers** — Detect credential attacks in lab environments
- 📚 **Students** — Learn log analysis and detection engineering
- 🏠 **Home labs** — Monitor SSH exposure on personal servers

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## Author

**Adhil Mohammed Shareef** — Cybersecurity learner, AI/ML & Robotics (BCA), Founder of ARM Inc.

- GitHub: [@adhilqather](https://github.com/adhilqather)
- LinkedIn: [adhil-qather](https://linkedin.com/in/adhil-qather-2760b5411)

---

⭐ **Star this repo if you find it useful!**