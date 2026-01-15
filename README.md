# 🛡️ Python HIDS (Host-based Intrusion Detection System)

A lightweight security tool written in **Python** that monitors file integrity. It calculates SHA-256 hashes of critical files and detects unauthorized modifications, deletions, or new file creations in real-time.

**Primary Function:** Defensive Security / Blue Team Tooling  
**Key Tech:** Python 3, SHA-256 Hashing, SMTP (Email Automation), JSON

## 🚀 Features
* **Baseline Creation:** Scans a target directory and creates a "digital fingerprint" (SHA-256 hash) of every file.
* **Real-time Monitoring:** Compares current file states against the baseline to detect tampering.
* **Incident Response:**
    * 📝 **Logging:** Automatically logs security events to `security_log.txt` with timestamps.
    * 📧 **Alerting:** Sends immediate email notifications to the admin via SMTP when a breach is detected.
* **Smart Detection:** Distinguishes between Modified, Deleted, and Newly Created files.

## 🛠️ Installation & Setup

### 1. Clone the Repository
```bash
git clone [https://github.com/I-amAnonymous/python-hids-integrity.git](https://github.com/I-amAnonymous/python-hids-integrity.git)
cd python-hids-integrity