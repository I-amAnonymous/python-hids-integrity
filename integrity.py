import os
import hashlib
import json
import sys
import time
import smtplib
from email.message import EmailMessage
from datetime import datetime
import credentials  # <--- CHANGED: Now imports from credentials.py

# Configuration
MONITORED_DIR = './test_folder'
DB_FILE = 'file_db.json'
LOG_FILE = 'security_log.txt'

def log_event(message):
    """Writes an alert to the log file with a timestamp."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    formatted_message = f"[{timestamp}] {message}"
    
    print(formatted_message) # Print to console
    
    with open(LOG_FILE, "a") as f:
        f.write(formatted_message + "\n")

def send_email_alert(subject, body):
    """Sends an email alert using the credentials in credentials.py."""
    msg = EmailMessage()
    msg.set_content(body)
    msg['Subject'] = f"🚨 HIDS ALERT: {subject}"
    
    # UPDATED: accessing variables from the renamed module
    msg['From'] = credentials.SENDER_EMAIL
    msg['To'] = credentials.RECEIVER_EMAIL

    try:
        # Connect to Gmail's SMTP server
        server = smtplib.SMTP_SSL('smtp.gmail.com', 465)
        # UPDATED: accessing variables from the renamed module
        server.login(credentials.SENDER_EMAIL, credentials.SENDER_PASSWORD)
        server.send_message(msg)
        server.quit()
        log_event("SUCCESS: Email alert sent to admin.")
    except Exception as e:
        log_event(f"ERROR: Failed to send email. Reason: {e}")

def calculate_hash(filepath):
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        return None

def scan_directory(directory):
    files_hash_map = {}
    for root, dirs, files in os.walk(directory):
        for file in files:
            filepath = os.path.join(root, file)
            file_hash = calculate_hash(filepath)
            if file_hash:
                relative_path = os.path.relpath(filepath, directory)
                files_hash_map[relative_path] = file_hash
    return files_hash_map

def update_baseline():
    current_hashes = scan_directory(MONITORED_DIR)
    with open(DB_FILE, 'w') as f:
        json.dump(current_hashes, f, indent=4)
    log_event(f"Baseline updated. Tracking {len(current_hashes)} files.")

def monitor_integrity():
    if not os.path.exists(DB_FILE):
        log_event("No baseline found. Please run 'update' first.")
        return

    with open(DB_FILE, 'r') as f:
        baseline_hashes = json.load(f)

    current_hashes = scan_directory(MONITORED_DIR)
    issues_found = False
    
    # 1. Check for deletions or modifications
    for filepath, stored_hash in baseline_hashes.items():
        if filepath not in current_hashes:
            msg = f"File DELETED: {filepath}"
            log_event(msg)
            send_email_alert("File Deleted", msg)
            issues_found = True
        elif current_hashes[filepath] != stored_hash:
            msg = f"File MODIFIED: {filepath}"
            log_event(msg)
            send_email_alert("File Modified", msg)
            issues_found = True

    # 2. Check for new files
    for filepath in current_hashes:
        if filepath not in baseline_hashes:
            msg = f"New File CREATED: {filepath}"
            log_event(msg)
            send_email_alert("New File Detected", msg)
            issues_found = True
            
    if not issues_found:
        print("[+] System Clean.")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python integrity.py [update|monitor]")
    elif sys.argv[1] == "update":
        update_baseline()
    elif sys.argv[1] == "monitor":
        monitor_integrity()
    else:
        print("Unknown command.")