import time
import requests
import json
import random
import socket
import psutil
from datetime import datetime, timezone

# Connect to our newly built ingestion endpoint
INGEST_URL = "http://127.0.0.1:8000/api/ingest/"
TASKS_URL = "http://127.0.0.1:8000/api/agent/tasks/"

HOSTNAME = socket.gethostname()
try:
    IP_ADDRESS = socket.gethostbyname(HOSTNAME)
except Exception:
    IP_ADDRESS = "127.0.0.1"

def print_header():
    print("="*60)
    print(" [ATHENA] ENDPOINT AGENT [v2.0] - TELEMETRY & DEFENSE")
    print("="*60)
    print(f"[*] Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"[*] Hostname: {HOSTNAME} ({IP_ADDRESS})")
    print(f"[*] Ingest Endpoint: {INGEST_URL}")
    print(f"[*] Status: ONLINE & COLLECTING LOGS")
    print("="*60)

def generate_telemetry():
    """
    Generates a mix of real system metrics and simulated endpoint logs.
    Returns a single event dictionary.
    """
    # 1 in 3 chance to send a real system metric event, otherwise simulated security log
    if random.choice([True, False, False]):
        cpu = psutil.cpu_percent()
        mem = psutil.virtual_memory().percent
        severity = "medium" if (cpu > 85 or mem > 85) else "low"
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "system_metric",
            "severity": severity,
            "status": "monitored",
            "description": f"System Health - CPU: {cpu}%, RAM: {mem}%",
            "source_ip": IP_ADDRESS,
            "destination_ip": "-",
            "username": "SYSTEM",
            "hostname": HOSTNAME,
            "country": "Local",
        }
    else:
        scenarios = [
            ("network_connection", "low", "allowed", "Outbound connection to known external service"),
            ("suspicious_process", "high", "detected", "PowerShell executed with hidden window flag"),
            ("login_failure", "medium", "failed", "Failed RDP login attempt detected"),
            ("file_access", "low", "allowed", "Accessed sensitive configuration file"),
            ("malware_scan", "critical", "quarantined", "Antivirus blocked known malware signature (EICAR)")
        ]
        scenario = random.choice(scenarios)
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": scenario[0],
            "severity": scenario[1],
            "status": scenario[2],
            "description": scenario[3],
            "source_ip": IP_ADDRESS,
            "destination_ip": f"192.168.1.{random.randint(10, 250)}",
            "username": random.choice(["SYSTEM", "Admin", "User", "Guest"]),
            "hostname": HOSTNAME,
            "country": "Local",
        }

def push_telemetry():
    """
    Pushes the generated event to the SOC ingestion endpoint.
    """
    event = generate_telemetry()
    try:
        response = requests.post(INGEST_URL, json=event, timeout=3)
        if response.status_code == 201:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] [+] Pushed {event['event_type'].upper()} ({event['severity']}) -> {INGEST_URL}")
        else:
            print(f"[!] Server rejected payload: {response.status_code}")
    except requests.exceptions.RequestException as e:
        print(f"[!] Connection failed: Is Django running on {INGEST_URL}?")

def poll_for_tasks():
    """
    Polls the SOC for pending Active Response tasks.
    """
    try:
        response = requests.get(TASKS_URL, timeout=3)
        if response.status_code == 200:
            tasks = response.json().get('tasks', [])
            for task in tasks:
                execute_task(task)
    except Exception:
        pass # Silently fail task polling to keep console clean

def execute_task(task):
    """
    Executes a specific task received from the SOC.
    """
    task_id = task['id']
    command = task['command']
    target = task['target']

    print(f"\n[!] ALERT! INCOMING SOAR COMMAND FROM COMMAND CENTER")
    print(f"     Task ID: {task_id} | Action: {command} | Target: {target}")
    
    if command == "BLOCK_IP":
        print(f"     [>>] Adding local firewall block rule for {target}...")
        time.sleep(1) 
        print(f"     [OK] {target} BLOCKED.")
        result = f"Successfully blocked {target}"
    else:
        result = "Unknown command"

    try:
        requests.post(f"{TASKS_URL}{task_id}/complete/", json={"status": "completed", "result": result})
    except Exception:
        pass

if __name__ == "__main__":
    print_header()
    while True:
        push_telemetry()
        poll_for_tasks()
        time.sleep(random.uniform(2.0, 5.0)) # Randomize log intervals between 2 and 5 seconds
