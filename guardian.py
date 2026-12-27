import time
import csv
import yaml
import re
import subprocess
import threading

from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from netmiko import ConnectHandler


with open("desired_state.yaml") as f:
    policy = yaml.safe_load(f)

with open("inventory.yaml") as f:
    inventory = yaml.safe_load(f)

XYZ = policy["npm_xyz"]
SYSLOG = policy["syslog_server"]

POLL_INTERVAL = policy["guardian"]["poll_interval"]
MAX_HEAL_ATTEMPTS = policy["guardian"]["max_heal_attempts"]

PLAYBOOK = "deploy_golden.yaml"
ANSIBLE_TIMEOUT = 85

LOOPBACK = policy["router_policy"]["loopback"]

LOOPBACK_NAME = LOOPBACK["name"]
LOOPBACK_IP = LOOPBACK["ip"]
LOOPBACK_MASK = LOOPBACK["mask"]
LOOPBACK_DESC = LOOPBACK["description"]

VLAN_ID = policy["switch_policy"]["critical_vlan"]["id"]
VLAN_NAME = policy["switch_policy"]["critical_vlan"]["name"]

CSV_FILE = f"monitoring_log_{XYZ}.csv"
REPORT_FILE = f"incident_report_{XYZ}.md"

CSV_LOCK = threading.Lock()


devices = []
all_vars = inventory["all"]["vars"]

for group in ["routers", "switches"]:

    hosts = inventory["all"]["children"][group]["hosts"]

    for name, data in hosts.items():

        devices.append({
            "name": name,
            "role": "router" if group == "routers" else "switch",
            "host": data["ansible_host"],
            "device_type": "cisco_ios",
            "username": all_vars["ansible_user"],
            "password": all_vars["ansible_password"],
            "secret": all_vars.get(
                "ansible_become_password",
                all_vars["ansible_password"]
            ),
            "timeout": 15
        })


incident_open = False
incident_start = None
incident_attempts = 0
incident_number = 0

incident_devices = set()
recovered_devices = set()

escalated = False


def make_result(code, item, expected, actual, status):

    return {
        "code": code,
        "item": item,
        "expected": expected,
        "actual": actual,
        "status": status
    }


def write_csv(row):

    header = [
        "timestamp",
        "cycle",
        "device",
        "code",
        "item",
        "expected",
        "actual",
        "status",
        "action"
    ]

    with CSV_LOCK:

        with open(CSV_FILE, "a", newline="") as f:

            writer = csv.writer(f)

            if f.tell() == 0:
                writer.writerow(header)

            writer.writerow(row)


def write_report(content):

    with open(REPORT_FILE, "a") as f:
        f.write(content + "\n")


def check_hostname(conn, device):

    expected = device["name"]

    output = conn.send_command(
        "show running-config | include hostname"
    )

    match = re.search(r"hostname\s+(\S+)", output)

    actual = match.group(1) if match else "hostname missing"

    status = (
        "COMPLIANT"
        if actual == expected
        else "DRIFT"
    )

    return make_result(
        "GS-01", "hostname", expected, actual, status
    )


def check_syslog(conn, device):

    expected = f"logging host {SYSLOG}"

    output = conn.send_command(
        "show running-config | include logging host"
    )

    actual = (
        output.strip()
        if output.strip()
        else "syslog missing"
    )

    status = (
        "COMPLIANT"
        if expected in output.splitlines()
        else "DRIFT"
    )

    return make_result(
        "GS-02", "syslog", expected, actual, status
    )


def check_loopback(conn, device):

    expected = (
        f"interface {LOOPBACK_NAME}; "
        f"IP {LOOPBACK_IP} {LOOPBACK_MASK}; "
        f"description {LOOPBACK_DESC}; up"
    )

    config = conn.send_command(
        f"show running-config interface {LOOPBACK_NAME}"
    )

    brief = conn.send_command(
        f"show ip interface brief | include {LOOPBACK_NAME}"
    )

    problems = []

    if not config.strip():

        problems.append("interface missing")

    else:

        if (
            f"ip address {LOOPBACK_IP} {LOOPBACK_MASK}"
            not in config
        ):
            problems.append("IP address incorrect or missing")

        if f"description {LOOPBACK_DESC}" not in config:
            problems.append("description incorrect or missing")

        if re.search(r"^\s*shutdown\s*$", config, re.M):
            problems.append("shutdown")

    if not brief.strip():

        problems.append("interface not found")

    else:

        state = brief.split()[-2:]

        if state != ["up", "up"]:
            problems.append("interface is not up/up")

    actual = (
        "; ".join(problems)
        if problems
        else "Loopback configured and up"
    )

    status = "DRIFT" if problems else "COMPLIANT"

    return make_result(
        "GS-03", "loopback", expected, actual, status
    )


def check_vlan(conn, device):

    expected = f"VLAN {VLAN_ID} name {VLAN_NAME}"

    output = conn.send_command(
        f"show vlan id {VLAN_ID}"
    )

    lines = output.splitlines()

    vlan_line = next(
        (
            line.strip()
            for line in lines
            if re.match(rf"^\s*{VLAN_ID}\s+", line)
        ),
        ""
    )

    if not vlan_line:

        actual = "VLAN missing"
        status = "DRIFT"

    else:

        actual = vlan_line

        status = (
            "COMPLIANT"
            if VLAN_NAME in vlan_line
            and "active" in vlan_line.lower()
            else "DRIFT"
        )

    return make_result(
        "GS-04", "vlan", expected, actual, status
    )


def poll_device(device):

    results = []
    conn = None

    try:

        conn = ConnectHandler(**{
            key: value
            for key, value in device.items()
            if key not in ["name", "role"]
        })

        conn.enable()

        results.append(check_hostname(conn, device))
        results.append(check_syslog(conn, device))

        if device["role"] == "router":

            results.append(check_loopback(conn, device))

        else:

            results.append(check_vlan(conn, device))

    except Exception as e:

        checks = ["GS-01", "GS-02"]

        checks.append(
            "GS-03"
            if device["role"] == "router"
            else "GS-04"
        )

        for code in checks:

            results.append(make_result(
                code,
                "connection",
                "SSH reachable",
                f"UNREACHABLE: {str(e)}",
                "UNREACHABLE"
            ))

    finally:

        if conn:
            conn.disconnect()

    return device, results


def run_ansible(hosts):

    limit = ",".join(sorted(hosts))

    command = [
        "ansible-playbook",
        "-i",
        "inventory.yaml",
        PLAYBOOK,
        "--limit",
        limit
    ]

    print(
        f"[AUTO-HEAL] attempt: {PLAYBOOK} "
        f"--limit {limit}"
    )

    try:

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=ANSIBLE_TIMEOUT
        )

        output = result.stdout + "\n" + result.stderr

        print(output)

        recap_lines = [
            line
            for line in output.splitlines()
            if "ok=" in line and "changed=" in line
        ]

        recap = (
            "\n".join(recap_lines)
            if recap_lines
            else "PLAY RECAP not available"
        )

        return result.returncode, recap

    except subprocess.TimeoutExpired:

        print("[ERROR] Ansible execution timeout")

        return 124, "Ansible execution timeout"

    except Exception as e:

        print(f"[ERROR] {e}")

        return 1, str(e)


def open_incident(drifted):

    global incident_open
    global incident_start
    global incident_attempts
    global incident_number
    global incident_devices
    global recovered_devices
    global escalated

    incident_open = True
    incident_start = datetime.now()

    incident_attempts = 0
    incident_number += 1

    incident_devices = set(drifted)
    recovered_devices = set()

    escalated = False

    print(
        f"[INCIDENT] Opened incident #{incident_number}"
    )

    write_report(
        f"\n## Incident #{incident_number}\n"
        f"Start: {incident_start}\n"
        f"Detected devices: {', '.join(sorted(drifted))}\n"
    )


def close_incident():

    global incident_open
    global incident_start
    global incident_attempts
    global incident_devices
    global recovered_devices
    global escalated

    now = datetime.now()

    recovery_time = int(
        (now - incident_start).total_seconds()
    )

    print(
        f"[RECOVERED] incident #{incident_number} closed, "
        f"time to recover {recovery_time}s"
    )

    write_report(
        f"\n### Recovered\n"
        f"Recovery time: {recovery_time} seconds\n"
        f"Remediation attempts: {incident_attempts}\n"
        f"Recovered devices: "
        f"{', '.join(sorted(recovered_devices))}\n"
        f"Closed: {now}\n"
    )

    incident_open = False
    incident_start = None
    incident_attempts = 0


    recovered_devices = set()

    escalated = False

    return recovery_time


def process_cycle(cycle, collected):

    global incident_attempts
    global incident_devices
    global recovered_devices
    global escalated

    drifted = set()
    unreachable = set()

    device_status = {}

    for device, results in collected:

        name = device["name"]

        statuses = [
            result["status"]
            for result in results
        ]

        device_status[name] = statuses

        if "DRIFT" in statuses:
            drifted.add(name)

        if "UNREACHABLE" in statuses:
            unreachable.add(name)


    heal_targets = drifted - unreachable


    if drifted and not incident_open:

        open_incident(heal_targets)


    if incident_open:

        incident_devices.update(heal_targets)


        for name in incident_devices:

            statuses = device_status.get(name, [])

            if (
                statuses
                and all(s == "COMPLIANT" for s in statuses)
            ):

                if name not in recovered_devices:

                    recovered_devices.add(name)

                    print(
                        f"[VERIFIED] {name} recovered"
                    )


        pending = incident_devices - recovered_devices

        current_targets = pending & heal_targets

        if current_targets and not escalated:

            if incident_attempts < MAX_HEAL_ATTEMPTS:

                incident_attempts += 1

                print(
                    f"[AUTO-HEAL] attempt "
                    f"{incident_attempts}/{MAX_HEAL_ATTEMPTS}"
                )

                write_report(
                    f"\n### Attempt "
                    f"{incident_attempts}/{MAX_HEAL_ATTEMPTS}\n"
                    f"Targets: "
                    f"{', '.join(sorted(current_targets))}\n"
                )

                exit_code, recap = run_ansible(current_targets)

                write_report(
                    f"Exit code: {exit_code}\n"
                    f"PLAY RECAP:\n"
                    f"```text\n{recap}\n```\n"
                )

                if exit_code == 0:
                    print("[AUTO-HEAL] Ansible completed")
                else:
                    print(
                        f"[AUTO-HEAL] Ansible failed "
                        f"with exit code {exit_code}"
                    )


            if (
                incident_attempts >= MAX_HEAL_ATTEMPTS
                and not escalated
                and pending
            ):

                escalated = True

                print(
                    "[ESCALATE] auto-heal limit reached, "
                    "waiting for a human"
                )

                write_report(
                    f"\n### Escalation ({datetime.now()})\n"
                    f"Still drifting after "
                    f"{incident_attempts} remediation attempts.\n"
                )

        elif escalated and pending:

            print(
                "[ESCALATE] waiting for human intervention"
            )


        if (
            incident_devices
            and incident_devices.issubset(recovered_devices)
        ):

            recovery_time = close_incident()

            return {
                "recovered": True,
                "recovered_devices": set(incident_devices),
                "recovery_time": recovery_time,
                "drifted": drifted,
                "unreachable": unreachable
            }

    return {
        "recovered": False,
        "recovered_devices": set(),
        "drifted": drifted,
        "unreachable": unreachable
    }


def poll_all(cycle):

    start = time.time()

    print(
        f"\n[{datetime.now()}] "
        f"========== CYCLE {cycle} =========="
    )

    with ThreadPoolExecutor(
        max_workers=len(devices)
    ) as executor:

        futures = [
            executor.submit(poll_device, device)
            for device in devices
        ]

        collected = [
            future.result()
            for future in futures
        ]

    state = process_cycle(cycle, collected)

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    for device, results in collected:

        name = device["name"]

        for result in results:

            status = result["status"]
            action = "NONE"

            if status == "DRIFT":

                if name not in state["unreachable"]:

                    action = (
                        "ESCALATE_HUMAN"
                        if escalated
                        else "TRIGGER_ANSIBLE"
                    )

            elif (
                state["recovered"]
                and name in state["recovered_devices"]
                and status == "COMPLIANT"
            ):

                action = "VERIFIED_RECOVERED"

            if status == "COMPLIANT":

                print(
                    f"[OK] {name} {result['code']} "
                    f"{result['item']}"
                )

            elif status == "DRIFT":

                print(
                    f"[DRIFT] {name} {result['code']} "
                    f"{result['item']}: "
                    f"expected {result['expected']}, "
                    f"actual {result['actual']}"
                )

            else:

                print(
                    f"[UNREACHABLE] {name}: "
                    f"{result['actual']}"
                )

            write_csv([
                timestamp,
                cycle,
                name,
                result["code"],
                result["item"],
                result["expected"],
                result["actual"],
                status,
                action
            ])

    elapsed = time.time() - start

    print(
        f"Polled {len(devices)} devices "
        f"in {elapsed:.2f}s"
    )

    print(
        f"========== END CYCLE {cycle} ==========\n"
    )


def main():

    cycle = 0

    print("AUTONOMOUS NETWORK GUARDIAN - HEAL MODE")
    print(f"Monitoring {len(devices)} devices")
    print(f"Polling interval: {POLL_INTERVAL} seconds")
    print(f"Maximum heal attempts: {MAX_HEAL_ATTEMPTS}")
    print(f"Playbook: {PLAYBOOK}")
    print(f"CSV log: {CSV_FILE}")
    print(f"Incident report: {REPORT_FILE}")

    try:

        while True:

            cycle += 1

            poll_all(cycle)

            time.sleep(POLL_INTERVAL)

    except KeyboardInterrupt:

        print("\nGuardian monitoring stopped.")


if __name__ == "__main__":
    main()
