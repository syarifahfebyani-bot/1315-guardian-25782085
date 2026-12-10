import time

import csv

import yaml

import re

from datetime import datetime

from concurrent.futures import ThreadPoolExecutor

from netmiko import ConnectHandler


# Baca file konfigurasi

with open("desired_state.yaml") as f:

    policy = yaml.safe_load(f)


with open("inventory.yaml") as f:

    inventory = yaml.safe_load(f)


# Ambil nilai kebijakan

XYZ = policy["npm_xyz"]

SYSLOG = policy["syslog_server"]

POLL_INTERVAL = policy["guardian"]["poll_interval"]


LOOPBACK = policy["router_policy"]["loopback"]

LOOPBACK_NAME = LOOPBACK["name"]

LOOPBACK_IP = LOOPBACK["ip"]

LOOPBACK_MASK = LOOPBACK["mask"]

LOOPBACK_DESC = LOOPBACK["description"]


VLAN_ID = policy["switch_policy"]["critical_vlan"]["id"]

VLAN_NAME = policy["switch_policy"]["critical_vlan"]["name"]


CSV_FILE = f"monitoring_log_{XYZ}.csv"


# Siapkan daftar perangkat dari inventory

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

            "secret": all_vars.get("ansible_become_password",

                                   all_vars["ansible_password"]),


            "timeout": 15

        })



def make_result(code, item, expected, actual, status):

    return {

        "code": code,

        "item": item,

        "expected": expected,

        "actual": actual,

        "status": status

    }



# GS-01: Periksa hostname

def check_hostname(conn, device):

    expected = device["name"]


    output = conn.send_command(

        "show running-config | include hostname"

    )


    match = re.search(r"hostname\s+(\S+)", output)

    actual = match.group(1) if match else "hostname missing"


    status = "COMPLIANT" if actual == expected else "DRIFT"


    return make_result(

        "GS-01", "hostname", expected, actual, status

    )



# GS-02: Periksa konfigurasi syslog

def check_syslog(conn, device):

    expected = f"logging host {SYSLOG}"


    output = conn.send_command(

        "show running-config | include logging host"

    )


    actual = output.strip() if output.strip() else "syslog missing"


    status = "COMPLIANT" if expected in output.splitlines() else "DRIFT"


    return make_result(

        "GS-02", "syslog", expected, actual, status

    )



# GS-03: Periksa Loopback pada router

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

        if f"ip address {LOOPBACK_IP} {LOOPBACK_MASK}" not in config:

            problems.append("IP address incorrect or missing")


        if f"description {LOOPBACK_DESC}" not in config:

            problems.append("description incorrect or missing")


        if re.search(r"^\s*shutdown\s*$", config, re.M):

            problems.append("shutdown")


    if not brief.strip():

        problems.append("interface not found in interface brief")

    elif "up" not in brief.split()[-2:]:

        problems.append("interface is not up")


    actual = "; ".join(problems) if problems else "Loopback configured and up"

    status = "DRIFT" if problems else "COMPLIANT"


    return make_result(

        "GS-03", "loopback", expected, actual, status

    )



# GS-04: Periksa VLAN pada switch

def check_vlan(conn, device):

    expected = f"VLAN {VLAN_ID} name {VLAN_NAME}"


    output = conn.send_command(

        f"show vlan id {VLAN_ID}"

    )


    lines = output.splitlines()

    vlan_line = next(

        (line.strip() for line in lines

         if re.match(rf"^\s*{VLAN_ID}\s+", line)),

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

            else "DRIFT"

        )


    return make_result(

        "GS-04", "vlan", expected, actual, status

    )



# Polling satu perangkat menggunakan satu sesi SSH

def poll_device(device, cycle):

    results = []

    conn = None


    try:

        conn = ConnectHandler(**{

            k: v for k, v in device.items()

            if k not in ["name", "role"]

        })


        conn.enable()


        # Pemeriksaan hostname dan syslog untuk semua perangkat

        results.append(check_hostname(conn, device))

        results.append(check_syslog(conn, device))


        # Pemeriksaan khusus berdasarkan peran perangkat

        if device["role"] == "router":

            results.append(check_loopback(conn, device))

        else:

            results.append(check_vlan(conn, device))


    except Exception as e:

        checks = ["GS-01", "GS-02"]

        checks.append(

            "GS-03" if device["role"] == "router" else "GS-04"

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


    # Tampilkan hasil dan simpan satu baris CSV per pemeriksaan

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")


    for result in results:

        status = result["status"]


        if status == "COMPLIANT":

            print(f"[OK] {device['name']} {result['code']} "

                  f"{result['item']}")

        elif status == "DRIFT":

            print(f"[DRIFT] {device['name']} {result['code']} "

                  f"{result['item']}: {result['actual']}")

        else:

            print(f"[UNREACHABLE] {device['name']}: "

                  f"{result['actual']}")


        write_csv([

            timestamp,

            cycle,

            device["name"],

            result["code"],

            result["item"],

            result["expected"],

            result["actual"],

            status,

            "NONE"

        ])



# Simpan hasil monitoring ke CSV

def write_csv(row):

    header = [

        "timestamp", "cycle", "device", "code", "item",

        "expected", "actual", "status", "action"

    ]


    with open(CSV_FILE, "a", newline="") as f:

        writer = csv.writer(f)


        if f.tell() == 0:

            writer.writerow(header)


        writer.writerow(row)



# Polling semua perangkat secara paralel

def poll_all(cycle):

    print(f"\n========== CYCLE {cycle} ==========")


    with ThreadPoolExecutor(max_workers=len(devices)) as executor:

        futures = [

            executor.submit(poll_device, device, cycle)

            for device in devices

        ]


        for future in futures:

            future.result()


    print(f"========== END CYCLE {cycle} ==========\n")



def main():

    cycle = 0


    print("AUTONOMOUS NETWORK GUARDIAN - WATCH MODE")

    print(f"Monitoring {len(devices)} devices")

    print(f"Polling interval: {POLL_INTERVAL} seconds")

    print(f"CSV log: {CSV_FILE}")


    try:

        while True:

            cycle += 1

            poll_all(cycle)

            time.sleep(POLL_INTERVAL)


    except KeyboardInterrupt:

        print("\nGuardian monitoring stopped.")



if __name__ == "__main__":

    main()
