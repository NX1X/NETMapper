"""Diagnose paramiko + netmiko KEX negotiation against the lab Nokia.

Run inside the backend container:

    docker cp scripts/diagnose_paramiko_kex.py netmapper-backend:/tmp/
    docker exec netmapper-backend python /tmp/diagnose_paramiko_kex.py

Prints:
* paramiko version + its default preferred_kex list
* netmiko version
* result of a raw paramiko SSHClient.connect to Nokia
* result of a netmiko ConnectHandler to Nokia

If raw paramiko succeeds and netmiko fails, the gate is netmiko's wrapping
(e.g. it's passing disabled_algorithms that filters out everything Nokia
offers, or it's applying strict-kex incorrectly). If both fail, the gate
is paramiko itself - either a missing KEX algorithm or the cryptography
backend is degraded.

Connection target is hardcoded to the lab; password is the Nokia VS
default. This script is dev-only and never imported by the app.
"""

from __future__ import annotations

import paramiko

print(f"paramiko version: {paramiko.__version__}")
# paramiko.Transport(<tuple>) immediately opens a TCP connection in the
# constructor (the tuple form is shorthand for socket.create_connection),
# so we read the class attribute directly instead - it lists the same
# default KEX algorithms without any network I/O.
print(f"preferred_kex   : {paramiko.Transport._preferred_kex}")
print()

try:
    import netmiko

    print(f"netmiko version : {netmiko.__version__}")
except Exception as e:
    print(f"netmiko import failed: {e}")

print()
print("=== Test 1: raw paramiko SSHClient.connect to 172.20.20.3 ===")
client = paramiko.SSHClient()
client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
try:
    client.connect(
        "172.20.20.3",
        port=22,
        username="admin",
        password="NokiaSrl1!",
        timeout=10,
        look_for_keys=False,
        allow_agent=False,
    )
    print("RESULT: connected")
    stdin, stdout, stderr = client.exec_command("uname -a")
    print("uname  :", stdout.read().decode().strip())
except Exception as e:
    print(f"RESULT: FAILED -> {type(e).__name__}: {e}")
finally:
    try:
        client.close()
    except Exception:
        pass

print()
print("=== Test 2: netmiko ConnectHandler (device_type=linux) ===")
try:
    from netmiko import ConnectHandler

    with ConnectHandler(
        device_type="linux",
        host="172.20.20.3",
        port=22,
        username="admin",
        password="NokiaSrl1!",
        timeout=10,
        session_timeout=15,
    ) as nm:
        out = nm.send_command("uname -a")
        print("RESULT: connected")
        print("uname  :", out.strip())
except Exception as e:
    print(f"RESULT: FAILED -> {type(e).__name__}: {e}")
