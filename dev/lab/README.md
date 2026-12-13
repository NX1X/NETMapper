# Dev lab - containerlab topologies for scanner testing

Two [containerlab](https://containerlab.dev) topology files for
exercising the multi-vendor SSH scanners against containerised network
OS images instead of physical hardware. These are dev/test scaffolding;
they are not pulled by the application or by CI.

## Files

- `netmapper-lab.yml` - the full multi-vendor topology used to verify
  the scanner plugins end-to-end:
    - **nokia-switch** (Nokia SR Linux, `ghcr.io/nokia/srlinux:26.7.2`,
      pinned by digest), published on host port `50022` -> scanned by
      the `nokia_srl` driver.
    - **sonic-switch** (SONiC VS, `docker-sonic-vs:latest`, loaded
      locally), published on host port `50024` -> scanned by the `sonic`
      driver.
    - **frr-switch** (FRR, `frrouting/frr:v8.4.1`, pinned by digest):
      an LLDP peer that also accepts SSH, so NETMapper can scan it
      directly. The Alpine base image ships without `sshd`; the
      topology's `exec` block installs `openssh-server`, creates the
      `admin` user, sets the password, and starts sshd.
  The three nodes are wired in a triangle so each scannable switch
  sees two LLDP peers.
- `netmapper-lab-simple.yml` - minimal: a single Nokia SR Linux node.
  Enough to smoke-test the `ScannerFactory` + the SR Linux driver in
  isolation.

## Prerequisites

- Linux host (or WSL2 on Windows) - containerlab needs Linux network
  namespaces and veth pairs.
- Docker.
- `containerlab` (install via `bash -c "$(curl -sL https://get.containerlab.dev)"`).
- The container images (see "Pulling images" below).

## Pulling images

```bash
docker pull ghcr.io/nokia/srlinux:26.7.2@sha256:0096fe3ebcafabb7253492e2060425fe027a168e0e066766d1e85efbb0b48be8
docker pull frrouting/frr:v8.4.1@sha256:0f8c174d95add7916101077d4716822552c758b8ff3d2dcb55104f6534202e3e
```

SONiC VS is not on a public registry. Pull the Microsoft Azure
pipeline artifact and `docker load` it locally:

```bash
wget -O docker-sonic-vs.gz \
  "https://sonic-build.azurewebsites.net/api/sonic/artifacts?branchName=master&platform=vs&target=target%2Fdocker-sonic-vs.gz"
docker load -i docker-sonic-vs.gz
docker images | grep -i sonic   # confirms docker-sonic-vs:latest
```

The URL resolves to the latest successful build on the `master` branch
of `Azure.sonic-buildimage.official.vs`. The download is the official
SONiC VS image - same one used in upstream SONiC CI.

## Bring up

The repo ships a helper that wraps `containerlab destroy + deploy` plus a
post-deploy TCP/22 readiness probe on all three nodes:

```bash
sudo bash dev/lab/lab-setup.sh
```

The script also accepts `--verify-only` to skip the deploy and just probe
the existing lab. Either way it exits non-zero with a per-node diagnosis
if any switch fails to come up on SSH within 60 seconds.

If you prefer to drive containerlab directly:

```bash
sudo containerlab deploy -t dev/lab/netmapper-lab.yml
```

After deploy:

| Node           | Vendor / NOS    | Host port | Username | Password       |
|----------------|-----------------|-----------|----------|----------------|
| `nokia-switch` | Nokia SR Linux  | `50022`   | `admin`  | `NokiaSrl1!`   |
| `frr-switch`   | FRR (Alpine)    | `50023`   | `admin`  | `admin`        |
| `sonic-switch` | SONiC VS        | `50024`   | `admin`  | `admin`        |

Nokia keeps the container's baked-in vendor default; SONiC and FRR are
normalised to `admin/admin` by the topology's `exec` block (FRR also
installs `openssh-server` at the same time). Lab-only credentials, not
production secrets.

In NETMapper, add three switches. containerlab creates the
`netmapper-mgmt` docker network. When the backend container can reach that
network, the management IPs (`172.20.20.x`) work directly on port 22. The
Compose files do not attach the backend to it; if needed, run
`docker network connect netmapper-mgmt <backend-container>`.

| Field         | nokia              | frr                | sonic              |
|---------------|--------------------|--------------------|--------------------|
| name          | `lab-nokia`        | `lab-frr`          | `lab-sonic`        |
| ip_address    | `172.20.20.2`      | `172.20.20.3`      | `172.20.20.4`      |
| port          | `22`               | `22`               | `22`               |
| device_type   | `nokia_srl`        | `cisco_ios`        | `sonic`            |
| username      | `admin`            | `admin`            | `admin`            |
| password      | `NokiaSrl1!`       | `admin`            | `admin`            |

(`device_type` for FRR is set to `cisco_ios` because FRR exposes a
Cisco-IOS-style CLI via `vtysh`; there is no FRR-native scanner driver
and pretending to be IOS gets you reasonable `show mac-address-table` /
`show arp` output.)

The host-published ports (`50022`/`50023`/`50024`) are there for ad-hoc
SSH from your laptop, e.g. `ssh -p 50022 admin@localhost`. NETMapper
itself does not need them - inside the backend container the management
IPs route directly.

Then trigger a scan from the UI (or `POST /scan`) and check the
**Neighbours** page - each switch should report the other two over
LLDP.

## Tear down

```bash
sudo containerlab destroy -t dev/lab/netmapper-lab.yml
```

## Notes

- The Nokia and FRR images are pinned by tag and digest in the YAML.
  SONiC VS is loaded locally with `docker load`, so it has no registry
  digest and runs as `docker-sonic-vs:latest`.
- The SONiC default password `YourPaSsWoRd` is the vendor-defined image
  default, NOT a NETMapper secret. It lives in the container, not in
  this repo.
- The pinned `frrouting/frr:v8.4.1` image is Alpine based, so the
  `exec` block uses `apk` to install `lldpd` and `openssh-server`. A
  Debian-based FRR tag needs `apt-get` instead.
- The topologies do not depend on the PostgreSQL or Compose setup. Bring
  them up on the containerlab-managed `netmapper-mgmt` docker network
  alongside the main app stack.
