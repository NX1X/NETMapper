# Screenshots

Real screens from a running NETMapper, captured against the mock scanners
that ship with Core, so anyone can reproduce them without hardware:

1. Start the stack: `docker compose -f docker-compose.dev.yml up -d --build`.
2. Create an admin: `docker compose -f docker-compose.dev.yml exec backend python -m netmapper.create_admin`.
3. Add switches with the mock scanner types (`mock`, `cisco_mock`,
   `aruba_mock`, `juniper_mock`, `dell_mock`). Address them as a tree so the
   topology has edges: `10.20.0.1` is the core, `10.20.X.1` is a distribution
   switch, `10.20.X.n` is access. See `MockScanner.get_lldp_neighbors`.
4. Scan, then screenshot at 1600x1000 on a 2x display.

The light-mode captures live here: `dashboard.webp`, `devices.webp`,
`switches.webp`, `topology.webp` and `settings-advanced.webp`. The project
website carries both colour schemes and picks one with
`prefers-color-scheme`.

These are a mock lab, not anyone's network. Say so wherever they are used.
