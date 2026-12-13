# backend/scripts/ - operational CLI utilities for NETMapper.
#
# Each script is runnable as ``python -m scripts.<name>`` from the backend/
# directory (with the venv active or inside the container).  They share the
# same ``database`` / ``security`` modules as the main application and
# target the same DB (resolved from ``DATABASE_URL``).
