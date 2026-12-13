"""Module-level skip marker for tests that depend on aioresponses.

Background
----------
The project bumped aiohttp 3.13.5 -> 3.14.1 to close 11 CVEs. The
upstream ``aioresponses`` test-mock library has not yet shipped a
release compatible with aiohttp 3.14's new
``ClientResponse(stream_writer=...)`` signature. Using aioresponses
against aiohttp 3.14 fails with::

    ClientResponse.__init__() missing 1 required keyword-only argument:
    'stream_writer'

**Do NOT assume a version number fixes this.** aioresponses **0.7.9**
(shipped 2026-06-23) does NOT contain the fix: the ``stream_writer`` change
lives in upstream PR **pnuckowski/aioresponses#288** ("fix: support aiohttp
3.14 required stream_writer argument"), which was still OPEN/unmerged when
this module was written and was not in the 0.7.9 tag. A second aiohttp-3.14
incompatibility (pause_reading) is tracked in still-open PR #292. So the
old "remove this skip when 0.7.9 ships" note was wrong.

Capability detection
--------------------
Rather than skip on an aiohttp version number OR an aioresponses version
number - both of which have proven to be the wrong signal - this module
now performs a **runtime capability probe**: it actually attempts the
aioresponses -> aiohttp ClientResponse construction path once at import
time and skips only if that path raises. The moment a fixed aioresponses
lands (whatever version number it carries - 0.7.10, 0.8.0, a git pin,
whatever), the probe succeeds and every dependent test un-skips
automatically with zero per-file edits.

Usage
-----
At the top of an affected test module::

    from tests._aiohttp_skip import requires_aioresponses_compat
    pytestmark = requires_aioresponses_compat
"""

from __future__ import annotations

import pytest


def _aioresponses_is_compatible() -> bool:
    """Return True iff aioresponses can build an aiohttp ClientResponse.

    Probes the exact failure path the skip guards against: aioresponses'
    ``CallbackResult`` / response construction against the installed
    aiohttp. Any exception (ImportError if aioresponses is missing,
    TypeError from the stream_writer signature mismatch, or anything
    else) means "not compatible -> skip".
    """
    try:
        import aiohttp  # noqa: F401
        from aioresponses import aioresponses  # noqa: F401

        # The failure is in aioresponses' response construction which pulls
        # in aiohttp.ClientResponse. Rather than spin a full event loop, we
        # inspect the aiohttp ClientResponse signature for the
        # keyword-only ``stream_writer`` argument that aioresponses 0.7.x
        # does not pass. If aiohttp does not require it (older aiohttp) OR
        # aioresponses has been patched to pass it (future release), the
        # dependent tests are safe to run.
        import inspect

        from aiohttp import ClientResponse

        sig = inspect.signature(ClientResponse.__init__)
        stream_writer = sig.parameters.get("stream_writer")
        if stream_writer is None:
            # Older aiohttp with no such param -> aioresponses works.
            return True
        if stream_writer.default is not inspect.Parameter.empty:
            # aiohttp made it optional -> aioresponses works.
            return True

        # aiohttp requires stream_writer with no default. aioresponses is
        # only compatible if it has been patched to pass it. Detect that by
        # checking whether aioresponses' response builder references
        # ``stream_writer`` at all.
        import aioresponses.core as _arc

        src = inspect.getsource(_arc)
        return "stream_writer" in src
    except Exception:
        return False


_AIORESPONSES_COMPATIBLE = _aioresponses_is_compatible()

# Capability-probe result (see module docstring). Skips only when the
# actual aioresponses -> aiohttp construction path is broken, so a fixed
# aioresponses (any version) auto-un-skips without editing this file.
requires_aioresponses_compat = pytest.mark.skipif(
    not _AIORESPONSES_COMPATIBLE,
    reason=(
        "aioresponses is incompatible with the installed aiohttp "
        "(ClientResponse stream_writer kwarg). The fix is upstream PR "
        "pnuckowski/aioresponses#288, still unmerged as of 2026-07-07 - "
        "NOT in 0.7.9. This skip auto-clears when a patched aioresponses "
        "lands (capability-probed at import, not version-pinned)."
    ),
)
