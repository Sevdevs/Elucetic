"""Engine registry. Adapters are instantiated per run (they may keep
per-run counters), so the registry holds classes, not instances."""

from __future__ import annotations

from .base import Engine
from .ffuf import FfufEngine
from .gowitness import GowitnessEngine
from .nmap import NmapEngine
from .projectdiscovery import (
    DnsxEngine,
    HttpxEngine,
    KatanaEngine,
    NucleiEngine,
    SubfinderEngine,
)
from .sslyze import SslyzeEngine
from .zap import ZapEngine

# Display order. A tool starts as soon as the tools it needs have finished (see
# Engine.needs), so a slow port scan never holds up the web tools. The stages
# are how the tools are grouped on screen:
#   Stage 1 (parallel): subfinder, nmap, httpx  - discover hosts and live web.
#   Stage 2 (parallel): dnsx (resolve subdomains), katana (crawl live site),
#                       sslyze (TLS on https), gowitness (screenshots).
#   Stage 3 (parallel): nuclei, ffuf, zap - test the live URLs katana found.
ENGINE_CLASSES: dict[str, type[Engine]] = {
    cls.id: cls
    for cls in (
        SubfinderEngine, NmapEngine, HttpxEngine,
        DnsxEngine, KatanaEngine, SslyzeEngine, GowitnessEngine,
        NucleiEngine, FfufEngine, ZapEngine,
    )
}


def get_engine(engine_id: str) -> Engine:
    return ENGINE_CLASSES[engine_id]()


def all_engines() -> list[Engine]:
    return [cls() for cls in ENGINE_CLASSES.values()]
