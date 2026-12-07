"""Splunk HEC destination config (one per integration).

Mirrors the shape of ThreatGenerator's ``HECConfig`` but adapted for PseudoCo Assistant:
the forwarded "event" is a governance/audit log dict keyed by ``log_type``
(governance|escalation|audit|error), and the token is carried in the config
(persisted in the local SQLite DB) rather than the OS keychain.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from functools import lru_cache
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Tuple

logger = logging.getLogger(__name__)

DEFAULT_INDEX = "main"
DEFAULT_SOURCE = "medadvice"
# Must match the sourcetype whose props.conf sets KV_MODE = json, so the
# governance JSON body is field-extracted at search time. Dashboards and the
# ES correlation rule search `sourcetype="gen_ai:json"`; a destination seeded
# with anything else indexes fine but reads as an empty dashboard.
DEFAULT_SOURCETYPE = "gen_ai:json"
DEFAULT_HOST = "medadvice"


def effective_host(destination_host: str = "") -> str:
    """The ``host`` stamped on an event sent to a destination.

    ``HEC_HOST`` (settings.hec_host) wins when set: each lab instance stamps its
    own name, so ES can tell instances apart even though every destination was
    created with the same default. Empty keeps today's behaviour: the
    destination's own ``host``, else ``DEFAULT_HOST``."""
    from backend.config import settings

    stamp = str(getattr(settings, "hec_host", "") or "").strip()
    return stamp or str(destination_host or "").strip() or DEFAULT_HOST


# ---------------------------------------------------------------------------
# Per-theme index map (docs/hec-routing.md)
# ---------------------------------------------------------------------------
# A theme key as the registry spells it (``medadvice``, ``clientvalue``). The
# map may name a theme this build does not register yet, so only the shape is
# checked, never the registry.
_THEME_KEY_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
# Splunk's rule for an index name: lowercase letters, digits, underscores and
# hyphens, not starting with an underscore or a hyphen (so no internal index).
_INDEX_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,79}")
MAX_THEME_INDEX_ENTRIES = 32
_NO_MAP: Mapping[str, str] = MappingProxyType({})
# The value that means "do not send this theme's events to this destination"
# (since 4.33.0). Valid only in a destination's own map (Settings, the API): a
# skip in HEC_THEME_INDEX_MAP would silence a theme on every destination at once,
# so the environment map ignores it with a warning. Not an index name: Splunk's
# rule (_INDEX_NAME_RE) never matches it.
SKIP_INDEX = "-"


def _map_entries(raw: Any) -> List[Tuple[Any, Any]]:
    """The (theme, index) pairs of a map given as a dict or as
    ``theme=index,theme=index`` text (commas or new lines between entries)."""
    if raw is None:
        return []
    if isinstance(raw, Mapping):
        return list(raw.items())
    if not isinstance(raw, str):
        raise ValueError("the theme index map must be an object or theme=index text")
    pairs: List[Tuple[Any, Any]] = []
    for part in raw.replace("\n", ",").split(","):
        part = part.strip()
        if not part:
            continue
        theme, sep, index = part.partition("=")
        # No "=": kept with no index, so the entry is refused by name below.
        pairs.append((theme, index if sep else None))
    return pairs


def _map_entry(theme: Any, index: Any, allow_skip: bool = True) -> Tuple[str, str]:
    """One validated (theme, index) pair; ``ValueError`` says what is wrong.
    ``SKIP_INDEX`` is accepted as the index only when ``allow_skip``."""
    if not isinstance(theme, str) or not isinstance(index, str):
        raise ValueError(f"{theme!r} is not theme=index (for example clientvalue=client_value)")
    theme, index = theme.strip().lower(), index.strip()
    if not _THEME_KEY_RE.fullmatch(theme):
        raise ValueError(f"{theme!r} is not a theme key (lowercase letters, digits, _ and -)")
    if index == SKIP_INDEX:
        if allow_skip:
            return theme, index
        raise ValueError(f"{theme}={SKIP_INDEX} (do not send) is allowed in a destination's own map only, "
                         "not in HEC_THEME_INDEX_MAP")
    if not _INDEX_NAME_RE.fullmatch(index):
        raise ValueError(f"{index!r} (theme {theme}) is not a Splunk index name: lowercase letters, "
                         f"digits, _ and -, starting with a letter or a digit (or {SKIP_INDEX} for do not send)")
    return theme, index


def parse_theme_index_map(raw: Any) -> Dict[str, str]:
    """A ``{theme: index}`` map from a dict or from ``theme=index,theme=index``
    text (the Settings field and ``HEC_THEME_INDEX_MAP``). Theme keys are
    lower-cased. ``ValueError`` on a malformed entry, so a typo is refused
    when it is saved instead of becoming events Splunk rejects. An index of
    ``SKIP_INDEX`` (``-``) keeps the theme's events off this destination."""
    out = dict(_map_entry(theme, index) for theme, index in _map_entries(raw))
    if len(out) > MAX_THEME_INDEX_ENTRIES:
        raise ValueError(f"the theme index map holds at most {MAX_THEME_INDEX_ENTRIES} themes")
    return out


def lenient_theme_index_map(raw: Any, where: str, allow_skip: bool = True) -> Dict[str, str]:
    """``parse_theme_index_map`` for a value nothing validated on the way in
    (``.env``, a destination row written by hand): the entries that parse are
    kept and the rest are named in one warning. Never raises -- a bad map must
    not stop events from reaching the destination's own index. With
    ``allow_skip`` off (``HEC_THEME_INDEX_MAP``) a ``-`` entry is one of the
    ignored ones."""
    out: Dict[str, str] = {}
    bad: List[str] = []
    try:
        entries = _map_entries(raw)
    except ValueError as exc:
        entries, bad = [], [str(exc)]
    for theme, index in entries:
        try:
            key, value = _map_entry(theme, index, allow_skip)
        except ValueError as exc:
            bad.append(str(exc))
            continue
        if key in out or len(out) < MAX_THEME_INDEX_ENTRIES:
            out[key] = value
        else:
            bad.append(f"{key}: more than {MAX_THEME_INDEX_ENTRIES} themes")
    if bad:
        logger.warning("hec_theme_index_map_invalid where=%s ignored=%s", where, "; ".join(bad))
    return out


@lru_cache(maxsize=8)
def _env_theme_index_map(raw: str) -> Mapping[str, str]:
    # Cached on the raw text, so the parse (and any warning about it) happens
    # once per distinct value.
    return MappingProxyType(lenient_theme_index_map(raw, "HEC_THEME_INDEX_MAP", allow_skip=False))


def env_theme_index_map() -> Mapping[str, str]:
    """``HEC_THEME_INDEX_MAP`` (settings.hec_theme_index_map) as a read-only
    map, empty when unset."""
    from backend.config import settings

    raw = str(getattr(settings, "hec_theme_index_map", "") or "").strip()
    return _env_theme_index_map(raw) if raw else _NO_MAP


def effective_theme_index_map(destination_map: Any = None) -> Dict[str, str]:
    """The map in effect for one governance destination: ``HEC_THEME_INDEX_MAP``
    applies to every destination, and the destination's own entries win per
    theme (the more specific setting: a second Splunk stack may name the index
    differently).

    Only ``HECRuntime`` calls this, for the governance destinations. PatchBot's
    forwarder is built from its own config and never sees the environment map,
    so its events stay in its own index whatever this holds."""
    workspace = workspace_theme_keys()
    # A theme with a client workspace is opt-in per destination (since
    # 4.36.0): an environment entry for it is not an opt-in, or one .env line
    # would send its events to every destination again. Dropped here, so
    # index_for skips the theme unless the destination's own map names it.
    merged = {theme: index for theme, index in env_theme_index_map().items() if theme not in workspace}
    if destination_map:
        merged.update(lenient_theme_index_map(destination_map, "destination"))
    return merged


@lru_cache(maxsize=1)
def workspace_theme_keys() -> frozenset:
    """The keys of the themes with a client workspace (``ThemeConfig.workspace``,
    Client Value). Their events are opt-in per destination: ``index_for``
    returns ``SKIP_INDEX`` for one the destination's map does not name."""
    from backend.agents.themes import THEMES

    return frozenset(key for key, cfg in THEMES.items() if getattr(cfg, "workspace", None))


def withheld_workspace_themes(mapping: Mapping[str, str]) -> List[str]:
    """The client-workspace themes a destination with the effective map
    ``mapping`` will not receive: not named, or named with ``SKIP_INDEX``."""
    return sorted(theme for theme in workspace_theme_keys()
                  if (mapping or {}).get(theme, SKIP_INDEX) == SKIP_INDEX)


def index_for(default_index: str, mapping: Mapping[str, str], log_data: Any) -> str:
    """The index one event is sent to: the index ``mapping`` (normalized
    ``{theme: index}``) gives the event's ``theme``, else the destination's
    own. An event with no ``theme`` (one no chat request wrote: an identity
    or appointment audit event, the OpenClaw tool guard) and a theme the map
    does not name are sent exactly as before. ``SKIP_INDEX`` when the map
    says not to send the theme here: the forwarder then drops the event.

    A theme with a client workspace (``workspace_theme_keys``) is opt-in: an
    event of one that ``mapping`` does not name is ``SKIP_INDEX`` too, never
    the destination's own index (since 4.36.0)."""
    default = default_index or DEFAULT_INDEX
    if not isinstance(log_data, Mapping):
        return default
    theme = log_data.get("theme")
    if not isinstance(theme, str) or not theme:
        return default
    key = theme.strip().lower()
    if mapping and mapping.get(key):
        return mapping[key]
    if key in workspace_theme_keys():
        return SKIP_INDEX
    return default


@dataclass
class HECConfig:
    id: str = ""
    name: str = ""
    enabled: bool = False
    url: str = ""
    token: str = ""
    verify_tls: bool = True
    index: str = DEFAULT_INDEX
    source: str = DEFAULT_SOURCE
    sourcetype: str = DEFAULT_SOURCETYPE
    host: str = DEFAULT_HOST
    # Optional per-log-type sourcetype override, e.g. {"escalation": "medadvice:escalation"}
    sourcetype_map: Dict[str, str] = field(default_factory=dict)
    # Optional per-theme index override, e.g. {"clientvalue": "client_value"}:
    # an event whose ``theme`` is a key here is sent to that index instead of
    # ``index``, and one mapped to ``-`` (SKIP_INDEX) is not sent here at all.
    # Empty (the default) changes nothing. docs/hec-routing.md.
    theme_index_map: Dict[str, str] = field(default_factory=dict)
    batch_size: int = 100
    flush_interval_s: float = 2.0
    queue_max: int = 10000
    request_timeout_s: float = 10.0
    max_retries: int = 3

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "HECConfig":
        d = dict(d or {})
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in d.items() if k in known})
