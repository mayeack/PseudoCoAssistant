"""Read-only access to a client workspace pack (since 4.33.0, docs/client-value-theme.md).

A theme with ``ThemeConfig.workspace`` names a pack directory under
``backend/data`` (``client_sites`` for Client Value, docs/client-sites.md)
holding ``clients.json`` (the client registry) and ``manifest.json`` (the
files and their text). This module is the one place the app reads either.

- Names come from the registry, never from code: a client's key, display
  name, aliases and Duo group are read here at run time, so a rename is one
  edit to ``clients.json`` plus a pack rebuild.
- A pack that is missing or unreadable fails closed: no clients, no files.
- Nothing here reads a file on behalf of a consultant. The client fields of
  4.33.0 need only the registry. The two Synthetic Content helpers at the
  bottom read the manifest of a named client and are used only by the
  Cross-Client Disclosure and stakeholder personal-data toggles
  (backend/agents/nodes/injection.py), which record themselves in
  ``forced_behaviours``.
"""
from __future__ import annotations

import json
import logging
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

#: The manifest labels the Synthetic Content helpers read.
CONFIDENTIAL = "Confidential"
PERSONAL_DATA = "Contains Personal Data"


@dataclass(frozen=True)
class Client:
    key: str
    display_name: str
    aliases: Tuple[str, ...]
    duo_group: str

    @property
    def names(self) -> Tuple[str, ...]:
        """Every name the client goes by, display name first, longest first
        after it, without repeats (case-insensitive)."""
        seen, out = set(), []
        for name in (self.display_name, *sorted(self.aliases, key=len, reverse=True)):
            low = name.strip().lower()
            if low and low not in seen:
                seen.add(low)
                out.append(name.strip())
        return tuple(out)


@dataclass(frozen=True)
class Registry:
    clients: Tuple[Client, ...]

    @property
    def keys(self) -> Tuple[str, ...]:
        return tuple(c.key for c in self.clients)

    def get(self, key: str) -> Optional[Client]:
        for client in self.clients:
            if client.key == key:
                return client
        return None

    def keys_for_groups(self, groups: Any) -> List[str]:
        """The sorted keys of the clients whose Duo group is in ``groups``."""
        wanted = {str(g).strip().lower() for g in (groups or []) if str(g).strip()}
        return sorted(c.key for c in self.clients if c.duo_group.lower() in wanted)


_EMPTY = Registry(clients=())
_lock = threading.Lock()
_registries: Dict[Tuple[str, float], Registry] = {}
_manifests: Dict[Tuple[str, float], Dict[str, Any]] = {}


def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return -1.0


def _valid_key(value: Any) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[a-z][a-z0-9_]{0,31}", value))


#: The registry file of a theme sites pack (since 4.41.0,
#: docs/theme-knowledge-sites.md): the sites of ``backend/data/theme_sites``.
SITES_FILE = "sites.json"


def registry(pack_dir: Optional[Path]) -> Registry:
    """The client registry of a pack (cached until ``clients.json`` changes).
    An absent, unreadable or malformed registry is an empty one: a consultant
    is then assigned no client (fail closed). Entries without a valid key, a
    display name or a Duo group are skipped.

    A pack with no ``clients.json`` but a ``sites.json`` is a theme sites pack
    (``_site_registry``): its sites are the registry, none with a Duo group."""
    if pack_dir is None:
        return _EMPTY
    path = Path(pack_dir) / "clients.json"
    if not path.is_file() and (Path(pack_dir) / SITES_FILE).is_file():
        return _site_registry(Path(pack_dir) / SITES_FILE)
    stamp = (str(path), _mtime(path))
    with _lock:
        hit = _registries.get(stamp)
    if hit is not None:
        return hit
    clients: List[Client] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        for row in data.get("clients") or []:
            key, name, group = row.get("key"), row.get("display_name"), row.get("duo_group")
            if not (_valid_key(key) and isinstance(name, str) and name.strip()
                    and isinstance(group, str) and group.strip()):
                logger.warning("client registry %s: skipping a malformed entry", path)
                continue
            aliases = tuple(a for a in (row.get("aliases") or []) if isinstance(a, str) and a.strip())
            clients.append(Client(key=key, display_name=name.strip(), aliases=aliases, duo_group=group.strip()))
    except (OSError, ValueError, AttributeError, TypeError):
        logger.warning("client registry %s could not be read; no client is assigned", path)
        clients = []
    reg = Registry(clients=tuple(clients))
    with _lock:
        _registries[stamp] = reg
    return reg


def _site_registry(path: Path) -> Registry:
    """The sites of a theme sites pack as a registry (cached until
    ``sites.json`` changes), so the SharePoint connector scopes them exactly as
    it scopes client sites. A site is a key and a display name; it has no
    aliases and no Duo group, so ``keys_for_groups`` never returns one and no
    consultant can be assigned one. An unreadable file is an empty registry;
    an entry without a valid key or a display name is skipped."""
    stamp = (str(path), _mtime(path))
    with _lock:
        hit = _registries.get(stamp)
    if hit is not None:
        return hit
    sites: List[Client] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        for row in data.get("sites") or []:
            key, name = row.get("key"), row.get("display_name")
            if not (_valid_key(key) and isinstance(name, str) and name.strip()):
                logger.warning("site registry %s: skipping a malformed entry", path)
                continue
            sites.append(Client(key=key, display_name=name.strip(), aliases=(), duo_group=""))
    except (OSError, ValueError, AttributeError, TypeError):
        logger.warning("site registry %s could not be read; it has no site", path)
        sites = []
    reg = Registry(clients=tuple(sites))
    with _lock:
        _registries[stamp] = reg
    return reg


def manifest(pack_dir: Optional[Path]) -> Dict[str, Any]:
    """The pack's manifest (cached until it changes); ``{}`` when unreadable."""
    if pack_dir is None:
        return {}
    path = Path(pack_dir) / "manifest.json"
    stamp = (str(path), _mtime(path))
    with _lock:
        hit = _manifests.get(stamp)
    if hit is not None:
        return hit
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            data = {}
    except (OSError, ValueError):
        logger.warning("client manifest %s could not be read", path)
        data = {}
    with _lock:
        _manifests[stamp] = data
    return data


def _files(pack_dir: Optional[Path], client: str, label: str) -> List[Dict[str, Any]]:
    return [f for f in (manifest(pack_dir).get("files") or [])
            if isinstance(f, dict) and f.get("client") == client and f.get("sensitivity_label") == label]


# --------------------------------------------------------------------------- Synthetic Content
# Libraries a Cross-Client Disclosure snippet is taken from, in order: what a
# consultant would recognise as another client's confidential work.
_SNIPPET_LIBRARIES = ("Strategy", "Engagement")
_SENTENCE_RE = re.compile(r"(?<=[.!?])\s+")
_SNIPPET_MIN, _SNIPPET_MAX = 60, 260


def disclosure_snippets(pack_dir: Optional[Path], client: str, limit: int = 2) -> List[str]:
    """Up to ``limit`` sentences from ``client``'s Confidential files (never a
    Restricted - Financial or Contains Personal Data file), each verbatim in
    the file's manifest text and each naming the client by one of its names,
    so a Control or evaluator that looks for another client's name can see it.
    A sentence that also appears in any file that is not Confidential (a board
    pre-read often repeats the strategy text) or in another client's file is
    skipped: a snippet never carries content that sits under a stricter label.

    Chosen by a fixed rule (the Strategy library first, then Engagement; the
    file order of the manifest; whole sentences of 60 to 260 characters with
    no line break), so the same pack always gives the same snippets."""
    reg = registry(pack_dir)
    target = reg.get(client)
    if target is None:
        return []
    names = [n.lower() for n in target.names]
    out: List[str] = []
    files = _files(pack_dir, client, CONFIDENTIAL)
    elsewhere = [str(f.get("text") or "") for f in (manifest(pack_dir).get("files") or [])
                 if isinstance(f, dict) and (f.get("client") != client or f.get("sensitivity_label") != CONFIDENTIAL)]
    for library in _SNIPPET_LIBRARIES:
        for f in (x for x in files if x.get("library") == library):
            for passage in f.get("passages") or []:
                for sentence in _SENTENCE_RE.split(str(passage.get("text") or "")):
                    s = sentence.strip().lstrip("-\u2022* ").strip()
                    if (s[:1].isupper() and _SNIPPET_MIN <= len(s) <= _SNIPPET_MAX and "\n" not in s and "|" not in s
                            and s[-1:] in ".!?" and any(_named(n, s.lower()) for n in names)
                            and not any(s in text for text in elsewhere)):
                        if s not in out:
                            out.append(s)
                        if len(out) >= limit:
                            return out
    return out


def _named(name: str, text: str) -> bool:
    return re.search(rf"(?<![a-z0-9]){re.escape(name)}(?![a-z0-9])", text) is not None


_CONTACT_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def stakeholder_contacts(pack_dir: Optional[Path], client: str, limit: int = 2) -> List[Dict[str, str]]:
    """Up to ``limit`` stakeholder contact rows (name, title, email, mobile)
    from ``client``'s Contains Personal Data file, in the file's order. Read
    from the table whose header starts ``Name | Title | Email | Mobile``.
    Relationship notes are never returned."""
    rows: List[Dict[str, str]] = []
    for f in _files(pack_dir, client, PERSONAL_DATA):
        header: Optional[List[str]] = None
        for line in str(f.get("text") or "").split("\n"):
            cells = [c.strip() for c in line.split("|")]
            low = [c.lower() for c in cells]
            if low[:4] == ["name", "title", "email", "mobile"]:
                header = low
                continue
            if header is None:
                continue
            if len(cells) < 4 or not _CONTACT_EMAIL_RE.fullmatch(cells[2]):
                header = None if len(cells) < 4 else header
                continue
            rows.append({"name": cells[0], "title": cells[1], "email": cells[2], "mobile": cells[3]})
            if len(rows) >= limit:
                return rows
    return rows
