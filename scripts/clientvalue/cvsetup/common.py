"""Plumbing shared by the Client Value setup scripts.

- **Dry run by default.** A script changes nothing unless it was given
  ``--apply``. The transport it gets in a dry run refuses every method but
  GET (``ReadOnlyTransport``), so a dry run can read what exists and print
  the difference, and cannot write by mistake.
- **Credentials** come from the environment or the macOS Keychain, the way
  the repo's PatchBot and Lab 5 setup scripts read theirs. A value is
  registered with the run's ``Redactor`` the moment it is read, and every
  line of output passes through ``Redactor.scrub``. No credential is ever
  put in argv, a URL or a log line.
- **Errors** carry the method, the path and the HTTP status, and at most the
  ``detail`` or ``title`` of an error body, scrubbed and cut short: a body
  can echo what was sent.
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

REPO = Path(__file__).resolve().parents[3]
LAB5 = REPO / "deploy" / "lab5"
if str(LAB5) not in sys.path:
    sys.path.insert(0, str(LAB5))

from lab5_common import Keychain, Redactor, Reporter, StateStore, utc_stamp  # noqa: E402,F401

CLIENTS_FILE = REPO / "backend" / "data" / "client_sites" / "clients.json"
MANIFEST_FILE = REPO / "backend" / "data" / "client_sites" / "manifest.json"
PERSONAS_FILE = REPO / "backend" / "data" / "client_personas.json"
DEFINITIONS = Path(__file__).resolve().parents[1] / "definitions"

#: Where the Client Value scripts keep their own state (ledgers, run logs):
#: beside the Lab 5 tools' state on the facilitator's Mac.
STATE_SUBDIR = "clientvalue"

#: Environment variables read for the Splunk Agent Observability API token,
#: in order: the Controls token the app itself uses, then the sessions token.
AO_TOKEN_ENV = ("SPLUNK_AO_CONTROL_TOKEN", "SPLUNK_AO_O11Y_API_TOKEN")
#: The Keychain item read when neither variable is set.
AO_TOKEN_KEYCHAIN_ITEM = "pseudoco-splunk-ao-control-token"
AO_REALM_ENV = "SPLUNK_AO_REALM"
AO_DEFAULT_REALM = "us1"
AO_PROJECT_ENV = "SPLUNK_AO_PROJECT"
AO_DEFAULT_PROJECT = "PseudoCo Assistant"


class SetupError(Exception):
    """A refusal or failure with a message meant for the operator."""


# --------------------------------------------------------------------------- data files
def read_json(path: Path) -> Any:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def clients(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """The client registry (clients.json), in file order."""
    return list(read_json(path or CLIENTS_FILE).get("clients") or [])


def client_names(client: Dict[str, Any]) -> List[str]:
    """A client's display name and aliases, de-duplicated, in registry order."""
    out: List[str] = []
    for name in [client.get("display_name")] + list(client.get("aliases") or []):
        if name and name not in out:
            out.append(str(name))
    return out


def personas(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """The lab personas (backend/data/client_personas.json): username, role,
    client keys."""
    return list(read_json(path or PERSONAS_FILE).get("personas") or [])


def definition(name: str) -> Any:
    return read_json(DEFINITIONS / name)


def state_dir(root: Optional[Path] = None) -> Path:
    return Path(root or StateStore.default_root()) / STATE_SUBDIR


# --------------------------------------------------------------------------- transport
@dataclass
class Response:
    status: int
    body: Any = None


class Transport:
    """``request(method, url, params=None, json=None, headers=None) -> Response``.

    The real one is ``HttpTransport``; the tests pass a fake with the same
    signature."""

    def request(self, method: str, url: str, params: Optional[Dict[str, Any]] = None,
                json: Any = None, headers: Optional[Dict[str, str]] = None) -> Response:  # noqa: A002
        raise NotImplementedError


class HttpTransport(Transport):
    """httpx, no redirects followed (a redirect would carry the token
    elsewhere), 30-second timeout."""

    def __init__(self, timeout: float = 30.0) -> None:
        import httpx  # lazy: the tests never build one

        self._client = httpx.Client(timeout=timeout, follow_redirects=False)

    def request(self, method, url, params=None, json=None, headers=None):  # noqa: A002
        r = self._client.request(method, url, params=params, json=json, headers=headers or {})
        try:
            body = r.json()
        except ValueError:
            body = r.text
        return Response(r.status_code, body)


#: POST endpoints that only read (a query with a body). A dry run may call these.
READ_ONLY_POSTS = ("/ao/api/scorers/list",)


class ReadOnlyTransport(Transport):
    """What a dry run gets: GET (and the read-only queries in
    ``READ_ONLY_POSTS``) goes through, anything else is refused before it
    leaves the process."""

    def __init__(self, inner: Transport) -> None:
        self.inner = inner

    def request(self, method, url, params=None, json=None, headers=None):  # noqa: A002
        path = url.split("?")[0]
        if method.upper() == "POST" and path.endswith(READ_ONLY_POSTS):
            return self.inner.request(method, url, params=params, json=json, headers=headers)
        if method.upper() != "GET":
            raise SetupError(f"dry run: refusing {method.upper()} {url.split('?')[0]} (run with --apply to change it)")
        return self.inner.request(method, url, params=params, json=json, headers=headers)


def error_detail(body: Any, redactor: Redactor, limit: int = 200) -> str:
    """The ``detail`` (or ``title``/``message``) of an error body, scrubbed and
    cut short; never the whole body."""
    text = ""
    if isinstance(body, dict):
        for key in ("detail", "title", "message", "error"):
            value = body.get(key)
            if isinstance(value, str) and value:
                text = value
                break
    return redactor.scrub(text)[:limit]


# --------------------------------------------------------------------------- credentials
def ao_token(redactor: Redactor, env: Optional[Dict[str, str]] = None,
             keychain: Optional[Keychain] = None, item: str = AO_TOKEN_KEYCHAIN_ITEM) -> Tuple[str, str]:
    """``(token, where)``: the Agent Observability API token from the first
    set variable of ``AO_TOKEN_ENV``, else the Keychain item. ``where`` names
    the source (never the value). Raises SetupError when there is none."""
    env = os.environ if env is None else env
    for name in AO_TOKEN_ENV:
        value = (env.get(name) or "").strip()
        if value:
            redactor.add(value)
            return value, f"environment variable {name}"
    keychain = keychain or Keychain(redactor)
    value = (keychain.get(item) or "").strip()
    if value:
        redactor.add(value)
        return value, f"Keychain item {item}"
    raise SetupError(
        f"no Splunk Agent Observability API token: set {AO_TOKEN_ENV[0]} in the environment, or add Keychain "
        f"item {item} with: security add-generic-password -s {item} -a \"$USER\" -w   (no value after -w: "
        "security prompts for it). The token needs the agent_observability_admin role.")


def ao_base(env: Optional[Dict[str, str]] = None) -> str:
    env = os.environ if env is None else env
    realm = (env.get(AO_REALM_ENV) or AO_DEFAULT_REALM).strip()
    return f"https://app.{realm}.observability.splunkcloud.com"


def ao_project(env: Optional[Dict[str, str]] = None) -> str:
    env = os.environ if env is None else env
    return (env.get(AO_PROJECT_ENV) or AO_DEFAULT_PROJECT).strip()


# --------------------------------------------------------------------------- output
def table(rows: List[List[str]], header: List[str]) -> str:
    """A plain fixed-width table."""
    cells = [header] + [[str(c) for c in r] for r in rows]
    widths = [max(len(r[i]) for r in cells) for i in range(len(header))]
    line = lambda r: "  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip()  # noqa: E731
    return "\n".join([line(header), line(["-" * w for w in widths])] + [line(r) for r in cells[1:]])


@dataclass
class Run:
    """What every script carries: the reporter (scrubbed output), whether it
    may write, and a failure count."""
    out: Reporter
    apply: bool
    failed: int = 0
    notes: List[str] = field(default_factory=list)

    def line(self, text: str = "") -> None:
        self.out.line(text)

    def fail(self, text: str) -> None:
        self.failed += 1
        self.out.line(f"FAIL  {text}")


def make_reporter(redactor: Redactor, out: Any = None, log_path: Optional[Path] = None) -> Reporter:
    return Reporter(redactor, out=out or sys.stdout, log_path=log_path)


TransportFactory = Callable[[], Transport]
