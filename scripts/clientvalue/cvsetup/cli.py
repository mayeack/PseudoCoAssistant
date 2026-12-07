"""What the Agent Observability scripts share on the command line: the
dependencies the tests replace, the run log, and the connection."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from .ao import AO
from .common import (utc_stamp, HttpTransport, Keychain, ReadOnlyTransport, Redactor, Reporter, SetupError, Transport,
                     ao_base, ao_token, make_reporter, state_dir)


@dataclass
class Deps:
    """Everything a script reaches outside the process. The tests pass fakes."""
    transport: Optional[Callable[[], Transport]] = None
    env: Optional[Dict[str, str]] = None
    keychain: Optional[Keychain] = None
    keychain_runner: Optional[Callable[..., Any]] = None
    out: Any = None
    state_root: Optional[Path] = None
    sleep: Optional[Callable[[float], None]] = None
    clock: Optional[Callable[[], float]] = None
    extra: Dict[str, Any] = field(default_factory=dict)


def reporter(script: str, deps: Deps, redactor: Redactor, mode: str) -> Reporter:
    log = state_dir(deps.state_root) / "runs" / f"{utc_stamp()}-{script}-{mode}.log"
    return make_reporter(redactor, out=deps.out, log_path=log)


def keychain(deps: Deps, redactor: Redactor) -> Keychain:
    if deps.keychain is not None:
        return deps.keychain
    kwargs = {"runner": deps.keychain_runner} if deps.keychain_runner else {}
    return Keychain(redactor, **kwargs)


def connect(deps: Deps, redactor: Redactor, apply: bool, *, need: bool = False) -> Tuple[Optional[AO], str]:
    """``(AO client, where the token came from)``. In a dry run with no token
    it returns ``(None, reason)`` so the script can print its offline plan;
    with ``need`` (an --apply run) a missing token is an error. A dry run's
    transport refuses everything but GET."""
    try:
        token, where = ao_token(redactor, env=deps.env, keychain=keychain(deps, redactor))
    except SetupError as exc:
        if need or apply:
            raise
        return None, str(exc)
    transport = (deps.transport or HttpTransport)()
    if not apply:
        transport = ReadOnlyTransport(transport)
    return AO(transport, ao_base(deps.env), token, redactor), where
