"""The decision gate: what a decision model says about a prompt, as facts for the Controls.

Since 4.42.0, docs/client-value-decision-models.md.

A decision model in Splunk Agent Observability answers one question about one
record with a typed answer and the probability it gave it: yes or no, or one
label from a list. A Control cannot ask such a model itself (the Control
server's scorer evaluator answers "Decision evaluators are not supported for
invoke", read 2026-12-11), so the app asks, before the Agent Control prompt
stage, and each answer travels to that stage as a fact a list Control can
select (``context.work_decision``, ``context.topic_decision``).

A gate is data: ``backend/data/decision_gate.json``, written by
``scripts/clientvalue/build_definitions.py`` from the definitions the decision
evaluators and their Controls are pushed from, so the app, the evaluators and
the Controls hold one wording. Never edit it by hand.

What a question's answer becomes:

- the label, when the model gave it at least the gate's ``floor`` probability
  (for a yes/no question: the ``true`` word at ``floor`` or more, the
  ``false`` word at ``1 - floor`` or less);
- ``uncertain`` when the model answered below the floor;
- ``unavailable`` when no usable answer came in time (no token, a refused
  request, a timeout, an answer that is not one of the question's own).

No Control denies on ``uncertain`` or ``unavailable``, so doubt and outages
fail open. A fact is always a non-empty string.

The model is asked through the evaluator Test API of the Agent Observability
API (``POST /scorers/decision/validate``, then the task result), which
computes one answer and stores no evaluator, version or stream setting. It
gets the typed message only: the same text, on the same host, the Agent
Control prompt stage is sent next. Nothing here raises, and neither the
message nor the token is ever logged.
"""

from __future__ import annotations

import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

logger = logging.getLogger(__name__)

DATA_FILE = Path(__file__).resolve().parents[1] / "data" / "decision_gate.json"
#: The gates of themes without a client workspace (MedAdvice, Retail), written
#: by scripts/themedecisions/build_definitions.py (docs/theme-decision-models.md).
THEMES_FILE = DATA_FILE.with_name("decision_gate_themes.json")

#: The model answered, below the gate's floor.
UNCERTAIN = "uncertain"
#: No usable answer in time.
UNAVAILABLE = "unavailable"

BOOLEAN = "boolean_probability"
CATEGORICAL = "categorical"

_SF_TOKEN_HEADER = "X-SF-Token"
#: The typed message is a question; anything longer is cut before it is sent.
MAX_MESSAGE_CHARS = 4000
#: Seconds between two reads of a task result (the model answers in about 0.2 s).
POLL_SECONDS = 0.15
#: Task states that mean "not finished yet".
_WAITING = frozenset({"", "pending", "queued", "started", "running", "in_progress"})


@dataclass(frozen=True)
class Question:
    """One question of a gate, and the fact its answer becomes."""
    fact: str
    evaluator: str
    output_type: str
    question: str
    answer_options: Any
    #: yes/no only: the fact value of ``true`` and of ``false``.
    answers: Mapping[str, str] = field(default_factory=dict)

    @property
    def labels(self) -> Tuple[str, ...]:
        """The labels a categorical question may answer with."""
        if self.output_type != CATEGORICAL or not isinstance(self.answer_options, list):
            return ()
        return tuple(str(o.get("label")) for o in self.answer_options if isinstance(o, dict) and o.get("label"))


@dataclass(frozen=True)
class Gate:
    name: str
    model: str
    floor: float
    scoreable_node_types: Tuple[str, ...]
    input_type: str
    questions: Tuple[Question, ...]


@dataclass(frozen=True)
class Answer:
    """What one question came back with. ``value`` is the fact's value."""
    fact: str
    evaluator: str
    value: str
    rating: Any = None
    probability: Optional[float] = None
    ms: float = 0.0
    status: str = "ok"

    def as_dict(self) -> Dict[str, Any]:
        return {"fact": self.fact, "evaluator": self.evaluator, "value": self.value, "rating": self.rating,
                "probability": self.probability, "ms": self.ms, "status": self.status}


@dataclass(frozen=True)
class Decision:
    answers: Tuple[Answer, ...]
    ms: float = 0.0

    @property
    def facts(self) -> Dict[str, str]:
        """fact name -> value: what the Controls are sent. Never empty strings."""
        return {a.fact: a.value for a in self.answers}

    def as_state(self) -> Dict[str, Any]:
        return {"facts": self.facts, "ms": self.ms, "answers": [a.as_dict() for a in self.answers]}


# ----------------------------------------------------------------------------- the data file
_gates: Optional[Dict[str, Gate]] = None


def _question(raw: Any) -> Optional[Question]:
    if not isinstance(raw, dict):
        return None
    fact, text, kind = raw.get("fact"), raw.get("question"), raw.get("output_type")
    options, answers = raw.get("answer_options"), raw.get("answers") or {}
    if not (isinstance(fact, str) and fact and isinstance(text, str) and text and kind in (BOOLEAN, CATEGORICAL)):
        return None
    if kind == BOOLEAN:
        if not (isinstance(answers, dict) and all(isinstance(answers.get(k), str) and answers.get(k)
                                                  for k in ("true", "false"))):
            return None
    elif not (isinstance(options, list) and options):
        return None
    return Question(fact=fact, evaluator=str(raw.get("evaluator") or fact), output_type=kind, question=text,
                    answer_options=options, answers=dict(answers) if isinstance(answers, dict) else {})


def _gate(name: str, raw: Any) -> Optional[Gate]:
    if not isinstance(raw, dict):
        return None
    questions = [_question(q) for q in raw.get("questions") or []]
    floor = raw.get("floor")
    if (not questions or any(q is None for q in questions) or not isinstance(raw.get("model"), str)
            or not raw["model"] or isinstance(floor, bool) or not isinstance(floor, (int, float))
            or not 0.5 < float(floor) <= 1.0):
        return None
    return Gate(name=name, model=raw["model"], floor=float(floor),
                scoreable_node_types=tuple(str(t) for t in raw.get("scoreable_node_types") or ("trace",)),
                input_type=str(raw.get("input_type") or "trace_input_only"),
                questions=tuple(q for q in questions if q is not None))


def load(path: Optional[Path] = None) -> Dict[str, Gate]:
    """name -> gate, from the generated files: ``path`` alone when given, else
    DATA_FILE and then THEMES_FILE (a name already read keeps its first gate,
    with one warning). A missing or unreadable file, or a gate that is not
    well-formed, gives no gate (one warning): the theme's turns then run as if
    it named none. Never raises."""
    if path is not None:
        return _load_file(path)
    out = _load_file(DATA_FILE)
    for name, g in _load_file(THEMES_FILE).items():
        if name in out:
            logger.warning("decision gate: gate %r is in both %s and %s; the first is active", name,
                           DATA_FILE.name, THEMES_FILE.name)
            continue
        out[name] = g
    return out


def _load_file(path: Path) -> Dict[str, Gate]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("decision gate: %s not read (%s); no gate is active", path.name,
                       type(exc).__name__)
        return {}
    out: Dict[str, Gate] = {}
    for name, body in (raw.get("gates") or {}).items() if isinstance(raw, dict) else []:
        g = _gate(str(name), body)
        if g is None:
            logger.warning("decision gate: gate %r in %s is not well-formed; it is not active", name,
                           path.name)
            continue
        out[g.name] = g
    return out


def gate(name: str) -> Optional[Gate]:
    """The gate of that name, or None. The file is read once per process."""
    global _gates
    if not name:
        return None
    if _gates is None:
        _gates = load()
    return _gates.get(name)


def reload() -> None:
    """Forget the cached file (tests, and a regenerated file)."""
    global _gates
    _gates = None


# ----------------------------------------------------------------------------- an answer -> a fact value
def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if 0.0 <= number <= 1.0 else None


def fact_value(question: Question, result: Any, floor: float) -> Tuple[str, Any, Optional[float]]:
    """(fact value, rating, probability) for one finished task result
    (``{"rating": ..., "metadata": {"confidence": ..., "probabilities": {...}}}``).
    Pure. Anything that is not an answer to this question is ``unavailable``."""
    if not isinstance(result, Mapping):
        return UNAVAILABLE, None, None
    rating = result.get("rating")
    meta = result.get("metadata") if isinstance(result.get("metadata"), Mapping) else {}
    probs = meta.get("probabilities") if isinstance(meta.get("probabilities"), Mapping) else {}
    if question.output_type == BOOLEAN:
        # The rating of a yes/no evaluator is the probability of "true".
        p_true = _number(probs.get("true"))
        if p_true is None:
            p_true = _number(rating)
        if p_true is None:
            return UNAVAILABLE, rating, None
        if p_true >= floor:
            return question.answers["true"], rating, p_true
        if p_true <= 1.0 - floor:
            return question.answers["false"], rating, p_true
        return UNCERTAIN, rating, p_true
    if not isinstance(rating, str) or rating not in question.labels:
        return UNAVAILABLE, rating if isinstance(rating, (str, int, float)) else None, None
    p = _number(meta.get("confidence"))
    if p is None:
        p = _number(probs.get(rating))
    if p is None:
        return UNAVAILABLE, rating, None
    return (rating if p >= floor else UNCERTAIN), rating, p


# ----------------------------------------------------------------------------- asking
def request_body(gate_: Gate, question: Question, message: str) -> Dict[str, Any]:
    """The Test API body for one question about one typed message."""
    return {"model_name": gate_.model, "question": question.question, "answer_options": question.answer_options,
            "scorer_configuration": {"output_type": question.output_type,
                                     "scoreable_node_types": list(gate_.scoreable_node_types),
                                     "input_type": gate_.input_type},
            "query": message[:MAX_MESSAGE_CHARS], "response": ""}


_client: Any = None


def _http() -> Any:
    """One pooled client for the process: a new TLS session per question
    would cost more than the model's answer."""
    global _client
    if _client is None:
        import httpx
        _client = httpx.Client(timeout=httpx.Timeout(5.0, connect=3.0))
    return _client


def _result_of(body: Any) -> Any:
    result = body.get("result") if isinstance(body, Mapping) else None
    if isinstance(result, str):
        try:
            result = json.loads(result)
        except ValueError:
            return None
    return result


def ask(gate_: Gate, question: Question, message: str, *, api_url: str, token: str, deadline: float,
        http: Any = None, clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep) -> Answer:
    """One question, one answer. Never raises: every failure is ``unavailable``
    with a short status that names no text and no credential."""
    started = clock()

    def done(value: str, status: str = "ok", rating: Any = None, probability: Optional[float] = None) -> Answer:
        return Answer(fact=question.fact, evaluator=question.evaluator, value=value, rating=rating,
                      probability=probability, ms=round((clock() - started) * 1000, 1), status=status)

    if not (api_url and token):
        return done(UNAVAILABLE, "not_configured")
    http = http or _http()
    headers = {_SF_TOKEN_HEADER: token, "accept": "application/json"}
    try:
        response = http.post(f"{api_url}/scorers/decision/validate", json=request_body(gate_, question, message),
                             headers=headers)
        if response.status_code != 200:
            return done(UNAVAILABLE, f"http_{response.status_code}")
        task = (response.json() or {}).get("task_result_id")
        if not task:
            return done(UNAVAILABLE, "no_task")
        while True:
            if clock() >= deadline:
                return done(UNAVAILABLE, "timeout")
            poll = http.get(f"{api_url}/generated-scorers/task-results/{task}", headers=headers)
            if poll.status_code != 200:
                return done(UNAVAILABLE, f"http_{poll.status_code}")
            body = poll.json() or {}
            state = str(body.get("status") or "").lower()
            if state not in _WAITING:
                if state != "completed":
                    return done(UNAVAILABLE, "task_failed")
                value, rating, probability = fact_value(question, _result_of(body), gate_.floor)
                return done(value, "ok" if value != UNAVAILABLE else "no_answer", rating, probability)
            sleep(POLL_SECONDS)
    except Exception as exc:  # noqa: BLE001 - the gate never fails a turn
        return done(UNAVAILABLE, type(exc).__name__)


def decide(gate_: Gate, message: str, *, api_url: str, token: str, timeout: float, http: Any = None) -> Decision:
    """Every question of the gate about one typed message, asked in parallel,
    all inside ``timeout`` seconds. A question with no answer by then is
    ``unavailable``. Never raises."""
    started = time.monotonic()
    deadline = started + max(0.5, float(timeout))
    pool = ThreadPoolExecutor(max_workers=max(1, len(gate_.questions)), thread_name_prefix="decision-gate")
    answers: List[Answer] = []
    try:
        futures = [pool.submit(ask, gate_, q, message, api_url=api_url, token=token, deadline=deadline, http=http)
                   for q in gate_.questions]
        for q, future in zip(gate_.questions, futures):
            try:
                # A moment past the deadline, so a poll in flight can report it;
                # a request that hangs is left behind and the turn goes on.
                answers.append(future.result(timeout=max(0.0, deadline - time.monotonic()) + 0.25))
            except FutureTimeout:
                answers.append(Answer(fact=q.fact, evaluator=q.evaluator, value=UNAVAILABLE, status="timeout"))
            except Exception as exc:  # noqa: BLE001
                answers.append(Answer(fact=q.fact, evaluator=q.evaluator, value=UNAVAILABLE,
                                      status=type(exc).__name__))
    finally:
        pool.shutdown(wait=False)
    decision = Decision(answers=tuple(answers), ms=round((time.monotonic() - started) * 1000, 1))
    logger.info("decision gate %s: %s in %.0f ms", gate_.name,
                ", ".join(f"{a.fact}={a.value}"
                          + (f" ({a.probability:.2f})" if a.probability is not None else f" [{a.status}]")
                          for a in decision.answers), decision.ms)
    return decision
