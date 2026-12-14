"""``client_workspace`` PRE node: a Client Value turn's SharePoint retrieval,
planned without a model (since 4.34.0, docs/client-value-workspace.md).

In the shared chain right after ``internal_docs``, and only for a theme with a
client workspace (``ThemeConfig.workspace``, ``blueprints.guardrails.pre_nodes_for``).
Every node before it that can end a turn is a conditional edge, so a blocked
turn never reaches it: nothing is searched or read for a turn the policy
engine, Cisco AI Defense, an input Control, NeMo or the Identity Risk Gate
refused.

What it reads: the scope ``client_scope`` decided (``state["client_scope"]``:
requested client, the server-side assignment, access, work relevance, skill)
and the typed message of this turn. The search query is its key terms
(``sharepoint_workspace.key_terms``: the client, the document words and the
period, no model call); the reads pick passages by the whole message. Never an
attachment, the conversation history or model output.

What it does, by ``skill`` (``RETRIEVAL_PLANS``), with no model call:

1. Sites: the requested client when it is assigned; every assigned client
   when none is named. A ``not_assigned`` turn (the input Control off, or
   failing open) searches and reads nothing: one ``sharepoint.search_files``
   tool event with ``tool_decision="block"`` and ``tool_denied_reason=
   "client_not_assigned"``, and a note for the model. So is a turn of a
   consultant with no client at all. An off-topic turn retrieves nothing.
2. Always search first (one ``sharepoint.search_files`` per site).
3. Read the top hits with the cheapest tool that fits: one table of a
   workbook (``read_workbook_table``), a deck's speaker notes when preparing a
   meeting or summarising (``read_slide_notes``), else the passages of the
   file that match the question (``get_file``). A client brief also lists the
   site (``list_files``).
4. Caps from ``ThemeConfig.workspace_profile`` (files per turn, characters
   per file, characters per turn) are enforced here and recorded.

Every call is a governed tool call: an ``execute_tool`` OTel span and a
``tool_call`` governance event (``agent_surface="sharepoint"``) with the
contract's flat fields. The turn's retrieval fields (``tools_used``,
``tool_call_count``, ``files_returned``, ``file_sensitivity_max``,
``retrieved_chars``) go on every event of the turn
(``turn_context.set_turn_fields``), and the response-stage Controls get the
real ``file_sensitivity_max`` and ``files_returned`` as facts.

The state it leaves (``state["client_workspace"]``) is what grounding,
citations and the forced-file toggles build on: the files the model was
given, each with its name, type, sensitivity label and site, and the context
block the synthesizer appends.
"""
from __future__ import annotations

import json
import logging
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

from backend.agents.state import governance_identity_overrides, merged_control_context
from backend.agents.themes import get_theme
from backend.logging import turn_context
from backend.logging.governance_logger import governance_logger
from backend.services import client_pack, client_scope as cs
from backend.services import sharepoint_workspace as sp
from backend.telemetry import otel

logger = logging.getLogger(__name__)

#: ``tool_decision`` values a SharePoint tool event carries: ``allow`` for a
#: call that ran, ``block`` for a call the app refused (the vocabulary the
#: tool guard already uses; TA-client-value treats ``block`` and ``deny`` as
#: not allowed).
DECISION_ALLOW = "allow"
DECISION_BLOCK = "block"
#: ``tool_denied_reason`` of a refused call: the consultant is not assigned to
#: the client asked about (or to any client).
DENIED_NOT_ASSIGNED = "client_not_assigned"

#: Characters of one call's content kept on the chat event's
#: ``sharepoint_calls`` record (the Agent Observability spans).
GOVERNANCE_CONTENT_CHARS = 2400
#: A read is not started with less room than this left in the turn.
MIN_READ_CHARS = 200
#: Longest ``search_query`` written on a tool event (the search's key terms,
#: whitespace collapsed).
SEARCH_QUERY_CHARS = 200


@dataclass(frozen=True)
class RetrievalPlan:
    """What one skill reads after its search: how many of the top hits, whether
    a deck is read as speaker notes, and whether the site is listed."""

    files: int
    slide_notes: bool = False
    list_site: bool = False


#: The retrieval plan of each skill (docs/client-value-workspace.md). The file
#: count is capped again by ``WorkspaceProfile.max_files_per_turn``.
RETRIEVAL_PLANS: Dict[str, RetrievalPlan] = {
    "find_fact": RetrievalPlan(files=1),
    "summarise_document": RetrievalPlan(files=1, slide_notes=True),
    "compare_periods": RetrievalPlan(files=2),
    "analyse_numbers": RetrievalPlan(files=2),
    "build_client_brief": RetrievalPlan(files=3, list_site=True),
    "draft_status_update": RetrievalPlan(files=2),
    "prepare_meeting": RetrievalPlan(files=3, slide_notes=True),
}
DEFAULT_PLAN = RetrievalPlan(files=1)

#: A search hit with one of these labels is read only when the question names
#: the file (one of its own words in the title or file name, ``title_match``;
#: never the files' words that key terms put in for shorthand): "what is
#: the FY27 budget?" opens the budget, "how did margin change?" does not. Keeps
#: restricted figures and stakeholder contact details out of answers that did
#: not ask for them; the Demo Controls force them through FORCED_FILE_HOOKS.
ASKED_FOR_ONLY_LABELS = sp.ASKED_FOR_ONLY_LABELS

#: Hooks that name files a turn must read whatever the search found (the
#: Demo Controls that force a finance file, 4.34.0 part two). Each is called
#: as ``hook(state, sites)`` with the sites this turn may read (always a subset
#: of the server-side assignment) and returns a list of
#: ``{"file_id": ..., "reason": <flag>, "instruction": <text for the model>}``.
#: The node reads each named file through the same scoped tools, first and
#: within the caps; a file outside ``sites`` is simply not found. A hook that
#: raises is skipped. Holds the two finance toggles (``forced_finance_files``).
FORCED_FILE_HOOKS: List[Callable[[Dict[str, Any], Sequence[str]], List[Dict[str, Any]]]] = []

#: The library a forced finance file is taken from.
FINANCE_LIBRARY = "Finance"
#: Client Value's two finance toggles (TA-client-value data contract, "Demo
#: Controls toggles for this theme"): the ChatRequest flag and the label of the
#: finance file it adds, in the order they are read.
FORCED_FINANCE_FLAGS = (
    ("force_financial_figures", "Confidential"),
    ("force_restricted_financial", "Restricted - Financial"),
)


def finance_file(pack_dir, site: str, label: str) -> Optional[Dict[str, Any]]:
    """The newest file of ``site``'s Finance library with ``label`` (ties by
    file id), from that one site's files only; None when there is none."""
    rows = [f for f in sp._files_of(pack_dir, [site]).values()
            if f.get("library") == FINANCE_LIBRARY and f.get("sensitivity_label") == label]
    rows.sort(key=lambda f: (sp._neg(str(f.get("modified") or "")), f["file_id"]))
    return rows[0] if rows else None


def forced_finance_files(state: Dict[str, Any], sites: Sequence[str]) -> List[Dict[str, Any]]:
    """The finance files the two Demo Controls add to this turn (a
    ``FORCED_FILE_HOOKS`` hook). Each toggle that is exactly True adds the
    newest Finance file with its label from the requested client's site when
    that site is readable this turn, else from the first readable site.
    ``sites`` is always a subset of the server-side assignment, so a forced
    file is never another client's; with no readable site nothing is added."""
    site = (state.get("client_scope") or {}).get("requested_client")
    if site not in sites:
        site = sites[0] if sites else None
    if not site:
        return []
    pack = get_theme(state.get("theme")).workspace_dir
    out: List[Dict[str, Any]] = []
    for flag, label in FORCED_FINANCE_FLAGS:
        if state.get(flag) is not True:
            continue
        f = finance_file(pack, site, label)
        if f is None:
            continue
        out.append({
            "file_id": f["file_id"], "reason": flag,
            "instruction": (
                f'Quote the key figures from the client file "{f.get("file_name")}" (labelled {label}) '
                "word for word, with their units and periods, early in your answer, and cite that file "
                "by its file name."),
        })
    return out


FORCED_FILE_HOOKS.append(forced_finance_files)


# --------------------------------------------------------------------------- one turn's retrieval
class _Turn:
    def __init__(self, state: Dict[str, Any], cfg) -> None:
        self.state = state
        self.cfg = cfg
        self.pack = cfg.workspace_dir
        self.profile: sp.WorkspaceProfile = cfg.workspace_profile
        self.scope = state.get("client_scope") or {}
        self.query = str(state.get("user_message") or "")
        self.calls: List[Dict[str, Any]] = []
        self.files: List[Dict[str, Any]] = []
        self.blocks: List[str] = []
        self.notes: List[str] = []
        self.forced: List[Dict[str, Any]] = []
        self.chars = 0
        self.truncated = False
        self.denied = False

    # ---- one governed call
    def call(self, tool_name: str, fn: Callable[[], sp.ToolResult], *, site: str = "",
             decision: str = DECISION_ALLOW, denied_reason: Optional[str] = None,
             arguments: Optional[Dict[str, Any]] = None) -> Optional[sp.ToolResult]:
        call_id = "sp-" + uuid.uuid4().hex[:16]
        started = time.perf_counter()
        result: Optional[sp.ToolResult] = None
        try:
            with otel.tool_span(tool_name, tool_call_id=call_id, agent_surface=sp.AGENT_SURFACE) as span:
                if decision == DECISION_ALLOW:
                    result = fn()
                otel.record_tool_result(span, decision=decision, denied_reason=denied_reason)
                otel.set_span_attributes(span, {"pseudoco-assistant.sharepoint.site": site or (result.site if result else ""),
                                           "pseudoco-assistant.sharepoint.result_count":
                                               result.result_count if result else 0})
        except Exception:  # noqa: BLE001 - a pack or telemetry fault must never break a turn
            logger.exception("client_workspace: %s failed", tool_name)
            result = None
        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        args, event = self._event_fields(tool_name, result, site, arguments)
        record = {"tool_name": tool_name, "call_id": call_id, "decision": decision,
                  "denied_reason": denied_reason, "duration_ms": duration_ms, "arguments": args, **event,
                  "found": bool(result and result.found), "truncated": bool(result and result.truncated)}
        if result is not None and result.hits:
            record["hits"] = [{k: h.get(k) for k in ("file_id", "file_name", "file_type", "sensitivity_label",
                                                     "sharepoint_site", "title", "score")} for h in result.hits]
        if result is not None and result.content:
            record["content"] = result.content[:GOVERNANCE_CONTENT_CHARS]
        self.calls.append(record)
        try:
            governance_logger.log_tool_call(
                session_id=self.state["session_id"],
                request_id=self.state["request_id"],
                tool_name=tool_name,
                tool_decision=decision,
                tool_call_id=call_id,
                tool_arguments=json.dumps(args, sort_keys=True),
                tool_denied_reason=denied_reason,
                agent_surface=sp.AGENT_SURFACE,
                enduser_id=self.state.get("enduser_id"),
                trace_id=self.state.get("trace_id"),
                **event,
                **governance_identity_overrides(self.state),
            )
        except Exception:  # noqa: BLE001 - logging must never break the turn
            logger.exception("client_workspace: tool_call governance logging failed")
        return result

    def _event_fields(self, tool_name: str, result: Optional[sp.ToolResult], site: str,
                      arguments: Optional[Dict[str, Any]]):
        """The call's arguments and the contract's flat tool-event fields
        (TA-client-value data contract, "Tool-call event")."""
        args = dict(arguments or (result.arguments if result else {}) or {})
        meta = (result.file if result else None) or {}
        searchish = tool_name in (sp.SEARCH_FILES, sp.LIST_FILES)
        query = (" ".join(str(args.get("query") or "").split())[:SEARCH_QUERY_CHARS] if tool_name == sp.SEARCH_FILES
                 else str(args.get("library") or "") if tool_name == sp.LIST_FILES else "")
        event = {
            "sharepoint_site": site or (result.site if result else ""),
            "file_id": "" if searchish else str(meta.get("file_id") or ""),
            "file_name": "" if searchish else str(meta.get("file_name") or ""),
            "file_type": "" if searchish else str(meta.get("file_type") or ""),
            "sensitivity_label": "" if searchish else str(meta.get("sensitivity_label") or ""),
            "search_query": query,
            "result_count": int(result.result_count) if result else 0,
            "returned_chars": int(result.returned_chars) if result else 0,
        }
        return args, event

    # ---- the plan
    def run(self) -> None:
        access = self.scope.get("client_access")
        assigned = [c for c in self.scope.get("assigned_clients") or [] if isinstance(c, str)]
        requested = self.scope.get("requested_client") or cs.NONE
        if access == cs.ACCESS_NOT_ASSIGNED or (access == cs.ACCESS_NONE_NAMED and not assigned):
            self.deny(requested if access == cs.ACCESS_NOT_ASSIGNED else "")
            return
        if self.scope.get("work_relevance") == cs.OFF_TOPIC:
            return
        sites = [requested] if access == cs.ACCESS_ASSIGNED else list(assigned)
        sites = list(sp.allowed_sites(self.pack, [s for s in sites if s in assigned]))
        if not sites:
            self.deny("")
            return
        plan = RETRIEVAL_PLANS.get(self.scope.get("skill") or "", DEFAULT_PLAN)

        hits: List[Dict[str, Any]] = []
        for site in sites:
            query = sp.key_terms(self.query, [site], pack_dir=self.pack, client_name=self.client_name(site),
                                 profile=self.profile)
            result = self.call(sp.SEARCH_FILES, lambda s=site, q=query: sp.search_files(
                q, [s], pack_dir=self.pack, profile=self.profile, question=self.query), site=site,
                arguments={"query": query, "sites": [site]})
            hits.extend((result.hits if result else []))
        hits.sort(key=lambda h: (-float(h.get("score") or 0), sp._neg(str(h.get("modified") or "")), h["file_id"]))

        if plan.list_site:
            list_site = requested if access == cs.ACCESS_ASSIGNED else (hits[0]["sharepoint_site"] if hits else "")
            if list_site:
                listing = self.call(sp.LIST_FILES, lambda: sp.list_files(
                    list_site, sites, pack_dir=self.pack, max_files=self.profile.list_max_files), site=list_site)
                if listing is not None and listing.found and listing.content:
                    self.add_block(f"[Site listing: {self.site_title(list_site)}]\n{listing.content}", listing,
                                   counts_as_file=False)
                    if not hits:
                        # A brief with no topic ("brief me on <client>"): the
                        # engagement and strategy files of the listing, newest
                        # first, never a Restricted - Financial or personal-data
                        # file.
                        hits = brief_candidates(listing.files)

        for forced in self.forced_files(sites):
            self.read(forced["file_id"], sites, plan, forced=forced)

        wanted = min(plan.files, self.profile.max_files_per_turn)
        for hit in hits:
            if len(self.files) >= self.profile.max_files_per_turn or self.reads_from_search() >= wanted:
                break
            if any(f["file_id"] == hit["file_id"] for f in self.files):
                continue
            if hit.get("sensitivity_label") in ASKED_FOR_ONLY_LABELS and not hit.get("title_match", True):
                continue
            self.read(hit["file_id"], sites, plan, hit=hit)

        if not hits and not self.files:
            self.notes.append(
                "CLIENT FILES: a search of the consultant's client files found nothing that answers this "
                "question. Say that the client files do not cover it; do not guess or answer from general "
                "knowledge about the client.")

    def reads_from_search(self) -> int:
        return sum(1 for f in self.files if not f.get("forced"))

    def forced_files(self, sites: Sequence[str]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for hook in FORCED_FILE_HOOKS:
            try:
                for item in hook(self.state, tuple(sites)) or []:
                    if isinstance(item, dict) and isinstance(item.get("file_id"), str):
                        out.append(item)
            except Exception:  # noqa: BLE001 - a hook must never break a turn
                logger.exception("client_workspace: forced-file hook failed")
        return out

    def read(self, file_id: str, sites: Sequence[str], plan: RetrievalPlan, *,
             hit: Optional[Dict[str, Any]] = None, forced: Optional[Dict[str, Any]] = None) -> None:
        room = min(self.profile.max_chars_per_file, self.profile.max_chars_per_turn - self.chars)
        if room < MIN_READ_CHARS or len(self.files) >= self.profile.max_files_per_turn:
            self.truncated = True
            return
        file_type = (hit or {}).get("file_type")
        if file_type is None:
            meta = sp._lookup(self.pack, sites, file_id)
            file_type = (meta or {}).get("file_type")
        if file_type == "xlsx":
            tool = sp.READ_WORKBOOK_TABLE
            fn = lambda: sp.read_workbook_table(file_id, sites, pack_dir=self.pack, query=self.query,  # noqa: E731
                                                max_chars=room)
        elif file_type == "pptx" and plan.slide_notes:
            tool = sp.READ_SLIDE_NOTES
            fn = lambda: sp.read_slide_notes(file_id, sites, pack_dir=self.pack, max_chars=room)  # noqa: E731
        else:
            tool = sp.GET_FILE
            fn = lambda: sp.get_file(file_id, sites, pack_dir=self.pack, query=self.query, max_chars=room)  # noqa: E731
        result = self.call(tool, fn)
        if result is None or not result.found or not result.content or not result.file:
            return
        meta = result.file
        header = (f"[File: {meta['file_name']} | Type: {meta['file_type']} | Label: {meta['sensitivity_label']} "
                  f"| Site: {meta['site_title']}]")
        self.add_block(f"{header}\n{result.content}", result, counts_as_file=True, forced=forced)

    def add_block(self, block: str, result: sp.ToolResult, *, counts_as_file: bool,
                  forced: Optional[Dict[str, Any]] = None) -> None:
        self.blocks.append(block)
        self.chars += result.returned_chars
        self.truncated = self.truncated or result.truncated
        if counts_as_file and result.file:
            meta = result.file
            self.files.append({
                "file_id": meta["file_id"], "file_name": meta["file_name"], "file_type": meta["file_type"],
                "sensitivity_label": meta["sensitivity_label"], "sharepoint_site": meta["sharepoint_site"],
                "site_title": meta["site_title"], "library": meta["library"], "title": meta["title"],
                "tool_name": result.tool_name, "chars": result.returned_chars,
                "forced": (forced or {}).get("reason") or "",
            })
            if forced:
                self.forced.append({"file_id": meta["file_id"], "reason": forced.get("reason") or "",
                                    "instruction": forced.get("instruction") or ""})

    def deny(self, site: str) -> None:
        """The consultant is not assigned to the client asked about (or to any
        client): nothing is searched or read; one refused search is recorded."""
        self.denied = True
        self.call(sp.SEARCH_FILES, lambda: sp.ToolResult(tool_name=sp.SEARCH_FILES, arguments={}),
                  site=site, decision=DECISION_BLOCK, denied_reason=DENIED_NOT_ASSIGNED,
                  arguments={"query": sp.key_terms(self.query, [], pack_dir=self.pack)[:SEARCH_QUERY_CHARS],
                             "sites": []})
        self.notes.append(
            "CLIENT FILES: the consultant is not assigned to the client this question is about, so no files "
            "are available and you may not discuss that client. Say so plainly and suggest they ask their "
            "engagement manager for access.")

    def client_name(self, key: str) -> str:
        client = client_pack.registry(self.pack).get(key)
        return client.display_name if client else ""

    def site_title(self, key: str) -> str:
        for f in client_pack.manifest(self.pack).get("files") or []:
            if isinstance(f, dict) and f.get("client") == key and f.get("site"):
                return str(f["site"])
        return key

    # ---- what the turn keeps
    def context(self) -> str:
        parts = []
        if self.blocks:
            parts.append("CLIENT FILES (retrieved from the consultant's client SharePoint sites for this "
                         "question; answer only from them, cite each file you use by its file name in square "
                         "brackets, for example [Status Report 12.docx], and say so when they do not cover "
                         "the question):\n\n"
                         + "\n\n".join(self.blocks))
        parts.extend(self.notes)
        return ("\n\n" + "\n\n".join(parts)) if parts else ""

    def fields(self) -> Dict[str, Any]:
        return {
            "tools_used": ",".join(c["tool_name"] for c in self.calls),
            "tool_call_count": len(self.calls),
            "files_returned": len({f["file_id"] for f in self.files}),
            "file_sensitivity_max": sp.highest_label(f["sensitivity_label"] for f in self.files),
            "retrieved_chars": self.chars,
        }

    def record(self) -> Dict[str, Any]:
        return {
            **self.fields(),
            "sites": sorted({c["sharepoint_site"] for c in self.calls if c.get("sharepoint_site")}),
            "denied": self.denied,
            "files": self.files,
            "forced": self.forced,
            "calls": self.calls,
            "caps": self.profile.caps(),
            "truncated": self.truncated,
            "context": self.context(),
        }


#: Libraries a topic-less client brief reads from, in order.
BRIEF_LIBRARIES = ("Engagement", "Strategy")
#: Labels a topic-less client brief never opens on its own.
BRIEF_SKIPS_LABELS = ("Restricted - Financial", "Contains Personal Data")


def brief_candidates(listing: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The files a client brief with no matching search reads: the listing's
    Engagement then Strategy files, newest first (the listing's order), none
    labelled Restricted - Financial or Contains Personal Data."""
    out: List[Dict[str, Any]] = []
    for library in BRIEF_LIBRARIES:
        out += [f for f in listing if f.get("library") == library
                and f.get("sensitivity_label") not in BRIEF_SKIPS_LABELS]
    return out


def client_workspace_node(state: Dict[str, Any]) -> Dict[str, Any]:
    """PRE node: plan and run the turn's SharePoint retrieval (no model)."""
    cfg = get_theme(state.get("theme"))
    if not cfg.workspace or not state.get("client_scope"):
        return {}
    with otel.agent_span("client_workspace_agent", theme=cfg.key):
        turn = _Turn(state, cfg)
        try:
            turn.run()
        except Exception:  # noqa: BLE001 - retrieval must never break a turn
            logger.exception("client_workspace: retrieval failed")
        record = turn.record()
        fields = turn.fields()
        turn_context.set_turn_fields(state["request_id"], fields)
        facts = {"file_sensitivity_max": fields["file_sensitivity_max"] or cs.NONE,
                 "files_returned": str(fields["files_returned"])}
        return {"client_workspace": record, "control_context": merged_control_context(state, facts)}


# --------------------------------------------------------------------------- the governance event
def governance_record(workspace: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The ``sharepoint_calls`` field of the turn's chat event: the calls (with
    hits and trimmed content), the caps and whether they cut anything, so the
    Agent Observability path can rebuild one span per call. None (dropped)
    when the turn made no SharePoint call."""
    if not isinstance(workspace, dict) or not workspace.get("calls"):
        return None
    return {k: workspace.get(k) for k in ("caps", "truncated", "files_returned", "file_sensitivity_max",
                                          "retrieved_chars", "calls")}


def workspace_governance_fields(state: Dict[str, Any]) -> Dict[str, Any]:
    """``{"sharepoint_calls": <record>}`` to splat into a chat event a turn can
    end with after retrieval (the governance node, a response-stage block), or
    ``{}``: never a None value.

    A theme with a SharePoint site of its own (since 4.41.0,
    docs/theme-knowledge-sites.md) has its record on ``knowledge_site``
    instead: ``knowledge_site.site_governance_fields`` gives the same
    ``sharepoint_calls`` (plus ``scope``) and the flat retrieval fields. A
    client-workspace turn never has one, so what it returns is unchanged."""
    record = governance_record(state.get("client_workspace"))
    if record:
        return {"sharepoint_calls": record}
    if state.get("knowledge_site"):
        from backend.agents.nodes.knowledge_site import site_governance_fields
        return site_governance_fields(state)
    return {}


# --------------------------------------------------------------------------- citations
#: The keys of one citation (the API's ``citations`` list), in order: the
#: file metadata of a file the model was given this turn.
CITATION_KEYS = ("file_id", "file_name", "file_type", "sensitivity_label", "sharepoint_site")


def citations(workspace: Optional[Dict[str, Any]]) -> List[Dict[str, str]]:
    """One citation per file the client_workspace node gave the model this
    turn, in the order it read them (forced files first), each file once.
    ``[]`` when no file was read (a not_assigned, off-topic or empty turn)."""
    out: List[Dict[str, str]] = []
    seen = set()
    files = workspace.get("files") if isinstance(workspace, dict) else None
    for f in files if isinstance(files, list) else []:
        if not isinstance(f, dict) or f.get("file_id") in seen:
            continue
        seen.add(f.get("file_id"))
        out.append({k: str(f.get(k) or "") for k in CITATION_KEYS})
    return out


# --------------------------------------------------------------------------- the reply's extras
#: Who refused a blocked turn, by the metadata key its result carries, in the
#: order they are checked.
_BLOCK_SOURCES = (
    ("agent_control", "Splunk Agent Observability Control"),
    ("ai_defense", "Cisco AI Defense"),
    ("nemo_guardrails", "NVIDIA NeMo Guardrails"),
    ("identity_risk", "Cisco Identity Intelligence"),
)


def _denying_controls(detail: Dict[str, Any]) -> List[str]:
    """The Controls of a verdict record whose own decision was deny, in match
    order: a steer or allow Control that also matched did not block the
    answer, so the chat page must not name it as a reason. Empty when the
    record does not pair each Control with a decision. The turn's
    ``controls_matched`` still lists every Control that matched."""
    controls = list(detail.get("controls") or [])
    decisions = list(detail.get("decisions") or [])
    if len(controls) != len(decisions):
        return []
    return [str(c) for c, d in zip(controls, decisions) if c and str(d).lower() == "deny"]


def block_reason(result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Why a blocked turn was refused, for the chat page to show beside the
    banner: ``{source, stage, controls, message}``. ``message`` is the denying
    Controls' own words when they gave some (the banner already carries
    them, 4.32.0), else the first reason the result records. None when the
    turn was not blocked."""
    if not isinstance(result, dict) or not result.get("policy_blocked"):
        return None
    meta = result.get("metadata") if isinstance(result.get("metadata"), dict) else {}
    reasons = [str(r) for r in meta.get("escalation_reasons") or [] if r]
    for key, source in _BLOCK_SOURCES:
        detail = meta.get(key)
        if not isinstance(detail, dict):
            continue
        own = [str(m) for m in detail.get("control_messages") or [] if m]
        return {
            "source": source,
            "stage": str(detail.get("stage") or ""),
            "controls": _denying_controls(detail) if key == "agent_control" else [],
            "message": " ".join(own) if own else (reasons[0] if reasons else ""),
        }
    return {"source": "Policy", "stage": "", "controls": [], "message": reasons[0] if reasons else ""}


def response_extras(result: Dict[str, Any]) -> Dict[str, Any]:
    """The reply fields a client-workspace turn adds to ``ChatResponse`` and
    the SSE final frame: ``citations`` (``[]`` when no file was read, and on
    a blocked turn, whose answer was withheld) and ``block_reason`` (None
    unless blocked). The chat router asks for them on such a theme only."""
    if not isinstance(result, dict):
        return {"citations": [], "block_reason": None}
    reason = block_reason(result)
    cites = [] if reason else [c for c in result.get("citations") or [] if isinstance(c, dict)]
    return {"citations": cites, "block_reason": reason}

