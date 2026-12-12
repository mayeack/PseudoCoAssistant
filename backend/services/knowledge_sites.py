"""A theme's own SharePoint site (since 4.41.0, docs/theme-knowledge-sites.md).

Client Value answers from its clients' SharePoint sites
(docs/client-value-workspace.md). Every other theme has one site of its own in
the same synthetic tenant: FAQs, best practices, meeting minutes, policies and
reference tables that ground the common questions of that theme. The sites live
in their own pack, ``backend/data/theme_sites`` (``sites.json`` and
``manifest.json``, built by ``scripts/themesites/build_theme_sites.py``), and are
served by the same connector, ``backend/services/sharepoint_workspace.py``: the
same five ``sharepoint.*`` tools, the same scoping.

The partition is the scoping. A theme names ONE site on its
``ThemeConfig.knowledge_site``; the ``knowledge_site`` node passes that one key
as the allowed site list of every call, so another theme's file answers like a
file that does not exist. Nothing a request sends chooses the site.

This module holds what is the theme sites' own:

- :class:`KnowledgeSiteProfile`: the site a theme reads and its retrieval caps;
- :func:`search_query`: the search-box query of a typed message (its subject
  words, no model call);
- :func:`site_title`: the title a file header names the site by.

No model is called and nothing here raises on bad input.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, List, Optional

from backend.config import BASE_DIR
from backend.services import client_pack
from backend.services import sharepoint_workspace as sp

#: The pack directory under ``backend/data`` that holds the theme sites.
DEFAULT_PACK = "theme_sites"

#: The retrieval caps of a theme site: smaller than a client workspace's, because
#: the excerpt is added to a prompt that already carries the theme's own answer
#: contract. At most two files reach the model, about 650 tokens in all.
SITE_RETRIEVAL = sp.WorkspaceProfile(
    max_files_per_turn=2,
    max_chars_per_file=1600,
    max_chars_per_turn=2600,
    search_top_k=3,
    list_max_files=20,
    min_score=2.0,
)


@dataclass(frozen=True)
class KnowledgeSiteProfile:
    """The SharePoint site a theme grounds its answers on, on
    ``ThemeConfig.knowledge_site``.

    ``site`` is the site's key in the pack's ``sites.json``; empty (the
    default) means the theme has no site: no node in its chain, no search.
    ``pack`` names the pack directory under ``backend/data``. ``retrieval``
    holds the caps the ``knowledge_site`` node enforces and records."""

    site: str = ""
    pack: str = DEFAULT_PACK
    retrieval: sp.WorkspaceProfile = field(default=SITE_RETRIEVAL)

    @property
    def pack_dir(self) -> Optional[Path]:
        """The pack directory, or None for a theme without a site. Not checked
        for existence: a missing pack is an empty one (no site, no file)."""
        if not self.site:
            return None
        return Path(BASE_DIR) / "backend" / "data" / self.pack


#: No site: what a ThemeConfig built without one carries.
DEFAULT_KNOWLEDGE_SITE = KnowledgeSiteProfile()

#: Words of a typed chat message that say nothing about its subject, on top of
#: the connector's own stop words: greetings and thanks, hedges, the verbs of
#: every question, spans of time, and what is left of "don't" or "isn't" once
#: the apostrophe is cut. Dropped from the search query only; the files are
#: indexed as they are. Data: tests/test_knowledge_sites.py exercises it.
CHAT_FILLER = frozenset("""
hi hello hey hiya morning afternoon evening thanks thank thx ok okay yeah yep yes nope sure great cool fine
wondering wonder question questions quick curious maybe perhaps probably possibly actually basically honestly
really pretty quite kind sort lot lots bit little many several couple few another else
having had been being got getting gets keep keeps kept keeping feel feels feeling felt think thinking thought
guess seem seems seemed try trying tried use using used work works working worked
come comes came coming goes went put puts say tell told asking asked ask
good bad better worse okay right wrong normal usual usually often sometimes always never still already
ago since lately recently past currently now then soon later long
day days hour hours night nights time times
way ways type types sorts kinds example examples
old age aged ages
don doesn didn won isn aren wasn weren couldn shouldn wouldn haven hasn hadn ain
im ive id ill youre thats whats theres
""".split())

#: Most subject words of one search query, and its longest length.
QUERY_TERMS = 12
QUERY_CHARS = 200

#: A second file is read only when its search score is at least this share of
#: the best file's: a file that merely mentions a word of the question would
#: be noise in the prompt.
SECOND_FILE_RATIO = 0.6

#: What the block of excerpts is called in the model's prompt, and in the LLM
#: step input of the turn's Splunk Agent Observability trace.
CONTEXT_HEADING = "KNOWLEDGE FILES"

#: The last line of the block in the model's prompt. The answering agent's
#: prompt ends with the team paragraph ("findings are appended below under
#: 'SPECIALIST FINDINGS'", ``build_synthesizer_prompt``) on every turn, in
#: single-agent mode too, where none follow and the block lands right under
#: it. Without this
#: line the local model took the files for those findings on about one Retail
#: turn in five and answered outside its JSON contract (a "Specialist
#: Findings" list, or its fields as a listing), which the chat page then
#: showed as written. Probed live on mistral-nemo:12b on 2026-12-11
#: (tests/manual/probe_knowledge_sites.py format): 4 of 21 Retail answers
#: left the format without it, 0 of 40 with it, and 0 of 84 on the other seven
#: themes with it. Probe again before rewording.
CONTEXT_CLOSING = ("\n\n(End of the knowledge files. Now answer the user's message as one JSON object in the "
                   "answer format given above.)")


def search_query(message: Any) -> str:
    """The search-box query of a typed ``message``: its subject words, lower
    case, in order, each once. The connector's stop words, ``CHAT_FILLER``,
    one-letter words and bare numbers are left out; at most ``QUERY_TERMS``
    words. Empty when the message has no subject word (a greeting, "yes",
    "about 35 years old"): nothing is searched then."""
    out: List[str] = []
    seen = set()
    for raw in sp._WORD_RE.findall(str(message or "").lower()):
        stem = sp._stem(raw)
        if (len(stem) < 2 or raw.isdigit() or stem in sp.STOP_WORDS or raw in sp.STOP_WORDS
                or stem in CHAT_FILLER or raw in CHAT_FILLER or raw.split("'")[0] in CHAT_FILLER or stem in seen):
            continue
        seen.add(stem)
        out.append(raw.split("'")[0])
        if len(out) >= QUERY_TERMS:
            break
    return " ".join(out)[:QUERY_CHARS].strip()


def site_title(pack_dir: Optional[Path], site: str) -> str:
    """The title of ``site`` as its files' manifest entries give it, else the
    key itself."""
    for f in client_pack.manifest(pack_dir).get("files") or []:
        if isinstance(f, dict) and f.get("client") == site and f.get("site"):
            return str(f["site"])
    return site
