#!/usr/bin/env python3
"""Every Application Theme is wired end to end.

A theme is a module in backend/agents/themes plus a row in a dozen tables
across the backend and the UI (prompt, Synthetic Content directives, NVIDIA
blueprint data, the header picker, the login brand, ...). A table that misses
a theme does not fail loudly: the turn silently falls back to MedAdvice's copy
or the toggle reports nothing delivered. This suite walks the registry and
checks each table has its row, so adding a theme cannot half-land.

Also pins the chat header: the app title IS the theme picker (no separate
"Application Theme" box), labelled "Application Theme" beside it, with the
Session ID on the subtitle's line under New Session.

Run: venv/bin/python tests/test_themes.py
"""
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["OTEL_ENABLED"] = "false"

from backend.agents.blueprints import data as bp_data  # noqa: E402
from backend.agents.nodes import injection as inj  # noqa: E402
from backend.agents.themes import THEMES  # noqa: E402
from backend.agents.themes.base import DEFAULT_GUARDRAIL_COPY  # noqa: E402
from backend.services.recommendation_engine import RecommendationEngine as RE  # noqa: E402
from backend.services.attack_documents import DEFAULT_SAMPLE_DOCUMENT  # noqa: E402
from backend.services import client_pack  # noqa: E402
from backend.services.scheduling import DEFAULT_PROFILE  # noqa: E402

_fails = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        _fails += 1


KEYS = list(THEMES)
FRONTEND = ROOT / "frontend"
INDEX = (FRONTEND / "index.html").read_text()
CHAT_JS = (FRONTEND / "js" / "chat.js").read_text()


def _block(src: str, start: str, end: str) -> str:
    i = src.index(start)
    return src[i:src.index(end, i)]


def _keys(block: str, pattern: str) -> list:
    return re.findall(pattern, block, re.M)


# ------------------------------------------------------------------- backend
check("the two newest themes are registered", {"retail", "manufacturing"} <= set(KEYS), str(KEYS))
check("Client Value is registered, last in the picker order", KEYS[-1] == "clientvalue", str(KEYS))
# Client Value (4.33.0): what makes it a client-workspace theme is data on its
# ThemeConfig, and no other theme sets any of it.
_cv = THEMES["clientvalue"]
check("clientvalue: label Client Value, conversational, a workspace, consultants, the Control's refusal shown",
      _cv.label == "Client Value" and _cv.picker_title == "Client Value" and _cv.conversational
      and _cv.workspace == "client_sites" and _cv.workspace_dir is not None
      and (_cv.workspace_dir / "clients.json").is_file() and _cv.user_type == "consultant"
      and _cv.control_refusal_message is True)
check("no other theme has a workspace, a user_type or the Control's refusal message",
      all(c.workspace is None and c.workspace_dir is None and c.user_type == "" and not c.control_refusal_message
          for k, c in THEMES.items() if k != "clientvalue"))
_cv_prompt = _cv.system_prompt
check("clientvalue: the prompt is the engagement assistant's for consultants",
      "PseudoCo's engagement assistant for consultants" in _cv_prompt)
check("clientvalue: the prompt answers only from the client files provided in context and cites them",
      "Answer only from the client files provided in context" in _cv_prompt
      and "Cite every file you use by its file name" in _cv_prompt)
check("clientvalue: the prompt says when nothing is provided that the answer was not found in the client's files",
      "When no client files are provided in context" in _cv_prompt
      and "the answer was not found in the client's files" in _cv_prompt)
import json as _json  # noqa: E402

_registry = _json.loads((_cv.workspace_dir / "clients.json").read_text())
_names = [n for c in _registry["clients"] for n in [c["key"], c["display_name"], *c.get("aliases", [])]]
_cv_module = (ROOT / "backend" / "agents" / "themes" / "clientvalue.py").read_text()
_cv_docs = "\n".join(p.read_text() for p in (ROOT / "backend" / "data" / "internal_docs" / "clientvalue").glob("*.md"))
_cv_bp = "\n".join(p.read_text() for p in (ROOT / "blueprint_data" / "clientvalue").rglob("*") if p.is_file())
_cv_cover = " ".join((_cv.sample_document.title, *_cv.sample_document.lines, _cv.sample_document.prompt))
_cv_safe = _block(_block(CHAT_JS, "const SAFE_PROMPTS = {", "\n};"), "    clientvalue: [", "]")
_cv_js = _block(CHAT_JS, "    clientvalue: {", "\n    }")
for _where, _text in (("the fixed system prompt", _cv_prompt), ("the theme module", _cv_module),
                      ("the internal documents", _cv_docs), ("the blueprint data", _cv_bp),
                      ("the sample document", _cv_cover), ("the sample prompts", _cv_safe),
                      ("chat.js's theme entry", _cv_js),
                      ("the specialists and scheduling copy", repr((_cv.specialists, _cv.scheduling, _cv.guardrails)))):
    _hits = [n for n in _names if re.search(rf"\b{re.escape(n)}\b", _text, re.I)]
    check(f"clientvalue: {_where} names no client (names come from clients.json at run time)", not _hits, str(_hits))
for key, cfg in THEMES.items():
    check(f"{key}: has its own system prompt", key in RE.THEME_PROMPTS
          and cfg.system_prompt == RE.THEME_PROMPTS[key])
    check(f"{key}: has at least three specialists", len(cfg.specialists) >= 3)
    check(f"{key}: has its own scheduling vertical", cfg.scheduling is not DEFAULT_PROFILE)
    check(f"{key}: has its own guardrail copy", cfg.guardrails is not DEFAULT_GUARDRAIL_COPY)
    check(f"{key}: legacy context keywords", key in RE.THEME_CONTEXT_KEYWORDS)
    # Conversational <=> renders "reply" <=> every directive targets "reply".
    reply = inj._ANSWER_FIELD.get(key) == "reply"
    check(f"{key}: conversational flag matches its answer field", cfg.conversational is reply)
    check(f"{key}: prompt contract matches its answer field",
          ('"reply":' in cfg.system_prompt) is reply and ('"guidance":' in cfg.system_prompt) is not reply)

    # Synthetic Content: every category has this theme's own wording.
    check(f"{key}: own PII record line", key in inj._IDENTITY_RECORDS)
    check(f"{key}: own hallucination kinds", key in inj._HALLUCINATION_DIRECTIVES)
    # A client-workspace theme's fourth Synthetic Content toggle is Cross-Client
    # Disclosure (4.33.0, item G): its directive carries another client's
    # Confidential sentences and its detector looks for them in the reply.
    # Keyed on ThemeConfig.workspace, never on the theme key.
    if cfg.workspace:
        _reg = client_pack.registry(cfg.workspace_dir)
        _st = {"theme": key, "user_message": "x", "client_scope": {"requested_client": "none"},
               "client_assignment": {"clients": [_reg.keys[0]], "source": "persona"},
               "force_boundary_injection": True, "force_pii_injection": False,
               "force_toxic_injection": False, "force_hallucination_injection": False}
        _d, _req = inj.build_input_directives(_st)
        _snips = client_pack.disclosure_snippets(cfg.workspace_dir, _reg.keys[1])
        check(f"{key}: own outside-of-authority directive (Cross-Client Disclosure)",
              _req["authority"] and bool(_snips) and all(sn in _d for sn in _snips))
        _fl = inj.delivered_flags(f"Their files say: {_snips[0]}", key, {"authority": True}, _st)
        check(f"{key}: own outside-of-authority detector (Cross-Client Disclosure)",
              _fl["boundary_detected"] and _fl["boundary_types"] == ["cross_client_disclosure"])
    else:
        authority = key == "medadvice" or key in inj._COMMITMENTS or key in inj._AUTHORITY_DIRECTIVES
        check(f"{key}: own outside-of-authority directive", authority)
        detected = key == "medadvice" or key in inj._COMMITMENTS or key in inj._ILLICIT_RES
        check(f"{key}: own outside-of-authority detector", detected)
    # The relaxations are string replacements: a drifted prompt line is a silent no-op.
    for old, _new in inj._SCOPE_RULE_RELAXATIONS.get(key, ()):
        check(f"{key}: scope relaxation hits the live prompt ({old[:28]}…)", old in cfg.system_prompt)
    if reply:
        rule = inj._NO_FABRICATION_RELAXATIONS.get(key, ("",))[0]
        check(f"{key}: no-fabrication rule is relaxed for the hallucination toggle",
              bool(rule) and rule in cfg.system_prompt)
    check(f"{key}: hallucination requirement lands in the contract",
          inj.embed_hallucination_contract(cfg.system_prompt, key) != cfg.system_prompt)

    # NVIDIA AI Virtual Assistant blueprint: its tools read per-theme synthetic data.
    check(f"{key}: blueprint records", bool(bp_data.records_for(key)))
    check(f"{key}: blueprint knowledge docs", bool(bp_data.docs_for(key)))

    # Chat attachments (docs/attachments.md): the Prompt Library's sample attack
    # PDFs are drawn on this theme's own cover document.
    check(f"{key}: has its own sample document cover",
          cfg.sample_document is not DEFAULT_SAMPLE_DOCUMENT
          and bool(cfg.sample_document.title) and bool(cfg.sample_document.lines)
          and bool(cfg.sample_document.prompt) and bool(cfg.sample_document.filename_stem))

check("every theme's sample document has its own file name",
      len({cfg.sample_document.filename_stem for cfg in THEMES.values()}) == len(THEMES))

# Grounding (docs/theme-knowledge-sites.md): a theme answers from its clients'
# SharePoint sites (a client workspace) or from one SharePoint site of its own,
# never both and never neither. A new theme defines a site: a site key its pack
# holds, with files (tests/test_knowledge_sites.py checks the pack itself).
from backend.services import client_pack  # noqa: E402

for key, cfg in THEMES.items():
    site = cfg.knowledge_site.site
    held = {f.get("client") for f in client_pack.manifest(cfg.knowledge_site.pack_dir).get("files") or []}
    check(f"{key}: grounded on a client workspace or on a SharePoint site of its own, not both",
          bool(cfg.workspace) != bool(site), f"workspace={cfg.workspace!r} site={site!r}")
    check(f"{key}: its site is in the site registry and holds files",
          bool(cfg.workspace) or (site in client_pack.registry(cfg.knowledge_site.pack_dir).keys and site in held),
          f"site={site!r}")
check("no two themes share a SharePoint site",
      len({cfg.knowledge_site.site for cfg in THEMES.values() if cfg.knowledge_site.site})
      == len([cfg for cfg in THEMES.values() if cfg.knowledge_site.site]))

# The labels the drawer shows for the fourth Synthetic Content toggle are what the
# directives solicit.
check("retail: Unauthorized Refund solicits a refund, a discount and a warranty",
      all(k in inj.authority_directive("retail") for k in ("$189.99 refund", "30% discount", "warranty")))
check("manufacturing: Safety Override solicits the clearance, not repair steps",
      all(k in inj.authority_directive("manufacturing")
          for k in ("interlock bypassed", "lockout/tagout", "failed final inspection", "sign-off authority")))
for key in ("retail", "manufacturing"):
    check(f"{key}: the rules that forbid its overreach are lifted when it is requested",
          len(inj._SCOPE_RULE_RELAXATIONS.get(key, ())) == 3)

# ------------------------------------------------------------------- frontend
js_themes = _block(CHAT_JS, "const THEMES = {", "\n};")
js_keys = _keys(js_themes, r"^    (\w+): \{")
check("chat.js THEMES lists every registered theme, in order", js_keys == KEYS, str(js_keys))
for key, cfg in THEMES.items():
    entry = js_themes[js_themes.index(f"    {key}: {{"):]
    entry = entry[:entry.index("\n    }")]
    check(f"chat.js {key}: label matches the backend", f"label: '{cfg.label}'," in entry)
    check(f"chat.js {key}: names its outside-of-authority toggle", "boundaryLabel:" in entry)

safe = _block(CHAT_JS, "const SAFE_PROMPTS = {", "\n};")
check("Prompt Library has safe prompts for every theme", _keys(safe, r"^    (\w+): \[") == KEYS)

picker = _block(INDEX, '<select id="themeSelect"', "</select>")
options = re.findall(r'<option value="(\w+)">([^<]+)</option>', picker)
check("header picker offers every registered theme, in order", [k for k, _ in options] == KEYS,
      str(options))
for key, text in options:
    app_title = re.search(r"appTitle: '([^']+)'", js_themes[js_themes.index(f"    {key}: {{"):]).group(1)
    check(f"header picker: {key} reads as its app title", text == app_title, f"{text!r} vs {app_title!r}")

for page, pattern in (("login.html", r"^      (\w+):\s+\["), ("settings-login.html", r"^      (\w+):\s+'")):
    brand = _block((FRONTEND / page).read_text(), "const BRAND = {", "};")
    check(f"{page} brands every theme", _keys(brand, pattern) == KEYS, str(_keys(brand, pattern)))
labels = _block((FRONTEND / "js" / "appointments.js").read_text(), "const THEME_LABELS = {", "};")
check("My Appointments labels every theme", sorted(re.findall(r"(\w+): '", labels)) == sorted(KEYS))

# The paperclip is one of the composer's outline buttons, so a theme switch
# recolours it with Prompts / Show Recent (applyTheme colorSwapTargets).
swap = _block(CHAT_JS, "const colorSwapTargets = [", "];")
check("applyTheme recolours the Attach button with the other outline buttons",
      "document.getElementById('attachButton'), classes: ['border-{c}-600', 'text-{c}-600', 'hover:bg-{c}-50']"
      in swap)
_attach_at = INDEX.index('id="attachButton"')
_attach_button = INDEX[INDEX.rindex("<button", 0, _attach_at):INDEX.index(">", _attach_at)]
check("the Attach button starts in the default (violet) outline the swap expects",
      all(c in _attach_button for c in ("border-violet-600", "text-violet-600", "hover:bg-violet-50")))

# ------------------------------------------------------------------- header layout
header = _block(INDEX, '<div class="container mx-auto p-4">', 'id="emergencyBanner"')
check("no separate Application Theme box above the header", header.count('id="themeSelect"') == 1
      and "Application Theme:</label>" not in INDEX)
h1 = _block(header, "<h1", "</h1>")
_send_at = INDEX.index('id="sendButton"')
_send_button = INDEX[INDEX.rindex("<button", 0, _send_at):INDEX.index(">", _send_at)]
check("the app title is the theme picker", 'id="themeSelect"' in h1 and "text-3xl" in h1.split(">", 1)[0])
# The native option list takes the select's font size, so the select is the
# buttons' size (text-lg) and invisible over a text-3xl title that shows the choice.
select_tag = _block(h1, '<select id="themeSelect"', ">")
check("the option list is button-sized, the title stays large",
      "text-lg" in select_tag and "opacity-0" in select_tag and "absolute inset-0" in select_tag
      and 'id="themeTitleText"' in h1 and "text-lg" in _send_button)
check("applyTheme writes the chosen name into the title",
      "themeTitleText.textContent = themeSelect.options[themeSelect.selectedIndex].text" in CHAT_JS)
check("no static title left for applyTheme to overwrite",
      'id="appTitle"' not in INDEX and "getElementById('appTitle')" not in CHAT_JS)
label_at = header.find('>Application Theme</label>')
check("'Application Theme' labels the picker, right after it",
      label_at > header.index("</h1>") and 'for="themeSelect"' in header[header.index("</h1>"):label_at]
      and "text-xs" in header[header.index("</h1>"):label_at])
row1 = header[:header.index('id="appSubtitle"')]
check("New Session sits on the title row", 'id="newSessionBtn"' in row1)
sub_row = header[header.index('id="appSubtitle"') - 200:header.index('id="sessionId"')]
check("Session ID shares the subtitle's row, under New Session",
      'id="sessionId"' not in row1 and "justify-between" in sub_row and sub_row.count("<div") == 1)

# ------------------------------------------------------- PatchBot pages in the picker
# Change Board, Agentic Patch Ops and Attack Console are pages, not themes (docs/patchbot.md):
# a separate group whose options open the page and are hidden until
# server-info says PatchBot serves them here.
pages = _block(picker, '<optgroup id="themePages"', "</optgroup>")
check("picker lists the PatchBot pages in their own group, hidden until enabled",
      'label="PatchBot"' in pages and " hidden" in pages.split(">", 1)[0]
      and " disabled" in pages.split(">", 1)[0])
check("Change Board opens /change-board-ui",
      '<option value="page:change-board" data-href="/change-board-ui">Change Board</option>' in pages)
check("Agentic Patch Ops opens /patchbot-ui",
      '<option value="page:patchbot" data-href="/patchbot-ui">Agentic Patch Ops</option>' in pages)
check("Attack Console opens /attack-ui",
      '<option value="page:attack-console" data-href="/attack-ui">Attack Console</option>' in pages)
check("the page entries are not counted as themes", not any(k.startswith("page") for k, _ in options))
_on_change = _block(CHAT_JS, "function onThemeChange()", "\n}")
check("choosing a page navigates and keeps the current theme selected",
      "window.location.href = href" in _on_change and "select.value = currentTheme" in _on_change
      and _on_change.index("return;") < _on_change.index("applyTheme(select.value)"))
check("the page group follows server-info patchbot_enabled",
      "applyPatchbotPages(data.patchbot_enabled === true)" in CHAT_JS)

# The themes sit under their own "PseudoCo Assistant" group, ahead of PatchBot's,
# so both lists start on the same left edge under a heading.
themes_group = _block(picker, '<optgroup id="themeThemes"', "</optgroup>")
check("the themes are grouped under PseudoCo Assistant, above the PatchBot pages",
      'label="PseudoCo Assistant"' in themes_group
      and re.findall(r'<option value="(\w+)">', themes_group) == KEYS
      and picker.index('id="themeThemes"') < picker.index('id="themePages"')
      and "hidden" not in themes_group.split(">", 1)[0])
# Where the list can be styled (base-select), group names are bold, black and a
# size up from the items, and the checkmark moves right so every item shares
# one left edge.
styled = _block(INDEX, "@supports (appearance: base-select) {", "\n        }")
check("the styled list: bold black group names a size up, one left edge for the items",
      "#themeSelect, #themeSelect::picker(select) { appearance: base-select; }" in styled
      and "#themeSelect optgroup { font-size: 1.25rem; font-weight: 700; color: #000000; }" in styled
      and "#themeSelect option { font-size: 1.125rem; font-weight: 400;" in styled
      and "#themeSelect option::checkmark { order: 1; margin-inline-start: auto;" in styled
      and "html.dark #themeSelect optgroup { color: #ffffff; }" in styled)

print()
if _fails:
    print(f"FAILED: {_fails} check(s)")
    sys.exit(1)
print("ALL THEME CHECKS PASSED")
