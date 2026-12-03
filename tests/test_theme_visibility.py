#!/usr/bin/env python3
"""Regression: hiding Application Themes from the chat page's picker.

The Settings page's Application Themes card (GET/PUT /api/settings/themes)
chooses which themes the header picker offers; GET /api/server-info carries the
hidden keys and chat.js applyThemeVisibility hides those options at run time.
Hiding is not gating: a hidden theme still answers the API. This pins:

  (a) registry <-> picker: every theme has one option, in registry order, whose
      text is the theme's picker_title (= chat.js appTitle); no option or the
      themes group is hard-coded hidden or disabled (hide it from Settings);
  (b) the store: overrides only, unknown key / non-bool / "nothing left shown"
      refused before anything is written, a stale key ignored, the shared
      default never mutated;
  (c) the API round-trip and server-info hidden_themes, against an in-memory
      store, so a run never touches this box's real app_settings row;
  (d) chat.js hides options in #themeThemes only, from server-info, keeps no
      visibility in localStorage and moves a browser off a hidden theme once;
  (e) the Settings page has the card and settings.js drives the endpoint.

Run:  venv/bin/python tests/test_theme_visibility.py    # exit 0 = pass
"""
import base64
import html
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from backend import settings_store  # noqa: E402
from backend.config import settings  # noqa: E402
import identity_isolation  # noqa: E402  (no real Duo / CII, whatever .env holds)

identity_isolation.isolate(settings)
from backend.agents.themes import THEMES  # noqa: E402
from test_integration_settings import _TempStore  # noqa: E402  (in-memory store, never the real row)

KEY = settings.access_key or "test-access-key"
settings.access_key = KEY
settings.prewarm_llm = False

AUTH = {"Authorization": "Basic " + base64.b64encode(f"x:{KEY}".encode()).decode()}
INDEX = (ROOT / "frontend" / "index.html").read_text()
CHAT_JS = (ROOT / "frontend" / "js" / "chat.js").read_text()
SETTINGS_HTML = (ROOT / "backend" / "pages" / "settings.html").read_text()
SETTINGS_JS = (ROOT / "frontend" / "js" / "settings.js").read_text()
ENDPOINT = "/api/settings/themes"
KEYS = list(THEMES)

_fails = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        _fails += 1


def _block(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i:text.index(end, i)]


def _fn(src: str, name: str) -> str:
    """The body of a top-level ``function name(`` in a JS file (to the next
    line that closes a top-level block)."""
    return _block(src, f"function {name}(", "\n}")


# ---------------------------------------------------------------------------
def test_registry_matches_picker() -> None:
    group = _block(INDEX, '<optgroup id="themeThemes"', "</optgroup>")
    opening = group.split(">", 1)[0]
    options = re.findall(r"<option ([^>]*)>([^<]+)</option>", group)
    keys = [re.search(r'value="([^"]+)"', attrs).group(1) for attrs, _ in options]
    check("one picker option per registered theme, in registry order", keys == KEYS, f"{keys} vs {KEYS}")
    titles = {re.search(r'value="([^"]+)"', a).group(1): html.unescape(t.strip()) for a, t in options}
    bad = {k: (titles.get(k), THEMES[k].picker_title) for k in KEYS if titles.get(k) != THEMES[k].picker_title}
    check("each option's text is the theme's picker_title (the Settings card's label)", not bad, str(bad))
    js_themes = _block(CHAT_JS, "const THEMES = {", "\n};")
    bad_js = []
    for key in KEYS:
        entry = js_themes[js_themes.index(f"    {key}: {{"):]
        m = re.search(r"appTitle: '([^']+)'", entry)
        if not m or m.group(1) != THEMES[key].picker_title:
            bad_js.append((key, m.group(1) if m else None))
    check("chat.js appTitle == picker_title for every theme", not bad_js, str(bad_js))
    check("picker_title falls back to label when app_title is empty",
          all(t.picker_title == (t.app_title or t.label) for t in THEMES.values()))
    hard = [a for a, _ in options if re.search(r"\b(hidden|disabled)\b", a)]
    check("no theme option is hard-coded hidden or disabled", not hard, str(hard))
    check("the themes group itself is never hidden or disabled in the markup",
          not re.search(r"\b(hidden|disabled)\b", opening), opening)


def test_store() -> None:
    with _TempStore() as store:
        d = settings_store.get_theme_visibility()
        check("default: every theme shown, in registry order, labelled by picker_title",
              d == {"themes": [{"key": k, "label": THEMES[k].picker_title, "visible": True} for k in KEYS]},
              str(d)[:200])
        check("default: no hidden keys", settings_store.hidden_theme_keys() == [])
        settings_store.set_theme_visibility({KEYS[1]: False, KEYS[-1]: False})
        check("hidden keys come back in picker order", settings_store.hidden_theme_keys() == [KEYS[1], KEYS[-1]])
        check("the store holds overrides only",
              store["theme_visibility"] == {KEYS[1]: False, KEYS[-1]: False}, str(store["theme_visibility"]))
        check("the shared default dict is never mutated", settings_store._DEFAULTS["theme_visibility"] == {})
        before = dict(store["theme_visibility"])
        for bad, why in (({"nosuchtheme": False}, "unknown key"), ({KEYS[0]: "no"}, "non-bool"),
                         ({k: False for k in KEYS}, "every theme hidden")):
            try:
                settings_store.set_theme_visibility(bad)
                check(f"{why} is refused", False)
            except ValueError as exc:
                check(f"{why} is refused with a reason", bool(str(exc)), str(exc))
        check("a refused change wrote nothing", store["theme_visibility"] == before, str(store["theme_visibility"]))
        rest = {k: False for k in KEYS if k not in before}
        try:
            settings_store.set_theme_visibility(rest)
            check("hiding the last shown themes on top of earlier overrides is refused", False)
        except ValueError:
            check("hiding the last shown themes on top of earlier overrides is refused", True)
        store["theme_visibility"] = {"retired_theme": False, KEYS[0]: False}
        check("a stored key that is no longer a theme is ignored",
              settings_store.hidden_theme_keys() == [KEYS[0]], str(settings_store.hidden_theme_keys()))
        store["theme_visibility"] = "garbage"
        check("a malformed stored value hides nothing", settings_store.hidden_theme_keys() == [])


def test_api_round_trip() -> None:
    from fastapi.testclient import TestClient
    from backend.main import app

    def vis(resp):
        return {t["key"]: t["visible"] for t in resp.json()["themes"]}

    target = KEYS[1]
    with _TempStore() as store, TestClient(app) as c:
        check(f"GET {ENDPOINT} -> 401 without the key", c.get(ENDPOINT).status_code == 401)
        check(f"PUT {ENDPOINT} -> 401 without the key", c.put(ENDPOINT, json={"visible": {}}).status_code == 401)
        r = c.get(ENDPOINT, headers=AUTH)
        d = r.json()
        check("GET -> 200 with themes", r.status_code == 200 and set(d) == {"themes"}, r.text[:160])
        check("GET: keys in registry order", [t["key"] for t in d["themes"]] == KEYS)
        check("GET: every theme carries key/label/visible",
              all(set(t) == {"key", "label", "visible"} for t in d["themes"]))
        check("GET: default = every theme shown", all(t["visible"] is True for t in d["themes"]))
        info = c.get("/api/server-info", headers=AUTH).json()
        check("server-info: hidden_themes is [] by default", info.get("hidden_themes") == [], str(info.get("hidden_themes")))

        r = c.put(ENDPOINT, headers=AUTH, json={"visible": {target: False}})
        check("PUT one false -> 200, that theme hidden, the others untouched",
              r.status_code == 200 and vis(r)[target] is False
              and all(v for k, v in vis(r).items() if k != target), r.text[:160])
        check("GET agrees after the PUT", vis(c.get(ENDPOINT, headers=AUTH))[target] is False)
        info = c.get("/api/server-info", headers=AUTH).json()
        check("server-info: hidden_themes names the hidden theme", info.get("hidden_themes") == [target],
              str(info.get("hidden_themes")))

        r = c.put(ENDPOINT, headers=AUTH, json={"visible": {"page:patchbot": False}})
        check("unknown key -> 422 naming it", r.status_code == 422 and "page:patchbot" in r.text, r.text[:160])
        check("non-bool -> 422", c.put(ENDPOINT, headers=AUTH, json={"visible": {KEYS[0]: "no"}}).status_code == 422)
        check("1/0 are not a visibility -> 422 (StrictBool)",
              c.put(ENDPOINT, headers=AUTH, json={"visible": {KEYS[0]: 0}}).status_code == 422)
        r = c.put(ENDPOINT, headers=AUTH, json={"visible": {k: False for k in KEYS}})
        check("hiding every theme -> 422", r.status_code == 422 and "at least one" in r.text, r.text[:160])
        check("a rejected PUT wrote nothing", store["theme_visibility"] == {target: False},
              str(store["theme_visibility"]))
        r = c.put(ENDPOINT, headers=AUTH, json={"visible": {}})
        check("{} is a no-op", r.status_code == 200 and vis(r)[target] is False)
        r = c.put(ENDPOINT, headers=AUTH, json={"visible": {target: True}})
        check("PUT true restores", r.status_code == 200 and all(vis(r).values()))
        info = c.get("/api/server-info", headers=AUTH).json()
        check("server-info: hidden_themes empty again", info.get("hidden_themes") == [])
        check("the hide/show routes stay on the room key (no Settings code needed)",
              c.put(ENDPOINT, headers=AUTH, json={"visible": {}}).status_code == 200)


def test_chat_js() -> None:
    fn = _fn(CHAT_JS, "applyThemeVisibility")
    check("chat.js: applyThemeVisibility() works on #themeThemes only",
          "getElementById('themeThemes')" in fn and "themePages" not in fn and "themeFacilitator" not in fn)
    check("chat.js: a hidden theme's option is hidden AND disabled (cannot be chosen)",
          "o.hidden = off" in fn and "o.disabled = off" in fn)
    check("chat.js: the move off a hidden theme happens once, to the first shown option",
          "_themeVisibilityApplied" in fn and "options.find(o => !o.hidden)" in fn
          and fn.index("if (_themeVisibilityApplied) return;") < fn.index("applyTheme(first.value)"))
    check("chat.js: visibility is never kept in localStorage", "localStorage" not in fn)
    early = _fn(CHAT_JS, "loadThemeVisibilityEarly")
    check("chat.js: visibility is read before the disclaimer, and the move is decided whatever the answer",
          "fetch('/api/server-info')" in early and "applyThemeVisibility(" in early
          and ".finally(() => { _themeVisibilityApplied = true; })" in early)
    boot = CHAT_JS[CHAT_JS.index("document.addEventListener('DOMContentLoaded'"):]
    check("chat.js: the page loads visibility right after restoring the saved theme",
          0 <= boot.index("applyTheme(savedTheme);") < boot.index("loadThemeVisibilityEarly();")
          < boot.index("const savedSessionId"))
    info = _fn(CHAT_JS, "refreshServerInfo")
    check("chat.js: refreshServerInfo applies server-info hidden_themes (older server = none hidden)",
          "applyThemeVisibility(Array.isArray(data.hidden_themes) ? data.hidden_themes : [])" in info)
    check("chat.js: the chat page never calls the Settings endpoint itself", ENDPOINT not in CHAT_JS)


def test_settings_page() -> None:
    check('settings.html: Application Themes card toggle (data-toggle="themes")', 'data-toggle="themes"' in SETTINGS_HTML)
    check('settings.html: collapsible body id="section-themes"', 'id="section-themes"' in SETTINGS_HTML)
    check("settings.html: list mount + status line + Save button",
          all(s in SETTINGS_HTML for s in ('id="themeVisibilityList"', 'id="themesStatus"',
                                           'onclick="saveThemeVisibility()"')))
    check("settings.html: the card sits right after Demo Controls",
          SETTINGS_HTML.index('data-toggle="controls"') < SETTINGS_HTML.index('data-toggle="themes"')
          < SETTINGS_HTML.index('data-toggle="creds"'))
    check("settings.html: no theme is named in the markup (the list comes from the API)",
          not any(f'"{k}"' in _block(SETTINGS_HTML, 'id="section-themes"', 'id="themesStatus"') for k in KEYS))
    sections = re.search(r"const SECTIONS = \[(.*?)\]", SETTINGS_JS).group(1)
    check("settings.js: 'themes' registered in SECTIONS (collapse persistence)", "'themes'" in sections)
    check(f"settings.js: GET + PUT {ENDPOINT}", SETTINGS_JS.count(f"'{ENDPOINT}'") >= 2)
    for name in ("loadThemeVisibility", "renderThemeVisibility", "saveThemeVisibility", "setThemesStatus"):
        check(f"settings.js: {name}() defined", f"function {name}(" in SETTINGS_JS)
    boot = SETTINGS_JS[SETTINGS_JS.index("document.addEventListener('DOMContentLoaded'"):]
    check("settings.js: the bootstrap loads the card", "loadThemeVisibility()" in boot)
    save = _fn(SETTINGS_JS, "saveThemeVisibility")
    check("settings.js: Save refuses to hide every theme before calling the API",
          "Keep at least one theme shown." in save
          and save.index("Keep at least one theme shown.") < save.index("api('PUT'"))
    render = _fn(SETTINGS_JS, "themeVisibilityHtml")
    check("settings.js: labels and keys are escaped", "esc(t.label)" in render and "attr(t.key)" in render)


def main() -> int:
    global _fails
    for fn in (test_registry_matches_picker, test_store, test_api_round_trip, test_chat_js, test_settings_page):
        print(f"[{fn.__name__}]")
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            _fails += 1
            print(f"  ERROR {fn.__name__}: {e!r}")
    print(f"RESULT: {'ok' if not _fails else str(_fails) + ' failed'}")
    return 1 if _fails else 0


if __name__ == "__main__":
    sys.exit(main())
