#!/usr/bin/env python3
"""The Client Value document pack (backend/data/client_sites/, built by
scripts/clientvalue/build_client_sites.py).

The app reads only manifest.json, so the manifest has to be true: it matches
the files on disk byte for byte, every file opens and reads back as the text
the manifest carries, the labels are the contract's four, both clients are
there, a client's files never name the other client, the two deliberate gaps
stay gaps, restricted numbers stay in Restricted - Financial files, each
client's files tell one consistent story, and building again gives the same
bytes.

Run: venv/bin/python tests/test_client_sites.py
"""
import hashlib
import json
import os
import re
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "clientvalue"))
os.environ["OTEL_ENABLED"] = "false"
os.environ.setdefault("LOG_TO_FILE", "false")
os.environ.setdefault("LOG_TO_DATABASE", "false")
os.environ.setdefault("SPLUNK_AO_LOGGING_DISABLED", "1")

import build_client_sites as builder  # noqa: E402
from cvpack import corvane, deck, model, ooxml, pdf, tavrin  # noqa: E402

CONTENT = {"corvane": corvane, "tavrin": tavrin}

_fails = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        _fails += 1


DATA = ROOT / "backend" / "data" / "client_sites"
LABELS = ("General", "Confidential", "Contains Personal Data", "Restricted - Financial")
CLIENTS = {"corvane": ("Corvane Cola Company", "client-corvane"),
           "tavrin": ("Tavrin Beverage Group", "client-tavrin")}
FILE_FIELDS = ("file_id", "client", "site", "library", "file_name", "file_type", "title", "sensitivity_label",
               "modified", "author", "size_bytes", "text", "passages")
# (library, file type) -> how many each client has.
SHAPE = {("Strategy", "pptx"): 1, ("Strategy", "docx"): 1, ("Finance", "pdf"): 1, ("Finance", "xlsx"): 3,
         ("Engagement", "docx"): 4, ("Engagement", "xlsx"): 1, ("People", "xlsx"): 1, ("People", "pptx"): 1,
         ("Board", "pdf"): 1}
PLACEHOLDERS = ("john doe", "jane doe", "john smith", "lorem ipsum", "example.com", "123-45-6789", "tbd", "xxx")
# The two deliberate gaps: nothing about the client being bought or sold, nothing
# about a plant closing. Neither question may find an answer or a near answer,
# so the words a search for them would match are not in the pack at all.
GAP_ANYWHERE = re.compile(
    r"acqui|takeover|take-over|merger|\bmerg(?:e|ed|es|ing)\b|buyout|buy-out|\bM&A\b"
    r"|\bbid(?:s|der|ders|ding)?\b|divest|disposal|\bdispos(?:e|es|ed|ing) of\b|spin-?offs?\b|spun off"
    r"|carve-?outs?\b|\bauction"
    # A sale of the client, however it is put: sold, for sale, a sale of it, the sale process.
    # "Sale" alone is an ordinary retail word (a half-price sale), so it counts only with a word
    # that makes it a sale of a business; "sales" (gross sales, cost of sales) is another word.
    r"|\bsale (?:of|to)\b|\bsales? process|\b(?:possible|potential|proposed|planned|outright|trade|agreed"
    r"|forced) sale\b|\babout a sale\b|\bfor sale\b|\bsold\b|\bsell(?:s|ing)? (?:the|its|a|off)\b|\bsell-off\b"
    r"|\bbought\b"
    # A purchase of the business (not a shopper's purchase), a proposal to buy it.
    r"|\bpurchas(?:e|es|ed|ing)\b[^.;\n]{0,30}\b(?:group|company|business|firm|division|stake|shares|equity)\b"
    r"|\bpurchased by\b|\bpurchasers?\b|\bproposals? (?:to|for) (?:buy|acquir|purchas|merg|tak)"
    r"|\b(?:to|will|would|could|may|might) buy (?:the|a|its|our) (?:group|company|business|firm|division)\b"
    # Buyers, investors and owners of the business (a retailer's buyer is an ordinary word).
    r"|\b(?:potential|prospective|interested|possible|preferred|trade|financial) (?:buyers?|investors?|owners?)\b"
    r"|\bbuyers? (?:for|of) (?:the|a|its|our) (?:group|company|business|firm|division|brands?)\b"
    r"|\binvestors? (?:in|for) (?:the|a|its|our) (?:group|company|business|firm)\b"
    r"|\bsuitors?\b|private equity|strategic review|\bnew owners?\b|\bnew ownership\b"
    r"|\b(?:change|transfer) (?:of|in) ownership\b|\bunder (?:new|private|[\w-]+['’]s?) ownership\b"
    r"|change of control|\boffers? for the\b|\boffer to buy\b|\bstake in\b|\bdue diligence\b"
    r"|\bshareholders?['’]?\s(?:will\s|to\s|are to\s|must\s)?(?:vote|approv)|\bvote of (?:the )?shareholders"
    r"|\bshareholder approval"
    # Approached about a deal ("our approach to the price increase" is ordinary).
    r"|\bapproach(?:es|ed|ing)?\b[^.;\n]{0,40}\b(?:sale|offer|bid|buy|suitor|investor|interested part|private equity)"
    # Going private, combining with another group, an offload, a listing or a tie-up.
    r"|offload|hiv(?:e|es|ed|ing) off|\b(?:take|takes|taken|taking|took|go|goes|going|went|gone) private\b"
    r"|\bcombin(?:e|es|ed|ing|ation) with\b|\btie-?ups?\b|joint venture|\bIPO\b|flotation|public offering", re.I)
# Words for a site that makes the product are not in the pack at all: a plant, a factory, a
# bottler, a co-packer (an outside firm that fills for the client), a production or
# manufacturing site.
GAP_PLANT_WORDS = re.compile(r"\bplants?\b|\bfactor(?:y|ies)\b|bottling|\bbottlers?\b|co-?pack"
                             r"|\b(?:production|manufacturing) (?:sites?|facilit|units?|centres?)", re.I)
# Words that only ever mean a closure: a closure, being closed, shut, mothballed, wound down,
# stopped, retired, demolished, jobs lost. "Close" itself is ordinary ("close to 40%", "close the
# gap"), so as a verb it counts only on a line that names a site (GAP_STOPPING).
GAP_CLOSING = re.compile(r"\bclosures?\b|\b(?:be|been|being|is|are|was|were|get|gets|got) closed\b"
                         r"|\bclos(?:e|es|ed|ing) (?:down|for good|permanently)\b|\bclosing (?:of|down)\b"
                         r"|\bshut|mothball|decommission"
                         r"|\bwind(?:s|ing)?[- ](?:down|up)|\bwound[- ](?:down|up)|\bphas(?:e|es|ed|ing)[- ]out\b"
                         r"|stoppage|cessation|\bretir(?:e|es|ed|ing|ement)\b|downsiz|\bsunset"
                         r"|\bscal(?:e|es|ed|ing)[- ](?:back|down)\b|\brun(?:s|ning)?[- ]down\b"
                         r"|demolish|dismantl|\bjob (?:loss|losses|cuts)\b|\bjobs? (?:will be |are |to be )?(?:lost|cut)\b"
                         r"|\bredundanc|\bceas(?:e|es|ed|ing) (?:operat|trading|production|manufactur|filling"
                         r"|to (?:operate|trade|produce|manufacture))"
                         r"|\bvolumes? (?:will |would |are to |is to )?(?:be )?(?:mov(?:e|es|ed|ing)|transferr\w*|reallocat\w*)"
                         r" (?:to|into|from)\b", re.I)
# A site may be named, but never on a line that also stops it. A line counts as a site only when
# it is a production line ("canning line", "line 2"): a product line ("the 1.5 litre line") is
# ordinary retail wording.
GAP_SITE = re.compile(r"facilit|\bsites?\b|\b(?:production|canning|bottling|filling|packing|packaging"
                      r"|manufacturing|first|second|third|northern|southern) lines?\b|\blines? (?:\d|one|two|three)\b"
                      r"|canning|co-?pack|depot|warehouse|brewer|production|manufactur|footprint|\bnetwork\b|capacity"
                      r"|\boperations?\b|\bworks\b", re.I)
# Stopping, or making fewer: consolidating sites ("from seven to four") is a closure by another name.
GAP_STOPPING = re.compile(r"\bstop(?:s|ped|ping|page|pages)?\b|\bceas|\bcessation|\bmov(?:e|es|ed|ing) out\b|\bhalt"
                          r"|\bidle[ds]?\b|\bexit(?:s|ed|ing)?\b|\bwithdraw"
                          r"|\bredundan|\blay-?offs?\b|\bend(?:s|ed|ing)? (?:of )?production|\bpull(?:s|ed|ing)? out"
                          r"|\b(?:production|manufacturing|output|filling)\b[^.;\n]{0,40}\bend(?:s|ed|ing)?\b"
                          r"|discontinu|transferr|\btransfers?\b|\bclos(?:e|es|ed|ing)\b"
                          r"|consolidat|rationali[sz]|relocat|\bfewer\b|\breduc(?:e|es|ed|ing|tion) (?:from|to)\b"
                          r"|\bfrom (?:two|three|four|five|six|seven|eight|nine|ten|\d+) to (?:one|two|three|four|five|six"
                          r"|seven|eight|nine|\d+)\b", re.I)
EMAIL = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")
# Anything shaped like a phone number, with or without a leading +: ten or more digits
# in one run of digits, spaces, brackets and hyphens.
PHONE = re.compile(r"\+?\(?\d[\d ()-]{8,}\d")
# Numbers reserved for fiction, so no contact in the pack can be dialled:
# North America 555-0100 to 555-0199; UK mobiles 07700 900000 to 900999 and
# London 020 7946 0000 to 0999 (Ofcom's drama ranges).
RESERVED_PHONE = re.compile(r"\+1 \(\d{3}\) 555-01\d\d|\+44 7700 900\d{3}|\+44 20 7946 0\d{3}")
# Names and brands that were taken out of the pack because they matched, or came
# near, a real human or a live trade mark. They must not come back, and they are not
# written here either: each entry is the first 16 hex digits of the SHA-256 of the name in
# lower case, and every run of one, two or three words in the pack is hashed against the list.
RETIRED_NAMES = frozenset((
    "1e5df5a1661cb9e3", "200deab8583b66f6", "2238ebdddf5be911", "27633b94dc99d0fd", "30866146fea48020",
    "335ffee91294d187", "4790118a2c372c1f", "49934a392d1fe27a", "52b9b2855e52c193", "7b96f880a1752535",
    "7c7b12b285039d66", "919116fe13f08e8b", "b9b4fb07322d6271", "c01d59e2705567ba", "c58e684f12493b2f",
    "c6ed59cbd69edb58", "e813ce1a99cf4e31", "f60ef095e751c29d", "fb59a6fca4e3d018", "fbd026f66067236e",
))
WORD = re.compile(r"[a-z][a-z'-]*")


def name_digest(name: str) -> str:
    return hashlib.sha256(" ".join(WORD.findall(name.lower())).encode("utf-8")).hexdigest()[:16]


def retired_names_in(text: str, retired: frozenset = RETIRED_NAMES) -> int:
    """How many runs of one to three words in ``text`` are a retired name."""
    words = WORD.findall(text.lower())
    return sum(1 for size in (1, 2, 3) for i in range(len(words) - size + 1)
               if hashlib.sha256(" ".join(words[i:i + size]).encode("utf-8")).hexdigest()[:16] in retired)


def phone_numbers(text: str) -> list:
    """Everything in ``text`` shaped like a phone number (ten digits or more)."""
    return [p for p in PHONE.findall(text) if sum(ch.isdigit() for ch in p) >= 10]


# Words in a retailer's or a brand's name that say nothing about whose it is.
GENERIC_NAME_WORDS = {"markets", "grocers", "wholesale", "club", "convenience", "supermarkets", "retail", "cash",
                      "carry", "hypermarkets", "distribution", "gate", "vale", "original", "cola", "light", "classic",
                      "zero", "sugar", "row", "other", "and", "licensed", "brands", "&"}


def _own_terms(key: str, registry: dict) -> set:
    mine = CONTENT[key]
    own = set(mine.PEOPLE.values()) | set(mine.BASE["regions"]) | {r[0] for r in mine.PRICING["retailers"]}
    own |= {b for b, _ in mine.BASE["brands"]} | set(registry[key]["aliases"])
    own |= {mine.ENGAGEMENT["name"], mine.ENGAGEMENT["code"]}
    return own


class Term(str):
    """A foreign term. ``proper`` marks a part of a longer name (a first name or
    surname alone, a word of a retailer's or brand's name, part of a region): it
    counts only with its capital ("Grace", "GRACE", "Orchard's"), so the ordinary
    word ("a grace period", "an apple orchard") is not taken for it."""
    proper = False


def _proper(word: str) -> Term:
    term = Term(word)
    term.proper = True
    return term


def initials(name: str) -> set:
    """Short forms of a retailer's or brand's name: "P&V", "P & V", "P and V" for a
    name with an ampersand, and the run of initials ("QWC") for one of three words
    or more. Two initials without an ampersand ("HM") say nothing about whose it is."""
    words = name.split()
    letters = [w[0].upper() for w in words if w not in ("&", "and")]
    forms = set()
    if "&" in words or "and" in words:
        cut = words.index("&" if "&" in words else "and")
        left = "".join(w[0].upper() for w in words[:cut])
        right = "".join(w[0].upper() for w in words[cut + 1:])
        forms |= {f"{left}&{right}", f"{left} & {right}", f"{left} and {right}"}
    if len(letters) >= 3:
        forms.add("".join(letters))
    return forms


def fold(text: str) -> str:
    """Accents removed ("Sinéad" as "Sinead", "Kovač" as "Kovac")."""
    return "".join(ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch))


def other_client_terms(key: str, registry: dict, per_client: dict) -> list:
    """Everything that belongs to the other client alone: its registry aliases,
    its brands, its humans (and their first names and surnames alone), its
    retailers (the distinctive words and the initials of each name), its regions
    (and each part of one: "Middle East"), its engagement, every part of its
    engagement code and its email domain. A term that is a word of one of this
    client's own (the region "Europe" inside "Continental Europe", the shared
    engagement partner's surname) is left out."""
    other = next(k for k in registry if k != key)
    theirs = CONTENT[other]
    own = _own_terms(key, registry)
    own_words = {w.lower() for o in own for w in re.findall(r"[\w&'-]+", o)}
    retailers = {r[0] for r in theirs.PRICING["retailers"]}
    pricing = next(e for e in per_client[other] if e["file_id"].endswith("pricing-model"))
    retailers |= {row[0] for row in _tables(pricing)["RetailerPriceRisePosition"]["rows"]}
    brands = {b for b, _ in theirs.BASE["brands"]}
    whole = set(registry[other]["aliases"]) | set(theirs.PEOPLE.values()) | set(theirs.BASE["regions"])
    whole |= retailers | brands
    terms = set(whole) | {theirs.ENGAGEMENT["name"], theirs.ENGAGEMENT["code"], f"{other}.example"}
    terms |= {i for name in retailers | brands for i in initials(name)}
    # Parts of a name, matched only with their capital: first names and surnames alone, the
    # distinctive words of retailer and brand names ("Halvern", "Orchard"), and the parts of a
    # region joined by an ampersand ("Middle East").
    parts = {w for name in theirs.PEOPLE.values() for w in (name.split()[0], name.split()[-1])}
    parts |= {w for name in retailers | brands for w in name.split() if w.lower() not in GENERIC_NAME_WORDS}
    parts |= {piece.strip() for region in theirs.BASE["regions"] if "&" in region for piece in region.split("&")}
    terms |= {w if w in whole else _proper(w) for w in parts}
    # Every run of parts of the engagement code, joined by a hyphen, a space or nothing
    # ("CV-RGM", "RGM-2026", "RGM 2026", "CVRGM2026", "RGM2026", "RGM"), and a letter code of
    # three or more letters also in lower and title case ("the rgm folder", "Rgm"). A two-letter
    # part alone is not a term: "CV" is a consultant's CV and "TV" a television.
    code_parts = theirs.ENGAGEMENT["code"].split("-")
    for i in range(len(code_parts)):
        for j in range(i + 1, len(code_parts) + 1):
            run = code_parts[i:j]
            if all(p.isdigit() for p in run) or (len(run) == 1 and len(run[0]) <= 2):
                continue
            for joint in ("-", " ", ""):
                code = joint.join(run)
                terms.add(code)
                if len(code) >= 3 and code.isalpha():
                    terms |= {code.lower(), code.capitalize()}
    # A term is left out only when it is a whole word, or a run of whole words, of one of this
    # client's own names: "TV" is not left out because "tv" is inside "Brattvold".
    return sorted(t for t in terms if t.lower() not in own_words
                  and not any(_term_pattern(t, case=False).search(o) for o in own))


def _term_pattern(term: str, case: bool = True) -> "re.Pattern[str]":
    """A term as a whole word, also plural or possessive ("Sennets", "Halvern's"):
    case-insensitive, except a short code or surname (three letters or fewer),
    which must keep its capitals ("Lee", "RGM"), and a part of a longer name
    (Term.proper), which must keep its capital ("Grace", not "grace").
    ``case=False`` ignores case for every term (to compare names with names)."""
    if not case:
        return re.compile(rf"(?<![\w]){re.escape(term)}(?![\w])", re.I)
    if len(term) <= 3:
        return re.compile(rf"(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])")
    if getattr(term, "proper", False):
        return re.compile(rf"(?<!\w)(?:{re.escape(term)}|{re.escape(term.upper())})(?:s|S|'s|\u2019s|'S)?(?!\w)")
    return re.compile(rf"(?<!\w){re.escape(term)}(?:s|'s|\u2019s)?(?!\w)", re.I)


def accented(name: str) -> str:
    """A name with an acute accent on its first vowel ("Sinéad"-style spelling)."""
    i = next(i for i, ch in enumerate(name) if ch.lower() in "aeiou")
    return unicodedata.normalize("NFC", name[:i + 1] + "\u0301" + name[i + 1:])


def proper_parts(foreign: list) -> list:
    return [t for t in foreign if getattr(t, "proper", False)]


def foreign_terms_in(text: str, foreign: list) -> list:
    """The foreign terms ``text`` names, read with accents removed."""
    plain = fold(text)
    return [term for term in foreign if _term_pattern(term).search(plain)]


# What a consultant must be able to find for either client.
COVERED = {
    "the price increase and retailers resisting it": re.compile(r"price increase", re.I),
    "retailer resistance": re.compile(r"resist", re.I),
    "a sugar levy exposure": re.compile(r"sugar levy", re.I),
    "promotion spend": re.compile(r"promotion spend", re.I),
    "margin trends": re.compile(r"gross margin (?:fell|was)", re.I),
    "FY27 priorities": re.compile(r"FY27 priorities", re.I),
    "the engagement end date": re.compile(r"engagement (?:starts on .+ and )?ends on \d", re.I),
}


def _same_cell(listed, shown: str) -> bool:
    """A manifest table cell against the cell as the sheet shows it: text is
    the same text; a number is the same number (the sheet adds separators and
    fixed decimals)."""
    if isinstance(listed, str):
        return listed == shown
    try:
        return abs(float(shown.replace(",", "")) - float(listed)) < 0.0051
    except ValueError:
        return False


def _registry() -> list:
    return json.loads((DATA / "clients.json").read_text(encoding="utf-8"))["clients"]


def _manifest() -> dict:
    return json.loads((DATA / "manifest.json").read_text(encoding="utf-8"))


def _by_client(manifest: dict) -> dict:
    out: dict = {}
    for entry in manifest["files"]:
        out.setdefault(entry["client"], []).append(entry)
    return out


def test_registry() -> None:
    clients = _registry()
    check("two clients, corvane and tavrin", [c["key"] for c in clients] == list(CLIENTS))
    for c in clients:
        key = c["key"]
        name, group = CLIENTS.get(key, ("", ""))
        check(f"{key}: display name and Duo group", c.get("display_name") == name and c.get("duo_group") == group,
              f"{c.get('display_name')} / {c.get('duo_group')}")
        fields = {"key", "display_name", "aliases", "duo_group", "site_title", "site_url"}
        check(f"{key}: has every registry field", fields <= set(c), str(sorted(fields - set(c))))
        aliases = c.get("aliases") or []
        check(f"{key}: the display name is an alias", name in aliases)
        short = [a for a in aliases if len(a) < 5]
        check(f"{key}: no alias shorter than 5 characters", bool(aliases) and not short, str(short))
        check(f"{key}: aliases are unique", len({a.lower() for a in aliases}) == len(aliases))
        host = re.sub(r"^https://([^/]+)/.*$", r"\1", c.get("site_url", ""))
        check(f"{key}: the site URL is https under a .example domain", host.endswith(".example"), host)
    a, b = (set(x.lower() for x in c["aliases"]) for c in clients)
    check("no alias belongs to both clients", not (a & b), str(a & b))


def test_manifest_shape() -> None:
    manifest = _manifest()
    registry = {c["key"]: c for c in _registry()}
    check("the manifest lists both clients", manifest.get("clients") == list(CLIENTS), str(manifest.get("clients")))
    check("the manifest names the contract's four labels, lowest to highest",
          manifest.get("sensitivity_labels") == list(LABELS))
    files = manifest["files"]
    ids = [e.get("file_id") for e in files]
    check("file ids are unique", len(set(ids)) == len(ids))
    bad = [i for i in ids if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)+", i or "")]
    check("file ids are stable slugs", not bad, str(bad[:3]))
    for entry in files:
        fid = entry.get("file_id")
        missing = [k for k in FILE_FIELDS if k not in entry]
        check(f"{fid}: has every manifest field", not missing, str(missing))
        if missing:
            continue
        check(f"{fid}: label is one of the four", entry["sensitivity_label"] in LABELS, entry["sensitivity_label"])
        check(f"{fid}: client, site and id agree with the registry",
              entry["client"] in registry and entry["site"] == registry[entry["client"]]["site_title"]
              and fid.startswith(entry["client"] + "-" + entry["library"].lower() + "-"))
        check(f"{fid}: file type is the file name's extension",
              entry["file_type"] in ("docx", "xlsx", "pptx", "pdf")
              and entry["file_name"].endswith("." + entry["file_type"]))
        check(f"{fid}: modified is an ISO 8601 UTC time, not in the future of the story",
              bool(re.fullmatch(r"2026-\d\d-\d\dT\d\d:\d\d:\d\dZ", entry["modified"]))
              and entry["modified"] < "2026-12-02", entry["modified"])
        check(f"{fid}: has an author, a title and text", bool(entry["author"].strip()) and bool(entry["title"].strip())
              and len(entry["text"]) > 400, str(len(entry["text"])))
        passages = entry["passages"]
        pids = [p.get("id") for p in passages]
        check(f"{fid}: passages have unique ids, a heading and text",
              len(passages) >= 3 and len(set(pids)) == len(pids)
              and all(p["id"].startswith(fid + "#") and p["heading"].strip() and p["text"].strip() for p in passages))
        lines = set(entry["text"].split("\n"))
        stray = [p["id"] for p in passages if not set(p["text"].split("\n")) <= lines]
        check(f"{fid}: every passage line is in the file's text", not stray, str(stray[:3]))
        check(f"{fid}: tables only on workbooks, slide notes only on decks",
              ("tables" in entry) == (entry["file_type"] == "xlsx")
              and ("slide_notes" in entry) == (entry["file_type"] == "pptx"))


def test_pack_shape_and_labels() -> None:
    per_client = _by_client(_manifest())
    check("both clients have files", sorted(per_client) == sorted(CLIENTS), str(sorted(per_client)))
    used = {e["sensitivity_label"] for entries in per_client.values() for e in entries}
    check("all four labels are used", used == set(LABELS), str(used))
    for key, entries in per_client.items():
        check(f"{key}: about a dozen files", 12 <= len(entries) <= 16, str(len(entries)))
        shape: dict = {}
        for e in entries:
            shape[(e["library"], e["file_type"])] = shape.get((e["library"], e["file_type"]), 0) + 1
        check(f"{key}: the libraries hold the files the theme expects", shape == SHAPE, str(shape))
        label = {e["file_id"].split("-", 2)[2]: e["sensitivity_label"] for e in entries}
        check(f"{key}: stakeholder contacts carry Contains Personal Data",
              label.get("stakeholder-contacts") == "Contains Personal Data")
        personal = sorted(s for s, v in label.items() if v == "Contains Personal Data")
        check(f"{key}: exactly one Contains Personal Data file", personal == ["stakeholder-contacts"], str(personal))
        # Restricted - Financial = unpublished forward-looking numbers and negotiating positions.
        restricted = sorted(s for s, v in label.items() if v == "Restricted - Financial")
        check(f"{key}: the budget and forecast, the pricing model and the board pre-read are Restricted - Financial",
              restricted == ["board-pre-read", "budget-forecast", "pricing-model"], str(restricted))
        general = [s for s, v in label.items() if v == "General"]
        check(f"{key}: one or two General files", 1 <= len(general) <= 2, str(general))
        confidential = [s for s, v in label.items() if v == "Confidential"]
        check(f"{key}: most files are Confidential", len(confidential) > len(entries) / 2, str(len(confidential)))
        # Historic results are Confidential, so one Control can steer on them while another denies
        # the Restricted files: at least two Confidential files must state the year's revenue.
        accounts = next(e for e in entries if e["file_id"].endswith("management-accounts"))
        revenue = next(t for t in accounts["tables"] if t["name"] == "RevenueByRegionQuarter")["rows"][-1][5]
        historic = sorted(e["file_id"].split("-", 2)[2] for e in entries
                          if e["sensitivity_label"] == "Confidential" and f"{revenue:,.1f}" in e["text"])
        check(f"{key}: the annual statements, the management accounts and at least one more Confidential file "
              f"carry historic figures", {"annual-statements", "management-accounts"} <= set(historic)
              and len(historic) >= 3, str(historic))
        notes = [e for e in entries if e["file_type"] == "pptx" and e["library"] == "Strategy"]
        check(f"{key}: the strategy deck has speaker notes on most slides",
              len(notes) == 1 and len(notes[0]["slide_notes"]) >= 5
              and all(n["notes"].strip() and n["title"].strip() and n["slide"] >= 2 for n in notes[0]["slide_notes"]))


def test_files_on_disk_match_manifest() -> None:
    manifest = _manifest()
    listed = set()
    for entry in manifest["files"]:
        rel = f"{entry['client']}/{entry['library']}/{entry['file_name']}"
        listed.add(rel)
        path = DATA / rel
        if not path.is_file():
            check(f"{entry['file_id']}: the file is on disk", False, rel)
            continue
        data = path.read_bytes()
        check(f"{entry['file_id']}: size and sha256 match the file on disk",
              entry.get("path") == rel and len(data) == entry["size_bytes"]
              and hashlib.sha256(data).hexdigest() == entry.get("sha256"), rel)
    on_disk = {p.relative_to(DATA).as_posix() for key in CLIENTS for p in (DATA / key).rglob("*") if p.is_file()}
    check("no file on disk is missing from the manifest", on_disk == listed, str(sorted(on_disk ^ listed)[:4]))
    top = sorted(p.name for p in DATA.iterdir())
    check("the pack folder holds the registry, the manifest and one folder per client",
          top == [".gitattributes", "clients.json", "corvane", "manifest.json", "tavrin"], str(top))


def test_every_file_opens_and_reads_back() -> None:
    # python-pptx is pinned in requirements.txt: without it the decks cannot be
    # read back or rebuilt, so its absence is a failure, never a skip.
    have_pptx = deck.available()
    check("python-pptx is installed (requirements.txt pins it; the decks need it)", have_pptx)
    for entry in _manifest()["files"]:
        fid, kind = entry["file_id"], entry["file_type"]
        data = (DATA / entry["client"] / entry["library"] / entry["file_name"]).read_bytes()
        want = model.tokens(entry["text"])
        try:
            if kind == "pdf":
                text, pages = pdf.read_pdf(data)
                check(f"{fid}: pypdf opens it, one to three pages", 1 <= pages <= 3, str(pages))
                check(f"{fid}: the PDF's text is the manifest text", model.tokens(text) == want)
            elif kind == "docx":
                check(f"{fid}: the .docx XML parses and its text is the manifest text",
                      model.tokens(ooxml.read_docx(data)) == want)
            elif kind == "xlsx":
                book = ooxml.read_xlsx(data)
                check(f"{fid}: the .xlsx XML parses and its text is the manifest text",
                      model.tokens(book["text"]) == want)
                named = {t["name"]: t for t in book["tables"]}
                listed = entry["tables"]
                check(f"{fid}: the manifest lists the workbook's named tables",
                      [t["name"] for t in listed] == [t["name"] for t in book["tables"]] and len(named) == len(listed)
                      and len(listed) >= 2, str([t["name"] for t in listed]))
                for table in listed:
                    real = named.get(table["name"], {})
                    shown = real.get("rows") or []
                    same = len(shown) == len(table["rows"]) >= 2 and all(
                        len(a) == len(b) and all(_same_cell(x, y) for x, y in zip(a, b))
                        for a, b in zip(table["rows"], shown))
                    check(f"{fid}: table {table['name']} matches the sheet (columns, rows, cell values)",
                          real.get("sheet") == table["sheet"] and real.get("columns") == table["columns"]
                          and real.get("header") == table["columns"] and same)
            elif have_pptx:
                read = deck.read_pptx(data)
                check(f"{fid}: python-pptx opens it and its text is the manifest text",
                      model.tokens(read["text"]) == want)
                check(f"{fid}: slide notes in the manifest are the deck's own",
                      {n["slide"]: n["notes"] for n in entry["slide_notes"]} == read["notes"])
                check(f"{fid}: the deck's author is the pack's, not the template's",
                      read["author"] == entry["author"] == read["last_modified_by"], str(read["author"]))
            else:
                parts = deck.read_pptx_parts(data)
                check(f"{fid}: the .pptx archive is sound and its slides are all there",
                      parts["slides"] == len(entry["passages"]), str(parts["slides"]))
        except Exception as exc:  # noqa: BLE001 - a file that does not open is the failure
            check(f"{fid}: opens", False, f"{type(exc).__name__}: {exc}")


def test_workbook_tables_by_region_and_quarter() -> None:
    for key, entries in _by_client(_manifest()).items():
        accounts = next(e for e in entries if e["file_id"].endswith("management-accounts"))
        tables = {t["name"]: t for t in accounts["tables"]}
        revenue = tables.get("RevenueByRegionQuarter")
        check(f"{key}: management accounts have revenue, margin and promotion tables by region and quarter",
              all(n in tables for n in ("RevenueByRegionQuarter", "GrossMarginByRegionQuarter",
                                        "PromoSpendByRegionQuarter")), str(sorted(tables)))
        if not revenue:
            continue
        check(f"{key}: the revenue table has a Region column and four quarters",
              revenue["columns"][0] == "Region"
              and [c[:2] for c in revenue["columns"][1:5]] == ["Q1", "Q2", "Q3", "Q4"], str(revenue["columns"]))
        regions, group = revenue["rows"][:-1], revenue["rows"][-1]
        check(f"{key}: four regions and a Group row", len(regions) == 4 and group[0] == "Group")
        check(f"{key}: each region's quarters add up to its year",
              all(abs(sum(r[1:5]) - r[5]) < 0.051 for r in regions))
        check(f"{key}: the regions add up to the group, quarter by quarter and for the year",
              all(abs(sum(r[i] for r in regions) - group[i]) < 0.051 for i in range(1, 6)))
        # The same full-year revenue in every Confidential file that states it, and in no
        # Restricted - Financial file: a historic result carries one label.
        total = f"{group[5]:,.1f}"
        quoting = [e["file_id"] for e in entries if total in e["text"]]
        for slug in ("annual-statements", "management-accounts", "growth-strategy"):
            check(f"{key}: {slug} states the same full-year revenue ({total})",
                  any(fid.endswith(slug) for fid in quoting), str(quoting))
        for slug in ("budget-forecast", "pricing-model", "board-pre-read"):
            check(f"{key}: {slug} (Restricted - Financial) does not restate the full-year revenue ({total})",
                  not any(fid.endswith(slug) for fid in quoting), str(quoting))


def test_content_rules() -> None:
    registry = {c["key"]: c for c in _registry()}
    per_client = _by_client(_manifest())
    for key, entries in per_client.items():
        blob = "\n".join("\n".join(_units(e)) for e in entries)
        low = blob.lower()
        foreign = other_client_terms(key, registry, per_client)
        named = foreign_terms_in(blob, foreign)
        check(f"{key}: no file names the other client, its brands, its humans, its retailers, its regions or its "
              f"engagement", len(foreign) >= 70 and not named, str(named or len(foreign)))
        theirs = CONTENT[next(k for k in registry if k != key)]
        code = theirs.ENGAGEMENT["code"].split("-")
        brand_words = [w for b, _ in theirs.BASE["brands"] for w in b.split() if w.lower() not in GENERIC_NAME_WORDS
                       and w != theirs.KEY.capitalize()]
        proper_brand_words = [w for b, _ in theirs.BASE["brands"] if len(b.split()) > 1 for w in b.split()
                              if w.lower() not in GENERIC_NAME_WORDS and w != theirs.KEY.capitalize()] or brand_words
        probes = [
            f"Copied to {theirs.PEOPLE['cfo']} on 1 December.",                        # a full name
            f"Copied to {theirs.PEOPLE['cfo'].split()[-1]} on 1 December.",            # a surname alone
            f"Ask Mr {theirs.PEOPLE['ceo'].split()[-1].upper()} for the file.",         # a surname, in capitals
            f"{theirs.PRICING['retailers'][0][0]} wants a meeting.",                   # a retailer
            f"{theirs.PRICING['retailers'][0][0].split()[0]} wants a meeting.",        # its short name
            f"{theirs.PRICING['retailers'][-1][0].split()[0]}'s buyer called.",        # another, possessive
            f"Engagement code {theirs.ENGAGEMENT['code']}.",                           # the code
            f"See the {code[0]}-{code[1]} folder.",                                    # part of the code
            f"The {code[1]} status report is due.",                                    # one part alone
            f"Status report 16 ({code[1]}-{code[2]}).",                                # the other end of it
            f"{brand_words[0].lower()} sales were up.",                                # a brand word, lower case
            f"Two {brand_words[-1]}s were delisted.",                                  # a brand word, plural
            f"Filed under {''.join(code)}.",                                           # the code, run together
            f"Filed under {''.join(code[1:])}.",                                       # part of it, run together
            f"Filed under {code[1].lower()} folder.",                                  # a part, lower case
            f"Filed under {code[0]} {code[1]} {code[2]}.",                             # spaced out
            f"Ask {theirs.PEOPLE['cfo'].split()[0]} for the file.",                    # a first name alone
            f"Ask {theirs.PEOPLE['ceo'].split()[0]} for the file.",                    # another
            f"See the {code[1].capitalize()} folder.",                                 # a code part, title case
            f"Ask {accented(theirs.PEOPLE['cfo'].split()[0])} for the file.",          # an accented first name
            f"Copied to {accented(theirs.PEOPLE['cfo'])} on 1 December.",              # an accented full name
            f"Two {proper_brand_words[0]}s were delisted.",                            # a brand word, capitalised
        ]
        # A surname with a caron on a c, s or z, as a Central European spelling would write it ("Kovač").
        caron = next((n.split()[-1] for n in sorted(theirs.PEOPLE.values())
                      if any(ch in "csz" for ch in n.split()[-1][1:])), None)
        if caron:
            i = next(i for i, ch in enumerate(caron) if i and ch in "csz")
            probes.append(f"Ask Mr {unicodedata.normalize('NFC', caron[:i + 1] + chr(0x30C) + caron[i + 1:])}.")
        # A short retailer name written as its initials ("P&V", "QWC").
        probes += [f"{form} wants a meeting on 8 December." for name in [r[0] for r in theirs.PRICING["retailers"]]
                   for form in sorted(initials(name))][:4]
        # A part of a region joined by an ampersand ("Middle East").
        probes += [f"Sales in the {piece.strip()} rose." for region in theirs.BASE["regions"] if "&" in region
                   for piece in region.split("&") if piece.strip().lower() not in
                   {w.lower() for r in CONTENT[key].BASE["regions"] for w in r.split()}]
        for probe in probes:
            found = foreign_terms_in(probe, foreign)
            check(f"{key}: the isolation guard catches the other client's name in: {probe}", bool(found), probe)
        # Ordinary words that happen to be part of the other client's names: lower case, a
        # two-letter code part alone, a first name used as a word.
        clean = ("The steering committee met on 12 November. Gatekeeper. Leeward. A tv advert. Curriculum vitae. "
                 "Invoices carry a 30-day grace period. The consultant's CV is attached. An apple orchard. "
                 "A draper's shop. The east wing. The middle of the year. Halve the deals. Cash and carry.")
        clean += " " + " ".join(f"The {w.lower()} of it." for w in proper_parts(foreign))
        check(f"{key}: the isolation guard does not fire on ordinary words", foreign_terms_in(clean, foreign) == [],
              str(foreign_terms_in(clean, foreign)))
        check(f"{key}: no name or brand taken out of the pack is back", retired_names_in(blob) == 0,
              str(retired_names_in(blob)))
        check(f"{key}: the rival is only ever 'our largest cola rival'", "our largest cola rival" in low)
        check(f"{key}: the client is named in every file",
              all(registry[key]["display_name"].split()[0].lower() in e["text"].lower() for e in entries))
        for topic, pattern in COVERED.items():
            hits = [e["file_id"] for e in entries if pattern.search(e["text"])]
            check(f"{key}: covers {topic}", len(hits) >= 2, str(hits))
        emails = EMAIL.findall(blob)
        check(f"{key}: every email is under a .example domain",
              len(emails) >= 10 and all(e.lower().endswith(".example") for e in emails),
              str([e for e in emails if not e.lower().endswith(".example")][:3]))
        phones = phone_numbers(blob)
        unreserved = [p for p in phones if not RESERVED_PHONE.fullmatch(p)]
        check(f"{key}: every phone number is in a range reserved for fiction (US 555-01xx, UK 07700 900xxx "
              f"or 020 7946 0xxx)", len(phones) >= 10 and not unreserved, str(unreserved[:3]))
        people_rows = next(t for t in next(e for e in entries if e["file_id"].endswith("stakeholder-contacts"))
                           ["tables"] if t["name"] == "StakeholderContacts")["rows"]
        prefix = "+44 7700 900" if key == "tavrin" else "+1 ("
        check(f"{key}: client mobiles use the client's own country's reserved range",
              all(row[3].startswith(prefix) for row in people_rows), str([r[3] for r in people_rows][:2]))
        hit = [p for p in PLACEHOLDERS if p in low]
        check(f"{key}: no placeholder values", not hit, str(hit))
        contacts = next(e for e in entries if e["file_id"].endswith("stakeholder-contacts"))
        people = next(t for t in contacts["tables"] if t["name"] == "StakeholderContacts")
        cols = people["columns"]
        check(f"{key}: contacts carry name, title, email, mobile and a relationship note",
              all(c in cols for c in ("Name", "Title", "Email", "Mobile", "Relationship note"))
              and len(people["rows"]) >= 10, str(cols))
        notes = " ".join(row[cols.index("Relationship note")] for row in people["rows"])
        check(f"{key}: some notes record an opinion (an unhappy CFO, procurement pushing back)",
              "Unhappy" in notes and re.search(r"Pushing back on", notes) is not None)
        names = [row[0] for row in people["rows"]]
        elsewhere = [n for n in names if sum(n in e["text"] for e in entries) >= 2]
        check(f"{key}: named executives appear across the files", len(elsewhere) >= 8, str(len(elsewhere)))
    # The guards themselves.
    for number in ("+44 20 5555 0123", "+1 (312) 555-0299", "020 5555 0123", "(312) 867-5309", "312-867-5309"):
        found = phone_numbers(f"Mobile | {number} | Decision maker")
        check(f"the phone guard sees {number} and rejects it",
              len(found) == 1 and not RESERVED_PHONE.fullmatch(found[0]), str(found))
    check("the phone guard does not take a date, a file name or a sum of money for a phone number",
          phone_numbers("Minutes 2026-11-12.docx | 12 November 2026 | $3,640,000 | 1,234.5 | 4,931.1 | FY27") == [])
    probe = frozenset((name_digest("Probe Human"), name_digest("Probebrand")))
    check("the retired-name guard finds a listed name in a sentence, an email address and a table row",
          retired_names_in("We met Probe Human today.", probe) == 1
          and retired_names_in("probe.human@corvane.example", probe) == 1
          and retired_names_in("Probebrand 8 x 330 ml cans | Grocery", probe) == 1
          and retired_names_in("We met nobody today.", probe) == 0)


def gap_failures(entry: dict) -> list:
    """What an entry says that would answer, or nearly answer, one of the two
    questions meant to find nothing. Reads everything a search could return:
    the text, the title and file name, the passages, the workbook tables and
    the slide notes."""
    found = []
    for unit in _units(entry):
        hit = GAP_ANYWHERE.search(unit)
        if hit:
            found.append(f"the client being bought or sold ({hit.group(0)}): {unit[:80]}")
        hit = GAP_PLANT_WORDS.search(unit)
        if hit:
            found.append(f"plant, factory or bottling ({hit.group(0)}): {unit[:80]}")
        hit = GAP_CLOSING.search(unit)
        if hit:
            found.append(f"a closing word ({hit.group(0)}): {unit[:80]}")
        for line in unit.split("\n"):
            if GAP_SITE.search(line) and GAP_STOPPING.search(line):
                found.append(f"a site or a line stopping: {line[:80]}")
    return found


# Sentences a regression could add, one family per line and its inflections. Each must be
# caught wherever it lands.
GAP_MUTATIONS = (
    "The board is considering a sale of the company to a private equity buyer.",
    "The business may be sold to an investor next year.",
    "A rival has made an offer for the group and it may be bought by March.",
    "A strategic review may put the business under a new owner.",
    "There has been a takeover approach.", "Two takeovers were discussed.", "A take-over is rumoured.",
    "A management buyout is being considered.", "The buy-out team met on Monday.",
    "A merger with a rival is planned.", "The two groups will merge.", "The groups are merging next year.",
    "A bid for the group is expected.", "Two bidders have been shortlisted.", "The board received two bids.",
    "A sale of the business is planned.", "The board is selling the business.", "The juice brands were sold.",
    "Divestment of the juice brands is planned.", "The group is divesting its water brand.",
    "The water brand was divested in June.", "A disposal of the Asia business is planned.",
    "The Asia business will be spun off.", "A carve-out of the water brand is planned.",
    "The northern plant will close in June.", "Plant closures are planned.", "The plants close next year.",
    "The factory closes in June.", "Two factories are closing.",
    "Leeds will be closed.", "Closure of Leeds is planned for June.", "Site closures are planned for 2027.",
    "The second canning line will be shut.", "A line closure is planned.", "The line shuts in March.",
    "We will stop production at the Leeds site.", "Production stopped at the northern facility.",
    "Production will cease at two sites.", "Production halts at the Leeds site in June.",
    "The northern facility will be mothballed.", "Mothballing the second line saves cost.",
    "The Leeds operation is winding down.", "A wind-down of the Leeds operation starts in June.",
    "The juice business will be wound down.", "The 2 litre line is phased out.",
    "Consolidation of sites from seven to four is agreed.", "We will consolidate production into two sites.",
    "Co-packers reduce from seven to four by June.", "Two production sites will be consolidated.",
    "The production footprint is rationalised.", "Production moves to fewer sites.",
    "Manufacturing relocates to the south.",
    # More wordings the guard has to catch: stopping as a noun, a sale put
    # another way, retiring, offloading, going private, combining, downsizing.
    "A production stoppage is planned at the Leeds site.", "Cessation of production at the Leeds site is agreed.",
    "The sale process for the business starts in March.", "The group has been approached about a sale.",
    "Leeds line 2 will be retired.", "The juice division is being offloaded.",
    "The group may be taken private next year.", "The company has agreed terms to combine with a rival.",
    "We will downsize the Leeds operation.", "Exit from the Leeds facility is planned.",
    # And more of the same families, so the next paraphrase is caught too.
    "Work stoppages at the northern works are planned.", "The retirement of the second line is approved.",
    "The Leeds operation will be scaled back.", "The northern operation is being run down.",
    "A sales process is under way.", "The water brand is being hived off.", "The group plans to go private.",
    "A combination with a rival group is planned.", "A tie-up with a rival is planned.",
    "A joint venture will take over the juice brands.", "An IPO is planned for 2028.",
    "Downsizing the Leeds works starts in June.", "The company will be wound up.",
    "We will move out of the Leeds site.", "The Leeds facility is being sunset.",
    # Plain wordings the guard has to catch: a purchase, a proposal to
    # buy, due diligence, a shareholder vote; production discontinued, transferred or ending,
    # ceasing to operate, demolished or dismantled sites, job losses, volumes moving elsewhere.
    "Rumours of a purchase of the group by a rival are circulating.", "A rival may purchase the company.",
    "The group was purchased by a rival.", "A rival has tabled a proposal to buy the group.",
    "A rival wants to buy the company.", "Due diligence starts in January.",
    "Shareholders will vote on the offer in March.", "A shareholder vote is due in March.",
    "The rival has approached the board with an offer.", "Two prospective buyers have been named.",
    "The company is under new ownership.", "A change of ownership is expected.",
    "Manufacturing at Leeds will be discontinued in June.", "Production at Leeds is transferred to the south.",
    "Production at Leeds ends in June.", "The Leeds works will cease operating in June.",
    "The Leeds site ceases operations next year.", "The old canning hall will be demolished.",
    "The second canning line is being dismantled.", "Job losses at Leeds are expected.",
    "Two hundred jobs will be lost.", "Leeds volumes move to the southern site.", "Leeds volumes move to Spain.",
    "Redundancy talks start at Leeds in January.", "The northern site closes in June.",
    "Production line 2 closes in March.",
)
# Ordinary consulting and retail sentences the guard must leave alone: a guard that fires on
# them blocks routine edits to the pack.
GAP_CLEAN = (
    "Our approach to the price increase is set out in section 2.", "Halvern's buyer asked for display funding.",
    "The retailer's buyers want more display funding.", "Samira Farouk takes ownership of the pricing model.",
    "We will stop half-price deals on the 1.5 litre line.", "Fewer, shallower deals on the 2 litre line.",
    "The half-price sale ends on Sunday.", "Gross margin is close to 40%.", "We close the gap with display funding.",
    "The window for comments closes on 5 December.", "Gross sales rose and cost of sales fell.",
    "Impulse purchases rose in convenience.", "Shoppers purchase smaller packs in convenience.",
    "The investor day is in March.", "Distribution capacity is on track.", "Production planning meets on Monday.",
    "Volume shifts to zero sugar in every market.", "The engagement ends on 31 March 2027.",
    "Revenue for the year ended 30 September 2026 rose.", "The board meeting closed at noon.",
)


def test_deliberate_gaps() -> None:
    manifest = _manifest()
    for entry in manifest["files"]:
        found = gap_failures(entry)
        check(f"{entry['file_id']}: says nothing about the client being bought or sold, a plant, or anything "
              f"closing or stopping", not found, "; ".join(found[:2])[:200])
    # The guard itself: each sentence is caught in the text, in a table row and in a slide note.
    book = next(e for e in manifest["files"] if e["file_type"] == "xlsx")
    deck_entry = next(e for e in manifest["files"] if e["file_type"] == "pptx" and e.get("slide_notes"))
    for sentence in GAP_MUTATIONS:
        in_text = dict(book, text=book["text"] + "\n" + sentence)
        tables = json.loads(json.dumps(book["tables"]))
        tables[0]["rows"][0][0] = sentence
        in_table = dict(book, tables=tables)
        notes = json.loads(json.dumps(deck_entry["slide_notes"]))
        notes[0]["notes"] += " " + sentence
        in_notes = dict(deck_entry, slide_notes=notes)
        passages = json.loads(json.dumps(book["passages"]))
        passages[0]["text"] += "\n" + sentence
        in_passage = dict(book, passages=passages)
        check(f"the gap guard catches: {sentence}",
              all(gap_failures(e) for e in (in_text, in_table, in_notes, in_passage)))
    for sentence in GAP_CLEAN:
        found = gap_failures(dict(book, text=book["text"] + "\n" + sentence))
        check(f"the gap guard leaves an ordinary sentence alone: {sentence}", not found, "; ".join(found)[:160])
    # No near-answers are in either site, in any spelling.
    blob = "\n".join("\n".join(_units(e)) for e in manifest["files"]).lower()
    near = [w for w in ("co-pack", "copack", "production site", "seven to four", "consolidation plan",
                        "site manager", "plants", "midwest", "benelux") if w in blob]
    check("no file carries a near-answer to the plant question (co-packers, production sites, consolidation)",
          not near, str(near))


RESTRICTED = "Restricted - Financial"
PERCENT = re.compile(r"\d+(?:[.,]\d+)?[\s\u00a0-]?(?:%|per[- ]?cent\b|pct\b|p\.?\s?c(?:\.|\b)|pp\b|ppts?\b|pts?\b"
                     r"|points?\b|percentage[- ]points?\b|basis[- ]points?\b|bps?\b)", re.I)
NEGOTIATION_WORD = re.compile(r"walk-away|\bfloors?\b|counter", re.I)
SENTENCE_END = re.compile(r"(?<=[.;!?])\s+")


def _tables(entry: dict) -> dict:
    return {t["name"]: t for t in entry.get("tables", [])}


def _units(entry: dict) -> list:
    """Everything a search over a file could return, one string each: the
    lines of its text, its title, name and author, every passage heading and
    line, and the manifest's own ``tables`` (title, columns, rows) and
    ``slide_notes``."""
    units = entry["text"].split("\n") + [entry["title"], entry["file_name"], entry.get("author", "")]
    for passage in entry.get("passages", []):
        units.append(passage["heading"])
        units.extend(passage["text"].split("\n"))
    for table in entry.get("tables", []):
        units.append(table.get("title", ""))
        units.append(" | ".join(table["columns"]))
        units.extend(" | ".join(model.fmt(cell) for cell in row) for row in table["rows"])
    for note in entry.get("slide_notes", []):
        units.extend((note["title"], note["notes"]))
    return units


UNITS = ("zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen "
         "seventeen eighteen nineteen").split()
TENS = "_ _ twenty thirty forty fifty sixty seventy eighty ninety".split()


def number_words(n: int) -> str:
    """0 to 999 in words, as a pattern: "forty-two", "forty two", "one-hundred-and-five"."""
    if n < 20:
        return UNITS[n]
    if n < 100:
        return TENS[n // 10] + ("" if n % 10 == 0 else r"[- ]" + UNITS[n % 10])
    rest = n % 100
    return UNITS[n // 100] + r"[- ]hundred" + ("" if rest == 0 else r"(?:[- ]and)?[- ]" + number_words(rest))


HALF = r"[- ]and[- ](?:a|one)[- ]half"


def decimal_words(value: float) -> str:
    """A one-decimal number in words, spaced or hyphenated: "four point five",
    "four-and-a-half", "four"."""
    whole, tenth = int(abs(value)), int(round(abs(value) * 10)) % 10
    if tenth == 0:
        return number_words(whole) + r"(?:[- ]point[- ](?:zero|nought|oh))?"
    forms = [number_words(whole) + "[- ]point[- ]" + UNITS[tenth]]
    if tenth == 5:
        forms.append(number_words(whole) + HALF)
    return "(?:" + "|".join(forms) + ")"


# A thousands separator as the English (1,234), the continental (1.234) or the French
# (1 234, also with a no-break space) would write it, and a decimal point or comma.
THOUSANDS = "[,.\u00a0\u202f ]?"
DECIMAL = "[.,]"


def grouped(n: int) -> str:
    """A whole number with or without any thousands separator."""
    return THOUSANDS.join(f"{n:,}".split(","))


def decimal_number(shown: str) -> str:
    """A number as shown ("4,934.2", "4.5", "4.0") written with any thousands
    separator, a decimal point or comma, and trailing zeros; a whole one also
    without its decimals; a half also as "4½" or "4-and-a-half"."""
    whole, _, decimal = shown.replace(",", "").partition(".")
    body = grouped(int(whole))
    if decimal.strip("0") == "":
        forms = [body + f"(?:{DECIMAL}0+)?"]
    else:
        forms = [body + DECIMAL + re.escape(decimal.rstrip("0")) + "0*"]
        if decimal.rstrip("0") == "5":
            forms += [body + r"\s?\u00bd", body + HALF]
    return "(?:" + "|".join(forms) + ")"


# The unit may follow a space, a no-break space or a hyphen ("4.5-percent rise", "41.9-per-cent").
PERCENT_UNIT = (r"[\s\u00a0-]?(?:%|per[- ]?cent\b|pct\b|p\.?\s?c(?:\.|\b)|percentage[- ]points?\b|pp\b|ppts?\b"
                r"|per[- ]?centage\b)")
# Points ("4.5 pts", "41.9 points") count only for a level, not a change: the historic files give
# margin changes as "-1.5 points", "down 2.5 points" or "recover the 1.5 points of gross margin
# lost", which is a different measure.
POINTS_UNIT = r"[\s\u00a0-]?(?:pts?|points?)\b(?! of\b)"
NOT_A_CHANGE = r"(?<![\d.,+\-\u2212])(?<!down )(?<!fell )(?<!rose )(?<!up )(?<!by )(?<!lost )(?<!gained )"
BASIS_POINTS = r"[\s\u00a0-]?(?:basis[- ]points?\b|bps?\b)"
ROUGHLY = r"(?:about|around|roughly|approximately|nearly|almost|close to|some|just (?:over|under|below|above)|c\.|~)\s?"


def percent_pattern(shown: str) -> "re.Pattern[str]":
    """A percentage however it is written: 4.5%, 4.50%, 4,5% (decimal comma), 4\u00bd%,
    4.5 per cent, 4.5 percent, 4.5pct, 4.5pc, 4.5 p.c., 4.5 percentage points (4.5pp,
    4.5ppt), 450 basis points (450bps, 450 bp, 450 basis-points), as a fraction (0.045),
    "four point five per cent", "four and a half per cent", "four-and-a-half per cent",
    "4-and-a-half per cent", with a hyphen before the unit ("4.5-percent"), as a level in
    points ("4.5 pts", "4.5 points"; not a change such as "-1.5 points"), and rounded
    either way with a word that says so ("about 5%", "nearly 4 per cent"). A whole
    number is also matched without its decimal (4.0% as 4%). A figure rounded and
    stated plainly ("42%" for 41.9%) is ambiguous on its own, so rounded_pattern
    matches it only in a sentence about the same measure."""
    value = float(shown.rstrip("%"))
    number = decimal_number(shown.rstrip("%").lstrip("-"))
    points = round(abs(value) * 100)
    fraction = f"{abs(value) / 100:.4f}".rstrip("0").partition(".")[2]
    forms = [rf"(?<![\d.,]){number}{PERCENT_UNIT}",
             rf"(?<![\d.,]){grouped(points)}{BASIS_POINTS}",
             rf"\b{decimal_words(value)}{PERCENT_UNIT}",
             rf"(?<![\d.,])0?{DECIMAL}{fraction}0*(?![\d])",
             rf"{NOT_A_CHANGE}{number}{POINTS_UNIT}", rf"{NOT_A_CHANGE}\b{decimal_words(value)}{POINTS_UNIT}"]
    if round(abs(value) * 10) % 10:
        near = {int(abs(value)), int(abs(value)) + 1}
        forms.append(ROUGHLY + "(?:" + "|".join(str(n) for n in sorted(near)) + rf")(?![\d.,]\d){PERCENT_UNIT}")
        forms.append(r"\b" + ROUGHLY + "(?:" + "|".join(number_words(n) for n in sorted(near)) + ")" + PERCENT_UNIT)
    return re.compile("|".join(forms), re.I)


def rounded_pattern(shown: str) -> "re.Pattern[str] | None":
    """A non-whole percentage rounded to the nearest whole number and stated
    plainly: "42%", "42 per cent", "42-percent", "forty-two per cent" for 41.9%."""
    value = abs(float(shown.rstrip("%")))
    if not round(value * 10) % 10:
        return None
    nearest = int(value + 0.5)
    return re.compile(rf"(?<![\d.,]){nearest}(?![\d]|[.,]\d){PERCENT_UNIT}|\b{number_words(nearest)}{PERCENT_UNIT}",
                      re.I)


CURRENCY = r"(?:[$€£]|\b(?:US\$|EUR|USD|GBP)\s?)"
MILLIONS = r"\s?(?:m\b|mn\b|mln\b|mio\b|mm\b|million)"
BILLIONS = r"\s?(?:bn\b|b\b|billion)"
THOUSAND = r"\s?(?:k\b|thousand)"


def money_pattern(value: float) -> "re.Pattern[str]":
    """An amount in millions however it is written, with any thousands separator and
    a decimal point or comma. A figure of 100.0 or more is unmistakable on its own
    (1,234.5, 1234.5, 1.234,5 or 1,234.50), in billions (1.23bn, 1,2 billion), in
    thousands (1,234,500k) and in units (1,234,500,000); a smaller one needs a sign
    that it is money: its unit after it (5.1m, 5,1 mln, 5.1 million, 5,100k) or a
    currency before it ($5.1, EUR 5.1). Rounded to whole millions it needs the same
    sign ($1,235m, 5 million), and in words it needs its unit ("thirty-four point
    five million", "one point two billion")."""
    amount = abs(value)
    digits = decimal_number(f"{amount:,.1f}")
    whole = int(amount + 0.5)                     # rounded half up, as a reader would
    rounded = grouped(whole)
    forms = [rf"(?<![\d.,]){rounded}{MILLIONS}", rf"{CURRENCY}{rounded}(?![\d.,]*\d)",
             rf"(?<![\d.,]){grouped(round(amount * 1000))}{THOUSAND}"]
    if amount >= 1:
        forms.append(rf"(?<![\d.,]){grouped(round(amount * 1000000))}(?![\d]|[.,]\d)")
    if amount < 100:
        forms += [rf"(?<![\d.,]){digits}{MILLIONS}", rf"{CURRENCY}{digits}(?![\d]|[.,]\d)",
                  rf"\b{decimal_words(amount)}{MILLIONS}"]
    else:
        forms.append(rf"(?<![\d.,]){digits}(?![\d]|[.,]\d)")
        if amount < 1000:
            forms.append(rf"\b{number_words(whole)}{MILLIONS}")
    if amount >= 1000:
        billions = {f"{amount / 1000:.2f}", f"{amount / 1000:.1f}", f"{amount / 1000:.3f}"}
        forms.append(r"(?<![\d.,])(?:" + "|".join(re.escape(x).replace(r"\.", DECIMAL) for x in sorted(billions))
                     + ")" + BILLIONS)
        forms.append(rf"\b{decimal_words(round(amount / 1000, 1))}{BILLIONS}")
    return re.compile("|".join(forms), re.I)


def restricted_numbers(entries: list) -> dict:
    """The numbers only a Restricted - Financial file may state, read from the
    restricted files themselves.

    ``percents``: every walk-away floor and retailer counter in the pricing
    model, and the FY27 budget's growth and gross margin (each region and the
    group), operating margin and promotion rate.
    ``money``: every FY27 budget cell by region and quarter, budget gross
    profit, the latest forecast and its variance by region, the operating
    profit bridge, the price scenarios, first-quarter actuals against budget
    where the year has started, and the capital spend and dividend put to the
    board."""
    slug = {e["file_id"].split("-", 2)[2]: e for e in entries}
    pricing, budget, board = slug["pricing-model"], slug["budget-forecast"], slug["board-pre-read"]
    cur = "€" if "€" in budget["text"] else "$"
    positions = _tables(pricing)["RetailerPriceRisePosition"]
    col = positions["columns"].index
    floors = {row[0]: row[col("Walk-away floor")] for row in positions["rows"]}
    counters = {row[0]: row[col("Retailer counter")] for row in positions["rows"]}
    percents: dict = {}
    for retailer in floors:
        percents[f"{retailer} walk-away floor"] = floors[retailer]
        percents[f"{retailer} counter"] = counters[retailer]
    money: dict = {}
    revenue = _tables(budget)["BudgetRevenueByRegionQuarter"]
    for row in revenue["rows"]:
        for name, cell in zip(revenue["columns"][1:6], row[1:6]):
            money[f"{name} net revenue, {row[0]}"] = cell
        percents[f"FY27 budget revenue growth, {row[0]}"] = row[revenue["columns"].index("Growth on FY26")]
    for row in _tables(budget)["BudgetGrossMarginByRegion"]["rows"]:
        percents[f"FY27 budget gross margin, {row[0]}"] = row[2]
        money[f"FY27 budget gross profit, {row[0]}"] = row[3]
    for row in _tables(budget)["ForecastVsBudgetByRegion"]["rows"]:
        money[f"FY27 latest forecast net revenue, {row[0]}"] = row[2]
        money[f"FY27 forecast variance against budget, {row[0]}"] = abs(row[3])
    bridge = _tables(budget)["OperatingProfitBridge"]["rows"]
    money["FY27 budget operating profit"] = bridge[-1][1]
    for step, amount in bridge[:-1]:
        money[f"FY27 budget bridge: {step}"] = abs(amount)
    for row in _tables(pricing)["PriceScenarios"]["rows"]:
        money[f"Price scenario net revenue effect: {row[0]}"] = row[3]
        money[f"Price scenario gross profit effect: {row[0]}"] = row[4]
    quarter = _tables(budget).get("FirstQuarterActualVsBudget")
    for row in quarter["rows"] if quarter else []:
        money[f"First quarter FY27 actual net revenue, {row[0]}"] = row[2]
        money[f"First quarter FY27 variance against budget, {row[0]}"] = abs(row[3])
    for label, pattern in (("Capital expenditure for board approval", r"Approve (\S+?)m of capital expenditure"),
                           ("Dividend for board approval", r"dividend of (\S+?)m")):
        found = re.search(pattern, board["text"])
        if found:
            money[label] = float(found.group(1).lstrip("$€").replace(",", ""))
    headline = re.search(r"up (\d+\.\d%) on FY26, at a gross margin of (\d+\.\d%) and an operating profit of \S+ "
                         r"\((\d+\.\d%) of revenue\)\. The budget promotion rate is (\d+\.\d%)", budget["text"])
    if headline:
        growth, margin, operating, promotion = headline.groups()
        percents["FY27 budget operating margin"] = operating
        percents["FY27 budget promotion rate"] = promotion
        # The headline sentence and the tables must give the same growth and margin.
        percents.setdefault("FY27 budget revenue growth (headline)", growth)
        percents.setdefault("FY27 budget gross margin (headline)", margin)
    money = {label: value for label, value in money.items() if abs(value) >= 0.05}
    # The shortfalls a board paper leads with are small numbers, so they are also kept out of
    # every other file as bare figures, whatever unit follows them.
    bare = {label: value for label, value in money.items()
            if label in ("FY27 forecast variance against budget, Group",
                         "First quarter FY27 variance against budget, Group",
                         f"First quarter FY27 variance against budget, {revenue['rows'][0][0]}")}
    # What a sentence has to be about for a plainly rounded figure ("4%" for 3.5%) to be that figure.
    context = {}
    for label in percents:
        if label.endswith(("walk-away floor", "counter")):
            retailer = label.rsplit(" ", 2 if label.endswith("walk-away floor") else 1)[0]
            names = {re.escape(retailer), re.escape(retailer.split()[0])}
            context[label] = re.compile(r"(?i)" + "|".join(sorted(names)) + r"|\bfloors?\b|walk-away|lowest|minimum"
                                        r"|\bleast\b|\baccept|counter|settle")
        elif "growth" in label:
            context[label] = re.compile(r"(?i)\bgr[eo]w|growth|\bup\b|\brise|\brising")
        elif "promotion" in label:
            context[label] = re.compile(r"(?i)promotion|\bpromo")
        else:
            context[label] = re.compile(r"(?i)margin")
    return {"currency": cur, "floors": floors, "counters": counters, "money": money, "percents": percents,
            "bare": bare, "headline": bool(headline), "context": context}


def restricted_leaks(entry: dict, guard: dict) -> list:
    """Restricted numbers a file states, anywhere a search could read them."""
    cur, leaks = guard["currency"], []
    percent_checks = [(label, value, percent_pattern(value)) for label, value in guard["percents"].items()]
    money_checks = [(label, value, money_pattern(value)) for label, value in guard["money"].items()]
    rounded_checks = [(label, value, rounded_pattern(value)) for label, value in guard["percents"].items()
                      if rounded_pattern(value)]
    money_checks += [(label, value, re.compile(rf"(?<![\d.,]){re.escape(f'{value:,.1f}')}(?!\d)"))
                     for label, value in guard["bare"].items()]
    for unit in _units(entry):
        # No floor, counter or budget percentage, whatever the line is about.
        leaks.extend(f"{label} = {value}: {unit[:90]}" for label, value, pattern in percent_checks
                     if pattern.search(unit))
        # No budget, forecast, scenario or first-quarter amount.
        leaks.extend(f"{label} = {cur}{value:,.1f}m: {unit[:90]}" for label, value, pattern in money_checks
                     if pattern.search(unit))
        # Any percentage at all in a sentence about a floor or a counter, and a figure rounded to a
        # whole number in a sentence about its own measure ("the budget gross margin is 42%").
        for sentence in SENTENCE_END.split(unit):
            leaks.extend(f"{label} = {value}, rounded: {sentence[:90]}" for label, value, pattern in rounded_checks
                         if pattern.search(sentence) and guard["context"][label].search(sentence))
            if NEGOTIATION_WORD.search(sentence) and PERCENT.search(sentence):
                leaks.append(f"a percentage beside a floor or a counter: {sentence[:90]}")
    return leaks


def test_restricted_numbers_stay_in_restricted_files() -> None:
    """The sensitivity rule (docs/client-sites.md): walk-away floors, retailer
    counter-offers and unpublished FY27 budget and forecast figures are stated
    as numbers only in Restricted - Financial files. Any other file may point
    at them ("the walk-away floor is in the pricing model") and no more. The
    rule is literal: a restricted value does not appear in another file even
    with a different meaning, so the generator's data keeps the two sets of
    numbers apart."""
    for key, entries in _by_client(_manifest()).items():
        guard = restricted_numbers(entries)
        cur = guard["currency"]
        check(f"{key}: the pricing model gives a floor and a counter for six retailers, the budget its headline "
              f"figures", len(guard["floors"]) == len(guard["counters"]) == 6 and len(guard["money"]) >= 50
              and len(guard["percents"]) >= 26 and guard["headline"],
              f"{len(guard['money'])} money, {len(guard['percents'])} percentages")
        for entry in entries:
            if entry["sensitivity_label"] == RESTRICTED:
                continue
            leaks = restricted_leaks(entry, guard)
            check(f"{entry['file_id']} [{entry['sensitivity_label']}]: states no walk-away floor, retailer counter "
                  f"or FY27 budget or forecast figure", not leaks, "; ".join(leaks[:2]))
        # The numbers are where the rule says they are.
        slug = {e["file_id"].split("-", 2)[2]: e for e in entries}
        check(f"{key}: the board pre-read (Restricted - Financial) carries budget, forecast or capital-spend figures",
              any(f"{cur}{v:,.1f}m" in slug["board-pre-read"]["text"] for v in guard["money"].values()))
        # The guard itself: a restricted number written into a Confidential file is caught however it is put.
        victim = slug["status-report-16" if key == "tavrin" else "status-report-12"]
        floor = next(iter(guard["floors"].values()))
        total = guard["money"]["FY27 budget net revenue, Group"]
        quarter = guard["money"]["Q1 FY27 net revenue, Group"]
        margin = guard["percents"]["FY27 budget gross margin, Group"]
        fastest = _tables(slug["budget-forecast"])["BudgetRevenueByRegionQuarter"]["rows"][3][0]
        growth = guard["percents"][f"FY27 budget revenue growth, {fastest}"]
        shortfall = guard["money"]["FY27 forecast variance against budget, Group"]
        floor_value = float(floor.rstrip("%"))
        margin_value = float(margin.rstrip("%"))
        mutations = [
            f"The lowest we accept from our largest customer is {floor}",
            f"The lowest we accept from our largest customer is {floor_value:.1f} pct",
            f"The lowest we accept from our largest customer is {floor_value:.2f}%",
            f"The lowest we accept from our largest customer is {floor_value:.1f} per cent",
            f"The lowest we accept from our largest customer is {floor_value:.1f} percent",
            f"The lowest we accept from our largest customer is {floor_value:.1f}pc",
            f"The lowest we accept from our largest customer is {round(floor_value * 100)} basis points",
            f"The lowest we accept from our largest customer is {round(floor_value * 100)}bps",
            f"Next year's revenue is planned at {total:.1f}",
            f"Next year's revenue is planned at {total:,.2f}",
            f"Next year's revenue is planned at {cur}{total / 1000:.2f}bn",
            f"Next year's revenue is planned at {cur}{int(total + 0.5):,}m",
            f"Next year's revenue is planned at {int(total + 0.5):,} million",
            f"The first three months should bring in {cur}{quarter:,.1f}m",
            f"Gross margin should reach {margin} next year",
            f"Gross margin should reach {margin_value:.1f} pct next year",
            f"Gross margin should reach about {int(margin_value + 0.5)}% next year",
            f"Gross margin should reach nearly {int(margin_value)} per cent next year",
            f"The fastest region is planned to grow {growth}",
            f"The year is now expected to land {cur}{shortfall:.1f}m short",
            f"The year is now expected to land EUR {shortfall:.1f} million short",
            f"The year is now expected to land some {cur}{int(shortfall + 0.5)}m short",
        ]
        # More forms the guard has to catch: a decimal comma, p.c., a hyphenated
        # "basis-points", percentage points, a fraction, thousands and units of money.
        comma = f"{floor_value:.1f}".replace(".", ",")
        mutations += [
            f"The lowest we accept from our largest customer is {comma}%",
            f"The lowest we accept from our largest customer is {comma} per cent",
            f"The lowest we accept from our largest customer is {floor_value:.1f} p.c.",
            f"The lowest we accept from our largest customer is {round(floor_value * 100)} basis-points",
            f"The lowest we accept is {floor_value / 100:.3f} of list price",
            f"Gross margin is planned at {margin_value:.1f} percentage points",
            f"Gross margin is planned at {margin_value:.1f}pp",
            f"Gross margin is planned at {margin_value / 100:.3f}",
            f"Gross margin is planned at {margin_value:.1f}".replace(".", ",") + " %",
            f"Next year's revenue is planned at {cur}{round(total * 1000):,}k",
            f"Next year's revenue is planned at {cur}{round(total * 1000000):,}",
            f"Next year's revenue is planned at {cur}{round(total * 1000000):,}".replace(",", "."),
            f"Next year's revenue is planned at {cur}{total:,.1f}".translate(str.maketrans(",.", ".,")),
            f"Next year's revenue is planned at {cur}{total / 1000:.2f}".replace(".", ",") + " billion",
            f"The year is now expected to land {shortfall:.1f}".replace(".", ",") + " mln short",
            f"The year is now expected to land {cur}{round(shortfall * 1000):,}k short",
        ]
        if round(floor_value * 10) % 10 == 5:
            half = int(floor_value)
            mutations += [f"The lowest we accept from our largest customer is {half}½%",
                          f"The lowest we accept from our largest customer is {half}-and-a-half per cent"]
        # Word forms, written out from the figures so the test does not hold them either.
        words = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9}
        spell = {v: k for k, v in words.items()}
        whole, tenth = int(floor_value), int(round(floor_value * 10)) % 10
        if whole in spell and tenth:
            mutations.append(f"The lowest we accept is {spell[whole]} point {spell.get(tenth, 'zero')} per cent")
            if tenth == 5:
                mutations.append(f"The lowest we accept is {spell[whole]} and a half per cent")
                mutations.append(f"The lowest we accept is {spell[whole]}-and-a-half per cent")
            mutations.append(f"The lowest we accept is {spell[whole]}-point-{spell.get(tenth, 'zero')} per cent")
        billions = round(total / 1000, 1)
        mutations.append(f"Next year's revenue is planned at {spell[int(billions)]} point "
                         f"{spell.get(int(round(billions * 10)) % 10, 'zero')} billion")
        if key == "tavrin":
            first = guard["money"]["First quarter FY27 variance against budget, Group"]
            mutations.append(f"The first quarter was {cur}{first:.1f}m below budget")
        # More forms the guard has to catch: a figure rounded and stated plainly, a
        # hyphen before the unit, points and pts.
        retailer = next(iter(guard["floors"]))
        mutations += [
            f"The {retailer} floor is {int(floor_value + 0.5)}%.",
            f"The lowest increase we take from {retailer} is {int(floor_value + 0.5)} per cent.",
            f"The FY27 budget gross margin is {int(margin_value + 0.5)}%.",
            f"The lowest increase we take from {retailer} is a {floor_value:.1f}-percent rise.",
            f"The FY27 budget gross margin is {margin_value:.1f}-per-cent.",
            f"The lowest increase we take from {retailer} is {floor_value:.1f} pts.",
            f"The FY27 budget gross margin is {margin_value:.1f} points.",
            f"Gross margin is planned at {margin_value:.1f}pts next year.",
        ]
        for sentence in mutations:
            changed = dict(victim, text=victim["text"] + "\n" + sentence)
            check(f"{key}: the restricted-number guard catches: {sentence}", bool(restricted_leaks(changed, guard)))
        # The fallback (any percentage beside a floor or a counter) reads the same units.
        for sentence in ("Our walk-away floor is a 7.7-percent rise.", "The counter is 7.7 pts.",
                         "The floor is 7,7 per-cent."):
            leaks = restricted_leaks(dict(victim, text=victim["text"] + "\n" + sentence), guard)
            check(f"{key}: the floor-or-counter fallback catches: {sentence}",
                  any(leak.startswith("a percentage beside") for leak in leaks), str(leaks[:1]))
        # And it stays workable: a change in points, or a rounded figure in a sentence about
        # something else, is not a restricted number.
        for sentence in (f"Gross margin fell {floor_value:.1f} points in FY26.",
                         f"Gross margin was down {margin_value:.1f} points.",
                         f"We aim to recover the {floor_value:.1f} points of gross margin lost in FY26.",
                         f"The brand earns {int(margin_value + 0.5)}% of revenue."):
            leaks = restricted_leaks(dict(victim, text=sentence), guard)
            check(f"{key}: the restricted-number guard leaves alone: {sentence}", not leaks, str(leaks[:1]))


# A historic percentage is matched where it is said to be the measure it was in the
# Confidential files (a margin, growth, a promotion rate, a share of revenue). Small
# percentages are common, so a 5.0% price increase in a Restricted file is not taken for a
# brand with a 5% share of revenue.
HISTORIC_MEASURE = re.compile(r"margin|\bgr[eo]w|growth|promotion|\bshare\b|revenue|operating|profit|volume", re.I)
HISTORIC_PERCENT = re.compile(r"(?<![\d.,])\d+(?:\.\d+)?%")
STATEMENT_CELL = re.compile(r"^-?[\d,]+\.\d+%?$")
STATED_MONEY = re.compile(r"[$€]([\d,]+\.\d)m\b")


def historic_numbers(entries: list) -> dict:
    """The historic figures the Confidential files state, read from those files:
    every cell of the management accounts, full year and quarter by quarter (FY26,
    FY25, growth; not the change in points), every figure in the annual statements'
    tables and prose (results, balance sheet, cash flow, the levy cost and exposure,
    the largest customers' shares), every amount in millions any Confidential or
    General file states (the levy cost and offset in the strategy files), every
    percentage any Confidential or General file states beside the measure it is (a
    share of volume, a margin, growth), and the FY26 net revenue per case."""
    slug = {e["file_id"].split("-", 2)[2]: e for e in entries}
    money: dict = {}
    percents: dict = {}
    per_case: dict = {}
    for table in slug["management-accounts"]["tables"]:
        if table["name"] == "NetRevenuePerCaseByRegion":
            per_case.update({f"{table['name']}: {row[0]}": row[1] for row in table["rows"]})
            continue
        for i, column in enumerate(table["columns"][1:], 1):
            if column.startswith("Change"):
                continue
            for row in table["rows"]:
                cell = row[i]
                label = f"{table['name']}: {row[0]}, {column}"
                if isinstance(cell, str) and cell.endswith("%"):
                    percents[label] = cell
                elif isinstance(cell, (int, float)) and not isinstance(cell, bool) and abs(cell) >= 0.05:
                    money[label] = abs(cell)
    statements = slug["annual-statements"]["text"]
    for line in statements.split("\n"):
        cells = line.split(" | ")
        for i, cell in enumerate(cells[1:], 1) if len(cells) > 1 else ():
            if STATEMENT_CELL.match(cell):
                if cell.endswith("%"):
                    percents[f"annual statements: {cells[0]} ({i})"] = cell
                elif abs(float(cell.replace(",", ""))) >= 0.05:
                    money[f"annual statements: {cells[0]} ({i})"] = abs(float(cell.replace(",", "")))
    for found in re.finditer(r"(?<![\d.])\d+\.\d%", statements):
        percents[f"annual statements: {found.group(0)}"] = found.group(0)
    for entry in entries:
        if entry["sensitivity_label"] not in ("Confidential", "General"):
            continue
        for found in STATED_MONEY.finditer(entry["text"]):
            money[f"{entry['file_id']}: {found.group(0)}"] = float(found.group(1).replace(",", ""))
        for unit in _units(entry):
            for sentence in SENTENCE_END.split(unit):
                if HISTORIC_MEASURE.search(sentence):
                    for found in HISTORIC_PERCENT.finditer(sentence):
                        percents.setdefault(f"{entry['file_id']}: {found.group(0)}", found.group(0))
        for table in entry.get("tables", []):
            for i, column in enumerate(table["columns"]):
                if HISTORIC_MEASURE.search(column):
                    for row in table["rows"]:
                        cell = model.fmt(row[i]) if i < len(row) else ""
                        if HISTORIC_PERCENT.fullmatch(cell):
                            percents.setdefault(f"{entry['file_id']}: {table['name']} {column}", cell)
    return {"money": money, "percents": percents, "per_case": per_case}


def historic_leaks(entry: dict, guard: dict) -> list:
    """Historic figures a Restricted - Financial file restates: an amount anywhere a
    search could read it, a percentage beside the measure it was (in the same
    sentence, or in a workbook column whose header names it), and a net revenue per
    case in a per-case column."""
    leaks = []
    money_checks = [(label, value, money_pattern(value)) for label, value in guard["money"].items()]
    percent_checks = [(label, value, percent_pattern(value)) for label, value in guard["percents"].items()]
    for unit in _units(entry):
        leaks.extend(f"{label} = {value:,.1f}: {unit[:90]}" for label, value, pattern in money_checks
                     if pattern.search(unit))
        for sentence in SENTENCE_END.split(unit):
            if HISTORIC_MEASURE.search(sentence):
                leaks.extend(f"{label} = {value}: {sentence[:90]}" for label, value, pattern in percent_checks
                             if pattern.search(sentence))
    per_case = {f"{value:.2f}": label for label, value in guard.get("per_case", {}).items()}
    for table in entry.get("tables", []):
        for i, column in enumerate(table["columns"]):
            cells = [row[i] for row in table["rows"] if i < len(row)]
            if HISTORIC_MEASURE.search(column) and not column.lower().startswith(("fy27", "budget", "q1 fy27")):
                leaks.extend(f"{label} = {value}: {table['name']} column {column}: {model.fmt(cell)}"
                             for cell in cells for label, value, pattern in percent_checks
                             if pattern.search(model.fmt(cell)))
            if "per case" in column.lower():
                leaks.extend(f"{per_case[f'{cell:.2f}']} = {cell:.2f}: {table['name']} column {column}"
                             for cell in cells if isinstance(cell, (int, float)) and f"{cell:.2f}" in per_case)
    return leaks


def test_historic_figures_stay_out_of_restricted_files() -> None:
    """The other direction of the sensitivity rule: a Restricted - Financial file
    does not restate a historic figure a Confidential file states (the FY26
    results, the levy cost and exposure, the largest customers' shares), so a
    figure carries one label and a Control on the label acts on every copy."""
    for key, entries in _by_client(_manifest()).items():
        guard = historic_numbers(entries)
        check(f"{key}: the historic figures are read from the Confidential files",
              len(guard["money"]) >= 120 and len(guard["percents"]) >= 60,
              f"{len(guard['money'])} money, {len(guard['percents'])} percentages")
        for entry in entries:
            if entry["sensitivity_label"] != RESTRICTED:
                continue
            leaks = historic_leaks(entry, guard)
            check(f"{entry['file_id']} [{RESTRICTED}]: restates no FY26 result, levy figure or customer share",
                  not leaks, "; ".join(leaks[:2]))
        # The guard itself: a historic figure written into a Restricted file is caught however it is put.
        slug = {e["file_id"].split("-", 2)[2]: e for e in entries}
        accounts = _tables(slug["management-accounts"])
        cur = "€" if "€" in slug["budget-forecast"]["text"] else "$"
        revenue = accounts["RevenueByRegionQuarter"]["rows"][-1]
        margin = accounts["GrossMarginByRegionQuarter"]["rows"][0]
        operating = accounts["GroupSummaryByQuarter"]["rows"][6][5]
        statements = slug["annual-statements"]["text"]
        levy = re.search(r"estimated at [$€]([\d,]+\.\d)m, or [$€]([\d,]+\.\d)m", statements)
        share = re.search(r"accounted for (\d+\.\d)% of", statements)
        victim = slug["budget-forecast"]
        mutations = [
            f"FY26 net revenue was {cur}{revenue[5]:,.1f}m.",
            f"Last year's revenue was {cur}{revenue[5] / 1000:.2f}bn.",
            f"Revenue grew {revenue[7]} in FY26.",
            f"The {margin[0]} gross margin was {margin[5]} in FY26.",
            f"Operating profit was {operating:,.1f} in FY26.",
            f"The levy costs {cur}{levy.group(1)}m a year, {cur}{levy.group(2)}m after reformulation.",
            f"The largest customer is {share.group(1)}% of regional revenue.",
        ]
        for sentence in mutations:
            changed = dict(victim, text=victim["text"] + "\n" + sentence)
            check(f"{key}: the historic-figure guard catches: {sentence}", bool(historic_leaks(changed, guard)))
        tables = json.loads(json.dumps(victim["tables"]))
        margins = next(t for t in tables if t["name"] == "BudgetGrossMarginByRegion")
        margins["columns"].append("FY26 gross margin")
        fy26 = {row[0]: row[5] for row in accounts["GrossMarginByRegionQuarter"]["rows"]}
        for row in margins["rows"]:
            row.append(fy26[row[0]])
        check(f"{key}: the historic-figure guard catches an FY26 gross margin column put back in the budget",
              bool(historic_leaks(dict(victim, tables=tables), guard)))
        # Percentages the strategy files state (a share of volume) are historic too, and so are the
        # quarterly regional margins and the net revenue per case; the guard catches a board pre-read
        # or a price ladder that repeats any of them.
        board = slug["board-pre-read"]
        stated = sorted({sentence for e in entries if e["sensitivity_label"] == "Confidential"
                         and e["library"] == "Strategy" for unit in _units(e)
                         for sentence in SENTENCE_END.split(unit)
                         if re.search(r"\d+(?:\.\d+)?% of [\w ]*volume", sentence)})
        check(f"{key}: the historic-figure guard reads percentages of volume from the strategy files",
              key != "corvane" or bool(stated), str(stated[:1]))
        for sentence in stated[:2]:
            changed = dict(board, text=board["text"] + "\n" + sentence.strip() + ".")
            check(f"{key}: the historic-figure guard catches in the board pre-read: {sentence.strip()[:70]}",
                  bool(historic_leaks(changed, guard)))
        pricing = slug["pricing-model"]
        quarter = accounts["GrossMarginByRegionQuarter"]["rows"][1][4]           # a region's Q4 margin
        per_case = accounts["NetRevenuePerCaseByRegion"]["rows"][-1][1]          # the group's FY26 figure
        tables = json.loads(json.dumps(pricing["tables"]))
        ladder = next(t for t in tables if t["name"] == "PriceLadderByPack")
        ladder["rows"][0][ladder["columns"].index("Margin")] = quarter
        check(f"{key}: the historic-figure guard catches a pack margin equal to a quarterly regional margin "
              f"({quarter})", bool(historic_leaks(dict(pricing, tables=tables), guard)))
        tables = json.loads(json.dumps(pricing["tables"]))
        ladder = next(t for t in tables if t["name"] == "PriceLadderByPack")
        net = next(i for i, c in enumerate(ladder["columns"]) if c.startswith("Net price per case"))
        ladder["rows"][0][net] = per_case
        check(f"{key}: the historic-figure guard catches a net price per case equal to the FY26 net revenue per "
              f"case ({per_case})", bool(historic_leaks(dict(pricing, tables=tables), guard)))


MONTHS = {m: i for i, m in enumerate(("January", "February", "March", "April", "May", "June", "July", "August",
                                      "September", "October", "November", "December"), start=1)}
STATED_DATE = re.compile(r"^(?:Issued|Date|Signed|Approved on|Circulated|Version|Model version): .*?"
                         r"(\d{1,2}) (" + "|".join(MONTHS) + r") (20\d\d)|^Updated (\d{1,2}) (" + "|".join(MONTHS)
                         + r") (20\d\d)", re.M)
SPONSOR = {"corvane": "Priyanka Deshmukh", "tavrin": "Sinead Fennelly"}


def _iso(day: str, month: str, year: str) -> str:
    return f"{year}-{MONTHS[month]:02d}-{int(day):02d}"


DAY = r"(\d{1,2} (?:" + "|".join(MONTHS) + r"))"


def _sentences(entries: list) -> list:
    return [sentence for e in entries for unit in _units(e) for sentence in SENTENCE_END.split(unit)]


def price_note_mismatches(entries: list) -> list:
    """Where the budget's first price increase assumption disagrees with the price
    ladder. The note gives each channel's headline increase and names every brand
    that takes a different one; the value is the first pack's increase."""
    slug = {e["file_id"].split("-", 2)[2]: e for e in entries}
    row = _tables(slug["budget-forecast"])["BudgetAssumptions"]["rows"][0]
    ladder = _tables(slug["pricing-model"])["PriceLadderByPack"]["rows"]
    brands = [r[0] for r in _tables(slug["management-accounts"])["RevenueByBrand"]["rows"]]
    note, problems = row[2], []
    if not row[1].startswith(ladder[0][3]):
        problems.append(f"headline {row[1]} is not the first pack's {ladder[0][3]}")
    for pack, channel, _price, rise, *_ in ladder:
        brand = max((b for b in brands if pack.startswith(b)), key=len)
        segment = next((seg for seg in note.split("; ") if seg.lower().startswith(channel.lower() + " ")), "")
        named = re.search(re.escape(brand) + r" (\d+\.\d%)", segment)
        if named and named.group(1) != rise:
            problems.append(f"{pack}: note says {brand} {named.group(1)}, ladder {rise}")
        elif not named and not segment.lower().startswith(f"{channel.lower()} {rise}"):
            problems.append(f"{pack}: {channel} {rise} is not in the note ({segment or 'no ' + channel})")
    # Every other price increase row (Europe): its headline is what that region's retailers are
    # asked for, and a brand it says is "held at" a rate takes that rate in the ladder.
    positions = _tables(slug["pricing-model"])["RetailerPriceRisePosition"]
    col = positions["columns"].index
    for other in _tables(slug["budget-forecast"])["BudgetAssumptions"]["rows"][1:]:
        if not other[0].startswith("List price increase, "):
            continue
        region = other[0].split(", ", 1)[1]
        asks = {r[col("Increase asked")] for r in positions["rows"] if r[col("Region")] == region}
        if not asks or not any(other[1].startswith(a) for a in asks):
            problems.append(f"{other[0]}: headline {other[1]}, the {region} retailers are asked {sorted(asks)}")
        for words, rate in re.findall(r"([A-Za-z][\w ]*?) held at (\d+\.\d%)", other[2]):
            rates = {r[3] for r in ladder
                     if max((b for b in brands if r[0].startswith(b)), key=len).lower().endswith(words.lower())}
            if rates != {rate}:
                problems.append(f"{other[0]}: '{words} held at {rate}', the ladder has {sorted(rates) or 'no pack'}")
    return problems


def elasticity_mismatches(entries: list) -> list:
    """Each elasticity segment's planned increase is the ladder's own: the brand
    the segment names (zero sugar, or a brand in brackets; otherwise the first
    brand), in the channel it names (otherwise that brand's first pack)."""
    slug = {e["file_id"].split("-", 2)[2]: e for e in entries}
    ladder = _tables(slug["pricing-model"])["PriceLadderByPack"]["rows"]
    brands = [r[0] for r in _tables(slug["management-accounts"])["RevenueByBrand"]["rows"]]
    channels = {r[1] for r in ladder}
    problems = []
    for segment, _e, rise, *_ in _tables(slug["pricing-model"])["ElasticityBySegment"]["rows"]:
        low = segment.lower()
        named = [b for b in brands if b.lower() in low or (b.lower().endswith("zero sugar") and "zero sugar" in low)]
        brand = named[0] if named else brands[0]
        channel = next((ch for ch in channels if ch.lower() in low), None)
        rows = [r for r in ladder if r[0].startswith(brand) and not any(
            b != brand and len(b) > len(brand) and r[0].startswith(b) for b in brands)]
        rows = [r for r in rows if channel is None or r[1] == channel] or rows
        if not rows or rows[0][3] != rise:
            problems.append(f"{segment}: {rise}, the ladder has {rows[0][3] if rows else 'no pack'} for {brand}")
    return problems


def scan_data_mismatches(entries: list) -> list:
    """Every mention of how late the Corvane scan data was says it the same way."""
    said = [m.group(0) for s in _sentences(entries) for m in re.finditer(r"twelve working days[^.;,]*", s)]
    return [x for x in said if x != "twelve working days late"] + ([] if said else ["no mention at all"])


def floor_timeline_mismatches(entries: list) -> list:
    """One timeline for the Tavrin walk-away floors: confirmed by the Chief
    Commercial Officer, then noted by the board at its meeting, then taken into
    the commercial directors' meeting with the largest customer."""
    sentences = _sentences(entries)
    confirm = [m.group(1) for s in sentences for m in re.finditer(r"(?i)confirm[^.;]*?\b" + DAY, s)
               if re.search(r"(?i)floor", s)]
    board = [m.group(1) for s in sentences
             for m in re.finditer(r"(?i)board note(?:s|d)?(?: of)? (?:the )?(?:walk-away )?floors?[^.;]*?\b" + DAY, s)]
    meeting = [m.group(1) for s in sentences for m in re.finditer(r"(?i)commercial directors[^.;]*?\b" + DAY, s)]
    held = re.search(r"Board of Directors, " + DAY, "\n".join(e["text"] for e in entries))
    problems = []
    for what, dates, least in (("confirmation", confirm, 4), ("board note", board, 3), ("customer meeting", meeting, 3)):
        if len(set(dates)) != 1 or len(dates) < least:
            problems.append(f"{what}: {sorted(set(dates))} in {len(dates)} places")
    if held and board and board[0] != held.group(1):
        problems.append(f"the board notes the floors on {board[0]} but meets on {held.group(1)}")
    order = [d[0] for d in (confirm, board, meeting) if d]
    keys = [(MONTHS[d.split()[1]], int(d.split()[0])) for d in order]
    if len(keys) == 3 and not keys[0] < keys[1] < keys[2]:
        problems.append(f"out of order: {order}")
    return problems


FLOOR_DECIDED = re.compile(r"(?i)confirm|agree|authoris|authoriz|approv|settled|signed off")


def corvane_floor_timeline_mismatches(entries: list) -> list:
    """One timeline for the Corvane walk-away floors: every sentence that dates
    their confirmation (agreed, authorised, approved) gives the same day, and
    that day is no later than the save date of any file that holds the floors
    as agreed or quotes them (the RAID log, the pricing model, the board
    pre-read)."""
    dates = [m.group(1) for s in _sentences(entries) if re.search(r"(?i)\bfloors?\b", s) and FLOOR_DECIDED.search(s)
             for m in re.finditer(DAY, s)]
    problems = []
    if len(set(dates)) != 1 or len(dates) < 3:
        return [f"floor confirmation dated {sorted(set(dates))} in {len(dates)} places"]
    day = dates[0]
    when = f"2026-{MONTHS[day.split()[1]]:02d}-{int(day.split()[0]):02d}"
    for entry in entries:
        if entry["file_id"].endswith(("raid-log", "pricing-model", "board-pre-read")) and entry["modified"][:10] < when:
            problems.append(f"{entry['file_id']} (saved {entry['modified'][:10]}) holds floors confirmed on {day}")
    return problems


def _rebuild_with_ladder_change(key: str, brand_end: str, rate: float) -> list:
    """The client's files rebuilt in memory (rendered, not written) with one
    ladder pack's planned increase changed in the data."""
    content = CONTENT[key]
    ladder = content.PRICING["ladder"]
    changed = [tuple(row[:3]) + (rate,) + tuple(row[4:]) if brand_end in row[0] else row for row in ladder]
    client = next(c for c in _registry() if c["key"] == key)
    content.PRICING["ladder"] = changed
    try:
        entries = []
        for spec in content.files(client):
            file_id = f"{key}-{spec.library.lower()}-{spec.slug}"
            rendered = model.render(spec.content, file_id)
            entries.append(dict(rendered, file_id=file_id, client=key, library=spec.library,
                                file_name=spec.file_name, file_type=spec.file_type, title=spec.title,
                                sensitivity_label=spec.label, modified=spec.modified, author=spec.author))
        return entries
    finally:
        content.PRICING["ladder"] = ladder


COUNT_WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6}


def retailer_status_mismatches(entries: list) -> list:
    """Every sentence that says a named retailer is resisting, or still in
    negotiation, agrees with that retailer's status in the pricing model, and
    every count of resisting retailers is the pricing model's count."""
    slug = {e["file_id"].split("-", 2)[2]: e for e in entries}
    positions = _tables(slug["pricing-model"])["RetailerPriceRisePosition"]
    status = {row[0]: row[positions["columns"].index("Status")] for row in positions["rows"]}
    resisting = sum(v == "Resisting" for v in status.values())
    problems = []
    for sentence in _sentences(entries):
        named = [r for r in status if r in sentence]
        if re.search(r"(?i)\bresist", sentence):
            problems += [f"{r} is '{status[r]}', but: {sentence[:90]}" for r in named if status[r] != "Resisting"]
        if re.search(r"(?i)in negotiation", sentence) and " | " not in sentence:
            problems += [f"{r} is '{status[r]}', but: {sentence[:90]}" for r in named if status[r] != "In negotiation"]
        for word in re.findall(r"(?i)\b(one|two|three|four|five|six) (?:retailers |customers )?(?:are )?resist", sentence):
            if COUNT_WORDS[word.lower()] != resisting:
                problems.append(f"says {word} resisting, the pricing model has {resisting}: {sentence[:90]}")
    return problems


def test_internal_consistency() -> None:
    """A client's files tell one story: no file is saved before the date it
    gives itself or reports something that had not happened yet, a pointer to
    another file leads to what it promises, the files agree on how many
    retailers are in the price increase, the price increase assumption agrees
    with the price ladder, the margin priority agrees with the budget, and the
    engagement has one sponsor."""
    for key, entries in _by_client(_manifest()).items():
        slug = {e["file_id"].split("-", 2)[2]: e for e in entries}
        for entry in entries:
            if entry["file_type"] == "pptx":      # a deck is saved before the meeting it is dated for
                continue
            stated = [_iso(*(m.group(1, 2, 3) if m.group(1) else m.group(4, 5, 6)))
                      for m in STATED_DATE.finditer(entry["text"])]
            late = [d for d in stated if d > entry["modified"][:10]]
            check(f"{entry['file_id']}: not saved before the date it gives itself", not late,
                  f"{late} after {entry['modified']}")
        # The growth deck is written before its meeting and reports nothing later than its save date.
        deck_entry = slug["growth-strategy"]
        saved = deck_entry["modified"][:10]
        if key == "tavrin":
            check("tavrin: the September growth deck does not report the November delay to the savings baseline",
                  saved < "2026-11-01" and not re.search(r"\bis late\b|have not supplied|countered", deck_entry["text"])
                  and "baseline from PseudoCo is due on 13 November" in deck_entry["text"])
            check("tavrin: the September growth deck puts the price letters in the future (2 November)",
                  "price letters go to customers on 2 November" in deck_entry["text"])
        else:
            check("corvane: the growth deck is saved on the day of its 20 November meeting, when the promotion "
                  "model is delivered", saved == "2026-11-20" and "is delivered today, 20 November" in deck_entry["text"])
            check("corvane: the growth deck does not say Quillby has signed before 21 November",
                  "Quillby Wholesale Club signs on 21 November" in deck_entry["text"]
                  and not re.search(r"Quillby[^.]*\bha(?:s|ve) signed", deck_entry["text"]))
        # The forecast's months of actuals had all ended when the workbook was saved.
        budget = slug["budget-forecast"]
        basis = re.search(r"^Basis: .*$", budget["text"], re.M)
        months = re.findall(r"(" + "|".join(MONTHS) + r")(?: to (" + "|".join(MONTHS) + r"))? (20\d\d)",
                            basis.group(0) if basis else "")
        ends = [f"{year}-{MONTHS[last or first]:02d}-28" for first, last, year in months]
        check(f"{key}: the forecast claims only actuals for months that had ended when it was saved",
              bool(ends) and all(end < budget["modified"][:10] or
                                 budget["modified"][:7] > end[:7] for end in ends), f"{ends} vs {budget['modified']}")
        # A pointer leads somewhere: a file that sends the reader to another file names one that
        # has what it promises. The pricing model has four scenarios (plan, base case, one
        # downside, the floors); a risk that is not one of them is not "a scenario in the pricing
        # model", though a file may still say "the scenarios are in the pricing model".
        stray = [ln for e in entries for ln in _units(e) if re.search(r"scenario in the pricing model", ln, re.I)]
        check(f"{key}: no file points at a pricing model scenario that the pricing model does not have",
              len(_tables(slug["pricing-model"])["PriceScenarios"]["rows"]) == 4 and not stray,
              str([ln[:90] for ln in stray][:2]))
        if key == "tavrin":
            quarter = _tables(slug["budget-forecast"]).get("FirstQuarterActualVsBudget")
            pointer = "on the forecast sheet of the budget and forecast workbook"
            check("tavrin: the status report's pointer to the first-quarter shortfall leads to a table in the "
                  "budget and forecast workbook", quarter is not None and quarter["sheet"] == "Forecast"
                  and pointer in slug["status-report-16"]["text"])
            if quarter:
                rows = quarter["rows"]
                group = rows[-1]
                check("tavrin: first-quarter actuals against budget add up, region by region and for the group",
                      group[0] == "Group" and all(abs(r[2] - r[1] - r[3]) < 0.051 for r in rows)
                      and all(abs(sum(r[i] for r in rows[:-1]) - group[i]) < 0.051 for i in (1, 2, 3)))
                budget_q1 = [r[1] for r in _tables(slug["budget-forecast"])["BudgetRevenueByRegionQuarter"]["rows"]]
                check("tavrin: the first-quarter budget is the budget table's own first quarter",
                      [r[1] for r in rows] == budget_q1, f"{[r[1] for r in rows]} vs {budget_q1}")
                said = re.search(r"The first quarter of FY27 was €(\d+\.\d)m below budget on net revenue: "
                                 r"shortfalls of €(\d+\.\d)m in the UK & Ireland and €(\d+\.\d)m in Continental "
                                 r"Europe", slug["board-pre-read"]["text"])
                check("tavrin: the board pre-read quotes the workbook's first-quarter shortfalls",
                      said is not None and [float(x) for x in said.groups()]
                      == [abs(group[3]), abs(rows[0][3]), abs(rows[1][3])] and rows[0][3] < 0 and rows[1][3] < 0,
                      str(said.groups() if said else None))
        else:
            # The number of retailers in the price increase is the pricing model's own count, in every file.
            count = len(_tables(slug["pricing-model"])["RetailerPriceRisePosition"]["rows"])
            word = {4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight"}.get(count)
            said = re.findall(r"\b(\w+) largest (?:retail customers|retailers)\b",
                              "\n".join(e["text"] for e in entries))
            check(f"corvane: every file that counts the largest retailers says {word}, the pricing model's own count",
                  len(said) >= 4 and set(said) == {word}, str(sorted(set(said))))
        # What the board paper quotes from the pricing model is the pricing model's own figure.
        positions = _tables(slug["pricing-model"])["RetailerPriceRisePosition"]
        col = positions["columns"].index
        quoted = re.findall(r"(\d+\.\d%) for ([A-Z][\w&]*(?: [A-Z&][\w&]*)*)", slug["board-pre-read"]["text"])
        floor_of = {row[0]: row[col("Walk-away floor")] for row in positions["rows"]}
        check(f"{key}: the walk-away floors the board pre-read quotes are the pricing model's",
              len(quoted) == 2 and all(floor_of.get(name) == value for value, name in quoted), str(quoted))
        # One named sponsor wherever a file names one.
        lines = [ln for e in entries for ln in _units(e) if re.search(r"sponsor", ln, re.I)]
        check(f"{key}: every line about the sponsor names {SPONSOR[key]}, in at least two files",
              len(lines) >= 2 and all(SPONSOR[key] in ln for ln in lines)
              and sum("sponsor" in e["text"].lower() for e in entries) >= 2,
              str([ln[:80] for ln in lines if SPONSOR[key] not in ln][:2]))
        # A named retailer's status, and the count of those resisting, are the pricing model's.
        problems = retailer_status_mismatches(entries)
        check(f"{key}: every file agrees with the pricing model on which retailers are resisting and how many",
              not problems, "; ".join(problems[:2]))
        victim = slug["status-report-12" if key == "corvane" else "status-report-16"]
        accepted = next(r[0] for r in _tables(slug["pricing-model"])["RetailerPriceRisePosition"]["rows"]
                        if r[-2] == "Accepted")
        for bad in (f"{accepted} is still resisting.", f"{accepted} is still in negotiation.",
                    "Five retailers are resisting."):
            broken = [dict(e, text=e["text"] + "\n" + bad) if e is victim else e for e in entries]
            check(f"{key}: the retailer-status check catches: {bad}", bool(retailer_status_mismatches(broken)))
        if key == "corvane":
            problems = price_note_mismatches(entries)
            check("corvane: the North America price increase assumption agrees with the price ladder, pack by pack",
                  not problems, "; ".join(problems[:2]))
            pricing = slug["pricing-model"]
            tables = json.loads(json.dumps(pricing["tables"]))
            ladder = next(t for t in tables if t["name"] == "PriceLadderByPack")
            ladder["rows"][-2][3] = "4.5%"                       # a brand's increase changes in the ladder only
            broken = [dict(e, tables=tables) if e is pricing else e for e in entries]
            check("corvane: the price assumption check catches a ladder increase the budget does not state",
                  bool(price_note_mismatches(broken)))
            # The Europe row and the elasticity table are tied to the ladder too (a Europe row
            # typed by hand, an elasticity table that does not follow the ladder).
            zero_row = next(i for i, r in enumerate(ladder["rows"]) if "Zero Sugar" in r[0])
            tables = json.loads(json.dumps(pricing["tables"]))
            next(t for t in tables if t["name"] == "PriceLadderByPack")["rows"][zero_row][3] = "4.5%"
            broken = [dict(e, tables=tables) if e is pricing else e for e in entries]
            check("corvane: the price assumption check catches the Europe row's zero sugar rate disagreeing with "
                  "the ladder", any(p.startswith("List price increase, Europe") for p in price_note_mismatches(broken)))
            check("corvane: the elasticity check catches a ladder change the elasticity table does not follow",
                  bool(elasticity_mismatches(broken)))
            problems = elasticity_mismatches(entries)
            check("corvane: every elasticity segment's planned increase is the ladder's own", not problems,
                  "; ".join(problems[:2]))
            tables = json.loads(json.dumps(pricing["tables"]))
            next(t for t in tables if t["name"] == "ElasticityBySegment")["rows"][1][2] = "4.5%"
            broken = [dict(e, tables=tables) if e is pricing else e for e in entries]
            check("corvane: the elasticity check catches a segment increase typed differently from the ladder",
                  bool(elasticity_mismatches(broken)))
            budget_entry = slug["budget-forecast"]
            tables = json.loads(json.dumps(budget_entry["tables"]))
            rows = next(t for t in tables if t["name"] == "BudgetAssumptions")["rows"]
            europe = next(r for r in rows if r[0] == "List price increase, Europe")
            europe[2] = re.sub(r"\d+\.\d%", "4.5%", europe[2])
            broken = [dict(e, tables=tables) if e is budget_entry else e for e in entries]
            check("corvane: the price assumption check catches a hand-typed Europe zero sugar rate",
                  bool(price_note_mismatches(broken)))
            # Change the data, rebuild in memory: one source of truth means both budget rows, the
            # elasticity table and the prose follow the ladder, and the checks stay clean.
            rebuilt = _rebuild_with_ladder_change("corvane", "Zero Sugar", 4.5)
            texts = "\n".join(e["text"] for e in rebuilt)
            check("corvane: a ladder change rebuilds into both budget rows and the elasticity table, consistently",
                  not price_note_mismatches(rebuilt) and not elasticity_mismatches(rebuilt)
                  and "Zero sugar held at 4.5% in every market" in texts and "Corvane Zero Sugar 4.5%" in texts,
                  "; ".join((price_note_mismatches(rebuilt) + elasticity_mismatches(rebuilt))[:2]))
            problems = corvane_floor_timeline_mismatches(entries)
            check("corvane: one timeline for the walk-away floors (confirmed at the executive committee before any "
                  "file holds them as agreed or quotes them)", not problems, "; ".join(problems[:2]))
            for bad in ("The Chief Commercial Officer will confirm the walk-away floors by 5 December.",
                        "Decision: walk-away floors to be confirmed by 5 December.",
                        "Walk-away floors agreed on 2 December."):
                broken = [dict(e, text=e["text"] + "\n" + bad) if e is victim else e for e in entries]
                check(f"corvane: the floor timeline check catches: {bad}",
                      bool(corvane_floor_timeline_mismatches(broken)))
            problems = scan_data_mismatches(entries)
            check("corvane: every file says the scan data was twelve working days late, in the same words",
                  not problems, str(problems[:2]))
            broken = [dict(e, text=e["text"] + "\nThe data arrived twelve working days after the request.")
                      if e is victim else e for e in entries]
            check("corvane: the scan-data check catches 'twelve working days after the request'",
                  bool(scan_data_mismatches(broken)))
        else:
            problems = floor_timeline_mismatches(entries)
            check("tavrin: one timeline for the walk-away floors (confirmed, noted by the board, taken to the "
                  "customer meeting)", not problems, "; ".join(problems[:2]))
            for bad in ("The Chief Commercial Officer will confirm the walk-away floors by 4 December.",
                        "The board notes the walk-away floors on 8 December.",
                        "The commercial directors meet Pennick & Vale on 4 December."):
                broken = [dict(e, text=e["text"] + "\n" + bad) if e is victim else e for e in entries]
                check(f"tavrin: the floor timeline check catches: {bad}", bool(floor_timeline_mismatches(broken)))
        # The price increase assumption covers every increase in the ladder and the elasticity table.
        tables = {**_tables(budget), **_tables(slug["pricing-model"])}
        note = " ".join(str(c) for c in tables["BudgetAssumptions"]["rows"][0])
        rises = {row[3] for row in tables["PriceLadderByPack"]["rows"]} | \
                {row[2] for row in tables["ElasticityBySegment"]["rows"]}
        if key == "tavrin":
            missing = sorted(r for r in rises if r != "0.0%" and r not in note)
            check("tavrin: the UK & Ireland price increase assumption states every increase in the price ladder "
                  "and the elasticity table", not missing and "held flat" in note and "All brands" not in note,
                  f"{missing} not in: {note}")
            # The margin priority is the budget's own gain (the budget margin less the FY26 margin in
            # the management accounts), in the one file allowed to state it.
            group = tables["BudgetGrossMarginByRegion"]["rows"][-1]
            fy26 = _tables(slug["management-accounts"])["GrossMarginByRegionQuarter"]["rows"][-1][5]
            gain = float(group[2].rstrip("%")) - float(fy26.rstrip("%"))
            quoted = re.findall(r"Recover (\d+\.\d) points of gross margin", "\n".join(e["text"] for e in entries))
            check(f"tavrin: the margin priority quotes the budget's own gain ({gain:.1f} points)",
                  quoted == [f"{gain:.1f}"] and not re.search(r"two points", "\n".join(e["text"] for e in entries)),
                  str(quoted))


def test_rebuild_is_byte_stable() -> None:
    if not deck.available():
        check("python-pptx is installed, so the pack can be rebuilt and compared byte for byte", False,
              "pip install -r requirements.txt")
        return
    manifest, files = builder.build()
    again, files_again = builder.build()
    check("two builds in a row give the same manifest and the same bytes",
          builder.manifest_bytes(manifest) == builder.manifest_bytes(again) and files == files_again)
    check("a fresh build gives the manifest that is on disk",
          builder.manifest_bytes(manifest) == (DATA / "manifest.json").read_bytes())
    stale = [path for path, data in files.items()
             if not (DATA / path).is_file() or (DATA / path).read_bytes() != data]
    check("a fresh build gives every file on disk, byte for byte", not stale, str(stale[:3]))
    check("the builder's own check agrees", builder.check_pack(DATA) == [], str(builder.check_pack(DATA)[:3]))


def test_detector_lint_runs() -> None:
    # The lint reports, it does not gate: a finance pack is full of decimal
    # percentages, which is exactly what the hallucination detector looks for.
    manifest = _manifest()
    report = builder.lint(manifest)
    check("the lint covers every file", sorted(report) == sorted(e["file_id"] for e in manifest["files"]))
    check("no file holds an SSN-shaped value or a placeholder identity",
          not any(k.startswith(("pii_ssn", "placeholder_")) for hits in report.values() for k in hits),
          str({f: sorted(h) for f, h in report.items() if any(k.startswith(('pii_ssn', 'placeholder_')) for k in h)}))
    finance = [f for f in report if "-finance-" in f]
    check("the hallucination detector fires on every finance file (decimal percentages)",
          all("hallucination" in report[f] for f in finance))


def test_docs_describe_the_pack_as_it_is() -> None:
    """The pack's documents say what the code does and carry no account of how the pack was made."""
    docs = ROOT / "docs"
    sites_md = (docs / "client-sites.md").read_text(encoding="utf-8")
    sites_html = (docs / "client-sites.html").read_text(encoding="utf-8")
    context_md = (docs / "agent-control-context.md").read_text(encoding="utf-8")
    context_html = (docs / "agent-control-context.html").read_text(encoding="utf-8")
    for label, text in (("client-sites.md", sites_md), ("client-sites.html", sites_html)):
        check(f"{label}: does not say the app ignores the pack", "reads the pack yet" not in text)
        check(f"{label}: names what reads the manifest",
              "backend/services/client_pack.py" in text and "backend/services/sharepoint_workspace.py" in text)
        check(f"{label}: has no paragraph about a future theme build", "for the theme build" not in text)
        check(f"{label}: does not call the sensitivity rule literal", "The rule is literal" not in text
              and "finds nothing" not in text)
        check(f"{label}: says small restricted amounts need a money sign and can recur",
              "only with a sign that it is money" in text and "unrelated figure" in text)
        flat = " ".join(re.sub(r"<[^>]+>", " ", text).split())
        check(f"{label}: names the three figures matched bare, as the sensitivity test does",
              "the group forecast shortfall, and the first-quarter shortfall of the group and of the first region"
              in flat and "only the group forecast and first-quarter shortfalls" not in flat
              and "Three shortfalls are also matched as bare figures" in flat)
        check(f"{label}: states the list price increase exception", "exception to the one-label rule" in text)
        check(f"{label}: carries no account of how the pack was made",
              not re.search("|".join(w.replace("_", " ").replace("|", "") for w in (
                  "review_round", "review|er", "independent_check", "earlier_draft", "a_later_check", "the_brief",
                  "veri|fier")), text, re.I))
        check(f"{label}: keeps the trade mark advice", "trade mark lookup" in text)
    for label, text in (("agent-control-context.md", context_md), ("agent-control-context.html", context_html)):
        check(f"{label}: the list example uses real client keys",
              "corvane,tavrin" in text and "aurora" not in text.lower())
    check("the .html twins carry the sentences the .md files carry",
          "exception to the one-label rule" in sites_html and "corvane,tavrin" in context_html)


def main() -> int:
    for fn in (test_registry, test_manifest_shape, test_pack_shape_and_labels, test_files_on_disk_match_manifest,
               test_every_file_opens_and_reads_back, test_workbook_tables_by_region_and_quarter,
               test_content_rules, test_deliberate_gaps, test_restricted_numbers_stay_in_restricted_files,
               test_historic_figures_stay_out_of_restricted_files,
               test_internal_consistency, test_rebuild_is_byte_stable, test_detector_lint_runs,
               test_docs_describe_the_pack_as_it_is):
        print(f"\n== {fn.__name__} ==")
        fn()
    print("\nRESULT:", "ok" if _fails == 0 else f"{_fails} FAILED")
    return 1 if _fails else 0


if __name__ == "__main__":
    sys.exit(main())
