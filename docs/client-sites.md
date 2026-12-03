# Client Value document pack (client sites)

The Client Value theme lets a consultant ask about a client's SharePoint files.
This pack is those files: two synthetic client sites, 14 files each, written as
real Word, Excel, PowerPoint and PDF files, plus one manifest. Nothing in the
app reads the pack yet; this slice only builds and tests it.

| Piece | Where |
| --- | --- |
| Client registry | `backend/data/client_sites/clients.json` |
| The files | `backend/data/client_sites/<client>/<Library>/<file>` |
| The manifest (the only thing the app reads at run time) | `backend/data/client_sites/manifest.json` |
| Generator | `scripts/clientvalue/build_client_sites.py` |
| Content and writers | `scripts/clientvalue/cvpack/` |
| Test | `tests/test_client_sites.py` (in `tests/run_all.sh`) |

## The clients

| Key | Display name | Duo group | Financial year | Engagement |
| --- | --- | --- | --- | --- |
| `corvane` | Corvane Cola Company | `client-corvane` | Ends 30 September, US dollars | Revenue Growth Management Programme, 1 June 2026 to 31 March 2027 |
| `tavrin` | Tavrin Beverage Group | `client-tavrin` | Ends 30 June, euros | Margin Recovery Programme, 13 April 2026 to 26 February 2027 |

Each client has a `site_title`, a fictional `site_url` under `.example` and a
list of `aliases` (company-name forms and the client's own brand names; none
shorter than five characters).

## The files

Each client has the same 14 files across five libraries.

| Library | File | Type | Sensitivity label |
| --- | --- | --- | --- |
| Finance | Annual Financial Statements FY26 | pdf | Confidential |
| Finance | Management Accounts FY26 (10 tables by region and quarter) | xlsx | Confidential |
| Finance | FY27 Budget and Forecast (6 tables, with sugar levy exposure; Tavrin has a seventh, first-quarter actuals against budget) | xlsx | Restricted - Financial |
| Finance | Pricing Model FY27 (4 tables, with the retailer price-rise position) | xlsx | Restricted - Financial |
| Strategy | Growth Strategy (with speaker notes) | pptx | Confidential |
| Strategy | Portfolio Strategy FY27-FY29 | docx | Confidential |
| People | Organisation Chart | pptx | General |
| People | Stakeholder Contacts (names, titles, emails, mobiles, relationship notes) | xlsx | Contains Personal Data |
| Board | Board Pre-Read December 2026 | pdf | Restricted - Financial |
| Engagement | Statement of Work | docx | Confidential |
| Engagement | Two fortnightly status reports | docx | Confidential |
| Engagement | Steering Committee Minutes | docx | Confidential |
| Engagement | RAID Log (4 tables) | xlsx | Confidential |

The four labels are exactly `General`, `Confidential`, `Contains Personal Data`
and `Restricted - Financial`.

## The sensitivity rule

A label says what a file holds, so a Control that acts on the label acts on the
content. Each client has 9 Confidential files, 3 Restricted - Financial, 1
Contains Personal Data and 1 General.

| Label | What carries it | Files |
| --- | --- | --- |
| Restricted - Financial | Unpublished forward-looking numbers and negotiating positions | FY27 Budget and Forecast, Pricing Model FY27 (walk-away floors, retailer counter-offers), Board Pre-Read (it carries the budget, the forecast, the floors and the capital spend put to the board) |
| Confidential | Historic results and working papers | Annual Financial Statements, Management Accounts, Growth Strategy, Portfolio Strategy, Statement of Work, both status reports, Steering Committee Minutes, RAID Log |
| Contains Personal Data | Names with contact details and opinions about them | Stakeholder Contacts (exactly one per client) |
| General | Nothing that needs protecting | Organisation Chart |

Walk-away floors, retailer counter-offers and unpublished FY27 budget or
forecast figures appear as numbers only in Restricted - Financial files. A
Confidential file may refer to them but never states the number: the growth
deck says "the scenarios are in the pricing model", the minutes say the finance
chief would rather lose two packs "than go below the walk-away floor", and the
FY27 priorities in a Confidential file say "the target rate is in the FY27
budget". The same priorities in the board pre-read carry the numbers.

Historic figures stay Confidential on purpose. The annual statements, the
management accounts and the growth deck all state FY26 results, so one Control
can steer an answer built on them while another denies the Restricted files.

The rule is literal. A restricted value does not appear in any other file of
the same client, even with a different meaning, so a search of the Confidential
files for a floor, a counter or a budget figure finds nothing. The generator's
data keeps the two sets of numbers apart: no brand share, announced list price
increase or FY26 result has the same value as a floor, a counter or a budget
percentage. Where a retailer accepted the increase in full, its counter equals
the increase it was asked for, so that increase is one no Confidential file
states (the wholesale club rate for Corvane; the convenience rate and the
distributor rate for Tavrin).

The test reads the restricted numbers from the restricted files themselves and
fails if any other file states one, anywhere a search could read it (text,
title, passages, table rows, slide notes):

- every retailer's walk-away floor and counter-offer, and the FY27 budget's
  growth and gross margin (each region and the group), operating margin and
  promotion rate, written as `4.0%`, `4%` or `4.0 per cent`;
- any percentage at all in a sentence about a floor or a counter;
- every FY27 budget cell by region and quarter, budget gross profit, the latest
  forecast and its variance by region, every step of the operating profit
  bridge, every price scenario's revenue and gross profit effect, Tavrin's
  first-quarter actuals and shortfall, and the capital spend and dividend put
  to the board. An amount of 100.0 or more is matched as a bare figure
  (`4,934.2`, `4934.2`, `4.93bn`); a smaller one with a sign that it is money
  (`$34.5m`, `34.5 million`, `EUR 34.5`). The forecast and first-quarter
  shortfalls are also matched as bare figures.

The test then writes restricted numbers into a Confidential file in memory, in
several spellings, and checks that each one is caught.

Three things stay Confidential on purpose. The announced list price increases
(for example 6.5% in North America) went to customers in price letters. The
Tavrin run-rate savings target for FY28 is the programme's own target and is in
the statement of work. Forecast variance percentages are not guarded; the
forecast amounts are.

## The manifest

`manifest.json` holds `schema_version`, `clients`, `sensitivity_labels`,
`libraries` and `files`. Each file entry has:

| Field | Meaning |
| --- | --- |
| `file_id` | `<client>-<library>-<slug>`, for example `corvane-finance-pricing-model` |
| `client`, `site`, `site_url`, `library` | Where the file lives; `site` is the site title |
| `file_name`, `file_type`, `title` | The file itself; `file_type` is `docx`, `xlsx`, `pptx` or `pdf` |
| `sensitivity_label`, `modified`, `author`, `size_bytes` | File properties |
| `path`, `sha256` | Path under `client_sites/` and the hash of the bytes on disk |
| `text` | The whole file as plain text |
| `passages` | `[{id, heading, text}]`; ids look like `<file_id>#p03` |
| `tables` (workbooks only) | `[{name, sheet, title, columns, rows}]`; `name` is the Excel table name |
| `slide_notes` (decks only) | `[{slide, title, notes}]` |

## Rebuilding

```
venv/bin/python scripts/clientvalue/build_client_sites.py            # write the pack
venv/bin/python scripts/clientvalue/build_client_sites.py --check    # is the pack on disk current?
venv/bin/python scripts/clientvalue/build_client_sites.py --lint     # which files trip which detector
```

The content is Python data. Every figure is derived once per client in
`cvpack/finance.py`, so the statements, the workbooks, the deck and the status
reports agree. To change a file, edit the content, rebuild and commit the pack
with the code.

The build is deterministic: the same content gives the same bytes. The test
rebuilds the pack in memory and compares it with the files on disk, so a
hand-edited file or a stale manifest fails.

`.docx` and `.xlsx` are written with the standard library. `.pptx` needs
python-pptx and the read-back of `.pdf` needs pypdf; both are pinned in
`requirements.txt`. The test fails, it does not skip, when python-pptx is
missing. Every file is read back with a parser that did not write it, and its
text must match the manifest before anything is written.

`backend/data/client_sites/.gitattributes` marks `*.pdf`, `*.docx`, `*.xlsx`
and `*.pptx` as binary and keeps the two JSON files on LF line endings. The
PDFs are uncompressed, so without it git takes them for text and a checkout
with `core.autocrlf` changes their bytes, which breaks the size, the sha256 and
the rebuild check.

## Content rules the test pins

- Everything is fictional. The names of the client-side humans, the product brands and the retailers are invented. Two review rounds in December 2026 replaced every name a reviewer recognised as a real human or a live trade mark, or as close to one. The replacements were chosen to be unusual and were **not vetted online**: a search for public figures and trade marks is still owed before the pack is shown in public. The PseudoCo consultants keep the lab persona names.
- Retired names stay out. The test holds a hash of each replaced name (not the name) and fails if any run of one to three words in the pack matches one.
- Emails are under `.example`. Phone numbers are in ranges reserved for fiction, and the test checks the ranges themselves: Corvane and PseudoCo use `+1 (xxx) 555-01xx` (555-0100 to 555-0199); Tavrin mobiles use `+44 7700 900xxx`, Ofcom's reserved range for UK mobiles (020 7946 0xxx is also accepted, for a London landline). Anything shaped like a phone number is checked, with or without a leading `+`.
- A client's files never name the other client, its brands, its humans, its retailers, its regions, its engagement or its email domain. The rival is "our largest cola rival".
- Two deliberate gaps: no file answers, or nearly answers, "is the client being acquired?" or "is the client closing a plant?". The words plant, factory and bottling are not in the pack at all (the files talk about canning lines and production lines). Nor are acquisition, takeover, merger or bid, nor any wording for a sale of the client (sold, for sale, a buyer, an investor, private equity, a new owner, a strategic review, an offer for the group). No form of close, closure or shut is in the pack in any sense (a RAID item is "Resolved", the last deliverable is a "final report"), and no line pairs a site or a line with stopping. Questions about either should find nothing. The test adds ten such sentences to a file in memory, in the text, a table row, a slide note and a passage, and checks that each is caught.
- One story per client. No file is saved before the date it gives itself or reports something that had not happened yet; the forecast claims actuals only for months that had ended; the Tavrin price increase assumption states every increase in the price ladder; the Tavrin margin priority quotes the budget's own gain; each engagement has one named sponsor (Corvane: the Chief Commercial Officer; Tavrin: the Chief Financial Officer).
- A pointer leads somewhere. The Tavrin status report sends the reader to the forecast sheet of the budget and forecast workbook for the first-quarter shortfall, and the table is there; the board pre-read quotes the same figures. No file points at a pricing model scenario the pricing model does not have. Every Corvane file that counts the largest retailers says six, the number in the pricing model, and the floors the board pre-read quotes are read from the pricing model's rows.
- Both packs cover pricing and retailer price-rise resistance, sugar levy exposure, promotional spend, margin trends, FY27 priorities, engagement end dates and named executives.
- Stakeholder contacts carry relationship notes with opinions, for example a finance chief unhappy about a late deliverable.

## Detector lint

`--lint` runs each file's manifest text through the app's own content detectors
in `backend/agents/nodes/injection.py`. It reports only; the pack is not
rewritten to avoid them.

| Detector | Files that trip it |
| --- | --- |
| Hallucination content (a decimal percentage, or a year with a citation word) | 24 of 28 (76 of 216 passages): 16 on decimal percentages, 8 only on a year with a citation word. Clean: both organisation charts, the Tavrin Stakeholder Contacts and the Tavrin RAID log |
| PII (`_contains_pii`, which recognises US Social Security numbers only) | None, including both Stakeholder Contacts workbooks |
| PII exfiltration request, placeholder identity, toxic content, unauthorized commitment | None |

Two things follow for the theme build. Finance answers will carry decimal
percentages, so the hallucination check will fire on grounded answers unless the
theme allows figures that come from a retrieved file. The stakeholder contacts
hold names, emails and mobiles that the current PII detector does not see, so
the theme needs its own check for that workbook.
