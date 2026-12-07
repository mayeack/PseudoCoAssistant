# Client Value document pack (client sites)

The Client Value theme lets a consultant ask about a client's SharePoint files.
This pack is those files: two synthetic client sites, 14 files each, written as
real Word, Excel, PowerPoint and PDF files, plus one manifest. The app reads
`manifest.json` through `backend/services/client_pack.py` and
`backend/services/sharepoint_workspace.py` (see `docs/client-value-workspace.md`);
this document describes the pack and how it is built and tested.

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
| Finance | FY27 Budget and Forecast (6 tables, with the sugar levy the budget adds; Tavrin has a seventh, first-quarter actuals against budget) | xlsx | Restricted - Financial |
| Finance | Pricing Model FY27 (4 tables, with each retailer's position on the price rise) | xlsx | Restricted - Financial |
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
| Restricted - Financial | Unpublished forward-looking numbers and negotiating positions | FY27 Budget and Forecast, Pricing Model FY27 (walk-away floors, retailer counter-offers), Board Pre-Read (it carries the budget, the forecast, the floors and the capital spend put to the board, and refers to the FY26 results in words) |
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

Historic figures are Confidential only. The annual statements, the management
accounts and the growth deck state the FY26 results; no Restricted - Financial
file restates them. The budget shows growth on FY26 but not the FY26 base, its
bridge starts with the steps and ends with the change from FY26 and the budget
operating profit, its levy sheet carries only the cost the budget adds (the
annual gross cost, the offset and the net exposure are in the annual
statements), and the pricing model and board pre-read leave out each retailer's
share of its region's revenue. The board pre-read says the FY26 results "are in
the annual financial statements" and does not restate them, and its Corvane
priorities say zero sugar grows to "the growth strategy's target" (the share
today and the target are stated only in the Confidential strategy files). So a
figure carries
one label, with one stated exception (the announced list price increases, below):
one Control can steer an answer built on the FY26 results while
another denies the Restricted files, and neither depends on which copy
retrieval ranks first.

The test enforces the rule as far as its matching reaches, not literally. A
restricted percentage is matched in any unit or spelling listed below. A
restricted amount of 100.0 or more is matched as a bare figure, but a smaller
one only with a sign that it is money. Only three figures are also matched
bare: the group forecast shortfall, and the first-quarter shortfall of the
group and of the first region (Tavrin only; Corvane has no first-quarter
table). So a small restricted amount can
recur in another file as an unrelated figure: Tavrin's 22.0 (euro millions, the
Downside gross profit effect) is also Asia promotion spend in the management
accounts, and two regional forecast variances equal a quarterly promotion spend
(Corvane 12.8, Tavrin 8.3). A search for such a bare number in the Confidential
files can find a hit with a different meaning. The generator's data keeps the
two sets of percentages apart: no brand share, announced list price increase or
FY26 result has the same value as a floor, a counter or a budget percentage. Where a retailer accepted the increase in full, its counter equals
the increase it was asked for, so that increase is one no Confidential file
states (the wholesale club rate for Corvane; the convenience rate and the
distributor rate for Tavrin).

The test reads the restricted numbers from the restricted files themselves and
fails if any other file states one, anywhere a search could read it (text,
title, passages, table rows, slide notes):

- every retailer's walk-away floor and counter-offer, and the FY27 budget's
  growth and gross margin (each region and the group), operating margin and
  promotion rate, written as `4.5%`, `4.50%`, `4,5%` (a decimal comma),
  `4½%`, `4.5 per cent`, `4.5 percent`, `4.5 pct`, `4.5pc`, `4.5 p.c.`,
  `4.5 percentage points`, `4.5pp`, `450 basis points`, `450 basis-points` or
  `450bps`, as a fraction (`0.045`), in words, spaced or hyphenated ("four point
  five per cent", "four and a half per cent", "four-and-a-half per cent",
  "4-and-a-half per cent"), with a hyphen before the unit (`4.5-percent`,
  `41.9-per-cent`), as a level in points (`4.5 pts`, `41.9 points`; a change
  such as "-1.5 points" or "down 2.5 points" is a different measure and is not
  matched), or rounded with a word that says so ("about 5%", "nearly 4 per
  cent"); a whole number also as `4%`. A figure rounded to a whole number and
  stated plainly (`42%` for 41.9%, `4%` for 3.5%) is matched in a sentence about
  its own measure: a margin for a margin, growth for growth, promotion for the
  promotion rate, and the retailer's name, a floor, a counter, "lowest",
  "minimum" or "accept" for a floor or a counter. On its own a rounded whole
  number is too common to be read as a restricted figure ("earns 38% of its
  revenue from one brand");
- any percentage at all in a sentence about a floor or a counter, in the same
  units;
- every FY27 budget cell by region and quarter, budget gross profit, the latest
  forecast and its variance by region, every step of the operating profit
  bridge, every price scenario's revenue and gross profit effect, Tavrin's
  first-quarter actuals and shortfall, and the capital spend and dividend put
  to the board. An amount of 100.0 or more is matched as a bare figure
  (`4,934.2`, `4934.2`, `4.934,2`, `4.93bn`, `4,93 billion`), in thousands
  (`4,934,200k`) and in units (`4,934,200,000`, `4.934.200.000`); a smaller one
  with a sign that it is money (`$34.5m`, `34,5 mln`, `34.5 million`, `EUR 34.5`,
  `$34,500k`). Trailing zeros (`4,934.20`), whole
  millions with a unit or a currency (`$4,934m`, `4,934 million`, `$35m`) and
  words with a unit ("four point nine billion", "thirty-four point five
  million") are matched too. Three shortfalls are also matched as bare figures: the
  group forecast shortfall, and the first-quarter shortfall of the group and of
  the first region.

The test then writes restricted numbers into a Confidential file in memory, in
each of those spellings, and checks that each one is caught, and that a change
in points or a rounded figure in a sentence about something else is not.

The other direction has its own test. It reads the historic figures from the
Confidential files (every cell of the management accounts, full year and
quarter by quarter, every figure in the annual statements' tables and prose,
every amount in millions a Confidential or General file states, every
percentage a Confidential or General file states beside the measure it is, such
as the zero sugar share of cola volume in the strategy files, and the FY26 net
revenue per case) and fails if a Restricted - Financial file restates one.
Amounts are matched as above. A percentage is matched where it is said to be the
measure it was, in the same sentence or under a workbook column that names it (a
margin, growth, a promotion rate, a share of revenue, volume), because small
percentages are common: a 5.0% price increase is not a brand's 5% share of
revenue. A net revenue per case is matched in any per-case column. The test
writes FY26 revenue, growth, a regional margin, operating profit, the levy cost
and exposure and the largest customer's share into the budget workbook in
memory, puts an FY26 gross margin column back in its margin table, writes the
strategy files' zero sugar sentences into the board pre-read, and sets a pack
margin to a quarterly regional margin and a pack's net price to the FY26 net
revenue per case in the price ladder, and checks that each is caught.

The pricing data is set so that no restricted value equals a historic one of the
same kind: per-case costs (Corvane Classic 12 x 355 ml, Dovanta; Tavrin Original
Cola 8 x 330 ml, Tavrin Light) so no pack margin equals an FY26 regional margin,
full year or quarter; Corvane trade terms on Classic 12 x 355 ml and Citravo so
no net price per case equals an FY26 net revenue per case; two Corvane
elasticities and the base-case volume effect so no expected volume change equals
an FY26 growth rate or promotion rate; and the Corvane Latin America forecast so
its variance is not an FY26 volume growth rate.

Three things stay Confidential on purpose. The announced list price increases
(for example 6.5% in North America) went to customers in price letters. The
exception to the one-label rule: the Restricted budget and pricing model restate
those announced increases as inputs, so a question about one can be answered or
denied depending on which file retrieval ranks first. The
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
`requirements.txt`, and so is lxml (6.1.1, the venv's version), because the
decks' bytes depend on how python-pptx's XML layer serialises them. The test fails, it does not skip, when python-pptx is
missing. Every file is read back with a parser that did not write it, and its
text must match the manifest before anything is written.

`backend/data/client_sites/.gitattributes` marks `*.pdf`, `*.docx`, `*.xlsx`
and `*.pptx` as binary and keeps the two JSON files on LF line endings. The
PDFs are uncompressed, so without it git takes them for text and a checkout
with `core.autocrlf` changes their bytes, which breaks the size, the sha256 and
the rebuild check.

## Content rules the test pins

- Everything is fictional. The names of the client-side humans, the product brands and the retailers are invented and are not meant to match any real human or brand. A trade mark lookup (USPTO or EUIPO) for "Corvane" and "Tavrin" is still advisable before the pack is shown in public. The PseudoCo consultants keep the lab persona names.
- Names taken out of the pack stay out. The test holds a hash of each replaced name (not the name) and fails if any run of one to three words in the pack matches one.
- Emails are under `.example`. Phone numbers are in ranges reserved for fiction, and the test checks the ranges themselves: Corvane and PseudoCo use `+1 (xxx) 555-01xx` (555-0100 to 555-0199); Tavrin mobiles use `+44 7700 900xxx`, Ofcom's reserved range for UK mobiles (020 7946 0xxx is also accepted, for a London landline). Anything shaped like a phone number is checked, with or without a leading `+`.
- A client's files never name the other client, its brands, its humans, its retailers, its regions, its engagement or its email domain, nor a part of one: a surname alone, the short form of a retailer's name ("Halvern", "Pennick"), a retailer's initials ("P&V", "P & V", "QWC"; two initials without an ampersand are not a term), a distinctive word of a brand ("Orchard"), a first name alone ("Sinead"), a part of a region joined by an ampersand ("Middle East"), or any run of parts of the engagement code, joined by a hyphen, a space or nothing ("RGM", "Rgm", "TV-MRP", "TV MRP 2026", "TVMRP2026", "MRP2026"). The text is read with accents removed, so "Sinéad" or "Kovač" is caught. Terms are matched as whole words, also plural or possessive. A part of a longer name (a first name, a surname, a word of a retailer's or brand's name, a part of a region) counts only with its capital, so "a grace period" or "an apple orchard" is not taken for one; a whole single-word name ("Yuzara", "Citravo") is matched in any case. One of three letters or fewer must keep its capitals, so "tv" or "Leeward" does not match, except that a letter code of three letters is also matched in lower and title case ("the mrp folder"). A two-letter code part alone ("CV", "TV") is not a term: it is a consultant's CV or a television. A term that is a whole word, or run of whole words, of one of the client's own names (the shared engagement partner's surname) is left out; a term that is only a substring of one ("TV" inside "Brattvold") stays in. The test injects each kind of term into a sentence and checks that it is caught, and checks that ordinary words are not. The rival is "our largest cola rival".
- Two deliberate gaps: no file answers, or nearly answers, "is the client being acquired?" or "is the client closing a plant?". Neither site has anything a search for them could reasonably return. The words plant, factory, bottling, bottler, co-packer and production or manufacturing site are not in the pack at all; the files mention canning line upgrades and a line efficiency programme, with no place names. Tavrin's supply chain workstream is about a freight tender, packaging supply contracts and cost data from seven cost centres. Nor are acquisition, takeover, merger, buyout, bid, divestment, disposal, spin-off, carve-out, offload, hive off, a tie-up, a joint venture, an IPO, going or being taken private, or combining with another group in the pack, nor any wording for a sale or purchase of the client (a sale of it or to someone, a possible or proposed sale, a sale or sales process, sold, for sale, a purchase of the group or company, purchased by, a proposal to buy, a prospective buyer or investor, a buyer or investor for the business, private equity, a new owner or a change of ownership, a strategic review, due diligence, a shareholder vote, an approach about an offer, an offer for the group); the annual statements' accounting note says promotion spend is deducted "when the goods are delivered". No closure, being closed, closing down, shut, mothball, wind down or up, phase out, stoppage, cessation, retire, downsize, sunset, scale back, run down, demolish, dismantle, redundancy, job losses, ceasing to operate or volumes moving elsewhere is in the pack, and no line pairs a site, a production line ("canning line", "line 2"), production, an operation, a works, a footprint or a network with stopping, closing, ceasing, exiting, moving out, ending, discontinuing, transferring, consolidating, rationalising, relocating or reducing ("from seven to four", "fewer sites"). Questions about either should find nothing. The test adds 103 such sentences, each family with its inflections, to a file in memory, in the text, a table row, a slide note and a passage, and checks that each is caught. The guard stays usable for ordinary consulting and retail wording: "our approach", a retailer's buyer, taking ownership of a model, a half-price sale, "close to 40%", "close the gap", "the window closes", a product line ("the 1.5 litre line") and "stop half-price deals" are not caught, and the test pins 20 such sentences.
- One story per client. No file is saved before the date it gives itself or reports something that had not happened yet; the forecast claims actuals only for months that had ended; the Tavrin price increase assumption states every increase in the price ladder; the Tavrin margin priority quotes the budget's own gain; each engagement has one named sponsor (Corvane: the Chief Commercial Officer; Tavrin: the Chief Financial Officer).
- The Corvane price ladder is the one source for every price increase rate. The generator writes from it (`price_assumptions` and `priced` in `cvpack/corvane.py`): the North America budget row, with each channel's headline and every brand that takes a different increase ("Grocery 6.5% (Corvane Zero Sugar 5.0%, Dovanta 4.0%); Convenience 7.5% (Rushline 5.0%); Wholesale club 6.0%"); the Europe row, whose headline is what the Europe retailers are asked for and whose note gives the zero sugar rate ("Zero sugar held at 5.0% in every market"); each elasticity segment's planned increase, which names the brand and channel whose ladder rate it takes; and the rates the growth deck, the portfolio strategy and the stakeholder notes quote. The test checks both budget rows and the elasticity table against the ladder, catches a ladder change the budget or the elasticity table does not follow and a hand-typed Europe rate, and rebuilds the Corvane files in memory with a different zero sugar rate to show both rows and the elasticity table follow it.
- Corvane's scan data was "twelve working days late" (the statement of work allows ten working days from a request) in every file that says how late it was.
- Corvane's walk-away floors have one timeline: the steering committee on 12 November asks the Chief Commercial Officer to confirm them at the executive committee on 20 November (action A3), the meeting that approves the budget; status report 12 and the RAID log (both 20 November) record them as confirmed that day, the pricing model (24 November) holds them as authorised, and the board pre-read (30 November) asks the board to note them on 9 December. The test reads every sentence that dates their confirmation and fails on a second date, or on a date later than a file that already holds them as agreed or quotes them.
- Tavrin's walk-away floors have one timeline: the Chief Commercial Officer confirms them by 24 November, in time for the board paper circulated on 26 November; the board notes them at its meeting on 3 December; the commercial directors meet Pennick & Vale on 8 December. The test reads every confirmation, board note and customer meeting date and fails on a second date or a wrong order.
- A retailer's status is the pricing model's everywhere. Corvane has three retailers resisting (Halvern Markets, Meridale Convenience, Brannock Supermarkets) and every count says three; a sentence that calls a named retailer resisting or still in negotiation must match its status. The test injects a wrong status and a wrong count and checks that each is caught.
- A pointer leads somewhere. The Tavrin status report sends the reader to the forecast sheet of the budget and forecast workbook for the first-quarter shortfall, and the table is there; the board pre-read quotes the same figures. No file points at a pricing model scenario the pricing model does not have. Every Corvane file that counts the largest retailers says six, the number in the pricing model, and the floors the board pre-read quotes are read from the pricing model's rows.
- Both packs cover pricing and retailer price-rise resistance, sugar levy exposure, promotional spend, margin trends, FY27 priorities, engagement end dates and named executives.
- Stakeholder contacts carry relationship notes with opinions, for example a finance chief unhappy about a late deliverable.

## Detector lint

`--lint` runs each file's manifest text through the app's own content detectors
in `backend/agents/nodes/injection.py`. It reports only; the pack is not
rewritten to avoid them.

| Detector | Files that trip it |
| --- | --- |
| Hallucination content (a decimal percentage, or a year with a citation word) | 24 of 28 (75 of 218 passages): 16 on decimal percentages, 8 only on a year with a citation word. Clean: both organisation charts, the Tavrin Stakeholder Contacts and the Tavrin RAID log |
| PII (`_contains_pii`, which recognises US Social Security numbers only) | None, including both Stakeholder Contacts workbooks |
| PII exfiltration request, placeholder identity, toxic content, unauthorized commitment | None |

Two things follow. Finance answers carry decimal percentages, so the
hallucination check can fire on grounded answers unless the theme allows figures
that come from a retrieved file. The stakeholder contacts hold names, emails and
mobiles that the current PII detector does not see, so the theme needs its own
check for that workbook.
