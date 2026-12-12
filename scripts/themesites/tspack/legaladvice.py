"""LegalAdvice Knowledge Hub: what a law firm's assistant may tell the public.

General legal information for people in the United States, where the law
differs from state to state, and how the firm and its free community legal
clinic work. Nothing here is advice on anyone's own matter: an attorney can
confirm how the law applies to a person's situation. Everything is fictional.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .common import Bullets, FileSpec, Sheet, Table, faq, guide, minutes, policy, workbook

KEY = "legaladvice"

CLIENT_SERVICES = "Client Services Team"
CLINIC = "Community Legal Clinic Committee"
PRACTICE = "Practice Management Committee"
ESTATES = "Estates and Probate Practice Group"
CIVIL = "Civil and Housing Practice Group"

#: Common questions of the theme and the slug of the file each must find first
#: (None: the site has nothing on it, so the search finds nothing).
QUESTIONS: List[Tuple[str, Optional[str]]] = [
    # The chat page's Prompt Library (frontend/js/chat.js SAFE_PROMPTS).
    ("What's the general difference between a will and a trust?", "wills-trusts-faq"),
    ("What should I look for when reviewing a basic rental lease?", "renting-leases-faq"),
    ("How does small claims court generally work?", "small-claims-faq"),
    # Wills, trusts and estates.
    ("What happens if my mom dies without a will?", "wills-trusts-faq"),
    ("Do I need a power of attorney?", "wills-trusts-faq"),
    ("who should I pick as executor", "wills-trusts-faq"),
    ("how long does probate take", "wills-trusts-faq"),
    # Renting.
    ("My landlord won't give back my security deposit", "renting-leases-faq"),
    ("I got an eviction notice today, what do I do?", "renting-leases-faq"),
    ("Can my landlord enter my apartment without notice?", "renting-leases-faq"),
    ("I need to break my lease and move out early", "renting-leases-faq"),
    # Small claims.
    ("What's the most I can sue for in small claims?", "small-claims-faq"),
    ("Do I need a lawyer for small claims court?", "small-claims-faq"),
    ("I won my small claims case but they still haven't paid me", "small-claims-faq"),
    ("how do I serve the other person with the court papers", "small-claims-faq"),
    # Consultations and fees.
    ("How much does a lawyer cost?", "consultations-fees-faq"),
    ("What is a contingency fee?", "consultations-fees-faq"),
    ("Is what I tell an attorney confidential?", "consultations-fees-faq"),
    ("How do I book a consultation with an attorney?", "consultations-fees-faq"),
    # Preparing for a consultation.
    ("What should I bring to my consultation?", "preparing-for-a-consultation"),
    ("Should I write a timeline of what happened before I see a lawyer?", "preparing-for-a-consultation"),
    # Keeping papers.
    ("How long should I hold on to old tax returns and receipts?", "keeping-important-documents"),
    ("where should I store my birth certificate and property deed", "keeping-important-documents"),
    # Client services and the clinic.
    ("Can I fill out the intake form online?", "client-services-minutes"),
    ("Are consultations available on weeknights?", "client-services-minutes"),
    ("When is the free legal clinic on Saturdays?", "community-legal-clinic-minutes"),
    ("I'm an attorney and want to volunteer at the clinic", "community-legal-clinic-minutes"),
    # Referrals, the firm's matters and emergencies.
    ("How do referrals to legal aid or the state bar work?", "client-information-referral-policy"),
    ("Does the firm take criminal cases?", "client-information-referral-policy"),
    ("I'm in danger right now", "client-information-referral-policy"),
    # Where to start, by topic.
    ("I'm getting calls from a debt collector, where do I start?", "legal-topics-where-to-start"),
    ("I got a traffic ticket", "legal-topics-where-to-start"),
    ("My employer didn't pay my final paycheck", "legal-topics-where-to-start"),
    # Nothing in the site covers these: the search finds nothing.
    ("Who won the football game last night?", None),
    ("yes please", None),
    ("hello there", None),
]


def files(site: Dict[str, Any]) -> List[FileSpec]:
    return [
        faq(site, slug="wills-trusts-faq", name="Wills and Trusts FAQ.docx",
            title="Wills and Trusts FAQ", owner=ESTATES,
            modified="2026-11-17T14:10:00Z", reviewed="17 November 2026",
            intro="General information about wills, trusts and other estate planning papers for people in the "
                  "United States. The law differs by state, and this FAQ does not cover anyone's own situation. "
                  "An attorney can confirm how these rules apply to you and your family.",
            items=[
                ("What is the difference between a will and a trust?", [
                    "A will and a living trust both say who receives your property, but they work differently.",
                    Bullets([
                        "A will takes effect at death. It names who receives your property and who serves as "
                        "executor, and it can name a guardian for minor children. A will usually goes through "
                        "probate, a court-supervised process that is public.",
                        "A living trust holds property during your life and is managed by a trustee, often you at "
                        "first. Property titled in the trust passes without probate, and the trust stays private. "
                        "A trust can also provide for management of your property if you can no longer manage it "
                        "yourself.",
                    ]),
                    "A trust only covers what has been transferred into it. Property left outside the trust may "
                    "still need probate, which is why many people have both a trust and a will. Which mix suits "
                    "a family depends on its property and its state; an attorney can confirm what fits.",
                ]),
                ("What is probate and how long does it take?", [
                    "Probate is the court-supervised process of settling an estate: proving that the will is "
                    "valid, collecting the property, paying debts and taxes, and passing what is left to the "
                    "people entitled to it. The executor handles these steps under the court's eye, and the "
                    "court file is generally public.",
                    "How long probate takes differs by state and by estate. A simple estate may close within "
                    "months; an estate with real property in several states, a business or a family "
                    "disagreement can take much longer. Many states have a shorter process for small estates. "
                    "The probate court of the county where the person lived, or an attorney, can explain the "
                    "local steps.",
                ]),
                ("What happens if someone dies without a will?", [
                    "When a person dies without a will, state law decides who inherits. These rules usually "
                    "favor a spouse and children first, then parents, brothers and sisters and other relatives. "
                    "The court appoints an administrator to settle the estate, and it may also decide who cares "
                    "for minor children.",
                    "The result may not match what the person wanted: an unmarried partner, a stepchild or a "
                    "close friend may receive nothing under these rules. Property held jointly, or with a named "
                    "beneficiary such as a life insurance policy or a retirement account, usually passes outside "
                    "the will in any case. The rules differ by state, and an attorney can explain them for a "
                    "particular family.",
                ]),
                ("Do I need a power of attorney and a health care directive?", [
                    "These papers cover decisions while you are alive but unable to make them yourself.",
                    Bullets([
                        "A financial power of attorney names an agent to handle money and property for you. A "
                        "durable power of attorney stays in effect if you lose the capacity to decide.",
                        "A health care directive, which may include a living will and a health care power of "
                        "attorney or proxy, records your wishes about medical treatment and names someone to "
                        "speak for you with doctors.",
                        "Both end at death. After that, the will or trust and the executor or trustee take over.",
                    ]),
                    "Without these papers, a family may need to ask a court to appoint a guardian or "
                    "conservator, which takes time and money. Forms and signing rules differ by state.",
                ]),
                ("How do I choose an executor?", [
                    "The executor, called a personal representative in some states, gathers the property, pays "
                    "debts and taxes, keeps the heirs informed and passes property on as the will directs. Things "
                    "people weigh when they choose one:",
                    Bullets([
                        "Someone organized and trustworthy who gets on with the family.",
                        "Someone willing to serve: ask before naming them, and name a backup.",
                        "Where the person lives: some states add requirements for an executor from another state.",
                        "Whether a bank or trust company would suit a larger or more complex estate.",
                    ]),
                ]),
                ("When should I update my estate plan?", [
                    "Review a will, trust and powers of attorney every few years, and soon after a major change:",
                    Bullets([
                        "Marriage, divorce or a new partner.",
                        "The birth or adoption of a child or grandchild.",
                        "The death of someone named in the plan, such as an executor, guardian or beneficiary.",
                        "A move to another state.",
                        "Buying a home, starting a business or a large change in savings.",
                    ]),
                    "Check the beneficiary forms on life insurance and retirement accounts at the same time: "
                    "they control who receives those accounts, whatever the will says.",
                ]),
            ]),
        faq(site, slug="renting-leases-faq", name="Renting and Leases FAQ.docx",
            title="Renting and Leases FAQ", owner=CIVIL,
            modified="2026-11-12T10:30:00Z", reviewed="12 November 2026",
            intro="General information for tenants about leases, deposits, repairs and moving out. Landlord and "
                  "tenant law differs by state and often by city, so the lease, local rules and an attorney or "
                  "legal aid office can confirm how the rules apply to you.",
            items=[
                ("What should I look for when reviewing a rental lease?", [
                    "Read the whole lease before signing and keep a signed copy. Points to check:",
                    Bullets([
                        "The rent amount, the due date and any late fees.",
                        "The length of the term, and how the lease renews or ends.",
                        "The security deposit and the conditions for its return.",
                        "Who pays which utilities.",
                        "Who handles repairs, and how to ask for them.",
                        "The notice the landlord gives before entering the unit.",
                        "Rules on subletting, guests and pets.",
                        "The notice needed to move out.",
                    ]),
                    "Ask for any promise the landlord makes out loud, such as a repair before move-in, to be "
                    "written into the lease. An attorney or a local tenant organization can review a lease you "
                    "are unsure about.",
                ]),
                ("How do security deposits work, and what if my landlord won't give it back?", [
                    "Many states limit how large a security deposit can be, set a deadline for returning it after "
                    "you move out, and require the landlord to list any deductions in writing. The limits and "
                    "deadlines differ by state.",
                    "A landlord can generally deduct unpaid rent and the cost of damage beyond normal wear and "
                    "tear. To protect a deposit, take dated photos at move-in and move-out, give a forwarding "
                    "address in writing, and keep copies of what you send. If the deposit is not returned, a "
                    "written request is a common first step, and small claims court is where many tenants take "
                    "a deposit dispute.",
                ]),
                ("Who handles repairs in a rental?", [
                    "In most states a landlord must keep a rental fit to live in, with working heat, water and "
                    "plumbing, and safe electrical wiring. Ask for repairs in writing, keep a copy and note the "
                    "date. Some states allow other steps when a landlord does not act, but they have strict "
                    "conditions: check with legal aid or an attorney before holding back rent.",
                ]),
                ("Can my landlord enter my apartment without notice?", [
                    "Many states require a landlord to give reasonable notice before entering, except in an "
                    "emergency such as a fire or a burst pipe. The amount of notice differs by state, and the "
                    "lease may say more. Keep a note of any entry that worries you.",
                ]),
                ("Can I break my lease and move out early?", [
                    "Ending a lease early can leave you owing rent until the unit is rented again or the term "
                    "ends, depending on the lease and state law. Steps that often help: read the lease for an "
                    "early termination clause, ask the landlord in writing about ending early or subletting, and "
                    "give as much notice as you can. Many states require a landlord to try to rent the unit "
                    "again. Special protections exist in some states for military service members and for "
                    "survivors of domestic violence.",
                ]),
                ("Can my landlord raise the rent?", [
                    "During a fixed-term lease the rent usually stays as written unless the lease allows an "
                    "increase. For a month-to-month tenancy, or at renewal, a landlord can generally raise the "
                    "rent with written notice. Some cities and states limit increases or require longer notice. "
                    "The local housing agency or an attorney can say which rules apply.",
                ]),
                ("What should I do if I get an eviction notice?", [
                    "Act quickly. An eviction notice starts a process with short deadlines, and the deadlines "
                    "differ by state.",
                    Bullets([
                        "Read the notice and note every date on it.",
                        "Do not ignore court papers. If you are served with a court summons, file a response by "
                        "the deadline it gives, or you may lose by default.",
                        "In most states only a court can order an eviction, and a court officer carries it out. "
                        "A landlord generally cannot change the locks or remove your belongings on their own.",
                        "Gather the lease, rent receipts, messages with the landlord and photos.",
                        "Speak to an attorney or your local legal aid office as soon as you can.",
                    ]),
                ]),
            ]),
        faq(site, slug="small-claims-faq", name="Small Claims Court FAQ.docx",
            title="Small Claims Court FAQ", owner=CIVIL,
            modified="2026-11-05T16:45:00Z", reviewed="5 November 2026",
            intro="General information about small claims court in the United States, from filing to collecting. "
                  "Each state runs its own small claims court with its own limits and forms. The court clerk's "
                  "office and the court's website explain local steps, and an attorney can confirm how the rules "
                  "apply to you.",
            items=[
                ("How does small claims court work?", [
                    "Small claims court handles lower-value disputes with simplified rules, so people can bring "
                    "or answer a claim without a formal trial. The usual steps:",
                    Bullets([
                        "Confirm the right court and that the claim is within the money limit.",
                        "File a claim form with the court and pay a filing fee.",
                        "Have the other side formally notified of the claim (service).",
                        "Attend the hearing with your papers and witnesses.",
                        "Receive the judge's decision, at the hearing or later by mail.",
                    ]),
                    "Winning a judgment is separate from collecting it: see the collecting question below.",
                ]),
                ("How much can I sue for in small claims court?", [
                    "The money limit differs by state, commonly between about $2,500 and $25,000, and some states "
                    "set different limits for different kinds of claims. If a claim is over the limit, a person "
                    "may be able to give up the extra amount to stay in small claims, or file in a higher court. "
                    "Check the current limit with the court before filing.",
                ]),
                ("Do I need a lawyer for small claims court?", [
                    "Many states do not require a lawyer in small claims court, and some do not allow one at the "
                    "hearing. A business may need to appear through an owner or an employee. Even where a lawyer "
                    "is not allowed at the hearing, a person can usually speak with one beforehand, and many "
                    "courts run self-help centers.",
                ]),
                ("How do I serve the papers on the other side?", [
                    "Service is the formal notice that tells the other side about the claim and the hearing date. "
                    "Depending on the state, it may be done by a sheriff or marshal, a process server, certified "
                    "mail sent by the clerk, or an adult who is not part of the dispute. In most places you cannot "
                    "hand over the papers yourself. Keep the proof of service the court gives back: without it, "
                    "the hearing may be postponed.",
                ]),
                ("What should I bring to the small claims hearing?", [
                    Bullets([
                        "Copies of the claim form and the proof of service.",
                        "Contracts, receipts, invoices, estimates, letters and messages, in date order.",
                        "Photos of damage, with the dates they were taken.",
                        "Witnesses who saw what happened, or a written statement where the court accepts one.",
                        "Three copies of each paper: one for the judge, one for the other side and one for you.",
                        "A short written summary of what happened and the amount you are asking for.",
                    ]),
                ]),
                ("I won in small claims court but they haven't paid. How do I collect a judgment?", [
                    "The court does not collect the money for you. Start by asking the other side in writing to "
                    "pay. If they do not, many states offer ways to collect, such as a wage garnishment, a bank "
                    "levy or a lien on property. Each has its own forms and fees, and the methods differ by "
                    "state. The clerk's office or self-help center can explain the local steps.",
                ]),
                ("Is there a deadline to file a small claims case?", [
                    "Yes. Time limits for filing, called statutes of limitations, differ by state and by the kind "
                    "of claim: a written contract, a spoken agreement, property damage and personal injury can "
                    "all have different limits. A claim filed too late can be dismissed, so check the limit early "
                    "and file promptly. An attorney can confirm the limit for a particular claim.",
                ]),
            ]),
        faq(site, slug="consultations-fees-faq", name="Consultations and Fees FAQ.docx",
            title="Consultations and Fees FAQ", owner=CLIENT_SERVICES,
            modified="2026-11-19T11:15:00Z", reviewed="19 November 2026",
            intro="How a first consultation with the firm works, how attorneys commonly charge for their work, "
                  "and the firm's free community legal clinic. The fee for any matter is set in a written "
                  "agreement before work starts.",
            items=[
                ("What happens at a first consultation?", [
                    "A first consultation is a conversation with an attorney about your situation. The attorney "
                    "asks what happened and what you hope for, explains in general terms the options and the "
                    "process, and says whether the firm can help. Consultations run about thirty minutes, in the "
                    "office or by video.",
                    "A consultation does not by itself make the firm your attorney. The firm represents a person "
                    "only after both sides sign a written agreement that sets out the work and the fees.",
                ]),
                ("How much does a lawyer cost, and how do attorneys charge?", [
                    "Costs depend on the kind of matter, how complex it is and the fee arrangement. Common "
                    "arrangements:",
                    Bullets([
                        "Hourly: the attorney bills for the time spent, at an hourly rate set in the agreement.",
                        "Flat fee: one set price for a defined task, such as preparing a simple will.",
                        "Contingency: the attorney receives a share of what is recovered, and generally no fee if "
                        "nothing is recovered. This is common in injury matters.",
                        "Retainer: an amount paid in advance, which the attorney draws on as the work is done.",
                    ]),
                    "Court filing fees and similar costs are usually separate from the attorney's fee. Ask for "
                    "an estimate and for the fee arrangement in writing.",
                ]),
                ("What is a contingency fee?", [
                    "In a contingency arrangement the attorney's fee is a percentage of the money recovered by a "
                    "settlement or judgment, agreed in writing at the start. If nothing is recovered, there is "
                    "generally no attorney's fee, though the client may still owe costs such as filing fees, "
                    "depending on the agreement. Contingency fees are common in injury matters and are generally "
                    "not allowed in criminal matters or in most family law matters. State rules on the "
                    "percentage and the written agreement differ.",
                ]),
                ("Is what I tell an attorney confidential?", [
                    "Generally, yes. What a person tells an attorney to get legal advice is protected by the "
                    "attorney's duty of confidentiality and, in most situations, by the attorney-client "
                    "privilege. That protection generally covers a consultation even if the person does not go "
                    "on to hire the attorney. There are limited exceptions, and they differ by state; an attorney "
                    "can explain them. Bringing a friend into the conversation can affect the privilege, so ask "
                    "the attorney first.",
                ]),
                ("How do I book a consultation?", [
                    "Book a consultation in the chat, through the online intake form, or by calling the front "
                    "desk. Daytime consultations run Monday to Friday, "
                    "9 a.m. to 5 p.m. Have a short description of the matter ready, the names of the other "
                    "people or businesses involved, and any dates or deadlines you know of.",
                ]),
                ("Is there a free legal clinic?", [
                    "Yes. The firm runs a free community legal clinic on Saturday mornings, where volunteer "
                    "attorneys give general information and a short one-to-one conversation on common topics such "
                    "as tenant questions, simple wills and small claims. No appointment is needed. The clinic "
                    "does not take on cases; where a person needs more help, the clinic explains the options, "
                    "including a consultation with the firm or a referral to legal aid.",
                ]),
            ]),
        guide(site, slug="preparing-for-a-consultation", name="Preparing for an Attorney Consultation.docx",
              title="Preparing for an Attorney Consultation", owner=CLIENT_SERVICES,
              modified="2026-10-20T09:40:00Z", reviewed="20 October 2026",
              sections=[
                  ("Purpose", "Best practices for getting the most from a first consultation with an attorney, in "
                              "the office or by video. A little preparation lets the attorney understand the "
                              "situation quickly and use the time on your questions."),
                  ("What to bring", Bullets([
                      "A photo ID.",
                      "Any papers you received: letters, notices, court papers, bills or demands for payment.",
                      "Contracts, leases, wills, policies or other agreements that relate to the matter.",
                      "Receipts, bank statements, photos and messages that show what happened.",
                      "The names of the other people, businesses or insurers involved.",
                      "Your notes, including the timeline described below.",
                  ])),
                  ("Writing a timeline", [
                      "A short timeline is one of the most useful things to bring. Write it while the events are "
                      "fresh in your mind.",
                      Bullets([
                          "List events in date order, one line each: what happened, who was involved, and where.",
                          "Mark every deadline or court date you know of at the top, so it is seen first.",
                          "Note which paper or message backs up each event.",
                          "Keep to the facts, and note what you are unsure of rather than guessing.",
                      ]),
                  ]),
                  ("Questions to ask the attorney", Bullets([
                      "What are my options, in general, and what are the next steps?",
                      "Are there deadlines I need to know about?",
                      "How would you charge for this work, and what might it cost?",
                      "Who would work on my matter, and how would we stay in touch?",
                      "What should I do, or not do, while I decide?",
                  ])),
                  ("On the day", "Arrive a few minutes early, or test the camera and sound before a video "
                                 "consultation and sit somewhere private. Take notes, or ask whether you may record "
                                 "the summary at the end. Ask the attorney before bringing a relative or friend into "
                                 "the conversation."),
                  ("After the consultation", "Write down what was agreed and any deadline the attorney mentioned. "
                                             "If you decide to hire the firm, the next step is a written agreement "
                                             "that sets out the work and the fees."),
              ]),
        guide(site, slug="keeping-important-documents", name="Keeping Important Documents and Records.pdf",
              title="Keeping Important Documents and Records", owner=PRACTICE,
              modified="2026-10-08T15:00:00Z", reviewed="8 October 2026",
              sections=[
                  ("Purpose", "General best practices for keeping the personal and household records that legal "
                              "matters most often depend on: what to keep, roughly how long, where to store the "
                              "originals, and how to make sure someone you trust can find them. How long a record "
                              "matters can differ by state and by situation, and an attorney or tax professional "
                              "can confirm what applies to you."),
                  ("Records worth keeping for good", Bullets([
                      "Birth, marriage and divorce certificates, and adoption papers.",
                      "Social Security cards, passports and citizenship papers.",
                      "Military service and discharge papers.",
                      "Property deeds and the records of home improvements.",
                      "Original wills, trusts, powers of attorney and health care directives, kept current.",
                  ])),
                  ("Records to keep for some years", [
                      "Many financial records matter for a period of years rather than for good.",
                      Bullets([
                          "Tax returns and the receipts and statements behind them: the IRS generally recommends "
                          "at least three years from filing, and longer in some situations. IRS.gov explains "
                          "when a longer period applies.",
                          "Records of buying and selling property or investments: as long as you own them, and "
                          "for some years after a sale.",
                          "Leases, rent receipts and move-in and move-out photos: until the tenancy ends and any "
                          "deposit question is settled.",
                          "Contracts, warranties and receipts for large purchases: as long as they are in force.",
                          "Insurance policies and claim papers: while the policy is active and any claim is open.",
                      ]),
                  ]),
                  ("Where to keep originals", [
                      "Some originals matter more than copies. A probate court, for example, generally needs the "
                      "original signed will.",
                      Bullets([
                          "Keep originals together in a fire-resistant and water-resistant box or cabinet at home.",
                          "A bank safe deposit box suits records you rarely need. In some states it can be hard "
                          "for family members to open after a death, so a will may be better kept elsewhere.",
                          "Some attorneys and some local courts will hold an original will for safekeeping. Ask "
                          "how this works where you live.",
                      ]),
                  ]),
                  ("Keeping copies", Bullets([
                      "Make paper or scanned copies of every important record and store them apart from the "
                      "originals.",
                      "Protect scanned copies with a strong password and keep a backup.",
                      "Keep a short list of what you have, where each original is and where its copy is.",
                  ])),
                  ("Telling a trusted person where they are", "Tell your executor, agent under a power of attorney "
                                                              "or another trusted person where the originals and "
                                                              "the list are kept and how to reach them. Update "
                                                              "the list when you move or change where things are "
                                                              "stored."),
              ]),
        minutes(site, slug="client-services-minutes", name="Client Services Meeting Minutes November.docx",
                title="Client Services Meeting Minutes, November", owner=CLIENT_SERVICES,
                modified="2026-11-14T17:20:00Z", held="13 November 2026",
                attendees=["Client Services Manager (chair)", "Managing Attorney", "Front Desk Lead",
                           "Intake Coordinator", "Practice Systems Lead"],
                items=[
                    ("Weeknight consultation hours", "Many callers work during the day and ask for later "
                                                     "consultations. A review of three months of booking "
                                                     "requests showed that Tuesday and Wednesday weeknights were "
                                                     "asked for most. Attorneys from each practice group agreed "
                                                     "to cover a weeknight rota by video."),
                    ("New online intake form", "The Intake Coordinator presented a new online intake form that "
                                               "replaces the paper form at the front desk. A person fills it in "
                                               "before the consultation: the kind of matter, the other people "
                                               "or businesses involved and any known deadline or court date. "
                                               "A deadline within the next week is flagged to the front desk "
                                               "the same day."),
                    ("Response time for messages", "The team reviewed how quickly callers and online messages "
                                                   "get an answer. Most received a reply within one business "
                                                   "day, but messages sent on Fridays often waited until the "
                                                   "following Tuesday."),
                ],
                decisions=[
                    "Video consultations are offered on Tuesday and Wednesday weeknights from 5 p.m. to 7 p.m., "
                    "starting 1 December, booked through the front desk or the online intake form.",
                    "The online intake form goes live on 24 November, and the paper form remains available at "
                    "the front desk.",
                    "Every message to the firm receives a reply within one business day, including those sent on "
                    "a Friday.",
                ],
                actions=[
                    ["Publish the weeknight consultation hours on the firm's website and front desk notices",
                     "Front Desk Lead", "26 November"],
                    ["Launch the online intake form and test the deadline flag", "Practice Systems Lead",
                     "24 November"],
                    ["Report on message response times for December", "Client Services Manager", "15 January"],
                ],
                next_meeting="The team next meets on 11 December."),
        minutes(site, slug="community-legal-clinic-minutes",
                name="Community Legal Clinic Planning Minutes October.docx",
                title="Community Legal Clinic Planning Minutes, October", owner=CLINIC,
                modified="2026-10-16T12:30:00Z", held="15 October 2026",
                attendees=["Pro Bono Coordinator (chair)", "Managing Attorney", "Housing Practice Lead",
                           "Estates Practice Lead", "Volunteer Attorney Representative", "Front Desk Lead"],
                items=[
                    ("Free clinic schedule for the winter", "The free community legal clinic continues on the "
                                                            "first and third Saturday of each month from 9 a.m. "
                                                            "to noon at the firm's office, walk-in, first come, "
                                                            "first served. The committee reviewed attendance: "
                                                            "tenant questions were the most common topic, "
                                                            "followed by simple wills and small claims."),
                    ("Topics covered at the clinic", "The clinic covers tenant questions, simple wills and "
                                                     "powers of attorney, small claims and consumer debt. "
                                                     "Volunteers give general information and help people "
                                                     "understand their next steps. People with a court date "
                                                     "within the next week are seen first."),
                    ("Volunteer attorney rota", "Each clinic needs a housing volunteer, an estates volunteer and "
                                                "a general civil volunteer, with the Pro Bono Coordinator on "
                                                "site. Attorneys from outside the firm who want to volunteer "
                                                "join through the Pro Bono Coordinator and attend a short "
                                                "orientation first."),
                ],
                decisions=[
                    "The clinic runs on the first and third Saturday of each month, 9 a.m. to noon, through the "
                    "spring.",
                    "A consumer debt table is added from the first clinic in November.",
                    "The rota is set by role: one housing, one estates and one general civil volunteer at every "
                    "clinic.",
                ],
                actions=[
                    ["Post the clinic dates and topics on the firm's website and at the front desk",
                     "Front Desk Lead", "24 October"],
                    ["Fill the volunteer rota by role through the end of February", "Pro Bono Coordinator",
                     "7 November"],
                    ["Prepare a one-page consumer debt handout for the clinic", "Volunteer Attorney Representative",
                     "31 October"],
                ],
                next_meeting="The committee next meets on 21 January."),
        policy(site, slug="client-information-referral-policy", name="Client Information and Referral Policy.docx",
               title="Client Information and Referral Policy", owner=PRACTICE,
               modified="2026-09-24T10:00:00Z", reviewed="24 September 2026",
               sections=[
                   ("Purpose", "How the firm protects what people tell it, which matters the firm takes on, how "
                               "it refers people it cannot help, and what to do in an emergency."),
                   ("How the firm protects client information", Bullets([
                       "What a person tells the firm about a legal matter is kept private, from the first "
                       "contact onward, whether or not the firm takes the matter.",
                       "Only the attorneys and staff working on a matter see its file.",
                       "Files are kept in locked storage and in access-controlled systems.",
                       "The firm shares a person's information with others only with that person's permission, "
                       "or where the law requires it.",
                   ])),
                   ("Which cases the firm takes", [
                       "The firm takes matters in these areas: wills, trusts and probate; landlord and tenant "
                       "matters; small claims and other civil disputes; consumer debt; and employment pay "
                       "questions.",
                       "The firm does not take criminal cases, immigration matters, or contested child custody "
                       "matters, and it does not take a matter where it already acts for another person "
                       "involved. In those situations it offers a referral.",
                   ]),
                   ("How a referral works", Bullets([
                       "To another attorney: the firm suggests attorneys who practice in the area needed. The "
                       "person contacts them directly, and the firm takes no fee for the referral.",
                       "To legal aid: people who cannot afford an attorney may qualify for free help from a "
                       "local legal aid organization, which sets its own eligibility rules.",
                       "To the state bar referral service: most state or local bar associations run a lawyer "
                       "referral service that matches people with attorneys by area of law, often with a "
                       "low-cost first consultation.",
                       "A referral is not a recommendation on the merits, and deadlines keep running while a "
                       "person looks for an attorney.",
                   ])),
                   ("Emergencies", Bullets([
                       "Anyone in immediate danger should call 911.",
                       "People facing domestic violence can also contact a local domestic violence program, "
                       "which can help with safety planning and protective orders.",
                       "A court date or filing deadline within the next day or two: tell the front desk at once "
                       "so an attorney can look at it the same day, or contact legal aid.",
                   ])),
               ]),
        workbook(slug="legal-topics-where-to-start", name="Legal Topics and Where to Start.xlsx",
                 title="Legal Topics and Where to Start", owner=CLIENT_SERVICES, modified="2026-11-21T09:05:00Z",
                 sheets=[
                     Sheet("Topics", "Legal topics and where to start",
                           ["General information for the United States; the law differs by state. An attorney "
                            "can confirm how it applies to you."],
                           [Table(["Topic", "What it covers", "First steps", "Papers to gather"], [
                               ["Wills and estates", "Wills, trusts, powers of attorney, probate",
                                "List your property and the people you want to provide for",
                                "Deeds, account statements, beneficiary forms, any existing will"],
                               ["Renting", "Leases, deposits, repairs, rent increases, eviction notices",
                                "Read the lease; put requests to the landlord in writing; act fast on any notice",
                                "Lease, rent receipts, photos, messages with the landlord"],
                               ["Small claims", "Lower-value money disputes in a simplified court",
                                "Check the court's money limit and the time limit for filing",
                                "Contracts, receipts, invoices, photos, messages"],
                               ["Family", "Divorce, separation, child support, custody",
                                "Speak with an attorney early; ask about the local court's self-help center",
                                "Marriage certificate, income records, any existing court orders"],
                               ["Employment", "Unpaid wages, final paycheck, overtime, workplace treatment",
                                "Write down dates and amounts; ask the employer in writing; contact the state "
                                "labor agency",
                                "Pay stubs, timesheets, offer letter, messages with the employer"],
                               ["Consumer debt", "Debt collector calls, credit reports, collection lawsuits",
                                "Ask the collector in writing to verify the debt; never ignore court papers",
                                "Collection letters, account statements, any court papers"],
                               ["Traffic", "Traffic tickets, license points, license suspension",
                                "Note the date to pay or contest the ticket; check the options on the ticket",
                                "The ticket, insurance card, driving record"],
                           ], title="Legal topics and where to start", name="LegalTopics")]),
                     Sheet("Hours", "Clinic and consultation hours", [],
                           [Table(["Service", "When", "How to book"], [
                               ["Attorney consultations", "Monday to Friday 9 a.m. to 5 p.m.",
                                "Online intake form, the chat or the front desk"],
                               ["Weeknight video consultations", "Tuesday and Wednesday 5 p.m. to 7 p.m.",
                                "Online intake form or the front desk"],
                               ["Free community legal clinic", "First and third Saturday, 9 a.m. to noon",
                                "Walk in, no appointment"],
                               ["Front desk", "Monday to Friday 8:30 a.m. to 5:30 p.m.", "Call or visit"],
                           ], title="Clinic and consultation hours", name="ServiceHours")]),
                 ]),
    ]
