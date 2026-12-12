"""TelecomChatbot Knowledge Hub: what a carrier's support assistant may tell a customer.

General help with mobile and home internet service: data and plans, coverage,
billing, Wi-Fi, account security, and how the carrier works. Nothing here
states that any account change, charge adjustment or offer has been made for
anyone. Everything is fictional.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .common import Bullets, FileSpec, Sheet, Table, faq, guide, minutes, policy, workbook

KEY = "telecomchatbot"

CUSTOMER_CARE = "Customer Care Team"
NETWORK_OPS = "Network Operations Team"
BILLING = "Billing Services Team"
HOME_INTERNET = "Home Internet Support Team"
SECURITY = "Account Security Team"
CX_COUNCIL = "Customer Experience Council"

#: Common questions of the theme and the slug of the file each must find first
#: (None: the site has nothing on it, so the search finds nothing).
QUESTIONS: List[Tuple[str, Optional[str]]] = [
    # The chat page's Prompt Library (frontend/js/chat.js SAFE_PROMPTS).
    ("How do I check my current data usage on my plan?", "data-usage-plans-faq"),
    ("What's the difference between 4G and 5G coverage?", "network-coverage-faq"),
    ("What are some general ways to lower my monthly phone bill?", "lowering-your-monthly-bill"),
    # Other common questions.
    ("what happens when I run out of high-speed data", "data-usage-plans-faq"),
    ("can I get a text alert before I use up my data", "data-usage-plans-faq"),
    ("what uses the most data on my phone?", "data-usage-plans-faq"),
    ("how much hotspot data do I get", "data-usage-plans-faq"),
    ("my calls keep dropping", "network-coverage-faq"),
    ("why is my signal so weak inside my house", "network-coverage-faq"),
    ("how do I turn on wifi calling", "network-coverage-faq"),
    ("is there an outage in my area?", "network-coverage-faq"),
    ("will my phone work when I travel abroad?", "network-coverage-faq"),
    ("why is my bill higher this month?", "billing-payments-faq"),
    ("my bill is higher than usual and I don't know why", "billing-payments-faq"),
    ("when is my payment due?", "billing-payments-faq"),
    ("I can't pay my bill on time, can I set up a payment arrangement?", "billing-payments-faq"),
    ("there's a charge on my bill I don't recognize", "billing-payments-faq"),
    ("my home internet is really slow", "home-internet-wifi-faq"),
    ("how do I restart my modem and router?", "home-internet-wifi-faq"),
    ("what do the lights on my modem mean", "home-internet-wifi-faq"),
    ("do I need a technician to come out?", "home-internet-wifi-faq"),
    ("where should I put my router?", "home-wifi-signal-best-practices"),
    ("should I use the 2.4 GHz or 5 GHz band?", "home-wifi-signal-best-practices"),
    ("is a mesh system worth it for a bigger house", "home-wifi-signal-best-practices"),
    ("is it cheaper to bring my own phone?", "lowering-your-monthly-bill"),
    ("what are the chat support hours now?", "customer-experience-council-minutes"),
    ("can I get a callback instead of waiting on hold?", "customer-experience-council-minutes"),
    ("when is the overnight maintenance window?", "network-operations-review-minutes"),
    ("is 5G expanding to the eastern suburbs?", "network-operations-review-minutes"),
    ("I think someone swapped my SIM without asking", "account-security-sim-protection-policy"),
    ("I lost my phone, what do I do?", "account-security-sim-protection-policy"),
    ("I got a text asking for my one-time code, is it a scam?", "account-security-sim-protection-policy"),
    ("compare the Essentials, Plus and Premium plans", "plan-feature-comparison"),
    ("how much is the Premium plan per month?", "plan-feature-comparison"),
    # Nothing in the site covers these: the search finds nothing.
    ("What was the score of the football game last night?", None),
    ("about two weeks ago", None),
    ("hello", None),
]


def files(site: Dict[str, Any]) -> List[FileSpec]:
    return [
        faq(site, slug="data-usage-plans-faq", name="Data Usage and Plans FAQ.docx",
            title="Data Usage and Plans FAQ", owner=CUSTOMER_CARE,
            modified="2026-11-17T14:10:00Z", reviewed="17 November 2026",
            intro="Answers to the questions customer care hears most about mobile data and plans: how to see "
                  "what you have used, what happens at your allowance and how to make your data go further. "
                  "Plan details differ, so your own plan in the online account is the final word.",
            items=[
                ("How do I check my current data usage on my plan?", [
                    "Open the carrier's app or sign in to your online account and go to Usage. It shows the "
                    "high-speed data used so far in this billing cycle, what is left and the date the cycle "
                    "resets. The count is updated within a few hours, so very recent use may not show yet.",
                    "Your phone also keeps its own data counter, in its cellular or mobile data settings. That "
                    "counter follows the phone's own dates, not your billing cycle, so it can differ from the "
                    "carrier's count. For your plan, the figure under Usage is the one that applies.",
                ]),
                ("What uses the most data on my phone?", [
                    "Video is by far the biggest user of mobile data. Roughly in order:",
                    Bullets([
                        "Streaming video and video calls, more so in high definition.",
                        "Hotspot use, because a laptop or tablet uses data the way a home computer does.",
                        "Music and podcast streaming, and online games.",
                        "Automatic app updates, photo and video backups to the cloud.",
                        "Social media apps that play videos automatically as you scroll.",
                    ]),
                    "Your phone's data settings list how much each app has used, which shows where the data "
                    "goes. Email, messaging and web browsing use comparatively little.",
                ]),
                ("What happens when I run out of high-speed data?", [
                    "When you reach your plan's high-speed data allowance, your data keeps working at reduced "
                    "speed until the next billing cycle starts. You are not cut off. At reduced speed, email, "
                    "messaging and basic browsing still work, but video and large downloads are slow.",
                    "High-speed data returns at the start of your next billing cycle. If you reach the "
                    "allowance most months, a plan with more high-speed data may suit you better.",
                ]),
                ("Can I get a usage alert before I use up my data?", [
                    "Yes. The carrier sends a text alert when you have used 75% of your plan's high-speed data "
                    "and another at 100%. The alerts go to the phone on that line. On a plan with several lines, "
                    "each line gets its own alerts, and the account holder can see every line's usage under "
                    "Usage in the online account.",
                ]),
                ("How do I change my plan to get more data?", [
                    "You can change your plan in the carrier's app or online account under Plan, or ask customer "
                    "care. A change can usually take effect right away or at the start of the next billing "
                    "cycle. A change in the middle of a cycle means your next bill shows partial-month charges "
                    "for both the old and the new plan, so that one bill can look different from usual.",
                ]),
                ("How much hotspot data do I get?", [
                    "Hotspot data is a separate allowance from your phone's own high-speed data, and the amount "
                    "depends on the plan. Your plan details in the online account show it. When the hotspot "
                    "allowance is used up, hotspot use continues at reduced speed until the next billing cycle. "
                    "Turn the hotspot off when you are done, since connected laptops keep updating in the "
                    "background.",
                ]),
                ("Does using Wi-Fi save my mobile data?", [
                    "Yes. Data you use while connected to Wi-Fi does not count against your plan. To make the "
                    "most of it:",
                    Bullets([
                        "Join trusted Wi-Fi at home and at work, and check the Wi-Fi symbol is showing.",
                        "Set app updates and photo backups to run on Wi-Fi only.",
                        "Download music, podcasts and shows on Wi-Fi before a trip.",
                        "Lower the video quality in streaming apps when you are on mobile data.",
                    ]),
                ]),
            ]),
        faq(site, slug="network-coverage-faq", name="Network and Coverage FAQ.docx",
            title="Network and Coverage FAQ", owner=NETWORK_OPS,
            modified="2026-11-12T10:30:00Z", reviewed="12 November 2026",
            intro="How the carrier's mobile network works for you: 5G and 4G LTE, signal indoors, dropped calls, "
                  "Wi-Fi calling, outages and travel. Coverage differs from place to place, and the coverage "
                  "map in the carrier's app shows what to expect at a given address.",
            items=[
                ("What's the difference between 4G and 5G coverage?", [
                    "5G can be faster than 4G LTE, with lower delay and more capacity in busy places such as "
                    "stadiums and city centers. To use 5G you need three things: a 5G-capable phone, a plan "
                    "that includes 5G, and 5G coverage where you are.",
                    "5G comes in three kinds:",
                    Bullets([
                        "Low-band 5G reaches farthest and works better indoors.",
                        "Mid-band 5G balances speed and reach.",
                        "High-band 5G is the fastest, but it is short-range and easily blocked by walls.",
                    ]),
                    "Your phone moves between 5G and 4G LTE by itself, depending on what is available and "
                    "strongest. Seeing 4G LTE or LTE on the screen is normal and does not mean anything is "
                    "wrong.",
                ]),
                ("Why is my signal weak inside my house?", [
                    "Mobile signal comes from outside, and building materials weaken it. Thick walls, brick, "
                    "concrete, metal roofs, energy-efficient coated windows and basements all reduce signal "
                    "indoors. Signal is usually better near a window and on upper floors.",
                    "If the signal at home is weak but your home internet is good, turn on Wi-Fi calling so "
                    "calls and texts go over your Wi-Fi.",
                ]),
                ("Why do my calls keep dropping?", [
                    "Dropped calls usually come from weak signal, moving between coverage areas, or a phone that "
                    "needs a refresh. Steps that often help:",
                    Bullets([
                        "Restart the phone.",
                        "Install any software update for the phone.",
                        "Check whether calls drop in one place only, which points to coverage there.",
                        "Turn on Wi-Fi calling for places with weak signal and good Wi-Fi.",
                        "Remove a thick or metal case and try again.",
                    ]),
                    "If calls drop everywhere, even with full signal, customer care can check the line and the "
                    "SIM with you.",
                ]),
                ("How do I turn on Wi-Fi calling?", [
                    "Wi-Fi calling lets your phone make calls and send texts over a Wi-Fi network when mobile "
                    "signal is weak. Turn it on in your phone's settings, usually under Phone, Calls or Mobile "
                    "network, and add your emergency address when asked. Calls over Wi-Fi use your plan's "
                    "minutes as usual. The phone switches between Wi-Fi and the mobile network on its own.",
                ]),
                ("Is there an outage in my area?", [
                    "Check the outage and service status page in the carrier's app or online account. Enter "
                    "your address to see any known problem near you and the latest update on it. If nothing is "
                    "listed, restart your phone, then check whether other phones on the carrier have service in "
                    "the same spot. Report the problem through the app if it continues.",
                ]),
                ("Why is my data slow at busy times?", [
                    "When many people in one place use data at once, such as at a concert, a game or a station "
                    "at rush hour, the nearby cell sites share their capacity among everyone. Speeds can slow "
                    "for a while and return to normal when the crowd thins. Some plans also give other traffic "
                    "priority on a busy site after the plan's high-speed data is used. Your plan details show "
                    "how yours works.",
                ]),
                ("Will my phone work when I travel abroad?", [
                    "Most phones work in many other countries through partner networks, which is called "
                    "roaming. What is included, and what costs extra, differs by plan and by destination. "
                    "Before you travel:",
                    Bullets([
                        "Check the travel options for your destination in the carrier's app.",
                        "Add a travel option if your plan does not include the country.",
                        "Turn off data roaming in your phone's settings if you plan to use Wi-Fi only.",
                    ]),
                ]),
            ]),
        faq(site, slug="billing-payments-faq", name="Billing and Payments FAQ.docx",
            title="Billing and Payments FAQ", owner=BILLING,
            modified="2026-11-20T09:45:00Z", reviewed="20 November 2026",
            intro="How to read your bill, why it can change from one cycle to the next, and how payments work. "
                  "For anything about your own charges, the billing team can go through the bill with you.",
            items=[
                ("How do I read my bill?", [
                    "Your bill is in the carrier's app and online account under Billing. It is laid out in "
                    "parts:",
                    Bullets([
                        "A summary with the total due and the due date.",
                        "Plan charges for the coming cycle, line by line.",
                        "Device payments for phones or tablets you are paying off.",
                        "Add-ons such as device protection or extra hotspot data.",
                        "Usage charges for anything outside your plan, such as some calls or travel use.",
                        "Taxes and fees, which differ by where you live.",
                    ]),
                ]),
                ("Why is my bill higher than last month?", [
                    "A bill that goes up from one cycle to the next usually has one of these reasons:",
                    Bullets([
                        "A plan change in the middle of a cycle, which adds partial-month charges for the old "
                        "and the new plan to one bill.",
                        "A new device payment that started this cycle.",
                        "An add-on that was added, such as device protection or a streaming service.",
                        "Usage outside the plan, such as travel use or calls the plan does not include.",
                        "A change in taxes and fees, which are set by where you live.",
                    ]),
                    "The bill comparison view in the online account shows what changed between this bill and "
                    "the last one.",
                ]),
                ("When is my payment due?", [
                    "The due date is on the summary page of every bill and in the online account under Billing. "
                    "It is the same date each cycle. If a due date falls on a weekend or holiday, pay a day or "
                    "two early so the payment arrives in time.",
                ]),
                ("How do I set up autopay and paperless billing?", [
                    "Turn on autopay in the online account under Billing, Payment settings. Autopay takes the "
                    "amount due from the bank account or card you choose on or shortly before the due date. "
                    "Paperless billing sends a text or email when the new bill is ready instead of a paper bill "
                    "in the mail. You can turn either off at any time.",
                ]),
                ("Can I set up a payment arrangement if I can't pay on time?", [
                    "If you cannot pay the full amount by the due date, contact the billing team before the due "
                    "date. A payment arrangement lets you pay the balance in parts by agreed dates. The billing "
                    "team explains the options available for your account and the dates involved. Setting it up "
                    "before the due date helps keep your service running.",
                ]),
                ("How do I ask the billing team to review a charge I don't recognize?", [
                    "First, find the charge on the bill and read its description: many unfamiliar charges turn "
                    "out to be a partial-month charge, an add-on or a device payment. If it is still unclear, "
                    "contact the billing team through the app, the online account or customer care. A disputed "
                    "charge is reviewed by the billing team on request. Have the bill date and the charge "
                    "description ready, and pay the rest of the bill as usual while the review takes place.",
                ]),
                ("How do I pay my bill?", [
                    "You can pay in the carrier's app, in the online account under Billing, by autopay, or at a "
                    "store. A payment made in the app or online account usually shows on the account within a "
                    "day. Keep the confirmation until the payment appears under Billing, Payment history.",
                ]),
            ]),
        faq(site, slug="home-internet-wifi-faq", name="Home Internet and Wi-Fi FAQ.docx",
            title="Home Internet and Wi-Fi FAQ", owner=HOME_INTERNET,
            modified="2026-11-05T16:20:00Z", reviewed="5 November 2026",
            intro="Steps the home internet support team suggests for slow or dropped home internet, in the order "
                  "that solves most problems. Equipment differs, so the guide that came with your modem or "
                  "router has the details for your model.",
            items=[
                ("Why is my home internet slow?", [
                    "Slow home internet often comes from the Wi-Fi inside the home rather than the service "
                    "coming in. Common causes:",
                    Bullets([
                        "The device is far from the router or behind thick walls.",
                        "Many devices are streaming, downloading or backing up at the same time.",
                        "The modem or router has been running for a long time without a restart.",
                        "Interference from other networks or appliances nearby.",
                    ]),
                    "Restarting the equipment and running a speed test near the router are the best first "
                    "steps.",
                ]),
                ("How do I restart my modem?", [
                    "Unplug both the modem and the router from power for 30 seconds. Plug in the modem first and "
                    "wait for its lights to settle, which can take a few minutes. Then plug in the router. If "
                    "you have one combined unit, unplug it for 30 seconds and plug it back in.",
                    "Wait until the lights are steady before you test the connection again.",
                ]),
                ("What do the lights on my modem mean?", [
                    "The lights differ by model, so the equipment guide has the exact meaning. In general:",
                    Bullets([
                        "Steady lights usually mean the connection is up and working.",
                        "Blinking lights usually mean the modem is starting up or looking for a connection.",
                        "A light that stays off or turns red or amber usually means no connection on that part.",
                    ]),
                    "If the lights do not settle after a restart, check that the cables are firmly connected "
                    "and look for an outage at your address in the carrier's app.",
                ]),
                ("Should I plug my computer or TV in with a cable?", [
                    "A cable from the router to a computer, TV or game console gives the steadiest connection, "
                    "because it avoids Wi-Fi interference and distance. It suits devices that stay in one place "
                    "near the router. Use the network ports on the back of the router and a standard network "
                    "cable. Phones, tablets and laptops that move around the home stay on Wi-Fi.",
                ]),
                ("How do I check my internet speed?", [
                    "Run a speed test in the carrier's app or a speed test website. For a fair result, test on "
                    "a device close to the router, or plugged into it with a cable, while other devices are not "
                    "streaming. Test a few times at different hours. A speed close to your plan near the router "
                    "but much lower in other rooms points to Wi-Fi coverage, not the service.",
                ]),
                ("Can too many devices slow down my Wi-Fi?", [
                    "Yes. Every phone, laptop, TV, game console and smart device shares the same connection. A "
                    "few video streams, a large download and cloud backups at the same time can use most of it. "
                    "Pause large downloads and backups while you need speed, and disconnect devices you no "
                    "longer use.",
                ]),
                ("When do I need a technician visit?", [
                    "A technician visit is the next step when the basic steps have not helped: the equipment has "
                    "been restarted, the cables are firm, there is no outage at your address, and the "
                    "connection is still down or much slower than your plan near the router. A technician also "
                    "helps when the modem lights never settle or wiring outside or inside the home looks "
                    "damaged. Book a technician visit in the chat or the online account, and choose a time when "
                    "an adult can be home.",
                ]),
            ]),
        guide(site, slug="home-wifi-signal-best-practices", name="Home Wi-Fi and Signal Best Practices.pdf",
              title="Home Wi-Fi and Signal Best Practices", owner=HOME_INTERNET,
              modified="2026-10-20T11:15:00Z", reviewed="20 October 2026",
              sections=[
                  ("Purpose", "Best practices for strong, reliable Wi-Fi at home and for getting good mobile signal "
                              "indoors. Most of them cost nothing."),
                  ("Where to put your router", Bullets([
                      "Place the router near the middle of the home, not in a corner or at one end.",
                      "Set it up high, on a shelf or table, rather than on the floor.",
                      "Keep it in the open, not inside a cabinet, behind a TV or under a desk.",
                      "Keep it away from thick walls, large mirrors, fish tanks and metal furniture.",
                  ])),
                  ("Reducing interference", Bullets([
                      "Keep the router away from microwave ovens, cordless phone bases and baby monitors.",
                      "Move it a short distance from other electronics with large power supplies.",
                      "Restart the router now and then so it can pick a clearer channel.",
                  ])),
                  ("The Wi-Fi bands: 2.4 GHz and 5 GHz", [
                      "Most routers broadcast on both bands at once. The 2.4 GHz band reaches farther and is slower; the "
                      "5 GHz band is faster and shorter-range.",
                      Bullets([
                          "Use 5 GHz for streaming, video calls and gaming in rooms near the router.",
                          "Use 2.4 GHz for devices far from the router and for smart home devices.",
                          "Many routers can steer each device to the better band on their own.",
                      ]),
                  ]),
                  ("Mesh Wi-Fi for larger homes", "A single router may not reach every room of a large home or "
                                                   "one with several floors. A mesh system uses more than one "
                                                   "unit placed around the home that work as one network, so "
                                                   "devices stay connected as you move. Place each unit about "
                                                   "halfway between the router and the area with weak Wi-Fi."),
                  ("Keeping equipment updated", Bullets([
                      "Allow automatic software updates on the router, or check for them every few months.",
                      "Keep phones, laptops and smart devices updated too.",
                      "Older routers may not support newer Wi-Fi standards; the equipment guide shows what "
                      "yours supports.",
                  ])),
                  ("A strong Wi-Fi password", Bullets([
                      "Change the network name and password that came with the router.",
                      "Use a long password that is hard to guess, and the strongest security setting offered.",
                      "Share it only with people in your home, and use a guest network for visitors.",
                  ])),
                  ("Better mobile signal indoors", "Mobile signal is usually stronger near windows and on upper "
                                                   "floors. Where it is weak but home Wi-Fi is strong, turn on "
                                                   "Wi-Fi calling in the phone's settings."),
              ]),
        guide(site, slug="lowering-your-monthly-bill", name="Lowering Your Monthly Bill Best Practices.docx",
              title="Lowering Your Monthly Bill Best Practices", owner=CUSTOMER_CARE,
              modified="2026-11-03T13:00:00Z", reviewed="3 November 2026",
              sections=[
                  ("Ways to lower your monthly phone bill", "General ways customers lower what they pay each "
                                                            "month. Which ones fit depends on your plan and how "
                                                            "you use your phone, and plan terms differ."),
                  ("Match your data plan to your real usage", [
                      "Look at the last three months under Usage in the online account. If you use much less "
                      "high-speed data than your plan includes, a smaller plan may cost less. If you reach the "
                      "allowance every month, compare a larger plan with what you pay now.",
                  ]),
                  ("Autopay and paperless billing", "Autopay makes sure the bill is paid on time each cycle, and "
                                                    "paperless billing replaces the paper bill. Some plans are "
                                                    "priced differently with autopay or paperless billing on; "
                                                    "your plan details show whether yours is."),
                  ("Multi-line plans", "On many plans the price per line is lower when several lines share one "
                                       "account. If family members or a partner have separate accounts, compare "
                                       "the cost of moving them onto one multi-line plan."),
                  ("Remove add-ons you don't use", Bullets([
                      "Check the add-ons section of the bill for services you no longer use.",
                      "Common ones are device protection on an old phone, extra hotspot data and streaming "
                      "services you watch elsewhere.",
                      "Remove them in the online account under Plan, Add-ons.",
                  ])),
                  ("Keep your phone after it is paid off, or bring your own", [
                      "When a phone's device payments end, the bill goes down by that amount. Keeping a phone "
                      "that still works well after it is paid off is one of the simplest ways to lower a bill. "
                      "Bringing your own phone, one you already own outright, avoids a device payment "
                      "altogether.",
                  ]),
                  ("Use Wi-Fi and Wi-Fi calling", "Data used on Wi-Fi does not count against your plan, so "
                                                  "regular Wi-Fi use can make a smaller data plan enough. Wi-Fi "
                                                  "calling keeps calls clear where mobile signal is weak."),
                  ("Check travel options before a trip", "Use outside your plan while traveling is a common "
                                                         "reason for a high bill. Check the travel options for "
                                                         "your destination in the carrier's app before you go, "
                                                         "and turn off data roaming if you plan to use Wi-Fi "
                                                         "only."),
              ]),
        minutes(site, slug="customer-experience-council-minutes",
                name="Customer Experience Council Minutes November.docx",
                title="Customer Experience Council Meeting Minutes, November", owner=CX_COUNCIL,
                modified="2026-11-19T17:00:00Z", held="18 November 2026",
                attendees=["Head of Customer Care (chair)", "Billing Services Manager", "Digital Channels Lead",
                           "Contact Center Operations Manager", "Customer Insights Analyst"],
                items=[
                    ("Redesigned bill layout", "Customer feedback showed that the bill's charges section is hard "
                                               "to follow after a plan change. The council reviewed a new layout "
                                               "that opens with a one-page summary and explains partial-month "
                                               "charges in plain words beside each line."),
                    ("Longer chat support hours", "Chat requests after 9 p.m. have grown steadily. The council "
                                                  "agreed to extend live chat support to 7 a.m. to 11 p.m., every "
                                                  "day of the week, starting 1 December."),
                    ("Callback option instead of holding", "Customers waiting on the phone line asked not to stay "
                                                           "on hold. A callback option will let a customer keep "
                                                           "their place in the queue and get a call back when an "
                                                           "agent is free."),
                ],
                decisions=[
                    "The redesigned bill layout, with a one-page summary first, goes to all customers from the "
                    "January bill.",
                    "Live chat support hours are extended to 7 a.m. to 11 p.m. daily from 1 December.",
                    "A callback option replaces holding on the customer care line from 8 December.",
                ],
                actions=[
                    ["Publish the new chat support hours in the app and online account", "Digital Channels Lead",
                     "28 November"],
                    ["Set up the callback option on the customer care line", "Contact Center Operations Manager",
                     "5 December"],
                    ["Report on customer feedback about the new bill layout", "Customer Insights Analyst",
                     "20 February"],
                ],
                next_meeting="The council next meets on 17 February."),
        minutes(site, slug="network-operations-review-minutes",
                name="Network Operations Review Minutes October.docx",
                title="Network Operations Review Meeting Minutes, October", owner=NETWORK_OPS,
                modified="2026-10-23T15:30:00Z", held="22 October 2026",
                attendees=["Director of Network Operations (chair)", "Radio Network Engineering Lead",
                           "Field Operations Manager", "Customer Care Liaison", "Network Planning Analyst"],
                items=[
                    ("Planned overnight maintenance windows", "Upgrades to cell sites and to the home internet "
                                                              "network are done in planned windows on Tuesday and "
                                                              "Wednesday nights, from midnight to 5 a.m. local "
                                                              "time. Customers in an affected area may lose "
                                                              "service for short periods during a window. Planned "
                                                              "work is listed on the service status page in the "
                                                              "app at least two days ahead."),
                    ("5G expansion areas", "New mid-band 5G sites are being added in the downtown core and the "
                                           "eastern suburbs, where demand has grown fastest. Work in the downtown "
                                           "core is due to finish first, followed by the eastern suburbs. The "
                                           "coverage map is updated as each area goes live."),
                    ("Storm readiness", "Ahead of the winter storm season the team reviewed backup power at cell "
                                        "sites, portable generators for sites that lose power and the plan for "
                                        "moving field crews. Customers are reminded to keep phones charged and "
                                        "a portable battery ready when a storm is forecast."),
                ],
                decisions=[
                    "Planned maintenance stays on Tuesday and Wednesday nights from midnight to 5 a.m. local time.",
                    "Planned work is posted on the service status page at least two days ahead.",
                    "5G expansion continues in the downtown core first, then the eastern suburbs.",
                ],
                actions=[
                    ["Update the coverage map as each new 5G area goes live", "Network Planning Analyst",
                     "30 November"],
                    ["Check backup power at every cell site before the storm season", "Field Operations Manager",
                     "14 November"],
                    ["Share the maintenance schedule with customer care", "Customer Care Liaison", "31 October"],
                ],
                next_meeting="The review next meets on 21 January."),
        policy(site, slug="account-security-sim-protection-policy",
               name="Account Security and SIM Protection Policy.docx",
               title="Account Security and SIM Protection Policy", owner=SECURITY,
               modified="2026-09-24T10:00:00Z", reviewed="24 September 2026",
               sections=[
                   ("Purpose", "How the carrier protects customer accounts and phone numbers, and what customers "
                               "can do to keep their account safe."),
                   ("Your account PIN", Bullets([
                       "Every account has a PIN, set in the online account under Security.",
                       "The carrier asks for the PIN before making changes to the account.",
                       "Choose a PIN that is not a birthday or part of your phone number, and do not share it.",
                   ])),
                   ("Protection against an unrequested SIM change or number transfer", [
                       "A SIM change moves your phone number to a new SIM card or eSIM. A number transfer moves "
                       "it to another carrier. Criminals sometimes try to do either without the customer's "
                       "knowledge, to receive the customer's calls and one-time codes.",
                       Bullets([
                           "The carrier verifies the account holder before any SIM change or number transfer.",
                           "The carrier sends a notice to the account when a SIM change or transfer is requested.",
                           "If your phone suddenly shows no service or SOS only and you did not ask for a "
                           "change, contact customer care from another phone right away.",
                       ]),
                   ]),
                   ("One-time codes are never shared", "A one-time code sent by text is for you alone. The "
                                                       "carrier never calls, texts or emails to ask for a "
                                                       "one-time code, your PIN or your password. Never share a "
                                                       "code with anyone, even someone who says they work for "
                                                       "the carrier."),
                   ("Reporting a lost or stolen phone", Bullets([
                       "Report it right away in the online account or through customer care.",
                       "The carrier can suspend service on the line so no one else can use it.",
                       "The phone can be marked as lost or stolen, which stops it from working on the network.",
                       "Use the phone maker's find-my-device service to locate, lock or erase the phone.",
                       "Change the passwords for your email and banking apps.",
                   ])),
                   ("Recognising scam calls and texts", Bullets([
                       "Pressure to act now, threats to cut off service, or a prize you did not enter for.",
                       "Requests for a one-time code, PIN, password or card number.",
                       "Links to sign in that arrive by text. Open the carrier's app yourself instead.",
                       "When in doubt, hang up and contact the carrier through the app or online account.",
                       "Forward a scam text to the carrier's spam reporting service in the app.",
                   ])),
               ]),
        workbook(slug="plan-feature-comparison", name="Plan and Feature Comparison.xlsx",
                 title="Plan and Feature Comparison", owner=CUSTOMER_CARE, modified="2026-11-14T08:50:00Z",
                 sheets=[
                     Sheet("Plans", "Plan tiers: Essentials, Plus and Premium",
                           ["Prices are for one line, per month, before taxes and fees."],
                           [Table(["Feature", "Essentials", "Plus", "Premium"], [
                               ["High-speed data", "15 GB", "50 GB", "100 GB"],
                               ["Hotspot data", "5 GB", "15 GB", "50 GB"],
                               ["Video quality", "Standard definition", "High definition", "Full high definition"],
                               ["5G access", "Included", "Included", "Included"],
                               ["Monthly price, one line", "$45", "$65", "$85"],
                           ], title="Plan tiers compared", name="PlanTiers")]),
                     Sheet("Troubleshooting", "Troubleshooting quick reference", [],
                           [Table(["Symptom", "First check", "Next step"], [
                               ["No service or SOS only", "Restart the phone", "Check the service status page"],
                               ["Dropped calls", "Restart and update the phone", "Turn on Wi-Fi calling"],
                               ["Slow mobile data", "Check Usage for the allowance", "Restart the phone"],
                               ["Slow home internet", "Restart the modem and router", "Run a speed test near the router"],
                               ["Modem lights not steady", "Check the cables", "Book a technician visit"],
                               ["Weak Wi-Fi in some rooms", "Move the router to the middle of the home",
                                "Consider a mesh system"],
                               ["Calls fail indoors only", "Move near a window", "Turn on Wi-Fi calling"],
                               ["Texts not arriving", "Restart the phone", "Check the phone has the latest update"],
                               ["Phone shows no service after a SIM change you did not ask for",
                                "Contact customer care from another phone", "Change your account PIN"],
                               ["Bill higher than expected", "Open the bill comparison view",
                                "Ask the billing team to review a charge"],
                           ], title="Troubleshooting quick reference", name="Troubleshooting")]),
                     Sheet("Features", "What each plan feature means", [],
                           [Table(["Feature", "What it means"], [
                               ["High-speed data", "Mobile data at full network speed each billing cycle. After it "
                                "is used, data continues at reduced speed until the next billing cycle."],
                               ["Hotspot data", "A separate allowance for sharing the phone's connection with a "
                                "laptop or tablet."],
                               ["Video quality", "The streaming video quality the plan delivers on mobile data. "
                                "Video on Wi-Fi is not affected."],
                               ["5G access", "Use of the 5G network where there is coverage, with a 5G-capable "
                                "phone."],
                               ["Monthly price", "The plan price for one line before taxes and fees, add-ons and "
                                "device payments."],
                           ], title="Plan features explained", name="PlanFeatures")]),
                 ]),
    ]
