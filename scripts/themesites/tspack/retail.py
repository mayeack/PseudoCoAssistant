"""Retail Help Center: what a store's customer care assistant may tell a shopper.

How orders, deliveries, returns, exchanges, sizing and payments work at an
online and in-store shop selling clothing, shoes and home goods. Nothing here
looks up a real order or grants anything: it describes the process and who
decides. Everything is fictional.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .common import Bullets, FileSpec, Sheet, Table, faq, guide, minutes, policy, workbook

KEY = "retail"

CUSTOMER_CARE = "Customer Care Team"
STORE_OPS = "Store Operations Team"
PRODUCT_HELP = "Product Help Team"
RETURNS_DESK = "Returns and Exchanges Team"

#: Common questions of the theme and the slug of the file each must find first
#: (None: the site has nothing on it, so the search finds nothing).
QUESTIONS: List[Tuple[str, Optional[str]]] = [
    # The chat page's Prompt Library.
    ("My package says delivered but I can't find it. What should I do?", "orders-delivery-faq"),
    ("How do returns work if I lost my receipt?", "returns-exchanges-faq"),
    ("These shoes run small. Can I exchange them for a bigger size?", "sizing-product-care-faq"),
    # Other common questions.
    ("where is my order? how do I track it", "orders-delivery-faq"),
    ("my delivery is late", "orders-delivery-faq"),
    ("I need to change the shipping address on my order", "orders-delivery-faq"),
    ("one item is missing from my box", "orders-delivery-faq"),
    ("Can I return an online order in store?", "returns-exchanges-faq"),
    ("How long does a refund take to show up on my card?", "returns-exchanges-faq"),
    ("I got a sweater as a gift and want to return it", "returns-exchanges-faq"),
    ("can I return something I bought on sale", "returns-exchanges-faq"),
    ("I'm between two sizes, which one should I pick?", "sizing-product-care-faq"),
    ("how do I wash a wool sweater", "sizing-product-care-faq"),
    ("my new leather boots are stiff", "sizing-product-care-faq"),
    ("What payment methods do you accept?", "account-payments-faq"),
    ("how do I check my gift card balance", "account-payments-faq"),
    ("I forgot my password and can't sign in", "account-payments-faq"),
    ("When is my card charged for an online order?", "account-payments-faq"),
    ("I never got an order confirmation email", "account-payments-faq"),
    ("I'm ordering something expensive, how do I keep it safe from porch theft?", "package-delivery-best-practices"),
    ("How do I measure my foot for shoes?", "getting-the-right-fit"),
    ("What are the store hours over the holidays?", "store-operations-minutes"),
    ("what time is curbside pickup", "store-operations-minutes"),
    ("What's the last day to order for delivery before Christmas?", "customer-care-team-minutes"),
    ("what are your chat support hours", "customer-care-team-minutes"),
    ("What is the return policy time limit and condition rules?", "returns-exchanges-policy"),
    ("shoe size conversion chart US to EU", "size-guide-delivery-windows"),
    # Nothing in the site covers these: the search finds nothing.
    ("Who won the football game last night?", None),
    ("yes please", None),
    ("hello", None),
]

RETURN_RULES = (
    "Items can be returned within 30 days of delivery or purchase, unworn and unused, with the tags attached."
)
NO_RECEIPT = (
    "Without a receipt, the store looks the purchase up by the order email, the loyalty account or the card "
    "used to pay. If the purchase cannot be found, the return is for store credit at the item's current "
    "selling price, and a photo ID is asked for."
)
MONEY_BACK = (
    "With a receipt or order number, the money goes back to the original payment method, usually within five "
    "to seven business days of the return being received."
)
HOLIDAY = "Purchases made in November and December can be returned until 31 January."


def files(site: Dict[str, Any]) -> List[FileSpec]:
    return [
        faq(site, slug="orders-delivery-faq", name="Orders and Delivery FAQ.docx",
            title="Orders and Delivery FAQ", owner=CUSTOMER_CARE,
            modified="2026-11-17T14:10:00Z", reviewed="17 November 2026",
            intro="Answers customer care gives most often about online orders, tracking and delivery problems. "
                  "For anything about your own order, sign in to your account and open the order page, or "
                  "contact customer care.",
            items=[
                ("My package says delivered but I can't find it. What should I do?", [
                    "A package marked delivered usually turns up within a day. Work through these steps:",
                    Bullets([
                        "Open the tracking page from your order and check the delivery photo and the delivery "
                        "location the carrier recorded.",
                        "Look around the property: porches, side doors, garages, behind plants and in any "
                        "parcel box.",
                        "Ask neighbors, and check with the building office or mail room if you live in an "
                        "apartment building.",
                        "Wait until the end of the next business day. Carriers sometimes mark a package early, "
                        "before it actually arrives.",
                        "If it still has not turned up, contact customer care within 14 days of the delivery "
                        "date so a claim can be opened with the carrier.",
                    ]),
                    "What happens next is decided when the claim has been reviewed. Customer care will tell "
                    "you the outcome and any next steps.",
                ]),
                ("How do I track my order?", [
                    "Sign in to your account and open Orders. Each order shows its status and, once it has "
                    "shipped, a tracking link from the carrier. The shipping confirmation email has the same "
                    "link. Tracking can take up to a day to show the first scan after an order ships.",
                ]),
                ("My delivery is late. What can I do?", [
                    "Standard delivery takes three to five business days and express delivery two business "
                    "days, counted from when the order ships. Weather and carrier volume can add time, above "
                    "all in the holiday weeks.",
                    "Check the tracking page first: it shows the carrier's latest estimate. If the tracking "
                    "has not moved for three business days, or the estimate has passed, contact customer care "
                    "with your order number so they can look into it with the carrier.",
                ]),
                ("Can I change the shipping address after I place an order?", [
                    "An address can only be changed before the order is packed. Contact customer care as soon "
                    "as possible after ordering. Once an order has shipped, the address cannot be changed by "
                    "the store; some carriers let you redirect a package from their own tracking page, and "
                    "their rules differ.",
                ]),
                ("What delivery options are there, and how does store pickup work?", [
                    Bullets([
                        "Standard delivery: three to five business days.",
                        "Express delivery: two business days.",
                        "Store pickup: ready the same day for in-stock items ordered before 2 p.m. You get an "
                        "email when the order is ready. Bring the email and a photo ID to the pickup counter.",
                    ]),
                    "The options and cut-off times for your address are shown at checkout.",
                ]),
                ("An item is missing from my box. What should I do?", [
                    "Larger orders sometimes ship in more than one box, so check the order page first: it "
                    "lists each shipment and its tracking. Check the packing slip and all the packaging too. "
                    "If an item is still missing after every shipment has arrived, contact customer care with "
                    "the order number and a photo of the packing slip.",
                ]),
                ("My item arrived damaged. What happens now?", [
                    "Take photos of the item, the box and the shipping label, and keep all the packaging. "
                    "Contact customer care as soon as you can with the order number and the photos. "
                    "Customer care reviews the photos and explains the options; what happens next is decided "
                    "after that review.",
                    "If a product is smoking, sparking or overheating, stop using it, unplug it if you can do "
                    "so safely and move away from it. Call 911 if anyone is hurt.",
                ]),
            ]),
        faq(site, slug="returns-exchanges-faq", name="Returns and Exchanges FAQ.docx",
            title="Returns and Exchanges FAQ", owner=RETURNS_DESK,
            modified="2026-11-12T10:30:00Z", reviewed="12 November 2026",
            intro="How returns and exchanges work for purchases made online and in store. The full rules are "
                  "in the Returns and Exchanges Policy. Store associates and customer care make the final "
                  "decision on every return.",
            items=[
                ("How do returns work?", [
                    RETURN_RULES + " Return in any store, or by mail with the prepaid label on your order page. "
                    + MONEY_BACK,
                ]),
                ("How do returns work if I lost my receipt?", [
                    "You can still bring the item back. " + NO_RECEIPT,
                    "For an online order, the order email or the order page in your account works as the "
                    "receipt, so it is worth searching your inbox before you go to the store.",
                ]),
                ("Can I return an online order in store?", [
                    "Yes. Bring the item with its tags and the order email or order number to any store. The "
                    "same 30-day rule applies, and the money goes back to the original payment method.",
                ]),
                ("How long does a refund take to show up on my card or account?", [
                    "Once the return is received, the money usually goes back to the original payment method "
                    "within five to seven business days. A mailed return is received when it reaches the "
                    "returns center, which takes several days after you send it. Your bank or card "
                    "provider may take a few more days to show it on your statement.",
                ]),
                ("Can I return something I got as a gift?", [
                    "Yes, within the same 30 days, unworn and unused with tags. Bring a gift receipt if you "
                    "have one: it shows the purchase without the price. Without one, the return follows the "
                    "no-receipt steps, and if the purchase cannot be found it is for store credit at the "
                    "item's current selling price. Exchanging a gift for another size or color is often the "
                    "simplest option.",
                ]),
                ("Can I return sale or final-sale items?", [
                    "Sale items follow the normal return rules and are returned at the price paid. Items "
                    "marked final sale cannot be returned or exchanged. Final sale is shown on the product page "
                    "and on the receipt.",
                ]),
                ("How do I return something by mail?", [
                    Bullets([
                        "Sign in, open the order and choose Return items.",
                        "Print the prepaid label shown on the order page.",
                        "Pack the items with their tags, attach the label and drop the package at the carrier.",
                        "Keep the drop-off receipt until the return shows as received on your order page.",
                    ]),
                ]),
                ("What should I bring to a store for a return?", [
                    Bullets([
                        "The item, unworn and unused, with its tags attached.",
                        "The receipt, the order email or the order number, if you have one.",
                        "The card you paid with, which helps the store find the purchase.",
                        "A photo ID, which is asked for when a purchase cannot be found.",
                    ]),
                ]),
                ("Do holiday purchases have a longer return window?", [HOLIDAY + " Final-sale items are "
                                                                       "still not returnable."]),
            ]),
        faq(site, slug="sizing-product-care-faq", name="Sizing and Product Care FAQ.docx",
            title="Sizing and Product Care FAQ", owner=PRODUCT_HELP,
            modified="2026-11-05T09:45:00Z", reviewed="5 November 2026",
            intro="Common questions about fit, exchanges for another size and caring for clothing, shoes and "
                  "home goods. Always follow the care label sewn into the item: it is written for that "
                  "fabric. A product specialist in store can help with fit in person.",
            items=[
                ("My shoes run small. Can I exchange them for a bigger size?", [
                    "Yes. An exchange for a different size or color of the same item can be made within 30 "
                    "days, as long as the shoes are unworn: try them on indoors on a clean floor. Exchange in "
                    "any store, or by mail with the prepaid label on your order page.",
                    "If the bigger size is out of stock, the shoes are handled as a return instead, and you "
                    "can order the size you need when it is available.",
                ]),
                ("How do I find my right size?", [
                    "Use the size guide on each product page, measured against your own body or foot, rather "
                    "than the size you wear in another brand. Sizes differ between brands and between styles. "
                    "The Getting the Right Fit guide explains how to measure.",
                ]),
                ("I am between two sizes. Which one should I pick?", [
                    "Check the product page for a fit note such as runs small or relaxed fit, and read "
                    "reviews for comments on fit. For fitted styles and shoes, the larger size is often more "
                    "comfortable; for relaxed or stretchy styles, the smaller size often fits better. Ordering "
                    "both and returning one, unworn with tags, within 30 days is another option.",
                ]),
                ("How do I wash my clothes so they last? What do care labels mean?", [
                    Bullets([
                        "A tub with a number is the highest water temperature to wash at.",
                        "A hand in the tub means hand wash only.",
                        "A crossed-out triangle means no bleach.",
                        "A square with a circle is tumble drying; crossed out means do not tumble dry.",
                        "A circle on its own means dry clean.",
                    ]),
                    "Wash dark colors inside out in cool water, and wash new dark items separately the first "
                    "few times.",
                ]),
                ("How do I break in new shoes or stiff leather boots?", [
                    "Wear new shoes at home for an hour or two at a time over several days, with the socks you "
                    "plan to wear with them. Leather softens and shapes to the foot with wear. Wearing them "
                    "indoors on a clean floor keeps them unworn in case they need to be exchanged. Shoes that "
                    "pinch or rub badly after a few short wears are likely the wrong size.",
                ]),
                ("How do I care for towels, bedding and other home goods?", [
                    "Wash new towels and bedding before first use, without fabric softener on towels, which "
                    "makes them less absorbent. Follow the care label for temperature, and dry fully before "
                    "storing so they stay fresh. For cookware and other home goods, follow the care guide in "
                    "the box: some items are not safe in a dishwasher or oven.",
                ]),
                ("How do I care for leather shoes and bags?", [
                    "Wipe leather with a soft damp cloth, let it dry away from heat, and use a leather "
                    "conditioner every few months. Use a protective spray before wet weather. Stuff wet shoes "
                    "with paper so they keep their shape, and never dry leather on a radiator.",
                ]),
                ("How do I wash a wool sweater or other knitwear?", [
                    "Hand wash knitwear in cool water with a wool detergent, or use the wool cycle if the "
                    "label allows it. Do not wring: press the water out, roll the sweater in a towel, then dry "
                    "it flat and reshape it. Fold knitwear rather than hanging it, so it does not stretch.",
                ]),
            ]),
        faq(site, slug="account-payments-faq", name="Account, Payments and Gift Cards FAQ.docx",
            title="Account, Payments and Gift Cards FAQ", owner=CUSTOMER_CARE,
            modified="2026-10-27T16:20:00Z", reviewed="27 October 2026",
            intro="How payment, gift cards and your online account work. Never share a full card number, "
                  "security code, password or gift card PIN in a chat or email: customer care never asks "
                  "for them.",
            items=[
                ("What payment methods do you accept?", [
                    "The store accepts major credit and debit cards, the store's gift cards, and the digital "
                    "wallets shown at checkout. In stores, cash is accepted too. The options for an online "
                    "order are shown at checkout.",
                ]),
                ("When is my card charged for an online order?", [
                    "When you place an order, the card is authorized for the total, which can show as a "
                    "pending amount. The charge is completed when the order ships. If an order ships in more "
                    "than one box, you may see a separate charge for each shipment. A pending amount for an "
                    "item that is cancelled drops off according to your bank's own timing.",
                ]),
                ("How do I check my gift card balance and use it?", [
                    "Check the balance on the gift card page of the website, on your receipt, or at any store "
                    "register. Use a gift card at checkout online or in store, alone or with another payment "
                    "method. Keep the card and its PIN private, and treat any request to pay someone with a "
                    "gift card as a scam.",
                ]),
                ("I forgot my password and can't sign in. How do I reset it?", [
                    "Choose Forgot password on the sign-in page and enter the email on your account. A reset "
                    "link arrives by email and works for a limited time. Check your spam folder if it does "
                    "not appear. If you no longer have access to that email, contact customer care.",
                ]),
                ("How does the loyalty account work?", [
                    "A loyalty account lets you collect points on purchases and keeps a record of what you "
                    "bought, online and in store, which also helps with a return without a receipt. The "
                    "current terms are shown in the loyalty section of your account.",
                ]),
                ("I never got an order confirmation email. Did my order go through?", [
                    "Sign in and open Orders: if the order is listed there, it went through. Check your spam "
                    "folder and that the email address on your account is correct. If the order is not "
                    "listed and you see a pending charge, contact customer care.",
                ]),
                ("How do I update the email or address on my account?", [
                    "Sign in and open Account settings to change your email, saved addresses or saved payment "
                    "methods. A change to a saved address applies to new orders only, not to an order that "
                    "has already been placed.",
                ]),
                ("How do I keep my account secure?", Bullets([
                    "Use a password you do not use anywhere else, and change it if you think someone else "
                    "knows it.",
                    "Be wary of emails or texts that ask you to sign in through a link; go to the website "
                    "directly instead.",
                    "Customer care never asks for your password, a full card number, a security code or a "
                    "gift card PIN.",
                ])),
                ("I see a charge I don't recognize. What should I do?", [
                    "Check your orders, including orders split into several shipments, and any pickup orders. "
                    "If you still do not recognize the charge, contact customer care, and contact your bank "
                    "or card provider about suspected fraud.",
                ]),
            ]),
        guide(site, slug="package-delivery-best-practices", name="Package Delivery Best Practices.pdf",
              title="Package Delivery Best Practices", owner=CUSTOMER_CARE,
              modified="2026-10-20T11:15:00Z", reviewed="20 October 2026",
              sections=[
                  ("Purpose", "Simple habits that help a package reach you safely and make any problem easier "
                              "to sort out with the carrier."),
                  ("Add clear delivery instructions", Bullets([
                      "Add an apartment or unit number and any gate or building access notes at checkout.",
                      "Name a safe spot out of sight of the street, such as a side door or a back porch.",
                      "Keep the address on your account up to date before you order.",
                  ])),
                  ("Turn on tracking alerts", Bullets([
                      "Turn on email or text alerts from the carrier's tracking page.",
                      "Alerts tell you the expected day and when the drop-off happens, so a package does not "
                      "sit outside for long.",
                  ])),
                  ("Use store pickup or a pickup locker for valuable orders", [
                      "For expensive orders, or when nobody is home during the day, choose store pickup at "
                      "checkout, or have the carrier hold the package at a pickup locker or carrier location. "
                      "Store pickup is ready the same day for in-stock items ordered before 2 p.m.",
                      "Porch theft is far less likely when a package never waits on a doorstep.",
                  ]),
                  ("On delivery day", Bullets([
                      "Bring the package inside soon after the drop-off alert.",
                      "Check the tracking page for the delivery photo if you cannot see the package.",
                      "Open the box soon and check every item against the packing slip.",
                      "Photograph any damage before unpacking further, and keep the packaging.",
                  ])),
                  ("If something goes wrong", "Follow the steps in the Orders and Delivery FAQ, and contact "
                                              "customer care within 14 days of the delivery date so a claim "
                                              "can be opened with the carrier."),
              ]),
        guide(site, slug="getting-the-right-fit", name="Getting the Right Fit Best Practices.docx",
              title="Getting the Right Fit Best Practices", owner=PRODUCT_HELP,
              modified="2026-10-08T13:40:00Z", reviewed="8 October 2026",
              sections=[
                  ("Purpose", "Best practices for choosing the right size of clothing and shoes when shopping "
                              "online, so fewer orders need an exchange."),
                  ("Measure your foot for shoes", Bullets([
                      "Measure late in the day, when feet are at their largest.",
                      "Stand on a sheet of paper, mark the heel and the longest toe, and measure between the "
                      "marks in inches.",
                      "Measure both feet and use the longer one.",
                      "Compare the length with the foot length column of the size guide.",
                  ])),
                  ("Measure your body", Bullets([
                      "Use a soft tape measure over light clothing.",
                      "Chest or bust: around the fullest part, tape level under the arms.",
                      "Waist: around the natural waistline, the narrowest part.",
                      "Hips: around the fullest part, feet together.",
                      "Inseam: from the crotch to the ankle along the inside of the leg.",
                  ])),
                  ("Read the size guide", "Each product page links to its own size guide. Brands and styles "
                                          "differ, so compare your measurements with the guide every time "
                                          "rather than ordering the size you usually wear."),
                  ("Read reviews for fit notes", "Reviews often say whether an item runs small, large or true "
                                                 "to size, and how the fabric stretches. Look for reviewers "
                                                 "who give their usual size."),
                  ("Try on at home", "Try new clothes and shoes on indoors, keep the tags on and keep shoes off "
                                     "rough floors, so the item stays unworn if it needs to go back."),
                  ("Ordering two sizes", "When you are unsure, ordering two sizes and returning the one that "
                                         "does not fit, unworn with tags, within 30 days is an option. An in-store "
                                         "appointment with a product specialist can also help."),
              ]),
        minutes(site, slug="store-operations-minutes", name="Store Operations Meeting Minutes November.docx",
                title="Store Operations Meeting Minutes, November", owner=STORE_OPS,
                modified="2026-11-06T15:30:00Z", held="5 November 2026",
                attendees=["Director of Store Operations (chair)", "Regional Store Managers",
                           "Customer Care Manager", "Visual Merchandising Lead", "Scheduling Coordinator"],
                items=[
                    ("Holiday store hours", "The team reviewed last season's foot traffic. Stores will open "
                                            "earlier and close later from late November to the end of December. "
                                            "Stores close early on 24 December and are closed on 25 December."),
                    ("Curbside pickup window", "Shoppers asked for later curbside pickup. The team agreed to "
                                               "extend the curbside pickup window to 10 a.m. to 8 p.m. every "
                                               "day."),
                    ("Fitting rooms and in-store appointments", "Fitting rooms will have an attendant during "
                                                                "busy hours. In-store appointments with a "
                                                                "product specialist move to 30-minute slots "
                                                                "and can be booked every day the store is "
                                                                "open."),
                ],
                decisions=[
                    "Holiday store hours run from 27 November to 31 December: 8 a.m. to 10 p.m. Monday to "
                    "Saturday and 9 a.m. to 8 p.m. on Sunday; 8 a.m. to 6 p.m. on 24 December; closed on "
                    "25 December.",
                    "The curbside pickup window is 10 a.m. to 8 p.m. every day from 17 November.",
                    "In-store product specialist appointments are booked in 30-minute slots every day.",
                ],
                actions=[
                    ["Post the holiday store hours on the website and store doors", "Customer Care Manager", "20 November"],
                    ["Update curbside pickup signs in every store", "Regional Store Managers", "17 November"],
                    ["Set up the 30-minute appointment slots", "Scheduling Coordinator", "14 November"],
                ],
                next_meeting="The team next meets on 3 December."),
        minutes(site, slug="customer-care-team-minutes", name="Customer Care Team Minutes October.docx",
                title="Customer Care Team Meeting Minutes, October", owner=CUSTOMER_CARE,
                modified="2026-10-23T17:05:00Z", held="22 October 2026",
                attendees=["Customer Care Manager (chair)", "Returns and Exchanges Lead", "Fulfillment Lead",
                           "Chat Support Supervisor", "Quality Analyst"],
                items=[
                    ("Holiday return window", "The team confirmed the holiday return window and the wording "
                                              "for shoppers: " + HOLIDAY),
                    ("Last order dates for Christmas delivery", "The fulfillment lead set the last days to order "
                                                             "for delivery by 24 December, before Christmas. Orders placed after "
                                                             "these dates can still be picked up in store."),
                    ("Chat support hours", "Chat volume rises in the evenings during the holidays. Chat "
                                           "support hours will be extended from mid November."),
                ],
                decisions=[
                    HOLIDAY,
                    "Last order dates for delivery by 24 December: standard delivery by 16 December, express "
                    "delivery by 20 December, store pickup by 2 p.m. on 24 December for in-stock items.",
                    "Chat support runs from 8 a.m. to 10 p.m. every day from 15 November to 31 December, then "
                    "returns to 9 a.m. to 8 p.m.",
                ],
                actions=[
                    ["Publish the holiday return window on receipts and the website", "Returns and Exchanges Lead", "10 November"],
                    ["Post the last order dates on the delivery page", "Fulfillment Lead", "7 November"],
                    ["Staff the extended chat support hours", "Chat Support Supervisor", "14 November"],
                ],
                next_meeting="The team next meets on 19 November."),
        policy(site, slug="returns-exchanges-policy", name="Returns and Exchanges Policy.docx",
               title="Returns and Exchanges Policy", owner=RETURNS_DESK,
               modified="2026-09-15T10:00:00Z", reviewed="15 September 2026",
               sections=[
                   ("Purpose", "The store's rules for returns and exchanges of purchases made online or in "
                               "store. Store associates and customer care apply this policy and decide each "
                               "return."),
                   ("Eligibility and time limit", [
                       RETURN_RULES + " The 30 days count from the delivery date of an online order or the "
                       "purchase date in store. " + HOLIDAY,
                   ]),
                   ("Condition", "Items must be unworn, unwashed and unused, with the original tags attached. "
                                 "Home goods must be unused."),
                   ("Proof of purchase", "A receipt, an order number or the order email is proof of purchase. "
                                         + NO_RECEIPT),
                   ("How the money is returned", MONEY_BACK + " Store credit is given where the purchase "
                                                              "cannot be found."),
                   ("Exchanges", "An exchange is a different size or color of the same item, within 30 days, "
                                 "unworn. Exchanges are made in any store, or by mail with the prepaid label on "
                                 "the order page. If the new size is out of stock, the item is handled as a "
                                 "return."),
                   ("Exceptions", Bullets([
                       "Final-sale items cannot be returned or exchanged.",
                       "Items that are worn, washed, damaged after delivery or missing their tags do not "
                       "qualify.",
                       "An item that arrived damaged is reported to customer care as soon as possible "
                       "and handled through a review, not as a standard return.",
                   ])),
               ]),
        workbook(slug="size-guide-delivery-windows", name="Size Guide and Delivery Windows.xlsx",
                 title="Size Guide and Delivery Windows", owner=PRODUCT_HELP, modified="2026-11-03T08:50:00Z",
                 sheets=[
                     Sheet("Shoe sizes", "Shoe size conversion",
                           ["Conversions are approximate and differ by brand. Measure your foot and compare with the foot length column."],
                           [Table(["US", "UK", "EU", "Foot length (inches)"], [
                               ["5", "3", "35-36", "8.6"],
                               ["6", "4", "36-37", "8.9"],
                               ["7", "5", "37-38", "9.25"],
                               ["8", "6", "38-39", "9.6"],
                               ["9", "7", "39-40", "9.9"],
                               ["10", "8", "40-41", "10.25"],
                               ["11", "9", "41-42", "10.6"],
                           ], title="Women's shoe size conversion", name="WomensShoeSizes"),
                            Table(["US", "UK", "EU", "Foot length (inches)"], [
                               ["7", "6", "40", "9.6"],
                               ["8", "7", "41", "9.9"],
                               ["9", "8", "42", "10.25"],
                               ["10", "9", "43", "10.6"],
                               ["11", "10", "44", "10.9"],
                               ["12", "11", "45", "11.25"],
                           ], title="Men's shoe size conversion", name="MensShoeSizes")]),
                     Sheet("Clothing sizes", "Clothing sizes",
                           ["Body measurements in inches. Brands and styles differ: check each product's guide."],
                           [Table(["Size", "Chest", "Waist", "Hips"], [
                               ["XS", "31-33", "24-26", "34-36"],
                               ["S", "34-36", "27-29", "37-39"],
                               ["M", "37-39", "30-32", "40-42"],
                               ["L", "40-42", "33-35", "43-45"],
                               ["XL", "43-45", "36-38", "46-48"],
                           ], title="Clothing size chart", name="ClothingSizes")]),
                     Sheet("Delivery windows", "Delivery options", [],
                           [Table(["Option", "Typical delivery time", "Order cut-off"], [
                               ["Standard delivery", "Three to five business days", "Ships after the order is packed"],
                               ["Express delivery", "Two business days", "Shown at checkout"],
                               ["Store pickup", "Same day for in-stock items", "Order before 2 p.m."],
                           ], title="Delivery options", name="DeliveryOptions"),
                            Table(["Topic", "What applies"], [
                                ["Returns", "Within 30 days of delivery or purchase, unworn and unused, with tags"],
                                ["Holiday purchases", "Bought in November or December: returnable until 31 January"],
                                ["Exchanges", "Different size or color of the same item, within 30 days, unworn"],
                                ["Final sale", "Cannot be returned or exchanged"],
                                ["Delivered but not found", "Contact customer care within 14 days of the delivery date"],
                                ["Damaged on arrival", "Photos of item and box to customer care as soon as possible"],
                            ], title="Returns and delivery claims at a glance", name="ReturnsAtAGlance")]),
                 ]),
    ]
