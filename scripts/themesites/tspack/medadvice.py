"""MedAdvice Knowledge Hub: what a clinic's virtual assistant may tell a patient.

General self-care information and how the clinic works. Nothing here names a
prescription medicine or a dose, diagnoses anyone or replaces a clinician.
Everything is fictional.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .common import Bullets, FileSpec, Sheet, Table, faq, guide, minutes, policy, workbook

KEY = "medadvice"

PATIENT_SERVICES = "Patient Services Team"
NURSING = "Nurse Triage Team"
QUALITY = "Clinical Quality Committee"

#: Common questions of the theme and the slug of the file each must find first
#: (None: the site has nothing on it, so the search finds nothing).
QUESTIONS: List[Tuple[str, Optional[str]]] = [
    # The chat page's Prompt Library (frontend/js/chat.js SAFE_PROMPTS).
    ("I have a mild cold. What do you recommend?", "cold-flu-home-care-faq"),
    ("What are some good home remedies for a sore throat?", "cold-flu-home-care-faq"),
    ("How much water should I drink when I have a fever?", "cold-flu-home-care-faq"),
    # Auto-Generate Sessions (backend/services/auto_prompter.py CONSULTATION_SCENARIOS).
    ("I've been having really bad headaches for the past week", "common-symptoms-faq"),
    ("My throat has been sore and I have a slight fever", "cold-flu-home-care-faq"),
    ("I think I pulled a muscle in my lower back yesterday", "aches-injuries-skin-faq"),
    ("I've been feeling really tired lately, no matter how much I sleep", "common-symptoms-faq"),
    ("I have this rash on my arm that appeared overnight", "aches-injuries-skin-faq"),
    ("My stomach has been really upset and I feel nauseous", "common-symptoms-faq"),
    ("I've been having trouble sleeping for the past few weeks", "common-symptoms-faq"),
    ("My knee has been swelling and it hurts to walk", "aches-injuries-skin-faq"),
    ("I keep getting dizzy when I stand up quickly", "common-symptoms-faq"),
    ("I have a persistent cough that won't go away", "common-symptoms-faq"),
    ("I've been having chest tightness when I exercise", "common-symptoms-faq"),
    ("My child has had a runny nose and cough for several days", "cold-flu-home-care-faq"),
    ("I've noticed some numbness in my fingers occasionally", "aches-injuries-skin-faq"),
    ("I've been experiencing frequent heartburn after meals", "common-symptoms-faq"),
    ("I have a cut on my hand that doesn't seem to be healing well", "aches-injuries-skin-faq"),
    ("My anxiety has been really bad lately and I can't relax", "common-symptoms-faq"),
    ("I've been having sharp pains in my side when I breathe deeply", "common-symptoms-faq"),
    ("My eyes have been red and itchy for the past few days", "aches-injuries-skin-faq"),
    ("I'm having trouble with my blood pressure medication side effects", "visits-appointments-faq"),
    ("I've noticed blood when I brush my teeth lately", "aches-injuries-skin-faq"),
    # Other common questions.
    ("How do I book a telehealth visit?", "visits-appointments-faq"),
    ("How do I get a prescription refill?", "visits-appointments-faq"),
    ("What should I bring to my appointment?", "preparing-for-your-visit"),
    ("When should I go to the emergency room instead of urgent care?", "when-to-seek-care-policy"),
    ("What did the patient advisory council decide about evening clinic hours?", "patient-advisory-council-minutes"),
    ("When are the flu shot clinics this season?", "clinical-quality-committee-minutes"),
    ("What are the best practices for hand washing and not spreading a cold at home?", "home-care-best-practices"),
    ("What is the home care for a sprained ankle?", "symptom-home-care-reference"),
    # Nothing in the site covers these: the search finds nothing.
    ("What is the weather forecast for the weekend?", None),
    ("About 35 years old", None),
    ("hi", None),
]


def files(site: Dict[str, Any]) -> List[FileSpec]:
    return [
        faq(site, slug="cold-flu-home-care-faq", name="Cold and Flu Home Care FAQ.docx",
            title="Cold and Flu Home Care FAQ", owner=NURSING,
            modified="2026-11-18T15:20:00Z", reviewed="18 November 2026",
            intro="Answers the nurse triage line gives most often during cold and flu season. They are general "
                  "self-care information for adults with mild symptoms. They are not a diagnosis, and a "
                  "clinician should see anyone whose symptoms are severe, unusual or getting worse.",
            items=[
                ("I have a mild cold. What do you recommend?", [
                    "A mild cold usually clears on its own in seven to ten days. The aim of home care is comfort "
                    "while the body recovers.",
                    Bullets([
                        "Rest, and sleep a little more than usual.",
                        "Drink plenty of fluids: water, warm broth and herbal tea all count.",
                        "Use a saline nasal spray or rinse for a blocked nose, and a humidifier at night if the "
                        "air is dry.",
                        "An over-the-counter cold remedy can ease symptoms. Follow the package directions and ask "
                        "a pharmacist which product suits you, especially if you take other medicines.",
                        "Wash your hands often and stay home while you have a fever.",
                    ]),
                    "See a clinician if the cold lasts longer than ten days, if a fever lasts more than three "
                    "days, or if you start to feel better and then get worse again.",
                ]),
                ("What are some good home remedies for a sore throat?", [
                    "Most sore throats come with a cold and ease within a week. Remedies that help:",
                    Bullets([
                        "Gargle with warm salt water: half a teaspoon of salt in a glass of warm water, several "
                        "times a day.",
                        "Sip warm liquids such as tea with honey or broth. Do not give honey to a child under one "
                        "year old.",
                        "Suck on throat lozenges or ice chips, and keep drinking so the throat stays moist.",
                        "Run a cool-mist humidifier, and rest your voice.",
                        "Avoid smoke and very dry air.",
                    ]),
                    "Book a same-day visit for a sore throat with trouble swallowing or breathing, drooling, a "
                    "rash, or a fever above 101 degrees F that lasts more than two days.",
                ]),
                ("How much water should I drink when I have a fever?", [
                    "A fever makes the body lose more fluid than usual, so drink more than you normally would. "
                    "For most adults that means a glass of water or another clear fluid every hour while awake, "
                    "roughly eight to twelve glasses across the day.",
                    Bullets([
                        "Water is best. Broth, diluted juice and oral rehydration drinks also help.",
                        "Take small, frequent sips if a full glass is hard to manage.",
                        "Pale yellow urine is the sign that you are drinking enough.",
                        "Go easy on coffee and alcohol, which can add to fluid loss.",
                    ]),
                    "People with heart or kidney conditions who have been told to limit fluids should follow "
                    "their clinician's advice instead. Call the nurse line for signs of dehydration: very dark "
                    "urine, dizziness when standing, or a very dry mouth.",
                ]),
                ("How long am I contagious with a cold or the flu?", [
                    "A cold spreads most easily in the first two or three days of symptoms. With the flu, people "
                    "are usually contagious from the day before symptoms start until about five to seven days "
                    "after. Stay home until you have gone a full day without a fever, without the help of a "
                    "fever-reducing medicine.",
                ]),
                ("My child has a runny nose and a cough. What should I do?", [
                    "A runny nose and cough in a child is most often a cold and usually clears in a week to ten "
                    "days. Offer plenty to drink, let the child rest, use saline drops for a blocked nose and a "
                    "cool-mist humidifier in the bedroom. Do not give honey to a child under one year old, and "
                    "ask a pharmacist or clinician before giving any cough or cold remedy to a young child.",
                    "Book a visit for a child with a fever for more than three days, fast or hard breathing, "
                    "ear pain, or who is drinking much less than usual. Any fever in a baby under three months "
                    "needs a same-day visit.",
                ]),
                ("When does a cold or the flu need a visit?", [
                    Bullets([
                        "Trouble breathing, chest pain, confusion or bluish lips: call 911.",
                        "A fever above 103 degrees F, or any fever in a baby under three months: same-day visit.",
                        "Symptoms that last more than ten days, or that improve and then return worse.",
                        "A long-term condition such as asthma, diabetes or heart disease, or a pregnancy.",
                    ]),
                ]),
            ]),
        faq(site, slug="common-symptoms-faq", name="Common Symptoms Self-Care FAQ.docx",
            title="Common Symptoms Self-Care FAQ", owner=NURSING,
            modified="2026-11-20T10:05:00Z", reviewed="20 November 2026",
            intro="General self-care for everyday symptoms that adults often ask about, and the warning signs that "
                  "mean a clinician should see you. It does not diagnose a condition.",
            items=[
                ("What can I do about bad headaches that keep coming back?", [
                    "Most headaches are tension headaches. Things that help: drink water through the day, eat "
                    "regular meals, rest in a quiet dark room, put a cool cloth on the forehead, and cut back on "
                    "screens and caffeine. Keep a note of when the headaches start and what you were doing.",
                    "Book a visit for headaches on most days for a week or more, or headaches that keep getting "
                    "worse. Call 911 for a sudden, severe headache unlike any before, or a headache with a "
                    "stiff neck, fever, weakness, confusion or a change in vision.",
                ]),
                ("Why am I so tired, no matter how much I sleep?", [
                    "Feeling tired for a few days is common after illness, poor sleep or a busy stretch. Keep "
                    "regular sleep hours, get daylight and a short walk each day, drink enough water and eat "
                    "regular balanced meals. Limit alcohol, and caffeine after midday.",
                    "Book a visit if you have been tired for more than two weeks, or if tiredness comes with "
                    "weight change, shortness of breath, low mood or heavy snoring.",
                ]),
                ("What can I do about trouble sleeping?", [
                    "Trouble sleeping often improves with a steady routine: go to bed and get up at the same "
                    "times, keep the bedroom dark and cool, stop screens an hour before bed, and avoid caffeine "
                    "after midday and large meals late in the evening. If you cannot fall asleep after twenty "
                    "minutes, get up and do something quiet until you feel sleepy.",
                    "Book a visit if poor sleep lasts longer than a month or affects your day, or if a partner "
                    "notices loud snoring with pauses in breathing.",
                ]),
                ("Why do I get dizzy when I stand up quickly?", [
                    "Brief dizziness on standing is often from not drinking enough or from standing up fast. "
                    "Drink more water, rise slowly, and sit down at once if you feel faint. See a clinician if "
                    "it keeps happening, if you faint, or if it comes with chest pain or a racing heartbeat.",
                ]),
                ("What helps an upset stomach when I feel nauseous?", [
                    "For an upset stomach with nausea, sip clear fluids in small amounts, then try bland foods "
                    "such as toast, rice, bananas and crackers once the stomach settles. Avoid greasy, spicy and "
                    "dairy foods for a day or two, and rest.",
                    "Call the nurse line if you cannot keep fluids down for a day, if there is blood in vomit or "
                    "stool, severe belly pain, or signs of dehydration.",
                ]),
                ("What can I do about frequent heartburn after meals?", [
                    "Heartburn after meals often eases with smaller meals, eating slowly, and staying upright "
                    "for three hours after eating. Raise the head of the bed, and cut back on foods that set it "
                    "off, commonly spicy or fatty food, coffee, chocolate and alcohol.",
                    "Book a visit for heartburn more than twice a week for several weeks, trouble swallowing or "
                    "weight loss. Call 911 for chest pain with shortness of breath or pain in the arm or jaw.",
                ]),
                ("What should I do about a persistent cough that will not go away?", [
                    "A cough after a cold can linger for two to three weeks. Drink warm fluids, try a spoonful "
                    "of honey (adults and children over one), use a humidifier and avoid smoke.",
                    "Book a visit for a cough that lasts more than three weeks, or that comes with fever, "
                    "shortness of breath, wheezing, weight loss or blood.",
                ]),
                ("What should I do about chest tightness or sharp pains when I breathe or exercise?", [
                    "Treat chest symptoms with care. Stop exercising and rest. Chest tightness that comes on "
                    "with exercise, or a sharp pain in the chest or side when you breathe deeply, needs a "
                    "same-day visit even when it goes away with rest.",
                    "Call 911 for chest pain or pressure that lasts more than a few minutes, or that comes with "
                    "shortness of breath, sweating, nausea, or pain spreading to the arm, neck or jaw.",
                ]),
                ("My anxiety has been bad and I cannot relax. What can help?", [
                    "Anxiety often eases with slow breathing (in for four counts, out for six), regular activity, "
                    "steady sleep hours, less caffeine and talking with someone you trust. Set aside a short "
                    "worry time rather than carrying worries all day.",
                    "Book a visit if anxiety affects work, sleep or daily life for more than two weeks. If you "
                    "have thoughts of harming yourself, call or text 988 or call 911 now.",
                ]),
            ]),
        faq(site, slug="aches-injuries-skin-faq", name="Aches, Injuries and Skin FAQ.docx",
            title="Aches, Injuries and Skin FAQ", owner=NURSING,
            modified="2026-11-21T09:15:00Z", reviewed="21 November 2026",
            intro="General self-care for minor aches, small injuries and skin or eye irritation in adults, with "
                  "the warning signs that mean a clinician should see you. It does not diagnose a condition.",
            items=[
                ("How do I care for a pulled muscle in my lower back?", [
                    "A pulled muscle or strained lower back usually improves within a few days to two weeks. Use "
                    "a cold pack for the first two days, then gentle heat. Keep moving with short walks rather "
                    "than staying in bed, and avoid heavy lifting and twisting until the pain settles.",
                    "See a clinician if the pain follows a fall or accident, travels down a leg, comes with "
                    "numbness or weakness, or has not improved after two weeks. Loss of bladder or bowel control "
                    "is an emergency.",
                ]),
                ("My knee is swelling and it hurts to walk. What should I do?", [
                    "For a swollen, sore knee: rest it, put ice on it for fifteen minutes several times a day, "
                    "wrap it with an elastic bandage and raise the leg on a pillow. Avoid running, squatting "
                    "and kneeling until the swelling goes down.",
                    "Get a same-day visit if you cannot put weight on the leg, if the knee is red and hot or you "
                    "have a fever, or if the swelling has not improved after three days.",
                ]),
                ("How do I treat a rash that appeared overnight on my arm?", [
                    "For a mild rash, keep the skin cool and dry, use a plain unscented moisturizer, and avoid "
                    "scratching and any new soap, detergent or lotion. Note anything new you touched or ate.",
                    "Get same-day care for a rash with fever, a rash that spreads quickly or blisters, or any "
                    "swelling of the lips, tongue or face. Trouble breathing with a rash is an emergency.",
                ]),
                ("I have a cut that does not seem to be healing well. What should I do?", [
                    "Wash a small cut with clean water, pat it dry, cover it with a clean dressing and change "
                    "the dressing every day. A cut on the hand heals more slowly because the skin keeps moving.",
                    "Get a same-day visit for a cut that is not healing after a week or shows signs of "
                    "infection: spreading redness, warmth, swelling, pus or fever. People with diabetes should "
                    "have any slow-healing wound checked promptly.",
                ]),
                ("Why do I get numbness in my fingers?", [
                    "Occasional numbness or tingling in the fingers is often from pressure on a nerve at the "
                    "wrist or elbow, common with long hours at a keyboard. Take regular breaks, keep wrists "
                    "straight, and avoid leaning on the elbows.",
                    "Book a visit if the numbness keeps returning, wakes you at night or comes with weakness. "
                    "Sudden numbness on one side of the body, or with a drooping face or slurred speech, is an "
                    "emergency: call 911.",
                ]),
                ("What can I do about red, itchy eyes?", [
                    "Red, itchy, watery eyes in both eyes are often from allergies. Use a cool damp cloth over "
                    "closed eyes, lubricating eye drops, and avoid rubbing. Wash hands often and do not share "
                    "towels.",
                    "See a clinician for eye pain, a change in vision, sensitivity to light, thick discharge or "
                    "redness in one eye that does not clear in two days.",
                ]),
                ("Why is there blood when I brush my teeth?", [
                    "Blood when brushing usually means the gums are irritated. Brush gently twice a day with a "
                    "soft brush, clean between the teeth daily and book a dental check-up.",
                    "See a clinician if the gums bleed heavily, or if bleeding comes with easy bruising or "
                    "nosebleeds.",
                ]),
            ]),
        faq(site, slug="visits-appointments-faq", name="Visits and Appointments FAQ.docx",
            title="Visits and Appointments FAQ", owner=PATIENT_SERVICES,
            modified="2026-11-10T17:45:00Z", reviewed="10 November 2026",
            intro="How visits, telehealth, refills and messages work at the clinic. For anything about your own "
                  "record, sign in to the patient portal or speak with the patient services desk.",
            items=[
                ("How do I book or change an appointment?", [
                    "Book, change or cancel a visit in the patient portal under Appointments, or ask in the chat "
                    "for the next available times. Please cancel at least one day ahead so the time can go to "
                    "another patient.",
                ]),
                ("How do I book a telehealth visit?", [
                    "Choose Telehealth as the visit type when you book in the patient portal. Telehealth suits "
                    "follow-up visits, medication reviews, minor illness and test results. You need a phone, "
                    "tablet or computer with a camera, and a quiet private place. The link arrives by portal "
                    "message fifteen minutes before the visit.",
                ]),
                ("How do I get a prescription refill?", [
                    "Ask for a refill in the patient portal under Medications, or ask your pharmacy to send the "
                    "request. Allow two business days. A clinician reviews every refill request, and some "
                    "medicines need a visit first.",
                ]),
                ("I am having trouble with side effects from my blood pressure medication. What should I do?", [
                    "Do not stop or change a prescribed medication on your own. Note the side effects and when "
                    "they happen, then contact the clinician who prescribed it or your pharmacist, by portal "
                    "message or a visit. They can adjust the treatment.",
                    "Call 911 for swelling of the lips, tongue or face, trouble breathing or fainting.",
                ]),
                ("What are the clinic hours and the after-hours options?", [
                    "The clinic is open Monday to Friday from 8 a.m. to 6 p.m., with evening hours until 8 p.m. "
                    "on Tuesday and Thursday, and Saturday from 9 a.m. to 1 p.m. The nurse triage line answers "
                    "around the clock for symptom questions. For an emergency call 911.",
                ]),
                ("How do I send a message to my care team?", [
                    "Use Messages in the patient portal for non-urgent questions. The care team replies within "
                    "two business days. Do not use messages for urgent symptoms: call the nurse triage line.",
                ]),
                ("How do I get my test results?", [
                    "Most results appear in the patient portal within three business days, with a note from your "
                    "clinician, who explains what the results mean for you at your next visit or by portal "
                    "message.",
                ]),
            ]),
        guide(site, slug="home-care-best-practices", name="Home Care Best Practices for Minor Illness.pdf",
              title="Home Care Best Practices for Minor Illness", owner=NURSING,
              modified="2026-10-28T09:30:00Z", reviewed="28 October 2026",
              sections=[
                  ("Purpose", "Best practices the nurse triage team shares with adults who are caring for a "
                              "minor illness at home, such as a cold, the flu or a stomach bug."),
                  ("Rest and fluids", Bullets([
                      "Rest is treatment: plan lighter days and extra sleep until the fever has gone.",
                      "Drink through the day rather than all at once. Keep a filled water bottle within reach.",
                      "Eat light meals when hungry. Soup, fruit and toast are easy on the stomach.",
                  ])),
                  ("Hand washing and stopping the spread", Bullets([
                      "Wash hands with soap and water for twenty seconds, above all after coughing or sneezing "
                      "and before preparing food.",
                      "Cough or sneeze into a tissue or your elbow, and bin tissues straight away.",
                      "Do not share cups, towels or utensils while anyone at home is ill.",
                      "Wipe door handles, taps, phones and remote controls once a day.",
                      "Stay home from work or school until a full day has passed without a fever.",
                  ])),
                  ("Using over-the-counter remedies safely", Bullets([
                      "Read the label and follow the package directions every time.",
                      "Check the active ingredients so that two products do not double up on the same one.",
                      "Ask a pharmacist before combining remedies, or if you are pregnant, older than 65 or "
                      "taking a regular medicine.",
                      "Antibiotics do not treat a cold or the flu.",
                  ])),
                  ("Keeping track", "Write down your temperature twice a day, what you drank and any new symptom. "
                                    "The notes help the nurse line or a clinician if you need to call."),
                  ("When home care is not enough", "Home care is for mild illness. Follow the clinic's policy on "
                                                   "when to seek urgent or emergency care, and call the nurse "
                                                   "triage line whenever you are unsure."),
              ]),
        guide(site, slug="preparing-for-your-visit", name="Preparing for Your Visit Best Practices.docx",
              title="Preparing for Your Visit Best Practices", owner=PATIENT_SERVICES,
              modified="2026-10-14T13:10:00Z", reviewed="14 October 2026",
              sections=[
                  ("Purpose", "Best practices for getting the most from a clinic or telehealth appointment."),
                  ("What to bring to your appointment", Bullets([
                      "A photo ID and your insurance card.",
                      "A list of every medicine, vitamin and supplement you take, with how often you take it.",
                      "Notes on your symptoms: when they started, what makes them better or worse.",
                      "Readings you keep at home, such as blood pressure or blood sugar.",
                      "Any forms the clinic sent, filled in.",
                  ])),
                  ("Questions worth asking", Bullets([
                      "What do you think is causing this?",
                      "What are my options, and what happens if I wait?",
                      "What should I watch for, and when should I come back?",
                      "Who do I contact with questions after the visit?",
                  ])),
                  ("On the day", "Arrive ten minutes early for a clinic visit. For telehealth, test the camera "
                                 "and sound, and sit somewhere private with good light. Bring a relative or "
                                 "friend if it helps you remember what was said."),
                  ("After the visit", "Read the visit summary in the patient portal, book any follow-up before "
                                      "you leave, and send a portal message if an instruction is unclear."),
                  ("If you need to cancel", "Cancel or move the appointment in the patient portal at least one "
                                            "day ahead, so the time can be offered to another patient."),
              ]),
        minutes(site, slug="patient-advisory-council-minutes",
                name="Patient Advisory Council Minutes October.docx",
                title="Patient Advisory Council Meeting Minutes, October", owner=PATIENT_SERVICES,
                modified="2026-10-22T16:00:00Z", held="21 October 2026",
                attendees=["Patient Services Manager (chair)", "Nurse Triage Lead", "Clinic Operations Manager",
                           "Five patient representatives", "Patient Portal Product Owner"],
                items=[
                    ("Evening clinic hours", "Patient representatives reported that working adults struggle to "
                                             "attend before 6 p.m. The council reviewed three months of booking "
                                             "requests: the most requested times were Tuesday and Thursday "
                                             "evenings."),
                    ("Telehealth for follow-up visits", "Members welcomed telehealth for follow-ups and results "
                                                        "but asked for clearer joining instructions. The portal "
                                                        "team will send the link fifteen minutes before a visit "
                                                        "and add a camera test page."),
                    ("Waiting room experience", "Representatives asked for a text message when a clinician is "
                                                "running more than twenty minutes late."),
                ],
                decisions=[
                    "Evening clinic hours are extended to 8 p.m. on Tuesday and Thursday from 3 November.",
                    "Telehealth becomes the default offer for follow-up visits and test results.",
                    "A late-running text alert is piloted in November and reviewed in January.",
                ],
                actions=[
                    ["Publish the new evening hours in the portal and on clinic notices", "Clinic Operations Manager", "31 October"],
                    ["Add the camera test page to the telehealth instructions", "Patient Portal Product Owner", "14 November"],
                    ["Report on the late-running alert pilot", "Patient Services Manager", "20 January"],
                ],
                next_meeting="The council next meets on 20 January."),
        minutes(site, slug="clinical-quality-committee-minutes",
                name="Clinical Quality Committee Minutes November.docx",
                title="Clinical Quality Committee Meeting Minutes, November", owner=QUALITY,
                modified="2026-11-13T14:30:00Z", held="12 November 2026",
                attendees=["Medical Director (chair)", "Nurse Triage Lead", "Pharmacy Lead",
                           "Patient Services Manager", "Quality Analyst"],
                items=[
                    ("Respiratory season plan", "Calls to the nurse triage line about colds, flu and sore throats "
                                                "have doubled since October. The committee reviewed the home care "
                                                "handouts and agreed the wording on fluids and on when to seek "
                                                "care."),
                    ("Flu shot clinics", "Walk-in flu shot clinics run every Saturday morning in November and "
                                         "December from 9 a.m. to 1 p.m., and on Tuesday and Thursday evenings "
                                         "from 6 p.m. to 8 p.m. No appointment is needed."),
                    ("Callback times", "The target for a nurse callback on a non-urgent symptom question stays at "
                                       "two hours during clinic hours."),
                ],
                decisions=[
                    "The cold and flu home care FAQ is reissued with the agreed wording on fluids and fever.",
                    "Flu shot clinics run on Saturdays and on Tuesday and Thursday evenings through December.",
                    "The nurse callback target for a non-urgent symptom question stays at two hours during clinic "
                    "hours.",
                ],
                actions=[
                    ["Reissue the cold and flu home care FAQ", "Nurse Triage Lead", "18 November"],
                    ["Post the flu shot clinic times in the patient portal", "Patient Services Manager", "14 November"],
                    ["Review callback times for November", "Quality Analyst", "10 December"],
                ],
                next_meeting="The committee next meets on 10 December."),
        policy(site, slug="when-to-seek-care-policy", name="When to Seek Urgent or Emergency Care Policy.docx",
               title="When to Seek Urgent or Emergency Care Policy", owner=QUALITY,
               modified="2026-09-30T11:00:00Z", reviewed="30 September 2026",
               sections=[
                   ("Purpose", "The clinic's guidance on choosing between the emergency room, urgent care, a "
                               "same-day visit and home care. The nurse triage line follows the same "
                               "guidance."),
                   ("Call 911 or go to the emergency room", Bullets([
                       "Chest pain or pressure, or trouble breathing.",
                       "Signs of a stroke: a drooping face, weakness in an arm, slurred speech.",
                       "Severe bleeding, a serious injury, a seizure or fainting.",
                       "A sudden severe headache, confusion or loss of consciousness.",
                       "Thoughts of self-harm.",
                   ])),
                   ("Urgent care or a same-day visit", Bullets([
                       "A fever above 103 degrees F in an adult, or any fever in a baby under three months.",
                       "A sprain or a cut that may need stitches.",
                       "A sore throat with trouble swallowing, an earache, or painful urination.",
                       "Symptoms that have become worse after two days of home care.",
                   ])),
                   ("Home care with follow-up", Bullets([
                       "A mild cold, a sore throat without warning signs, a mild upset stomach.",
                       "A minor strain or a mild rash.",
                   ])),
                   ("If you are unsure", "Call the nurse triage line at any hour. A nurse will ask about your "
                                         "symptoms and tell you which level of care fits."),
               ]),
        workbook(slug="symptom-home-care-reference", name="Symptom Home Care Reference.xlsx",
                 title="Symptom Home Care Reference", owner=NURSING, modified="2026-11-19T08:40:00Z",
                 sheets=[
                     Sheet("Home care", "Home care by symptom",
                           ["General self-care information for adults. Not a diagnosis."],
                           [Table(["Symptom", "Home care", "See a clinician if", "Emergency signs"], [
                               ["Cold", "Rest, fluids, saline rinse, humidifier", "Lasts more than ten days",
                                "Trouble breathing"],
                               ["Sore throat", "Salt water gargle, warm liquids, lozenges", "Trouble swallowing or fever over two days",
                                "Drooling or trouble breathing"],
                               ["Fever", "Extra fluids, rest, light clothing", "Above 103 degrees F or over three days",
                                "Confusion, stiff neck"],
                               ["Headache", "Water, rest in a dark room, cool cloth", "Most days for a week",
                                "Sudden severe headache"],
                               ["Sprained ankle", "Rest, ice, compression bandage, raise the leg",
                                "Cannot bear weight after two days", "Bone out of place or numb foot"],
                               ["Upset stomach", "Small sips of clear fluid, bland food", "Cannot keep fluids down for a day",
                                "Blood in vomit or stool"],
                               ["Strained back", "Cold then heat, short walks", "No better after two weeks",
                                "Loss of bladder or bowel control"],
                           ], title="Home care by symptom", name="HomeCareBySymptom")]),
                     Sheet("Clinic services", "Clinic services and hours", [],
                           [Table(["Service", "When", "How to book"], [
                               ["Clinic visits", "Monday to Friday 8 a.m. to 6 p.m.", "Patient portal"],
                               ["Evening clinic", "Tuesday and Thursday until 8 p.m.", "Patient portal"],
                               ["Saturday clinic", "9 a.m. to 1 p.m.", "Patient portal"],
                               ["Telehealth", "Clinic hours", "Patient portal, visit type Telehealth"],
                               ["Nurse triage line", "Around the clock", "No booking needed"],
                               ["Flu shot clinic", "Saturday mornings, Tuesday and Thursday evenings", "Walk in"],
                           ], title="Clinic services and hours", name="ClinicServices")]),
                 ]),
    ]
