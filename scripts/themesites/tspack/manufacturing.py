"""Manufacturing Knowledge Hub: what the plant's operations assistant may tell the floor.

General equipment troubleshooting, maintenance, quality and workplace-safety
information for a metal stamping and assembly plant. Machines differ: the
machine's own manual and the plant's procedures always come first. Nothing
here clears anyone to work on powered equipment or decides what happens to
parts that do not meet the print. Everything is fictional.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .common import Bullets, FileSpec, Sheet, Table, faq, guide, minutes, policy, workbook

KEY = "manufacturing"

MAINTENANCE = "Maintenance Team"
QUALITY = "Quality Team"
EHS = "Environment, Health and Safety Team"
PRODUCTION = "Production Planning Team"

#: Common questions of the theme and the slug of the file each must find first
#: (None: the site has nothing on it, so the search finds nothing).
QUESTIONS: List[Tuple[str, Optional[str]]] = [
    # The chat page's Prompt Library (frontend/js/chat.js SAFE_PROMPTS).
    ("Our conveyor keeps jamming at the transfer point. What should we check first?", "conveyor-troubleshooting-faq"),
    ("What does a good preventive maintenance schedule for a hydraulic press look like?", "hydraulic-press-care-faq"),
    ("We're seeing burrs on stamped parts. What are the common causes?", "stamping-quality-faq"),
    # Other common questions.
    ("the conveyor belt is tracking off to one side", "conveyor-troubleshooting-faq"),
    ("conveyor belt slipping on the drive pulley", "conveyor-troubleshooting-faq"),
    ("The photo eye on the conveyor doesn't see the product anymore", "conveyor-troubleshooting-faq"),
    ("product keeps piling up at the merge", "conveyor-troubleshooting-faq"),
    ("The press ram is moving slow and feels weak", "hydraulic-press-care-faq"),
    ("hydraulic oil is running hot on press 4", "hydraulic-press-care-faq"),
    ("There's an oil leak under the hydraulic press", "hydraulic-press-care-faq"),
    ("the pump on our hydraulic press is really noisy", "hydraulic-press-care-faq"),
    ("Parts coming off the die are out of tolerance", "stamping-quality-faq"),
    ("we have slug pulling on the die", "stamping-quality-faq"),
    ("drawn parts are wrinkling and splitting", "stamping-quality-faq"),
    ("What PPE do I need in the press area?", "shift-safety-basics-faq"),
    ("How do I report a near miss?", "shift-safety-basics-faq"),
    ("someone spilled oil on the floor by line 2, what do I do", "shift-safety-basics-faq"),
    ("Who do I tell about a damaged guard?", "shift-safety-basics-faq"),
    ("How should we plan preventive maintenance around running hours?", "preventive-maintenance-best-practices"),
    ("best practices for keeping spare parts and maintenance records", "preventive-maintenance-best-practices"),
    ("What are the lockout tagout steps?", "machine-safety-best-practices"),
    ("How do two-hand controls work?", "machine-safety-best-practices"),
    ("When is press 4 down for planned downtime?", "weekly-production-meeting-minutes"),
    ("What's the line changeover schedule for next week?", "weekly-production-meeting-minutes"),
    ("When is the refresher training the safety committee scheduled?", "safety-committee-minutes"),
    ("When do we need a first article inspection?", "first-article-inspection-procedure"),
    ("How often are in-process checks made?", "first-article-inspection-procedure"),
    ("conveyor maintenance tasks by interval", "preventive-maintenance-schedule"),
    # Nothing in the site covers these: the search finds nothing.
    ("Who won the game last night?", None),
    ("yes please", None),
    ("hello there", None),
]


def files(site: Dict[str, Any]) -> List[FileSpec]:
    return [
        faq(site, slug="conveyor-troubleshooting-faq", name="Conveyor Troubleshooting FAQ.docx",
            title="Conveyor Troubleshooting FAQ", owner=MAINTENANCE,
            modified="2026-11-17T14:10:00Z", reviewed="17 November 2026",
            intro="The conveyor questions the maintenance team hears most often from operators. Conveyors "
                  "differ, so the conveyor's own manual and the plant's procedures come first. Lock out and tag "
                  "out before reaching into any conveyor, and call a maintenance technician for any repair.",
            items=[
                ("Our conveyor keeps jamming at the transfer point. What should we check first?", [
                    "Most jams at a transfer point come from how product arrives at the transfer or from the "
                    "transfer hardware itself. Check these in order:",
                    Bullets([
                        "Product orientation and spacing coming into the transfer: parts that arrive crooked or "
                        "touching each other jam first.",
                        "A speed mismatch between the two conveyors. The downstream conveyor should run slightly "
                        "faster than the upstream one, so product is pulled across the gap.",
                        "The gap and height of the transfer plate: a plate set too high or too far from the belt "
                        "catches leading edges.",
                        "Belt tracking on both conveyors.",
                        "Worn or seized rollers and bearings near the transfer.",
                        "Debris build-up on the transfer plate, rollers or side frames.",
                        "Guide rail position: rails set too narrow pinch product, rails set too wide let it turn.",
                        "The alignment and cleanliness of the photo-eye that controls the transfer.",
                    ]),
                    "Lock out and tag out before reaching in to clear a jam or to check rollers, the plate or the "
                    "rails. If the jams keep coming back, book a maintenance technician visit.",
                ]),
                ("Why is the conveyor belt tracking off to one side?", [
                    "A belt runs toward the side it touches first. Common causes are a head or tail pulley out of "
                    "square with the frame, a dirty or worn pulley, material built up on a roller, uneven belt "
                    "tension, or product loaded off center. Clean the pulleys and rollers, then check that the "
                    "frame is square and level. Tracking adjustments are made with the conveyor locked out, in "
                    "small steps, and checked with a short run after each step. A belt with a damaged or uneven "
                    "edge may need replacing.",
                ]),
                ("Why is the conveyor belt slipping on the drive pulley?", [
                    "A slipping belt usually has too little tension, a worn or glazed drive pulley lagging, or "
                    "oil, water or product residue on the pulley or the underside of the belt. An overloaded "
                    "conveyor can slip as well. Clean the pulley and belt, check the take-up, and ask maintenance "
                    "to check tension and lagging. Too much tension wears bearings, so it is set to the "
                    "manufacturer's figure, not by feel.",
                ]),
                ("What does unusual conveyor noise mean?", [
                    "Squealing often points to a belt rubbing a frame or a dry bearing. Grinding or knocking "
                    "points to a failing bearing or a seized roller. Clicking that matches belt speed is often a "
                    "damaged splice or a loose fastener. A rattling drive can mean a loose chain or worn sprocket. "
                    "Note where the noise is and when it started, and report it so a technician can inspect the "
                    "conveyor before a small fault becomes a breakdown.",
                ]),
                ("Why is product piling up at the merge?", [
                    "Product piles up at a merge when more arrives than the merge can take. Check the speed of "
                    "the outgoing conveyor against the incoming ones, the spacing of product on each lane, guide "
                    "rails that narrow too sharply, and the photo-eyes or gates that meter the lanes. A lane that "
                    "feeds faster than planned after a changeover is a common cause.",
                ]),
                ("Why does the photo-eye not see the product?", [
                    "Wipe the lens and the reflector with a clean dry cloth, then check that the sensor and the "
                    "reflector still face each other and have not been knocked out of line. Shiny, clear or "
                    "very dark parts can be hard for some sensors to see, and a changed product may need the "
                    "sensor's sensitivity set again by maintenance. Check the indicator light on the sensor: if "
                    "it does not change when a part passes, report it.",
                ]),
                ("How do I clear a conveyor jam safely?", [
                    Bullets([
                        "Stop the conveyor and tell the operators around you.",
                        "Lock out and tag out the conveyor, and any conveyor that feeds it, following the plant's "
                        "lockout tagout procedure.",
                        "Try the start control to verify nothing moves, then clear the jam with a tool where you "
                        "can rather than your hand.",
                        "Put every guard back in place, remove your lock and tag, and restart following the "
                        "procedure.",
                    ]),
                    "Lock out and tag out before clearing any jam, however small or quick it looks.",
                ]),
            ]),
        faq(site, slug="hydraulic-press-care-faq", name="Hydraulic Press Care FAQ.docx",
            title="Hydraulic Press Care FAQ", owner=MAINTENANCE,
            modified="2026-11-12T09:40:00Z", reviewed="12 November 2026",
            intro="General care of the plant's hydraulic presses, for operators and maintenance technicians. "
                  "Presses differ, so the press manufacturer's manual and the plant's procedures come first. "
                  "Hydraulic systems hold stored energy and hot oil under pressure: lock out and tag out, and "
                  "release stored energy, before any work on the press.",
            items=[
                ("What does a good preventive maintenance schedule for a hydraulic press look like?", [
                    "A good schedule splits the work by interval, so small checks happen often and bigger tasks "
                    "are planned. A typical outline:",
                    Bullets([
                        "Daily: look for leaks, check the oil level and temperature, check that the guards and the "
                        "emergency stop work, and listen for unusual noise.",
                        "Weekly: check hoses and fittings, clean around the ram, and check the pressure gauge "
                        "against the setting.",
                        "Monthly: check the filters and the breather, tighten fasteners, and check ram alignment.",
                        "Quarterly or about every 500 running hours: take an oil sample for analysis, and change "
                        "filters as needed.",
                        "Yearly or about every 2,000 running hours: change the oil if the analysis calls for it, "
                        "inspect the seals and the pump, and calibrate pressure and safety devices.",
                    ]),
                    "Operators usually make the daily checks; maintenance technicians do the rest. Adjust the "
                    "intervals to the manufacturer's manual and to how hard the press runs.",
                ]),
                ("Why is the press ram slow or weak?", [
                    "A slow or weak ram usually means the system is not making or holding pressure. Common causes "
                    "are low oil level, a clogged suction strainer or filter, oil that is too hot or too cold, "
                    "a worn pump, a relief valve set too low or sticking, and internal leakage past worn seals "
                    "in the cylinder or valves. Check the oil level and temperature and compare the gauge with "
                    "the setting, then call maintenance. Pressure settings are adjusted only by maintenance.",
                ]),
                ("What should I do about an oil leak on the press?", [
                    "Report every leak, even a small one, and note where it is. Leaks most often come from loose "
                    "fittings, worn hose ends and seals. Clean up the oil on the floor so nobody slips. Never "
                    "feel for a leak with your hand: a pinhole leak under pressure can inject oil through the "
                    "skin, which needs emergency medical care at once. Use a piece of card to find it.",
                ]),
                ("Why is the hydraulic oil running hot or overheating?", [
                    "Normal oil temperature is commonly around 100 to 140 degrees F. Sustained operation above "
                    "about 180 degrees F shortens the life of the oil and the seals. Oil runs hot when the cooler "
                    "is dirty or its water or fan is not working, when the oil level is low, when a relief valve "
                    "is passing oil all the time, or when the pump or a cylinder is worn and leaking inside. "
                    "Check the oil level and the cooler, and report a temperature that keeps climbing.",
                ]),
                ("Why is the hydraulic pump noisy?", [
                    "A high-pitched or rattling pump is often starving for oil (cavitation) or drawing in air. Check "
                    "the oil level, a clogged suction strainer, a loose suction fitting and cold, thick oil at "
                    "start-up. A pump that gets louder over weeks may be wearing out. Report a new pump noise so "
                    "maintenance can find the cause before the pump is damaged.",
                ]),
                ("How often should the hydraulic oil and filters be changed?", [
                    "Many plants change filters when the filter indicator or an oil sample calls for it, at least "
                    "around every quarter or 500 running hours, and change the oil about yearly or every 2,000 "
                    "running hours if the analysis calls for it. Oil analysis is the better guide: it shows "
                    "wear metals, water and dirt, so oil in good condition is not changed early and bad oil is "
                    "not left in. Follow the press manufacturer's intervals and oil grade.",
                ]),
                ("How do I check hydraulic hoses?", [
                    "With the press locked out and pressure released, look for cracked or blistered covers, "
                    "abrasion, kinks, wet or oily fittings and hoses rubbing on the frame. Report any hose that "
                    "shows wire or a bulge. Hoses are replaced with the same pressure rating and are routed and "
                    "clamped so they cannot rub.",
                ]),
            ]),
        faq(site, slug="stamping-quality-faq", name="Stamping Quality FAQ.docx",
            title="Stamping Quality FAQ", owner=QUALITY,
            modified="2026-11-05T11:25:00Z", reviewed="5 November 2026",
            intro="Common defects on stamped and drawn parts, their usual causes and when to call quality. Dies, "
                  "materials and parts differ, so the part print, the inspection procedure and the quality team "
                  "come first.",
            items=[
                ("We're seeing burrs on stamped parts. What are the common causes?", [
                    "Burrs form where the material tears instead of shearing cleanly. The usual causes:",
                    Bullets([
                        "Too much or uneven clearance between the punch and the die.",
                        "Dull or chipped cutting edges on the punch or die.",
                        "Punch and die out of alignment.",
                        "Worn guide components, such as guide pins and bushings.",
                        "Material that is thicker, harder or softer than specified.",
                        "Poor lubrication.",
                    ]),
                    "Burr height that grows over a run points to tool wear. Measure burr height at the start of "
                    "a run and at each in-process check, and tell the tool room and quality when it rises.",
                ]),
                ("Why are parts out of tolerance?", [
                    "Dimensions drift when the die is set incorrectly, when tool components wear or shift, when "
                    "the strip is not feeding to the right pitch, or when the material differs from the "
                    "specification. Check the die setup sheet, the feed and the coil certificate, and measure "
                    "against the print. Stop the run and call quality when a dimension is outside tolerance.",
                ]),
                ("What causes scratches and surface marks on stamped parts?", [
                    "Scratches and marks usually come from debris or slugs on the die face, galling on a worn or "
                    "dry die surface, rough handling, or damaged coil. Clean the die and the strip path, check "
                    "lubrication, and look at how parts leave the die and are stacked.",
                ]),
                ("What is slug pulling and how do we stop it?", [
                    "Slug pulling is when the slug comes back up with the punch instead of dropping through the "
                    "die, where it can mark parts or damage the tool. Common causes are a dull punch, too much "
                    "clearance, a magnetized punch, oil film holding the slug, and a vacuum under the punch face. "
                    "The tool room may sharpen the punch, check clearance or fit slug-retention features.",
                ]),
                ("Why are drawn parts wrinkling or splitting?", [
                    "Wrinkling usually means too little blank holder pressure or too much material flowing into "
                    "the draw. Splitting usually means too much holding pressure, a tight or rough draw radius, "
                    "poor lubrication or material that cannot stretch as far as specified. Wrinkles and splits "
                    "are sensitive to small changes, so record the settings and the coil and call the tool room.",
                ]),
                ("Why are formed bends cracking or springing back?", [
                    "Cracks on the outside of a bend usually come from a bend radius that is too tight for the "
                    "material, bending along the grain of the coil, or material that is harder than specified. "
                    "Springback, where a bend opens up after forming, grows with harder or higher-strength "
                    "material and with worn forming steels. Check the coil certificate against the job, look at "
                    "the grain direction on the strip, and call the tool room: a forming adjustment is a tool "
                    "room job, made and then confirmed with a first article check.",
                ]),
                ("How do I measure burr height?", [
                    "Use the gauge named on the part's inspection sheet, commonly a dial indicator or a "
                    "micrometer, and measure at the points the sheet marks, usually where the edge is longest or "
                    "where burrs appeared before. Measure the same points every time so readings can be compared "
                    "across the run, and record them on the inspection sheet or control chart. Readings that rise "
                    "steadily from check to check are the early sign of a dulling edge.",
                ]),
                ("When should I stop the run and call quality?", [
                    Bullets([
                        "A dimension on the print measures outside tolerance.",
                        "A defect keeps returning after the first checks.",
                        "Burr height reaches the limit on the inspection sheet.",
                        "The material or coil differs from what the job calls for.",
                        "You are unsure whether a part meets the print.",
                    ]),
                    "Parts that do not meet the print stay tagged in the quarantine area until quality decides.",
                ]),
            ]),
        faq(site, slug="shift-safety-basics-faq", name="Shift and Safety Basics FAQ.docx",
            title="Shift and Safety Basics FAQ", owner=EHS,
            modified="2026-10-27T15:05:00Z", reviewed="27 October 2026",
            intro="Everyday safety and shift questions from the plant floor. Areas and tasks differ, so the "
                  "signs in each area, your supervisor and the EHS team have the final word.",
            items=[
                ("What PPE do I need in each area of the plant?", [
                    "In general terms:",
                    Bullets([
                        "Everywhere on the floor: safety glasses and safety shoes.",
                        "Press and stamping areas: hearing protection and cut-resistant gloves for handling "
                        "parts and scrap.",
                        "Welding and grinding: a face shield or welding helmet, and flame-resistant clothing.",
                        "Chemical handling: the gloves and eye protection named on the product's safety data "
                        "sheet.",
                        "Forklift and dock areas: a high-visibility vest.",
                    ]),
                    "The sign at the entrance to each area lists what it needs. Ask your supervisor for "
                    "replacement PPE whenever yours is worn or damaged.",
                ]),
                ("How do I report a near miss?", [
                    "A near miss is an event that could have hurt someone but did not. Report it to your "
                    "supervisor the same shift, and fill in a near-miss card at the safety board or in the "
                    "plant's reporting system. Say what happened, where and what could have happened. Reports "
                    "are about fixing hazards, not blaming people.",
                ]),
                ("What should a shift handover cover?", [
                    "A good handover is face to face at the machine and covers what is running, any fault or "
                    "quality issue on the shift, equipment that is locked out and by whom, work orders still "
                    "open, and anything the next shift must watch. Write it in the shift log as well.",
                ]),
                ("What do I do about a spill?", [
                    "Warn people nearby and keep them away from the spill. For oil or coolant, use the spill kit "
                    "in the area and put the used absorbent in the marked bin. For a chemical you do not know, or "
                    "a large spill, leave it, keep people away and call your supervisor and EHS. Report every "
                    "spill so the source can be fixed.",
                ]),
                ("Where are the first aid stations and eyewash stations?", [
                    "First aid stations and eyewash stations are marked with green signs and shown on the "
                    "evacuation map in each area. For something in the eye, flush with the eyewash for at least "
                    "fifteen minutes and get help. Report every injury, however small, to your supervisor. For a "
                    "serious injury call 911 and plant security.",
                ]),
                ("Who do I tell about a damaged guard?", [
                    "Stop the machine and tell your supervisor at once. Keep every guard and interlock in place "
                    "and working: a machine with a damaged or missing guard is locked out and tagged until "
                    "maintenance repairs it. Write a work order and mark it as a safety issue.",
                ]),
                ("What are the rules for walking near forklifts?", [
                    "Stay inside the marked pedestrian walkways and cross forklift aisles only at marked "
                    "crossings. Make eye contact with the driver before you cross in front of a truck, and never "
                    "walk under a raised load. Keep clear of the dock edge while trucks are loading. Driving a "
                    "forklift takes the plant's training and a current authorization from your supervisor.",
                ]),
                ("What do I do when the fire alarm sounds?", [
                    "Stop your machine with its normal stop control if it is safe to do so, leave by the nearest "
                    "marked exit and go to your area's assembly point shown on the evacuation map. Do not stop to "
                    "collect belongings, and do not go back in until the person in charge of the assembly point "
                    "says the building is clear. Supervisors account for their crew at the assembly point.",
                ]),
            ]),
        guide(site, slug="preventive-maintenance-best-practices", name="Preventive Maintenance Best Practices.pdf",
              title="Preventive Maintenance Best Practices", owner=MAINTENANCE,
              modified="2026-10-20T10:00:00Z", reviewed="20 October 2026",
              sections=[
                  ("Purpose", "Best practices the maintenance team follows to keep presses, conveyors and "
                              "assembly equipment running, so fewer breakdowns stop the line. Each machine's "
                              "manual sets its own tasks and intervals."),
                  ("Planning by running hours", Bullets([
                      "Base intervals on running hours where you can, not only on the calendar: a press on three "
                      "shifts wears faster than one on a single shift.",
                      "Record running hours from the machine counter or the plant's production system each week.",
                      "Plan bigger tasks into planned downtime windows agreed with production, not into breakdowns.",
                      "Group tasks on the same machine so it is locked out once, not several times.",
                  ])),
                  ("Operator daily checks", Bullets([
                      "Operators make short daily checks at the start of each shift: leaks, levels, unusual noise, "
                      "guards in place and the emergency stop working.",
                      "Keep a simple checklist at each machine and initial it.",
                      "Report anything unusual on the same shift. Operators look and report; repairs are for "
                      "maintenance technicians.",
                  ])),
                  ("Lubrication", Bullets([
                      "Use the lubricant and the amount the manufacturer names. Too much grease is as harmful "
                      "as too little.",
                      "Label each lubrication point and keep lubricants in clean, closed, labelled containers.",
                      "Wipe fittings clean before greasing so dirt is not pushed into the bearing.",
                  ])),
                  ("Keeping records", Bullets([
                      "Record every task in the maintenance system: what was done, what was found and the parts "
                      "used.",
                      "Write findings in words someone on another shift can follow.",
                      "Review overdue tasks every week and plan them in.",
                  ])),
                  ("Spare parts", Bullets([
                      "Keep critical spares on site: the parts whose failure stops a line and that take a long "
                      "time to arrive, such as pump seals, filters, belts and sensors.",
                      "Set a minimum stock level and reorder point for each critical spare.",
                      "Label spares and store them clean and dry.",
                  ])),
                  ("Reviewing breakdowns", "After a breakdown, the maintenance team looks for the root cause, "
                                           "not only the failed part. Ask what changed, whether a check would "
                                           "have caught it, and whether the task list or interval should "
                                           "change. Track the most frequent breakdowns each month and work on "
                                           "the top few first."),
              ]),
        guide(site, slug="machine-safety-best-practices",
              name="Lockout Tagout and Machine Safety Best Practices.docx",
              title="Lockout Tagout and Machine Safety Best Practices", owner=EHS,
              modified="2026-09-24T13:30:00Z", reviewed="24 September 2026",
              sections=[
                  ("Purpose", "How the plant keeps people safe around presses, conveyors and assembly machines. "
                              "Lockout tagout is the energy control procedure required by OSHA for servicing "
                              "and maintenance. Each machine has its own lockout procedure that names its energy "
                              "sources; follow it."),
                  ("The lockout tagout steps", [
                      "Lock out and tag out before any servicing, maintenance or jam clearing:",
                      Bullets([
                          "Notify: tell the operators and others affected that the machine is being locked out.",
                          "Shut down: stop the machine with its normal controls.",
                          "Isolate every energy source: electrical, hydraulic, pneumatic, mechanical and gravity.",
                          "Apply lock and tag: each person working on the machine puts on their own lock and tag.",
                          "Release stored energy: bleed hydraulic and air pressure, block the ram or any raised "
                          "part, and let moving parts come to rest.",
                          "Verify by a try-start: press the start control to confirm nothing moves, then return "
                          "the control to off.",
                      ]),
                  ]),
                  ("Guards and interlocks", Bullets([
                      "Keep every guard and interlock in place and working whenever the machine can run.",
                      "Check guards, light curtains and emergency stops at the start of each shift.",
                      "Report a damaged or loose guard at once; the machine is locked out until it is repaired.",
                      "Only maintenance adjusts guards and safety devices, and tests them before the machine "
                      "returns to production.",
                  ])),
                  ("Two-hand controls", "A two-hand control needs both buttons pressed at the same time to start "
                                        "a stroke, so both hands are away from the die. Each operator uses both "
                                        "hands on the buttons every stroke. Report a two-hand control that "
                                        "starts with one hand, or buttons that are taped or blocked."),
                  ("Housekeeping", Bullets([
                      "Keep walkways and the area around each machine clear of scrap, parts and tools.",
                      "Clean up oil and coolant at once so nobody slips.",
                      "Empty scrap bins before they overflow.",
                      "Return tools to their place after use.",
                  ])),
                  ("When to stop and call for help", "Stop the machine and call your supervisor or EHS whenever "
                                                     "a guard is damaged, a safety device does not work, or you "
                                                     "are unsure how to lock out a machine."),
              ]),
        minutes(site, slug="weekly-production-meeting-minutes",
                name="Weekly Production Meeting Minutes Week 48.docx",
                title="Weekly Production Meeting Minutes, Week 48", owner=PRODUCTION,
                modified="2026-11-25T16:30:00Z", held="25 November 2026",
                attendees=["Plant Manager (chair)", "Production Planner", "Maintenance Lead", "Quality Lead",
                           "Stamping Supervisor", "Assembly Supervisor"],
                items=[
                    ("Output against plan", "Stamping produced about 410,000 parts against a plan of 400,000. "
                                            "Assembly finished about 18,000 units against a plan of 20,000, "
                                            "mainly because of conveyor jams on the assembly line early in the "
                                            "week."),
                    ("Line changeover schedule", "Next week's changeovers: the assembly line changes over on "
                                                 "Monday 30 November on first shift, Press 2 changes dies on "
                                                 "Wednesday 2 December, and Press 3 on Thursday 3 December. "
                                                 "First article inspection follows each changeover."),
                    ("Planned downtime for Press 4", "Maintenance needs Press 4 down for a full shift to change "
                                                     "the hydraulic oil, inspect the pump and seals, and calibrate "
                                                     "the pressure and safety devices. Production can cover its "
                                                     "work on Press 3."),
                ],
                decisions=[
                    "Press 4 is down for planned downtime on Saturday 5 December, from 6 a.m. to 2 p.m.",
                    "The changeover schedule for next week stands as listed.",
                    "Maintenance checks transfer plate gaps and speeds on the assembly line conveyors this week.",
                ],
                actions=[
                    ["Move Press 4 work to Press 3 for 5 December", "Production Planner", "1 December"],
                    ["Check transfer plates and speeds on the assembly line conveyors", "Maintenance Lead", "27 November"],
                    ["Staff first article inspection for each changeover", "Quality Lead", "30 November"],
                ],
                next_meeting="The production meeting next meets on 2 December."),
        minutes(site, slug="safety-committee-minutes", name="Safety Committee Meeting Minutes November.docx",
                title="Safety Committee Meeting Minutes, November", owner=EHS,
                modified="2026-11-19T12:15:00Z", held="18 November 2026",
                attendees=["EHS Manager (chair)", "Maintenance Lead", "Stamping Supervisor", "Assembly Supervisor",
                           "Two operator representatives", "Quality Lead"],
                items=[
                    ("Near-miss review", "The committee reviewed the month's near-miss cards. Most were slips "
                                         "near presses where oil had reached walkways, and two were hands near "
                                         "a conveyor during jam clearing. Operators said spill kits were not "
                                         "always stocked."),
                    ("Refresher training schedule", "Lockout tagout and machine guarding refresher training runs "
                                                    "for every operator and maintenance technician on Tuesday 8, "
                                                    "Wednesday 9 and Thursday 10 December, one session per "
                                                    "shift, in the training room."),
                    ("Emergency stops and eyewash stations", "The monthly inspection found every emergency stop "
                                                             "working. Two eyewash stations needed fresh water "
                                                             "and one had a blocked approach."),
                ],
                decisions=[
                    "Spill kits are checked and restocked weekly by each area's supervisor.",
                    "Refresher training on 8, 9 and 10 December is required for all operators and technicians.",
                    "Eyewash stations are flushed weekly and their approaches kept clear.",
                ],
                actions=[
                    ["Restock spill kits in the press area", "Stamping Supervisor", "20 November"],
                    ["Publish the refresher training sign-up sheet", "EHS Manager", "24 November"],
                    ["Clear the eyewash approach and add a floor marking", "Maintenance Lead", "25 November"],
                ],
                next_meeting="The committee next meets on 16 December."),
        policy(site, slug="first-article-inspection-procedure",
               name="First Article and In-Process Inspection Procedure.docx",
               title="First Article and In-Process Inspection Procedure", owner=QUALITY,
               modified="2026-09-15T08:50:00Z", reviewed="15 September 2026",
               sections=[
                   ("Purpose", "How the plant confirms that stamped and assembled parts meet the print at the "
                               "start of a run and throughout it. Each part's inspection sheet lists its own "
                               "features, tools and frequencies."),
                   ("When a first article inspection is needed", Bullets([
                       "At the start of every production run.",
                       "After a changeover to another part or die.",
                       "After a tool repair, a die sharpening or a change to the die setup.",
                       "After a new coil or material lot that differs from the last.",
                   ])),
                   ("What is measured", Bullets([
                       "Every dimension marked as critical on the print, with the gauge named on the inspection "
                       "sheet.",
                       "Burr height on cut edges.",
                       "Hole position and size, flatness and bend angles where the print calls for them.",
                       "Visual checks for scratches, splits, wrinkles and missing features.",
                   ])),
                   ("How the first article is approved", "The operator measures the first parts and records "
                                                         "the results. A quality technician checks them and "
                                                         "approves the run before it continues at rate."),
                   ("In-process checks", "During the run, the operator measures parts at the frequency on the "
                                         "inspection sheet, commonly every hour or every few hundred parts, and "
                                         "at the end of each coil. Results are recorded on the inspection sheet "
                                         "or control chart. A trend toward a limit is reported before it "
                                         "reaches the limit."),
                   ("Parts that do not meet the print", "The run stops and quality is called. Parts that do not "
                                                        "meet the print, and the parts made since the last good "
                                                        "check, stay tagged in the quarantine area until "
                                                        "quality decides what happens to them."),
               ]),
        workbook(slug="preventive-maintenance-schedule", name="Preventive Maintenance Schedule.xlsx",
                 title="Preventive Maintenance Schedule", owner=MAINTENANCE, modified="2026-11-09T07:45:00Z",
                 sheets=[
                     Sheet("Press", "Press tasks by interval",
                           ["General schedule. The press manufacturer's manual sets each press's tasks."],
                           [Table(["Interval", "Task", "Who does it"], [
                               ["Daily", "Look for leaks, check oil level and temperature", "Operator"],
                               ["Daily", "Check guards and the emergency stop, listen for noise", "Operator"],
                               ["Weekly", "Check hoses and fittings, clean around the ram", "Maintenance technician"],
                               ["Weekly", "Check the pressure gauge against the setting", "Maintenance technician"],
                               ["Monthly", "Check filters and the breather, tighten fasteners", "Maintenance technician"],
                               ["Monthly", "Check ram alignment", "Maintenance technician"],
                               ["Quarterly or about 500 hours", "Take an oil sample, change filters as needed",
                                "Maintenance technician"],
                               ["Yearly or about 2,000 hours", "Change oil if analysis calls for it, inspect seals and pump",
                                "Maintenance technician"],
                               ["Yearly", "Calibrate pressure and safety devices", "Maintenance technician"],
                           ], title="Press tasks by interval", name="PressTasks")]),
                     Sheet("Conveyor", "Conveyor tasks by interval",
                           ["General schedule. Each conveyor's manual sets its own tasks."],
                           [Table(["Interval", "Task", "Who does it"], [
                               ["Daily", "Check belt tracking and listen for noise", "Operator"],
                               ["Daily", "Clean photo-eyes and clear debris from transfer plates", "Operator"],
                               ["Weekly", "Check belt tension and the transfer plate gap", "Maintenance technician"],
                               ["Monthly", "Check rollers and bearings, lubricate as the manual says",
                                "Maintenance technician"],
                               ["Quarterly", "Inspect drive chain, sprockets and pulley lagging", "Maintenance technician"],
                               ["Yearly", "Inspect belt splices and the gearbox oil", "Maintenance technician"],
                           ], title="Conveyor tasks by interval", name="ConveyorTasks")]),
                     Sheet("Quick reference", "Troubleshooting quick reference",
                           ["Lock out and tag out before any check inside a guard."],
                           [Table(["Symptom", "First check"], [
                               ["Conveyor jams at a transfer", "Product spacing and the speed of the two conveyors"],
                               ["Belt runs to one side", "Dirty pulley or rollers, frame square"],
                               ["Belt slips", "Tension and a clean drive pulley"],
                               ["Press ram slow or weak", "Oil level, temperature and the pressure gauge"],
                               ["Oil running hot", "Oil level and the cooler"],
                               ["Noisy pump", "Oil level and the suction strainer"],
                               ["Burrs on parts", "Cutting edges and punch to die clearance"],
                           ], title="Troubleshooting quick reference", name="QuickReference")]),
                 ]),
    ]
