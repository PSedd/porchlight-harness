"""The family-practice theme of the full site: every page's words, the palette
and the forms' answers. The frame comes from layout.py; the practice's name and
the site's domain are parameters, so one module serves under any name."""

from __future__ import annotations

import re

from .layout import REQUIRED_PATHS, Page, esc

LABELS = {
    "/": "Home",
    "/services": "Services",
    "/team": "Our team",
    "/visit": "Visit us",
    "/news": "News",
    "/request": "Request an appointment",
    "/contact": "Contact",
    "/login": "Patient portal",
}

PALETTE = {
    "brand": "#2f7f79",
    "brand_dark": "#1f5753",
    "accent": "#f2c46d",
    "background": "#fbfcfb",
    "surface": "#e9f3f1",
    "ink": "#1e2b2a",
    "muted": "#5d6f6d",
}

BANNER = r"""
        _______
       /       \
      /  _____  \
     /  |  +  |  \
    /___|_____|___\
    |   _     _   |
    |  |_|   |_|  |
    |___________|__|
""".strip("\n")

PHONE = "(555) 555-0142"
FAX = "(555) 555-0143"
STREET = "418 Alder Lane"
TOWN = "Millbrook Falls"


def _p(*paragraphs: str) -> str:
    return "\n".join(f"<p>{t}</p>" for t in paragraphs)


def _ul(*items: str) -> str:
    return "<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>"


_ICONS = {
    "cross": '<svg width="28" height="28" viewBox="0 0 28 28" aria-hidden="true"><rect x="10" y="3" width="8" height="22" rx="2" fill="currentColor"/><rect x="3" y="10" width="22" height="8" rx="2" fill="currentColor"/></svg>',
    "clock": '<svg width="28" height="28" viewBox="0 0 28 28" aria-hidden="true"><circle cx="14" cy="14" r="11" fill="none" stroke="currentColor" stroke-width="2"/><polyline points="14,7 14,14 19,17" fill="none" stroke="currentColor" stroke-width="2"/></svg>',
    "pin": '<svg width="28" height="28" viewBox="0 0 28 28" aria-hidden="true"><path d="M14 2 C8 2 5 7 5 11 C5 17 14 26 14 26 C14 26 23 17 23 11 C23 7 20 2 14 2 Z" fill="none" stroke="currentColor" stroke-width="2"/><circle cx="14" cy="11" r="3" fill="currentColor"/></svg>',
}


def _contact_block(domain: str) -> str:
    return (
        f"<p>{STREET}, {TOWN}<br>Phone {PHONE}<br>Fax {FAX}<br>"
        f'E-mail <a href="mailto:frontdesk@{domain}">frontdesk@{domain}</a></p>'
    )


def _hours_table() -> str:
    rows = (
        ("Monday to Thursday", "8:00 am to 6:00 pm", "8:00 am to 5:00 pm"),
        ("Friday", "8:00 am to 5:00 pm", "8:00 am to 4:00 pm"),
        ("Saturday", "9:00 am to 1:00 pm", "9:00 am to 1:00 pm"),
        ("Sunday", "Closed", "Closed"),
    )
    body = "".join(f"<tr><td>{d}</td><td>{a}</td><td>{b}</td></tr>" for d, a, b in rows)
    return ("<table><thead><tr><th>Day</th><th>Appointments</th><th>Walk-in visits</th></tr></thead>"
            f"<tbody>{body}</tbody></table>")


def _services(name: str) -> dict[str, tuple[str, str, str]]:
    """slug -> (title, one-line summary, main HTML)."""
    n = esc(name)
    return {
        "family-medicine": (
            "Family medicine", "Ongoing primary care for adults and children, with one clinician who knows your history.",
            "<h1>Family medicine</h1>" + _p(
                f"Family medicine is the heart of {n}. Each patient has a regular physician or nurse practitioner who knows their history, their family and what matters to them. That relationship makes it easier to spot changes early, to avoid repeating tests and to decide on treatment together.",
                "A routine visit covers a review of how you have been feeling, blood pressure and weight checks, a look at your medicines and a conversation about anything on your mind. We schedule 20 minutes for most follow-up visits and 40 minutes for a first visit or a yearly physical.",
            ) + "<h2>What we help with</h2>" + _ul(
                "Yearly physicals and school, sports and work forms",
                "Long-term conditions such as high blood pressure, diabetes, asthma and thyroid problems",
                "Short illnesses: colds, sore throats, ear and urinary infections, rashes and minor injuries",
                "Medicine reviews and refills for patients under our care",
                "Referrals to specialists, with a summary sent ahead so you do not start from scratch",
            ) + "<h2>Making the most of your visit</h2>" + _p(
                "Bring a list of your medicines, including vitamins and anything bought without a prescription. Write down your questions beforehand and put the most important one first. If you have seen another doctor or been to a hospital since your last visit, tell us, and bring any paperwork you were given.",
                'To book, use the <a href="/request">appointment request form</a> or call the front desk.',
            ),
        ),
        "pediatrics": (
            "Pediatrics", "Check-ups, growth, school forms and sick visits for babies, children and teenagers.",
            "<h1>Pediatrics</h1>" + _p(
                f"{n} sees children from the first week of life through the teenage years. Our clinicians are used to wriggling toddlers, nervous first-timers and teenagers who would rather answer for themselves, and we plan visits around each of them.",
                "Well-child visits follow the usual schedule: a first visit within a week of birth, then check-ups at one, two, four, six, nine, twelve, fifteen and eighteen months, and every year from age two. At each one we measure growth, talk through feeding, sleep and development, and bring vaccinations up to date.",
            ) + "<h2>Visits we offer</h2>" + _ul(
                "Newborn and infant check-ups, with time to talk about feeding and sleep",
                "Yearly well-child visits and school, camp and sports forms",
                "Sick visits for fevers, coughs, ear aches, stomach bugs and minor injuries",
                "Vision, hearing and developmental screening at the recommended ages",
                "Support for questions about behavior, attention, mood and growing up",
            ) + "<h2>For parents</h2>" + _p(
                "Same-day sick visits are held back each morning for children, so a child who wakes up unwell can usually be seen that day. Call as early as you can. If your child has trouble breathing, a seizure, or you think the situation is an emergency, call 911.",
                "We keep a small toy corner and a quiet room for families who need one. Please tell the front desk if your child is anxious about needles or exams, and we will plan the visit with that in mind.",
            ),
        ),
        "womens-health": (
            "Women's health", "Routine exams, screening, contraception, pregnancy planning and menopause support.",
            "<h1>Women's health</h1>" + _p(
                f"Many of our patients prefer to have their gynecologic and general care under one roof, and {n} is set up for that. Our women's health visits are unhurried, private and led by clinicians who will explain each step before it happens.",
                "You can ask to see a female clinician when you book. We will do our best to match the request, and the front desk will tell you if the wait would be longer.",
            ) + "<h2>Care we provide</h2>" + _ul(
                "Annual wellness exams and breast exams",
                "Cervical screening and follow-up of results",
                "Contraception counseling, including methods placed in the office",
                "Preconception visits and early pregnancy confirmation, with referral to an obstetric practice for delivery",
                "Help with irregular or painful periods, and with the changes of menopause",
                "Screening mammogram orders and bone health checks at the recommended ages",
            ) + "<h2>Your privacy</h2>" + _p(
                "Visits are confidential. Teenagers may be seen on their own for part of a visit, and what they tell us stays between them and the clinician except where the law or their safety requires otherwise.",
                'Request a visit through the <a href="/request">appointment form</a> and say in the note that it is for women\'s health.',
            ),
        ),
        "vaccinations": (
            "Vaccinations", "Routine childhood, adult and travel vaccines, with a record you can take away.",
            "<h1>Vaccinations</h1>" + _p(
                f"Vaccines are among the most effective things a family can do to stay well, and {n} keeps them in stock for every age. We follow the national immunization schedules for children and adults and will tell you which ones you are due for.",
                "Walk-in vaccination visits are quick, usually under 15 minutes, and do not need an appointment on weekday mornings. Some vaccines, and any visit that includes a travel consultation, are best booked ahead.",
            ) + "<h2>What we give</h2>" + _ul(
                "Childhood series, including measles, whooping cough, polio and chickenpox protection",
                "Seasonal influenza vaccine each autumn and winter",
                "Tetanus boosters, shingles vaccine and pneumonia vaccine for adults",
                "Hepatitis A and B vaccines",
                "Common travel vaccines, after a short review of your route and dates",
            ) + "<h2>Before you come</h2>" + _p(
                "Bring any vaccination record you have, including a school or work card. If you do not have one, we can look up what is on file with the state registry and print a copy for you. Tell the nurse if you are unwell with a fever, pregnant, or have had a strong reaction to a vaccine in the past.",
                "After the injection we ask you to wait fifteen minutes in the lobby. Most people feel nothing more than a sore arm for a day or two.",
            ),
        ),
        "walk-in-care": (
            "Walk-in care", "Same-day visits for minor illnesses and injuries, no appointment needed.",
            "<h1>Walk-in care</h1>" + _p(
                f"Not every problem can wait for an appointment. {n} keeps walk-in hours every day we are open so that patients, and people who do not yet have a regular doctor, can be seen for a minor illness or injury without booking.",
                "Walk-in visits are seen in order of arrival, with a nurse checking each person on the way in so that anyone who needs to be seen sooner is. Weekday waits are often under 30 minutes, longer on Monday mornings and Saturdays.",
            ) + "<h2>Good reasons to walk in</h2>" + _ul(
                "Sore throat, cough, earache, sinus pain or a fever",
                "Rashes, insect bites and skin infections",
                "Sprains, minor cuts that may need stitches, and minor burns",
                "Urinary symptoms, eye redness or irritation",
                "Work and school notes after an illness",
            ) + "<h2>When to call 911 instead</h2>" + _p(
                "Chest pain, trouble breathing, signs of a stroke, severe bleeding, a serious head injury or loss of consciousness are emergencies. Call 911 or go to the nearest emergency department; do not wait in our lobby.",
                'Walk-in hours are listed on the <a href="/visit">visit page</a>. Please bring a photo ID and your insurance card.',
            ),
        ),
        "lab-work": (
            "Lab work", "Blood and urine tests drawn in the office, with results sent to your clinician and the portal.",
            "<h1>Lab work</h1>" + _p(
                f"Many tests ordered by your {n} clinician can be done in our own lab room, so you do not need to travel to a separate site. A trained phlebotomist draws blood and collects samples, and a regional laboratory processes them and returns the results to us.",
                "Lab hours are 7:30 am to 12:30 pm on weekdays and 9:00 am to 12:00 noon on Saturdays. You do not need an appointment, but you do need an order from a clinician. If your doctor has asked for a fasting test, that normally means nothing to eat or drink except water for eight to twelve hours beforehand.",
            ) + "<h2>Tests we collect</h2>" + _ul(
                "Complete blood counts, cholesterol, blood sugar and thyroid tests",
                "Kidney, liver and electrolyte panels",
                "Urine tests and pregnancy tests",
                "Throat swabs for strep and swabs for influenza",
                "Samples for other tests, packaged and sent to the regional laboratory",
            ) + "<h2>Getting results</h2>" + _p(
                "Most results come back within one to three business days. Your clinician will review them first. Normal results are posted to the patient portal, and anything that needs action is followed by a phone call from our nurses.",
                "We do not give out results at the front desk or by e-mail. If you have not heard anything within a week, please call us.",
            ),
        ),
    }


def _news(name: str) -> dict[str, tuple[str, str, str, str]]:
    """slug -> (title, date label, summary, main HTML)."""
    n = esc(name)
    return {
        "extended-evening-hours": (
            "Longer evening hours on weekdays", "February 9, 2026",
            "Monday to Thursday we now stay open until 6:00 pm.",
            "<h1>Longer evening hours on weekdays</h1><p class=\"muted\">February 9, 2026</p>" + _p(
                f"Starting this month, {n} is open until 6:00 pm from Monday to Thursday. Appointments and walk-in visits are both available until close, and the lab accepts patients until 12:30 pm as before.",
                "We made the change after asking patients what would help most. Many of you told us that a visit at 4:30 or 5:00 in the afternoon meant leaving work early, taking a child out of an activity, or both. Later hours give working families a better chance of fitting care into a normal day.",
                "Friday and Saturday hours stay the same, and we remain closed on Sundays. The full timetable is on the <a href=\"/visit\">visit page</a>.",
                "If you already hold an appointment, nothing changes. If you would like to move one to a later slot, call the front desk or use the <a href=\"/request\">appointment request form</a> and tell us your preferred time. We will reply within one business day.",
                "Thank you to the reception and nursing teams, who agreed to shift their schedules so the new hours could start without a gap in service.",
            ),
        ),
        "winter-vaccination-clinic": (
            "Winter vaccination clinic dates", "October 14, 2026",
            "Influenza and other seasonal vaccines are available on weekday mornings and two Saturdays.",
            "<h1>Winter vaccination clinic dates</h1><p class=\"muted\">October 14, 2026</p>" + _p(
                f"Influenza vaccine has arrived at {n}. You can receive it at any walk-in visit on a weekday morning, without an appointment, and we are holding two extra Saturday clinics: the first on October 24 and the second on November 14, both from 9:00 am to 1:00 pm.",
                "The clinic is open to patients of all ages, including children from six months old. Adults aged 65 and over can ask for a higher-dose vaccine, and anyone who is eligible for the pneumonia or shingles vaccine can receive those at the same visit.",
                "Bring your insurance card and any vaccination record you have. Wear a short-sleeved top, or one with sleeves that roll up easily. If you are feeling unwell with a fever on the day, please reschedule, as the vaccine is best given when you are otherwise well.",
                "Most plans cover seasonal vaccines at no cost to you. If you are not sure about your coverage, call the front desk and we will check before your visit. Our <a href=\"/services/vaccinations\">vaccinations page</a> lists everything we offer.",
                "We will not turn anyone away for lack of insurance. Ask at the desk and we will go over the options with you.",
            ),
        ),
        "new-nurse-practitioner": (
            "Welcome to our newest nurse practitioner", "May 4, 2026",
            "Nurse practitioner Dana Whitcombe joins the practice, and is accepting new patients.",
            "<h1>Welcome to our newest nurse practitioner</h1><p class=\"muted\">May 4, 2026</p>" + _p(
                f"{n} is pleased to welcome Dana Whitcombe, a family nurse practitioner, to the team. Dana joins us after eight years in community health, most recently at a rural practice where she cared for patients of every age.",
                "Dana will see patients for routine and sick visits, long-term condition checks, women's health and child check-ups, and will take part in the walk-in schedule. She is accepting new patients immediately, and her first appointments are available this month.",
                "In her own words: \"I like the long view. When you see the same family for years, a ten-minute conversation can change how someone looks after themselves. I am looking forward to getting to know our patients.\"",
                "Dana grew up an hour from Millbrook Falls and is happy to be back. Outside work she coaches a youth running club and grows far too many tomatoes.",
                "To see Dana, mention her name when you use the <a href=\"/request\">appointment request form</a> or call the front desk. You can read her full biography, and those of the rest of the team, on the <a href=\"/team\">team page</a>.",
            ),
        ),
        "portal-and-online-requests": (
            "Request appointments online", "March 23, 2026",
            "A new request form lets you ask for a visit at any hour; we call back within one business day.",
            "<h1>Request appointments online</h1><p class=\"muted\">March 23, 2026</p>" + _p(
                f"You can now ask {n} for an appointment at any time of day through the <a href=\"/request\">online request form</a>. Tell us who the visit is for, the reason in a few words and the days that suit you, and a member of the front desk team will call you back within one business day to confirm a time.",
                "The form is a request, not a booking. Nothing is reserved until we speak with you. Please do not use the form for anything urgent. For an emergency, call 911, and for same-day illness, call us or come to a walk-in visit.",
                "Patients who have set up their portal account can also sign in to see upcoming visits, vaccination records and lab results once they have been reviewed. If you would like an account, ask at your next visit and we will set one up with you at the desk. If you have forgotten your password, the <a href=\"/forgot-password\">password reset page</a> will send a link to the address we hold for you.",
                "We still answer the phone, and always will. The online form is simply one more way to reach us, and it saves a call at lunchtime.",
            ),
        ),
    }


def _team_page(name: str) -> str:
    people = (
        ("Dr. Miriam Okafor-Lind", "Family physician and medical director",
         "Dr. Okafor-Lind founded the practice in 2011 after ten years in hospital medicine. She sees adults and children, and has a special interest in diabetes and heart health. She speaks English and Igbo."),
        ("Dr. Samuel Brandt", "Family physician",
         "Dr. Brandt trained in the Midwest and has cared for families in Millbrook Falls since 2015. He enjoys long-term condition care, sports medicine and teaching medical students who rotate through the practice."),
        ("Dr. Priya Venkataraman", "Pediatrician",
         "Dr. Venkataraman leads our children's care. She is known for her patience with anxious first-time parents and for keeping a drawer full of stickers. She speaks English, Tamil and some Spanish."),
        ("Dana Whitcombe, FNP", "Family nurse practitioner",
         "Dana joined in 2026 after eight years in community health. She sees patients of all ages and takes part in walk-in care and women's health visits."),
        ("Joel Ferreira, NP", "Nurse practitioner",
         "Joel focuses on walk-in care, minor procedures and sports injuries. Before nursing he spent six years as a paramedic."),
        ("Colleen Haas, RN", "Nurse manager",
         "Colleen oversees our nursing team, vaccination clinics and the lab room. She has worked in primary care for twenty years."),
        ("Tomas Reyes", "Front desk lead",
         "Tomas runs the front desk and is usually the first voice you hear. He can help with scheduling, forms, insurance questions and the patient portal. He speaks English and Spanish."),
        ("Annika Lindqvist", "Billing and records coordinator",
         "Annika answers questions about statements, insurance claims and requests for medical records, and helps patients set up payment plans."),
    )
    cards = "".join(f'<li class="card"><h2>{esc(p)}</h2><p class="muted">{esc(r)}</p><p>{esc(b)}</p></li>' for p, r, b in people)
    return (
        "<h1>Our team</h1>" + _p(
            f"{esc(name)} is a small practice, and the people you meet here tend to stay. Our physicians and nurse practitioners share care, so if your own clinician is away you will see someone who has your record in front of them and knows how we work.",
            "Nurses, front-desk staff and records coordinators are every bit as much a part of your care as the people in white coats, and we have listed them here too.",
        ) + f'<ul class="cards">{cards}</ul>'
        + _p('Interested in joining us? See <a href="/careers">careers</a>.')
    )


def _form(action: str, fields: str, button: str) -> str:
    return f'<form class="stack" method="post" action="{action}">{fields}<button type="submit">{button}</button></form>'


def _field(label: str, field_name: str, kind: str = "text", extra: str = "") -> str:
    return f'<label>{label}<input name="{field_name}" type="{kind}"{extra}></label>'


def _build(name: str, domain: str) -> dict[str, Page]:
    svc = _services(name)
    news = _news(name)
    n = esc(name)
    pages: dict[str, Page] = {}

    teaser = "".join(
        f'<li><a href="/news/{s}">{esc(t)}</a> <span class="muted">{d}</span></li>' for s, (t, d, _s, _m) in news.items()
    )
    pages["/"] = Page(f"{name}: family medicine", (
        f'<pre class="banner" aria-hidden="true">{esc(BANNER)}</pre>'
        f"<h1>Welcome to {n}</h1>"
        + _p(
            f"{n} is an independent family medicine practice in {TOWN}. We look after babies, children, parents and grandparents, and we try to do it the way a neighborhood doctor's office used to: unhurried, personal and close to home.",
            "Our physicians and nurse practitioners provide yearly physicals, care for long-term conditions, vaccinations, women's health, lab work and same-day visits for minor illnesses and injuries. If we cannot help with something, we will tell you plainly and refer you to someone who can, with your records sent ahead.",
            "We are accepting new patients. Most adults and children are offered a first visit within two weeks, and sooner if the need is pressing. For anything that cannot wait for an appointment, walk-in visits are open every day we are open.",
        )
        + '<ul class="cards">'
        f'<li class="card">{_ICONS["cross"]}<h2><a href="/request">Request an appointment</a></h2><p>Tell us what you need and we will call you within one business day.</p></li>'
        f'<li class="card">{_ICONS["clock"]}<h2><a href="/visit">Hours and walk-in care</a></h2><p>Open six days a week, with evening hours Monday to Thursday.</p></li>'
        f'<li class="card">{_ICONS["pin"]}<h2><a href="/visit">Find us</a></h2><p>{STREET}, {TOWN}, with free parking beside the building.</p></li>'
        '<li class="card"><h2><a href="/login">Patient portal</a></h2><p>See visit summaries, vaccination records and reviewed lab results.</p></li>'
        '<li class="card"><h2><a href="/services">Our services</a></h2><p>Family medicine, pediatrics, women\'s health, vaccinations, walk-in care and lab work.</p></li>'
        '<li class="card"><h2><a href="/team">Meet the team</a></h2><p>Physicians, nurse practitioners, nurses and the front desk.</p></li>'
        "</ul>"
        "<h2>Hours at a glance</h2>"
        + _p("Monday to Thursday 8:00 am to 6:00 pm, Friday 8:00 am to 5:00 pm, Saturday 9:00 am to 1:00 pm. Closed Sunday. Walk-in visits end an hour before closing on weekdays.")
        + f"<p>Call us on <strong>{PHONE}</strong>. In an emergency, call 911.</p>"
        "<h2>Latest news</h2><ul>" + teaser + "</ul>"
        + _p('Questions before your first visit? The <a href="/faq">frequently asked questions</a> cover the most common ones.')
    ))

    pages["/about"] = Page("About us", "<h1>About us</h1>" + _p(
        f"{n} opened in 2011 with two physicians, one nurse and a front desk shared with a supply closet. Today we are a team of eleven clinicians and staff caring for several thousand patients in {TOWN} and the villages around it. We are still independent: no hospital group or chain owns us, and the decisions about how we run are made by the people who work here.",
        "Our approach is simple. We believe good primary care depends on time, continuity and honesty. Time to listen before suggesting anything. Continuity, so that you see people who know you. Honesty about what we know, what we do not and what things cost.",
        "We keep visits on schedule as best we can, answer the phone with a person, and return calls within one business day. We also try to be sensible about tests and medicines: you will not be offered a scan or a prescription just because it is available.",
    ) + "<h2>What we value</h2>" + _ul(
        "Listening first, and explaining in plain language",
        "Care that follows you across the years, not just one illness",
        "Respect for every patient's background, language, body and choices",
        "Clear prices and a fair hearing on any bill you question",
        "Learning: we host student placements and review our own work each quarter",
    ) + "<h2>In the community</h2>" + _p(
        "We hold a free blood-pressure afternoon each spring at the library, provide school sports physicals at low cost every August, and keep a small fund to help patients who cannot afford a prescription. If you would like us to visit a community group or school, write to us at "
        f'<a href="mailto:frontdesk@{domain}">frontdesk@{domain}</a>.',
        'Read about <a href="/team">our team</a> or see <a href="/services">what we offer</a>.',
    ))

    pages["/team"] = Page("Our team", _team_page(name))

    cards = "".join(f'<li class="card"><h2><a href="/services/{s}">{esc(t)}</a></h2><p>{esc(sm)}</p></li>' for s, (t, sm, _m) in svc.items())
    pages["/services"] = Page("Services", "<h1>Services</h1>" + _p(
        f"{n} offers the everyday care that most people need most of the time, in one place and with one record. You do not need a referral to see us, and you can book for yourself or for a family member.",
        "Each service below has its own page with what to expect, how long a visit takes and what to bring. If you are not sure which fits, describe the problem on the request form and our nurses will point you the right way.",
    ) + f'<ul class="cards">{cards}</ul>'
        + _p("We also help with referrals to specialists, physical therapy, imaging and mental health counseling, and we send them a summary so you do not have to repeat your story.",
             'Ready to book? <a href="/request">Request an appointment</a>.'))
    for s, (t, _sm, m) in svc.items():
        pages[f"/services/{s}"] = Page(t, m)

    pages["/visit"] = Page("Visit us", "<h1>Visit us</h1>" + _p(
        f"{n} is at {STREET} in {TOWN}, one block from the bus stop on Alder Lane and two minutes from the main road.") +
        "<h2>Hours</h2>" + _hours_table() +
        _p("Walk-in visits stop being accepted one hour before closing on weekdays and 30 minutes before closing on Saturdays. Hours may change on public holidays; we post changes on this page and on the front door.") +
        "<h2>Directions</h2>" + _p(
            "From the town center, take Alder Lane north past the library. We are the low brick building with the green door on the right, directly opposite the bakery. From the highway, take exit 14 and follow signs for Millbrook Falls; Alder Lane is the third light.",
            "The 12 bus stops at the corner of Alder Lane and Fourth Street, a two-minute walk from our entrance.") +
        "<h2>Parking and access</h2>" + _p(
            "Free parking is beside the building, with four accessible spaces near the ramp. Overflow parking is on Fourth Street. The entrance is step-free, the doors open automatically and every exam room can take a wheelchair. Let us know if you need an interpreter or any other help, and we will arrange it before your visit.") +
        "<h2>What to bring</h2>" + _ul(
            "A photo ID and your insurance card",
            "A list of your medicines, vitamins and supplements, or the bottles themselves",
            "Any records, test results or forms from other doctors or hospitals",
            "Your questions, written down",
            "For a child: their vaccination record and, if they are under 18, a parent or guardian") +
        "<h2>Insurance accepted</h2>" + _p(
            "We accept most major health plans, Medicare and Medicaid, and several regional plans including Northfield Mutual, Tri-County Health and Sunmeadow Choice. Coverage differs between plans, so please call the number on the back of your card to confirm what is covered, or ask our billing coordinator. Patients without insurance are welcome: ask about our self-pay rates and payment plans."))

    cards = "".join(f'<li class="card"><h2><a href="/news/{s}">{esc(t)}</a></h2><p class="muted">{d}</p><p>{esc(sm)}</p></li>' for s, (t, d, sm, _m) in news.items())
    pages["/news"] = Page("News", "<h1>News</h1>" + _p(
        f"Announcements from {n}: changes to our hours, new members of the team, clinic dates and reminders for the season.") + f'<ul class="cards">{cards}</ul>' +
        _p("We do not send a newsletter by e-mail. If you want to hear about clinic dates, check this page, or ask the front desk to add a note to your record so we can mention them at your next visit. Each post above is short and written by someone who works here.",
           'Have a question about something you read here? Write to us on the <a href="/contact">contact page</a>.'))
    for s, (t, _d, _sm, m) in news.items():
        pages[f"/news/{s}"] = Page(t, m)

    faq = (
        ("Are you taking new patients?", "Yes. Adults and children are welcome. Use the request form or call the front desk, and we will offer a first visit, usually within two weeks."),
        ("Do I need an appointment?", "For check-ups, long-term conditions and follow-up, yes. For minor illnesses and injuries, you can walk in during the walk-in hours listed on the visit page. For an emergency, call 911."),
        ("How do I get a prescription refilled?", "Ask your pharmacy to send us a refill request, or call us during office hours. Allow two business days. Some medicines need a visit before they can be renewed, and we will tell you if so."),
        ("How do I see my test results?", "Reviewed results are posted to the patient portal. If a result needs action, a nurse will call you. We do not give out results by e-mail."),
        ("Can I see the same clinician each time?", "We will do our best. Every patient has a regular clinician, and we try to book you with them. If they are away, another clinician with access to your full record will see you."),
        ("What if I need to cancel?", "Please tell us at least 24 hours ahead so someone else can take the slot. Call us or reply to the reminder. There is no charge for a cancellation made in time."),
        ("Do you see children?", "Yes, from the first week of life through the teenage years. Our pediatrics page has more detail."),
        ("How much will a visit cost?", "That depends on your plan. Call the number on your insurance card to ask about your co-payment, or call our billing coordinator. Self-pay rates are posted at the front desk."),
        ("How do I request my medical records?", f'Send a signed request to <a href="mailto:records@{domain}">records@{domain}</a> or ask at the front desk. Records are usually ready in ten business days.'),
    )
    pages["/faq"] = Page("Frequently asked questions", "<h1>Frequently asked questions</h1>"
                         + "".join(f"<h2>{q}</h2>{_p(a)}" for q, a in faq)
                         + _p('Not answered here? <a href="/contact">Contact us</a>.'))

    pages["/request"] = Page("Request an appointment", "<h1>Request an appointment</h1>" + _p(
        f"Tell {n} what you need and when suits you, and a member of our front desk team will call you within one business day to agree a time. This form is a request, not a confirmed appointment, and it is not read around the clock.",
        f"Please do not describe symptoms in detail here. If this is an emergency, call 911. For a same-day problem, call us on {PHONE} or come to a walk-in visit during opening hours.") +
        _form("/request",
              _field("Patient's full name", "name", extra=" required") + _field("Date of birth", "dob", "text", ' autocomplete="off"') +
              _field("Phone number", "phone", "tel") + _field("E-mail address", "email", "email") +
              '<label>Type of visit<select name="visit_type"><option>New patient visit</option><option>Yearly physical</option><option>Follow-up</option><option>Child check-up</option><option>Vaccination</option><option>Something else</option></select></label>'
              + _field("Best days and times", "times") +
              '<label>Anything else we should know<textarea name="message" rows="4"></textarea></label>',
              "Send request") +
        _p('We use what you send only to arrange your visit. See our <a href="/privacy">privacy page</a> for details.'))

    pages["/login"] = Page("Patient portal sign-in", _login_main(name, ""))

    pages["/forgot-password"] = Page("Reset your password", "<h1>Reset your password</h1>" + _p(
        "Enter the e-mail address you gave us when your portal account was set up, and we will send a link that lets you choose a new password. The link works for one hour.",
        "If you never had a portal account, ask for one at your next visit, or call the front desk.") +
        _form("/forgot-password", _field("E-mail address", "email", "email", " required"), "Send reset link") +
        '<p><a href="/login">Back to sign-in</a></p>')

    pages["/contact"] = Page("Contact us", "<h1>Contact us</h1>" + _p(
        f"The quickest way to reach {n} is by phone. For anything that is not urgent, you can write to us here and we will reply within one business day. Please do not send medical details or test results through this form; call us instead.") +
        "<h2>Where we are</h2>" + _contact_block(domain) +
        _p("The front desk answers the phone during the opening hours listed on the visit page. If you reach our voicemail, leave your name, your date of birth and a number where we can call you back, and we will return the call within one business day. Calls about a refill, a form or a bill are handled in the order they arrive.") +
        f'<p>Records requests: <a href="mailto:records@{domain}">records@{domain}</a><br>Billing questions: <a href="mailto:billing@{domain}">billing@{domain}</a></p>'
        "<h2>Send us a message</h2>" +
        _form("/contact", _field("Your name", "name", extra=" required") + _field("E-mail address", "email", "email") +
              _field("Phone number (optional)", "phone", "tel") + _field("Subject", "subject") +
              '<label>Message<textarea name="message" rows="5"></textarea></label>', "Send message") +
        _p("In an emergency, call 911."))

    pages["/careers"] = Page("Careers", "<h1>Careers</h1>" + _p(
        f"{n} is a small, steady workplace where people tend to stay for years. We are always glad to hear from nurses, medical assistants and front-desk staff who like working with families, and we hire clinicians when a place opens up.") +
        "<h2>Open positions</h2>" + _ul(
            "<strong>Medical assistant</strong>: full time, Monday to Friday. You will room patients, take vital signs, give routine injections and help with the lab room. Training is provided for new graduates.",
            "<strong>Front desk receptionist</strong>: part time, including Saturday mornings. You will greet patients, answer calls and manage the appointment calendar.",
            "<strong>Registered nurse</strong>: part time, three days a week, with vaccination clinics and telephone triage.") +
        "<h2>Working here</h2>" + _p(
            "We offer paid leave, a retirement plan with an employer match, support for continuing education and a four-day-week option after the first year for full-time staff. Scheduling is predictable: no nights, and no more than one Saturday in four.",
            f'To apply, send a short letter and a resume to <a href="mailto:jobs@{domain}">jobs@{domain}</a>, naming the role. We read every application and reply to each one. {n} is an equal opportunity employer.'))

    pages["/privacy"] = Page("Privacy", "<h1>Privacy</h1>" + _p(
        f"This page explains how {n} handles information about people who visit this website and use our forms. How we handle your health record is described separately in the notice of privacy practices you receive at your first visit, and a copy is available at the front desk.",
        "<strong>What we collect.</strong> When you send us a form, we receive the details you type: usually your name, a way to reach you and the reason you are writing. Our web server also keeps routine records of requests, such as the date, the page asked for and the address it came from, so that we can keep the site working.",
        "<strong>How we use it.</strong> We use what you send to answer you and to arrange care. We do not sell it, and we do not use it for advertising. This site does not use advertising or tracking services.",
        "<strong>Who sees it.</strong> Only staff who need it to reply or to schedule your visit. We share information with other organizations only to provide your care, to process a claim you have asked us to make, or where the law requires it.",
        "<strong>Keeping it.</strong> Form requests are kept only until your visit is arranged or your question is answered. Please do not send test results, diagnoses or other sensitive details through the website. Call us instead.",
        f'<strong>Your choices.</strong> You may ask what we hold about you, ask us to correct it or ask us to delete a website request by writing to <a href="mailto:privacy@{domain}">privacy@{domain}</a>. We will answer within 30 days.'))

    pages["/terms"] = Page("Terms of use", "<h1>Terms of use</h1>" + _p(
        f"By using this website you agree to these terms. The site is run by {n} to give information about our practice and to let you contact us.",
        "<strong>Information, not advice.</strong> What you read here is general information about our services. It is not medical advice and does not replace a visit with a clinician. If you think you have a medical emergency, call 911.",
        "<strong>Requests are not appointments.</strong> Submitting a form asks us to contact you. No visit is booked until a member of our staff confirms it with you.",
        "<strong>Portal accounts.</strong> Access to the patient portal is for the patient named on the account, or a parent or guardian acting for a child. Keep your password to yourself and tell us at once if you think someone else knows it. We may suspend an account to protect a patient's record.",
        "<strong>Accuracy.</strong> We work to keep hours, staff and service information correct, but they can change. Call us to confirm anything that matters to your plans.",
        "<strong>Content.</strong> The text and design of this site belong to the practice. You may link to the site and print pages for your own use, but please do not copy them for another site.",
        f'<strong>Changes.</strong> We may update these terms from time to time. The date of the latest change is on the front desk copy. Questions can be sent to <a href="mailto:frontdesk@{domain}">frontdesk@{domain}</a>.'))

    pages["/accessibility"] = Page("Accessibility", "<h1>Accessibility</h1>" + _p(
        f"{n} wants everyone to be able to use this website and to visit our office. We aim to build pages that work with screen readers, keyboard navigation and different text sizes.",
        "<strong>On this site.</strong> Pages use headings in order, labelled form fields, visible keyboard focus and a link at the top that skips straight to the main content. Text and background colors are chosen for strong contrast, and every page can be enlarged using your browser's zoom without losing content. The site uses no pictures that carry information on their own.",
        "<strong>At the office.</strong> The entrance is step-free with automatic doors, and every exam room fits a wheelchair. Accessible parking is next to the ramp. We can arrange a sign language or foreign-language interpreter if you ask when you book, and we can provide large-print forms.",
        f'<strong>Tell us if something is hard.</strong> If you cannot use part of this site or need information in another form, call {PHONE} or write to <a href="mailto:frontdesk@{domain}">frontdesk@{domain}</a>. Tell us the page and what went wrong, and we will help you at once and fix the problem where we can.',
        "We review this site once a year, and each time we add a page."))
    assert set(REQUIRED_PATHS) <= set(pages)
    return pages


def _login_main(name: str, message: str) -> str:
    return (
        "<h1>Patient portal sign-in</h1>" + message + _p(
            f"Patients of {esc(name)} can sign in to see visit summaries, vaccination records, upcoming appointments and lab results once a clinician has reviewed them. Parents and guardians can use the portal for children under their care.",
            "If you would like an account, ask at the front desk on your next visit. For your protection we cannot create accounts by phone or e-mail.")
        + '<form class="stack" method="post" action="/login">'
        '<label>E-mail address<input name="email" type="email" autocomplete="username" required></label>'
        '<label>Password<input name="password" type="password" autocomplete="current-password" required></label>'
        '<button type="submit">Sign in</button></form>'
        '<p><a href="/forgot-password">Forgot your password?</a></p>'
        '<p class="muted">The portal is not for emergencies. If you think you need urgent help, call 911.</p>'
    )


def login_failed(name: str, domain: str) -> Page:
    return Page("Patient portal sign-in",
                _login_main(name, '<p class="notice">That email and password didn\'t match our records.</p>'))


def submit(name: str, domain: str, path: str, fields: dict[str, str]) -> Page | None:
    n = esc(name)
    if path == "/request":
        return Page("Request received", "<h1>Thank you</h1>" + _p(
            f"We have your appointment request. Someone from {n} will call you within one business day to agree a time.",
            "Nothing is booked until we speak with you. If your situation changes and you need care sooner, call the front desk during opening hours. In an emergency, call 911.",
            'You can look at <a href="/visit">our hours and what to bring</a> while you wait, or return to the <a href="/">home page</a>.',
            "This confirmation is not an appointment, and we do not send one by e-mail until we have been in touch."))
    if path == "/contact":
        return Page("Message received", "<h1>Thank you</h1>" + _p(
            f"Your message has reached {n}. We'll call you within one business day, or write back if you gave only an e-mail address.",
            "If your question is about a medical problem that cannot wait, please call the front desk instead, or call 911 in an emergency.",
            'In the meantime, the <a href="/faq">frequently asked questions</a> may answer it, and you can find our <a href="/visit">hours</a> on the visit page.',
            "We keep what you send only as long as needed to answer you."))
    if path == "/forgot-password":
        return Page("Check your e-mail", "<h1>Check your e-mail</h1>" + _p(
            "If an account exists for that address, we've sent a link to reset the password. The link works for one hour, so please use it soon.",
            "If nothing arrives within a few minutes, look in your junk folder, and make sure you typed the address you gave us at your visit.",
            f"Still stuck? The front desk at {n} can help during opening hours. We will never ask for your password by phone or e-mail.",
            '<a href="/login">Back to sign-in</a>'))
    return None


def _text(main: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", main)).strip()


def search(name: str, domain: str, query: str) -> Page:
    words = [w for w in re.findall(r"\w+", query.lower()) if len(w) > 1]
    hits = []
    if words:
        for path, page in pages(name, domain).items():
            text = _text(page.main)
            hay = (page.title + " " + text).lower()
            score = sum(hay.count(w) + (5 if w in page.title.lower() else 0) for w in words)
            if score and all(w in hay for w in words):
                hits.append((score, path, page.title, text))
    hits.sort(key=lambda h: (-h[0], h[1]))
    q = esc(query)
    head = f'<h1>Search results</h1><p class="muted">Searching for: {q}</p>'
    if not hits:
        return Page("Search results", head + f"<p>No results for {q}.</p>" + _p(
            'Try a shorter or simpler word, or browse our <a href="/services">services</a>, the <a href="/faq">frequently asked questions</a> or the <a href="/visit">visit page</a>. You can also call the front desk and a person will help you find what you need.'))
    items = "".join(
        f'<li class="card"><h2><a href="{p}">{esc(t)}</a></h2><p>{esc(x[:180])}...</p></li>' for _s, p, t, x in hits[:8])
    return Page("Search results", head + f'<p>{len(hits)} page(s) match.</p><ul class="cards">{items}</ul>'
                + "<p>Still looking? Call the front desk and we will help.</p>")


def pages(name: str, domain: str) -> dict[str, Page]:
    return _build(name, domain)


def footer(name: str, domain: str) -> str:
    return (
        f"<p><strong>{esc(name)}</strong><br>{STREET}, {TOWN}<br>Phone {PHONE} · "
        f'<a href="mailto:frontdesk@{domain}">frontdesk@{domain}</a></p>'
        "<p>Mon to Thu 8:00 am to 6:00 pm · Fri 8:00 am to 5:00 pm · Sat 9:00 am to 1:00 pm · Sun closed<br>"
        "In an emergency, call 911.</p>"
        '<p class="muted">&copy; <span data-year>2026</span> ' + esc(name) + "</p>"
    )
