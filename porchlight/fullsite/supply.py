"""The building-supply theme of the full site: a local lumber yard with a
hardware counter, trade accounts and delivery. Content only; the shared frame
is layout.py and the contract is in fullsite/__init__.py."""

from __future__ import annotations

import re

from .layout import Page, esc

LABELS = {
    "/": "Home",
    "/services": "Departments",
    "/team": "Our team",
    "/visit": "Visit the yard",
    "/news": "Yard news",
    "/request": "Request a quote",
    "/contact": "Contact",
    "/login": "Trade sign-in",
}

PALETTE = {
    "brand": "#7a4a21",
    "brand_dark": "#4e2e12",
    "accent": "#f08a1c",
    "background": "#fbf7f0",
    "surface": "#efe4d2",
    "ink": "#2b2118",
    "muted": "#6e5f50",
}

BANNER = r"""
   ______________________________
  /\    \    \    \    \    \    \
 /  \____\____\____\____\____\____\
 |  |====|====|====|====|====|====|
 |  |====|====|====|====|====|====|
 |  |____|____|____|____|____|____|
 |__|  [ LUMBER * HARDWARE * MILLWORK ]
""".strip("\n")

_STREET = "2270 Millrace Road"
_TOWN = "Fennick Crossing"
_PHONE = "(555) 555-0162"
_FAX_LINE = "555-0163"
_COUNTER = "555-0164"
_DISPATCH = "555-0165"


def _p(*paras: str) -> str:
    return "\n".join(f"<p>{t}</p>" for t in paras)


def _ul(items: list[str]) -> str:
    return "<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>"


def _cards(items: list[tuple[str, str, str]]) -> str:
    out = ['<ul class="cards">']
    for href, title, text in items:
        out.append(f'<li class="card"><h3><a href="{href}">{title}</a></h3><p>{text}</p></li>')
    out.append("</ul>")
    return "".join(out)


def _icon(kind: str) -> str:
    shapes = {
        "board": '<rect x="3" y="8" width="26" height="6"/><rect x="3" y="18" width="26" height="6"/><line x1="9" y1="8" x2="9" y2="14"/>',
        "truck": '<rect x="2" y="8" width="18" height="12"/><polyline points="20,12 27,12 30,17 30,20 20,20"/><circle cx="9" cy="23" r="3"/><circle cx="24" cy="23" r="3"/>',
        "hammer": '<rect x="4" y="5" width="16" height="7"/><line x1="12" y1="12" x2="12" y2="28"/><line x1="12" y1="28" x2="16" y2="28"/>',
        "roof": '<polyline points="3,18 16,6 29,18"/><rect x="8" y="18" width="16" height="10"/>',
        "door": '<rect x="9" y="3" width="14" height="26"/><circle cx="20" cy="17" r="1.5"/>',
        "paint": '<rect x="6" y="6" width="20" height="8"/><path d="M16 14 L16 20"/><rect x="13" y="20" width="6" height="9"/>',
    }
    return ('<svg class="icon" width="32" height="32" viewBox="0 0 32 32" fill="none" stroke="currentColor" '
            f'stroke-width="2" aria-hidden="true">{shapes[kind]}</svg>')


# Each service: slug -> (title, icon, summary, body paragraphs, bullet list)
_SERVICES: dict[str, tuple[str, str, str, list[str], list[str]]] = {
    "lumber-and-sheet-goods": (
        "Lumber and sheet goods", "board",
        "Framing lumber, treated stock, plywood and panels, cut to length on request.",
        [
            ("The covered lumber shed is the oldest part of the yard and still the busiest. We stock dimensional framing "
            "lumber from 2x4 to 2x12 in the common lengths, kiln-dried studs, pressure-treated 2x6 and 4x4 posts for decks "
            "and fences, and a rack of select boards for trim and shelving. Stock is stacked flat and kept off the ground, "
            "so what you pick up is straight."),
            ("Sheet goods live along the north wall: structural plywood, oriented strand board for sheathing, sanded "
            "plywood for cabinets and shop work, underlayment, and 4x8 drywall in several thicknesses. Heavier sheets are "
            "loaded with the forklift, and the yard crew will help you strap and tie a load before you leave."),
            ("We cut to length at the saw station while you wait. Ask the counter for a straight crosscut on any board "
            "over six feet, or for a rip down of sheet goods into manageable strips for a small car or a van. Cutting is "
            "free on stock sold here and a small charge on material bought elsewhere."),
            ("If a framing package is bigger than the yard holds on the day, the estimator can order it for delivery to "
            "your site, packaged by room or by wall so the crew does not hunt through a pile."),
        ],
        ["Dimensional lumber, kiln-dried and treated", "Plywood, strand board, underlayment and drywall",
         "Free crosscuts on stock sold here", "Framing packages ordered by wall or by floor"],
    ),
    "hardware": (
        "Hardware counter", "hammer",
        "Fasteners by the pound, hand tools, power tool accessories and the small parts a job always needs.",
        [
            ("The hardware counter is where most first-time visitors start, and where most contractors end up on the way "
            "out. We sell nails, screws, bolts, washers and anchors loose by the pound or by the piece, so you can buy "
            "exactly twelve of something instead of a box of two hundred."),
            ("Behind the counter you will find hand tools, tape measures, chalk lines, levels, clamps, work gloves, "
            "safety glasses and hearing protection, along with saw blades, drill bits and driver bits for the common "
            "cordless tools. We keep a good stock of plumbing fittings, electrical boxes and cover plates, caulks and "
            "construction adhesives, and the odd-sized hinges and brackets that big stores tend to skip."),
            ("The staff here have worked the trade or run their own projects, and will tell you plainly whether a "
            "fastener is rated for the load or not. Bring the old part with you if you are matching something; "
            "we keep a thread gauge and a bolt board at the end of the counter for exactly that."),
            ("We rent a few items by the day, including a post-hole auger, a tile saw and a plate compactor. Rentals "
            "need a photo ID and a deposit, and every item goes out with a short walk-through of how to use it safely."),
        ],
        ["Fasteners sold loose by weight or count", "Hand tools, blades, bits and safety gear",
         "Plumbing and electrical rough-in parts", "Day rentals with a deposit and photo ID"],
    ),
    "roofing-and-siding": (
        "Roofing and siding", "roof",
        "Shingles, underlayment, flashing, metal panels and siding for houses, barns and sheds.",
        [
            ("Roofing supplies are stored under cover on the east side of the yard, away from the weather that would "
            "otherwise curl a bundle before it reaches your roof. We carry architectural asphalt shingles in six colours, "
            "synthetic underlayment, ice and water membrane, drip edge, ridge vent, pipe boots and roofing nails, plus "
            "ribbed metal panels cut to the length you order."),
            ("For siding we stock primed fiber-cement lap, painted and unpainted cedar-look boards, vinyl in a handful "
            "of standard profiles, and the trim, corners, flashing tape and fasteners that go with each. Our estimator "
            "will work from your roof pitch and wall heights, count the squares, and give you a total with a sensible "
            "overage so you do not run short on the last course."),
            ("Bundles weigh around seventy pounds, so we deliver most roofing orders with the truck's boom and place the "
            "pallet on the roof or in the driveway, whichever your crew prefers. Tell us at the time of the order if "
            "there is no clear space; we can stage pallets in two or three smaller drops."),
            ("Before you buy, ask about our leftover shelf: partial bundles and discontinued colours at a reduced "
            "price, handy for repairs and outbuildings."),
        ],
        ["Asphalt shingles, metal panels and underlayment", "Fiber-cement, cedar-look and vinyl siding",
         "Flashing, vents, trim and fasteners", "Takeoffs from roof pitch and wall heights"],
    ),
    "doors-and-windows": (
        "Doors and windows", "door",
        "Interior and exterior doors, replacement windows and the hardware to hang them.",
        [
            ("The millwork room holds a working selection of pre-hung interior doors, solid and hollow-core slabs, "
            "exterior steel and fiberglass entry doors, patio doors and a wall of display windows you can open and "
            "close. Most standard sizes are in stock; anything unusual is ordered from our mill partners and normally "
            "arrives in two to three weeks."),
            ("Replacement windows come in double-hung, casement, slider and fixed styles, in white, tan and dark "
            "bronze exteriors. Measure the rough opening, not the old sash, and bring the numbers: width, height "
            "and depth, taken in three places. If you would rather not do that yourself, the estimator will visit the "
            "site, measure and write the order."),
            ("We also sell the parts around the door: hinges, deadbolts, handle sets, thresholds, weatherstripping, "
            "shims, door sweeps and low-expansion foam for sealing the gap. Doors and windows are handled with care on "
            "the truck and wrapped for the ride; please inspect the corners and glass at drop-off and tell the driver "
            "right away if anything looks off."),
            ("Special orders are paid for in part at the time of the order, since we cannot return a custom size to "
            "the mill. The counter staff will explain the schedule before you commit."),
        ],
        ["Pre-hung interior and exterior doors", "Replacement windows in common styles",
         "Locks, hinges, thresholds and weatherstripping", "On-site measuring by the estimator"],
    ),
    "paint": (
        "Paint and finishes", "paint",
        "Interior and exterior paint mixed at the counter, stains, primers and the supplies to apply them.",
        [
            ("Our paint desk mixes colour from a book of about eight hundred swatches, and will match a chip, a "
            "scrap of trim or a piece of cabinet door if you bring it in. Interior latex comes in flat, eggshell, "
            "satin and semi-gloss; exterior latex in satin and gloss; and we keep oil-based primer, stain-blocking "
            "primer and masonry sealer on the shelf for the harder jobs."),
            ("For decks and fences we sell penetrating stains in transparent, semi-transparent and solid finishes. "
            "Tell us what the wood is and how weathered it looks, and we will suggest a product and the prep it needs. "
            "A coat of stain on dirty or damp boards will not last, so we also sell deck cleaner, brighteners and "
            "scrub brushes."),
            ("Brushes, rollers, trays, drop cloths, tape, scrapers, sanding blocks, caulk and spackle are all in the "
            "same aisle. Ask the desk for a sample pot before you paint a whole room; a small can costs little and "
            "colours always look different on the wall than they do on a chip."),
            ("Mixed paint cannot be returned, but we will adjust a batch within a week if the colour is plainly off. "
            "Leftover paint can be dropped at the yard on the first Saturday of each month for proper disposal."),
        ],
        ["Computer-matched colour from a chip or sample", "Interior and exterior latex, primers and sealers",
         "Deck and fence stains with prep products", "Brushes, rollers and surface prep supplies"],
    ),
    "delivery": (
        "Delivery and job-site drop-off", "truck",
        "Flatbed and boom truck delivery, with scheduled windows and a call ahead from the driver.",
        [
            ("We run two flatbed trucks and one boom truck from the yard. Orders placed by early afternoon are "
            "usually delivered the next business day, and larger or special orders are scheduled with the dispatcher "
            "for a morning or afternoon window. Our drivers phone about thirty minutes before they arrive."),
            ("Delivery is charged by distance from the yard, with a flat rate inside town and a per-mile rate beyond it. "
            "Trade-account customers have a standing rate that is printed on each invoice. Extra charges apply "
            "only when the truck cannot reach the drop point or when the crew has to wait more than half an hour to "
            "unload."),
            ("To make the drop go smoothly, tell us where you want the material and make sure the driveway or site road "
            "is clear and firm enough for a loaded truck. Boom deliveries need open sky above the drop point, so "
            "note any overhead wires. Pallets of shingles can be placed on a roof if it is safe and the pitch allows it."),
            ("Check the load against your invoice before the driver leaves, and sign only for what you received. "
            "If something is short or damaged, the driver will note it, and the counter will make it right the "
            "same week. Call the dispatcher on 555-0165 to change a window or to ask where a truck is."),
        ],
        ["Flatbed and boom truck delivery", "Scheduled morning or afternoon windows",
         "Placement on a roof or in a driveway", "Driver calls ahead; check the load before signing"],
    ),
}

_NEWS: dict[str, tuple[str, str, str, list[str]]] = {
    "extended-spring-hours": (
        "Extended hours for the building season", "March 9, 2026",
        "From the second week of March the yard stays open later on weekdays.",
        [
            ("Starting Monday, March 16, the yard and the hardware counter will stay open until 6:30 in the evening, Monday "
            "through Friday. Contractors have asked for years for a way to pick up material after the crew is "
            "done for the afternoon, and the longer hours are our answer."),
            ("The extra hours cover the whole yard, not just the counter. The forklift driver and a loader will be on "
            "duty until closing, the saw station will cut until 6:00, and the paint desk will mix until 6:15. Saturday "
            "hours stay the same, and we remain closed on Sundays."),
            ("We will review the hours in October and may shorten them again when the days get short. If you "
            "use the later hours regularly, please tell the counter so we know the change is useful. We keep a note of "
            "how many people come through after five and will use that to decide."),
            ("The delivery desk is not changing: orders still need to be in by early afternoon for next-day delivery, "
            "and the dispatcher will confirm windows by phone. Thank you to everyone who stopped by the counter "
            "this winter with suggestions."),
        ],
    ),
    "new-metal-roofing-line": (
        "New ribbed metal roofing, cut to your length", "April 22, 2026",
        "We now stock ribbed metal panels and the trim to go with them.",
        [
            ("After several seasons of requests, the yard has added ribbed steel roofing panels in four colours, "
            "with the trim, closures, screws and sealant to finish a roof. Panels are cut to the exact length you "
            "order, up to twenty-four feet, and delivered on the boom truck so they arrive flat and unbent."),
            ("Metal is a good fit for sheds, barns, porches and shop buildings, and it is a common choice for "
            "houses in snowy country because the snow slides off cleanly. It is also lighter than shingles, which "
            "matters when you are re-roofing an older structure."),
            ("A roof is a safety job. We recommend a harness and a second person whenever the pitch is steep, and we "
            "will gladly explain the order of work, from underlayment through drip edge to panels. Our estimator "
            "can work out the panel count from a sketch with measurements, so call the counter or send a quote request "
            "through the form on this site."),
            ("Because panels are cut to order, they are not returnable, but any short offcuts are free to take "
            "home, and we keep a bin of them near the saw station. Pickup and delivery prices for metal are listed "
            "on the quote you receive."),
        ],
    ),
    "weekend-deck-workshop": (
        "Saturday workshop: building a small deck", "June 13, 2026",
        "A free morning class on footings, framing and decking for first-time builders.",
        [
            ("On Saturday, June 13, the yard is hosting a free morning workshop on building a small ground-level deck. "
            "It starts at 9:00 in the loading area and runs about two hours, with a short break for coffee."),
            ("The instructor is our yard manager, who has framed and decked dozens of porches. The session covers "
            "layout and squaring, footings and post bases, joist spacing, fastening decking, and the common mistakes "
            "that cause boards to cup or posts to settle. You will see each step done on a practice frame, and "
            "there is time at the end for questions about your own project."),
            ("No sign-up is needed, but please arrive a few minutes early so we can find chairs for everyone. "
            "Closed-toe shoes are required in the yard area, and children should stay with an adult. In case of "
            "rain the workshop moves into the millwork room."),
            ("Anyone who attends receives a printed cut list for a six-by-ten foot deck and ten percent off the "
            "lumber for it, valid for thirty days. We would like to see photographs of finished decks, so bring "
            "yours back to the counter in the summer and tell us how it went."),
        ],
    ),
    "autumn-contractor-night": (
        "Contractor night: fall ordering and trade accounts", "September 24, 2026",
        "An evening for builders and remodelers to plan winter work and review account terms.",
        [
            ("Our annual contractor night is set for Thursday, October 8, from 5:30 to 8:00 in the evening. The yard "
            "stays open for pickup, and the millwork room is cleared for a short program and light supper."),
            ("The evening starts with a talk from the estimator on lead times for windows, doors and special-order "
            "millwork, which tend to lengthen in the fall. Then the delivery dispatcher will explain how we are "
            "planning winter routes and what the yard needs from a site to make a safe drop on frozen or snowy ground."),
            ("The counter will also be signing up new trade accounts and reviewing terms for current ones. Accounts "
            "carry a standing delivery rate, a monthly statement and the ability to put several job names on one "
            "invoice. If you already have an account, bring your most recent statement and we will go over it with you."),
            ("Representatives from two of our suppliers will be there to answer product questions. Drop in any time "
            "between the start and the end; you do not need to stay for the whole program. A full schedule will be "
            "posted at the counter two weeks before the date."),
        ],
    ),
}

_FAQ = [
    ("Do I need an account to buy?",
     ("No. Anyone can buy at the counter or in the yard. Trade accounts add a monthly statement, a standing delivery "
     "rate and the ability to charge material to named jobs. You can ask for an application at the counter.")),
    ("Can you cut lumber and sheet goods?",
     ("Yes. The saw station makes crosscuts and rips on stock sold here at no charge, and on material bought elsewhere "
     "for a small fee. The yard crew will not cut treated lumber that has been used outdoors before.")),
    ("How do I get a price on a big order?",
     ("Use the quote form on this site, call the counter, or send a list to the estimator by e-mail. Include "
     "dimensions, quantities and the delivery address if you want it delivered. Quotes are usually ready the "
     "next business day.")),
    ("How long does a quote last?",
     ("Lumber prices move with the market, so lumber and sheet-goods quotes hold for seven days. Most other "
     "quotes hold for thirty days.")),
    ("Do you deliver on Saturdays?",
     "Yes, in the morning, by arrangement. Call the dispatcher by Thursday afternoon to book a Saturday window."),
    ("What is your return policy?",
     ("Unopened, undamaged stock items can be returned within thirty days with the receipt. Cut, mixed or special-order "
     "goods cannot be returned. Pallets and returnable packaging are credited when brought back.")),
    ("Can I rent tools?",
     "We rent a few items by the day, such as a post-hole auger and a tile saw. You need a photo ID and a deposit."),
    ("I forgot my trade account password. What now?",
     ("Use the forgot-password page and enter the e-mail address on your account. If an account exists for that "
     "address, we will send a link. You can also call the counter during business hours.")),
]

_PEOPLE = [
    ("Marguerite Alder", "Yard manager",
     ("Marguerite started loading trucks at the yard at nineteen and has run it for eleven years. She plans the "
     "lumber buy, supervises the yard crew and leads the Saturday workshops.")),
    ("Tobias Wren-Hale", "Counter lead",
     ("Tobias spent fifteen years as a finish carpenter before taking the counter. He knows hardware and millwork "
     "well, and will happily talk you out of a more expensive part if the cheaper one will do.")),
    ("Priya Nandakumar", "Counter and paint desk",
     ("Priya runs the paint desk and trade accounts. She can match almost any colour by eye and answers most "
     "account questions on the first call.")),
    ("Desmond Okafor", "Delivery dispatcher",
     ("Desmond plans the trucks each morning, speaks to drivers all day and is the person to call about a delivery "
     "window, a gate code or a missing pallet.")),
    ("Ingrid Solheim", "Estimator",
     ("Ingrid prepares material takeoffs and quotes for homes, barns and remodels. She reads plans quickly and visits "
     "job sites to measure when drawings are not available.")),
]


def _addr() -> str:
    return f"{_STREET}, {_TOWN}"


def _hours_table() -> str:
    rows = [("Monday to Friday", "6:30 am to 6:30 pm"), ("Saturday", "7:00 am to 3:00 pm"),
            ("Sunday", "Closed"), ("Holidays", "Closed on major holidays; see yard news")]
    return ('<table><thead><tr><th>Day</th><th>Yard and counter</th></tr></thead><tbody>'
            + "".join(f"<tr><td>{d}</td><td>{h}</td></tr>" for d, h in rows) + "</tbody></table>")


def _field(label: str, name: str, kind: str = "text", required: bool = False) -> str:
    req = " required" if required else ""
    return f'<label>{label}<input name="{name}" type="{kind}"{req}></label>'


def _form(action: str, fields: list[str], button: str) -> str:
    return (f'<form class="stack" method="post" action="{action}">' + "".join(fields)
            + f'<button type="submit">{button}</button></form>')


def _login_main(n: str, failed: bool = False) -> str:
    msg = '<p class="notice" role="alert">That email and password didn\'t match our records.</p>\n' if failed else ""
    return (
        "<h1>Trade account sign-in</h1>\n" + msg
        + _p(f"Contractors with a {n} trade account can sign in to see statements, job names and standing delivery "
             "rates. If you do not have an account, ask for an application at the counter. Accounts are for "
             "registered trade customers only, and your sign-in details should not be shared with anyone else.")
        + "\n" + _form("/login", [
            _field("E-mail address", "email", "email", True),
            _field("Password", "password", "password", True),
        ], "Sign in")
        + _p('<a href="/forgot-password">Forgot your password?</a> Need help signing in? Call the counter on '
             f'{_PHONE}.')
    )


def _build(name: str, domain: str) -> dict[str, Page]:
    n = esc(name)
    pages: dict[str, Page] = {}
    mail = f"orders@{domain}"

    pages["/"] = Page(name, (
        f'<pre class="banner" aria-hidden="true">{esc(BANNER)}</pre>\n'
        f"<h1>Welcome to {n}</h1>\n"
        + _p(
            (f"{n} is an independent lumber yard and building-supply store in {_TOWN}. We sell framing lumber, "
            "sheet goods, roofing, siding, doors, windows, paint and a full hardware counter, and we deliver to job "
            "sites across the county. Homeowners and contractors both shop here, and the staff treat a single box of "
            "screws with the same attention as a truckload of studs."),
            ("Whether you are framing a house, patching a fence, or looking for the right hinge for a stubborn gate, "
            "start at the counter. Someone there has probably solved your problem before, and if not, the estimator "
            "can work through it with you from your measurements."),
            ("We keep our stock covered and off the ground, cut to length while you wait, and load what you buy. For "
            "bigger orders, ask for a materials quote, and we will price it by room or by wall and arrange delivery "
            "on the flatbed or boom truck."),
        )
        + "\n<h2>Quick links</h2>\n"
        + _cards([
            ("/request", "Request a materials quote", "Send us a list or a sketch and an estimator will price it."),
            ("/services/delivery", "Delivery and drop-off", "Scheduled windows, with a call from the driver before arrival."),
            ("/services/lumber-and-sheet-goods", "Lumber and sheet goods", "Framing, treated stock, plywood and drywall."),
            ("/login", "Trade accounts", "Sign in to see statements, job names and standing rates."),
        ])
        + "\n<h2>Hours at a glance</h2>\n"
        + _hours_table()
        + _p(f'Find us at {esc(_addr())}. The full <a href="/visit">visit page</a> has directions, the loading area '
             "and what to bring for pickup.")
        + "\n<h2>From the yard</h2>\n"
        + _p('<a href="/news/new-metal-roofing-line">New ribbed metal roofing, cut to your length</a>: we now stock '
             "steel panels in four colours with the trim and fasteners to match. "
             '<a href="/news">Read more yard news</a>.')
    ))

    pages["/about"] = Page("About us", (
        f"<h1>About {n}</h1>\n"
        + _p(
            (f"{n} began as a two-bay lumber shed beside the old mill race in {_TOWN}, selling rough-sawn boards to "
            "the farms and workshops nearby. Over the decades the shed grew into a covered yard, a hardware counter, a "
            "millwork room and a small fleet of trucks, but it has always been owned and run by people who live in "
            "the same town as the customers."),
            ("We are independent, which means that decisions about what to stock are made at the counter rather than "
            "in an office far away. If three contractors ask for the same fitting, it is on the shelf the next "
            "week. If a product keeps coming back with complaints, it is gone the week after."),
            ("Our business is simple: sell good material at a fair price, cut it and load it properly, and deliver "
            "it where and when we said we would. We value straight lumber, accurate counts and plain answers, and "
            "we would rather lose a sale than send you home with the wrong part."),
            ("We try to be a good neighbour as well. Offcuts go to the school shop programme, leftover paint "
            "is collected for disposal once a month, and our Saturday workshops are free. The yard crew is "
            'trained in safe loading and lifting, and we ask every visitor to follow the marked walkways.'),
            ('Meet the people behind the counter on the <a href="/team">team page</a>, or see everything we sell '
            'under <a href="/services">departments</a>.'),
        )
    ))

    team_cards = "".join(
        f'<li class="card"><h3>{esc(nm)}</h3><p class="muted">{role}</p><p>{bio}</p></li>' for nm, role, bio in _PEOPLE)
    pages["/team"] = Page("Our team", (
        "<h1>Our team</h1>\n"
        + _p(f"The staff of {n} come from carpentry, roofing, painting and trucking. Most have been here for years, "
             "and all of them will tell you honestly what a job needs. Here are the people you are most likely to "
             "meet or speak to.")
        + f'\n<ul class="cards">{team_cards}</ul>\n'
        + _p(f'To reach any of them, call the counter on {_PHONE} or write to <a href="mailto:{mail}">{mail}</a>. '
             'The yard is also hiring from time to time; see <a href="/careers">careers</a>.')
    ))

    svc_cards = "".join(
        f'<li class="card">{_icon(ic)}<h3><a href="/services/{slug}">{t}</a></h3><p>{s}</p></li>'
        for slug, (t, ic, s, _b, _l) in _SERVICES.items())
    pages["/services"] = Page("Departments", (
        "<h1>Departments and services</h1>\n"
        + _p((f"{n} is organised into six departments, each with its own area of the yard and its own staff. "
             "The lumber shed and the saw station are at the back, the hardware counter and paint desk are inside "
             "at the front, and the millwork room with doors and windows is in the east wing. Delivery is run from "
             "the dispatch office beside the loading area."),
             ("Choose a department below for what we carry and how we work. If you cannot tell which one handles "
             "your job, ask at the counter and someone will take you there."))
        + f'\n<ul class="cards">{svc_cards}</ul>\n'
        + _p('For a priced list of materials, <a href="/request">request a quote</a>. Trade customers can '
             '<a href="/login">sign in</a> to their account.')
    ))
    for slug, (t, _ic, s, body, bullets) in _SERVICES.items():
        pages[f"/services/{slug}"] = Page(t, (
            f"<h1>{t}</h1>\n" + f'<p class="muted">{s}</p>\n' + _p(*body) + "\n<h2>At a glance</h2>\n" + _ul(bullets)
            + _p(f'Questions? Call the counter on {_PHONE} or <a href="/contact">send us a message</a>. '
                 'Ready to order? <a href="/request">Request a materials quote</a>.')
            + '\n<p><a href="/services">Back to all departments</a></p>'))

    pages["/visit"] = Page("Visit the yard", (
        "<h1>Visit the yard</h1>\n"
        + f"<h2>Address</h2>\n<p>{esc(_addr())}</p>\n"
        + "<h2>Hours</h2>\n" + _hours_table()
        + "\n<h2>Directions</h2>\n"
        + _p((f"{n} is on Millrace Road, a short drive from the centre of {_TOWN}. From the town square, head east on "
             "Main Street for about a mile, cross the iron bridge, and turn right at the grain elevator onto Millrace "
             "Road. The yard entrance is the second gate on the left, marked by a tall stack of timbers. There is "
             "room for cars and trailers in the front lot."),
             ("Coming from the highway, take the Fennick exit, turn toward town, and follow the signs for the industrial "
             "park. Millrace Road is the first right after the railway crossing."))
        + "\n<h2>The loading area</h2>\n"
        + _p("Customers who are picking up lumber, sheet goods or other heavy material should use the loading area "
             "on the north side of the lumber shed, not the front lot. Pull in, park where the yard crew directs, "
             "and give your name at the window. Please stay in the marked walkways, wear closed-toe shoes, and keep "
             "children with you. A forklift and a loader work in this area all day, so watch for backing trucks.")
        + "\n<h2>What to bring for pickup</h2>\n"
        + _ul(["Your quote or order number, if you have one", "A photo ID for account or rental pickups",
               "Straps, rope or tie-downs and a tarp for the load",
               "Gloves and eye protection if you are loading yourself", "Measurements for anything you want cut"])
        + "\n<h2>Payment methods</h2>\n"
        + _p("We accept cash, cheque, and debit and credit cards at the counter. Trade accounts are billed monthly "
             "and can pay by cheque or bank transfer. Special orders require a deposit. A receipt is "
             "required for any return.")
    ))

    news_items = "".join(
        f'<li class="card"><h3><a href="/news/{slug}">{t}</a></h3><p class="muted">{d}</p><p>{s}</p></li>'
        for slug, (t, d, s, _b) in _NEWS.items())
    pages["/news"] = Page("Yard news", (
        "<h1>Yard news</h1>\n"
        + _p(f"Announcements from {n}: hours, new products, workshops and events. We post here before we put up a "
             "sign at the counter, so check back before a busy season.")
        + f'\n<ul class="cards">{news_items}</ul>\n'
        + _p("Older announcements are available at the counter on request. If you want a note when a new post goes up, "
             f'ask the counter to add your name to the mailing list, or write to <a href="mailto:{mail}">{mail}</a>.')
    ))
    for slug, (t, d, s, body) in _NEWS.items():
        pages[f"/news/{slug}"] = Page(t, (
            f"<h1>{t}</h1>\n" + f'<p class="muted">Posted {d}</p>\n' + f"<p><strong>{s}</strong></p>\n" + _p(*body)
            + '\n<p><a href="/news">Back to yard news</a></p>'))

    faq_items = "".join(f"<h2>{q}</h2>\n<p>{a}</p>\n" for q, a in _FAQ)
    pages["/faq"] = Page("Frequently asked questions", (
        "<h1>Frequently asked questions</h1>\n"
        + _p("These are the questions we hear most at the counter. If yours is not here, call or send a message and "
             "we will answer it, and we may add it to the list.")
        + "\n" + faq_items
        + _p('More help: <a href="/contact">contact us</a> or see the <a href="/visit">visit page</a> for hours and '
             "directions.")
    ))

    pages["/request"] = Page("Request a materials quote", (
        "<h1>Request a materials quote</h1>\n"
        + _p("Tell us what you are building and what you need, and an estimator will price it. A short list works; "
             "so does a sketch with measurements. Quotes are usually ready the next business day. If your job is "
             "urgent, call the counter instead.")
        + "\n" + _form("/request", [
            _field("Your name", "name", required=True),
            _field("E-mail address", "email", "email", True),
            _field("Phone", "phone", "tel"),
            _field("Company or job name", "company"),
            '<label>Need it by<input name="needed_by" type="date"></label>',
            ('<label>Pickup or delivery<select name="fulfilment"><option value="pickup">Pickup at the yard</option>'
            '<option value="delivery">Delivery to a job site</option></select></label>'),
            '<label>Delivery address (if delivering)<input name="address" type="text"></label>',
            '<label>What do you need?<textarea name="message" rows="6" required></textarea></label>',
        ], "Send quote request")
        + _p(("An estimator will get back to you within one business day. Quote requests are for pricing only and "
             "do not commit you to buy anything."),
             ("Helpful details include the size of the building or room, the lengths and counts you already know, "
             "the species or grade of lumber you prefer, and whether you would like the material cut or bundled by "
             "wall. For roofing and siding, add the roof pitch and the wall heights. If you have a trade account, "
             "put the job name in the company field and the quote will be filed under it."))
    ))

    pages["/login"] = Page("Trade account sign-in", _login_main(n))

    pages["/forgot-password"] = Page("Forgot password", (
        "<h1>Forgot your password?</h1>\n"
        + _p("Enter the e-mail address on your trade account and we will send a link to choose a new password. "
             "For safety, we show the same reply whether or not the address is on file. The link works once and expires "
             "after a short time.")
        + "\n" + _form("/forgot-password", [_field("E-mail address", "email", "email", True)], "Send reset link")
        + _p('Remembered it? <a href="/login">Back to sign-in</a>. Need help? Call the counter on '
             f'{_PHONE} during business hours.')
    ))

    pages["/contact"] = Page("Contact us", (
        "<h1>Contact us</h1>\n"
        + _p(f"The quickest way to reach {n} is by phone at the counter. For longer questions, use the form below or "
             "write to us by e-mail. We answer messages within one business day.")
        + "\n<h2>Phone and e-mail</h2>\n"
        + _ul([f"Counter and hardware: {_PHONE}", f"Direct counter line: {_COUNTER}",
               f"Delivery dispatch: {_DISPATCH}", f"Fax: {_FAX_LINE}",
               f'Orders and quotes: <a href="mailto:{mail}">{mail}</a>',
               f'Accounts: <a href="mailto:accounts@{domain}">accounts@{domain}</a>'])
        + f"\n<h2>Address</h2>\n<p>{esc(_addr())}</p>\n"
        + _p(("Visitors are welcome during opening hours; the counter is at the front of the building and the loading "
             "area is around the north side. For directions, parking and what to bring for pickup, see the "
             '<a href="/visit">visit page</a>. For a priced list of materials, the '
             '<a href="/request">quote request form</a> reaches the estimator directly.'),
             ("Messages sent from the form below go to the counter staff, who will pass them to the right "
             "department. Please do not send payment details by e-mail or through the form; we will ask for those "
             "in person or by phone when an order is confirmed."))
        + "\n<h2>Send a message</h2>\n"
        + _form("/contact", [
            _field("Your name", "name", required=True),
            _field("E-mail address", "email", "email", True),
            ('<label>Topic<select name="topic"><option>General question</option><option>Delivery</option>'
            '<option>Trade account</option><option>An order I placed</option></select></label>'),
            '<label>Message<textarea name="message" rows="6" required></textarea></label>',
        ], "Send message")
    ))

    pages["/careers"] = Page("Careers", (
        "<h1>Careers at the yard</h1>\n"
        + _p((f"{n} hires a few people each year, mostly in spring when the building season begins. We look for "
             "reliable, careful people who are comfortable with physical work and happy to learn, and we will teach "
             "the rest. Previous experience in a yard, on a crew, or behind a counter helps but is not required."),
             ("Positions come up in the yard crew, at the hardware counter, at the paint desk and in delivery. "
             "Drivers need a clean licence record and, for the boom truck, a commercial licence or the willingness to "
             "train for one. Yard crew roles involve lifting, so please be sure that you can do it safely."),
             ("We offer fair pay, steady hours, paid training on the forklift and the saw, a staff discount, "
             "and a boot allowance each year. Our schedule is built around the yard's hours, with every other "
             "Saturday off."))
        + "\n<h2>How to apply</h2>\n"
        + _p('Send a short note about yourself and the kind of work you want to '
             f'<a href="mailto:jobs@{domain}">jobs@{domain}</a>, or stop by the counter and ask for the yard manager. '
             "We reply to every application, even if only to say that we have no opening at the moment.")
    ))

    pages["/privacy"] = Page("Privacy", (
        "<h1>Privacy</h1>\n"
        + _p((f"This page explains what {n} does with the information you give us on this site and at the counter. "
             "We keep it short because we collect little."),
             ("When you send a quote request or a message, we use your name, e-mail address and the details you "
             "write only to answer you and to prepare the quote. We do not sell or rent contact details to anyone. "
             "Trade-account records, including job names and invoices, are kept for the period the law requires for "
             "business accounts and are used only to run the account."),
             ("This site uses a small amount of script to disable a button while a form is sending and to show "
             "the year in the footer. It does not display advertisements or load anything from other sites."),
             ("You can ask us what we hold about you, ask us to correct it, or ask us to remove it by writing to "
             f'<a href="mailto:accounts@{domain}">accounts@{domain}</a> or by calling the counter. We will reply '
             "within a reasonable time and tell you plainly if we cannot remove something we are required to keep."))
    ))

    pages["/terms"] = Page("Terms of use", (
        "<h1>Terms of use</h1>\n"
        + _p((f"These terms cover your use of the {n} web site. By using the site you agree to them. Terms for "
             "purchases, accounts and delivery are given on your quote, invoice or account application."),
             ("Prices, stock and lead times shown or described on this site are for general guidance and may "
             "change. A quote is an offer to supply the listed material at the stated price for the stated period. "
             "An order is complete only when the counter or the estimator confirms it."),
             ("Please use the forms for their intended purpose. Do not send messages that are abusive, misleading, or "
             "meant to disrupt the service. We may close a trade account that is misused or that stays unpaid "
             "past the terms on the invoice."),
             ("Content on this site, including text and drawings, belongs to the yard and may not be copied for sale "
             "without permission. We do our best to keep the site accurate and available but do not promise it will "
             "always be so. Our liability is limited to the extent the law allows."))
    ))

    pages["/accessibility"] = Page("Accessibility", (
        "<h1>Accessibility</h1>\n"
        + _p((f"{n} wants everyone to be able to use this site and to shop at the yard. The site uses plain "
             "headings, labelled form fields, a skip link at the top of each page, and colours chosen to be "
             "readable. It works without scripts and can be enlarged with your browser's zoom."),
             ("At the yard, the front lot has marked spaces near the entrance, and the hardware counter and paint "
             "desk are on one level with no steps. The loading area is a rough surface and busy with trucks, so if "
             "you cannot walk it easily, call ahead and the crew will bring the material to your car."),
             ("If you find something on this site hard to use, or need information in another form, such as large "
             f'print, tell us. Write to <a href="mailto:{mail}">{mail}</a> or call the counter on {_PHONE}. '
             "We will try to fix the problem and let you know when it is done."))
    ))
    return pages


def pages(name: str, domain: str) -> dict[str, Page]:
    return _build(name, domain)


_WORD = re.compile(r"[a-z0-9]+")


def _plain(html_text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html_text)).strip()


def search(name: str, domain: str, query: str) -> Page:
    q = query.strip()
    words = _WORD.findall(q.lower())
    hits: list[tuple[int, str, Page]] = []
    if words:
        for path, page in _build(name, domain).items():
            title = page.title.lower()
            text = _plain(page.main).lower()
            if all(w in title or w in text for w in words):
                score = sum((3 if w in title else 0) + 1 for w in words)
                hits.append((score, path, page))
    hits.sort(key=lambda h: (-h[0], h[1]))
    head = "<h1>Search results</h1>\n"
    if not hits:
        return Page("Search", head + f"<p>No results for <strong>{esc(q)}</strong>.</p>\n"
                    + _p('Try a simpler word, or browse the <a href="/services">departments</a>. You can also call '
                         f"the counter on {_PHONE}."))
    items = []
    for _s, path, page in hits[:8]:
        snippet = esc(_plain(page.main)[:160].rsplit(" ", 1)[0]) + "..."
        items.append(f'<li class="card"><h3><a href="{path}">{esc(page.title)}</a></h3>'
                     f'<p class="muted">{snippet}</p></li>')
    return Page("Search", head + f"<p>{len(hits)} result(s) for <strong>{esc(q)}</strong>.</p>\n"
                f'<ul class="cards">{"".join(items)}</ul>')


def submit(name: str, domain: str, path: str, fields: dict[str, str]) -> Page | None:
    n = esc(name)
    if path == "/request":
        return Page("Quote request received", (
            "<h1>Thank you</h1>\n"
            + _p((f"We have your request for a materials quote at {n}. An estimator will get back to you within one "
                 "business day, by e-mail or phone, with a price and the earliest pickup or delivery date."),
                 (f"If your job is urgent, call the counter on {_PHONE}. Nothing is ordered until you confirm "
                 "the quote."))
            + '\n<p><a href="/">Back to the home page</a></p>'))
    if path == "/contact":
        return Page("Message received", (
            "<h1>Message received</h1>\n"
            + _p(f"Thank you for writing to {n}. Someone from the yard will reply within one business day. For "
                 f"anything that cannot wait, call the counter on {_PHONE}.")
            + '\n<p><a href="/">Back to the home page</a></p>'))
    if path == "/forgot-password":
        return Page("Check your e-mail", (
            "<h1>Check your e-mail</h1>\n"
            + _p(("If an account exists for that address, we've sent a link to choose a new password. It may take a "
                 "few minutes to arrive; check your junk folder as well."),
                 f"Still stuck? Call the counter on {_PHONE} during business hours.")
            + '\n<p><a href="/login">Back to sign-in</a></p>'))
    return None


def login_failed(name: str, domain: str) -> Page:
    return Page("Trade account sign-in", _login_main(esc(name), failed=True))


def footer(name: str, domain: str) -> str:
    return (
        f"<p><strong>{esc(name)}</strong><br>{esc(_addr())}<br>Counter {_PHONE} · Dispatch {_DISPATCH}<br>"
        f'<a href="mailto:orders@{domain}">orders@{domain}</a></p>'
        "<p>Mon to Fri 6:30 am to 6:30 pm · Sat 7:00 am to 3:00 pm · Closed Sunday</p>"
    )
