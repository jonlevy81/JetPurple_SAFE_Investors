"""JetPurple Investor Portal — confidential SAFE data room.
Email-authorized access, 3-hour viewing window, login notifications,
per-section time analytics, admin dashboard. fly peacefully."""
import base64, hashlib, hmac, json, os, secrets, sqlite3, threading, time, urllib.request
from fastapi import FastAPI, Request, Depends, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel
from fastapi.staticfiles import StaticFiles

app = FastAPI(title="JetPurple Investor Portal")
if os.path.isdir("assets"):
    app.mount("/assets", StaticFiles(directory="assets"), name="assets")
security = HTTPBasic()
SECRET = os.environ.get("SECRET_KEY", secrets.token_hex(32))
WINDOW_HOURS = float(os.environ.get("WINDOW_HOURS", "3"))
DB = os.environ.get("DB_PATH", "portal.db")

def db():
    c = sqlite3.connect(DB); c.execute("PRAGMA journal_mode=WAL"); return c
with db() as c:
    c.execute("CREATE TABLE IF NOT EXISTS sessions(email TEXT PRIMARY KEY, first_login REAL, last_seen REAL)")
    c.execute("CREATE TABLE IF NOT EXISTS events(ts REAL, email TEXT, kind TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS section_time(email TEXT, section TEXT, seconds REAL, PRIMARY KEY(email, section))")

def investors():
    """AUTHORIZED_INVESTORS='alice@x.com:CODE1, bob@y.com:CODE2'"""
    out = {}
    for pair in os.environ.get("AUTHORIZED_INVESTORS", "").split(","):
        if ":" in pair:
            e, code = pair.strip().split(":", 1)
            out[e.strip().lower()] = code.strip()
    return out

def sign(email):
    payload = base64.urlsafe_b64encode(json.dumps({"e": email}).encode()).decode()
    sig = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"

def verify(token):
    try:
        payload, sig = token.split(".")
        if not hmac.compare_digest(sig, hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()):
            return None
        return json.loads(base64.urlsafe_b64decode(payload))["e"]
    except Exception:
        return None

def notify(text):
    url = os.environ.get("NOTIFY_WEBHOOK", "")
    if not url: return
    def _post():
        try:
            req = urllib.request.Request(url, data=json.dumps({"text": text, "content": text}).encode(),
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=6)
        except Exception: pass
    threading.Thread(target=_post, daemon=True).start()

def window_state(email):
    with db() as c:
        row = c.execute("SELECT first_login FROM sessions WHERE email=?", (email,)).fetchone()
    if not row: return None, WINDOW_HOURS * 3600
    remaining = row[0] + WINDOW_HOURS * 3600 - time.time()
    return row[0], remaining

class LoginReq(BaseModel):
    email: str; code: str

@app.post("/api/login")
async def login(req: LoginReq):
    email = req.email.strip().lower()
    auth = investors()
    if email not in auth or not hmac.compare_digest(auth[email], req.code.strip()):
        with db() as c: c.execute("INSERT INTO events VALUES(?,?,?)", (time.time(), email, "denied"))
        raise HTTPException(401, "This email is not authorized, or the access code is incorrect.")
    first, remaining = window_state(email)
    now = time.time()
    with db() as c:
        if first is None:
            c.execute("INSERT INTO sessions VALUES(?,?,?)", (email, now, now))
            remaining = WINDOW_HOURS * 3600
        if remaining <= 0:
            c.execute("INSERT INTO events VALUES(?,?,?)", (now, email, "expired_attempt"))
            raise HTTPException(403, "Your viewing window has closed. Contact JetPurple IR for renewed access.")
        c.execute("INSERT INTO events VALUES(?,?,?)", (now, email, "login"))
        c.execute("UPDATE sessions SET last_seen=? WHERE email=?", (now, email))
    notify(f"JetPurple portal: {email} logged in. {remaining/60:.0f} min remaining in window.")
    resp = JSONResponse({"ok": True})
    resp.set_cookie("jp_session", sign(email), httponly=True, max_age=int(WINDOW_HOURS*3600), samesite="lax")
    return resp

def current_investor(request: Request):
    email = verify(request.cookies.get("jp_session", ""))
    if not email: return None, 0
    _, remaining = window_state(email)
    return email, remaining

class TrackReq(BaseModel):
    section: str; seconds: float

@app.post("/api/track")
async def track(req: TrackReq, request: Request):
    email, remaining = current_investor(request)
    if not email or remaining <= 0: return {"ok": False}
    sec = req.section[:40]; s = max(0, min(req.seconds, 120))
    with db() as c:
        c.execute("INSERT INTO section_time VALUES(?,?,?) ON CONFLICT(email,section) DO UPDATE SET seconds=seconds+?",
                  (email, sec, s, s))
        c.execute("UPDATE sessions SET last_seen=? WHERE email=?", (time.time(), email))
    return {"ok": True}

def admin_auth(c: HTTPBasicCredentials = Depends(security)):
    pw = os.environ.get("ADMIN_PASSWORD", "")
    if not pw or not (secrets.compare_digest(c.username, "admin") and secrets.compare_digest(c.password, pw)):
        raise HTTPException(401, "Admin login required", headers={"WWW-Authenticate": "Basic"})

@app.get("/admin", response_class=HTMLResponse)
async def admin(_=Depends(admin_auth)):
    with db() as c:
        sessions = c.execute("SELECT email, first_login, last_seen FROM sessions ORDER BY first_login DESC").fetchall()
        times = c.execute("SELECT email, section, seconds FROM section_time").fetchall()
        events = c.execute("SELECT ts, email, kind FROM events ORDER BY ts DESC LIMIT 60").fetchall()
    per = {}
    for e, s, sec in times: per.setdefault(e, {})[s] = sec
    fmt = lambda t: time.strftime("%b %d %H:%M", time.localtime(t))
    rows = ""
    for e, fl, ls in sessions:
        rem = max(0, fl + WINDOW_HOURS*3600 - time.time())
        tt = sum(per.get(e, {}).values())
        breakdown = " · ".join(f"{k} {v/60:.1f}m" for k, v in sorted(per.get(e, {}).items(), key=lambda x: -x[1]))
        rows += f"<tr><td>{e}</td><td>{fmt(fl)}</td><td>{fmt(ls)}</td><td>{rem/60:.0f} min</td><td>{tt/60:.1f} min</td><td>{breakdown or '—'}</td></tr>"
    ev = "".join(f"<tr><td>{fmt(t)}</td><td>{e}</td><td>{k}</td></tr>" for t, e, k in events)
    return f"""<html><head><title>JetPurple IR Admin</title><style>
    body{{font-family:-apple-system,Inter,sans-serif;background:#140A1F;color:#F0EAF7;padding:30px;max-width:1100px;margin:auto}}
    h1{{font-style:italic}} h1 span{{color:#9B4DE0}} table{{width:100%;border-collapse:collapse;margin:18px 0;font-size:13px}}
    th,td{{text-align:left;padding:8px;border-bottom:1px solid #33204E}} th{{color:#9C8FB3;text-transform:uppercase;font-size:10px;letter-spacing:.15em}}
    </style></head><body><h1><span>Jet</span>Purple — Investor Portal Admin</h1>
    <h3>Investor sessions ({WINDOW_HOURS:.0f}h window each)</h3>
    <table><tr><th>Email</th><th>First login</th><th>Last seen</th><th>Window left</th><th>Total time</th><th>Time per section</th></tr>{rows or '<tr><td colspan=6>No logins yet</td></tr>'}</table>
    <h3>Recent events</h3><table><tr><th>Time</th><th>Email</th><th>Event</th></tr>{ev}</table>
    <p style="color:#9C8FB3;font-size:12px">Tip: set NOTIFY_WEBHOOK (Slack/Zapier webhook URL) to get pinged on every login.</p></body></html>"""

NEWS = [
    ("US airlines chase profits in premium cabins, deepening a fare-class divide", "AP via ABC News · Jul 2026", "https://abcnews.com/Business/wireStory/us-airlines-chase-profits-premium-cabins-deepening-fare-134537894"),
    ("The Premium Arms Race: Delta leads, United is gaining fast", "Skift · Jan 23 2026", "https://skift.com/2026/01/23/the-premium-arms-race-delta-leads-united-is-gaining-fast/"),
    ("Airlines' $20 billion premium business-class investment: the suite wars", "Travel Tourister · 2026", "https://www.traveltourister.com/news/airlines-20-billion-premium-business-class-investment-2026-singapore-united-suite-wars/"),
    ("Coming soon: United's ultraluxe Polaris product — weeks away", "The Points Guy · Jan 21 2026", None),
    ("Air travel is becoming more luxurious for some, more miserable for others", "Scripps News", "https://www.scrippsnews.com/life/travel/air-travel-is-becoming-more-luxurious-for-some-more-miserable-for-others"),
    ("Airlines' arms race: carriers unveil upgraded luxury suites", "Fox Business · Jun 2025", "https://www.foxbusiness.com/lifestyle/airlines-arms-race-unveil-upgraded-luxury-suites"),
    ("Why airlines are pouring billions into premium cabins", "USA Today · Sep 2025", "https://www.usatoday.com/story/travel/columnist/2025/09/24/airline-premium-cabin-investments/85821919007/"),
    ("American Airlines ramps up premium upgrades to regain ground on Delta, United", "Reuters · Dec 2025", None),
    ("Delta Air Lines bets its future on the affluent flyer", "Live and Let's Fly · Oct 2025", None),
    ("Luxury goods are out, but luxury travel is in", "The Economist · Oct 2025", None),
    ("US airlines chase profits in premium cabins", "DRG News · Jul 2026", "https://drgnews.com/2026/07/07/us-airlines-chase-profits-in-premium-cabins-deepening-a-fare-class-divide-on-flights/"),
]
news_html = "".join(
    (f'<a class="news" href="{u}" target="_blank" rel="noopener"><span>{t}</span><em>{s} →</em></a>' if u
     else f'<div class="news"><span>{t}</span><em>{s}</em></div>')
    for t, s, u in NEWS)

LOGIN_HTML = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>JetPurple — Private Access</title><style>
@import url('https://fonts.googleapis.com/css2?family=Playfair+Display:ital,wght@0,400;0,600;1,500&family=Inter:wght@300;400;500&display=swap');
body{margin:0;background:#140A1F;color:#F0EAF7;font-family:Inter,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh}
.card{max-width:430px;padding:48px 40px;text-align:center}
h1{font-family:'Playfair Display',serif;font-style:italic;font-weight:600;font-size:38px;margin:0}h1 span{color:#9B4DE0}
.tag{font-size:11px;letter-spacing:.28em;text-transform:uppercase;color:#C9A6F0;margin:10px 0 34px}
input{width:100%;box-sizing:border-box;background:transparent;border:1px solid #33204E;color:#F0EAF7;border-radius:6px;padding:13px;margin:6px 0;font-size:14px;text-align:center}
button{width:100%;background:#7B2FBE;color:#fff;border:none;border-radius:6px;padding:14px;font-size:14px;letter-spacing:.1em;cursor:pointer;margin-top:14px;text-transform:uppercase}
.fine{font-size:10.5px;color:#9C8FB3;line-height:1.7;margin-top:30px;text-align:justify}
.err{color:#D96A6A;font-size:13px;min-height:18px;margin-top:10px}</style></head><body>
<div class="card"><h1><span>Jet</span>Purple</h1><div class="tag">Highly Confidential · By Invitation Only</div>
<input id=e type=email placeholder="Authorized email address"><input id=c type=password placeholder="Access code">
<button onclick="go()">Enter the Data Room</button><div class="err" id=err></div>
<div class="fine">HIGHLY CONFIDENTIAL — DO NOT DISTRIBUTE. Access is limited to invited persons and expires three hours after first entry. This site is for "accredited investors" (Rule 501(a)) evaluating JetPurple Corporation and does not constitute an offer to sell or a solicitation of an offer to buy securities. Activity on this site is logged. © 2026 JetPurple Corporation.</div></div>
<script>async function go(){err.textContent='';try{const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:e.value,code:c.value})});const d=await r.json();if(!r.ok)throw new Error(d.detail||'Access denied');location='/site'}catch(x){err.textContent=x.message}}
c.addEventListener('keydown',ev=>{if(ev.key==='Enter')go()})</script></body></html>"""

SITE_TOP = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>JetPurple — Investor Data Room</title><style>
@import url('https://fonts.googleapis.com/css2?family=Playfair+Display:ital,wght@0,400;0,600;1,500;1,600&family=Inter:wght@300;400;500;600&display=swap');
:root{
 /* flypurple.com palette — swap exact hexes here if brand book differs */
 --purple:#9B4DE6;   /* primary brand purple */
 --bright:#B78CFF;   /* luminous accent */
 --ink:#F2EDFA;      /* body text on dark */
 --soft:#A79BC4;     /* muted lavender text */
 --ivory:#0F0A1E;    /* page background (deep night purple) */
 --line:#2B1E45;     /* hairlines */
 --panel:#171030;    /* card background */
}
*{box-sizing:border-box}body{margin:0;background:var(--ivory);color:var(--ink);font-family:Inter,sans-serif;font-weight:300;line-height:1.75}
.bar{position:fixed;top:0;left:0;right:0;background:#140A1FEE;color:#F0EAF7;display:flex;justify-content:space-between;align-items:center;padding:12px 28px;font-size:12px;z-index:9;backdrop-filter:blur(6px)}
.bar b{font-family:'Playfair Display',serif;font-style:italic;font-size:20px;font-weight:600}.bar b span{color:var(--bright)}
.bar .win{color:#C9A6F0;letter-spacing:.08em}
section{max-width:880px;margin:auto;padding:110px 28px 40px}
h2{font-family:'Playfair Display',serif;font-weight:600;font-size:44px;line-height:1.15;margin:0 0 8px}
.kicker{font-size:11px;letter-spacing:.3em;text-transform:uppercase;color:var(--purple);margin-bottom:18px}
.lede{font-size:19px;font-family:'Playfair Display',serif;font-style:italic;color:var(--soft);margin-bottom:26px}
p{margin:0 0 16px;max-width:70ch}
.hero{min-height:88vh;display:flex;flex-direction:column;justify-content:center;text-align:center}
.hero h2{font-size:64px}.hero .lede{font-size:22px;margin:16px auto}
.rule{width:54px;height:2px;background:var(--purple);margin:26px auto}
.news{display:flex;justify-content:space-between;gap:16px;align-items:baseline;border-bottom:1px solid var(--line);padding:15px 0;text-decoration:none;color:var(--ink)}
.news span{font-family:'Playfair Display',serif;font-size:21px;line-height:1.3}.news em{font-style:normal;font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--purple);white-space:nowrap}
a.news:hover span{color:var(--bright)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:26px}@media(max-width:700px){.grid{grid-template-columns:1fr}.hero h2{font-size:42px}h2{font-size:34px}}
.panel{border:1px solid var(--line);border-radius:8px;padding:24px;background:var(--panel)}
.panel h4{margin:0 0 8px;font-size:11px;letter-spacing:.24em;text-transform:uppercase;color:var(--purple)}
table{width:100%;border-collapse:collapse;font-size:13.5px;margin:14px 0}
td,th{padding:9px 6px;border-bottom:1px solid var(--line);text-align:right}td:first-child,th:first-child{text-align:left}
th{font-size:10px;letter-spacing:.18em;text-transform:uppercase;color:var(--soft);font-weight:500}
.big{font-family:'Playfair Display',serif;font-size:44px;font-weight:600;color:var(--purple)}
.dark{background:#0A0616;color:#F0EAF7;max-width:none;padding:110px 0 90px}
.dark .inner{max-width:880px;margin:auto;padding:0 28px}
.dark h2,.dark .lede{color:#F0EAF7}.dark .lede{color:#C9A6F0}
.pass{border:1px solid #4B2F73;border-radius:10px;padding:34px;background:linear-gradient(160deg,#1E1230,#2A1745);margin-top:26px}
.fine{font-size:10.5px;color:var(--soft);line-height:1.8;border-top:1px solid var(--line);margin-top:50px;padding-top:22px;text-align:justify}
.cta{display:inline-block;background:var(--purple);color:#fff;padding:15px 34px;border-radius:6px;text-decoration:none;font-size:13px;letter-spacing:.14em;text-transform:uppercase;margin-top:18px}
.timeline{border-left:2px solid var(--line);padding-left:24px}.timeline div{margin-bottom:16px}
.gal{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:26px}
.gal figure{margin:0}.gal img{width:100%;border-radius:8px;border:1px solid var(--line);display:block}
.gal figcaption{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--soft);margin-top:7px}
.gal .wide{grid-column:1/-1}@media(max-width:700px){.gal{grid-template-columns:1fr}}
.timeline b{color:var(--purple);font-weight:600;margin-right:10px;font-family:'Playfair Display',serif;font-size:19px}
</style></head><body>
<div class="bar"><b><span>Jet</span>Purple · Investor Data Room</b><span class="win">Confidential — window closes in <span id=cd>—</span></span></div>
"""

SITE_BODY = """
<section class="hero" data-sec="hero">
 <div class="kicker">Highly Confidential · 2026-1 SAFE · By Invitation</div>
 <h2>Aviation's premium era<br>has arrived. JetPurple was<br>built for it.</h2>
 <div class="rule"></div>
 <div class="lede">A luxury airline integrated with private-jet feeders and door-to-door ground transport 🪄 — hard aviation assets, venture-stage entry. fly peacefully ✌</div>
</section>

<section data-sec="arms-race">
 <div class="kicker">The Premium Arms Race — In the News</div>
 <h2>Every major airline is racing to upgrade the front of the plane.</h2>
 <div class="lede">Across the aviation industry, premium cabins are outgrowing economy and private-jet demand keeps booming. The coverage below is the market speaking for itself.</div>
 __NEWS__
 <p style="margin-top:22px;font-size:13px;color:var(--soft)">Delta's premium sections now occupy roughly 30% of its seats versus ~10% two decades ago, with premium ticket revenue expected to exceed main-cabin revenue by 2027 (company statements in press coverage above). Third-party articles are provided for reference and are not endorsements of this offering.</p>
</section>

<section data-sec="door2door">
 <div class="kicker">The Product 🪄</div>
 <h2>One ticket. Door to door.</h2>
 <div class="lede">The world's first all-suites airline — seamlessly integrated with private-jet and helicopter feeders and plane-side ground transportation.</div>
 <div class="grid">
  <div class="panel"><h4>The Cabin</h4><p style="font-size:14px">First & Business suites only, full privacy doors, lie-flat beds — the lowest seating density in the airline industry, designed by SeymourPowell. Arrive 15–30 minutes before departure at private terminals (BUR Hangar 25 · EWR · London Biggin Hill).</p></div>
  <div class="panel"><h4>The Integration</h4><p style="font-size:14px">Private-jet and helicopter feeder legs plus a plane-side luxury ground fleet close the journey from the guest's front door to the destination door — coordinated end-to-end by JetPurple's AI operations platform. LA–London flies via NYC with a complimentary layover of up to 3 days.</p></div>
 </div>
</section>

<section data-sec="cabin">
 <div class="kicker">Cabin Innovation</div>
 <h2>The hourglass aisle.<br>A cabin no airline has built.</h2>
 <div class="lede">The world's first all-suites airline cabin — designed by SeymourPowell, completed by Citadel Completions — with an innovative mixed First and Business class layout woven along a serpentine "hourglass" aisle that trades wasted corridor for living space.</div>
 <div class="grid">
  <div class="panel"><h4>Mixed-Class Hourglass Layout</h4><p style="font-size:14px">First and Business suites interleave along the curving aisle, giving every suite full privacy doors, direct aisle access, and the industry's largest inflight bed and flatscreen — at the lowest seating density flying. Select First suites feature a private in-suite lavatory.</p></div>
  <div class="panel"><h4>Bar, Lounge & Wellness</h4><p style="font-size:14px">Where the hourglass widens, the cabin becomes social: an inflight bar and lounge for guests who want company, and a wellness center for those who don't — treatment space, recovery lighting and rest programming designed around long-haul arrival readiness.</p></div>
 </div>
 <div class="gal">
  <figure class="wide"><img src="/assets/cabin-render.jpg" alt="All-suites cabin render, hourglass aisle"><figcaption>The all-suites cabin — mixed First & Business along the hourglass aisle (SeymourPowell)</figcaption></figure>
  <figure><img src="/assets/cabin-cutaway.jpg" alt="Cabin cutaway"><figcaption>Cutaway — mixed-class suite layout</figcaption></figure>
  <figure><img src="/assets/bar-lounge.jpg" alt="Inflight bar and lounge"><figcaption>The inflight bar & lounge</figcaption></figure>
  <figure><img src="/assets/suite-bed.jpg" alt="First suite with lie-flat bed"><figcaption>First suite — the industry's largest inflight bed</figcaption></figure>
  <figure><img src="/assets/suite-lounge.jpg" alt="Suite lounge with flatscreen"><figcaption>Suite lounge — biggest flatscreen in the sky</figcaption></figure>
  <figure><img src="/assets/suite-rest.jpg" alt="Suite prepared for rest"><figcaption>Turned down for rest</figcaption></figure>
  <figure><img src="/assets/suite-lavatory.jpg" alt="In-suite lavatory" onerror="this.parentElement.style.display='none'"><figcaption>First suite — private in-suite lavatory</figcaption></figure>
 </div>
</section>

<section data-sec="story">
 <div class="kicker">The JetPurple Story</div>
 <h2>Fourteen years of runway behind this takeoff.</h2>
 <div class="lede">From an Essential Air Service launch at Chicago Midway to charter operations at Hollywood Burbank's Hangar 25 — with flight operations by Jet Aviation, a division of General Dynamics.</div>
 <div class="timeline">
  <div><b>2012</b>Scheduled passenger service launches at Chicago Midway (MDW–MBL), backed by the US DOT Essential Air Service program.</div>
  <div><b>2015</b>Charter expansion to Burbank; international charter partnership (Burbank–Shanghai, Seoul, Singapore).</div>
  <div><b>2018</b>Hangar 25 operations established; 5-year flight-operations agreement executed with Jet Aviation (General Dynamics, NYSE: GD).</div>
  <div><b>2026</b>The next chapter: an owned fleet of B737s with the world's first all-suites cabin, flying the highest-traffic premium trunk routes on earth.</div>
 </div>
</section>

<section data-sec="thesis">
 <div class="kicker">The Investment Thesis</div>
 <h2>Venture-stage entry.<br>Industrial-grade assets.</h2>
 <div class="lede">Management's view of why this structure is unusual — statements below reflect management's beliefs and intended structures; see the notice at the foot of this page and consult your own advisors.</div>
 <div class="grid">
  <div class="panel"><h4>Hard Aviation Assets</h4><p style="font-size:14px">The plan is anchored in owned B737 airframes and CFM56 engines — among the most liquid, globally remarketable transportation equipment assets in existence. And unlike buildings, they are mobile: the collateral can fly to its buyer. Management believes aviation equipment offers return drivers distinct from public stocks, bonds and real estate; no asset is immune to market cycles, and portfolio behavior is not guaranteed.</p></div>
  <div class="panel"><h4>Institutional Financing Toolkit</h4><p style="font-size:14px">Aircraft support financing structures that most startups simply cannot access: asset-backed securitizations (ABS) and Enhanced Equipment Trust Certificates (EETC) — the same instruments major airlines and lessors use to fund fleets efficiently. Management intends to use this toolkit as the fleet scales.</p></div>
  <div class="panel"><h4>The SAFE's Position</h4><p style="font-size:14px">The 2026-1 SAFE (10% discount, no valuation cap) is designed to convert to equity in connection with the planned Q4 2026 institutional round and Q1 2027 APO listing — positioning early participants for shares at listing rather than a long private lock. Conversion mechanics, timing and any resale restrictions are governed by the SAFE instrument and applicable securities laws.</p></div>
  <div class="panel"><h4>Tax Attributes</h4><p style="font-size:14px">Management's model applies 100% bonus depreciation to qualifying aircraft capitalization — the kind of accelerated-depreciation profile that aviation structures can offer investors with tax appetite. Availability and benefit depend on structure and each investor's situation; consult your tax advisor.</p></div>
 </div>
</section>

<section data-sec="ecosystem">
 <div class="kicker">Beyond the Airline</div>
 <h2>An AI travel-tech ecosystem wearing wings.</h2>
 <div class="lede">JetPurple is built purple from day one — software, brand and IP designed to compound alongside the fleet.</div>
 <div class="grid">
  <div class="panel"><h4>AI Operations Platform</h4><p style="font-size:14px">A proprietary multi-agent system runs JetPurple's commercial layer: journey orchestration across air and ground legs, per-flight yield management against real economics, and compliance sentinels — with humans approving every safety- and money-critical action. The platform is an asset in its own right, extensible across global luxury travel.</p></div>
  <div class="panel"><h4>Brand & NIL IP Licensing</h4><p style="font-size:14px">The JetPurple™ / fly peacefully™ marks extend into strategic luxury licensing — travel goods (TUMI-produced accessories), eyewear and lifestyle lines — plus name-image-likeness (NIL) and talent partnerships, managed tactically to build the brand ahead of route expansion. A dedicated global luxury licensing campaign is funded in this raise.</p></div>
 </div>
</section>

<section data-sec="revenue">
 <div class="kicker">Revenue Architecture</div>
 <h2>One brand. A constellation<br>of revenue streams.</h2>
 <div class="lede">Institutional investors prize diverse, synergistic revenue — especially streams that demand little capital and cross-promote each other. JetPurple is architected exactly that way: an exclusive yet accessible global luxury travel brand, run on an AI-native operating system.</div>
 <div class="grid">
  <div class="panel"><h4>Suite Revenue</h4><p style="font-size:14px">The core engine: First and Business suite ticket sales on the highest-traffic premium trunk routes, plus private-jet and helicopter feeder legs and charter capacity.</p></div>
  <div class="panel"><h4>Memberships</h4><p style="font-size:14px">Founders' passes today; tiered membership and private-terminal programs at scale — recurring, relationship-based revenue that fills suites and deepens loyalty.</p></div>
  <div class="panel"><h4>Merchandise & Licensed Goods</h4><p style="font-size:14px">Capital-light and high-margin: JetPurple™ travel goods (TUMI-produced accessories), eyewear and lifestyle lines produced under license — royalty streams that require minimal capital expenditure and may carry favorable tax characteristics depending on structure (consult your tax advisor).</p></div>
  <div class="panel"><h4>Brand, NIL & Platform IP</h4><p style="font-size:14px">Strategic licensing of the JetPurple™ / fly peacefully™ marks, NIL and talent partnerships, and the proprietary AI operations platform itself — software built for JetPurple, extensible across global luxury travel.</p></div>
 </div>
 <p style="margin-top:24px;font-size:14px">The flywheel: every stream markets the others. The duffel in the lounge sells the suite; the suite sells the membership; the membership fills the cabin; the AI platform — a high-tech, people-savvy, AI-native economic ecosystem with a single elegant UI/UX — orchestrates all of it door to door. Exclusive in experience, accessible by the ticket.</p>
</section>

<section data-sec="offering">
 <div class="kicker">The Current Offering</div>
 <h2>2026-1 SAFE — <span style="color:var(--purple)">$5,000,000</span></h2>
 <div class="lede">Simple Agreement for Future Equity · 10% discount rate, no cap · ahead of the planned $55M Reg D 506(c)/S-1 syndication in Q4 2026.</div>
 <div class="grid">
  <div class="panel"><h4>Use of Proceeds</h4>
   <table>
    <tr><td>B737-700 purchase deposit (Southwest)</td><td>$1,500,000</td></tr>
    <tr><td>B737 MAX 7 purchase deposit (Boeing)</td><td>$2,400,000</td></tr>
    <tr><td>SG&A</td><td>$750,000</td></tr>
    <tr><td>News media campaign</td><td>$50,000</td></tr>
    <tr><td>Investor relations road show</td><td>$50,000</td></tr>
    <tr><td>Global luxury licensing campaign</td><td>$50,000</td></tr>
    <tr><td>Legal & accounting</td><td>$50,000</td></tr>
    <tr><td>Reserve capital</td><td>$150,000</td></tr>
    <tr><th>Total</th><th>$5,000,000</th></tr>
   </table></div>
  <div class="panel"><h4>Capital Timeline</h4>
   <table>
    <tr><td>Q2 2026 — Pre-IPO / SAFE</td><td>$5M</td></tr>
    <tr><td>Q4 2026 — Institutional 506(c)/S-1</td><td>$55M</td></tr>
    <tr><td>Q1 2027 — APO listing / public secondary</td><td>$275M</td></tr>
   </table>
   <p style="font-size:13px;color:var(--soft)">SAFE participants enter at the earliest point of this sequence, with a 10% discount and no valuation cap.</p></div>
 </div>
</section>

<section data-sec="financials">
 <div class="kicker">Management Projections</div>
 <h2>The plan, in numbers.</h2>
 <div class="lede">Prepared by management; see the forward-looking-statements notice below. Projections are not guarantees of future performance.</div>
 <table>
  <tr><th></th><th>2027</th><th>2028</th><th>2029</th><th>2030</th></tr>
  <tr><td>Revenue (ticket sales only)</td><td>$361.1M</td><td>$599.0M</td><td>$655.1M</td><td>$672.0M</td></tr>
  <tr><td>EBITDA</td><td>$170.5M</td><td>$338.7M</td><td>$391.7M</td><td>$405.9M</td></tr>
  <tr><td>Net income after tax</td><td>$111.4M</td><td>$239.5M</td><td>$282.0M</td><td>$292.1M</td></tr>
 </table>
 <div class="grid" style="margin-top:20px">
  <div class="panel"><h4>Break-even load factors</h4><p class="big">63% / 59%</p><p style="font-size:13px">NY–LA and NY–London respectively — a 40-suite cabin against the two highest-traffic premium routes on earth ($9.5B combined annual premium market).</p></div>
  <div class="panel"><h4>Fleet plan</h4><p class="big">6 + 6</p><p style="font-size:13px">Purchase of six B737-700 airframes with deposits on six more; bespoke all-suites cabin manufacture and installation.</p></div>
 </div>
</section>

<section class="dark" data-sec="membership"><div class="inner">
 <div class="kicker" style="color:#C9A6F0">For 2026-1 SAFE Participants Only</div>
 <h2>Seven lifetime memberships.<br>Never more.</h2>
 <div class="lede">The Route Founders' 💜 Platinum Purple Pass — all-you-can-fly on JetPurple's routes, for life, reserved exclusively for participants in this SAFE.</div>
 <div class="pass">
  <div style="font-family:'Playfair Display',serif;font-style:italic;font-size:30px">Platinum Purple Pass <span style="color:#C9A6F0">· Route Founder</span></div>
  <p style="color:#C9A6F0;font-size:14px;margin-top:10px">Unlimited travel across the JetPurple network · First suite priority · plane-side car service · guest privileges · founder recognition on the inaugural flight. Seven passes exist. When they are claimed, none will ever be issued again.</p>
  <a class="cta" href="mailto:adam@jetpurple.com?subject=JetPurple%202026-1%20SAFE%20—%20Route%20Founder%20Inquiry">Request the SAFE agreement</a>
 </div>
</div></section>

<section data-sec="contact">
 <div class="kicker">Next Step</div>
 <h2>Speak with the founder.</h2>
 <p><b>Adam Blumenkranz</b> · Chief Executive Officer<br>JetPurple Corporation · 1330 Avenue of the Americas, 23rd Floor, New York, NY 10019<br>
 <a href="mailto:adam@jetpurple.com" style="color:var(--purple)">adam@jetpurple.com</a> · +1 (323) 373-6563</p>
 <div class="fine">HIGHLY CONFIDENTIAL — DO NOT DISTRIBUTE. This site is intended solely for accredited investors (Rule 501(a) under the Securities Act of 1933) evaluating JetPurple Corporation, a Delaware corporation. It does not constitute an offer to sell or a solicitation of an offer to buy any securities; any offer will be made only through definitive offering documents. This site contains forward-looking statements, including management projections and statements regarding intended financing structures (including ABS and EETC), asset-class characteristics and correlation, liquidity, SAFE conversion and listing timing, licensing strategy, revenue diversification, margins, capital-expenditure requirements and tax characteristics or deferral; all such statements reflect management's current beliefs, involve significant risks and uncertainties, are not guarantees, and actual results may differ materially. Aircraft values, remarketability and depreciation benefits vary with market conditions, structure and each investor's circumstances. Investment in early-stage companies involves a high degree of risk, including possible loss of the entire investment. Prospective investors should conduct their own diligence and consult their own legal, tax and financial advisors. Access to this site is personal, non-transferable, time-limited and logged. © 2026 JetPurple Corporation. All rights reserved. ✌ fly peacefully</div>
</section>
<script>
const REMAINING = __REMAINING__;
const end = Date.now() + REMAINING*1000;
setInterval(()=>{const s=Math.max(0,(end-Date.now())/1000);document.getElementById('cd').textContent=`${String(Math.floor(s/3600))}h ${String(Math.floor(s%3600/60)).padStart(2,'0')}m`;if(s<=0)location='/expired'},1000);
let current=null,acc={};
const io=new IntersectionObserver(es=>{es.forEach(x=>{if(x.isIntersecting)current=x.target.dataset.sec})},{threshold:.45});
document.querySelectorAll('[data-sec]').forEach(el=>io.observe(el));
setInterval(()=>{if(current&&!document.hidden)acc[current]=(acc[current]||0)+2},2000);
function flush(){for(const[k,v]of Object.entries(acc)){if(v>0)navigator.sendBeacon('/api/track',new Blob([JSON.stringify({section:k,seconds:v})],{type:'application/json'}))}acc={}}
setInterval(flush,15000);addEventListener('pagehide',flush);
</script></body></html>"""

SITE_BODY = SITE_BODY.replace("__NEWS__", news_html)

EXPIRED_HTML = LOGIN_HTML.replace("Enter the Data Room", "Request Renewed Access").replace(
    "Highly Confidential · By Invitation Only", "Your viewing window has closed")

@app.get("/", response_class=HTMLResponse)
async def home():
    return LOGIN_HTML

@app.get("/expired", response_class=HTMLResponse)
async def expired():
    return EXPIRED_HTML

@app.get("/site", response_class=HTMLResponse)
async def site(request: Request):
    email, remaining = current_investor(request)
    if not email:
        return RedirectResponse("/")
    if remaining <= 0:
        return RedirectResponse("/expired")
    return SITE_TOP + SITE_BODY.replace("__REMAINING__", str(int(remaining)))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
