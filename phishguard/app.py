import csv, io, json, os, re, sqlite3
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html import unescape
from urllib.parse import urlparse
from flask import Flask, request, jsonify, render_template, Response
from nltk.stem import PorterStemmer
from nltk.tokenize import RegexpTokenizer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
DB = "history.db"
stem, tok = PorterStemmer(), RegexpTokenizer(r"[a-z]+")
def words(t): return [stem.stem(w) for w in tok.tokenize(t.lower())]

PHISH = """Your account has been suspended verify your password immediately
Urgent click here to confirm your banking details or account will be closed
You have won a lottery prize claim your reward now by paying a fee
Send us the OTP to complete your KYC update today
Your payment failed update your credit card within 24 hours
Unusual sign in detected confirm your identity using this link
Congratulations you are selected for a free gift click to claim
Your parcel is held pay the customs charge immediately
Tax refund pending submit your bank account number and PIN
Your mailbox is full login to upgrade or lose your emails
I need you to buy gift cards urgently and send me the codes
Invoice overdue open the attachment and pay now to avoid penalty""".split("\n")
SAFE = """Hi team the meeting is moved to Thursday at 3 pm
Please find attached the minutes from yesterday's discussion
Thanks for your order it has shipped and will arrive on Friday
Can we have lunch next week let me know what works
The project report is ready for your review when you have time
Your monthly newsletter with articles and community updates
Reminder the library books are due next week
Happy birthday hope you have a wonderful day
I pushed the code changes please review the pull request
The class schedule for next semester has been published
Your appointment is confirmed for Monday morning
Here are the photos from our trip enjoy""".split("\n")

def train():
    X, y = PHISH + SAFE, [1]*len(PHISH) + [0]*len(SAFE)
    if os.path.exists("data.csv"):
        with open("data.csv", encoding="utf-8", errors="ignore") as f:
            for r in csv.DictReader(f):
                X.append(r["text"]); y.append(int(r["label"]))
    m = make_pipeline(TfidfVectorizer(analyzer=words), LogisticRegression(C=5, class_weight="balanced"))
    return m.fit(X, y)
MODEL = train()

# name: (points, pattern, explanation)
RULES = {
 "Credential or banking request": (30, r"(verify|confirm|send|share|enter|update|submit|reply with).{0,60}(password|otp|pin\b|cvv|bank|card|account (number|details)|login|credentials|kyc)", "Legitimate organisations don't ask for secrets by email."),
 "Urgency or threat": (15, r"urgent|immediately|within \d+ (hours?|minutes?)|act now|suspend|blocked|will be (closed|terminated)|final (notice|warning)", "Pressure is used to stop you checking."),
 "Fake offer or prize": (20, r"you('ve| have)? (won|been selected)|lottery|jackpot|free (gift|iphone|money)|claim (your )?(prize|reward)|guaranteed (income|returns)", "Unexpected rewards are a common lure."),
 "Payment pressure": (20, r"(pay|send|transfer|buy).{0,40}(fee|charge|now|bitcoin|crypto|gift ?cards?)|processing fee|wire transfer", "Unplanned payment demands are high risk."),
 "Generic greeting": (5, r"dear (customer|user|sir|madam|member|account holder)", "Mass phishing rarely knows your name."),
}
BRANDS = {"paypal":"paypal.com","amazon":"amazon.","google":"google.com","microsoft":"microsoft.com","apple":"apple.com","netflix":"netflix.com","sbi":"sbi.co.in","hdfc":"hdfcbank.com","icici":"icicibank.com"}

def official(host, brand):
    d = BRANDS[brand]
    if d.endswith("."): return bool(re.search(r"(^|\.)amazon\.(com|in|co\.uk|de)$", host))
    return host == d or host.endswith("." + d)

def imitates(host):
    n = host.translate(str.maketrans("013", "ole"))
    for b in BRANDS:
        hit = b in re.split(r"[.-]", n) if len(b) < 5 else (b in n or b in n.replace("1", "l"))
        if hit and not official(host, b): return b

def check_url(u):
    try:
        p = urlparse(u if "://" in u else "http://" + u); h = (p.hostname or "").lower()
    except ValueError:
        return {"url": u, "score": 30, "issues": ["Malformed link"]}
    tests = [(re.fullmatch(r"[\d.]+", h), 35, "Raw IP address"),
      (h in {"bit.ly","tinyurl.com","t.co","goo.gl","is.gd","cutt.ly"}, 20, "Shortener hides destination"),
      ("xn--" in h, 30, "Lookalike (punycode) characters"), ("@" in p.netloc, 30, "@ disguises the real host"),
      (h.endswith((".xyz",".top",".tk",".ru",".zip",".click",".gq",".ml",".cf")), 20, "Higher-risk domain ending"),
      (imitates(h), 40, "Imitates a known brand"), (p.scheme == "http", 10, "Not encrypted (http)"),
      (h.count(".") > 3, 15, "Many subdomains")]
    issues = [(pts, m) for c, pts, m in tests if c]
    return {"url": u, "score": min(100, sum(i[0] for i in issues)), "issues": [i[1] for i in issues]}

def analyze(sender, subject, body):
    raw = body
    links = re.findall(r'href=["\'](https?://[^"\']+)', raw, re.I)
    body = unescape(re.sub(r"<[^>]+>", " ", re.sub(r"(?is)<(style|script).*?</\1>", " ", raw)))
    text = subject + ".\n" + body
    ml = float(MODEL.predict_proba([text])[0][1])
    found, marked = {}, []
    for s in re.split(r"(?<=[.!?])\s+|\n+", text):
        warning = re.search(r"(never|do not|don't|will not|won't).{0,30}(ask|share|send)", s, re.I)
        hits = [(n, m.group(0)) for n, r in RULES.items() if not warning and (m := re.search(r[1], s, re.I))]
        for n, k in hits: found.setdefault(n, set()).add(k.lower())
        if hits: marked.append({"text": s.strip()[:300], "why": [h[0] for h in hits]})
    reasons = [{"name": n, "points": RULES[n][0], "detail": RULES[n][2], "keywords": sorted(k)} for n, k in found.items()]
    def add(n, p, d): reasons.append({"name": n, "points": p, "detail": d, "keywords": []})
    name, addr = parseaddr(sender)
    if sender:
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.\w+", addr): add("Invalid sender address", 15, "The address is not well formed.")
        else:
            dom = addr.split("@")[1].lower()
            if imitates(dom): add("Lookalike sender domain", 40, f"{dom} imitates {imitates(dom)}.")
            claim = next((b for b in BRANDS if re.search(rf"\b{b}\b", name + " " + addr.split('@')[0], re.I)), None)
            if claim and not official(dom, claim): add("Sender doesn't match brand", 25, f"Claims {claim} but sends from {dom}.")
    urls = [check_url(u.rstrip(".,)")) for u in dict.fromkeys(links + re.findall(r"(?:https?://|www\.)[^\s<>\"']+", body))][:20]
    worst = max((u["score"] for u in urls), default=0)
    if worst: add("Risky link", min(40, worst), "See URL checks.")
    ml_pts = round(ml * 40)
    score = min(100, ml_pts + sum(r["points"] for r in reasons))
    label = "Phishing" if score >= 60 else "Suspicious" if score >= 30 else "Safe"
    advice = {"Phishing": "Do not trust this email.", "Suspicious": "Don't act until you verify the sender another way.", "Safe": "No strong warning signs, but this is not a guarantee."}[label]
    tips = ["Never share passwords, OTPs, PINs or CVVs.", "Open the official site or app yourself instead of using email links.", "Don't open unexpected attachments."]
    if label == "Phishing": tips.append("Report and delete it. If you already shared details, change passwords and call your bank (India: cybercrime helpline 1930).")
    return {"sender": sender, "subject": subject, "label": label, "score": score, "ml": round(ml*100), "ml_points": ml_pts, "reasons": reasons, "sentences": marked, "urls": urls, "advice": advice, "tips": tips}

def db():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, at TEXT DEFAULT (datetime('now','localtime')), result TEXT)")
    return c

@app.get("/")
def home(): return render_template("index.html")

@app.post("/upload")
def upload():
    f = request.files.get("file")
    if not f or not f.filename.lower().endswith((".eml", ".txt")): return jsonify(error="Choose a .eml or .txt file."), 400
    data = f.read()
    if f.filename.lower().endswith(".txt"): return jsonify(body=data.decode("utf-8", "replace"))
    m = BytesParser(policy=policy.default).parsebytes(data)
    part = m.get_body(preferencelist=("html", "plain"))
    try: body = part.get_content() if part else ""
    except (LookupError, ValueError): body = data.decode("utf-8", "replace")
    return jsonify(sender=str(m["from"] or ""), subject=str(m["subject"] or ""), body=body)

@app.post("/analyze")
def scan():
    d = request.get_json(silent=True) or {}
    s, sub, body = (str(d.get(k, "")).strip() for k in ("sender", "subject", "body"))
    if not body: return jsonify(error="Paste the email content first."), 400
    r = analyze(s, sub, body[:100000])
    c = db()
    with c: r["id"] = c.execute("INSERT INTO scans(result) VALUES(?)", (json.dumps(r),)).lastrowid
    c.close(); return jsonify(r)

@app.post("/url")
def url(): 
    u = str((request.get_json(silent=True) or {}).get("url", "")).strip()
    return jsonify(check_url(u)) if u else (jsonify(error="Enter a URL."), 400)

@app.get("/history")
def history():
    c = db(); rows = c.execute("SELECT id,at,result FROM scans ORDER BY id DESC").fetchall(); c.close()
    items = [{**json.loads(r), "id": i, "at": a} for i, a, r in rows]
    counts = {k: sum(x["label"] == k for x in items) for k in ("Safe", "Suspicious", "Phishing")}
    return jsonify(total=len(items), counts=counts, items=items[:50])

@app.get("/report/<int:i>")
def report(i):
    c = db(); row = c.execute("SELECT at,result FROM scans WHERE id=?", (i,)).fetchone(); c.close()
    if not row: return "Not found", 404
    r = json.loads(row[1])
    out = [f"PhishGuard report #{i} ({row[0]})", f"Sender: {r['sender']}", f"Subject: {r['subject']}", f"Result: {r['label']} ({r['score']}/100)", r["advice"], f"ML model: {r['ml']}% phishing (+{r['ml_points']})", "", "Indicators:"]
    out += [f"- {x['name']} (+{x['points']}): {x['detail']}" for x in r["reasons"]] + ["", "Flagged sentences:"]
    out += [f"- {x['text']}" for x in r["sentences"]] + ["", "Links:"]
    out += [f"- {u['url']}: {', '.join(u['issues']) or 'no warning signs'}" for u in r["urls"]] + ["", "Safety steps:"] + [f"- {t}" for t in r["tips"]]
    return Response("\n".join(out), mimetype="text/plain", headers={"Content-Disposition": f"attachment; filename=report-{i}.txt"})

BOT = {"phish": "Phishing is a message posing as someone you trust to steal money or data.",
 "otp": "An OTP is a one-time key to your account. Never share it, even with someone claiming to be your bank.",
 "link|url": "Hover or long-press a link to see the real domain. Watch for misspellings, IP addresses and shorteners.",
 "spear|whal|ceo": "Spear phishing targets you personally; whaling targets executives. Verify money requests by phone.",
 "smish|vish|sms|call": "Smishing uses SMS and vishing uses voice calls, with the same tricks.",
 "click|shared|hacked|victim": "Disconnect, change passwords, enable 2FA, call your bank and report it (India: 1930).",
 "score|work": "The score adds up to 40 points from the ML model plus points for each rule found. 30+ is Suspicious, 60+ Phishing."}

@app.post("/chat")
def chat():
    q = str((request.get_json(silent=True) or {}).get("q", "")).lower()
    a = [v for k, v in BOT.items() if re.search(k, q)]
    return jsonify(a=" ".join(a[:2]) or "Ask me about phishing, OTPs, links, spear phishing, smishing, what to do if you clicked, or the score.")

if __name__ == "__main__": app.run()
