import ipaddress, re
from email.utils import parseaddr
from urllib.parse import urlparse
from model import train

MODEL, SOURCE, SIZE = train()
BRANDS = {"paypal": "paypal.com", "amazon": "amazon.", "google": "google.com", "microsoft": "microsoft.com",
          "apple": "apple.com", "netflix": "netflix.com", "sbi": "sbi.co.in", "hdfc": "hdfcbank.com", "icici": "icicibank.com"}
TRUSTED = {"google.com", "microsoft.com", "apple.com", "amazon.com", "amazon.in", "paypal.com", "github.com",
           "netflix.com", "sbi.co.in", "hdfcbank.com", "icicibank.com", "linkedin.com"}
RULES = [  # name, points, pattern, explanation
 ("Credential or bank detail request", 25, r"\b(send|share|enter|confirm|verify|update|provide|submit|reply with)\b.{0,50}\b(password|otp|pin|cvv|card|bank\w*|account (number|details)|login|credentials|aadhaar|pan)\b", "Legitimate organisations do not ask for secrets by email."),
 ("Urgency or threat", 15, r"\b(urgent\w*|immediately|within \d+ (hours?|days?)|act now|suspended|blocked|terminated|final (notice|warning)|expires? (today|soon))\b", "Pressure is used to stop you from checking."),
 ("Fake offer or prize", 18, r"\b(you('ve| have)? won|winner|lottery|jackpot|free (gift|prize|iphone)|claim your|guaranteed (income|returns)|cash prize)\b", "Unexpected rewards are a common lure."),
 ("Payment demand", 15, r"\b(pay (now|the|a)|processing fee|wire transfer|gift ?cards?|bitcoin|outstanding (invoice|payment))\b", "Verify any payment request through a known contact."),
 ("Generic greeting", 5, r"\bdear (customer|user|member|sir|madam|account holder)\b", "Mass phishing often does not know your name."),
]
NEGATED = r"\b(never|do not|don't|will not|won't)\s+(\w+\s+){0,2}(ask|share|send|enter|disclose|provide)"

def base(host):
    p = host.split(".")
    return ".".join(p[-3:] if len(p) > 2 and p[-2] in {"co", "com", "org", "net", "gov", "ac"} else p[-2:])

def impersonates(host):
    for brand, real in BRANDS.items():
        norm = host.replace("0", "o").replace("1", "l")
        hit = brand in re.split(r"[.-]", norm) if len(brand) < 5 else brand in norm
        ok = base(host).startswith(real) if real.endswith(".") else base(host) == real
        if hit and not ok:
            return brand

def check_url(url):
    url = url.strip().rstrip(".,;:!?)]}>")
    try:
        u = urlparse(url if "://" in url else "http://" + url)
        host = (u.hostname or "").lower()
    except ValueError:
        return {"url": url, "verdict": "Dangerous", "points": 30, "reasons": ["Malformed address"]}
    found = []
    try:
        ipaddress.ip_address(host); found.append((30, "Uses a raw IP address"))
    except ValueError:
        pass
    if "@" in u.netloc: found.append((30, "Contains @, which hides the real destination"))
    if "xn--" in host or not host.isascii(): found.append((25, "Look-alike international characters"))
    if impersonates(host): found.append((30, f"Imitates {impersonates(host)}"))
    if base(host) in {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly"}: found.append((18, "Shortened link hides the destination"))
    if re.search(r"\.(zip|mov|xyz|top|tk|ml|ga|cf|gq|click|work|support)$", host): found.append((18, "High-risk domain ending"))
    if u.scheme == "http": found.append((8, "Not encrypted (http)"))
    if host.count("-") > 1 or host.count(".") > 3: found.append((8, "Unusually complex domain"))
    if base(host) not in TRUSTED: found.append((5, "Unknown domain (not on the trusted list)"))
    pts = sum(p for p, _ in found)
    return {"url": url, "points": pts, "reasons": [r for _, r in found] or ["No warning signs found"],
            "verdict": "Dangerous" if pts >= 30 else "Caution" if pts >= 13 else "Unverified" if pts else "Known domain"}

def analyze(sender, subject, body, links=()):
    text = f"{subject}.\n{body}"
    ml = float(MODEL.predict_proba([text])[0][1])
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text) if len(s.strip()) > 2]
    hits, flagged, keywords = {}, [], set()
    for s in sentences:
        reasons = []
        for name, pts, pattern, why in RULES:
            m = re.search(pattern, s, re.I)
            if m and not (pts == 25 and re.search(NEGATED, s, re.I)):
                hits[name] = {"name": name, "points": pts, "detail": why}
                reasons.append(name); keywords.add(m.group(0).lower())
        if reasons: flagged.append({"text": s, "reasons": reasons})

    address = parseaddr(sender)[1].lower()
    if sender:
        display, host = parseaddr(sender)[0].lower(), address.rpartition("@")[2]
        problem = None
        if "@" not in address or "." not in host: problem = "The sender address is not valid."
        elif impersonates(host): problem = f"The domain {host} imitates {impersonates(host)}."
        elif any(b in display and b not in host for b in BRANDS): problem = "The display name claims a brand the domain does not match."
        elif re.search(r"\.(xyz|top|tk|ml|click|support)$", host) or len(re.findall(r"\d", host)) > 3: problem = f"The domain {host} looks disposable."
        if problem: hits["sender"] = {"name": "Suspicious sender", "points": 22, "detail": problem}

    found = re.findall(r"(?:https?://|www\.)[^\s<>\"']+", text, re.I)
    urls = [check_url(x) for x in list(dict.fromkeys(found + list(links)))[:30]]
    worst = max((u["points"] for u in urls), default=0)
    if worst >= 13:
        hits["url"] = {"name": "Risky link", "points": min(worst, 35), "detail": "See the link check below."}

    model_points = round(ml * 40)
    score = min(100, model_points + sum(h["points"] for h in hits.values()))
    if "Credential or bank detail request" in hits and worst >= 30: score = max(score, 80)
    label = "Phishing" if score >= 65 else "Suspicious" if score >= 35 else "Safe"
    advice = {
      "Safe": ["No strong warning signs, but this is not a guarantee.", "A sender address can be forged, so confirm anything unexpected."],
      "Suspicious": ["Do not trust it yet.", "Contact the organisation using a number or website you already know.", "Do not open links or attachments until confirmed."],
      "Phishing": ["Do not trust this email. Do not click, reply or pay.", "Report it as phishing, then delete it.", "If you already shared details, change passwords and call your bank now. In India, dial 1930 for cyber fraud."]}[label]
    return {"sender": sender, "subject": subject, "score": score, "label": label, "ml_probability": round(ml * 100),
            "model_points": model_points, "indicators": list(hits.values()), "sentences": flagged,
            "keywords": sorted(keywords), "urls": urls, "advice": advice}
