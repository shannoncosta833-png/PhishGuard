import email, json, os, re, sqlite3
from contextlib import closing
from datetime import datetime
from email import policy
from html import unescape
from flask import Flask, Response, jsonify, render_template, request
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
import analyzer

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
DB = os.path.join(os.path.dirname(__file__), "history.db")

def query(sql, args=()):
    with closing(sqlite3.connect(DB)) as c, c:
        cur = c.execute(sql, args)
        return cur.fetchall() if cur.description else cur.lastrowid
query("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, created TEXT, result TEXT)")

def load(i):
    rows = query("SELECT created, result FROM scans WHERE id=?", (i,))
    return dict(json.loads(rows[0][1]), id=i, created=rows[0][0]) if rows else None

@app.get("/")
def home():
    return render_template("index.html", source=analyzer.SOURCE, size=analyzer.SIZE)

@app.post("/api/upload")
def upload():
    f = request.files.get("file")
    if not f or not f.filename.lower().endswith((".eml", ".txt")):
        return jsonify(error="Choose a .eml or .txt file."), 400
    raw = f.read()
    if f.filename.lower().endswith(".txt"):
        return jsonify(sender="", subject="", body=raw.decode("utf-8", "replace"), links=[])
    msg = email.message_from_bytes(raw, policy=policy.default)
    plain, links = "", []
    for part in msg.walk():
        if part.get_content_type() not in ("text/plain", "text/html") or part.is_attachment():
            continue
        try: content = part.get_content()
        except (LookupError, ValueError): content = part.get_payload(decode=True).decode("utf-8", "replace")
        if part.get_content_type() == "text/html":
            links += [unescape(x) for x in re.findall(r"href\s*=\s*[\"'](https?://[^\"']+)", content, re.I)]
            if plain: continue
            content = unescape(re.sub(r"<[^>]+>", " ", re.sub(r"(?is)<(script|style).*?</\1>", " ", content)))
        plain = content
    return jsonify(sender=str(msg["from"] or ""), subject=str(msg["subject"] or ""), body=plain, links=links)

@app.post("/api/analyze")
def analyze():
    d = request.get_json(silent=True) or {}
    sender, subject, body = (str(d.get(k, "")).strip() for k in ("sender", "subject", "body"))
    if not body: return jsonify(error="Paste the email content first."), 400
    result = analyzer.analyze(sender, subject, body[:50000], [str(x) for x in d.get("links", [])][:30])
    i = query("INSERT INTO scans(created, result) VALUES(?,?)", (datetime.now().strftime("%Y-%m-%d %H:%M"), json.dumps(result)))
    return jsonify(load(i))

@app.post("/api/url")
def url():
    value = str((request.get_json(silent=True) or {}).get("url", "")).strip()
    return jsonify(analyzer.check_url(value)) if value else (jsonify(error="Enter a URL."), 400)

@app.get("/api/dashboard")
def dashboard():
    rows = [load(r[0]) for r in query("SELECT id FROM scans ORDER BY id DESC")]
    counts = {k: sum(r["label"] == k for r in rows) for k in ("Safe", "Suspicious", "Phishing")}
    return jsonify(total=len(rows), counts=counts, history=[{k: r[k] for k in ("id", "created", "subject", "label", "score")} for r in rows[:50]])

@app.get("/api/scan/<int:i>")
def scan(i):
    r = load(i)
    return jsonify(r) if r else (jsonify(error="Not found"), 404)

@app.get("/api/report/<int:i>")
def report(i):
    r = load(i)
    if not r: return "Not found", 404
    lines = ["PhishGuard analysis report", f"Date: {r['created']}", f"Sender: {r['sender']}", f"Subject: {r['subject']}",
             f"Result: {r['label']} ({r['score']}/100)", f"Model phishing probability: {r['ml_probability']}%", "", "Indicators:"]
    lines += [f"- {h['name']} (+{h['points']}): {h['detail']}" for h in r["indicators"]] + ["", "Flagged sentences:"]
    lines += [f"- {s['text']}" for s in r["sentences"]] + ["", "Links (do not click):"]
    lines += [f"- {u['url'].replace('http', 'hxxp')} [{u['verdict']}] {'; '.join(u['reasons'])}" for u in r["urls"]]
    lines += ["", "Advice:"] + [f"- {a}" for a in r["advice"]]
    return Response("\n".join(lines), mimetype="text/plain", headers={"Content-Disposition": f"attachment; filename=report-{i}.txt"})

FAQ = [
 ("what is phishing attack", "Phishing is a message that pretends to be someone you trust to steal money, passwords or data."),
 ("types spear phishing whaling smishing vishing", "Spear phishing targets one person, whaling targets executives, smishing uses SMS and vishing uses phone calls."),
 ("how spot recognize phishing signs", "Check the sender domain, urgency, requests for secrets, unexpected prizes and where links really lead."),
 ("clicked link what should I do", "Close the page and enter nothing. If you did, change that password, enable two-factor authentication and run a malware scan."),
 ("shared otp password bank details fraud", "Call your bank immediately, block the card and change passwords. In India call 1930 or visit cybercrime.gov.in."),
 ("is link url safe", "Read the domain just before the first single slash. Use the URL checker here, and type known addresses yourself."),
 ("protect prevent stay safe", "Use a password manager and two-factor authentication, keep software updated and verify requests separately."),
]
vec = TfidfVectorizer()
matrix = vec.fit_transform([q for q, _ in FAQ])

@app.post("/api/chat")
def chat():
    d = request.get_json(silent=True) or {}
    q = str(d.get("message", ""))
    r = load(d["id"]) if isinstance(d.get("id"), int) else None
    if r and re.search(r"\b(this|why|score|result)\b", q, re.I):
        why = ", ".join(h["name"].lower() for h in r["indicators"]) or "no rule-based warning signs"
        return jsonify(reply=f"This email scored {r['score']}/100 ({r['label']}): {why}. The model added {r['model_points']} points.")
    sims = cosine_similarity(vec.transform([q]), matrix)[0]
    return jsonify(reply=FAQ[sims.argmax()][1] if sims.max() > .15 else "I can explain phishing types, warning signs, what to do after clicking, or why your email got its score.")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
