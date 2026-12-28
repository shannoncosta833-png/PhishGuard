"""TF-IDF + Logistic Regression. Add data/emails.csv (columns: text,label; 1=phishing) for real training."""
import csv, itertools, os, re, sys
from nltk.stem import PorterStemmer
from nltk.tokenize import wordpunct_tokenize
from sklearn.feature_extraction.text import TfidfVectorizer, ENGLISH_STOP_WORDS
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_score
from sklearn.pipeline import make_pipeline

stem = PorterStemmer().stem
def tokens(text):
    text = re.sub(r"https?://\S+", " urltoken ", text.lower())
    return [stem(t) for t in wordpunct_tokenize(text) if t.isalpha() and t not in ENGLISH_STOP_WORDS]

def seed_data():
    bad = itertools.product(
        ["Your account has been suspended.", "Unusual login detected on your bank account.",
         "Congratulations, you won a cash prize!", "Your parcel is held at customs.",
         "Your KYC has expired.", "Your mailbox is almost full.", "A tax refund is waiting for you."],
        ["Click the link to verify your password now.", "Send the OTP immediately to avoid closure.",
         "Pay the processing fee within 24 hours.", "Update your card and banking details urgently."])
    good = itertools.product(
        ["Hi team, the meeting is moved to Thursday.", "Thanks for your order, it has shipped.",
         "Here are the minutes from yesterday.", "Your monthly newsletter is here.",
         "Happy birthday, hope you have a great day.", "The project report is attached for review.",
         "Your appointment is confirmed."],
        ["Let me know if you have questions.", "No action is needed from you.",
         "See you next week.", "We will never ask for your password or OTP."])
    return [(" ".join(p), 1) for p in bad] + [(" ".join(p), 0) for p in good]

def train():
    path = os.path.join(os.path.dirname(__file__), "data", "emails.csv")
    data, source = seed_data(), "built-in demo data"
    if os.path.exists(path):
        csv.field_size_limit(10**7)
        with open(path, encoding="utf-8", errors="ignore") as f:
            data = [(r["text"], int(r["label"])) for r in csv.DictReader(f)]
        source = "data/emails.csv"
    x, y = zip(*data)
    pipe = make_pipeline(TfidfVectorizer(tokenizer=tokens, token_pattern=None, ngram_range=(1, 2)),
                         LogisticRegression(C=4, max_iter=1000, class_weight="balanced"))
    if source != "built-in demo data":
        print("5-fold F1:", cross_val_score(pipe, x, y, cv=5, scoring="f1").mean().round(3), file=sys.stderr)
    return pipe.fit(x, y), source, len(data)
