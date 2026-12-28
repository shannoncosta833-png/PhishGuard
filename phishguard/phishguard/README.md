# PhishGuard
## Run (Python 3.10+)
    python -m venv venv
    source venv/bin/activate        # Windows: venv\Scripts\activate
    pip install -r requirements.txt
    python app.py
Open http://127.0.0.1:5000 and try samples/phishing.eml.

## Train on real data (strongly recommended)
The built-in data is 56 synthetic sentences. It proves the pipeline works but says nothing about real accuracy.
Put a labelled dataset in data/emails.csv with columns `text,label` (1 = phishing, 0 = legitimate), then restart.
The terminal prints the 5-fold F1 score.

## Limits
- English only. Scores combine the model with hand-set rules and are not calibrated probabilities.
- URL checks are offline heuristics: no blocklist lookup, links are never visited.
- Attachments are not scanned. SPF, DKIM and DMARC are not verified.
- The chatbot picks from prepared answers; it is not a generative AI.
- For local use: there is no login, and history is stored unencrypted in history.db (delete it to reset).
