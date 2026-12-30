# Spam Analyzer

Rule-based heuristic scanner for mixed-script promo/scam dumps.

## Quick Run (Termux / Linux)
```bash
mkdir -p ~/spam_analyzer && cd ~/spam_analyzer
pip install -r requirements.txt
cat sample.txt | python cli.py --out report.json
