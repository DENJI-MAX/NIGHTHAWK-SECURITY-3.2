# Installation

## Requirements

- Python 3.11+
- pip
- Windows 10/11 or Linux

## Steps

```bash
git clone https://github.com/DENJI-MAX/-NIGHTHAWK-X-3.0.0.git
cd NIGHTHAWK-X-3.0.0

python3 -m venv .venv
source .venv/bin/activate        # Linux
# .venv\Scripts\Activate.ps1     # Windows

python -m pip install -r requirements.txt

python app.py                     # dashboard on http://127.0.0.1:5000
```

## CLI alternative

```bash
python cli.py https://your-site.example --confirm-authorized --profile safe-active \
    --html report.html --json report.json
```

## Dependencies

Flask, requests, beautifulsoup4 — nothing else. The DNS module is a built-in raw-socket resolver.
