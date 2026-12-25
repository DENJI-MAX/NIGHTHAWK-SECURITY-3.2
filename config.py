from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
REPORT_DIR = DATA_DIR / "reports"
DB_PATH = DATA_DIR / "nighthawk.sqlite3"

VERSION = "3.2.0"
UA = "NIGHTHAWK-X/3.2.0 (authorized security assessment; detection-only)"

HOST = "127.0.0.1"
PORT = 5000

MAX_SCAN_SECONDS = 180
MAX_RESPONSE_BYTES = 600_000
REQUEST_TIMEOUT = 8
MAX_CRAWL_PAGES = 8
MAX_LINKS = 40
