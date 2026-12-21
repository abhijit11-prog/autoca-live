"""AutoCA local-first prototype: review-only financial reconciliation, no GST filing."""
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse
from email.parser import BytesParser
from email.policy import default
from pathlib import Path
from datetime import datetime
from decimal import Decimal, InvalidOperation
import csv, io, json, os, sqlite3, hashlib, hmac, secrets, time, re, threading, logging

# ---------- CONFIG ----------
ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get("AUTOCA_DB", ROOT / "autoca.sqlite3"))
WEB_DIR = ROOT / "web"
DOWNLOADS_DIR = ROOT / "downloads"
APK_PATH = DOWNLOADS_DIR / "autoca.apk"
LOG_FILE = ROOT / "autoca.log"
MAX_UPLOAD = int(os.environ.get("AUTOCA_MAX_UPLOAD", 12 * 1024 * 1024))
MAX_JSON = 1024 * 1024
SESSION_TTL = int(os.environ.get("AUTOCA_SESSION_TTL", 8 * 3600))
SECURE_COOKIE = os.environ.get("AUTOCA_SECURE_COOKIE", "0") == "1"

DB_LOCK = threading.Lock()
OCR_LOCK = threading.Lock()
OCR_READER = None

logging.basicConfig(
    filename=str(LOG_FILE),
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("autoca")

GSTIN_RE = re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][A-Z\d]Z[A-Z\d]\b", re.I)
USER_RE = re.compile(r"^[a-z0-9_]{3,30}$")

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
 pw_hash TEXT NOT NULL, salt TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS records(
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 kind TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_records_user_kind ON records(user_id, kind);
CREATE TABLE IF NOT EXISTS audit(
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 action TEXT NOT NULL, details TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
 token TEXT PRIMARY KEY,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 expires_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);
"""

PRIVACY_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>AutoCA Privacy Policy</title></head>
<body style="font-family:system-ui;max-width:720px;margin:2rem auto;padding:0 1rem;line-height:1.5">
<h1>Privacy Policy — AutoCA</h1>
<p>AutoCA is a local-first, review-only financial reconciliation tool. No external AI API keys are used; uploaded spreadsheets and invoices are processed on this server.</p>
<p>Users can export their records as CSV and delete all imported transaction records directly from the dashboard.</p>
<p><a href="/">Back to AutoCA</a></p></body></html>"""

TERMS_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>AutoCA Terms of Service</title></head>
<body style="font-family:system-ui;max-width:720px;margin:2rem auto;padding:0 1rem;line-height:1.5">
<h1>Terms of Service — AutoCA</h1>
<p>AutoCA is a review-only reconciliation assistant and is <strong>not</strong> certified GST filing software. Always verify OCR-extracted fields and reconciliation outputs against original tax documents before making financial or tax decisions.</p>
<p><a href="/">Back to AutoCA</a></p></body></html>"""

def get_conn():
    c = sqlite3.connect(DB, timeout=30, check_same_thread=False)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def init_db():
    DOWNLOADS_DIR.mkdir(parents=True, exist_ok=True)
    with DB_LOCK, get_conn() as c:
        c.executescript(SCHEMA)

def write_audit(uid, action, details=""):
    with DB_LOCK, get_conn() as c:
        c.execute(
            "INSERT INTO audit(user_id,action,details,created_at) VALUES(?,?,?,?)",
            (uid, action, str(details)[:400], datetime.now().isoformat(timespec="seconds")),
        )

def money(value):
    if value is None or isinstance(value, bool):
        return None
    s = str(value).replace(",", "").replace("₹", "").replace("INR", "").replace("Rs.", "").replace("Rs", "").strip()
    s = s.replace(" ", "")
    if not s:
        return None
    try:
        d = Decimal(s)
    except (InvalidOperation, ValueError):
        return None
    if not d.is_finite():
        return None
    return d.quantize(Decimal("0.01"))

def date_normal(value):
    s = str(value or "").strip()
    if not s:
        return ""
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%d/%m/%y",
                "%Y/%m/%d", "%d.%m.%Y", "%d %b %Y", "%d %B %Y"):
        try:
            return datetime.strptime(s[:30], fmt).date().isoformat()
        except ValueError:
            pass
    return s

def norm_key(key):
    return re.sub(r"[^a-z0-9]", "", str(key or "").lower())

def first_val(row, *keys):
    if not isinstance(row, dict):
        return ""
    normalized = {norm_key(k): v for k, v in row.items()}
    for k in keys:
        v = normalized.get(norm_key(k))
        if v is not None and str(v).strip():
            return str(v).strip()
    return ""

def normalize(kind, raw_rows):
    out, warnings = [], []
    for n, row in enumerate(raw_rows, 2):
        if kind == "invoices":
            rec = {
                "invoice_no": first_val(row, "invoice_no", "invoice number", "invoice", "bill no", "bill number").upper(),
                "gstin": first_val(row, "gstin", "supplier gstin", "seller gstin", "counterparty_gstin").upper(),
                "date": date_normal(first_val(row, "date", "invoice_date", "bill date")),
                "amount": first_val(row, "amount", "total", "total amount", "invoice_total", "invoice value", "gross amount", "grand total", "net amount"),
                "taxable_value": first_val(row, "taxable_value", "taxable value", "assessable value"),
                "tax": first_val(row, "tax", "gst amount", "gst", "total tax", "total gst"),
                "transaction_id": first_val(row, "transaction_id", "payment transaction id", "upi ref", "utr", "reference").upper(),
                "party": first_val(row, "party", "counterparty", "vendor", "customer", "supplier", "seller name"),
            }
            required = ("invoice_no", "amount")
        elif kind == "payments":
            rec = {
                "transaction_id": first_val(row, "transaction_id", "txn id", "upi ref", "utr", "reference", "reference no").upper(),
                "date": date_normal(first_val(row, "date", "payment date", "transaction date")),
                "amount": first_val(row, "credit", "amount", "paid amount", "payment"),
                "invoice_no": first_val(row, "invoice_no", "invoice number", "invoice").upper(),
                "party": first_val(row, "party", "payee", "vendor", "narration"),
            }
            required = ("amount",)
        elif kind == "ledger":
            rec = {
                "invoice_no": first_val(row, "invoice_no", "invoice number", "invoice", "bill no").upper(),
                "gstin": first_val(row, "gstin", "supplier gstin", "counterparty_gstin").upper(),
                "date": date_normal(first_val(row, "date", "entry date")),
                "amount": first_val(row, "amount", "total", "ledger amount", "invoice value"),
            }
            required = ("invoice_no", "amount")
        else:
            raise ValueError("Invalid record kind")
        amt = money(rec["amount"])
        if amt is None or amt < 0 or any(not rec.get(k) for k in required):
            warnings.append(f"Row {n}: skipped missing/invalid fields or negative value")
            continue
        rec["amount"] = f"{amt:.2f}"
        for fld in ("taxable_value", "tax"):
            if rec.get(fld):
                m = money(rec[fld])
                rec[fld] = f"{m:.2f}" if m is not None else ""
        if kind == "invoices" and rec["gstin"] and not GSTIN_RE.fullmatch(rec["gstin"]):
            warnings.append(f"Row {n}: GSTIN format is suspicious")
        out.append(rec)
    return out, warnings

def parse_spreadsheet(blob, filename):
    ext = Path(filename).suffix.lower()
    if ext == ".csv":
        return list(csv.DictReader(io.StringIO(blob.decode("utf-8-sig", errors="replace"))))
    if ext == ".xlsx":
        from openpyxl import load_workbook
        book = load_workbook(io.BytesIO(blob), read_only=True, data_only=True)
        try:
            it = book.active.iter_rows(values_only=True)
            headers = [str(x or "").strip() for x in next(it, ())]
            return [dict(zip(headers, r)) for r in it if any(v is not None for v in r)]
        finally:
            book.close()
    raise ValueError("Only .csv and .xlsx data sheets are supported")

def get_ocr_reader():
    global OCR_READER
    with OCR_LOCK:
        if OCR_READER is None:
            import easyocr
            OCR_READER = easyocr.Reader(["en"], gpu=os.environ.get("AUTOCA_OCR_GPU", "0") == "1")
        return OCR_READER

def _csv_ocr_fallback(lines, fields):
    """If OCR text looks like a comma-separated row, fill missing fields."""
    header_idx = next((i for i, l in enumerate(lines) if "invoice_no" in l.lower() and "," in l), None)
    data_idx = next((i for i, l in enumerate(lines) if re.search(r"INV[-_/]?\d+", l, re.I) and "," in l), None)
    if header_idx is not None and data_idx is not None and data_idx > header_idx:
        headers = [h.strip() for h in lines[header_idx].split(",")]
        values = [v.strip() for v in lines[data_idx].split(",")]
        row = dict(zip(headers, values))
        if not fields["invoice_no"]:
            fields["invoice_no"] = first_val(row, "invoice_no", "inv_no").upper()
        if not fields["gstin"]:
            fields["gstin"] = first_val(row, "supplier_gstin", "gstin").upper()
        if not fields["date"]:
            fields["date"] = date_normal(first_val(row, "date", "invoice_date"))
        if not fields["party"]:
            fields["party"] = first_val(row, "vendor_name", "party", "supplier", "vendor")
        if not fields["taxable_value"]:
            m = money(first_val(row, "taxable_value", "taxable"))
            if m is not None:
                fields["taxable_value"] = f"{m:.2f}"
        if not fields["tax"]:
            m = money(first_val(row, "gst_amount", "tax", "gst"))
            if m is not None:
                fields["tax"] = f"{m:.2f}"
        if not fields["amount"]:
            m = money(first_val(row, "total_amount", "amount", "total"))
            if m is not None:
                fields["amount"] = f"{m:.2f}"
    # Pattern fallbacks for common fields even on partial/fragmented OCR lines
    joined = "\n".join(lines)
    if not fields["invoice_no"]:
        m = re.search(r"\b(INV[-_/]?[A-Z0-9]{2,}(?:[-_/][A-Z0-9]+)*)\b", joined, re.I)
        if m:
            fields["invoice_no"] = m.group(1).upper()
    if not fields["gstin"]:
        m = GSTIN_RE.search(joined.upper())
        if m:
            fields["gstin"] = m.group(0).upper()
    return fields

def extract_invoice(blob, filename):
    import numpy as np
    from PIL import Image, ImageOps, ImageEnhance

    ext = Path(filename).suffix.lower()
    if ext not in (".png", ".jpg", ".jpeg", ".pdf"):
        raise ValueError("Supported files: PDF, PNG, JPG")
    reader = get_ocr_reader()
    images = []
    if ext == ".pdf":
        import fitz
        doc = fitz.open(stream=blob, filetype="pdf")
        try:
            if len(doc) > 6:
                raise ValueError("Maximum six pages per invoice")
            for page in doc:
                pix = page.get_pixmap(matrix=fitz.Matrix(3, 3), alpha=False)
                images.append(Image.open(io.BytesIO(pix.tobytes("png"))).convert("RGB"))
        finally:
            doc.close()
    else:
        im = Image.open(io.BytesIO(blob))
        images.append(ImageOps.exif_transpose(im).convert("RGB"))

    all_lines = []
    with OCR_LOCK:
        for original in images:
            candidates = []
            for variant in (ImageOps.autocontrast(original),
                            ImageEnhance.Contrast(ImageOps.autocontrast(original)).enhance(1.5)):
                w, h = variant.size
                if max(w, h) < 1800:
                    scale = min(2.0, 1800 / max(w, h))
                    variant = variant.resize((int(w * scale), int(h * scale)))
                result = reader.readtext(np.array(variant), detail=1, paragraph=False,
                                         decoder="beamsearch", beamWidth=5)
                lines = [str(item[1]).strip() for item in result if len(item) >= 3 and str(item[1]).strip()]
                candidates.append(lines)
            all_lines.extend(max(candidates, key=lambda x: (len(x), sum(len(y) for y in x))))

    raw_text = "\n".join(all_lines)
    text = raw_text.replace("：", ":").replace("／", "/").replace("\u00a0", " ")
    lines = [re.sub(r"\s+", " ", x).strip() for x in text.splitlines() if x.strip()]
    joined = "\n".join(lines)

    def labelled(labels, value_re):
        label_re = "(?:" + "|".join(labels) + ")"
        pattern = re.compile(r"(?i)" + label_re + r"\s*(?:no\.?|number|#)?\s*[:\-]?\s*" + value_re)
        m = pattern.search(joined)
        if m:
            return m.group(1).strip(" :#-")
        for i, line in enumerate(lines):
            if re.search(r"(?i)" + label_re, line):
                tail = re.sub(r"(?i)^.*?" + label_re + r"\s*(?:no\.?|number|#)?\s*[:\-]?\s*", "", line).strip()
                mm = re.search(value_re, tail, re.I)
                if mm:
                    return mm.group(1).strip(" :#-")
                if i + 1 < len(lines):
                    mm = re.search(value_re, lines[i + 1], re.I)
                    if mm:
                        return mm.group(1).strip(" :#-")
        return ""

    invno = labelled([r"invoice\s*(?:no\.?|number|#)", r"invoice\s*[:\-]",
                      r"inv\s*(?:no\.?|#)", r"bill\s*(?:no\.?|number|#)"],
                     r"([A-Z0-9][A-Z0-9/_\-]{1,35})")
    gst_match = GSTIN_RE.search(joined.upper())
    gstin = gst_match.group(0) if gst_match else ""
    date_value = labelled([r"invoice\s*date", r"bill\s*date", r"date\s*of\s*invoice", r"date"],
                          r"(\d{1,2}[./\-]\d{1,2}[./\-]\d{2,4}|\d{4}[./\-]\d{1,2}[./\-]\d{1,2}|\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4})")
    number = r"([0-9][0-9,]*(?:\.\d{1,2})?)"
    amount = labelled([r"grand\s*total", r"invoice\s*(?:value|total)", r"total\s*amount",
                       r"amount\s*payable", r"net\s*payable", r"balance\s*due",
                       r"total\s*payable", r"total"], number)
    taxable = labelled([r"taxable\s*(?:value|amount)", r"assessable\s*value", r"sub\s*total", r"subtotal"], number)
    tax = labelled([r"total\s*(?:gst|tax)", r"gst\s*amount", r"tax\s*amount"], number)
    if not tax:
        components = []
        for label in ("cgst", "sgst", "igst", "utgst"):
            val = labelled([label + r"(?:\s*amount)?"], number)
            parsed = money(val)
            if parsed is not None:
                components.append(parsed)
        if components:
            tax = f"{sum(components, Decimal('0.00')):.2f}"
    txn = labelled([r"transaction\s*id", r"txn\s*id", r"upi\s*(?:ref|reference)",
                    r"utr(?:\s*no)?", r"payment\s*ref(?:erence)?", r"reference\s*no"],
                   r"([A-Z0-9/_\-]{5,40})")
    party = labelled([r"supplier", r"seller", r"vendor", r"bill\s*from", r"sold\s*by"],
                     r"([A-Z][A-Z0-9 &.,()\-]{2,70})")
    fields = {
        "invoice_no": invno.upper(),
        "gstin": gstin.upper(),
        "date": date_normal(date_value),
        "amount": "",
        "taxable_value": "",
        "tax": "",
        "transaction_id": txn.upper(),
        "party": party.strip(),
    }
    for key, raw in (("amount", amount), ("taxable_value", taxable), ("tax", tax)):
        parsed = money(raw)
        fields[key] = f"{parsed:.2f}" if parsed is not None else ""

    fields = _csv_ocr_fallback(lines, fields)

    return {
        "fields": fields,
        "text_preview": raw_text[:5000],
        "review_required": True,
        "warning": "OCR extraction is an estimate. Verify every field against the original invoice before saving.",
        "extracted_count": sum(bool(v) for v in fields.values()),
    }

def reconcile(invoices, payments, ledger):
    led_by_ref = {}
    for idx, e in enumerate(ledger):
        ref = str(e.get("invoice_no", "")).strip().upper()
        if ref:
            led_by_ref.setdefault(ref, []).append((idx, e))
    used, seen, findings = set(), set(), []
    for inv in invoices:
        no = str(inv.get("invoice_no", "")).strip().upper()
        gst = str(inv.get("gstin", "")).strip().upper()
        txn = str(inv.get("transaction_id", "")).strip().upper()
        amount = money(inv.get("amount")) or Decimal("0.00")
        key = (gst, no)
        duplicate = key in seen
        seen.add(key)
        candidates = []
        for i, p in enumerate(payments):
            if i in used:
                continue
            pi = str(p.get("invoice_no", "")).strip().upper()
            pt = str(p.get("transaction_id", "")).strip().upper()
            if (pi and pi == no) or (pt and txn and pt == txn):
                candidates.append((i, p))
        paid = sum((money(p.get("amount")) or Decimal("0.00") for _, p in candidates), Decimal("0.00"))
        led = led_by_ref.get(no, [])
        led_ok = any(money(l.get("amount")) == amount and
                     (not l.get("gstin") or not gst or str(l.get("gstin")).upper() == gst) for _, l in led)
        ledger_state = "matched" if led_ok else ("mismatch" if led else "missing")
        if duplicate:
            status, confidence, reason = "duplicate", "high", "Repeated supplier GSTIN + invoice number"
        elif not candidates:
            status, confidence, reason = "review", "low", "No payment with explicit invoice/transaction reference"
        elif paid == amount:
            status = "matched" if led_ok else "review"
            confidence = "high" if led_ok else "medium"
            reason = "Referenced payments total invoice amount" if led_ok else "Payment matched, but ledger entry is missing/mismatched"
        elif Decimal("0.00") < paid < amount:
            status, confidence, reason = "partially_paid", "high", "Referenced payments are less than invoice amount"
        else:
            status, confidence, reason = "mismatch", "high", "Referenced payments exceed invoice amount"
        if not duplicate:
            used.update(i for i, _ in candidates)
        findings.append({
            "invoice_no": no, "gstin": gst, "invoice_amount": f"{amount:.2f}", "paid": f"{paid:.2f}",
            "difference": f"{amount - paid:.2f}", "ledger": ledger_state, "status": status,
            "confidence": confidence, "reason": reason,
            "payment_refs": [str(p.get("transaction_id", "")) for _, p in candidates],
            "review_required": status != "matched",
        })
    unmatched = [p for i, p in enumerate(payments) if i not in used]
    return {
        "findings": findings, "unmatched_payments": unmatched,
        "stats": {
            "invoices": len(invoices),
            "matched": sum(x["status"] == "matched" for x in findings),
            "review": sum(x["review_required"] for x in findings),
            "unmatched_payments": len(unmatched),
        },
    }

def compliance_checks(invoices):
    out = []
    for inv in invoices:
        alerts = []
        gst = str(inv.get("gstin", "")).strip().upper()
        if not gst:
            alerts.append("Supplier GSTIN missing")
        elif not GSTIN_RE.fullmatch(gst):
            alerts.append("Supplier GSTIN format suspicious")
        if not inv.get("date"):
            alerts.append("Invoice date missing")
        taxable, tax, total = money(inv.get("taxable_value")), money(inv.get("tax")), money(inv.get("amount"))
        if taxable is not None and tax is not None and total is not None and abs(taxable + tax - total) > Decimal("0.02"):
            alerts.append("Taxable value + tax does not equal invoice total; verify other charges/discounts")
        if alerts:
            out.append({"invoice_no": inv.get("invoice_no", ""), "issues": alerts, "review_required": True})
    return out

def draft_csv(invoices):
    b = io.StringIO()
    w = csv.writer(b)
    w.writerow(["DRAFT ONLY - NOT FOR GST PORTAL UPLOAD"])
    w.writerow(["invoice_no", "invoice_date", "counterparty_gstin", "taxable_value", "tax", "invoice_total", "REVIEW_STATUS"])
    for x in invoices:
        w.writerow([x.get("invoice_no", ""), x.get("date", ""), x.get("gstin", ""), x.get("taxable_value", ""), x.get("tax", ""), x.get("amount", ""), "UNVERIFIED"])
    return b.getvalue().encode("utf-8-sig")

def hash_password(password, salt_hex=None):
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000).hex(), salt.hex()

def json_bytes(data):
    return json.dumps(data, ensure_ascii=False, default=str).encode()

def cookie_header(token, max_age):
    parts = [f"autoca_s={token}", "HttpOnly", "SameSite=Lax", "Path=/", f"Max-Age={max_age}"]
    if SECURE_COOKIE:
        parts.append("Secure")
    return "; ".join(parts)

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        log.info("%s - %s", self.address_string(), fmt % args)

    def send_json(self, code, payload, extra=None):
        body = json_bytes(payload)
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_bytes(self, code, body, ctype, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def get_session(self):
        token = next((p.strip()[9:] for p in self.headers.get("Cookie", "").split(";") if p.strip().startswith("autoca_s=")), None)
        if not token:
            return None, None
        now = time.time()
        with DB_LOCK, get_conn() as c:
            c.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            row = c.execute("SELECT user_id FROM sessions WHERE token = ?", (token,)).fetchone()
            return (row["user_id"], token) if row else (None, None)

    def body_json(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n <= 0 or n > MAX_JSON:
            raise ValueError("Invalid request size")
        return json.loads(self.rfile.read(n).decode("utf-8"))

    def multipart(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n <= 0 or n > MAX_UPLOAD:
            raise ValueError("Invalid upload size")
        ctype = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in ctype.lower() or "boundary=" not in ctype.lower():
            raise ValueError("Expected multipart/form-data with a boundary")
        raw = self.rfile.read(n)
        message = BytesParser(policy=default).parsebytes(
            b"Content-Type: " + ctype.encode("latin-1") +
            b"\r\nMIME-Version: 1.0\r\n\r\n" + raw
        )
        if not message.is_multipart():
            raise ValueError("Could not parse upload form. Please retry the upload.")
        fields = {}
        for part in message.iter_parts():
            disposition = part.get("Content-Disposition", "")
            name = part.get_param("name", header="content-disposition")
            if not name:
                match = re.search(r'name="([^"]+)"', disposition)
                name = match.group(1) if match else None
            if name:
                fields[name] = (part.get_filename(), part.get_payload(decode=True) or b"")
        return fields

    def fetch_records(self, uid, kind):
        with DB_LOCK, get_conn() as c:
            rows = c.execute("SELECT id,payload FROM records WHERE user_id=? AND kind=? ORDER BY id", (uid, kind)).fetchall()
        items = []
        for r in rows:
            x = json.loads(r["payload"])
            x["_id"] = r["id"]
            items.append(x)
        return items

    def do_GET(self):
        path = urlparse(self.path).path
        # Public routes
        if path == "/":
            f = WEB_DIR / "index.html"
            if not f.exists():
                self.send_json(404, {"error": "web/index.html missing"})
                return
            self.send_bytes(200, f.read_bytes(), "text/html; charset=utf-8")
            return
        if path == "/manifest.json":
            f = WEB_DIR / "manifest.json"
            if f.exists():
                self.send_bytes(200, f.read_bytes(), "application/manifest+json; charset=utf-8")
                return
            self.send_json(404, {"error": "manifest.json missing"})
            return
        if path == "/sw.js":
            f = WEB_DIR / "sw.js"
            if f.exists():
                self.send_bytes(200, f.read_bytes(), "application/javascript; charset=utf-8")
                return
            self.send_json(404, {"error": "sw.js missing"})
            return
        if path == "/privacy":
            self.send_bytes(200, PRIVACY_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return
        if path == "/terms":
            self.send_bytes(200, TERMS_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return
        if path == "/download/autoca.apk":
            if not APK_PATH.exists():
                self.send_json(404, {"error": "APK not uploaded yet. Place autoca.apk in the downloads/ folder."})
                return
            self.send_bytes(
                200,
                APK_PATH.read_bytes(),
                "application/vnd.android.package-archive",
                {"Content-Disposition": 'attachment; filename="autoca.apk"'},
            )
            return

        uid, _ = self.get_session()
        if path == "/api/me":
            self.send_json(200, {"logged_in": uid is not None})
            return
        if not uid:
            self.send_json(401, {"error": "Login required"})
            return
        try:
            if path == "/api/data":
                inv, pay, led = (self.fetch_records(uid, k) for k in ("invoices", "payments", "ledger"))
                self.send_json(200, {
                    "invoices": inv, "payments": pay, "ledger": led,
                    "reconciliation": reconcile(inv, pay, led),
                    "checks": compliance_checks(inv),
                })
                return
            if path == "/api/audit":
                with DB_LOCK, get_conn() as c:
                    rows = c.execute("SELECT action,details,created_at FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 100", (uid,)).fetchall()
                self.send_json(200, {"events": [dict(x) for x in rows]})
                return
            if path == "/api/draft.csv":
                inv = self.fetch_records(uid, "invoices")
                write_audit(uid, "draft_export", f"{len(inv)} invoices")
                self.send_bytes(
                    200, draft_csv(inv), "text/csv; charset=utf-8",
                    {"Content-Disposition": 'attachment; filename="autoca_review_draft.csv"'},
                )
                return
            self.send_json(404, {"error": "Not found"})
        except ValueError as e:
            self.send_json(400, {"error": str(e)})
        except Exception as e:
            log.exception("GET %s failed", path)
            self.send_json(500, {"error": "Internal server error"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if path in ("/api/register", "/api/login"):
                req = self.body_json()
                username = str(req.get("username", "")).strip().lower()
                password = str(req.get("password", ""))
                if not USER_RE.fullmatch(username) or len(password) < 8:
                    self.send_json(400, {"error": "Username: 3-30 letters/numbers/underscores; password: 8+ characters"})
                    return
                if path == "/api/register":
                    digest, salt = hash_password(password)
                    with DB_LOCK, get_conn() as c:
                        try:
                            uid = c.execute(
                                "INSERT INTO users(username,pw_hash,salt,created_at) VALUES(?,?,?,?)",
                                (username, digest, salt, datetime.now().isoformat(timespec="seconds")),
                            ).lastrowid
                        except sqlite3.IntegrityError:
                            self.send_json(409, {"error": "Username already exists"})
                            return
                else:
                    with DB_LOCK, get_conn() as c:
                        row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
                    if not row:
                        self.send_json(401, {"error": "Incorrect username or password"})
                        return
                    digest, _ = hash_password(password, row["salt"])
                    if not hmac.compare_digest(digest, row["pw_hash"]):
                        self.send_json(401, {"error": "Incorrect username or password"})
                        return
                    uid = row["id"]
                token = secrets.token_urlsafe(32)
                exp = time.time() + SESSION_TTL
                with DB_LOCK, get_conn() as c:
                    c.execute("INSERT OR REPLACE INTO sessions(token,user_id,expires_at) VALUES(?,?,?)", (token, uid, exp))
                write_audit(uid, "login" if path.endswith("login") else "register", username)
                self.send_json(200, {"ok": True, "username": username}, {"Set-Cookie": cookie_header(token, SESSION_TTL)})
                return
            if path == "/api/logout":
                _, token = self.get_session()
                if token:
                    with DB_LOCK, get_conn() as c:
                        c.execute("DELETE FROM sessions WHERE token=?", (token,))
                self.send_json(200, {"ok": True}, {"Set-Cookie": cookie_header("", 0)})
                return

            uid, _ = self.get_session()
            if not uid:
                self.send_json(401, {"error": "Login required"})
                return
            if path == "/api/upload":
                f = self.multipart()
                kind = (f.get("kind", (None, b""))[1] or b"").decode(errors="ignore").strip()
                if kind not in ("invoices", "payments", "ledger"):
                    raise ValueError("Invalid data type")
                filename, blob = f.get("file", (None, None))
                if not filename:
                    raise ValueError("The server did not receive a filename. Select the file again and retry.")
                if blob is None or len(blob) == 0:
                    raise ValueError("The selected file is empty or was not transmitted.")
                if Path(filename).suffix.lower() not in (".csv", ".xlsx"):
                    raise ValueError("Only CSV/XLSX for bulk uploads")
                recs, warnings = normalize(kind, parse_spreadsheet(blob, filename))
                now = datetime.now().isoformat(timespec="seconds")
                with DB_LOCK, get_conn() as c:
                    c.executemany(
                        "INSERT INTO records(user_id,kind,payload,created_at) VALUES(?,?,?,?)",
                        [(uid, kind, json.dumps(x), now) for x in recs],
                    )
                write_audit(uid, "upload", f"{kind}: {len(recs)} rows, file {Path(filename).name}")
                self.send_json(200, {"added": len(recs), "warnings": warnings[:30]})
                return
            if path == "/api/extract":
                f = self.multipart()
                filename, blob = f.get("file", (None, None))
                if not filename:
                    raise ValueError("The server did not receive the invoice filename. Select the image again.")
                if blob is None or len(blob) == 0:
                    raise ValueError("The selected invoice file is empty or was not transmitted.")
                result = extract_invoice(blob, filename)
                write_audit(uid, "document_extracted", Path(filename).name)
                self.send_json(200, result)
                return
            if path == "/api/invoice":
                rows, warnings = normalize("invoices", [self.body_json()])
                if not rows:
                    raise ValueError("Invoice number and nonnegative numeric amount required")
                with DB_LOCK, get_conn() as c:
                    c.execute(
                        "INSERT INTO records(user_id,kind,payload,created_at) VALUES(?,?,?,?)",
                        (uid, "invoices", json.dumps(rows[0]), datetime.now().isoformat(timespec="seconds")),
                    )
                write_audit(uid, "invoice_saved", rows[0]["invoice_no"])
                self.send_json(200, {"ok": True, "warnings": warnings})
                return
            if path == "/api/record/delete":
                req = self.body_json()
                rid = int(req.get("id", 0))
                if rid <= 0:
                    raise ValueError("Valid record id required")
                with DB_LOCK, get_conn() as c:
                    cur = c.execute("DELETE FROM records WHERE id=? AND user_id=?", (rid, uid))
                write_audit(uid, "record_deleted", f"id={rid}")
                self.send_json(200, {"deleted": cur.rowcount})
                return
            if path == "/api/clear":
                req = self.body_json()
                if req.get("confirm") != "DELETE MY DATA":
                    raise ValueError("Confirmation phrase required")
                with DB_LOCK, get_conn() as c:
                    c.execute("DELETE FROM records WHERE user_id=?", (uid,))
                write_audit(uid, "clear", "All imported transaction records removed")
                self.send_json(200, {"ok": True})
                return
            self.send_json(404, {"error": "Not found"})
        except ValueError as e:
            self.send_json(400, {"error": str(e)})
        except Exception as e:
            log.exception("POST %s failed", path)
            self.send_json(500, {"error": "Internal server error"})

if __name__ == "__main__":
    init_db()
    host = os.environ.get("AUTOCA_HOST", "0.0.0.0")
    port = int(os.environ.get("PORT") or os.environ.get("AUTOCA_PORT") or "8765")
    if (os.environ.get("RENDER") or os.environ.get("RENDER_EXTERNAL_URL")) and "AUTOCA_SECURE_COOKIE" not in os.environ:
        globals()["SECURE_COOKIE"] = True
    print(f"AutoCA available at http://{host}:{port}", flush=True)
    ThreadingHTTPServer((host, port), Handler).serve_forever()