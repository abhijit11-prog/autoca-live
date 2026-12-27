import csv
import hashlib
import io
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
WEB_INDEX = BASE_DIR / "web" / "index.html"
APK_PATH = BASE_DIR / "downloads" / "autoca.apk"

app = FastAPI(title="AutoCA", version="2.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

ALIAS_MAP = {
    "invoice_no": {"invoice_no", "invoice_number", "inv_no", "inv", "bill_no", "bill_number", "doc_no", "number"},
    "vendor": {"vendor", "vendor_name", "party", "party_name", "supplier", "customer", "client", "name"},
    "date": {"date", "invoice_date", "inv_date", "bill_date", "txn_date", "posting_date"},
    "subtotal": {"subtotal", "sub_total", "taxable", "taxable_value", "base_amount", "net_amount"},
    "tax": {"tax", "gst", "gst_amount", "igst", "cgst_sgst", "vat"},
    "total": {"total", "grand_total", "invoice_total", "amount", "total_amount", "bill_amount", "value"},
    "status": {"status", "payment_status", "state"},
    "reference": {"reference", "ref", "ref_no", "utr", "payment_ref", "utr_no"},
}

STATE: Dict[str, Any] = {
    "invoices": [],
    "payments": [],
    "history": [],
    "last_reconciliation": None,
}


class SaveRecordsRequest(BaseModel):
    records: List[Dict[str, Any]]
    record_type: str = "invoices"  # "invoices" | "payments"
    file_meta: Optional[Dict[str, Any]] = None


def norm_key(raw: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", raw.strip().lower()).strip("_")


def map_header(raw: str) -> Optional[str]:
    k = norm_key(raw)
    for target, aliases in ALIAS_MAP.items():
        if k in aliases:
            return target
    return None


def parse_num(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val).strip()
    if not s:
        return None
    neg = s.startswith("(") and s.endswith(")")
    s = re.sub(r"[₹$€£,\s()]", "", s)
    try:
        num = float(s)
        return -num if neg else num
    except ValueError:
        return None


def compute_invoice_row(row: Dict[str, Any], idx: int) -> Dict[str, Any]:
    subtotal = parse_num(row.get("subtotal"))
    tax = parse_num(row.get("tax"))
    total = parse_num(row.get("total"))

    math_flag = "OK"
    math_note = ""

    if subtotal is not None and tax is not None and total is not None:
        expected = round(subtotal + tax, 2)
        if abs(expected - round(total, 2)) > 0.05:
            math_flag = "MISMATCH"
            math_note = f"Expected {expected:.2f} (subtotal+tax), got {total:.2f}"
    elif subtotal is not None and total is not None and tax is None:
        tax = round(max(0.0, total - subtotal), 2)
    elif tax is not None and total is not None and subtotal is None:
        subtotal = round(max(0.0, total - tax), 2)
    elif subtotal is not None and tax is not None and total is None:
        total = round(subtotal + tax, 2)
    elif total is not None and subtotal is None:
        subtotal = round(total, 2)
        tax = 0.0
    else:
        subtotal = subtotal or 0.0
        tax = tax or 0.0
        total = total or 0.0
        math_flag = "REVIEW"
        math_note = "Missing amount fields"

    inv_no = str(row.get("invoice_no") or "").strip() or f"INV-{idx + 1:03d}"
    vendor = str(row.get("vendor") or "").strip() or "Unknown Vendor"
    date_str = str(row.get("date") or "").strip() or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    ref = str(row.get("reference") or "").strip()

    return {
        "invoice_no": inv_no,
        "vendor": vendor,
        "date": date_str,
        "subtotal": round(float(subtotal), 2),
        "tax": round(float(tax), 2),
        "total": round(float(total), 2),
        "reference": ref,
        "math_flag": math_flag,
        "math_note": math_note,
    }


def rows_from_csv(data: bytes) -> Tuple[List[str], List[Dict[str, Any]]]:
    text = None
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        raise ValueError("Unsupported CSV text encoding.")

    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel

    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    headers = reader.fieldnames or []
    out: List[Dict[str, Any]] = []
    for r in reader:
        if not any((v or "").strip() for v in r.values()):
            continue
        out.append({(k or "").strip(): (v or "").strip() for k, v in r.items()})
    return headers, out


def rows_from_xlsx(data: bytes) -> Tuple[List[str], List[Dict[str, Any]]]:
    try:
        import openpyxl  # type: ignore
    except ImportError as exc:
        raise ValueError("XLSX support requires openpyxl; export as CSV or install openpyxl.") from exc

    wb = openpyxl.load_workbook(io.BytesIO(data), data_only=True)
    ws = wb.active
    rows_iter = list(ws.iter_rows(values_only=True))
    if not rows_iter:
        return [], []
    headers = [str(c).strip() if c is not None else f"col_{i}" for i, c in enumerate(rows_iter[0])]
    out: List[Dict[str, Any]] = []
    for raw_row in rows_iter[1:]:
        if not any(c is not None and str(c).strip() != "" for c in raw_row):
            continue
        item = {}
        for i, h in enumerate(headers):
            val = raw_row[i] if i < len(raw_row) else ""
            item[h] = "" if val is None else str(val).strip()
        out.append(item)
    return headers, out


def rows_from_pdf(data: bytes) -> Tuple[List[str], List[Dict[str, Any]]]:
    text = ""
    try:
        from pypdf import PdfReader  # type: ignore

        reader = PdfReader(io.BytesIO(data))
        text = "\n".join((p.extract_text() or "") for p in reader.pages)
    except Exception:
        pass

    if not text.strip():
        raise ValueError("PDF has no selectable text layer. Use CSV/XLSX or enter manually (OCR endpoint returns 501).")

    inv_match = re.search(r"(?:invoice\s*(?:no|#|number)?\s*[:\-]?\s*)([A-Z0-9\-_/]+)", text, re.I)
    total_match = re.search(r"(?:grand\s*total|total|amount\s*due)\s*[:\-]?\s*[₹$€£]?\s*([0-9,]+(?:\.[0-9]{1,2})?)", text, re.I)
    tax_match = re.search(r"(?:gst|tax)\s*[:\-]?\s*[₹$€£]?\s*([0-9,]+(?:\.[0-9]{1,2})?)", text, re.I)
    date_match = re.search(r"\b(\d{4}-\d{2}-\d{2}|\d{2}[/-]\d{2}[/-]\d{4})\b", text)

    row = {
        "invoice_no": inv_match.group(1) if inv_match else "PDF-INV-001",
        "vendor": "PDF Extracted Vendor",
        "date": date_match.group(1) if date_match else datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "tax": tax_match.group(1) if tax_match else "0",
        "total": total_match.group(1) if total_match else "0",
    }
    return ["invoice_no", "vendor", "date", "tax", "total"], [row]


def normalize_records(headers: List[str], raw_rows: List[Dict[str, Any]]) -> Tuple[Dict[str, str], List[str], List[Dict[str, Any]]]:
    mapping: Dict[str, str] = {}
    unmapped: List[str] = []
    for h in headers:
        target = map_header(h)
        if target:
            mapping[h] = target
        else:
            unmapped.append(h)

    mapped_rows: List[Dict[str, Any]] = []
    for idx, r in enumerate(raw_rows):
        item: Dict[str, Any] = {}
        for k, v in r.items():
            target = mapping.get(k) or map_header(k)
            if target:
                item[target] = v
        mapped_rows.append(compute_invoice_row(item, idx))
    return mapping, unmapped, mapped_rows


def run_reconciliation() -> Dict[str, Any]:
    invoices = STATE["invoices"]
    payments = STATE["payments"]

    matched: List[Dict[str, Any]] = []
    unmatched_invoices: List[Dict[str, Any]] = []
    used_payment_idx = set()

    for inv in invoices:
        found_idx = None
        for i, pay in enumerate(payments):
            if i in used_payment_idx:
                continue
            same_ref = inv.get("reference") and pay.get("reference") and inv["reference"].lower() == pay["reference"].lower()
            same_inv = inv.get("invoice_no") and pay.get("invoice_no") and inv["invoice_no"].lower() == pay["invoice_no"].lower()
            close_amt = abs(float(pay.get("total", 0)) - float(inv.get("total", 0))) <= 1.0
            if same_ref or same_inv or (close_amt and inv.get("vendor", "").lower() == pay.get("vendor", "").lower()):
                found_idx = i
                break
        if found_idx is not None:
            used_payment_idx.add(found_idx)
            pay = payments[found_idx]
            delta = round(float(inv["total"]) - float(pay["total"]), 2)
            matched.append({"invoice": inv, "payment": pay, "delta": delta})
        else:
            unmatched_invoices.append(inv)

    inv_sum = round(sum(float(x["total"]) for x in invoices), 2)
    pay_sum = round(sum(float(x["total"]) for x in payments), 2)
    gap = round(inv_sum - pay_sum, 2)
    needs_review = sum(1 for x in invoices if x.get("math_flag") != "OK") + len(unmatched_invoices)

    summary = {
        "total_invoices_amount": inv_sum,
        "total_payments_amount": pay_sum,
        "money_gap": gap,
        "matched_count": len(matched),
        "unmatched_count": len(unmatched_invoices),
        "needs_review_count": needs_review,
        "matched": matched,
        "unmatched_invoices": unmatched_invoices,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    STATE["last_reconciliation"] = summary
    return summary


@app.get("/", response_class=HTMLResponse)
def serve_home() -> HTMLResponse:
    if WEB_INDEX.exists():
        return HTMLResponse(WEB_INDEX.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>AutoCA</h1><p>Place UI at web/index.html</p>")


@app.get("/download/autoca.apk")
def download_apk():
    if not APK_PATH.exists():
        raise HTTPException(status_code=404, detail="APK not found in downloads/autoca.apk")
    return FileResponse(APK_PATH, media_type="application/vnd.android.package-archive", filename="autoca.apk")


@app.post("/api/extract")
async def extract_ocr_guard():
    return JSONResponse(
        status_code=501,
        content={
            "error": "OCR_NOT_CONFIGURED",
            "message": "Server-side OCR is not enabled yet. Upload CSV/XLSX/text PDF or enter invoice fields manually.",
        },
    )


@app.post("/api/parse")
async def parse_file(file: UploadFile = File(...)):
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    sha256 = hashlib.sha256(data).hexdigest()
    filename = file.filename or "upload"
    ext = Path(filename).suffix.lower()

    try:
        if ext in (".csv", ".txt"):
            headers, raw_rows = rows_from_csv(data)
        elif ext in (".xlsx", ".xlsm"):
            headers, raw_rows = rows_from_xlsx(data)
        elif ext == ".pdf":
            headers, raw_rows = rows_from_pdf(data)
        else:
            raise HTTPException(status_code=415, detail=f"Unsupported format '{ext}'. Use CSV, XLSX, or PDF.")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    mapping, unmapped, rows = normalize_records(headers, raw_rows)
    return {
        "filename": filename,
        "sha256": sha256,
        "headers": headers,
        "mapping": mapping,
        "unmapped_columns": unmapped,
        "row_count": len(rows),
        "rows": rows,
    }


@app.post("/api/records/save")
def save_records(payload: SaveRecordsRequest):
    computed = [compute_invoice_row(r, i) for i, r in enumerate(payload.records)]
    target_key = "payments" if payload.record_type == "payments" else "invoices"
    STATE[target_key].extend(computed)

    meta = payload.file_meta or {}
    STATE["history"].insert(
        0,
        {
            "filename": meta.get("filename", "manual_entry"),
            "sha256": meta.get("sha256", "manual"),
            "record_type": target_key,
            "rows_saved": len(computed),
            "saved_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    recon = run_reconciliation()
    return {"saved": len(computed), "record_type": target_key, "reconciliation": recon}


@app.post("/api/demo/load")
def load_demo_data():
    STATE["invoices"] = [
        compute_invoice_row({"invoice_no": "INV-101", "vendor": "Apex Cloud India", "date": "2026-12-01", "subtotal": 10000, "tax": 1800, "total": 11800, "reference": "UTR-901"}, 0),
        compute_invoice_row({"invoice_no": "INV-102", "vendor": "Bharat Logistics", "date": "2026-12-04", "subtotal": 5000, "tax": 900, "total": 6200, "reference": "UTR-902"}, 1),
        compute_invoice_row({"invoice_no": "INV-103", "vendor": "Kaveri Stationery", "date": "2026-12-08", "subtotal": 2200, "tax": 396, "total": 2596, "reference": "UTR-903"}, 2),
    ]
    STATE["payments"] = [
        compute_invoice_row({"invoice_no": "INV-101", "vendor": "Apex Cloud India", "date": "2026-12-02", "total": 11800, "reference": "UTR-901"}, 0),
        compute_invoice_row({"invoice_no": "INV-103", "vendor": "Kaveri Stationery", "date": "2026-12-09", "total": 2596, "reference": "UTR-903"}, 1),
    ]
    STATE["history"].insert(
        0,
        {
            "filename": "demo_pack_dec2026.csv",
            "sha256": "demo-sha256",
            "record_type": "invoices+payments",
            "rows_saved": 5,
            "saved_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    recon = run_reconciliation()
    return {"status": "loaded", "reconciliation": recon}


@app.get("/api/state")
def get_state():
    recon = STATE["last_reconciliation"] or run_reconciliation()
    return {
        "invoices": STATE["invoices"],
        "payments": STATE["payments"],
        "history": STATE["history"][:20],
        "reconciliation": recon,
    }


@app.get("/api/report.csv")
def export_report_csv():
    recon = STATE["last_reconciliation"] or run_reconciliation()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["invoice_no", "vendor", "date", "subtotal", "tax", "total", "math_flag", "match_status", "math_note"])

    matched_nos = {m["invoice"]["invoice_no"] for m in recon["matched"]}
    for inv in STATE["invoices"]:
        status = "MATCHED" if inv["invoice_no"] in matched_nos else "UNMATCHED"
        writer.writerow([
            inv["invoice_no"],
            inv["vendor"],
            inv["date"],
            inv["subtotal"],
            inv["tax"],
            inv["total"],
            inv["math_flag"],
            status,
            inv["math_note"],
        ])

    return PlainTextResponse(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="autoca_reconciliation_report.csv"'},
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("autoca:app", host="0.0.0.0", port=int(os.environ.get("PORT", "8000")), reload=True)
