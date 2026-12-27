import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import (
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.orm import Session, declarative_base, sessionmaker

BASE_DIR = Path(__file__).resolve().parent
WEB_INDEX = BASE_DIR / "web" / "index.html"
APK_PATH = BASE_DIR / "downloads" / "autoca.apk"

DATABASE_URL = os.environ.get("DATABASE_URL", f"sqlite:///{BASE_DIR / 'autoca.db'}")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://") and "+psycopg" not in DATABASE_URL:
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    name = Column(String(120), nullable=False)
    role = Column(String(32), default="user", nullable=False)  # user | business | ca
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class SessionToken(Base):
    __tablename__ = "sessions"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    token_hash = Column(String(64), unique=True, index=True, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)


class Business(Base):
    __tablename__ = "businesses"
    id = Column(Integer, primary_key=True)
    owner_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    name = Column(String(160), nullable=False)
    gstin = Column(String(32), default="")
    address = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=utc_now)


class RecordItem(Base):
    __tablename__ = "records"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    business_id = Column(Integer, ForeignKey("businesses.id"), nullable=True, index=True)
    record_type = Column(String(24), default="invoices", nullable=False)  # invoices | payments | expense | income
    invoice_no = Column(String(80), default="")
    vendor = Column(String(160), default="Unknown Vendor")
    category = Column(String(80), default="General")
    date = Column(String(32), default="")
    subtotal = Column(Float, default=0.0)
    tax = Column(Float, default=0.0)
    total = Column(Float, default=0.0)
    reference = Column(String(120), default="")
    math_flag = Column(String(24), default="OK")
    math_note = Column(String(255), default="")
    created_at = Column(DateTime(timezone=True), default=utc_now)


class BudgetItem(Base):
    __tablename__ = "budgets"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    business_id = Column(Integer, ForeignKey("businesses.id"), nullable=True, index=True)
    month = Column(String(7), nullable=False)  # YYYY-MM
    category = Column(String(80), nullable=False)
    limit_amount = Column(Float, nullable=False)
    __table_args__ = (UniqueConstraint("user_id", "business_id", "month", "category", name="uq_budget_scope"),)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    business_id = Column(Integer, ForeignKey("businesses.id"), nullable=True, index=True)
    filename = Column(String(255), nullable=False)
    sha256 = Column(String(64), index=True, nullable=False)
    record_type = Column(String(40), nullable=False)
    rows_saved = Column(Integer, default=0)
    saved_at = Column(DateTime(timezone=True), default=utc_now)


Base.metadata.create_all(bind=engine)

app = FastAPI(title="AutoCA", version="3.0.0")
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
    "category": {"category", "cat", "head", "ledger"},
    "reference": {"reference", "ref", "ref_no", "utr", "payment_ref", "utr_no"},
}


class RegisterReq(BaseModel):
    email: str
    password: str = Field(min_length=8)
    name: str = "User"
    role: str = "user"


class LoginReq(BaseModel):
    email: str
    password: str


class BusinessReq(BaseModel):
    name: str
    gstin: str = ""
    address: str = ""


class BudgetReq(BaseModel):
    month: str
    category: str
    limit_amount: float = Field(gt=0)
    business_id: Optional[int] = None


class SaveRecordsRequest(BaseModel):
    records: List[Dict[str, Any]]
    record_type: str = "invoices"  # invoices | payments | income | expense
    business_id: Optional[int] = None
    allow_duplicate: bool = False
    file_meta: Optional[Dict[str, Any]] = None


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120_000).hex()
    return hmac.compare_digest(calc, digest)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def get_current_user(authorization: Optional[str] = Header(default=None), db: Session = Depends(get_db)) -> User:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Authentication required.")
    token = authorization.split(" ", 1)[1].strip()
    sess = db.query(SessionToken).filter(SessionToken.token_hash == hash_token(token)).first()
    if not sess or sess.expires_at < utc_now():
        raise HTTPException(status_code=401, detail="Session expired or invalid.")
    user = db.query(User).filter(User.id == sess.user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found.")
    return user


def verify_business_scope(db: Session, user_id: int, business_id: Optional[int]) -> Optional[int]:
    if business_id is None:
        return None
    biz = db.query(Business).filter(Business.id == business_id, Business.owner_id == user_id).first()
    if not biz:
        raise HTTPException(status_code=403, detail="Business not found or not owned by user.")
    return biz.id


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


def is_header_echo(row: Dict[str, Any]) -> bool:
    inv = str(row.get("invoice_no") or "").strip().lower()
    vendor = str(row.get("vendor") or "").strip().lower()
    return inv in {"invoice_no", "invoice_number", "bill_no"} and vendor in {"vendor", "vendor_name", "party", ""}


def compute_invoice_row(row: Dict[str, Any], idx: int) -> Dict[str, Any]:
    subtotal = parse_num(row.get("subtotal"))
    tax = parse_num(row.get("tax"))
    total = parse_num(row.get("total"))
    math_flag, math_note = "OK", ""

    if subtotal is not None and tax is not None and total is not None:
        expected = round(subtotal + tax, 2)
        if abs(expected - round(total, 2)) > 0.05:
            math_flag = "MISMATCH"
            math_note = f"Expected {expected:.2f} (subtotal+tax), got {total:.2f}"
    elif subtotal is not None and total is not None:
        tax = round(max(0.0, total - subtotal), 2)
    elif tax is not None and total is not None:
        subtotal = round(max(0.0, total - tax), 2)
    elif subtotal is not None and tax is not None:
        total = round(subtotal + tax, 2)
    elif total is not None:
        subtotal, tax = round(total, 2), 0.0
    else:
        subtotal = tax = total = 0.0
        math_flag, math_note = "REVIEW", "Missing amount fields"

    return {
        "invoice_no": str(row.get("invoice_no") or "").strip() or f"INV-{idx + 1:03d}",
        "vendor": str(row.get("vendor") or "").strip() or "Unknown Vendor",
        "category": str(row.get("category") or "").strip() or "General",
        "date": str(row.get("date") or "").strip() or utc_now().strftime("%Y-%m-%d"),
        "subtotal": round(float(subtotal), 2),
        "tax": round(float(tax), 2),
        "total": round(float(total), 2),
        "reference": str(row.get("reference") or "").strip(),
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
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    headers = reader.fieldnames or []
    out = [{(k or "").strip(): (v or "").strip() for k, v in r.items()} for r in reader if any((v or "").strip() for v in r.values())]
    return headers, out


def normalize_records(headers: List[str], raw_rows: List[Dict[str, Any]]) -> Tuple[Dict[str, str], List[str], List[Dict[str, Any]]]:
    mapping = {h: t for h in headers if (t := map_header(h))}
    unmapped = [h for h in headers if h not in mapping]
    rows: List[Dict[str, Any]] = []
    for idx, r in enumerate(raw_rows):
        item = {target: v for k, v in r.items() if (target := mapping.get(k) or map_header(k))}
        if is_header_echo(item):
            continue
        rows.append(compute_invoice_row(item, idx))
    return mapping, unmapped, rows


def build_state_payload(db: Session, user_id: int, business_id: Optional[int]) -> Dict[str, Any]:
    q = db.query(RecordItem).filter(RecordItem.user_id == user_id)
    if business_id is not None:
        q = q.filter(RecordItem.business_id == business_id)
    items = q.order_by(RecordItem.id.desc()).all()

    invoices = [x for x in items if x.record_type == "invoices"]
    payments = [x for x in items if x.record_type == "payments"]
    income = sum(x.total for x in items if x.record_type == "income")
    expense = sum(x.total for x in items if x.record_type == "expense")

    matched, unmatched = [], []
    used = set()
    for inv in invoices:
        hit = None
        for i, pay in enumerate(payments):
            if i in used:
                continue
            same_ref = inv.reference and pay.reference and inv.reference.lower() == pay.reference.lower()
            same_inv = inv.invoice_no and pay.invoice_no and inv.invoice_no.lower() == pay.invoice_no.lower()
            if same_ref or same_inv:
                hit = i
                break
        if hit is not None:
            used.add(hit)
            matched.append({"invoice_no": inv.invoice_no, "delta": round(inv.total - payments[hit].total, 2)})
        else:
            unmatched.append(inv.invoice_no)

    inv_sum = round(sum(x.total for x in invoices), 2)
    pay_sum = round(sum(x.total for x in payments), 2)

    budgets = db.query(BudgetItem).filter(BudgetItem.user_id == user_id, BudgetItem.business_id == business_id).all()
    spend_by_cat: Dict[str, float] = {}
    for x in items:
        if x.record_type in {"expense", "invoices"}:
            spend_by_cat[x.category] = round(spend_by_cat.get(x.category, 0.0) + x.total, 2)

    budget_status = []
    for b in budgets:
        used_amt = spend_by_cat.get(b.category, 0.0)
        pct = round((used_amt / b.limit_amount) * 100, 1) if b.limit_amount else 0.0
        alert = "EXCEEDED" if pct >= 100 else ("WARN_75" if pct >= 75 else "OK")
        budget_status.append({"month": b.month, "category": b.category, "limit": b.limit_amount, "used": used_amt, "pct": pct, "alert": alert})

    logs = db.query(AuditLog).filter(AuditLog.user_id == user_id, AuditLog.business_id == business_id).order_by(AuditLog.id.desc()).limit(20).all()

    return {
        "reconciliation": {
            "total_invoices_amount": inv_sum,
            "total_payments_amount": pay_sum,
            "money_gap": round(inv_sum - pay_sum, 2),
            "income_total": round(income, 2),
            "expense_total": round(expense, 2),
            "net_cashflow": round(income - expense, 2),
            "matched_count": len(matched),
            "unmatched_count": len(unmatched),
        },
        "budgets": budget_status,
        "history": [{"filename": l.filename, "sha256": l.sha256, "rows_saved": l.rows_saved, "saved_at": l.saved_at.isoformat()} for l in logs],
    }


@app.get("/", response_class=HTMLResponse)
def serve_home() -> HTMLResponse:
    if WEB_INDEX.exists():
        return HTMLResponse(WEB_INDEX.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>AutoCA</h1><p>Place UI at web/index.html</p>")


@app.get("/download/autoca.apk")
def download_apk():
    if not APK_PATH.exists():
        raise HTTPException(status_code=404, detail="APK not found")
    return FileResponse(APK_PATH, media_type="application/vnd.android.package-archive", filename="autoca.apk")


@app.post("/api/auth/register")
def register(req: RegisterReq, db: Session = Depends(get_db)):
    email = req.email.strip().lower()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="Email already registered.")
    user = User(email=email, name=req.name.strip() or "User", role=req.role if req.role in {"user", "business", "ca"} else "user", password_hash=hash_password(req.password))
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"id": user.id, "email": user.email, "role": user.role}


@app.post("/api/auth/login")
def login(req: LoginReq, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == req.email.strip().lower()).first()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials.")
    raw_token = secrets.token_urlsafe(32)
    expires = utc_now().replace(microsecond=0)
    from datetime import timedelta
    db.add(SessionToken(user_id=user.id, token_hash=hash_token(raw_token), expires_at=expires + timedelta(days=7)))
    db.commit()
    return {"access_token": raw_token, "token_type": "bearer", "user": {"id": user.id, "email": user.email, "name": user.name, "role": user.role}}


@app.post("/api/businesses")
def create_business(req: BusinessReq, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    biz = Business(owner_id=user.id, name=req.name.strip(), gstin=req.gstin.strip(), address=req.address.strip())
    db.add(biz)
    db.commit()
    db.refresh(biz)
    return {"id": biz.id, "name": biz.name, "gstin": biz.gstin}


@app.get("/api/businesses")
def list_businesses(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(Business).filter(Business.owner_id == user.id).all()
    return [{"id": b.id, "name": b.name, "gstin": b.gstin, "address": b.address} for b in rows]


@app.post("/api/budgets")
def upsert_budget(req: BudgetReq, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    biz_id = verify_business_scope(db, user.id, req.business_id)
    row = db.query(BudgetItem).filter(BudgetItem.user_id == user.id, BudgetItem.business_id == biz_id, BudgetItem.month == req.month, BudgetItem.category == req.category).first()
    if row:
        row.limit_amount = req.limit_amount
    else:
        row = BudgetItem(user_id=user.id, business_id=biz_id, month=req.month, category=req.category.strip(), limit_amount=req.limit_amount)
        db.add(row)
    db.commit()
    return {"status": "saved", "category": row.category, "limit_amount": row.limit_amount}


@app.post("/api/parse")
async def parse_file(file: UploadFile = File(...), user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    sha256 = hashlib.sha256(data).hexdigest()
    ext = Path(file.filename or "upload").suffix.lower()
    if ext not in {".csv", ".txt"}:
        raise HTTPException(status_code=415, detail="Use CSV/TXT for batch parse.")
    headers, raw_rows = rows_from_csv(data)
    mapping, unmapped, rows = normalize_records(headers, raw_rows)
    duplicate = db.query(AuditLog).filter(AuditLog.user_id == user.id, AuditLog.sha256 == sha256).first() is not None
    return {"filename": file.filename, "sha256": sha256, "duplicate_upload": duplicate, "mapping": mapping, "unmapped_columns": unmapped, "row_count": len(rows), "rows": rows}


@app.post("/api/records/save")
def save_records(payload: SaveRecordsRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not payload.records:
        raise HTTPException(status_code=400, detail="Cannot save 0 mapped rows.")
    biz_id = verify_business_scope(db, user.id, payload.business_id)
    meta = payload.file_meta or {}
    sha = str(meta.get("sha256") or "manual")
    if sha != "manual" and not payload.allow_duplicate:
        if db.query(AuditLog).filter(AuditLog.user_id == user.id, AuditLog.business_id == biz_id, AuditLog.sha256 == sha).first():
            raise HTTPException(status_code=409, detail="Duplicate file hash already saved for this workspace.")

    rec_type = payload.record_type if payload.record_type in {"invoices", "payments", "income", "expense"} else "invoices"
    computed = [compute_invoice_row(r, i) for i, r in enumerate(payload.records)]
    for c in computed:
        db.add(RecordItem(user_id=user.id, business_id=biz_id, record_type=rec_type, **c))
    db.add(AuditLog(user_id=user.id, business_id=biz_id, filename=str(meta.get("filename") or "manual_entry"), sha256=sha, record_type=rec_type, rows_saved=len(computed)))
    db.commit()
    return {"saved": len(computed), "state": build_state_payload(db, user.id, biz_id)}


@app.delete("/api/history")
def clear_history(business_id: Optional[int] = None, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    biz_id = verify_business_scope(db, user.id, business_id)
    db.query(AuditLog).filter(AuditLog.user_id == user.id, AuditLog.business_id == biz_id).delete()
    db.commit()
    return {"status": "cleared"}


@app.get("/api/state")
def get_state(business_id: Optional[int] = None, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    biz_id = verify_business_scope(db, user.id, business_id)
    return build_state_payload(db, user.id, biz_id)


@app.post("/api/extract")
async def extract_ocr_guard():
    return JSONResponse(status_code=501, content={"error": "OCR_NOT_CONFIGURED"})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("autoca:app", host="0.0.0.0", port=int(os.environ.get("PORT", "8000")), reload=True)
