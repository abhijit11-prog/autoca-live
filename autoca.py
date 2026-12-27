import csv
import hashlib
import hmac
import io
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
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

if DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False}
else:
    connect_args = {"connect_timeout": 10}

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
    role = Column(String(32), default="user", nullable=False)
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
    record_type = Column(String(24), default="invoices", nullable=False)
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
    month = Column(String(7), nullable=False)
    category = Column(String(80), nullable=False)
    limit_amount = Column(Float, nullable=False)
    __table_args__ = (
        UniqueConstraint("user_id", "business_id", "month", "category", name="uq_budget_scope"),
    )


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


app = FastAPI(title="AutoCA", version="3.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def initialize_database() -> None:
    Base.metadata.create_all(bind=engine)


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


class ProfileReq(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str


class ChangePasswordReq(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8)


class RecordUpdateReq(BaseModel):
    invoice_no: Optional[str] = None
    vendor: Optional[str] = None
    category: Optional[str] = None
    date: Optional[str] = None
    subtotal: Optional[float] = None
    tax: Optional[float] = None
    total: Optional[float] = None
    reference: Optional[str] = None


class BusinessUpdateReq(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    gstin: str = ""
    address: str = ""


class BudgetReq(BaseModel):
    month: str
    category: str
    limit_amount: float = Field(gt=0)
    business_id: Optional[int] = None


class SaveRecordsRequest(BaseModel):
    records: List[Dict[str, Any]]
    record_type: str = "invoices"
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


def verify_
