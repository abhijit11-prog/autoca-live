AutoCA corrected project

Folder layout after extraction:
  autoca.py
  web/index.html
  README.txt

Install dependencies:
  python -m pip install easyocr pillow numpy pymupdf openpyxl

Render start command:
  uvicorn autoca:app --host 0.0.0.0 --port $PORT

Local run:
  python autoca.py

Open in browser:
  http://127.0.0.1:8000

Set DATABASE_URL in Render to the Neon PostgreSQL connection string. Include
sslmode=require if it is not already present. The app initializes its tables
when FastAPI starts and gives up on an unreachable PostgreSQL connection after
10 seconds.

Important:
- EasyOCR may download model weights on first use. The first OCR run can take time.
- Use a clear, straight, well-lit image with the entire invoice visible.
- The OCR parser is heuristic: it cannot guarantee every supplier's invoice layout.
- Verify all extracted fields against the original invoice before saving.
- This is a local review-only prototype, not GST filing software.
