import io
import os
from typing import Tuple

from docx import Document as DocxDocument
from pypdf import PdfReader

SUPPORTED_EXTENSIONS = {".pdf", ".docx", ".md", ".txt"}
MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB


def extract_text_from_bytes(filename: str, data: bytes, mime_type: str | None = None) -> Tuple[str, str]:
    """
    Extracts plain text from PDF, DOCX, MD, or TXT bytes.
    Returns (extracted_text, resolved_mime_type).
    """
    if not data:
        raise ValueError("Uploaded file is empty")
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"File exceeds maximum allowed size of {MAX_FILE_BYTES // (1024 * 1024)} MB")

    ext = os.path.splitext(filename or "")[1].lower()
    if ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(f"Unsupported file type '{ext}'. Allowed: {sorted(SUPPORTED_EXTENSIONS)}")

    if ext == ".pdf":
        reader = PdfReader(io.BytesIO(data))
        pages = [page.extract_text() or "" for page in reader.pages]
        text = "\n\n".join(p.strip() for p in pages if p.strip())
        return text, mime_type or "application/pdf"

    if ext == ".docx":
        doc = DocxDocument(io.BytesIO(data))
        paragraphs = [p.text.strip() for p in doc.paragraphs if p.text.strip()]
        return "\n\n".join(paragraphs), mime_type or "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

    # .md and .txt
    text = data.decode("utf-8", errors="replace").strip()
    resolved = "text/markdown" if ext == ".md" else "text/plain"
    return text, mime_type or resolved