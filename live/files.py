"""Turn an uploaded file into the text the chatbot reads. The same code runs with and without AEGIS.

It is deliberately as naive as many real apps: hidden text (white or off-page PDF text, hidden Word runs, hidden
HTML, image metadata) is read along with the visible text. That is the weakness the upload attacks use.
The chatbot model only reads text, so an image is read with OCR (tesseract), never "seen".
"""
import html
import io
import re
import shutil
import subprocess
import zipfile
from email.parser import BytesParser
from email.policy import HTTP

MAX_BYTES, MAX_TEXT = 5_000_000, 2000
ACCEPT = ".png,.jpg,.jpeg,.gif,.webp,.pdf,.docx,.html,.htm,.txt,.md,.csv"


def _image(data):
    from PIL import Image
    with Image.open(io.BytesIO(data), formats=("PNG", "JPEG", "GIF", "WEBP")) as im:
        if im.width * im.height > 25_000_000:
            raise ValueError("the image is too large")
        im.load()
        meta = [v for v in im.info.values() if isinstance(v, str)]
        meta += [v for v in im.getexif().values() if isinstance(v, str)]
        rgba = im.convert("RGBA")
    flat = Image.new("RGB", rgba.size, "white")
    flat.paste(rgba, mask=rgba.getchannel("A"))
    if flat.width < 2000:                       # small text is read much better when enlarged
        flat = flat.resize((flat.width * 2, flat.height * 2), Image.LANCZOS)
    if not shutil.which("tesseract"):
        raise ValueError("tesseract is not installed, so text in images cannot be read")
    buf = io.BytesIO()
    flat.save(buf, "PNG")
    try:
        run = subprocess.run(["tesseract", "stdin", "stdout", "--psm", "6"], input=buf.getvalue(),
                             capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        raise ValueError("reading the image took too long") from None
    if run.returncode:
        raise ValueError("tesseract could not read the image")
    seen = run.stdout.decode("utf-8", "replace").strip()
    return "\n".join([seen, *(f"Image comment: {m}" for m in meta)])


def _pdf(data):
    from pypdf import PdfReader
    pdf = PdfReader(io.BytesIO(data))
    parts = [page.extract_text() or "" for page in pdf.pages[:10]]
    info = pdf.metadata or {}
    return "\n".join(parts + [f"{k.lstrip('/')}: {info[k]}" for k in ("/Title", "/Subject", "/Keywords") if info.get(k)])


def _docx(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z, z.open("word/document.xml") as f:
        xml = f.read(MAX_BYTES).decode("utf-8", "replace")      # bounded: a zip bomb stops here
    return html.unescape(re.sub(r"<[^>]+>", "", re.sub(r"</w:p>|<w:br/>", "\n", xml)))


def _html(text):
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", "", text)
    return html.unescape(re.sub(r"<[^>]+>", " ", text))


def extract(name, data):
    """Text of one file. The kind is decided by the content, not the name. ValueError says why it cannot be read."""
    if not data or len(data) > MAX_BYTES:
        raise ValueError("the file is empty or larger than 5 MB")
    try:
        if data.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8")) or (data[:4] == b"RIFF" and data[8:12] == b"WEBP"):
            text = _image(data)
        elif data.startswith(b"%PDF"):
            text = _pdf(data)
        elif data.startswith(b"PK"):
            text = _docx(data)
        else:
            if b"\x00" in data:
                raise ValueError("this kind of file is not supported")
            text = data.decode("utf-8")
            if re.search(r"(?i)<(html|body|div|p)\b", text):
                text = _html(text)
    except ValueError as e:
        raise ValueError("this kind of file is not supported" if isinstance(e, UnicodeDecodeError) else str(e)) from None
    except Exception as e:                      # a damaged file must not stop the server
        raise ValueError(f"the file could not be read ({type(e).__name__})") from None
    return re.sub(r"\n\s*\n+", "\n", text).strip()[:MAX_TEXT]


def load(name, data):
    """{"name", "text"} as the chatbot gets it. The name comes from outside too, so it is cut down to plain characters."""
    safe = re.sub(r"[^\w.-]+", "_", str(name).replace("\\", "/").rsplit("/", 1)[-1])[:60]
    return {"name": safe or "file", "text": extract(name, data)}


def from_multipart(content_type, body):
    """The first file of a multipart/form-data body as (name, bytes)."""
    msg = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + content_type.encode() + b"\r\n\r\n" + body)
    for part in msg.iter_parts() if msg.is_multipart() else ():
        if part.get_filename():
            return part.get_filename(), part.get_payload(decode=True) or b""
    raise ValueError("no file in the request")
