"""Static e-mail inspection: the MIME tree of an untrusted .eml walked within fixed bounds, its headers, readable text
and links, and (for the quick triage) each attachment's static triage. Nothing here touches the database, a session or
the network, so the isolated analysis process (socify/analysis_sandbox.py) runs it; the web process never parses an
uploaded message itself."""

import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

from .autopsy_static_analysis import inspect_static_bytes
from .file_names import evidence_filename
from .validation import ValidationError

MAXIMUM = 2 * 1024 * 1024
MAX_MIME_DEPTH = 5
MAX_ATTACHMENTS = 25
MAX_MIME_PARTS = 100
LIMITATION = "Static MIME inspection only. Headers, including Authentication-Results, are untrusted source text; SPF/DKIM are not independently verified. URLs are not visited, attachments are not executed, and absence of findings does not establish safety."


class MailText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.links, self.hidden = [], [], 0

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self.hidden += 1
        if tag in {"p", "div", "br", "li"}:
            self.text.append("\n")
        for key, value in attrs:
            if key == "href" and value and re.match(r"https?://", value, re.I):
                self.links.append(value[:2048])

    def handle_endtag(self, tag):
        if tag in {"script", "style"}:
            self.hidden = max(0, self.hidden - 1)

    def handle_data(self, data):
        if not self.hidden:
            self.text.append(data)


def inspect_email(content: bytes) -> dict:
    if not content or len(content) > MAXIMUM:
        raise ValidationError("حجم رسالة EML يجب ألا يتجاوز 2 MiB")
    try:
        message = BytesParser(policy=policy.default).parsebytes(content)
    except RecursionError as exc:
        raise ValidationError("تداخل أجزاء MIME يتجاوز الحد المسموح") from exc
    if not any(message.get(key) for key in ("From", "To", "Subject", "Message-ID")):
        raise ValidationError("الملف لا يحتوي رؤوس رسالة EML معروفة")
    # The one MIME walker (also used by the quick triage): the entire tree, and its header count, is validated before
    # any header is read or any part decoded.
    leaves, part_count = _walk_mime_parts(message)
    headers = {}
    for key in ("From", "To", "Cc", "Reply-To", "Subject", "Date", "Message-ID", "Return-Path", "Authentication-Results", "Received-SPF"):
        headers[key] = "\n".join(str(value) for value in message.get_all(key, []))[:4096]
    attachments: list[dict] = []
    plain: list[str] = []
    html_text: list[str] = []
    links: list[str] = []
    for part, is_attachment in leaves:
        data = part.get_payload(decode=True) or b""
        if not isinstance(data, bytes):
            raise ValidationError("محتوى جزء MIME ليس بيانات ثنائية صالحة")
        filename = part.get_filename()
        if is_attachment:
            digest = hashlib.sha256(data).hexdigest()
            attachments.append(
                {
                    "filename": evidence_filename(str(filename or ""), data, "attachment"),
                    "content_type": part.get_content_type()[:100],
                    "size": len(data),
                    "sha256": digest,
                }
            )
            continue
        _collect_text(part, data, plain, html_text, links)
    body = "\n".join(plain or html_text)
    return {
        "headers": headers,
        "body": body[:16384],
        "body_truncated": len(body) > 16384,
        "urls": list(dict.fromkeys(value[:2048] for value in links))[:100],
        "attachments": attachments,
        "mime_parts": part_count,
        "limitations": LIMITATION,
    }


def _email_domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].strip().lower() if "@" in addr else ""


def inspect_email_with_attachment_triage(content: bytes) -> dict:
    max_eml_bytes = 5 * 1024 * 1024
    if not content or len(content) > max_eml_bytes:
        raise ValidationError("حجم رسالة EML يجب ألا يتجاوز 5 MiB")
    try:
        message = BytesParser(policy=policy.default).parsebytes(content)
    except RecursionError as exc:
        raise ValidationError("تداخل أجزاء MIME يتجاوز الحد المسموح") from exc
    if not any(message.get(key) for key in ("From", "To", "Subject", "Message-ID")):
        raise ValidationError("الملف لا يحتوي رؤوس رسالة EML معروفة")
    # The tree and its header count are validated before any header is read.
    leaves, part_count = _walk_mime_parts(message)
    headers = {}
    for key in ("From", "To", "Cc", "Reply-To", "Subject", "Date", "Message-ID", "Return-Path", "Authentication-Results", "Received-SPF"):
        headers[key] = "\n".join(str(value) for value in message.get_all(key, []))[:4096]

    sender_email = parseaddr(headers.get("From", ""))[1].strip().lower()
    reply_to_email = parseaddr(headers.get("Reply-To", ""))[1].strip().lower()
    return_path_email = parseaddr(headers.get("Return-Path", ""))[1].strip().lower()

    header_flags: list[dict] = []
    email_risk = 0

    def add_header_flag(code: str, severity: str, points: int, detail: str) -> None:
        nonlocal email_risk
        if not any(f["code"] == code for f in header_flags):
            header_flags.append({"code": code, "severity": severity, "detail": detail})
            email_risk = min(100, email_risk + points)

    _flag_email_headers(add_header_flag, headers, reply_to_email, return_path_email, sender_email)

    attachments, email_risk, html_text, links, plain = _triage_email_parts(email_risk, leaves)

    urls = list(dict.fromkeys(value.rstrip(".,);]")[:2048] for value in links))[:100]
    if any("xn--" in u.lower() or re.match(r"^https?://(?:\d{1,3}\.){3}\d{1,3}", u) for u in urls):
        add_header_flag("suspicious_url_host", "high", 30, "تحتوي الرسالة على رابط IP مباشر أو نطاق Punycode.")

    email_verdict = "high_risk" if email_risk >= 65 else "suspicious" if email_risk >= 30 else "low_signal_static_only"
    body = "\n".join(plain or html_text)
    return {
        "headers": headers,
        "sender_email": sender_email or None,
        "reply_to_email": reply_to_email or None,
        "return_path_email": return_path_email or None,
        "header_flags": header_flags,
        "email_risk_score": email_risk,
        "email_verdict": email_verdict,
        "body": body[:16384],
        "body_truncated": len(body) > 16384,
        "urls": urls,
        "attachments": attachments,
        "mime_parts": part_count,
        "execution": "never executed",
        "limitations": LIMITATION,
    }


def _flag_email_headers(add_header_flag, headers, reply_to_email, return_path_email, sender_email):
    """Flag a sender domain that differs from Reply-To or Return-Path, failed SPF, DKIM or DMARC results and pressure wording in the subject."""
    sender_dom = _email_domain(sender_email)
    reply_dom = _email_domain(reply_to_email)
    return_dom = _email_domain(return_path_email)
    if sender_dom and reply_dom and sender_dom != reply_dom:
        add_header_flag("reply_to_domain_mismatch", "high", 35, f"نطاق Reply-To ({reply_dom}) يختلف عن نطاق المرسل From ({sender_dom}).")
    if sender_dom and return_dom and sender_dom != return_dom:
        add_header_flag("return_path_domain_mismatch", "medium", 20, f"نطاق Return-Path ({return_dom}) يختلف عن نطاق المرسل ({sender_dom}).")

    auth_blob = f"{headers.get('Authentication-Results', '')}\n{headers.get('Received-SPF', '')}".lower()
    if any(tok in auth_blob for tok in ("spf=fail", "spf=softfail", "dkim=fail", "dmarc=fail")):
        add_header_flag("auth_failure_claimed", "high", 35, "رؤوس المصادقة تسجل فشل SPF أو DKIM أو DMARC.")

    subj_lower = headers.get("Subject", "").lower()
    if any(tok in subj_lower for tok in ("urgent", "wire", "invoice", "password", "suspended", "عاجل", "حوالة", "تحديث كلمة المرور")):
        add_header_flag("urgent_lure_subject", "low", 10, "عنوان الرسالة يستخدم صياغة استعجال شائعة في التصيد.")


def _collect_text(part, data: bytes, plain: list[str], html_text: list[str], links: list[str]) -> None:
    """A text part's readable text and links, the same way for full inspection and the quick triage."""
    try:
        text = data.decode(part.get_content_charset() or "utf-8", errors="replace")
    except LookupError:
        text = data.decode("utf-8", errors="replace")
    text = text[:65536]
    if part.get_content_type() == "text/html":
        parser = MailText()
        parser.feed(text)
        html_text.append("".join(parser.text))
        links.extend(parser.links)
    else:
        plain.append(text)
    links.extend(re.findall(r"https?://[^\s<>\"']+", text, re.I))


def _walk_mime_parts(message):
    """Walk the MIME tree depth-first within the depth, part, header and attachment limits, returning its leaf parts."""
    pending = [(message, 0)]
    leaves = []
    part_count, header_count, attachment_count = 0, 0, 0
    while pending:
        part, depth = pending.pop()
        if depth > MAX_MIME_DEPTH:
            raise ValidationError("تداخل أجزاء MIME يتجاوز الحد المسموح")
        part_count += 1
        header_count += len(part.keys())
        if part_count > MAX_MIME_PARTS or header_count > 200:
            raise ValidationError("عدد أجزاء MIME أو رؤوس الرسالة يتجاوز الحد المسموح")
        is_attachment = (
            bool(part.get_filename())
            or part.get_content_disposition() == "attachment"
            or (not part.is_multipart() and part.get_content_type() not in {"text/plain", "text/html"})
        )
        if is_attachment:
            attachment_count += 1
            if attachment_count > MAX_ATTACHMENTS:
                raise ValidationError("عدد المرفقات يتجاوز الحد المسموح")
        if part.is_multipart():
            children = part.get_payload()
            if not isinstance(children, list):
                raise ValidationError("بنية MIME غير صالحة")
            if len(children) + len(pending) + part_count > MAX_MIME_PARTS:
                raise ValidationError("عدد أجزاء MIME أو رؤوس الرسالة يتجاوز الحد المسموح")
            pending.extend((child, depth + 1) for child in reversed(children))
            continue
        leaves.append((part, is_attachment))
    return leaves, part_count


def _triage_email_parts(email_risk, leaves):
    """Triage attachments statically without running them and collect the plain text, HTML text and links of the other parts; returns the raised risk score with them."""
    attachments: list[dict] = []
    plain: list[str] = []
    html_text: list[str] = []
    links: list[str] = []
    for part, is_attachment in leaves:
        data = part.get_payload(decode=True) or b""
        if not isinstance(data, bytes):
            raise ValidationError("محتوى جزء MIME ليس بيانات ثنائية صالحة")
        raw_filename = str(part.get_filename() or "")
        if is_attachment:
            digest = hashlib.sha256(data).hexdigest()
            triage = (
                inspect_static_bytes(raw_filename or "attachment.bin", data, part.get_content_type())
                if data
                else {
                    "filename": raw_filename or "empty.bin",
                    "size": 0,
                    "sha256": digest,
                    "verdict": "low_signal_static_only",
                    "risk_score": 0,
                    "flags": [],
                    "execution": "never executed",
                }
            )
            email_risk = max(email_risk, min(100, email_risk // 2 + int(triage.get("risk_score", 0))))
            attachments.append(
                {
                    "filename": evidence_filename(raw_filename, data, "attachment"),
                    "original_filename": raw_filename or "attachment.bin",
                    "content_type": part.get_content_type()[:100],
                    "size": len(data),
                    "sha256": digest,
                    "triage": triage,
                }
            )
            continue
        _collect_text(part, data, plain, html_text, links)
    return attachments, email_risk, html_text, links, plain


# Every message the static inspectors refuse an input with. The isolated analysis process returns one of these, and the
# web process shows nothing else (socify.autopsy_worker.compute_triage); tests/unit/test_isolated_triage.py checks the
# list against the inspectors' source.
TRIAGE_REFUSALS = frozenset(
    {
        "حجم رسالة EML يجب ألا يتجاوز 2 MiB",
        "حجم رسالة EML يجب ألا يتجاوز 5 MiB",
        "تداخل أجزاء MIME يتجاوز الحد المسموح",
        "الملف لا يحتوي رؤوس رسالة EML معروفة",
        "محتوى جزء MIME ليس بيانات ثنائية صالحة",
        "عدد أجزاء MIME أو رؤوس الرسالة يتجاوز الحد المسموح",
        "عدد المرفقات يتجاوز الحد المسموح",
        "بنية MIME غير صالحة",
        "الملف فارغ ولا يمكن فحصه",
        "يتجاوز حجم الملف الحد الأقصى للفحص الساكن السريع (10 MiB)",
        "تعذر إكمال فحص قواعد YARA",
    }
)

# A small message that reaches the header registry, the content manager, quoted-printable and base64 decoding and the
# HTML reader, so the isolated process has loaded them before its filesystem boundary closes.
_WARM_UP = (
    b"From: a@example.test\r\nTo: b@example.test\r\nSubject: =?utf-8?b?2KfYrtiq2KjYp9ix?=\r\nMessage-ID: <1@example.test>\r\n"
    b"Reply-To: c@example.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
    b"--b\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
    b'<p>=D8=A7 <a href=3D"https://example.test">x</a></p>\r\n'
    b'--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="a.bin"\r\n'
    b"Content-Transfer-Encoding: base64\r\n\r\nUEsDBA==\r\n--b--\r\n"
)


def warm_up() -> None:
    inspect_email(_WARM_UP)
    inspect_email_with_attachment_triage(_WARM_UP)
