"""
email_security_full.py

Requirements:
pip install --upgrade google-api-python-client google-auth-httplib2 google-auth-oauthlib requests python-whois reportlab
"""

from __future__ import print_function
import os
import os.path
import base64
import re
import hashlib
import json
import time
import requests
import whois
from datetime import datetime, timezone
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from html import escape

# ---------------- CONFIG ----------------
SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']

# Put your keys here
VT_API_KEY = "4a4bd9419cb2cdcae24eb2f846cc6da211e7ab7e57539ba145d5609c087d3381"
ABUSEIPDB_KEY = "7bb22a61bcaa2d3a7683f372e0ca5e329226ceef33dfb517d7c313a57b2fef3c70b2adcb0f346807"

# Other config
MAX_EMAILS = 10  # how many recent emails to analyze
REPORT_DIR = "reports"
VT_BASE = "https://www.virustotal.com/api/v3"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
# ----------------------------------------
WHITELIST_DOMAINS = [
    "google.com", "naukri.com", "linkedin.com", "microsoft.com",
    "apple.com", "github.com", "stackoverflow.com", "amazon.com"
]

# ---- Helpers ----
def ensure_report_dir():
    if not os.path.exists(REPORT_DIR):
        os.makedirs(REPORT_DIR)

def safe_b64decode(data):
    if not data:
        return b""
    # Fix padding
    data += '=' * (-len(data) % 4)
    return base64.urlsafe_b64decode(data)

# ---- Gmail Authentication ----
def gmail_authenticate():
    creds = None
    if os.path.exists('token.json'):
        creds = Credentials.from_authorized_user_file('token.json', SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file('credentials.json', SCOPES)
            creds = flow.run_local_server(port=0)
        with open('token.json', 'w') as token:
            token.write(creds.to_json())
    return build('gmail', 'v1', credentials=creds)

# ---- IOC extraction ----
URL_REGEX = r'(https?://[^\s"\'>]+)'
IP_REGEX = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
DOMAIN_FROM_URL = r'^(?:https?://)?(?:www\.)?([^/]+)'

def extract_urls(text):
    return list(set(re.findall(URL_REGEX, text or "")))

def extract_ips(text):
    return list(set(re.findall(IP_REGEX, text or "")))

def domain_from_url(url):
    m = re.match(DOMAIN_FROM_URL, url)
    if m:
        return m.group(1).lower()
    return None

def sha256_of_bytes(data: bytes):
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()

# ---- VirusTotal helpers ----
VT_HEADERS = {"x-apikey": VT_API_KEY} if VT_API_KEY else {}
def vt_check_url(url):
    if any(domain in url for domain in WHITELIST_DOMAINS):
        return {"whitelisted": True}
    if not VT_API_KEY:
        return {"error": "no_api_key"}
    try:
        # vt expects URL id: base64 urlsafe of url (strip '=')
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        r = requests.get(f"{VT_BASE}/urls/{url_id}", headers=VT_HEADERS, timeout=15)
        if r.status_code == 200:
            attrs = r.json().get('data', {}).get('attributes', {})
            return {
                "last_analysis_stats": attrs.get("last_analysis_stats", {}),
                "reputation": attrs.get("reputation"),
                "last_analysis_date": attrs.get("last_analysis_date")
            }
        else:
            return {"error": r.status_code, "text": r.text}
    except Exception as e:
        return {"error": str(e)}

def vt_check_ip(ip):
    if not VT_API_KEY:
        return {"error": "no_api_key"}
    try:
        r = requests.get(f"{VT_BASE}/ip_addresses/{ip}", headers=VT_HEADERS, timeout=15)
        if r.status_code == 200:
            attrs = r.json().get('data', {}).get('attributes', {})
            return {"last_analysis_stats": attrs.get("last_analysis_stats", {}), "reputation": attrs.get("reputation")}
        return {"error": r.status_code, "text": r.text}
    except Exception as e:
        return {"error": str(e)}

def vt_check_hash(hsh):
    if not VT_API_KEY:
        return {"error": "no_api_key"}
    try:
        r = requests.get(f"{VT_BASE}/files/{hsh}", headers=VT_HEADERS, timeout=15)
        if r.status_code == 200:
            attrs = r.json().get('data', {}).get('attributes', {})
            return {"last_analysis_stats": attrs.get("last_analysis_stats", {}), "reputation": attrs.get("reputation")}
        return {"error": r.status_code, "text": r.text}
    except Exception as e:
        return {"error": str(e)}

# ---- AbuseIPDB ----
def abuseipdb_check(ip):
    if not ABUSEIPDB_KEY:
        return {"error": "no_api_key"}
    try:
        headers = {
            'Key': ABUSEIPDB_KEY,
            'Accept': 'application/json'
        }
        params = {
            'ipAddress': ip,
            'maxAgeInDays': '90'
        }
        r = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=15)
        if r.status_code == 200:
            data = r.json().get('data', {})
            return {
                "abuseConfidenceScore": data.get("abuseConfidenceScore"),
                "countryCode": data.get("countryCode"),
                "isWhitelisted": data.get("isWhitelisted"),
                "isp": data.get("isp"),
                "domain": data.get("domain")
            }
        else:
            return {"error": r.status_code, "text": r.text}
    except Exception as e:
        return {"error": str(e)}

# ---- WHOIS / domain age ----
def whois_check_domain(domain):
    # domain: example.com
    if not domain:
        return {"error": "no_domain"}
    try:
        w = whois.whois(domain)
        # creation_date may be a list or a single date
        created = w.creation_date
        if isinstance(created, list):
            created = created[0] if created else None
        # ensure datetime
        if isinstance(created, str):
            try:
                created = datetime.fromisoformat(created)
            except Exception:
                created = None
        # days since registration
        days_old = None
        if isinstance(created, datetime):
            now = datetime.now(timezone.utc)
            if created.tzinfo is None:
                # treat as naive in UTC
                created = created.replace(tzinfo=timezone.utc)
            days_old = (now - created).days
        return {"creation_date": str(created), "days_old": days_old, "registrar": w.registrar}
    except Exception as e:
        return {"error": str(e)}

# ---- Email analysis (fetch attachments safely) ----
def analyze_email(service, msg_id):
    """
    Returns a dict with extracted IOCs and intel enrichments.
    """
    msg = service.users().messages().get(userId='me', id=msg_id, format='full').execute()
    payload = msg.get('payload', {})
    headers = payload.get('headers', [])

    subject = next((h['value'] for h in headers if h['name'].lower() == 'subject'), None)
    sender = next((h['value'] for h in headers if h['name'].lower() == 'from'), None)
    date_hdr = next((h['value'] for h in headers if h['name'].lower() == 'date'), None)

    # collect body text
    body_text = ""
    attachments = []
    parts = payload.get('parts', [])

    def handle_part(part):
        nonlocal body_text, attachments
        mime = part.get('mimeType', '')
        filename = part.get('filename')
        body = part.get('body', {})
        # If this part contains an attachmentId, fetch it
        att_id = body.get('attachmentId')
        if att_id and filename:
            att_obj = service.users().messages().attachments().get(userId='me', messageId=msg_id, id=att_id).execute()
            data = safe_b64decode(att_obj.get('data'))
            sha = sha256_of_bytes(data)
            attachments.append({"filename": filename, "sha256": sha, "size": len(data)})
            return
        # If inline data
        data = body.get('data')
        if data and mime in ("text/plain", "text/html"):
            try:
                text = safe_b64decode(data).decode('utf-8', errors='ignore')
                body_text += "\n" + text
            except Exception:
                pass
        # If the part has nested parts
        for sub in part.get('parts', []):
            handle_part(sub)

    if parts:
        for p in parts:
            handle_part(p)
    else:
        # maybe payload.body
        body = payload.get('body', {})
        if 'data' in body:
            body_text = safe_b64decode(body.get('data')).decode('utf-8', errors='ignore')

    # Extract IOCs
    urls = extract_urls(body_text)
    ips = extract_ips(body_text)
    domains = list(set([domain_from_url(u) for u in urls if domain_from_url(u)]))

    # Enrichment
    vt_urls = []
    for u in urls:
        vt_urls.append({"url": u, "vt": vt_check_url(u)})
        time.sleep(0.2)  # small throttle

    vt_ips = []
    abuse_ips = []
    for ip in ips:
        vt_ips.append({"ip": ip, "vt": vt_check_ip(ip)})
        abuse_ips.append({"ip": ip, "abuseipdb": abuseipdb_check(ip)})
        time.sleep(0.2)

    vt_attachments = []
    for a in attachments:
        vt_attachments.append({"filename": a['filename'], "sha256": a['sha256'], "vt": vt_check_hash(a['sha256'])})
        time.sleep(0.2)

    whois_info = []
    for d in domains:
        whois_info.append({"domain": d, "whois": whois_check_domain(d)})
        time.sleep(0.2)

    # Simple scoring heuristic (customize as needed)
    score = 0
    reasons = []

    if urls:
        score += 20
        reasons.append("URLs found")
    if ips:
        score += 15
        reasons.append("IPs found")
    if attachments:
        score += 30
        reasons.append("Attachments present")

    # If any vt results show malicious
    def vt_has_malicious(vt_list):
        for item in vt_list:
            vt = item.get('vt')
            if isinstance(vt, dict):
                stats = vt.get('last_analysis_stats') or {}
                if stats.get('malicious', 0) > 3 or stats.get('suspicious', 0) > 3:
                    return True
        return False

    if vt_has_malicious(vt_urls) or vt_has_malicious(vt_ips) or vt_has_malicious(vt_attachments):
        score += 40
        reasons.append("VirusTotal detected malicious/suspicious")

    # AbuseIPDB: high confidence adds score
    for ai in abuse_ips:
        info = ai.get('abuseipdb')
        if isinstance(info, dict) and info.get('abuseConfidenceScore'):
            try:
                sc = int(info['abuseConfidenceScore'])
                if sc >= 50:
                    score += 20
                    reasons.append(f"AbuseIPDB high confidence for {ai.get('ip')}")
            except Exception:
                pass

    # WHOIS: newly registered domains (<30 days)
    for w in whois_info:
        wi = w.get('whois')
        days_old = wi.get('days_old') if isinstance(wi, dict) else None
        if isinstance(days_old, int) and days_old >= 0 and days_old <= 30:
            score += 25
            reasons.append(f"Newly registered domain {w.get('domain')} ({days_old} days)")

    severity = "Low"
    if score >= 60:
        severity = "High"
    elif score >= 40:
        severity = "Medium"
    elif score >= 80:
        severity = "Critical"

    return {
        "id": msg_id,
        "from": sender,
        "subject": subject,
        "date": date_hdr,
        "urls": urls,
        "ips": ips,
        "domains": domains,
        "attachments": attachments,
        "vt_urls": vt_urls,
        "vt_ips": vt_ips,
        "vt_attachments": vt_attachments,
        "abuse_ips": abuse_ips,
        "whois": whois_info,
        "score": score,
        "severity": severity,
        "reasons": reasons
    }

# ---- Reporting: HTML + PDF ----
def generate_html_report(all_reports, out_path):
    """Generate an HTML dashboard report."""
    html = [
        "<!doctype html><html><head><meta charset='utf-8'><title>Email Security Report</title>",
        "<style>",
        """
        body { font-family: Arial, Helvetica, sans-serif; margin: 20px; }
        .report { border: 1px solid #ddd; padding: 15px; margin-bottom: 20px; border-radius: 8px; }
        h2 { margin: 0 0 10px 0 }
        table { border-collapse: collapse; width: 100%; margin-top: 10px }
        th, td { border: 1px solid #eee; padding: 6px; text-align: left; font-size: 13px }
        .sev-Low { color: green; font-weight: 700 }
        .sev-Medium { color: orange; font-weight: 700 }
        .sev-High { color: red; font-weight: 700 }
        .sev-Critical { color: #7b0000; font-weight: 900 }
        """,
        "</style></head><body>",
        f"<h1>Email Security Report - {datetime.now().isoformat()}</h1>"
    ]

    for r in all_reports:
        html.append("<div class='report'>")
        html.append(f"<h2>{escape(r.get('subject') or '(no subject)')}</h2>")
        html.append(
            f"<p><strong>From:</strong> {escape(r.get('from') or '')} "
            f"&nbsp; <strong>Date:</strong> {escape(r.get('date') or '')}</p>"
        )
        html.append(
            f"<p><strong>Score:</strong> "
            f"<span class='sev-{escape(r.get('severity'))}'>"
            f"{r.get('score')} ({r.get('severity')})</span></p>"
        )

        if r.get('reasons'):
            html.append("<p><strong>Reasons:</strong> " +
                        escape(", ".join(r['reasons'])) + "</p>")

        html.append("<h3>Indicators</h3>")
        html.append("<table><tr><th>Type</th><th>Value</th><th>Enrichment</th></tr>")

        # URLs
        for u in r.get('vt_urls', []):
            url = escape(u.get('url'))
            vt_summary = escape(json.dumps(u.get('vt') or {}))
            html.append(
                f"<tr><td>URL</td><td><a href='{url}' target='_blank'>{url}</a></td>"
                f"<td><pre>{vt_summary}</pre></td></tr>"
            )

        # IPs
        for ipobj in r.get('vt_ips', []):
            ip = escape(ipobj.get('ip'))
            vt = escape(json.dumps(ipobj.get('vt') or {}))
            abuse_data = next(
                (a for a in r.get('abuse_ips', []) if a.get('ip') == ip), {}
            )
            abuse_text = abuse_data.get('abuseipdb') if isinstance(abuse_data, dict) else abuse_data
            html.append(
                f"<tr><td>IP</td><td>{ip}</td>"
                f"<td><pre>VT: {vt}\nAbuseIPDB: {escape(json.dumps(abuse_text or {}))}</pre></td></tr>"
            )

        # Attachments
        for att in r.get('vt_attachments', []):
            filename = escape(att.get('filename'))
            sha = escape(att.get('sha256'))
            vt_summary = escape(json.dumps(att.get('vt') or {}))
            html.append(
                f"<tr><td>Attachment</td><td>{filename} ({sha})</td>"
                f"<td><pre>{vt_summary}</pre></td></tr>"
            )

        # WHOIS
        for w in r.get('whois', []):
            d = escape(w.get('domain') or '')
            wi = escape(json.dumps(w.get('whois') or {}))
            html.append(f"<tr><td>WHOIS</td><td>{d}</td><td><pre>{wi}</pre></td></tr>")

        html.append("</table>")
        html.append("</div>")

    html.append("</body></html>")

    with open(out_path, 'w', encoding='utf-8') as f:
        f.write("\n".join(html))

    return out_path


def generate_pdf_report(all_reports, out_path):
    """Generate a PDF summary report."""
    c = canvas.Canvas(out_path, pagesize=letter)
    width, height = letter
    y = height - 40

    # Title
    c.setFont("Helvetica-Bold", 14)
    c.drawString(40, y, f"Email Security Report - {datetime.now().isoformat()}")
    y -= 30
    c.setFont("Helvetica", 10)

    for r in all_reports:
        if y < 120:
            c.showPage()
            y = height - 40
            c.setFont("Helvetica", 10)

        # Subject
        subj = r.get('subject') or "(no subject)"
        c.setFont("Helvetica-Bold", 12)
        c.drawString(40, y, subj[:90])
        y -= 16

        # Metadata
        c.setFont("Helvetica", 9)
        c.drawString(40, y, f"From: {r.get('from') or ''}   Date: {r.get('date') or ''}")
        y -= 14
        c.drawString(40, y, f"Score: {r.get('score')}  Severity: {r.get('severity')}")
        y -= 12

        if r.get('reasons'):
            c.drawString(40, y, "Reasons: " + ", ".join(r['reasons'])[:120])
            y -= 12

        # URLs
        if r.get('urls'):
            c.drawString(40, y, "URLs:")
            y -= 12
            for u in r.get('vt_urls', []):
                c.drawString(60, y, "- " + (u.get('url') or '')[:100])
                y -= 10
                if y < 80:
                    c.showPage()
                    y = height - 40

        # IPs
        if r.get('ips'):
            c.drawString(40, y, "IPs:")
            y -= 12
            for ipobj in r.get('vt_ips', []):
                c.drawString(60, y, "- " + str(ipobj.get('ip')))
                y -= 10
                if y < 80:
                    c.showPage()
                    y = height - 40

        # Attachments
        if r.get('attachments'):
            c.drawString(40, y, "Attachments:")
            y -= 12
            for a in r.get('attachments', []):
                line = f"- {a.get('filename')} ({a.get('sha256')[:12]}...)"
                c.drawString(60, y, line)
                y -= 10
                if y < 80:
                    c.showPage()
                    y = height - 40

        y -= 8

    c.save()
    return out_path

# # ---- Reporting: HTML + PDF ----
# def generate_html_report(all_reports, out_path):
#     html = []
#     html.append("<!doctype html><html><head><meta charset='utf-8'><title>Email Security Report</title>")
#     html.append("<style>")
#     html.append("""
#       body{font-family: Arial, Helvetica, sans-serif; margin:20px;}
#       .report{border:1px solid #ddd;padding:15px;margin-bottom:20px;border-radius:8px;}
#       h2{margin:0 0 10px 0}
#       table{border-collapse:collapse;width:100%; margin-top:10px}
#       th,td{border:1px solid #eee;padding:6px;text-align:left;font-size:13px}
#       .sev-Low{color:green;font-weight:700}
#       .sev-Medium{color:orange;font-weight:700}
#       .sev-High{color:red;font-weight:700}
#       .sev-Critical{color:#7b0000;font-weight:900}
#     """)
#     html.append("</style></head><body>")
#     html.append(f"<h1>Email Security Report - {datetime.now().isoformat()}</h1>")

#     for r in all_reports:
#         html.append("<div class='report'>")
#         html.append(f"<h2>{escape(r.get('subject') or '(no subject)')}</h2>")
#         html.append(f"<p><strong>From:</strong> {escape(r.get('from') or '')} &nbsp; <strong>Date:</strong> {escape(r.get('date') or '')}</p>")
#         html.append(f"<p><strong>Score:</strong> <span class='sev-{escape(r.get('severity'))}'>{r.get('score')} ({r.get('severity')})</span></p>")
#         if r.get('reasons'):
#             html.append("<p><strong>Reasons:</strong> " + escape(", ".join(r.get('reasons'))) + "</p>")

#         html.append("<h3>Indicators</h3>")
#         html.append("<table><tr><th>Type</th><th>Value</th><th>Enrichment</th></tr>")

#         for u in r.get('vt_urls', []):
#             url = escape(u.get('url'))
#             vt = u.get('vt')
#             vt_summary = escape(json.dumps(vt)) if vt else ""
#             html.append(f"<tr><td>URL</td><td><a href='{url}' target='_blank'>{url}</a></td><td><pre>{vt_summary}</pre></td></tr>")

#         for ipobj in r.get('vt_ips', []):
#             ip = escape(ipobj.get('ip'))
#             vt = ipobj.get('vt')
#             abuse = next((a for a in r.get('abuse_ips', []) if a.get('ip') == ip), {})
#             html.append(f"<tr><td>IP</td><td>{ip}</td><td><pre>VT: {escape(json.dumps(vt))}\nAbuseIPDB: {escape(json.dumps(abuse.get('abuseipdb') if isinstance(abuse, dict) else abuse))}</pre></td></tr>")

#         for att in r.get('vt_attachments', []):
#             filename = escape(att.get('filename'))
#             sha = escape(att.get('sha256'))
#             vt = att.get('vt')
#             html.append(f"<tr><td>Attachment</td><td>{filename} ({sha})</td><td><pre>{escape(json.dumps(vt))}</pre></td></tr>")

#         # whois
#         for w in r.get('whois', []):
#             d = escape(w.get('domain') or '')
#             wi = w.get('whois') or {}
#             html.append(f"<tr><td>WHOIS</td><td>{d}</td><td><pre>{escape(json.dumps(wi))}</pre></td></tr>")

#         html.append("</table>")
#         html.append("</div>")

#     html.append("</body></html>")

#     with open(out_path, 'w', encoding='utf-8') as f:
#         f.write("\n".join(html))
#     return out_path

# def generate_pdf_report(all_reports, out_path):
#     c = canvas.Canvas(out_path, pagesize=letter)
#     width, height = letter
#     y = height - 40
#     c.setFont("Helvetica-Bold", 14)
#     c.drawString(40, y, f"Email Security Report - {datetime.now().isoformat()}")
#     y -= 30
#     c.setFont("Helvetica", 10)

#     for r in all_reports:
#         if y < 120:
#             c.showPage()
#             y = height - 40
#             c.setFont("Helvetica", 10)

#         subj = r.get('subject') or "(no subject)"
#         c.setFont("Helvetica-Bold", 12)
#         c.drawString(40, y, subj[:90])
#         y -= 16
#         c.setFont("Helvetica", 9)
#         c.drawString(40, y, f"From: {r.get('from') or ''}   Date: {r.get('date') or ''}")
#         y -= 14
#         c.drawString(40, y, f"Score: {r.get('score')}  Severity: {r.get('severity')}")
#         y -= 12
#         if r.get('reasons'):
#             c.drawString(40, y, "Reasons: " + ", ".join(r.get('reasons'))[:120])
#             y -= 12

#         if r.get('urls'):
#             c.drawString(40, y, "URLs:")
#             y -= 12
#             for u in r.get('vt_urls', []):
#                 txt = u.get('url', '')[:100]
#                 c.drawString(60, y, "- " + txt)
#                 y -= 10
#                 if y < 80:
#                     c.showPage()
#                     y = height - 40

#         if r.get('ips'):
#             c.drawString(40, y, "IPs:")
#             y -= 12
#             for ipobj in r.get('vt_ips', []):
#                 ip = ipobj.get('ip')
#                 c.drawString(60, y, "- " + str(ip))
#                 y -= 10
#                 if y < 80:
#                     c.showPage()
#                     y = height - 40

#         if r.get('attachments'):
#             c.drawString(40, y, "Attachments:")
#             y -= 12
#             for a in r.get('attachments', []):
#                 line = f"- {a.get('filename')} ({a.get('sha256')[:12]}...)"
#                 c.drawString(60, y, line)
#                 y -= 10
#                 if y < 80:
#                     c.showPage()
#                     y = height - 40

#         y -= 8

#     c.save()
#     return out_path

# ---- Main runner ----
def main():
    ensure_report_dir()
    service = gmail_authenticate()
    # fetch message ids
    res = service.users().messages().list(userId='me', maxResults=MAX_EMAILS).execute()
    messages = res.get('messages', [])
    if not messages:
        print("No messages found.")
        return

    all_reports = []
    for m in messages:
        msg_id = m.get('id')
        try:
            rpt = analyze_email(service, msg_id)
            all_reports.append(rpt)
            print(f"Analyzed {rpt.get('subject') or msg_id}: score {rpt.get('score')}, severity {rpt.get('severity')}")
        except Exception as e:
            print(f"Error analyzing message {msg_id}: {e}")

    # Save HTML and PDF
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    html_path = os.path.join(REPORT_DIR, f"email_report_{ts}.html")
    pdf_path = os.path.join(REPORT_DIR, f"email_report_{ts}.pdf")

    generate_html_report(all_reports, html_path)
    generate_pdf_report(all_reports, pdf_path)

    print(f"Saved reports: {html_path} and {pdf_path}")

if __name__ == '__main__':
    main()
