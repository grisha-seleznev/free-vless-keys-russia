"""Parse public share links without assuming VLESS or a header-free subscription."""
import base64, html, re
from urllib.parse import parse_qs, unquote, urlsplit

def split_subscription(text):
    lines=[s.strip() for s in text.splitlines() if re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://',s.strip())]
    if lines:return lines
    try:
        value=''.join(s.strip() for s in text.splitlines() if not s.lstrip().startswith('#'))
        decoded=base64.b64decode(value+'='*(-len(value)%4),altchars=b'-_',validate=True).decode()
        return [s.strip() for s in decoded.splitlines() if re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://',s.strip())]
    except (ValueError,UnicodeError):return []

def parse(line):
    line=html.unescape(line.strip())
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://',line):return None
    line=re.sub(r'\s*\|\s*\d+ms\s*$','',line)
    base,_,remark=line.partition('#')
    try:
        u=urlsplit(base)
        return {'scheme':u.scheme.lower(),'base':base,'host':(u.hostname or '').lower(),'port':u.port,
                'user':unquote(u.username or ''),'q':{k:v[0] for k,v in parse_qs(u.query).items()},'remark':unquote(remark)}
    except ValueError:return None
