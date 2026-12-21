from __future__ import annotations

import json
from datetime import datetime

def render_html_report(title, data):
    body = json.dumps(data, indent=2, default=str)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>{title}</title>
<style>
  body {{ background:#0a0a0f; color:#c8d0e0; font-family:'Fira Mono',monospace; padding:2rem; }}
  h1 {{ color:#e05555; border-bottom:2px solid #e05555; padding-bottom:.5rem; }}
  pre {{ background:#111118; padding:1.5rem; border-radius:8px; overflow-x:auto;
         border-left:4px solid #e05555; font-size:0.85rem; line-height:1.6; }}
  .meta {{ color:#888; font-size:.8rem; margin-bottom:1rem; }}
</style>
</head>
<body>
<h1>🦉 OProc — {title}</h1>
<p class="meta">Generated: {datetime.now().isoformat()} | owlsec.org</p>
<pre>{body}</pre>
</body>
</html>"""
