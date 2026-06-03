from flask import Flask, render_template, request, jsonify, session, Response, redirect
import requests
import whois
import socket
import dns.resolver
import hashlib
import re
from datetime import datetime
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)
app.secret_key = 'reconmaster_secret_2024'

USERS = {
    "admin": hashlib.sha256("admin123".encode()).hexdigest(),
    "user":  hashlib.sha256("user123".encode()).hexdigest(),
}

# In-memory scan history
scan_history = []
history_counter = [0]

def normalize(url):
    domain = url.replace('https://','').replace('http://','').split('/')[0].strip()
    return domain

def get_ip(domain):
    try:
        ip = socket.gethostbyname(domain)
        return {"ip": ip, "success": True}
    except Exception as e:
        return {"ip": "Not found", "success": False, "error": str(e)}

def get_geolocation(ip):
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        data = r.json()
        if data.get('status') == 'success':
            return {
                "country": data.get('country', 'N/A'),
                "region": data.get('regionName', 'N/A'),
                "city": data.get('city', 'N/A'),
                "isp": data.get('isp', 'N/A'),
                "org": data.get('org', 'N/A'),
                "lat": data.get('lat', 0),
                "lon": data.get('lon', 0),
                "timezone": data.get('timezone', 'N/A'),
                "success": True
            }
        return {"success": False, "country": "N/A", "city": "N/A", "isp": "N/A",
                "region": "N/A", "org": "N/A", "timezone": "N/A", "lat": 0, "lon": 0}
    except:
        return {"success": False, "country": "N/A", "city": "N/A", "isp": "N/A",
                "region": "N/A", "org": "N/A", "timezone": "N/A", "lat": 0, "lon": 0}

def get_whois(domain):
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        expiry = w.expiration_date
        updated = w.updated_date
        if isinstance(creation, list): creation = creation[0]
        if isinstance(expiry, list): expiry = expiry[0]
        if isinstance(updated, list): updated = updated[0]
        # Registrant name — try multiple fields
        registrant = (
            getattr(w, 'name', None) or
            getattr(w, 'registrant_name', None) or
            getattr(w, 'org', None) or
            getattr(w, 'registrant', None) or
            'N/A'
        )
        if isinstance(registrant, list):
            registrant = registrant[0] if registrant else 'N/A'
        return {
            "domain": str(w.domain_name or domain),
            "registrar": str(w.registrar or 'N/A'),
            "registrant": str(registrant),
            "creation_date": str(creation)[:10] if creation else 'N/A',
            "expiry_date": str(expiry)[:10] if expiry else 'N/A',
            "updated_date": str(updated)[:10] if updated else 'N/A',
            "name_servers": list(w.name_servers or [])[:4],
            "status": str(w.status[0] if isinstance(w.status, list) else w.status or 'N/A'),
            "country": str(w.country or 'N/A'),
            "emails": str(w.emails[0] if isinstance(w.emails, list) and w.emails else w.emails or 'N/A'),
            "success": True
        }
    except:
        return {"domain": domain, "registrar": "N/A", "registrant": "N/A",
                "creation_date": "N/A", "expiry_date": "N/A", "updated_date": "N/A",
                "name_servers": [], "status": "N/A", "country": "N/A",
                "emails": "N/A", "success": False}

def get_dns(domain):
    record_types = ['A', 'MX', 'NS', 'TXT', 'CNAME', 'AAAA']
    results = {}
    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=4)
            results[rtype] = [str(r) for r in answers]
        except:
            results[rtype] = []
    return results

def get_ports(domain):
    common_ports = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
        53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP',
        443: 'HTTPS', 445: 'SMB', 3306: 'MySQL',
        3389: 'RDP', 5432: 'PostgreSQL', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt'
    }
    open_ports = []
    closed_ports = []
    try:
        ip = socket.gethostbyname(domain)
        for port, service in common_ports.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    open_ports.append({"port": port, "service": service, "status": "open"})
                else:
                    closed_ports.append({"port": port, "service": service, "status": "closed"})
                sock.close()
            except:
                closed_ports.append({"port": port, "service": service, "status": "closed"})
        return {"open": open_ports, "closed": closed_ports[:5], "total_scanned": len(common_ports), "success": True}
    except:
        return {"open": [], "closed": [], "total_scanned": 0, "success": False}

def get_subdomains(domain):
    common_subs = [
        'www', 'mail', 'ftp', 'admin', 'blog', 'api',
        'dev', 'test', 'staging', 'shop', 'portal',
        'vpn', 'remote', 'secure', 'mobile', 'app',
        'support', 'help', 'news', 'cdn', 'smtp'
    ]
    found = []
    not_found = []
    for sub in common_subs:
        try:
            full = f"{sub}.{domain}"
            socket.gethostbyname(full)
            found.append(full)
        except:
            not_found.append(f"{sub}.{domain}")
    return {"found": found, "not_found": not_found[:5], "total_checked": len(common_subs), "success": True}

def get_technologies(domain):
    techs = []
    try:
        url = f"http://{domain}"
        r = requests.get(url, timeout=6, verify=False)
        headers = r.headers
        content = r.text.lower()
        server = headers.get('Server', '')
        if server: techs.append({"name": server, "category": "Server"})
        powered = headers.get('X-Powered-By', '')
        if powered: techs.append({"name": powered, "category": "Framework"})
        if 'wordpress' in content or 'wp-content' in content:
            techs.append({"name": "WordPress", "category": "CMS"})
        if 'jquery' in content:
            techs.append({"name": "jQuery", "category": "JavaScript"})
        if 'bootstrap' in content:
            techs.append({"name": "Bootstrap", "category": "CSS Framework"})
        if 'react' in content:
            techs.append({"name": "React", "category": "JavaScript"})
        if 'angular' in content:
            techs.append({"name": "Angular", "category": "JavaScript"})
        if 'vue' in content:
            techs.append({"name": "Vue.js", "category": "JavaScript"})
        if 'google-analytics' in content or 'gtag' in content:
            techs.append({"name": "Google Analytics", "category": "Analytics"})
        if 'cloudflare' in str(headers).lower():
            techs.append({"name": "Cloudflare", "category": "CDN/Security"})
        return {"technologies": techs, "status_code": r.status_code, "success": True}
    except:
        return {"technologies": [], "status_code": 0, "success": False}

def calculate_risk(ports_data, dns_data, whois_data, subdomains_data):
    """Calculate a risk score from 0-100 and return score, level, color, items."""
    score = 0
    risk_items = []

    # Open ports risk
    open_ports = ports_data.get('open', [])
    dangerous_ports = {21: 'FTP', 23: 'Telnet', 445: 'SMB', 3389: 'RDP', 3306: 'MySQL', 5432: 'PostgreSQL'}
    for p in open_ports:
        if p['port'] in dangerous_ports:
            score += 15
            risk_items.append(f"⚠️ Dangerous port {p['port']} ({p['service']}) is open — HIGH RISK")
        else:
            score += 5
            risk_items.append(f"ℹ️ Port {p['port']} ({p['service']}) is open")

    # DNS risks
    txt_records = dns_data.get('TXT', [])
    has_spf = any('v=spf1' in r for r in txt_records)
    has_dmarc = any('dmarc' in r.lower() for r in txt_records)
    if not has_spf:
        score += 10
        risk_items.append("⚠️ No SPF record — domain vulnerable to email spoofing")
    if not has_dmarc:
        score += 10
        risk_items.append("⚠️ No DMARC record — phishing emails can spoof this domain")

    # WHOIS risks
    expiry = whois_data.get('expiry_date', 'N/A')
    if expiry != 'N/A':
        try:
            exp_date = datetime.strptime(expiry, '%Y-%m-%d')
            days_left = (exp_date - datetime.now()).days
            if days_left < 30:
                score += 20
                risk_items.append(f"🚨 Domain expires in {days_left} days — CRITICAL")
            elif days_left < 90:
                score += 10
                risk_items.append(f"⚠️ Domain expires in {days_left} days — renew soon")
        except:
            pass

    # Subdomain exposure
    found_subs = subdomains_data.get('found', [])
    risky_subs = ['admin', 'dev', 'test', 'staging', 'ftp', 'remote', 'vpn']
    for sub in found_subs:
        sub_name = sub.split('.')[0]
        if sub_name in risky_subs:
            score += 8
            risk_items.append(f"⚠️ Sensitive subdomain exposed: {sub}")

    score = min(score, 100)

    if score >= 70:
        level = "CRITICAL RISK"
        color = "#ff3366"
    elif score >= 45:
        level = "HIGH RISK"
        color = "#ff006e"
    elif score >= 25:
        level = "MEDIUM RISK"
        color = "#ffaa00"
    else:
        level = "LOW RISK"
        color = "#00ff88"

    return score, level, color, risk_items

def domain_actually_exists(domain):
    """
    Returns (exists: bool, reason: str).
    DNS-only check — fast, reliable, no HTTP requests.
    Uses Google/Cloudflare public DNS to avoid ISP hijacking.
    """
    # Step 1: Basic socket resolution
    try:
        socket.gethostbyname(domain)
    except socket.gaierror:
        return False, f"Domain '{domain}' could not be resolved. Please check the spelling and try again."

    # Step 2: Confirm via public DNS resolver (bypasses ISP wildcard hijacking)
    resolver = dns.resolver.Resolver()
    resolver.nameservers = ['8.8.8.8', '8.8.4.4', '1.1.1.1']
    resolver.lifetime = 5

    for rtype in ('A', 'NS', 'MX', 'AAAA'):
        try:
            ans = resolver.resolve(domain, rtype)
            if ans:
                return True, "ok"
        except dns.resolver.NXDOMAIN:
            return False, f"Domain '{domain}' does not exist. Please enter a real domain like google.com"
        except dns.resolver.NoAnswer:
            continue
        except Exception:
            continue

    return False, f"Domain '{domain}' has no DNS records. Please enter a real, active domain."

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()
    hashed = hashlib.sha256(password.encode()).hexdigest()
    if username in USERS and USERS[username] == hashed:
        session['user'] = username
        return jsonify({"success": True, "username": username})
    return jsonify({"success": False, "error": "Invalid username or password"})

@app.route('/logout', methods=['POST'])
def logout():
    session.pop('user', None)
    return jsonify({"success": True})

@app.route('/recon', methods=['POST'])
def recon():
    if 'user' not in session:
        return jsonify({"error": "Not logged in"}), 401
    data = request.get_json()
    target = data.get('target', '').strip()
    if not target:
        return jsonify({"error": "No target provided"}), 400

    domain = normalize(target)

    # ── DOMAIN FORMAT VALIDATION ──
    domain_regex = re.compile(
        r'^(?:[a-zA-Z0-9]'
        r'(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)'
        r'+[a-zA-Z]{2,}$'
    )
    if not domain_regex.match(domain):
        return jsonify({"error": f"'{domain}' is not a valid domain name. Please enter a real domain like google.com"}), 400

    # ── DOMAIN EXISTENCE CHECK ──
    exists, reason = domain_actually_exists(domain)
    if not exists:
        return jsonify({"error": reason}), 400

    ip_data = get_ip(domain)
    geo      = get_geolocation(ip_data.get('ip', '')) if ip_data['success'] else {}
    whois_d  = get_whois(domain)
    dns_d    = get_dns(domain)
    ports_d  = get_ports(domain)
    subs_d   = get_subdomains(domain)
    tech_d   = get_technologies(domain)
    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    risk_score, risk_level, risk_color, risk_items = calculate_risk(ports_d, dns_d, whois_d, subs_d)

    result = {
        "domain": domain,
        "scan_time": scan_time,
        "ip": ip_data,
        "geo": geo,
        "whois": whois_d,
        "dns": dns_d,
        "ports": ports_d,
        "subdomains": subs_d,
        "tech": tech_d,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_color": risk_color,
        "risk_items": risk_items,
    }

    # Save to history
    history_counter[0] += 1
    scan_history.append({
        "id": history_counter[0],
        "domain": domain,
        "scan_time": scan_time,
        "ip": ip_data.get('ip', 'N/A'),
        "country": geo.get('country', 'N/A'),
        "open_ports": len(ports_d.get('open', [])),
        "subdomains": len(subs_d.get('found', [])),
        "risk_score": risk_score,
        "full": result,
    })

    return jsonify(result)

@app.route('/history')
def history():
    if 'user' not in session:
        return jsonify({"error": "Not logged in"}), 401
    return jsonify([{k: v for k, v in h.items() if k != 'full'} for h in reversed(scan_history)])

@app.route('/history/<int:scan_id>')
def history_item(scan_id):
    if 'user' not in session:
        return jsonify({"error": "Not logged in"}), 401
    for h in scan_history:
        if h['id'] == scan_id:
            return jsonify(h['full'])
    return jsonify({"error": "Not found"}), 404

@app.route('/history/clear', methods=['POST'])
def history_clear():
    if 'user' not in session:
        return jsonify({"error": "Not logged in"}), 401
    scan_history.clear()
    return jsonify({"success": True})

@app.route('/get_user')
def get_user():
    if 'user' not in session:
        return jsonify({"error": "Not logged in"}), 401
    return jsonify({"username": session['user']})

@app.route('/results')
def results_page():
    if 'user' not in session:
        return redirect('/')
    import os
    # Try templates folder first, then same directory as app.py
    for path in [
        os.path.join(app.root_path, 'templates', 'results.html'),
        os.path.join(app.root_path, 'results.html'),
    ]:
        if os.path.exists(path):
            with open(path, 'r', encoding='utf-8') as f:
                return Response(f.read(), mimetype='text/html')
    return Response('<h2 style="font-family:monospace;color:#ff3366;padding:40px;">results.html not found.<br>Please place results.html inside your templates/ folder.</h2>', mimetype='text/html'), 404

@app.route('/report')
def report():
    if 'user' not in session:
        return "Not logged in", 401
    target = request.args.get('target', '')
    domain = normalize(target)

    exists, reason = domain_actually_exists(domain)
    if not exists:
        return f"<h2 style='font-family:monospace;color:#ff3366;padding:40px;'>{reason}</h2>", 400

    ip_data    = get_ip(domain)
    geo        = get_geolocation(ip_data.get('ip', '')) if ip_data['success'] else {}
    whois_data = get_whois(domain)
    dns_data   = get_dns(domain)
    ports_data = get_ports(domain)
    subs_data  = get_subdomains(domain)
    tech_data  = get_technologies(domain)
    now        = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    risk_score, risk_level, risk_color, risk_items = calculate_risk(ports_data, dns_data, whois_data, subs_data)

    def explain_dns(type, record):
        display = record
        explanation = ''
        color = '#00d4ff'
        if type == 'TXT':
            if 'google-site-verification' in record:
                display = '✅ Google Site Verification'; explanation = 'Proves domain ownership on Google services'; color = '#00ff88'
            elif 'v=spf1' in record:
                display = '🛡️ SPF Email Security Record'; explanation = 'Prevents email spoofing — controls who can send emails from this domain'; color = '#ffaa00'
            elif 'dmarc' in record.lower():
                display = '🔒 DMARC Email Policy'; explanation = 'Email authentication policy — protects against phishing'; color = '#ffaa00'
            elif 'MS=' in record:
                display = '🏢 Microsoft Domain Verification'; explanation = 'Domain verified with Microsoft 365 or Azure'; color = '#00d4ff'
            elif 'facebook' in record:
                display = '📘 Facebook Domain Verification'; explanation = 'Domain verified with Facebook Business Manager'; color = '#00d4ff'
            elif 'docusign' in record:
                display = '📝 DocuSign Verification'; explanation = 'Domain verified with DocuSign'; color = '#00d4ff'
            elif 'onetrust' in record:
                display = '🔐 OneTrust Domain Verification'; explanation = 'Domain verified with OneTrust'; color = '#00d4ff'
            elif 'cisco' in record:
                display = '🔵 Cisco Domain Verification'; explanation = 'Domain verified with Cisco'; color = '#00d4ff'
            elif 'apple' in record:
                display = '🍎 Apple Domain Verification'; explanation = 'Domain verified with Apple'; color = '#00d4ff'
            elif 'globalsign' in record:
                display = '🔏 GlobalSign SSL Verification'; explanation = 'SSL/TLS certificate by GlobalSign'; color = '#ffaa00'
            else:
                display = '📝 TXT Record'; explanation = record[:100] + '...' if len(record) > 100 else record; color = '#4a6380'
        elif type == 'MX':
            display = '📧 Mail Server: ' + record; explanation = 'Handles all incoming emails for this domain'; color = '#00d4ff'
        elif type == 'NS':
            display = '🌐 Name Server: ' + record; explanation = 'Controls and manages all DNS records for this domain'; color = '#00ff88'
        elif type == 'A':
            display = '📍 IPv4 Address: ' + record; explanation = 'The main server IP address where this website is hosted'; color = '#00ff88'
        elif type == 'AAAA':
            display = '📍 IPv6 Address: ' + record; explanation = 'Next generation IP address for this server'; color = '#00d4ff'
        elif type == 'CNAME':
            display = '🔗 Alias Points To: ' + record; explanation = 'This domain is an alias redirecting to another domain'; color = '#ffaa00'
        return display, explanation, color

    dns_html = ''
    for rtype, records in dns_data.items():
        if records:
            dns_html += f'<div style="margin-bottom:22px;"><div style="display:inline-block;padding:4px 12px;border:1px solid #0f3460;color:#00d4ff;font-size:10px;letter-spacing:2px;margin-bottom:10px;">{rtype} RECORDS ({len(records)})</div>'
            for r in records:
                display, explanation, color = explain_dns(rtype, r)
                dns_html += f'<div style="background:rgba(0,0,0,0.3);border:1px solid #0f3460;border-left:3px solid {color};padding:12px 16px;margin-bottom:8px;"><div style="color:{color};font-size:13px;font-weight:bold;margin-bottom:4px;">{display}</div><div style="color:#4a6380;font-size:11px;letter-spacing:1px;">{explanation}</div></div>'
            dns_html += '</div>'

    ports_html = ''
    if ports_data.get('open'):
        for p in ports_data['open']:
            ports_html += f'<div style="background:rgba(0,255,136,0.05);border:1px solid #00ff88;padding:12px 16px;margin-bottom:8px;"><div style="color:#00ff88;font-size:14px;font-weight:bold;">✅ Port {p["port"]} — {p["service"]}</div><div style="color:#4a6380;font-size:11px;margin-top:4px;">This port is OPEN and accessible from outside the network</div></div>'
    else:
        ports_html = '<div style="color:#4a6380;font-family:monospace;padding:10px;">✅ No open ports found — Good security practice!</div>'

    subs_html = ''
    for s in subs_data.get('found', []):
        subs_html += f'<div style="color:#00ff88;padding:10px 14px;border:1px solid #00ff88;margin-bottom:6px;background:rgba(0,255,136,0.05);">✅ {s} — FOUND AND ACCESSIBLE</div>'
    for s in subs_data.get('not_found', []):
        subs_html += f'<div style="color:#4a6380;padding:10px 14px;border:1px solid #0f3460;margin-bottom:6px;">✗ {s} — Not Found</div>'
    if not subs_html:
        subs_html = '<div style="color:#4a6380;padding:10px;">No subdomains found.</div>'

    tech_html = ''
    for t in tech_data.get('technologies', []):
        tech_html += f'<div style="display:inline-block;padding:10px 16px;border:1px solid #0f3460;margin:5px;color:#00d4ff;font-size:12px;">⚙️ {t["name"]} <span style="color:#4a6380;">({t["category"]})</span></div>'
    if not tech_html:
        tech_html = '<div style="color:#4a6380;padding:10px;">No technologies detected.</div>'

    risk_items_html = ''
    for item in risk_items:
        risk_items_html += f'<div style="padding:10px 14px;border-left:3px solid {risk_color};margin-bottom:8px;background:rgba(0,0,0,0.2);font-family:monospace;font-size:13px;">{item}</div>'
    if not risk_items_html:
        risk_items_html = '<div style="padding:10px 14px;border-left:3px solid #00ff88;margin-bottom:8px;background:rgba(0,0,0,0.2);font-family:monospace;font-size:13px;color:#00ff88;">✅ No major risks detected</div>'

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8"/>
<title>ReconMaster Report - {domain}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0;}}
  body{{font-family:'Courier New',monospace;background:#050a0f;color:#c8d8e8;padding:30px;}}
  body::before{{content:'';position:fixed;inset:0;background-image:linear-gradient(rgba(0,212,255,0.02) 1px,transparent 1px),linear-gradient(90deg,rgba(0,212,255,0.02) 1px,transparent 1px);background-size:40px 40px;pointer-events:none;z-index:0;}}
  .container{{max-width:1000px;margin:0 auto;position:relative;z-index:1;}}
  .header{{background:#0a1520;border:1px solid #0f3460;padding:35px;margin-bottom:20px;text-align:center;position:relative;overflow:hidden;}}
  .header::before{{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,transparent,#00d4ff,#ff006e,transparent);}}
  .header h1{{color:#00d4ff;font-size:30px;letter-spacing:4px;margin-bottom:8px;}}
  .header p{{color:#4a6380;font-size:11px;letter-spacing:3px;}}
  .meta{{color:#c8d8e8;font-size:13px;margin-top:16px;line-height:2.2;}}
  .meta span{{color:#00d4ff;}}
  .section{{background:#0a1520;border:1px solid #0f3460;padding:25px;margin-bottom:16px;position:relative;}}
  .section-title{{font-size:11px;color:#00d4ff;letter-spacing:3px;margin-bottom:16px;padding-bottom:10px;border-bottom:1px solid #0f3460;}}
  table{{width:100%;border-collapse:collapse;font-size:13px;}}
  td{{padding:11px 14px;border-bottom:1px solid rgba(15,52,96,0.5);}}
  td:first-child{{color:#4a6380;width:35%;font-size:12px;letter-spacing:1px;}}
  td:last-child{{color:#00d4ff;}}
  .summary-grid{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:20px;}}
  .summary-card{{background:rgba(0,0,0,0.3);border:1px solid #0f3460;padding:16px;text-align:center;}}
  .summary-num{{font-size:28px;font-weight:bold;color:#00d4ff;margin-bottom:4px;}}
  .summary-lbl{{font-size:10px;color:#4a6380;letter-spacing:2px;}}
  .print-btn{{display:block;width:220px;margin:0 auto 20px;padding:13px;background:transparent;border:1px solid #00ff88;color:#00ff88;font-family:monospace;font-size:13px;letter-spacing:2px;cursor:pointer;text-align:center;transition:all 0.3s;}}
  .print-btn:hover{{background:rgba(0,255,136,0.1);}}
  .footer{{text-align:center;color:#4a6380;font-size:11px;margin-top:25px;padding:20px;border-top:1px solid #0f3460;line-height:2;}}
  @media print{{body{{background:#fff;color:#000;padding:15px;}}body::before{{display:none;}}.header{{background:#003366;}}.header h1,.header p,.meta span{{color:#fff;}}.section{{background:#f5f5f5;border:1px solid #ccc;}}.section-title{{color:#003366;border-color:#ccc;}}td:last-child{{color:#003366;}}.summary-num{{color:#003366;}}.print-btn{{display:none;}}}}
</style>
</head>
<body>
<div class="container">
<div class="header">
  <h1>🕵️ RECONMASTER PRO</h1>
  <p>AUTOMATED RECONNAISSANCE & OSINT REPORT</p>
  <div class="meta">
    <b>Target Domain:</b> <span>{domain}</span><br>
    <b>Scan Date:</b> <span>{now}</span><br>
    <b>Analyst:</b> <span>{session.get('user','N/A').upper()}</span>
  </div>
</div>
<button class="print-btn" onclick="window.print()">🖨️ SAVE AS PDF</button>
<div class="section">
  <div class="section-title">📊 EXECUTIVE SUMMARY</div>
  <div class="summary-grid">
    <div class="summary-card"><div class="summary-num" style="color:{risk_color};">{risk_score}</div><div class="summary-lbl">RISK SCORE</div></div>
    <div class="summary-card"><div class="summary-num">{len(ports_data.get('open',[]))}</div><div class="summary-lbl">OPEN PORTS</div></div>
    <div class="summary-card"><div class="summary-num">{len(subs_data.get('found',[]))}</div><div class="summary-lbl">SUBDOMAINS</div></div>
    <div class="summary-card"><div class="summary-num">{len(tech_data.get('technologies',[]))}</div><div class="summary-lbl">TECHNOLOGIES</div></div>
    <div class="summary-card"><div class="summary-num">{len([v for v in dns_data.values() if v])}</div><div class="summary-lbl">DNS TYPES</div></div>
  </div>
</div>
<div class="section">
  <div class="section-title">🚨 RISK FINDINGS</div>
  {risk_items_html}
</div>
<div class="section">
  <div class="section-title">📍 IP ADDRESS & GEOLOCATION</div>
  <table>
    <tr><td>IP Address</td><td>{ip_data.get('ip','N/A')}</td></tr>
    <tr><td>Country</td><td>{geo.get('country','N/A')}</td></tr>
    <tr><td>Region</td><td>{geo.get('region','N/A')}</td></tr>
    <tr><td>City</td><td>{geo.get('city','N/A')}</td></tr>
    <tr><td>ISP</td><td>{geo.get('isp','N/A')}</td></tr>
    <tr><td>Organization</td><td>{geo.get('org','N/A')}</td></tr>
    <tr><td>Timezone</td><td>{geo.get('timezone','N/A')}</td></tr>
  </table>
</div>
<div class="section">
  <div class="section-title">📋 WHOIS INFORMATION</div>
  <table>
    <tr><td>Domain Name</td><td>{whois_data.get('domain','N/A')}</td></tr>
    <tr><td>Registrant (Owner)</td><td>{whois_data.get('registrant','N/A')}</td></tr>
    <tr><td>Registrar</td><td>{whois_data.get('registrar','N/A')}</td></tr>
    <tr><td>Registrant Email</td><td>{whois_data.get('emails','N/A')}</td></tr>
    <tr><td>Created</td><td>{whois_data.get('creation_date','N/A')}</td></tr>
    <tr><td>Expires</td><td>{whois_data.get('expiry_date','N/A')}</td></tr>
    <tr><td>Updated</td><td>{whois_data.get('updated_date','N/A')}</td></tr>
    <tr><td>Status</td><td>{whois_data.get('status','N/A')}</td></tr>
    <tr><td>Country</td><td>{whois_data.get('country','N/A')}</td></tr>
    <tr><td>Name Servers</td><td>{', '.join(whois_data.get('name_servers',[]))or'N/A'}</td></tr>
  </table>
</div>
<div class="section">
  <div class="section-title">🔗 DNS RECORDS</div>
  {dns_html}
</div>
<div class="section">
  <div class="section-title">🚪 PORT SCAN RESULTS</div>
  <table style="margin-bottom:14px;">
    <tr><td>Total Ports Scanned</td><td>{ports_data.get('total_scanned',0)}</td></tr>
    <tr><td>Open Ports Found</td><td style="color:{'#00ff88' if ports_data.get('open') else '#4a6380'};">{len(ports_data.get('open',[]))}</td></tr>
  </table>
  {ports_html}
</div>
<div class="section">
  <div class="section-title">🔍 SUBDOMAIN ENUMERATION</div>
  <table style="margin-bottom:14px;">
    <tr><td>Total Checked</td><td>{subs_data.get('total_checked',0)}</td></tr>
    <tr><td>Subdomains Found</td><td style="color:#00ff88;">{len(subs_data.get('found',[]))}</td></tr>
  </table>
  {subs_html}
</div>
<div class="section">
  <div class="section-title">⚙️ TECHNOLOGIES DETECTED</div>
  {tech_html}
</div>
<div class="footer">
  RECONMASTER PRO &nbsp;|&nbsp; Educational Use Only &nbsp;|&nbsp; Only scan targets you have permission to test<br>
  To save as PDF → Click "SAVE AS PDF" button above OR Press Ctrl+P → Save as PDF
</div>
</div>
</body>
</html>"""

    return Response(html, mimetype='text/html',
                    headers={"Content-Disposition": f"inline; filename=reconmaster_{domain}.html"})

if __name__ == '__main__':
    print("\n" + "="*50)
    print("  RECONMASTER PRO")
    print("  Open: http://127.0.0.1:5000")
    print("  Username: admin  Password: admin123")
    print("="*50 + "\n")
    app.run(debug=True, port=5000)
