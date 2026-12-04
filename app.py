import socket
import sqlite3
import datetime
import csv
import io
from flask import Flask, request, render_template_string, Response

app = Flask(__name__)

def init_db():
    conn = sqlite3.connect('scanner.db')
    conn.execute('CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, ip TEXT, port INTEGER, service TEXT, risk TEXT, scan_time TEXT)')
    conn.commit()
    conn.close()
init_db()

HTML = '''
<html>
<head><title>HEERA SCANNER 2.0</title></head>
<body style="background:black; color:#00ff00; font-family:Courier New, monospace; text-align:center; padding:20px; margin:0;">
<h2 style="margin:5px;">⚡ HEERA SCANNER 2.0 ⚡</h2>
<p style="font-size:12px; margin:0;">Network & Vulnerability Assessment</p>
<br>
<form method="POST">
<input name="ip" placeholder="Enter IP or Hostname" required style="padding:10px; width:280px; background:black; color:#00ff00; border:1px solid #00ff00; outline:none; text-align:center;">
<br><br>
<button style="padding:8px 20px; background:#00ff00; color:black; font-weight:bold; border:none; cursor:pointer;">START SCAN</button>
</form>
<a href="/download" style="background:#00ff00; color:black; padding:8px 20px; text-decoration:none; font-weight:bold; display:inline-block; margin-top:10px; font-size:14px;">[ DOWNLOAD REPORT ]</a>
<br><br>
{% if host_status %}
<p>Host: {{ host_ip }} - {{ host_status }}</p>
<table border="1" style="margin:auto; border-collapse:collapse; width:90%; color:#00ff00; border-color:#00ff00; font-size:13px;">
<tr><th>Port</th><th>Service</th><th>Risk</th></tr>
{% for r in current %}
<tr><td>{{ r[0] }}</td><td>{{ r[1] }}</td><td>{{ r[2] }}</td></tr>
{% endfor %}
</table>
<br>
{% endif %}
<h3 style="font-size:14px;">Last Scans - History (SQLite)</h3>
<table border="1" style="margin:auto; border-collapse:collapse; width:90%; color:#00ff00; border-color:#00ff00; font-size:13px;">
<tr><th>IP</th><th>Port</th><th>Service</th><th>Time</th></tr>
{% for r in history %}
<tr><td>{{ r[0] }}</td><td>{{ r[1] }}</td><td>{{ r[2] }}</td><td>{{ r[3] }}</td></tr>
{% endfor %}
</table>
</body>
</html>
'''

def get_service(port):
    if port == 21: return "FTP"
    if port == 22: return "SSH"
    if port == 23: return "Telnet"
    if port == 80: return "HTTP Website"
    if port == 443: return "HTTPS Website"
    if port == 3306: return "MySQL"
    if port == 5000: return "Flask Website"
    if port == 8080: return "HTTP Proxy"
    return "Unknown"

def get_risk(port):
    if port in [21, 23]: return "HIGH"
    if port in [22, 3306]: return "MEDIUM"
    return "LOW"

@app.route('/', methods=['GET','POST'])
def home():
    current = []
    host_ip = ""
    host_status = ""
    if request.method == 'POST':
        target = request.form['ip'].strip()
        try:
            host_ip = socket.gethostbyname(target)
        except:
            host_ip = target
        now = str(datetime.datetime.now())[:19]
        conn = sqlite3.connect('scanner.db')
        found = False
        for port in [21, 22, 23, 80, 443, 3306, 5000, 8080]:
            s = socket.socket()
            s.settimeout(1)
            try:
                s.connect((host_ip, port))
                service = get_service(port)
                risk = get_risk(port)
                conn.execute('INSERT INTO scans (ip, port, service, risk, scan_time) VALUES (?,?,?,?,?)', (target, port, service, risk, now))
                current.append((port, service, risk))
                found = True
                s.close()
            except:
                s.close()
                pass
        conn.commit()
        conn.close()
        host_status = "up" if found else "down / no open ports"
    conn = sqlite3.connect('scanner.db')
    history = conn.execute('SELECT ip, port, service, scan_time FROM scans ORDER BY id DESC LIMIT 20').fetchall()
    conn.close()
    return render_template_string(HTML, history=history, current=current, host_ip=host_ip, host_status=host_status)

@app.route('/download')
def download():
    conn = sqlite3.connect('scanner.db')
    rows = conn.execute('SELECT ip, port, service, risk, scan_time FROM scans ORDER BY id DESC').fetchall()
    conn.close()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['IP', 'Port', 'Service', 'Risk', 'Time'])
    for r in rows:
        writer.writerow([r[0], r[1], r[2], r[3], r[4]])
    return Response(output.getvalue(), mimetype='text/csv', headers={"Content-Disposition": "attachment;filename=Heera_Report.csv"})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
