import socket, csv, io, sqlite3, datetime
from flask import Flask, request, render_template_string, Response
app = Flask(__name__)
PORTS = [21, 22, 23, 80, 443, 3306, 5000, 8080, 8443, 9000]
NAMES = {21: "FTP - File Transfer", 22: "SSH - Secure Shell", 23: "Telnet - Remote Login", 80: "HTTP - Web Server", 443: "HTTPS - Secure Web", 3306: "MySQL - Database", 5000: "Flask - Python App", 8080: "Proxy - Web Proxy", 8443: "HTTPS Alt", 9000: "PHP - Web App"}
def get_risk(p):
    if p in [21, 23]:
        return "CRITICAL"
    if p in [22, 3306]:
        return "MEDIUM"
    return "LOW"
def get_rec(p):
    if p == 21:
        return "FTP ah Close pannunga, SFTP use pannunga"
    if p == 23:
        return "Telnet ah Close pannunga, SSH use pannunga"
    if p == 22:
        return "set SSH ku Strong Password + Key "
    if p == 3306:
        return "dont show Mysql in public"
    return "check the firewall"
def do_scan(ip):
    out = []
    for p in PORTS:
        s = socket.socket()
        s.settimeout(1)
        ok = s.connect_ex((ip, p))
        s.close()
        if ok == 0:
            out.append((ip, p, NAMES.get(p, "Unknown"), get_risk(p), get_rec(p)))
    return out
HTML = "<html><body style='background:#0a0a0a;color:white;font-family:Arial;padding:20px'><div style='background:#7b2fff;color:black;padding:20px;border-radius:15px;text-align:center'><h1>NETSECURE SCANNER</h1><p>Network Security Assessment Dashboard</p></div><br><form method='POST' style='text-align:center'><input name='ip' placeholder='Enter IP - 127.0.0.1' required style='padding:12px;width:280px;border-radius:10px;border:2px solid #7b2fff'><br><br><button style='padding:12px 25px;background:#7b2fff;color:white;border:none;border-radius:10px;font-weight:bold'>START NETWORK SCAN</button><br><br><a href='/download' style='background:white;color:black;padding:10px 20px;text-decoration:none;border-radius:10px;font-weight:bold'>DOWNLOAD REPORT</a></form><br><div style='display:flex;gap:10px;justify-content:center'><div style='background:#c9a7ff;color:black;padding:15px;border-radius:15px;width:120px;text-align:center'><h2>{{hosts}}</h2>Hosts Found</div><div style='background:#ff4d4d;color:white;padding:15px;border-radius:15px;width:120px;text-align:center'><h2>{{critical}}</h2>Critical Risks</div><div style='background:#c9a7ff;color:black;padding:15px;border-radius:15px;width:120px;text-align:center'><h2>{{total}}</h2>Open Ports</div></div><br><div style='background:#1a1a1a;border:2px solid #7b2fff;padding:15px;border-radius:15px'><h3 style='color:#c9a7ff'>Network Topology</h3><p>{{topo}}</p></div><br><div style='background:#1a1a1a;border:2px solid #7b2fff;padding:15px;border-radius:15px'><h3 style='color:#c9a7ff'>Scan Results - Software / Port / Risk / Recommendation</h3><p>{{ports}}</p></div><br><div style='background:#1a1a1a;border:2px solid #7b2fff;padding:15px;border-radius:15px'><h3 style='color:#c9a7ff'>Risk Analysis</h3><p>{{analysis}}</p></div><br><div style='background:#1a1a1a;border:2px solid #7b2fff;padding:15px;border-radius:15px'><h3 style='color:#c9a7ff'>Recommendations</h3><p>{{recs}}</p></div><br><div style='background:#1a1a1a;border:2px solid #7b2fff;padding:15px;border-radius:15px'><h3 style='color:#c9a7ff'>History - Database la Stored Scans</h3><p>{{history}}</p></div></body></html>"
@app.route('/', methods=['GET', 'POST'])
def home():
    hosts = 0
    critical = 0
    total = 0
    topo = "IP Scanning"
    ports = "Scan now"
    analysis = "scan now"
    recs = "scan now"
    history = "Innum History illa"
    if request.method == 'POST':
        ip = request.form['ip'].strip()
        res = do_scan(ip)
        total = len(res)
        critical = 0
        rec_list = []
        for r in res:
            if r[3] == "CRITICAL":
                critical = critical + 1
            rec_list.append(r[4])
        hosts = 1 if total > 0 else 0
        topo = "Target: " + ip + " -> Router -> Host Connected. Network Scan Completed."
        ports = str(res)
        analysis = str(total) + " Ports Open. " + str(critical) + " Critical Risk Found. Total " + str(total) + " Softwares Detected."
        recs = "<br>".join(rec_list) 
        now = str(datetime.datetime.now())[:19]
        con = sqlite3.connect('netsecure.db')
        con.execute('CREATE TABLE IF NOT EXISTS scans (ip TEXT, port INTEGER, software TEXT, risk TEXT, rec TEXT, time TEXT)')
        for r in res:
            con.execute('INSERT INTO scans VALUES (?,?,?,?,?,?)', (r[0], r[1], r[2], r[3], r[4], now))
        con.commit()
        con.close()
    con = sqlite3.connect('netsecure.db')
    con.execute('CREATE TABLE IF NOT EXISTS scans (ip TEXT, port INTEGER, software TEXT, risk TEXT, rec TEXT, time TEXT)')
    hist = con.execute('SELECT * FROM scans ORDER BY time DESC LIMIT 20').fetchall()
    con.close()
    history = str(hist)
    return render_template_string(HTML, hosts=hosts, critical=critical, total=total, topo=topo, ports=ports, analysis=analysis, recs=recs, history=history)
@app.route('/download')
def dl():
    con = sqlite3.connect('netsecure.db')
    con.execute('CREATE TABLE IF NOT EXISTS scans (ip TEXT, port INTEGER, software TEXT, risk TEXT, rec TEXT, time TEXT)')
    rows = con.execute('SELECT * FROM scans ORDER BY time DESC').fetchall()
    con.close()
    o = io.StringIO()
    w  = csv.writer(o)
    w.writerow(['IP', 'Port No', 'Software Name', 'Risk Level', 'Recommendation', 'Time'])
    for r in rows:
        w.writerow(r)
    return Response(o.getvalue(), mimetype='text/csv',headers={"Content-Disposition": "attachment;filename=NETSECURE_Report.csv"})
if __name__ ==  '__main__' :
   app.run(host='0.0.0.0',port=5000, debug=True) 
    
