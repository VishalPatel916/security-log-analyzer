from flask import Flask, render_template, request, jsonify, redirect, url_for, flash
import os
import json
from collections import Counter
from datetime import datetime
from werkzeug.utils import secure_filename
from src.parser import parse_log_file
from src.detector import DetectionEngine
from src.config import settings

app = Flask(__name__)
app.secret_key = "super_secret_key_for_security_dashboard"
app.config['UPLOAD_FOLDER'] = 'sample_logs'

# In-memory storage for the dashboard
dashboard_data = {
    "alerts": [],
    "top_ips": [],
    "attack_timeline": {},
    "attack_categories": {}
}

def analyze_file(filepath):
    detector = DetectionEngine()
    alerts = []
    
    # Process the file
    for entry in parse_log_file(filepath):
        new_alerts = detector.process_entry(entry)
        alerts.extend(new_alerts)
        
    # Update dashboard data
    dashboard_data["alerts"] = [a.to_dict() for a in alerts]
    
    # Process Top IPs
    ip_counter = Counter([a.ip for a in alerts])
    dashboard_data["top_ips"] = [{"ip": ip, "count": count} for ip, count in ip_counter.most_common(10)]
    
    # Process Categories (Pie chart)
    cat_counter = Counter([a.attack_type.name for a in alerts])
    dashboard_data["attack_categories"] = dict(cat_counter)
    
    # Process Timeline (Line chart)
    timeline = {}
    for a in alerts:
        # Group by hour
        time_key = a.timestamp.strftime("%Y-%m-%d %H:00")
        timeline[time_key] = timeline.get(time_key, 0) + 1
    dashboard_data["attack_timeline"] = timeline

@app.route('/')
def home():
    # If no data yet, try to load the default sample log if it exists
    if not dashboard_data["alerts"]:
        default_log = os.path.join("sample_logs", "auth.log")
        if os.path.exists(default_log):
            analyze_file(default_log)
            
    stats = {
        "total_attacks": sum(dashboard_data["attack_categories"].values()),
        "suspicious_ips": len(dashboard_data["top_ips"]),
        "critical_alerts": len([a for a in dashboard_data["alerts"] if a["severity"] == "CRITICAL"])
    }
    return render_template('index.html', stats=stats, alerts=dashboard_data["alerts"][:10])

@app.route('/alerts')
def alerts():
    return render_template('alerts.html', alerts=dashboard_data["alerts"])

@app.route('/statistics')
def statistics():
    return render_template('statistics.html')

@app.route('/api/stats_data')
def stats_data():
    return jsonify({
        "categories": dashboard_data["attack_categories"],
        "timeline": dashboard_data["attack_timeline"],
        "top_ips": {item["ip"]: item["count"] for item in dashboard_data["top_ips"]}
    })

@app.route('/settings')
def app_settings():
    return render_template('settings.html', config=settings)

@app.route('/upload', methods=['GET', 'POST'])
def upload_log():
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file part')
            return redirect(request.url)
        file = request.files['file']
        if file.filename == '':
            flash('No selected file')
            return redirect(request.url)
        if file:
            filename = secure_filename(file.filename)
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(filepath)
            analyze_file(filepath)
            flash('File successfully uploaded and analyzed')
            return redirect(url_for('home'))
    return render_template('upload.html')

if __name__ == '__main__':
    app.run(host=settings.dashboard_host, port=settings.dashboard_port, debug=settings.dashboard_debug)
