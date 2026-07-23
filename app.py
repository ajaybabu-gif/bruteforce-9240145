from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
import smtplib
from email.mime.text import MIMEText
import os

app = Flask(__name__)
app.secret_key = 'your-secret-key-change-this'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

MAX_ATTEMPTS = 3

# ─── Models ───────────────────────────────────────────────
class User(db.Model):
    id         = db.Column(db.Integer, primary_key=True)
    username   = db.Column(db.String(80),  unique=True, nullable=False)
    email      = db.Column(db.String(120), unique=True, nullable=False)
    password   = db.Column(db.String(200), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class LoginAttempt(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    ip_address   = db.Column(db.String(50),  nullable=False)
    username     = db.Column(db.String(80),  nullable=False)
    success      = db.Column(db.Boolean,     nullable=False)
    timestamp    = db.Column(db.DateTime,    default=datetime.utcnow)

class BlockedIP(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    ip_address   = db.Column(db.String(50), unique=True, nullable=False)
    reason       = db.Column(db.String(200))
    blocked_at   = db.Column(db.DateTime, default=datetime.utcnow)
    is_active    = db.Column(db.Boolean, default=True)

class Alert(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    ip_address   = db.Column(db.String(50), nullable=False)
    username     = db.Column(db.String(80), nullable=False)
    attempts     = db.Column(db.Integer,    nullable=False)
    timestamp    = db.Column(db.DateTime,   default=datetime.utcnow)
    resolved     = db.Column(db.Boolean,    default=False)
    action_taken = db.Column(db.String(50), default='pending')

# ─── Helpers ──────────────────────────────────────────────
def get_client_ip():
    return request.headers.get('X-Forwarded-For', request.remote_addr)

def is_ip_blocked(ip):
    return BlockedIP.query.filter_by(ip_address=ip, is_active=True).first() is not None

def count_recent_failures(ip, minutes=30):
    since = datetime.utcnow() - timedelta(minutes=minutes)
    return LoginAttempt.query.filter_by(ip_address=ip, success=False)\
                             .filter(LoginAttempt.timestamp >= since).count()

def create_alert_if_needed(ip, username, fail_count):
    existing = Alert.query.filter_by(ip_address=ip, resolved=False).first()
    if not existing:
        alert = Alert(ip_address=ip, username=username, attempts=fail_count)
        db.session.add(alert)
        db.session.commit()

# ─── Routes ───────────────────────────────────────────────
@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        email    = request.form['email'].strip()
        password = request.form['password']

        if User.query.filter_by(username=username).first():
            flash('Username already exists!', 'error')
            return render_template('register.html')
        if User.query.filter_by(email=email).first():
            flash('Email already registered!', 'error')
            return render_template('register.html')

        hashed = generate_password_hash(password)
        user   = User(username=username, email=email, password=hashed)
        db.session.add(user)
        db.session.commit()
        flash('Account created! Please login.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    ip = get_client_ip()

    if is_ip_blocked(ip):
        return render_template('blocked.html', ip=ip)

    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        user     = User.query.filter_by(username=username).first()
        success  = user is not None and check_password_hash(user.password, password)

        attempt = LoginAttempt(ip_address=ip, username=username, success=success)
        db.session.add(attempt)
        db.session.commit()

        if success:
            session['user_id']  = user.id
            session['username'] = user.username
            # clear any open alert for this IP
            Alert.query.filter_by(ip_address=ip, resolved=False)\
                       .update({'resolved': True, 'action_taken': 'user_logged_in'})
            db.session.commit()
            return redirect(url_for('dashboard'))
        else:
            fail_count = count_recent_failures(ip)
            if fail_count >= MAX_ATTEMPTS:
                create_alert_if_needed(ip, username, fail_count)
                flash(f'Too many failed attempts ({fail_count}). Admin has been alerted.', 'error')
            else:
                remaining = MAX_ATTEMPTS - fail_count
                flash(f'Wrong username or password. {remaining} attempt(s) left.', 'error')

    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    user = User.query.get(session['user_id'])
    return render_template('dashboard.html', user=user)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# ─── Admin ────────────────────────────────────────────────
@app.route('/admin')
def admin():
    alerts       = Alert.query.filter_by(resolved=False).order_by(Alert.timestamp.desc()).all()
    blocked_ips  = BlockedIP.query.filter_by(is_active=True).order_by(BlockedIP.blocked_at.desc()).all()
    recent_logs  = LoginAttempt.query.order_by(LoginAttempt.timestamp.desc()).limit(20).all()
    total_users  = User.query.count()
    total_alerts = Alert.query.count()
    total_blocked= BlockedIP.query.filter_by(is_active=True).count()
    total_logins = LoginAttempt.query.filter_by(success=True).count()
    return render_template('admin.html',
        alerts=alerts, blocked_ips=blocked_ips, recent_logs=recent_logs,
        total_users=total_users, total_alerts=total_alerts,
        total_blocked=total_blocked, total_logins=total_logins)

@app.route('/admin/block/<int:alert_id>', methods=['POST'])
def block_ip(alert_id):
    alert = Alert.query.get_or_404(alert_id)
    existing = BlockedIP.query.filter_by(ip_address=alert.ip_address).first()
    if existing:
        existing.is_active = True
    else:
        blocked = BlockedIP(ip_address=alert.ip_address,
                            reason=f'Brute force – {alert.attempts} failed attempts')
        db.session.add(blocked)
    alert.resolved     = True
    alert.action_taken = 'blocked'
    db.session.commit()
    flash(f'IP {alert.ip_address} has been blocked.', 'success')
    return redirect(url_for('admin'))

@app.route('/admin/allow/<int:alert_id>', methods=['POST'])
def allow_ip(alert_id):
    alert = Alert.query.get_or_404(alert_id)
    BlockedIP.query.filter_by(ip_address=alert.ip_address)\
                   .update({'is_active': False})
    alert.resolved     = True
    alert.action_taken = 'allowed'
    db.session.commit()
    flash(f'IP {alert.ip_address} has been allowed.', 'success')
    return redirect(url_for('admin'))

@app.route('/admin/unblock/<int:block_id>', methods=['POST'])
def unblock_ip(block_id):
    blocked = BlockedIP.query.get_or_404(block_id)
    blocked.is_active = False
    db.session.commit()
    flash(f'IP {blocked.ip_address} has been unblocked.', 'success')
    return redirect(url_for('admin'))

@app.route('/admin/stats')
def stats_api():
    labels = []
    data   = []
    for i in range(6, -1, -1):
        day   = datetime.utcnow() - timedelta(days=i)
        label = day.strftime('%b %d')
        count = LoginAttempt.query.filter(
            LoginAttempt.success == False,
            db.func.date(LoginAttempt.timestamp) == day.date()
        ).count()
        labels.append(label)
        data.append(count)
    return jsonify({'labels': labels, 'data': data})

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
