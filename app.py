from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from flask import Flask, render_template, redirect, url_for, flash, request, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Length, Email, EqualTo, Regexp
from flask_wtf.csrf import CSRFProtect
from models import db, User, AuditEvent
from config import Config
from datetime import datetime, timedelta
import os, io, base64, secrets

# Rate limiting
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# MFA
import pyotp
import qrcode

app = Flask(__name__)
app.config.from_object(Config)

csrf = CSRFProtect(app)
db.init_app(app)
with app.app_context():
    db.create_all()

login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.refresh_view = 'login'
app.permanent_session_lifetime = app.config['PERMANENT_SESSION_LIFETIME']

limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")

# Lockout settings
MAX_FAILED_ATTEMPTS = 3
LOCKOUT_TIME = timedelta(minutes=2)
failed_attempts = {}
lockout_until = {}

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Forms
class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=20)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Register')

class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

class MFAEnrollVerifyForm(FlaskForm):
    code = StringField('6-digit code', validators=[DataRequired(), Regexp(r'^\d{6}$', message='Enter 6 digits')])
    submit = SubmitField('Verify')

class MFAVerifyForm(FlaskForm):
    code = StringField('6-digit code or backup code', validators=[DataRequired()])
    submit = SubmitField('Verify')

class RequestResetForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    submit = SubmitField('Send reset link')

class ResetPasswordForm(FlaskForm):
    password = PasswordField('New Password', validators=[DataRequired(), Length(min=8)])
    confirm_password = PasswordField('Confirm', validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Reset password')

# Helpers
def log_event(event: str, success: bool, user=None, email: str | None = None):
    try:
        record = AuditEvent(
            user_id=user.id if user else None,
            email=email,
            ip=request.remote_addr,
            user_agent=request.headers.get('User-Agent', '')[:256],
            event=event,
            success=success,
        )
        db.session.add(record)
        db.session.commit()
    except Exception:
        db.session.rollback()

def email_key_func():
    return (request.form.get('email') or '').lower().strip()

def generate_backup_codes(n=8):
    # short, user-typable codes: 10 chars base32-like
    return [secrets.token_hex(5) for _ in range(n)]

def get_serializer():
    return URLSafeTimedSerializer(app.config['SECRET_KEY'], salt="pwd-reset")

# Routes
@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data)
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('Account created successfully!', 'success')
        log_event('register', True, user=user, email=user.email)
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10/minute", methods=["POST"], key_func=get_remote_address)  # per IP
@limiter.limit("5/minute", methods=["POST"], key_func=email_key_func)       # per email
def login():
    form = LoginForm()
    ip_addr = str(request.remote_addr)

    if ip_addr in lockout_until and datetime.now() < lockout_until[ip_addr]:
        remaining = (lockout_until[ip_addr] - datetime.now()).seconds
        flash(f'Too many failed attempts. Try again in {remaining} seconds.', 'danger')
        log_event('locked_out', False, user=None, email=form.email.data if form.email.data else None)
        return render_template('login.html', form=form)

    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and user.check_password(form.password.data):
            failed_attempts[ip_addr] = 0
            # MFA step: if enabled, stage login and redirect
            if user.mfa_enabled and user.totp_secret:
                session['pending_mfa_user_id'] = user.id
                log_event('mfa_prompt', True, user=user, email=user.email)
                return redirect(url_for('mfa_verify'))
            # no MFA → log in
            login_user(user)
            log_event('login_success', True, user=user, email=user.email)
            return redirect(url_for('dashboard'))
        else:
            failed_attempts[ip_addr] = failed_attempts.get(ip_addr, 0) + 1
            log_event('login_failure', False, user=None, email=form.email.data)
            if failed_attempts[ip_addr] >= MAX_FAILED_ATTEMPTS:
                lockout_until[ip_addr] = datetime.now() + LOCKOUT_TIME
                flash(f'Too many failed attempts. Locked out for {LOCKOUT_TIME.seconds // 60} minutes.', 'danger')
                log_event('locked_out', False, user=None, email=form.email.data)
            else:
                remaining_attempts = MAX_FAILED_ATTEMPTS - failed_attempts[ip_addr]
                flash(f'Invalid login. {remaining_attempts} attempts left.', 'danger')
    return render_template('login.html', form=form)

@app.route('/mfa/setup', methods=['GET'])
@login_required
def mfa_setup():
    # If MFA is already enabled, show a manage page (do NOT redirect to mfa_verify)
    if current_user.mfa_enabled and current_user.totp_secret:
        return render_template('mfa_manage.html')

    # Not enabled yet → create a secret if none and show QR enroll page
    if not current_user.totp_secret:
        current_user.totp_secret = pyotp.random_base32()
        db.session.commit()

    issuer = "FlaskSecureApp"
    otpauth = pyotp.totp.TOTP(current_user.totp_secret).provisioning_uri(
        name=current_user.email,
        issuer_name=issuer
    )
    img = qrcode.make(otpauth)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    data_uri = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()
    form = MFAEnrollVerifyForm()
    return render_template('mfa_setup.html', qr_data_uri=data_uri, secret=current_user.totp_secret, form=form)

@app.route('/mfa/setup', methods=['POST'])
@login_required
def mfa_setup_verify():
    form = MFAEnrollVerifyForm()
    if form.validate_on_submit():
        totp = pyotp.TOTP(current_user.totp_secret)
        if totp.verify(form.code.data, valid_window=1):
            current_user.mfa_enabled = True
            codes = generate_backup_codes()
            current_user.set_backup_codes(codes)
            db.session.commit()
            log_event('mfa_enrolled', True, user=current_user, email=current_user.email)
            return render_template('mfa_backup.html', codes=codes)
        else:
            log_event('mfa_enroll_verify_fail', False, user=current_user, email=current_user.email)
            flash('Invalid code. Try again.', 'danger')
    # Re-render setup if validation fails
    return redirect(url_for('mfa_setup'))


@app.route('/mfa/verify', methods=['GET', 'POST'])
def mfa_verify():
    # stage required
    uid = session.get('pending_mfa_user_id')
    if not uid:
        return redirect(url_for('login'))
    user = User.query.get(uid)
    if not user:
        session.pop('pending_mfa_user_id', None)
        return redirect(url_for('login'))
    form = MFAVerifyForm()
    if form.validate_on_submit():
        code = form.code.data.strip()
        # try TOTP first if 6 digits
        ok = False
        if code.isdigit() and len(code) == 6:
            totp = pyotp.TOTP(user.totp_secret)
            ok = totp.verify(code, valid_window=1)
        # fallback to backup codes
        if not ok:
            ok = user.consume_backup_code(code)
            if ok:
                db.session.commit()
                log_event('mfa_backup_used', True, user=user, email=user.email)
        if ok:
            session.pop('pending_mfa_user_id', None)
            login_user(user)
            log_event('mfa_verify_success', True, user=user, email=user.email)
            return redirect(url_for('dashboard'))
        else:
            log_event('mfa_verify_failure', False, user=user, email=user.email)
            flash('Invalid code.', 'danger')
    return render_template('mfa_verify.html', form=form, email=user.email)

@app.route('/mfa/backup/regenerate', methods=['POST'])
@login_required
def mfa_regenerate_backup():
    # require MFA already enabled
    if not (current_user.mfa_enabled and current_user.totp_secret):
        return redirect(url_for('mfa_setup'))
    codes = generate_backup_codes()
    current_user.set_backup_codes(codes)
    db.session.commit()
    log_event('mfa_backup_regenerated', True, user=current_user, email=current_user.email)
    return render_template('mfa_backup.html', codes=codes)

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template(
        'dashboard.html',
        username=current_user.username,
        email=current_user.email,
        mfa_enabled=bool(current_user.mfa_enabled and current_user.totp_secret)
    )

@app.route('/audit')
@login_required
def audit():
    events = AuditEvent.query.order_by(AuditEvent.timestamp.desc()).limit(50).all()
    return render_template('audit.html', events=events)

@app.route('/logout')
def logout():
    if current_user.is_authenticated:
        log_event('logout', True, user=current_user, email=current_user.email)
    logout_user()
    return redirect(url_for('login'))

@app.route('/mfa/manage')
@login_required
def mfa_manage():
    if not current_user.mfa_enabled:
        return redirect(url_for('mfa_setup'))

    return render_template('mfa_manage.html')


@app.route('/mfa/backup/regenerate', methods=['POST'])
@login_required
def regenerate_backup_codes():
    if not current_user.mfa_enabled:
        flash("MFA is not enabled.")
        return redirect(url_for('mfa_setup'))

    # Generate and store new backup codes
    backup_codes = [str(uuid.uuid4())[:8] for _ in range(5)]
    current_user.backup_codes_hash = ",".join(
        generate_password_hash(code) for code in backup_codes
    )
    db.session.commit()

    log_event('mfa_backup_regenerated', success=True)
    flash("Backup codes regenerated. Save them now — they won’t be shown again!")
    return render_template('mfa_backup.html', backup_codes=backup_codes)

@app.route('/reset-password', methods=['GET', 'POST'])
@limiter.limit("5/hour", methods=["POST"], key_func=email_key_func)
def reset_password_request():
    form = RequestResetForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        # Always act like we did something (avoid user enumeration)
        if user:
            s = get_serializer()
            token = s.dumps({'uid': user.id})
            reset_url = url_for('reset_password_token', token=token, _external=True)
            # "Send" email -> for class, just print to console
            print(f"[DEV] Password reset link for {user.email}: {reset_url}")
            log_event('reset_requested', True, user=user, email=user.email)
        else:
            log_event('reset_requested', False, user=None, email=form.email.data)
        flash('If that email exists, a reset link has been sent.', 'info')
        return redirect(url_for('login'))
    return render_template('reset_request.html', form=form)

@app.route('/reset/<token>', methods=['GET', 'POST'])
def reset_password_token(token):
    s = get_serializer()
    try:
        data = s.loads(token, max_age=3600)  # 1 hour
        uid = data.get('uid')
    except SignatureExpired:
        flash('Reset link expired. Please request a new one.', 'danger')
        return redirect(url_for('reset_password_request'))
    except BadSignature:
        flash('Invalid reset link.', 'danger')
        return redirect(url_for('reset_password_request'))

    user = User.query.get(uid)
    if not user:
        flash('Invalid reset link.', 'danger')
        return redirect(url_for('reset_password_request'))

    form = ResetPasswordForm()
    if form.validate_on_submit():
        user.set_password(form.password.data)
        db.session.commit()
        log_event('reset_completed', True, user=user, email=user.email)
        flash('Your password has been updated. Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('reset_form.html', form=form)

@app.after_request
def set_security_headers(resp):
    # Basic hardening
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Referrer-Policy'] = 'no-referrer'
    # CSP: allow same-origin CSS/JS, block inline by default
    resp.headers['Content-Security-Policy'] = "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none';"
    # Only enable HSTS when serving over HTTPS (commented here for localhost)
    # resp.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return resp

if __name__ == '__main__':
    app.run(debug=True)
