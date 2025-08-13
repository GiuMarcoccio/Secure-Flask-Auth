from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

db = SQLAlchemy()

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)

    # MFA fields
    totp_secret = db.Column(db.String(32), nullable=True)   # base32
    mfa_enabled = db.Column(db.Boolean, default=False)
    # store hashed backup codes (one per line)
    backup_codes_hash = db.Column(db.Text, nullable=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    # backup codes helpers
    def set_backup_codes(self, codes_plain):
        hashes = [generate_password_hash(c) for c in codes_plain]
        self.backup_codes_hash = "\n".join(hashes)

    def consume_backup_code(self, code_plain):
        """Return True if matches one unused code and mark it used by removing it."""
        if not self.backup_codes_hash:
            return False
        lines = [l for l in self.backup_codes_hash.splitlines() if l.strip()]
        for i, h in enumerate(lines):
            if check_password_hash(h, code_plain):
                # remove consumed code
                del lines[i]
                self.backup_codes_hash = "\n".join(lines)
                return True
        return False

class AuditEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    email = db.Column(db.String(150), nullable=True)
    ip = db.Column(db.String(64), nullable=True)
    user_agent = db.Column(db.String(256), nullable=True)
    event = db.Column(db.String(64), nullable=False)   # login_success, login_failure, locked_out, register, mfa_*
    success = db.Column(db.Boolean, default=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    user = db.relationship('User', backref='audit_events', lazy=True)
