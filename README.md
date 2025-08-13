# Secure Flask Authentication System

This project is a secure authentication platform built with Flask, implementing modern security controls following OWASP Top 10 guidance.

## Features
- **User Registration & Login** (with password hashing)
- **Session Security** (CSRF, HttpOnly/SameSite cookies, idle timeout)
- **Brute Force Protection** (lockout after failed attempts, rate limiting)
- **Audit Logging** (detailed event tracking)
- **Multi-Factor Authentication (MFA)** with backup codes
- **Password Reset Flow** (secure token, no user enumeration)
- **Security Headers** (CSP, Referrer Policy, X-Content-Type-Options)

## Installation
```bash
git clone <repo_url>
cd project_folder
python3 -m venv venv
source venv/bin/activate  # or venv\Scripts\activate on Windows
pip install -r requirements.txt
flask run
