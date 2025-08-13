# 🔐 Secure Flask Authentication System with MFA & Audit Logging

![Python](https://img.shields.io/badge/Python-3.11+-blue)
![Flask](https://img.shields.io/badge/Flask-3.x-000)
![Security](https://img.shields.io/badge/Security-MFA%2C%20Rate%20Limit%2C%20Audit%20Logs-brightgreen)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow)

## 📌 Overview
This project implements a **secure authentication system** in Flask with multiple defense layers:
- **Multi-Factor Authentication (MFA)** using TOTP codes
- **Brute-force attack prevention** via rate limiting and account lockouts
- **Session inactivity timeouts**
- **Audit logging** with IP, timestamp, and user-agent
- **OWASP Top 10** security mapping

---

## 📚 Table of Contents
1. [Features](#features)
2. [Technologies](#technologies)
3. [Installation](#installation)
4. [Usage](#usage)
5. [Screenshots](#screenshots)
6. [OWASP Mapping](#owasp-mapping)
7. [Challenges & Solutions](#challenges--solutions)
8. [Future Improvements](#future-improvements)
9. [License](#license)

---

## ✨ Features
- Secure **user registration & login**
- **MFA** setup and verification
- **Brute force prevention** with timed lockouts
- **Session timeout** after inactivity
- **Audit log** of authentication events
- Minimal **CSS styling** for clarity

---

## 🛠 Technologies
- **Flask** – Web framework
- **SQLite** – Lightweight database
- **Flask-Limiter** – Rate limiting
- **PyOTP** – TOTP MFA
- **Werkzeug Security** – Password hashing
- **HTML/CSS** – UI

---

## ⚙ Installation
```bash
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>
python -m venv .venv
.\.venv\Scripts\activate   # On Windows
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your secret key and DB info
python app.py
