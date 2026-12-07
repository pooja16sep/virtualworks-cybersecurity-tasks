# VirtualWorks Cyber Security Internship Tasks

Python tasks completed during my Cyber Security internship at VirtualWorks (by Noivrn).

**Author:** Pooja Kumari Sharma

## Tasks

| # | Task | Status |
|---|------|--------|
| 1 | Password Strength Checker | Done |
| 2 | Port Status Checker | Done|
| 3 | Email Risk Analyzer | Done |
| 4 | File Protection Utility |Done|

## Task 1: Password Strength Checker

Checks how strong a password is and gives tips to improve it.

**What it checks:**
- Length (8+ and 12+ characters)
- Lowercase, uppercase, numbers and special characters
- Common passwords (like "password" or "123456")
- Repeated characters (like "aaa")

**Result:** Weak, Medium or Strong, with a score out of 6.

**How to run:**
python password_checker.py
Enter a password when asked. Type `q` to quit.
## Task 2: Port Status Checker
| 3 | Email Risk Analyzer | Done |
## Task 3: Email Risk Analyzer

Checks an email for common phishing signs and gives a risk level.

**What it checks:**
- Fake sender names and suspicious domains
- Urgent or threatening language
- Requests for passwords, OTPs or card details
- Risky links (IP addresses, URL shorteners, http)
- Risky attachments (.exe, .zip, .apk)

**Result:** Low, Medium or High risk, with the reasons.

**How to run:**
python email_risk_analyzer.py

Enter the sender, subject, body and attachment names when asked.
## Task 4: File Protection Utility

Locks (encrypts) a file with a password and restores (decrypts) it later.

**Features:**
- Protect a file: saves an encrypted copy as `<name>.locked`
- Restore a file: brings back the original with the same password
- Wrong password shows an error instead of damaged data
- Never overwrites existing files

**How to run:**
python file_protection.py

Choose 1 to protect or 2 to restore, then enter the file path and password.
## Task 5: Login System with Attempt Limit
| 5 | Login System with Attempt Limit | Done |
A simple login system that protects accounts from repeated password guessing.

**Features:**
- Register with a username and password (minimum 8 characters)
- Passwords are stored as salted hashes, never as plain text
- Only 3 failed login attempts are allowed
- After 3 failed attempts the account is locked for 30 seconds
- Same error message for a wrong username or wrong password
- Every login attempt is saved in `login_attempts.log`

**How to run:**
python login_system.py

Choose 1 to register, 2 to log in, or 3 to quit.
