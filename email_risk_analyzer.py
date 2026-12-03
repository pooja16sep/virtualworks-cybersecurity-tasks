"""Task 3: Email Risk Analyzer

Checks an email's sender, subject and body for common phishing signs
and gives a risk level (Low / Medium / High) with the reasons.
"""
import re

URGENT_WORDS = ["urgent", "immediately", "act now", "within 24 hours",
                "final notice", "last warning", "expires", "suspended",
                "account locked", "verify now"]
SENSITIVE_WORDS = ["password", "otp", "pin", "cvv", "bank account",
                   "credit card", "ssn", "login credentials", "verify your account"]
REWARD_WORDS = ["you won", "winner", "lottery", "free gift", "claim your prize",
                "refund", "congratulations"]
SHORTENERS = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd"]
BAD_ATTACHMENTS = (".exe", ".scr", ".bat", ".js", ".vbs", ".zip", ".apk")
FREE_MAIL = ("gmail.com", "yahoo.com", "outlook.com", "hotmail.com")
BRANDS = ["paypal", "amazon", "google", "microsoft", "apple", "bank", "netflix"]


def analyze_email(sender, subject, body, attachments=""):
    score, reasons = 0, []
    text = f"{subject} {body}".lower()
    sender = sender.strip().lower()
    domain = sender.split("@")[-1] if "@" in sender else ""

    if "@" not in sender or "." not in domain:
        score += 2
        reasons.append("Sender address looks invalid.")

    # Sender checks
    for brand in BRANDS:
        if brand in sender and not domain.endswith(f"{brand}.com"):
            score += 3
            reasons.append(f"Sender pretends to be '{brand}' but the domain is '{domain}'.")
            break
    if re.search(r"(secure|verify|login|update|support).*\.(com|net|org)", domain) \
            and domain not in FREE_MAIL:
        score += 1
        reasons.append("Sender domain uses words like secure/login/verify.")
    if re.search(r"\d", domain.split(".")[0]):
        score += 1
        reasons.append("Sender domain contains numbers.")

    # Content checks
    found = [w for w in URGENT_WORDS if w in text]
    if found:
        score += 2
        reasons.append(f"Urgent or threatening language: {', '.join(found[:3])}.")
    found = [w for w in SENSITIVE_WORDS if w in text]
    if found:
        score += 3
        reasons.append(f"Asks for sensitive information: {', '.join(found[:3])}.")
    found = [w for w in REWARD_WORDS if w in text]
    if found:
        score += 2
        reasons.append(f"Too-good-to-be-true offer: {', '.join(found[:3])}.")
    if re.search(r"\b(dear (customer|user|member)|valued customer)\b", text):
        score += 1
        reasons.append("Generic greeting instead of your name.")

    # Link checks
    links = re.findall(r"https?://[^\s]+", body.lower())
    for link in links:
        if link.startswith("http://"):
            score += 1
            reasons.append(f"Link is not secure (http): {link[:40]}")
        if re.search(r"https?://\d{1,3}(\.\d{1,3}){3}", link):
            score += 3
            reasons.append("Link uses an IP address instead of a website name.")
        if any(s in link for s in SHORTENERS):
            score += 2
            reasons.append("Link uses a URL shortener that hides the real site.")
        if "@" in link:
            score += 2
            reasons.append("Link contains '@', which can hide the real destination.")

    # Attachment check
    for name in [a.strip().lower() for a in attachments.split(",") if a.strip()]:
        if name.endswith(BAD_ATTACHMENTS):
            score += 3
            reasons.append(f"Risky attachment type: {name}")

    if subject.isupper() and len(subject) > 5:
        score += 1
        reasons.append("Subject is written in ALL CAPS.")

    if score >= 6:
        level = "HIGH"
    elif score >= 3:
        level = "MEDIUM"
    else:
        level = "LOW"
    return level, score, reasons


if __name__ == "__main__":
    print("=== Email Risk Analyzer ===")
    sender = input("Sender email: ")
    subject = input("Subject: ")
    body = input("Email body (paste text): ")
    attachments = input("Attachment names, comma separated (or press Enter): ")

    level, score, reasons = analyze_email(sender, subject, body, attachments)
    print(f"\nRisk level: {level} (score {score})")
    if reasons:
        print("Warning signs found:")
        for r in reasons:
            print(" -", r)
    else:
        print("No obvious warning signs found.")
    if level != "LOW":
        print("\nAdvice: do not click links or open attachments. Verify with the sender another way.")
