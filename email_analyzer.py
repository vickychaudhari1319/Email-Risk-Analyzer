
import re
import ipaddress

URGENT_WORDS = [
    "immediately",
    "account suspended",
    "urgent",
    "blocked",
    "act now"
]

SENSITIVE_WORDS = [
    "password",
    "otp",
    "bank details",
    "bank account"
]

SHORTENED_DOMAINS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "shorturl.at"
]

SUSPICIOUS_BRANDS = [
    "paypa1.com",
    "amaz0n.com",
    "g00gle.com"
]


def extract_links(email):
    return re.findall(r'https?://[^\s]+', email)


def analyze_email(email):
    score = 0
    reasons = []
    text = email.lower()

    for word in URGENT_WORDS:
        if word in text:
            score += 2
            reasons.append("Urgent language: " + word)

    for word in SENSITIVE_WORDS:
        if word in text:
            score += 2
            reasons.append("Sensitive information mentioned: " + word)

    if "attached file" in text or ".exe" in text or ".zip" in text:
        score += 2
        reasons.append("Suspicious attachment reference")

    links = extract_links(email)

    for link in links:
        domain = re.sub(r'^https?://', '', link)
        domain = domain.split('/')[0].split(':')[0].lower()

        if domain in SHORTENED_DOMAINS:
            score += 3
            reasons.append("Shortened URL detected")

        try:
            ipaddress.ip_address(domain)
            score += 3
            reasons.append("Link uses a raw IP address")
        except ValueError:
            pass

        if domain in SUSPICIOUS_BRANDS:
            score += 3
            reasons.append("Possible fake brand domain: " + domain)

    if score >= 6:
        label = "High"
    elif score >= 3:
        label = "Medium"
    else:
        label = "Low"

    return score, label, reasons


try:
    with open("sample_emails.txt", "r", encoding="utf-8") as file:
        content = file.read()

    emails = re.split(r'(?=EMAIL \d+ - )', content.strip())

    print("===== EMAIL RISK ANALYZER =====")

    for email in emails:
        if not email.strip():
            continue

        score, label, reasons = analyze_email(email)
        subject = email.splitlines()[0]

        print("\n", subject)
        print("Risk Score:", score)
        print("Risk Level:", label)

        if reasons:
            print("Reasons:")
            for reason in reasons:
                print("-", reason)
        else:
            print("No major warning signs detected.")

except FileNotFoundError:
    print("Error: sample_emails.txt file not found.")
