
# Email Risk Analyzer

## About
A Python program that identifies suspicious emails using rule-based checks.

## Features
- Detects urgent words.
- Detects password, OTP and bank detail requests.
- Extracts links using Regular Expressions.
- Detects shortened URLs.
- Detects raw IP address links.
- Detects fake brand domains.
- Assigns Low, Medium and High risk labels.
- Explains reasons for each risk.

## How to Run

1. Install Python 3.
2. Open the project folder in VS Code.
3. Run:

```bash
python email_analyzer.py
```

## Risk Scoring Rules

- Urgent words: 2 points each.
- Sensitive information: 2 points each.
- Suspicious attachment: 2 points.
- Shortened URL: 3 points.
- Raw IP address: 3 points.
- Fake brand domain: 3 points.

## Risk Labels

- 0-2: Low
- 3-5: Medium
- 6 or more: High

## Test Results

| Email | Expected | Actual |
|---|---|---|
| Email 1 | Low | Low |
| Email 2 | Low | Low |
| Email 3 | Low | Low |
| Email 4 | Low | Low |
| Email 5 | Low | Low |
| Email 6 | High | High |
| Email 7 | High | High |
| Email 8 | High | High |
| Email 9 | High | High |
| Email 10 | High | High |

## False Alarm or Miss

This rule-based analyzer may produce false alarms because
some legitimate emails can contain links or attachments.
A suspicious-looking email is not necessarily phishing.

## Privacy and Safety

All sample emails are fictional and contain no real personal data.

This tool is an educational project. It does not guarantee
that an email is safe or malicious.
