import re
from dataclasses import dataclass

# Trigger Words
URGENCY_WORDS = [
    "urgent", "immediately", "act now", "limited time", "expires today",
    "account suspended", "verify now", "confirm now", "within 24 hours",
    "your account will be closed", "respond immediately"
]

THREAT_WORDS = [
    "suspended", "terminated", "locked", "blocked", "unauthorized access",
    "security breach", "compromised", "hacked", "illegal activity"
]

REWARD_WORDS = [
    "winner", "won", "prize", "lottery", "free gift", "claim your reward",
    "congratulations", "selected", "lucky", "inheritance", "million dollars",
    "unclaimed funds", "wire transfer"
]

REQUEST_WORDS = [
    "click here", "click the link", "verify your account", "update your password",
    "confirm your details", "enter your credentials", "provide your ssn",
    "bank account number", "credit card number", "social security"
]

SPOOFING_PATTERNS = [
    r"paypa1", r"amaz0n", r"g00gle", r"micros0ft", r"app1e",
    r"netfl1x", r"bank0f", r"we11s.?fargo", r"ch4se"
]

SUSPICIOUS_DOMAINS = [
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", "bit.ly", "tinyurl",
    "000webhostapp", ".ru/", ".cn/"
]


@dataclass
class ScanResult:
    is_scam: bool
    risk_score: int
    verdict: str
    findings: list[str]


def scan_email(subject: str, body: str, sender: str = "") -> ScanResult:
    findings = []
    score = 0
    text = (subject + " " + body + " " + sender).lower()

    # Check urgency words
    matched = [w for w in URGENCY_WORDS if w in text]
    if matched:
        findings.append(f"  Urgency triggers: {', '.join(matched)}")
        score += len(matched) * 10

    # Check threat words
    matched = [w for w in THREAT_WORDS if w in text]
    if matched:
        findings.append(f" Threat language: {', '.join(matched)}")
        score += len(matched) * 12

    # Check reward/bait words
    matched = [w for w in REWARD_WORDS if w in text]
    if matched:
        findings.append(f" Reward bait: {', '.join(matched)}")
        score += len(matched) * 10

    # Check sensitive info requests
    matched = [w for w in REQUEST_WORDS if w in text]
    if matched:
        findings.append(f" Sensitive info requested: {', '.join(matched)}")
        score += len(matched) * 15

    # Check spoofed brand names
    for pattern in SPOOFING_PATTERNS:
        if re.search(pattern, text):
            findings.append(f" Spoofed brand name detected (pattern: {pattern})")
            score += 25

    # Check suspicious links/domains
    for domain in SUSPICIOUS_DOMAINS:
        if domain in text:
            findings.append(f" Suspicious domain/link: '{domain}'")
            score += 20

    # Check for excessive caps in subject
    caps_ratio = sum(1 for c in subject if c.isupper()) / max(len(subject), 1)
    if caps_ratio > 0.4 and len(subject) > 5:
        findings.append(" Excessive CAPS in subject line")
        score += 10

    # Determine verdict
    if score >= 50:
        verdict = " HIGH RISK — Very likely a phishing/scam email"
        is_scam = True
    elif score >= 25:
        verdict = "  MEDIUM RISK — Suspicious, treat with caution"
        is_scam = True
    elif score >= 10:
        verdict = " LOW RISK — Some flags detected, stay alert"
        is_scam = False
    else:
        verdict = " LIKELY SAFE — No significant phishing indicators found"
        is_scam = False

    return ScanResult(is_scam=is_scam, risk_score=score, verdict=verdict, findings=findings)


def display_result(result: ScanResult):
    print("\n" + "="*55)
    print("           PHISHING EMAIL SCANNER RESULTS")
    print("="*55)
    print(f"  Risk Score : {result.risk_score}/100+")
    print(f"  Verdict    : {result.verdict}")
    print("-"*55)
    if result.findings:
        print("  Findings:")
        for f in result.findings:
            print(f"    • {f}")
    else:
        print("  No suspicious patterns detected.")
    print("="*55 + "\n")


# Examples
if __name__ == "__main__":
    print("Enter email details to scan (or press Enter to use examples):")
    use_example = input("Use example emails? (y/n): ").strip().lower()

    if use_example == "y":
        # Example 1: Phishing
        print("\n--- Scanning Example 1: Phishing Email ---")
        result = scan_email(
            subject="URGENT: Your Account Has Been SUSPENDED!",
            body="Dear customer, unauthorized access was detected. Click here to verify your account and enter your credentials immediately or your account will be closed within 24 hours.",
            sender="support@paypa1-security.xyz"
        )
        display_result(result)

        # Example 2: Lottery scam
        print("--- Scanning Example 2: Lottery Scam ---")
        result = scan_email(
            subject="Congratulations! You Won $1,000,000!",
            body="You have been selected as our lucky winner. Claim your reward now by providing your bank account number and social security number. Limited time offer!",
        )
        display_result(result)

        # Example 3: Legitimate
        print("--- Scanning Example 3: Likely Legitimate Email ---")
        result = scan_email(
            subject="Your order has shipped",
            body="Hi! Your order #12345 has shipped and will arrive by Friday. Track it on our website. Thanks for shopping with us!",
            sender="orders@amazon.com"
        )
        display_result(result)

    else:
        sender = input("Sender email: ")
        subject = input("Subject: ")
        print("Body (type END on a new line to finish):")
        lines = []
        while True:
            line = input()
            if line.strip().upper() == "END":
                break
            lines.append(line)
        body = "\n".join(lines)

        result = scan_email(subject=subject, body=body, sender=sender)
        display_result(result)