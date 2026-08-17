import re


def check_mobile(number):
    """
    Check whether a mobile number looks suspicious.
    This does NOT prove that the number is a scam.
    """

    number = number.strip()

    # Remove spaces, -, brackets
    clean_number = re.sub(r"[\s\-\(\)]", "", number)

    # Indian mobile number format
    if re.fullmatch(r"\+91[6-9]\d{9}", clean_number):
        return "Valid Indian mobile number format"

    if re.fullmatch(r"[6-9]\d{9}", clean_number):
        return "Valid Indian mobile number format"

    return "Invalid or unusual mobile number format"


def check_message(message):
    """
    Detect common scam-related keywords in messages.
    """

    message = message.lower()

    scam_words = [
        "otp",
        "verify your account",
        "click this link",
        "urgent",
        "you won",
        "lottery",
        "prize",
        "send money",
        "bank account",
        "password",
        "credit card",
        "debit card",
        "upi",
        "refund",
        "kyc",
        "claim now"
    ]

    reasons = []
    score = 0

    for word in scam_words:

        if word in message:

            score += 10

            reasons.append(
                "Suspicious keyword: " + word
            )

    # Detect links
    if "http://" in message or "https://" in message:

        score += 20

        reasons.append(
            "Message contains a link"
        )

    return score, reasons


def check_url(url):
    """
    Basic suspicious URL detection.
    """

    url = url.lower().strip()

    score = 0
    reasons = []

    if not url.startswith(("http://", "https://")):

        score += 20

        reasons.append(
            "Unusual URL format"
        )

    suspicious_words = [
        "login",
        "verify",
        "free",
        "prize",
        "winner",
        "claim",
        "urgent",
        "bank"
    ]

    for word in suspicious_words:

        if word in url:

            score += 10

            reasons.append(
                "Suspicious URL keyword: " + word
            )

    return score, reasons


def detect_scam(mobile="", message="", url=""):

    total_score = 0
    reasons = []

    # Mobile number check
    if mobile:

        mobile_result = check_mobile(mobile)

        if "Invalid" in mobile_result:

            total_score += 20

            reasons.append(
                "Mobile number format looks unusual"
            )

    # Message check
    if message:

        message_score, message_reasons = check_message(
            message
        )

        total_score += message_score

        reasons.extend(message_reasons)

    # URL check
    if url:

        url_score, url_reasons = check_url(url)

        total_score += url_score

        reasons.extend(url_reasons)

    # Maximum score
    if total_score > 100:

        total_score = 100

    # Final result
    if total_score >= 50:

        result = "SCAM"

    elif total_score >= 20:

        result = "SUSPICIOUS"

    else:

        result = "SAFE"

    return result, total_score, reasons