import re

KNOWN_LEAK_KEYWORDS = ["pastebin", "leak", "dump", "breach", "hacked", "exposed", "darkweb"]


def check_digital_footprint(text):
    found = []
    for keyword in KNOWN_LEAK_KEYWORDS:
        # Match complete terms so words such as "leakage" are not false positives.
        pattern = rf"(?<!\\w){re.escape(keyword)}(?!\\w)"
        if re.search(pattern, text, flags=re.IGNORECASE):
            found.append(keyword)

    if found:
        return {
            "status": "HIGH",
            "message": f"Leak keywords detected: {', '.join(found)}",
            "keywords": found
        }
    return {
        "status": "SAFE",
        "message": "No known leak keywords found.",
        "keywords": []
    }
