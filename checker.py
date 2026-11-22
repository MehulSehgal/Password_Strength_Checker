"""Core password strength evaluation helpers and scoring engine."""

import hmac
import math
import string
from typing import Any, Dict, List

COMMON_PASSWORDS = {
    "password", "123456", "password123", "admin", "letmein",
    "qwerty", "abc123", "monkey", "1234567890", "superman",
    "iloveyou", "sunshine", "princess", "dragon", "master",
    "welcome", "login", "admin123", "pass", "test123",
    "password1", "12345678", "shadow", "football", "baseball",
    "qwerty123", "123456789", "111111", "welcome123", "football1",
    "p@ssword", "changeme", "123123", "trustno1", "dragon123",
}

_KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm")


def check_length(password: str) -> Dict[str, Any]:
    """Evaluate password length against minimum and recommended thresholds."""
    length = len(password)
    if length < 8:
        return {"pass": False, "length": length, "note": "Too short — minimum 8 characters required"}
    if length < 12:
        return {"pass": True, "length": length, "note": "Acceptable length"}
    if length < 16:
        return {"pass": True, "length": length, "note": "Good length"}
    return {"pass": True, "length": length, "note": "Excellent length"}


def check_character_variety(password: str) -> Dict[str, Any]:
    """Check presence of uppercase, lowercase, digits, and punctuation symbols."""
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)
    score = sum([has_upper, has_lower, has_digit, has_symbol])
    return {
        "uppercase": has_upper,
        "lowercase": has_lower,
        "digit": has_digit,
        "symbol": has_symbol,
        "variety_score": score,  # 0 to 4
    }


def check_common_password(password: str) -> bool:
    """Return True if password matches a known common/leaked password (constant-time)."""
    pw_lower = password.strip().lower()
    matched = False
    for common in COMMON_PASSWORDS:
        # Constant-time comparison without early exit to avoid timing side-channels
        if hmac.compare_digest(pw_lower, common):
            matched = True
    return matched


def check_repeated_chars(password: str) -> bool:
    """Return True if the password contains 3 or more identical consecutive characters."""
    for i in range(len(password) - 2):
        if password[i] == password[i + 1] == password[i + 2]:
            return True
    return False


def check_sequential_chars(password: str) -> bool:
    """
    Detect predictable sequential runs:
    - 3+ consecutive ascending/descending digits (e.g. '123', '987')
    - 4+ consecutive ascending/descending letters (e.g. 'abcd', 'dcba')
    - 4+ consecutive keyboard-row keys (e.g. 'qwer', 'asdf')
    """
    pw_lower = password.lower()

    # 3+ sequential digits
    for i in range(len(pw_lower) - 2):
        a, b, c = pw_lower[i], pw_lower[i + 1], pw_lower[i + 2]
        if a.isdigit() and b.isdigit() and c.isdigit():
            d1, d2, d3 = ord(a), ord(b), ord(c)
            if (d2 - d1 == 1 and d3 - d2 == 1) or (d1 - d2 == 1 and d2 - d3 == 1):
                return True

    # 4+ sequential letters or keyboard walks
    for i in range(len(pw_lower) - 3):
        chunk = pw_lower[i : i + 4]
        if chunk.isalpha():
            ords = [ord(ch) for ch in chunk]
            diffs = [ords[j + 1] - ords[j] for j in range(3)]
            if diffs == [1, 1, 1] or diffs == [-1, -1, -1]:
                return True
            for row in _KEYBOARD_ROWS:
                if chunk in row or chunk[::-1] in row:
                    return True

    return False


def estimate_entropy_bits(password: str, variety: Dict[str, Any]) -> float:
    """Estimate rough character-pool entropy in bits."""
    if not password:
        return 0.0
    pool = 0
    if variety["lowercase"]:
        pool += 26
    if variety["uppercase"]:
        pool += 26
    if variety["digit"]:
        pool += 10
    if variety["symbol"]:
        pool += len(string.punctuation)
    if any(c.isspace() for c in password):
        pool += 1
    if pool <= 1:
        return 0.0
    return round(len(password) * math.log2(pool), 1)


def calculate_strength(password: str) -> Dict[str, Any]:
    """Compute overall password strength rating, numeric score (0-7), and feedback."""
    if not password or not password.strip():
        return {
            "strength": "INVALID",
            "score": 0,
            "feedback": ["Password cannot be empty or whitespace-only."],
            "details": {},
        }

    length_check = check_length(password)
    variety_check = check_character_variety(password)
    is_common = check_common_password(password)
    has_repeats = check_repeated_chars(password)
    has_sequences = check_sequential_chars(password)
    entropy_bits = estimate_entropy_bits(password, variety_check)

    feedback: List[str] = []
    score = 0

    if not length_check["pass"]:
        feedback.append(f"Too short ({length_check['length']} chars). Use at least 8.")
    elif length_check["length"] >= 16:
        score += 3
    elif length_check["length"] >= 12:
        score += 2
    else:
        score += 1

    score += variety_check["variety_score"]

    if not variety_check["uppercase"]:
        feedback.append("Add at least one uppercase letter (A-Z).")
    if not variety_check["digit"]:
        feedback.append("Add at least one number (0-9).")
    if not variety_check["symbol"]:
        feedback.append("Add at least one symbol (e.g. @, #, !).")
    if not variety_check["lowercase"]:
        feedback.append("Add at least one lowercase letter.")

    if has_repeats:
        score -= 1
        feedback.append("Avoid repeating characters (e.g. 'aaa' or '111').")

    if has_sequences:
        score -= 1
        feedback.append("Avoid sequential patterns (e.g. '123', 'abcd', 'qwer').")

    if password != password.strip():
        feedback.append("Avoid leading or trailing whitespace.")

    if is_common:
        feedback.insert(0, "This is a commonly used password — easily cracked.")
        score = 0  # Hard reset after all additions; common passwords always score 0

    score = max(0, score)

    if is_common or not length_check["pass"]:
        strength = "WEAK"
    elif score <= 3:
        strength = "WEAK"
    elif score <= 5:
        strength = "MEDIUM"
    else:
        strength = "STRONG"

    if not feedback:
        feedback.append("Password looks solid. Good work!")

    return {
        "strength": strength,
        "score": score,
        "feedback": feedback,
        "details": {
            "length": length_check,
            "variety": variety_check,
            "is_common": is_common,
            "has_repeats": has_repeats,
            "has_sequences": has_sequences,
            "entropy_bits": entropy_bits,
        },
    }
