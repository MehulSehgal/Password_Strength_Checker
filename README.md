# 🔐 Password Strength Checker

---

## What This Project Does

A password strength checker that classifies any password as **WEAK**, **MEDIUM**, or **STRONG** (or **INVALID** for empty/whitespace-only inputs) based on:
- Length validation (< 8 chars = immediate fail)
- Character variety: uppercase, lowercase, digits, symbols
- Detection of commonly used / leaked passwords
- Detection of repeated character runs (e.g., `aaa`, `111`)
- Detection of sequential patterns and keyboard walks (e.g., `123`, `abcd`, `qwer`)
- Approximate character-pool entropy estimation (bits)

Built in **Python** (core logic + CLI), **Pandas** (batch CSV analysis), and **C++17** (standalone implementation).

---

## Project Structure

```
Password_Strength_Checker/
├── checker.py               ← Core strength logic & scoring engine
├── main.py                  ← Interactive & single-shot CLI (supports --json)
├── analyze.py               ← Batch CSV analysis using Pandas
├── checker.cpp              ← Standalone C++17 implementation
├── test_checker.py          ← Unit tests (28 test cases)
├── data/
│   └── sample_passwords.csv ← Sample dataset for batch analysis
├── reports/                 ← Auto-generated CSV reports (gitignored)
├── .gitignore
├── requirements.txt
└── README.md
```

---

## How to Run

### Python — Interactive CLI
```bash
python3 main.py
```
Type a password when prompted (input is hidden via `getpass`).

### Python — Single Password Check
```bash
python3 main.py "Tr0ub4dor&3!"
# Machine-readable JSON output:
python3 main.py "Tr0ub4dor&3!" --json
```
Exits with status `0` for `MEDIUM`/`STRONG` and `1` for `WEAK`/`INVALID`.

### Pandas — Batch Analysis
```bash
python3 analyze.py
# Or specify a custom CSV and output directory:
python3 analyze.py data/sample_passwords.csv -o reports
# Print summary without writing files:
python3 analyze.py --no-save
```
Generates detailed and summary CSVs in `reports/`.

### C++ — Compile & Run
```bash
g++ -std=c++17 -Wall -Wextra -o checker checker.cpp
./checker                  # Interactive mode
./checker "Tr0ub4dor&3!"   # Single password mode
```

### Run Tests
```bash
python3 test_checker.py
# or with pytest (if installed):
python3 -m pytest test_checker.py -v
```

---

## Strength Classification Logic

| Score | Result |
|-------|--------|
| 0–3   | WEAK   |
| 4–5   | MEDIUM |
| 6–7   | STRONG |

**Scoring breakdown:**
- Length ≥ 8:  +1 point
- Length ≥ 12: +2 points
- Length ≥ 16: +3 points
- Uppercase letter present: +1
- Lowercase letter present: +1
- Digit present: +1
- Symbol present: +1
- Repeated characters (3+ identical in a row): −1
- Sequential patterns (`123`, `abcd`, `qwer`): −1
- Common/leaked password: score hard-reset to 0 and forced `WEAK`

---

## Key Concepts Used

- **String handling** — Python's `.isupper()`, `.isdigit()`, `string.punctuation`
- **Pythonic `any()`** — short-circuit evaluation instead of verbose loops
- **`hmac.compare_digest()`** — constant-time comparison without early exit to mitigate timing side-channels
- **Entropy estimation** — log₂ character-pool bit estimation
- **Pandas** — batch processing, structured metric extraction, aggregations, CSV I/O
- **C++ STL** — `std::set`, `std::transform`, `<cctype>`, `<cmath>`
- **O(n) linear scan** — validation time scales linearly with password length

---

## Sample Output

```
=======================================================
   🔐  PASSWORD STRENGTH CHECKER
   DecodeLabs | Cybersecurity Project 1
=======================================================


—————————————————————————————————————————————
  Password   : ************
  Length     : 12 characters
  Entropy    : ~78.7 bits
  Score      : 6 / 7

  ✅  STRONG PASSWORD — Good to go
—————————————————————————————————————————————

  Character Mix:
    Uppercase : ✓
    Lowercase : ✓
    Numbers   : ✓
    Symbols   : ✓

  Suggestions:
    → Password looks solid. Good work!

—————————————————————————————————————————————
```

---

## Requirements

```
pandas>=1.5.0
```

Python 3.8+ required. C++17 for the C++ version.

---

## Why This Matters

> 81% of hacking-related breaches leverage weak or stolen passwords.
> Average breach cost: $4.24M. (Source: Verizon DBIR)

Password validation is the **gatekeeper before encryption**. A weak password, no matter how well it's hashed, is a security liability.
