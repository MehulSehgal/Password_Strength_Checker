"""Batch CSV password strength analyzer using Pandas."""

import argparse
from datetime import datetime
import os
import sys
from typing import Any, Dict

import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from checker import calculate_strength

DEFAULT_INPUT_FILE = os.path.join(PROJECT_ROOT, "data", "sample_passwords.csv")
DEFAULT_REPORTS_DIR = os.path.join(PROJECT_ROOT, "reports")


def mask_password(password: str) -> str:
    """Mask password characters while preserving only boundary chars for length > 2."""
    if len(password) <= 2:
        return "*" * len(password)
    return password[0] + "*" * (len(password) - 2) + password[-1]


def load_passwords(filepath: str) -> pd.DataFrame:
    """Load passwords from a CSV file containing a 'password' column."""
    try:
        df = pd.read_csv(filepath, dtype={"password": str}, keep_default_na=False)
    except FileNotFoundError:
        print(f"  File not found: {filepath}")
        sys.exit(1)

    if "password" not in df.columns:
        raise ValueError("CSV must have a 'password' column.")

    df = df.copy()
    df["password"] = df["password"].astype(str)
    print(f"  Loaded {len(df)} passwords from '{filepath}'")
    return df


def _extract_row_metrics(password: str) -> Dict[str, Any]:
    """Run strength check and flatten nested result safely (handles INVALID rows)."""
    result = calculate_strength(password)
    details = result.get("details") or {}
    length_info = details.get("length") or {}
    variety_info = details.get("variety") or {}

    return {
        "strength": result["strength"],
        "score": result["score"],
        "length": length_info.get("length", len(password)),
        "has_upper": bool(variety_info.get("uppercase", False)),
        "has_lower": bool(variety_info.get("lowercase", False)),
        "has_digit": bool(variety_info.get("digit", False)),
        "has_symbol": bool(variety_info.get("symbol", False)),
        "is_common": bool(details.get("is_common", False)),
        "has_repeats": bool(details.get("has_repeats", False)),
        "has_sequences": bool(details.get("has_sequences", False)),
        "entropy_bits": float(details.get("entropy_bits", 0.0)),
        "feedback": " | ".join(result.get("feedback", [])),
        "password_masked": mask_password(password),
    }


def run_analysis(df: pd.DataFrame) -> pd.DataFrame:
    """Apply strength checker to every row and attach flat metric columns."""
    df = df.copy()
    if df.empty:
        empty_cols = [
            "strength", "score", "length", "has_upper", "has_lower",
            "has_digit", "has_symbol", "is_common", "has_repeats",
            "has_sequences", "entropy_bits", "feedback", "password_masked",
        ]
        for col in empty_cols:
            df[col] = pd.Series(dtype="object")
        return df

    extracted = pd.DataFrame([_extract_row_metrics(p) for p in df["password"]], index=df.index)
    for col in extracted.columns:
        df[col] = extracted[col]
    return df


def print_summary(df: pd.DataFrame) -> None:
    """Print aggregated statistics for the analyzed passwords."""
    total = len(df)
    print("\n" + "=" * 50)
    print("  📊  BATCH ANALYSIS SUMMARY")
    print("=" * 50)
    if total == 0:
        print("  No passwords found to analyze.")
        print("=" * 50 + "\n")
        return

    counts = df["strength"].value_counts()
    print(f"  Total passwords analyzed  : {total}")
    print(f"  STRONG passwords          : {counts.get('STRONG', 0)} ({counts.get('STRONG', 0) / total * 100:.1f}%)")
    print(f"  MEDIUM passwords          : {counts.get('MEDIUM', 0)} ({counts.get('MEDIUM', 0) / total * 100:.1f}%)")
    print(f"  WEAK passwords            : {counts.get('WEAK', 0)} ({counts.get('WEAK', 0) / total * 100:.1f}%)")
    if counts.get("INVALID", 0):
        print(f"  INVALID inputs            : {counts.get('INVALID', 0)} ({counts.get('INVALID', 0) / total * 100:.1f}%)")
    print("—" * 50)
    print(f"  Average score             : {df['score'].mean():.2f} / 7")
    print(f"  Average length            : {df['length'].mean():.1f} characters")
    print(f"  Average entropy           : {df['entropy_bits'].mean():.1f} bits")
    print(f"  Common/leaked passwords   : {int(df['is_common'].sum())}")
    print(f"  With repeated chars       : {int(df['has_repeats'].sum())}")
    print(f"  With sequential patterns  : {int(df['has_sequences'].sum())}")
    print("—" * 50)
    print("\n  Character Variety (% of total passwords):")
    print(f"    Has uppercase  : {df['has_upper'].mean() * 100:.1f}%")
    print(f"    Has lowercase  : {df['has_lower'].mean() * 100:.1f}%")
    print(f"    Has digits     : {df['has_digit'].mean() * 100:.1f}%")
    print(f"    Has symbols    : {df['has_symbol'].mean() * 100:.1f}%")
    print("=" * 50 + "\n")


def save_report(df: pd.DataFrame, output_dir: str = DEFAULT_REPORTS_DIR) -> None:
    """Save detailed per-password and summary CSV reports."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_cols = [
        "password_masked", "strength", "score", "length", "entropy_bits",
        "has_upper", "has_lower", "has_digit", "has_symbol",
        "is_common", "has_repeats", "has_sequences", "feedback",
    ]
    detail_path = os.path.join(output_dir, f"analysis_detail_{timestamp}.csv")
    df[output_cols].to_csv(detail_path, index=False)
    print(f"  Detailed report saved → {detail_path}")

    avg_score = round(float(df["score"].mean()), 2) if len(df) else 0.0
    avg_length = round(float(df["length"].mean()), 2) if len(df) else 0.0
    avg_entropy = round(float(df["entropy_bits"].mean()), 2) if len(df) else 0.0

    summary_data = {
        "metric": [
            "total", "strong", "medium", "weak", "invalid",
            "avg_score", "avg_length", "avg_entropy_bits",
            "common_count", "repeat_count", "sequence_count",
        ],
        "value": [
            len(df),
            int((df["strength"] == "STRONG").sum()),
            int((df["strength"] == "MEDIUM").sum()),
            int((df["strength"] == "WEAK").sum()),
            int((df["strength"] == "INVALID").sum()),
            avg_score,
            avg_length,
            avg_entropy,
            int(df["is_common"].sum()),
            int(df["has_repeats"].sum()),
            int(df["has_sequences"].sum()),
        ],
    }
    summary_df = pd.DataFrame(summary_data)
    summary_path = os.path.join(output_dir, f"analysis_summary_{timestamp}.csv")
    summary_df.to_csv(summary_path, index=False)
    print(f"  Summary report saved  → {summary_path}")


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for batch analysis."""
    parser = argparse.ArgumentParser(
        description="Batch-analyze a CSV file of passwords (requires a 'password' column)."
    )
    parser.add_argument(
        "input_file",
        nargs="?",
        default=DEFAULT_INPUT_FILE,
        help="Path to input CSV (default: data/sample_passwords.csv)",
    )
    parser.add_argument(
        "-o", "--output-dir",
        default=DEFAULT_REPORTS_DIR,
        help="Directory for output CSV reports (default: reports/)",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Print summary without writing report CSV files",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    print("\n  🔍  DecodeLabs — Password Batch Analyzer")
    print("  " + "—" * 40)

    df = load_passwords(args.input_file)
    df = run_analysis(df)
    print_summary(df)
    if not args.no_save:
        save_report(df, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
