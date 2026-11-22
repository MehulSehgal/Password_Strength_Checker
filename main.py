"""Interactive and single-shot CLI for the Password Strength Checker."""

import argparse
import getpass
import json
import os
import sys
from typing import Dict, Optional

from checker import calculate_strength

_USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _style(code: str, use_color: Optional[bool] = None) -> str:
    enabled = _USE_COLOR if use_color is None else use_color
    return code if enabled else ""


GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

STRENGTH_COLOR: Dict[str, str] = {
    "WEAK": RED,
    "MEDIUM": YELLOW,
    "STRONG": GREEN,
    "INVALID": RED,
}

STRENGTH_BANNER: Dict[str, str] = {
    "WEAK": "❌  WEAK PASSWORD — Not acceptable",
    "MEDIUM": "⚠️   MEDIUM PASSWORD — Can be improved",
    "STRONG": "✅  STRONG PASSWORD — Good to go",
    "INVALID": "🚫  INVALID INPUT",
}


def print_banner(use_color: Optional[bool] = None) -> None:
    """Print the CLI header banner."""
    bold = _style(BOLD, use_color)
    cyan = _style(CYAN, use_color)
    reset = _style(RESET, use_color)
    print(f"\n{bold}{cyan}")
    print("=" * 55)
    print("   🔐  PASSWORD STRENGTH CHECKER")
    print("   DecodeLabs | Cybersecurity Project 1")
    print("=" * 55)
    print(reset)


def print_result(result: dict, password: str, use_color: Optional[bool] = None) -> None:
    """Display formatted strength score, character mix, and feedback."""
    strength = result["strength"]
    color = _style(STRENGTH_COLOR.get(strength, ""), use_color)
    bold = _style(BOLD, use_color)
    reset = _style(RESET, use_color)
    banner = STRENGTH_BANNER.get(strength, "")
    details = result.get("details", {})
    length_info = details.get("length", {})

    print(f"\n{bold}{'—' * 45}{reset}")
    print(f"  Password   : {'*' * len(password)}")
    print(f"  Length     : {length_info.get('length', 0)} characters")
    if "entropy_bits" in details:
        print(f"  Entropy    : ~{details['entropy_bits']} bits")
    print(f"  Score      : {result['score']} / 7")
    print(f"\n  {bold}{color}{banner}{reset}")
    print(f"{'—' * 45}")

    v = details.get("variety", {})
    if v:
        print("\n  Character Mix:")
        print(f"    Uppercase : {'✓' if v['uppercase'] else '✗'}")
        print(f"    Lowercase : {'✓' if v['lowercase'] else '✗'}")
        print(f"    Numbers   : {'✓' if v['digit'] else '✗'}")
        print(f"    Symbols   : {'✓' if v['symbol'] else '✗'}")

    if result["feedback"]:
        print("\n  Suggestions:")
        for tip in result["feedback"]:
            print(f"    → {tip}")

    print(f"\n{'—' * 45}\n")


def run_interactive(use_color: Optional[bool] = None) -> None:
    """Run an interactive prompt loop until the user quits or sends EOF/Ctrl+C."""
    cyan = _style(CYAN, use_color)
    red = _style(RED, use_color)
    reset = _style(RESET, use_color)

    print_banner(use_color)
    print("  Type a password to check its strength.")
    print("  Input is hidden for security.")
    print("  Type 'quit' or press Ctrl+C to exit.\n")

    while True:
        try:
            password = getpass.getpass("  Enter password: ")
            if password.lower() in ("quit", "exit", "q"):
                print(f"\n  {cyan}Exiting. Stay secure! 🔒{reset}\n")
                break
            result = calculate_strength(password)
            print_result(result, password, use_color)
        except (KeyboardInterrupt, EOFError):
            print(f"\n\n  {cyan}Exiting. Stay secure! 🔒{reset}\n")
            break
        except Exception as exc:
            print(f"  {red}Error: {exc}{reset}")


def run_single(password: str, as_json: bool = False, use_color: Optional[bool] = None) -> str:
    """Evaluate a single password and print either formatted output or JSON."""
    result = calculate_strength(password)
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print_banner(use_color)
        print_result(result, password, use_color)
    return result["strength"]


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Check password strength interactively or via a single CLI argument."
    )
    parser.add_argument(
        "password",
        nargs="?",
        help="Password to evaluate (omit to launch interactive hidden prompt)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output evaluation result as JSON (single-password mode only)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    use_color = False if args.no_color else None

    if args.password is not None:
        strength = run_single(args.password, as_json=args.json, use_color=use_color)
        return 0 if strength in ("MEDIUM", "STRONG") else 1

    run_interactive(use_color=use_color)
    return 0


if __name__ == "__main__":
    sys.exit(main())
