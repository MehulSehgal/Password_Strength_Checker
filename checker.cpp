#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <set>
#include <string>
#include <vector>

const std::set<std::string> COMMON_PASSWORDS = {
    "password", "123456", "password123", "admin", "letmein",
    "qwerty", "abc123", "monkey", "1234567890", "superman",
    "iloveyou", "sunshine", "princess", "dragon", "master",
    "welcome", "login", "admin123", "pass", "test123",
    "password1", "12345678", "shadow", "football", "baseball",
    "qwerty123", "123456789", "111111", "welcome123", "football1",
    "p@ssword", "changeme", "123123", "trustno1", "dragon123"
};

const std::string RED    = "\033[91m";
const std::string YELLOW = "\033[93m";
const std::string GREEN  = "\033[92m";
const std::string CYAN   = "\033[96m";
const std::string BOLD   = "\033[1m";
const std::string RESET  = "\033[0m";

struct CheckResult {
    std::string strength;     // INVALID / WEAK / MEDIUM / STRONG
    int         score;
    double      entropy_bits;
    bool        has_upper;
    bool        has_lower;
    bool        has_digit;
    bool        has_symbol;
    bool        is_common;
    bool        has_repeats;
    bool        has_sequences;
    int         length;
    std::vector<std::string> feedback;
};

std::string to_lower(const std::string& s) {
    std::string result = s;
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return result;
}

std::string trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

bool is_common_password(const std::string& password) {
    std::string lower = to_lower(trim(password));
    return COMMON_PASSWORDS.count(lower) > 0;
}

bool has_repeated_chars(const std::string& password) {
    for (size_t i = 0; i + 2 < password.size(); ++i) {
        if (password[i] == password[i + 1] && password[i + 1] == password[i + 2]) {
            return true;
        }
    }
    return false;
}

bool has_sequential_chars(const std::string& password) {
    std::string lower = to_lower(password);

    // 3+ ascending or descending digits
    for (size_t i = 0; i + 2 < lower.size(); ++i) {
        unsigned char a = static_cast<unsigned char>(lower[i]);
        unsigned char b = static_cast<unsigned char>(lower[i + 1]);
        unsigned char c = static_cast<unsigned char>(lower[i + 2]);
        if (std::isdigit(a) && std::isdigit(b) && std::isdigit(c)) {
            int d1 = b - a;
            int d2 = c - b;
            if ((d1 == 1 && d2 == 1) || (d1 == -1 && d2 == -1)) {
                return true;
            }
        }
    }

    // 4+ ascending/descending letters or keyboard-row runs
    static const std::array<std::string, 3> keyboard_rows = {
        "qwertyuiop", "asdfghjkl", "zxcvbnm"
    };

    for (size_t i = 0; i + 3 < lower.size(); ++i) {
        bool all_alpha = true;
        for (size_t j = 0; j < 4; ++j) {
            if (!std::isalpha(static_cast<unsigned char>(lower[i + j]))) {
                all_alpha = false;
                break;
            }
        }
        if (!all_alpha) continue;

        int d1 = lower[i + 1] - lower[i];
        int d2 = lower[i + 2] - lower[i + 1];
        int d3 = lower[i + 3] - lower[i + 2];
        if ((d1 == 1 && d2 == 1 && d3 == 1) || (d1 == -1 && d2 == -1 && d3 == -1)) {
            return true;
        }

        std::string chunk = lower.substr(i, 4);
        std::string rev_chunk(chunk.rbegin(), chunk.rend());
        for (const auto& row : keyboard_rows) {
            if (row.find(chunk) != std::string::npos || row.find(rev_chunk) != std::string::npos) {
                return true;
            }
        }
    }

    return false;
}

void check_variety(const std::string& password,
                   bool& has_upper, bool& has_lower,
                   bool& has_digit, bool& has_symbol) {
    has_upper  = false;
    has_lower  = false;
    has_digit  = false;
    has_symbol = false;
    static const std::string symbols = "!@#$%^&*()-_=+[]{}|;:',.<>?/`~\"\\";

    for (char c : password) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (std::isupper(uc)) has_upper = true;
        else if (std::islower(uc)) has_lower = true;
        else if (std::isdigit(uc)) has_digit = true;
        else if (symbols.find(c) != std::string::npos) has_symbol = true;
    }
}

double estimate_entropy_bits(const std::string& password,
                             bool has_upper, bool has_lower,
                             bool has_digit, bool has_symbol) {
    if (password.empty()) return 0.0;
    int pool = 0;
    if (has_lower) pool += 26;
    if (has_upper) pool += 26;
    if (has_digit) pool += 10;
    if (has_symbol) pool += 32;
    for (char c : password) {
        if (std::isspace(static_cast<unsigned char>(c))) {
            pool += 1;
            break;
        }
    }
    if (pool <= 1) return 0.0;
    return static_cast<double>(password.size()) * std::log2(static_cast<double>(pool));
}

CheckResult calculate_strength(const std::string& password) {
    CheckResult result{};
    result.length = static_cast<int>(password.size());

    std::string trimmed = trim(password);
    if (trimmed.empty()) {
        result.strength = "INVALID";
        result.feedback.push_back("Password cannot be empty or whitespace-only.");
        return result;
    }

    if (result.length < 8) {
        result.feedback.push_back("Too short — minimum 8 characters required.");
    } else if (result.length >= 16) {
        result.score += 3;
    } else if (result.length >= 12) {
        result.score += 2;
    } else {
        result.score += 1;
    }

    check_variety(password,
                  result.has_upper, result.has_lower,
                  result.has_digit, result.has_symbol);

    int variety_score = (result.has_upper ? 1 : 0)
                      + (result.has_lower ? 1 : 0)
                      + (result.has_digit ? 1 : 0)
                      + (result.has_symbol ? 1 : 0);
    result.score += variety_score;
    result.entropy_bits = estimate_entropy_bits(
        password, result.has_upper, result.has_lower, result.has_digit, result.has_symbol
    );

    if (!result.has_upper)  result.feedback.push_back("Add an uppercase letter (A-Z).");
    if (!result.has_digit)  result.feedback.push_back("Add a number (0-9).");
    if (!result.has_symbol) result.feedback.push_back("Add a symbol (e.g. @, #, !).");
    if (!result.has_lower)  result.feedback.push_back("Add a lowercase letter.");

    result.has_repeats = has_repeated_chars(password);
    if (result.has_repeats) {
        result.score -= 1;
        result.feedback.push_back("Avoid repeating characters (e.g. 'aaa' or '111').");
    }

    result.has_sequences = has_sequential_chars(password);
    if (result.has_sequences) {
        result.score -= 1;
        result.feedback.push_back("Avoid sequential patterns (e.g. '123', 'abcd', 'qwer').");
    }

    if (trimmed.size() != password.size()) {
        result.feedback.push_back("Avoid leading or trailing whitespace.");
    }

    result.is_common = is_common_password(password);
    if (result.is_common) {
        result.feedback.insert(result.feedback.begin(), "Commonly used password — easily cracked.");
        result.score = 0;  // Hard reset after all additions
    }

    result.score = std::max(0, result.score);

    if (result.is_common || result.length < 8) {
        result.strength = "WEAK";
    } else if (result.score <= 3) {
        result.strength = "WEAK";
    } else if (result.score <= 5) {
        result.strength = "MEDIUM";
    } else {
        result.strength = "STRONG";
    }

    if (result.feedback.empty()) {
        result.feedback.push_back("Password looks solid. Good work!");
    }

    return result;
}

void print_banner() {
    std::cout << "\n" << BOLD << CYAN;
    std::cout << "=======================================================\n";
    std::cout << "   🔐  PASSWORD STRENGTH CHECKER  (C++ Version)\n";
    std::cout << "   DecodeLabs | Cybersecurity Project 1\n";
    std::cout << "=======================================================\n";
    std::cout << RESET;
}

void print_result(const CheckResult& r, const std::string& password) {
    std::string color;
    std::string banner;

    if (r.strength == "STRONG") {
        color  = GREEN;
        banner = "✅  STRONG PASSWORD — Good to go";
    } else if (r.strength == "MEDIUM") {
        color  = YELLOW;
        banner = "⚠️   MEDIUM PASSWORD — Can be improved";
    } else if (r.strength == "INVALID") {
        color  = RED;
        banner = "🚫  INVALID INPUT";
    } else {
        color  = RED;
        banner = "❌  WEAK PASSWORD — Not acceptable";
    }

    std::string masked(password.size(), '*');

    std::cout << "\n" << std::string(47, '-') << "\n";
    std::cout << "  Password   : " << masked << "\n";
    std::cout << "  Length     : " << r.length << " characters\n";
    if (r.strength != "INVALID") {
        std::cout << "  Entropy    : ~" << std::fixed << std::setprecision(1)
                  << r.entropy_bits << " bits\n";
    }
    std::cout << "  Score      : " << r.score << " / 7\n";
    std::cout << "\n  " << BOLD << color << banner << RESET << "\n";
    std::cout << std::string(47, '-') << "\n";

    if (r.strength != "INVALID") {
        std::cout << "\n  Character Mix:\n";
        std::cout << "    Uppercase : " << (r.has_upper  ? "✓" : "✗") << "\n";
        std::cout << "    Lowercase : " << (r.has_lower  ? "✓" : "✗") << "\n";
        std::cout << "    Numbers   : " << (r.has_digit  ? "✓" : "✗") << "\n";
        std::cout << "    Symbols   : " << (r.has_symbol ? "✓" : "✗") << "\n";
    }

    if (!r.feedback.empty()) {
        std::cout << "\n  Suggestions:\n";
        for (const auto& tip : r.feedback) {
            std::cout << "    → " << tip << "\n";
        }
    }

    std::cout << "\n" << std::string(47, '-') << "\n\n";
}

int main(int argc, char* argv[]) {
    if (argc > 1) {
        std::string arg = argv[1];
        if (arg == "-h" || arg == "--help") {
            std::cout << "Usage: " << argv[0] << " [password]\n"
                      << "Omit [password] to launch interactive mode.\n";
            return 0;
        }
        print_banner();
        CheckResult result = calculate_strength(arg);
        print_result(result, arg);
        return (result.strength == "STRONG" || result.strength == "MEDIUM") ? 0 : 1;
    }

    print_banner();
    std::cout << "  Type a password to check its strength.\n";
    std::cout << "  Type 'quit' to exit.\n\n";

    std::string password;
    while (true) {
        std::cout << "  Enter password: ";

        // Note: in a real system use platform-specific echo-off.
        // For this training project, normal getline is fine.
        if (!std::getline(std::cin, password)) break;

        if (password == "quit" || password == "exit" || password == "q") {
            std::cout << "\n  " << CYAN << "Exiting. Stay secure! 🔒" << RESET << "\n\n";
            break;
        }

        CheckResult result = calculate_strength(password);
        print_result(result, password);
    }

    return 0;
}
