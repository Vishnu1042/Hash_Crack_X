#!/usr/bin/env python3
"""
HashCrackX v2.0 - A VAPT Password & Hash Cracking Tool
Features:
  - Hash Identifier (MD5, SHA1, SHA256, SHA512, bcrypt, NTLM, etc.)
  - Dictionary Attack       (single-threaded + multi-threaded)
  - Brute Force Attack      (multi-threaded with thread pool)
  - Salted Hash Support     (prefix, suffix, both modes)
  - Hash Generator          (with/without salt)
Author: Built for ethical pentesting / authorized assessments only
"""

import hashlib
import itertools
import string
import sys
import os
import time
import argparse
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# ─── ANSI Colors ────────────────────────────────────────────────────────────
class C:
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"
    BLUE   = "\033[94m"
    PURPLE = "\033[95m"
    DIM    = "\033[2m"

# ─── Banner ──────────────────────────────────────────────────────────────────
def banner():
    print(f"""
{C.CYAN}{C.BOLD}
  ██╗  ██╗ █████╗ ███████╗██╗  ██╗ ██████╗██████╗  █████╗  ██████╗██╗  ██╗██╗  ██╗
  ██║  ██║██╔══██╗██╔════╝██║  ██║██╔════╝██╔══██╗██╔══██╗██╔════╝██║ ██╔╝╚██╗██╔╝
  ███████║███████║███████╗███████║██║     ██████╔╝███████║██║     █████╔╝  ╚███╔╝
  ██╔══██║██╔══██║╚════██║██╔══██║██║     ██╔══██╗██╔══██║██║     ██╔═██╗  ██╔██╗
  ██║  ██║██║  ██║███████║██║  ██║╚██████╗██║  ██║██║  ██║╚██████╗██║  ██╗██╔╝ ██╗
  ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝
{C.RESET}
{C.YELLOW}    [ v2.0 | Salted Hash + Multi-threaded | For Authorized Pentesting Only ]{C.RESET}
""")

# ─── Hash Identifier ─────────────────────────────────────────────────────────
HASH_SIGNATURES = {
    32:  ["MD5", "NTLM", "MD4"],
    40:  ["SHA-1", "SHA-1(HMAC)", "MySQL4.1/MySQL5+"],
    56:  ["SHA-224", "Haval-224"],
    64:  ["SHA-256", "SHA-3-256", "BLAKE2-256"],
    96:  ["SHA-384", "SHA-3-384"],
    128: ["SHA-512", "SHA-3-512", "BLAKE2-512", "Whirlpool"],
}

def identify_hash(hash_str):
    hash_str = hash_str.strip()
    length = len(hash_str)
    print(f"\n{C.BOLD}{C.BLUE}[*] Hash Identifier{C.RESET}")
    print(f"    Hash   : {C.YELLOW}{hash_str}{C.RESET}")
    print(f"    Length : {length} characters")

    if hash_str.startswith("$2b$") or hash_str.startswith("$2a$") or hash_str.startswith("$2y$"):
        print(f"    Type   : {C.GREEN}bcrypt (cost factor detected){C.RESET}")
        return "bcrypt"
    if hash_str.startswith("$6$"):
        print(f"    Type   : {C.GREEN}SHA-512 Crypt (Linux shadow){C.RESET}")
        return "sha512crypt"
    if hash_str.startswith("$5$"):
        print(f"    Type   : {C.GREEN}SHA-256 Crypt (Linux shadow){C.RESET}")
        return "sha256crypt"
    if hash_str.startswith("$1$"):
        print(f"    Type   : {C.GREEN}MD5 Crypt (Linux shadow){C.RESET}")
        return "md5crypt"

    if length in HASH_SIGNATURES:
        candidates = HASH_SIGNATURES[length]
        print(f"    Type   : {C.GREEN}Possible → {', '.join(candidates)}{C.RESET}")
        return candidates[0]
    else:
        print(f"    Type   : {C.RED}Unknown / Custom hash{C.RESET}")
        return "unknown"

# ─── Salted Hash Engine ───────────────────────────────────────────────────────
# Salt modes:
#   prefix  → hash(salt + password)
#   suffix  → hash(password + salt)
#   both    → hash(salt + password + salt)

def hash_password(password, algorithm, salt="", salt_mode="suffix"):
    alg = algorithm.lower().replace("-", "").replace("_", "")
    try:
        if salt:
            if salt_mode == "prefix":
                data = (salt + password).encode()
            elif salt_mode == "both":
                data = (salt + password + salt).encode()
            else:  # suffix (default)
                data = (password + salt).encode()
        else:
            data = password.encode()

        if alg in ("md5", "ntlm", "md4"):
            return hashlib.md5(data).hexdigest()
        elif alg in ("sha1", "sha1hmac"):
            return hashlib.sha1(data).hexdigest()
        elif alg in ("sha224", "haval224"):
            return hashlib.sha224(data).hexdigest()
        elif alg in ("sha256", "sha3256", "blake2256"):
            return hashlib.sha256(data).hexdigest()
        elif alg in ("sha384", "sha3384"):
            return hashlib.sha384(data).hexdigest()
        elif alg in ("sha512", "sha3512", "blake2512", "whirlpool"):
            return hashlib.sha512(data).hexdigest()
        else:
            return hashlib.md5(data).hexdigest()
    except Exception:
        return None

# ─── Shared result state for threads ──────────────────────────────────────────
class CrackResult:
    def __init__(self):
        self.found = False
        self.password = None
        self.lock = threading.Lock()
        self.tried = 0

    def mark_found(self, password):
        with self.lock:
            if not self.found:
                self.found = True
                self.password = password

    def increment(self):
        with self.lock:
            self.tried += 1

# ─── Multi-threaded Dictionary Attack ────────────────────────────────────────
def _dict_worker(words_chunk, target_hash, algorithm, salt, salt_mode, result):
    for word in words_chunk:
        if result.found:
            return
        result.increment()
        hashed = hash_password(word, algorithm, salt, salt_mode)
        if hashed == target_hash.lower():
            result.mark_found(word)
            return

def dictionary_attack(target_hash, wordlist_path, algorithm, salt="", salt_mode="suffix", threads=4):
    print(f"\n{C.BOLD}{C.BLUE}[*] Dictionary Attack  (Multi-threaded){C.RESET}")
    print(f"    Target    : {C.YELLOW}{target_hash}{C.RESET}")
    print(f"    Wordlist  : {wordlist_path}")
    print(f"    Algorithm : {algorithm}")
    if salt:
        print(f"    Salt      : {C.CYAN}{salt}{C.RESET}  (mode: {salt_mode})")
    print(f"    Threads   : {threads}\n")

    if not os.path.exists(wordlist_path):
        print(f"{C.RED}[!] Wordlist not found: {wordlist_path}{C.RESET}")
        return None

    # Load entire wordlist and split into chunks
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
        words = [line.strip() for line in f if line.strip()]

    total = len(words)
    chunk_size = max(1, total // threads)
    chunks = [words[i:i+chunk_size] for i in range(0, total, chunk_size)]

    result = CrackResult()
    start = time.time()

    thread_list = []
    for chunk in chunks:
        t = threading.Thread(
            target=_dict_worker,
            args=(chunk, target_hash, algorithm, salt, salt_mode, result),
            daemon=True
        )
        thread_list.append(t)
        t.start()

    # Progress display
    try:
        while any(t.is_alive() for t in thread_list):
            if result.found:
                break
            print(f"\r    {C.CYAN}Tried: {result.tried:,} / {total:,} | Threads: {threads}{C.RESET}", end="", flush=True)
            time.sleep(0.1)
    except KeyboardInterrupt:
        print(f"\n{C.YELLOW}[!] Attack interrupted by user.{C.RESET}")
        return None

    for t in thread_list:
        t.join()

    elapsed = time.time() - start

    if result.found:
        print(f"\r{C.GREEN}{C.BOLD}[+] PASSWORD FOUND!{C.RESET}                          ")
        print(f"    Password  : {C.GREEN}{C.BOLD}{result.password}{C.RESET}")
        if salt:
            print(f"    Salt Used : {salt}  (mode: {salt_mode})")
        print(f"    Attempts  : {result.tried:,}")
        print(f"    Threads   : {threads}")
        print(f"    Time      : {elapsed:.2f}s")
        return result.password
    else:
        print(f"\r{C.RED}[-] Password not found in wordlist.{C.RESET}                  ")
        print(f"    Tried {result.tried:,} passwords in {elapsed:.2f}s")
        return None

# ─── Multi-threaded Brute Force Attack ───────────────────────────────────────
def _brute_worker(combos, target_hash, algorithm, salt, salt_mode, result, length):
    for combo in combos:
        if result.found:
            return
        word = "".join(combo)
        result.increment()
        hashed = hash_password(word, algorithm, salt, salt_mode)
        if hashed == target_hash.lower():
            result.mark_found(word)
            return

def brute_force_attack(target_hash, algorithm, charset="lower+digits", max_length=4,
                       salt="", salt_mode="suffix", threads=4):
    charsets = {
        "lower":        string.ascii_lowercase,
        "upper":        string.ascii_uppercase,
        "digits":       string.digits,
        "lower+digits": string.ascii_lowercase + string.digits,
        "all":          string.ascii_letters + string.digits + string.punctuation,
    }
    chars = charsets.get(charset, string.ascii_lowercase + string.digits)

    print(f"\n{C.BOLD}{C.BLUE}[*] Brute Force Attack  (Multi-threaded){C.RESET}")
    print(f"    Target    : {C.YELLOW}{target_hash}{C.RESET}")
    print(f"    Algorithm : {algorithm}")
    print(f"    Charset   : {charset} ({len(chars)} chars)")
    print(f"    Max Length: {max_length}")
    if salt:
        print(f"    Salt      : {C.CYAN}{salt}{C.RESET}  (mode: {salt_mode})")
    print(f"    Threads   : {threads}\n")

    result = CrackResult()
    start = time.time()

    for length in range(1, max_length + 1):
        if result.found:
            break

        all_combos = list(itertools.product(chars, repeat=length))
        total = len(all_combos)
        print(f"    {C.CYAN}Length {length}: {total:,} combinations...{C.RESET}")

        chunk_size = max(1, total // threads)
        chunks = [all_combos[i:i+chunk_size] for i in range(0, total, chunk_size)]

        thread_list = []
        for chunk in chunks:
            t = threading.Thread(
                target=_brute_worker,
                args=(chunk, target_hash, algorithm, salt, salt_mode, result, length),
                daemon=True
            )
            thread_list.append(t)
            t.start()

        try:
            while any(t.is_alive() for t in thread_list):
                if result.found:
                    break
                print(f"\r    {C.CYAN}Tried: {result.tried:,} | Threads: {threads} active{C.RESET}", end="", flush=True)
                time.sleep(0.1)
        except KeyboardInterrupt:
            print(f"\n{C.YELLOW}[!] Attack interrupted by user.{C.RESET}")
            return None

        for t in thread_list:
            t.join()

        if result.found:
            break

    elapsed = time.time() - start

    if result.found:
        print(f"\r{C.GREEN}{C.BOLD}[+] PASSWORD FOUND!{C.RESET}                          ")
        print(f"    Password  : {C.GREEN}{C.BOLD}{result.password}{C.RESET}")
        if salt:
            print(f"    Salt Used : {salt}  (mode: {salt_mode})")
        print(f"    Attempts  : {result.tried:,}")
        print(f"    Threads   : {threads}")
        print(f"    Time      : {elapsed:.2f}s")
        return result.password
    else:
        print(f"\r{C.RED}[-] Password not found via brute force.{C.RESET}                  ")
        print(f"    Tried {result.tried:,} combinations in {elapsed:.2f}s")
        return None

# ─── Generate sample wordlist ─────────────────────────────────────────────────
def generate_sample_wordlist(path="sample_wordlist.txt"):
    common = [
        "password", "123456", "password123", "admin", "letmein", "qwerty",
        "welcome", "monkey", "dragon", "master", "abc123", "pass", "test",
        "1234", "12345", "123456789", "iloveyou", "sunshine", "princess",
        "football", "shadow", "superman", "michael", "login", "batman",
        "trustno1", "hello", "charlie", "donald", "password1", "qwerty123",
        "secret", "root", "toor", "pass123", "admin123", "guest", "user"
    ]
    with open(path, "w") as f:
        f.write("\n".join(common))
    print(f"{C.GREEN}[+] Sample wordlist created: {path} ({len(common)} entries){C.RESET}")
    return path

# ─── Hash generator ───────────────────────────────────────────────────────────
def hash_string(password, algorithm="md5", salt="", salt_mode="suffix"):
    result = hash_password(password, algorithm, salt, salt_mode)
    print(f"\n{C.BOLD}{C.BLUE}[*] Hash Generator{C.RESET}")
    print(f"    Password  : {password}")
    print(f"    Algorithm : {algorithm.upper()}")
    if salt:
        print(f"    Salt      : {salt}  (mode: {salt_mode})")
        if salt_mode == "prefix":
            print(f"    Data      : {C.DIM}{salt}{password}{C.RESET}")
        elif salt_mode == "both":
            print(f"    Data      : {C.DIM}{salt}{password}{salt}{C.RESET}")
        else:
            print(f"    Data      : {C.DIM}{password}{salt}{C.RESET}")
    print(f"    Hash      : {C.GREEN}{result}{C.RESET}")
    return result

# ─── Ask salt settings helper ─────────────────────────────────────────────────
def ask_salt():
    use_salt = input("  Use salt? (y/n) [default: n]: ").strip().lower()
    if use_salt == "y":
        salt = input("  Enter salt value: ").strip()
        print("  Salt modes: prefix = hash(salt+pass) | suffix = hash(pass+salt) | both = hash(salt+pass+salt)")
        salt_mode = input("  Salt mode [default: suffix]: ").strip() or "suffix"
        return salt, salt_mode
    return "", "suffix"

def ask_threads():
    t = input("  Number of threads [default: 4]: ").strip()
    return int(t) if t.isdigit() and int(t) > 0 else 4

# ─── Interactive Menu ─────────────────────────────────────────────────────────
def interactive_menu():
    banner()
    while True:
        print(f"\n{C.BOLD}{C.PURPLE}══════════════════════════════════════{C.RESET}")
        print(f"{C.BOLD}  HashCrackX v2.0 — Main Menu{C.RESET}")
        print(f"{C.PURPLE}══════════════════════════════════════{C.RESET}")
        print(f"  {C.CYAN}1{C.RESET}. Identify Hash")
        print(f"  {C.CYAN}2{C.RESET}. Dictionary Attack        {C.DIM}(multi-threaded){C.RESET}")
        print(f"  {C.CYAN}3{C.RESET}. Brute Force Attack       {C.DIM}(multi-threaded){C.RESET}")
        print(f"  {C.CYAN}4{C.RESET}. Salted Hash Crack        {C.DIM}(dict + brute){C.RESET}")
        print(f"  {C.CYAN}5{C.RESET}. Generate Hash            {C.DIM}(with/without salt){C.RESET}")
        print(f"  {C.CYAN}6{C.RESET}. Create Sample Wordlist")
        print(f"  {C.CYAN}7{C.RESET}. Full Auto                {C.DIM}(identify + crack){C.RESET}")
        print(f"  {C.CYAN}0{C.RESET}. Exit")
        print(f"{C.PURPLE}══════════════════════════════════════{C.RESET}")

        choice = input(f"\n{C.BOLD}Select option: {C.RESET}").strip()

        if choice == "1":
            h = input("Enter hash: ").strip()
            identify_hash(h)

        elif choice == "2":
            h = input("Enter target hash: ").strip()
            alg = identify_hash(h)
            wl = input("Wordlist path [default: sample_wordlist.txt]: ").strip() or "sample_wordlist.txt"
            threads = ask_threads()
            dictionary_attack(h, wl, alg, threads=threads)

        elif choice == "3":
            h = input("Enter target hash: ").strip()
            alg = identify_hash(h)
            print(f"\n  Charsets: lower | upper | digits | lower+digits | all")
            cs = input("  Choose charset [default: lower+digits]: ").strip() or "lower+digits"
            ml = input("  Max length [default: 4]: ").strip()
            ml = int(ml) if ml.isdigit() else 4
            threads = ask_threads()
            brute_force_attack(h, alg, cs, ml, threads=threads)

        elif choice == "4":
            print(f"\n{C.YELLOW}  [Salted Hash Cracker]{C.RESET}")
            h = input("  Enter target hash: ").strip()
            alg = identify_hash(h)
            salt, salt_mode = ask_salt()
            if not salt:
                print(f"{C.RED}  [!] No salt entered. Use option 2 or 3 for unsalted hashes.{C.RESET}")
                continue
            print(f"\n  Attack type: (1) Dictionary  (2) Brute Force")
            atk = input("  Choose [default: 1]: ").strip() or "1"
            threads = ask_threads()
            if atk == "2":
                print("  Charsets: lower | upper | digits | lower+digits | all")
                cs = input("  Choose charset [default: lower+digits]: ").strip() or "lower+digits"
                ml = input("  Max length [default: 4]: ").strip()
                ml = int(ml) if ml.isdigit() else 4
                brute_force_attack(h, alg, cs, ml, salt, salt_mode, threads)
            else:
                wl = input("  Wordlist path [default: sample_wordlist.txt]: ").strip() or "sample_wordlist.txt"
                dictionary_attack(h, wl, alg, salt, salt_mode, threads)

        elif choice == "5":
            pw = input("Enter password to hash: ").strip()
            print("  Algorithms: md5 | sha1 | sha256 | sha512")
            alg = input("  Algorithm [default: md5]: ").strip() or "md5"
            salt, salt_mode = ask_salt()
            hash_string(pw, alg, salt, salt_mode)

        elif choice == "6":
            path = input("Save as [default: sample_wordlist.txt]: ").strip() or "sample_wordlist.txt"
            generate_sample_wordlist(path)

        elif choice == "7":
            h = input("Enter target hash: ").strip()
            alg = identify_hash(h)
            salt, salt_mode = ask_salt()
            wl = input("Wordlist path [default: sample_wordlist.txt]: ").strip() or "sample_wordlist.txt"
            threads = ask_threads()
            result = dictionary_attack(h, wl, alg, salt, salt_mode, threads)
            if not result:
                print(f"\n{C.YELLOW}[*] Wordlist failed. Trying brute force...{C.RESET}")
                cs = input("Charset [lower+digits]: ").strip() or "lower+digits"
                ml = input("Max length [default: 4]: ").strip()
                ml = int(ml) if ml.isdigit() else 4
                brute_force_attack(h, alg, cs, ml, salt, salt_mode, threads)

        elif choice == "0":
            print(f"\n{C.YELLOW}[*] Exiting HashCrackX. Stay ethical!{C.RESET}\n")
            sys.exit(0)

        else:
            print(f"{C.RED}[!] Invalid option. Try again.{C.RESET}")

# ─── CLI Mode ─────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="HashCrackX v2.0 — Password & Hash Cracking Tool",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--identify",    metavar="HASH",     help="Identify hash type")
    parser.add_argument("--dict",        metavar="HASH",     help="Dictionary attack on hash")
    parser.add_argument("--brute",       metavar="HASH",     help="Brute force attack on hash")
    parser.add_argument("--wordlist",    metavar="FILE",     default="sample_wordlist.txt")
    parser.add_argument("--algorithm",   metavar="ALG",      default="auto",
                        help="md5 | sha1 | sha256 | sha512")
    parser.add_argument("--charset",     default="lower+digits",
                        help="lower | upper | digits | lower+digits | all")
    parser.add_argument("--maxlen",      type=int,           default=4)
    parser.add_argument("--salt",        metavar="SALT",     default="",
                        help="Salt value for salted hash cracking")
    parser.add_argument("--salt-mode",   metavar="MODE",     default="suffix",
                        help="prefix | suffix | both  (default: suffix)")
    parser.add_argument("--threads",     type=int,           default=4,
                        help="Number of threads (default: 4)")
    parser.add_argument("--hashgen",     metavar="PASSWORD", help="Generate hash of a password")
    parser.add_argument("--gen-wordlist",metavar="FILE",     help="Generate sample wordlist")

    args = parser.parse_args()

    if len(sys.argv) == 1:
        interactive_menu()
        return

    banner()

    if args.identify:
        identify_hash(args.identify)

    if args.dict:
        alg = identify_hash(args.dict) if args.algorithm == "auto" else args.algorithm
        dictionary_attack(args.dict, args.wordlist, alg,
                          salt=args.salt, salt_mode=args.salt_mode, threads=args.threads)

    if args.brute:
        alg = identify_hash(args.brute) if args.algorithm == "auto" else args.algorithm
        brute_force_attack(args.brute, alg, args.charset, args.maxlen,
                           salt=args.salt, salt_mode=args.salt_mode, threads=args.threads)

    if args.hashgen:
        alg = args.algorithm if args.algorithm != "auto" else "md5"
        hash_string(args.hashgen, alg, salt=args.salt, salt_mode=args.salt_mode)

    if args.gen_wordlist:
        generate_sample_wordlist(args.gen_wordlist)

if __name__ == "__main__":
    main()
