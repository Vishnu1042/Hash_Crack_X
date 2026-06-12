# 🔐 HashCrackX v2.0

> A Python-based Password & Hash Cracking Tool built for ethical pentesting and VAPT engagements.

![Python](https://img.shields.io/badge/Python-3.x-blue?style=for-the-badge&logo=python)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Windows-green?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)
![Version](https://img.shields.io/badge/Version-2.0-red?style=for-the-badge)

---

## 📌 What is HashCrackX?

During a VAPT engagement, attackers often find **hashed passwords** inside database dumps.
HashCrackX helps security professionals **recover the original passwords** from those hashes
to identify weak password policies and report them as vulnerabilities.

```
Database Dump Found  →  Extract Hashes  →  Run HashCrackX  →  Report to Client
```

---

## ✅ Features

| Feature | Description |
|---|---|
| 🔍 Hash Identifier | Auto-detects MD5, SHA1, SHA256, SHA512, bcrypt, NTLM and more |
| 📖 Dictionary Attack | Crack hashes using a wordlist (supports rockyou.txt) |
| 💥 Brute Force Attack | Try all combinations up to a defined length |
| 🧵 Multi-threading | Split workload across multiple CPU threads for speed |
| 🧂 Salted Hash Support | Crack salted hashes with prefix / suffix / both modes |
| ⚙️ CLI + Interactive | Use via menu or direct command line flags |

---

## 🖥️ Requirements

- Python 3.x
- No external libraries needed — uses built-in modules only

```bash
python3 --version
```

---

## 📥 Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/HashCrackX.git

# Navigate into the folder
cd HashCrackX

# Run the tool
python3 hash_cracker_v2.py
```

---

## 🚀 Usage

### Interactive Menu (Easiest)
```bash
python3 hash_cracker_v2.py
```

### Command Line Mode

**Identify a hash:**
```bash
python3 hash_cracker_v2.py --identify 5f4dcc3b5aa765d61d8327deb882cf99
```

**Dictionary Attack:**
```bash
python3 hash_cracker_v2.py --dict 5f4dcc3b5aa765d61d8327deb882cf99 \
  --wordlist /usr/share/wordlists/rockyou.txt \
  --algorithm md5 \
  --threads 4
```

**Brute Force Attack:**
```bash
python3 hash_cracker_v2.py --brute 5f4dcc3b5aa765d61d8327deb882cf99 \
  --algorithm md5 \
  --charset lower+digits \
  --maxlen 4 \
  --threads 4
```

**Salted Hash Crack:**
```bash
python3 hash_cracker_v2.py --dict <hash> \
  --wordlist /usr/share/wordlists/rockyou.txt \
  --algorithm md5 \
  --salt "mysalt99" \
  --salt-mode suffix \
  --threads 4
```

**Generate a Hash (for testing):**
```bash
python3 hash_cracker_v2.py --hashgen "password" --algorithm md5
```

---

## 🔤 Charset Options (Brute Force)

| Charset | Characters | Example |
|---|---|---|
| `lower` | a-z | `abc` |
| `upper` | A-Z | `ABC` |
| `digits` | 0-9 | `1234` |
| `lower+digits` | a-z, 0-9 | `abc123` |
| `all` | a-z, A-Z, 0-9, symbols | `P@ss1!` |

---

## 🧂 Salt Modes

| Mode | Formula | Use Case |
|---|---|---|
| `suffix` | hash(password + salt) | Most web apps |
| `prefix` | hash(salt + password) | Some frameworks |
| `both` | hash(salt + password + salt) | Extra secure apps |

---

## ⚡ Threading Guide

```bash
# Check your CPU cores
nproc

# Use that number as threads
python3 hash_cracker_v2.py --dict <hash> --threads 8
```

| Cores | Recommended Threads |
|---|---|
| 2 | 2 |
| 4 | 4 |
| 8 | 8 |
| 16 | 16 |

---

## 🧪 Supported Hash Types

| Hash | Length | Example |
|---|---|---|
| MD5 | 32 chars | `5f4dcc3b5aa765d61d8327deb882cf99` |
| SHA-1 | 40 chars | `5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8` |
| SHA-256 | 64 chars | `8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918` |
| SHA-512 | 128 chars | (128 char string) |
| bcrypt | starts with `$2b$` | `$2b$12$...` |
| NTLM | 32 chars | Windows password hash |

---

## 📂 Project Structure

```
HashCrackX/
├── hash_cracker_v2.py     # Main tool
├── sample_wordlist.txt    # Built-in sample wordlist (38 passwords)
└── README.md              # This file
```

---

## 🎯 Real World Use Case

```
Step 1 → Get authorized access to target system (signed scope agreement)
Step 2 → Find database dump containing hashed passwords
Step 3 → Run HashCrackX with rockyou.txt wordlist
Step 4 → Recover weak passwords
Step 5 → Report findings to client with evidence
Step 6 → Recommend stronger password policies
```

---

## 📸 Screenshots

### Interactive Menu
```
══════════════════════════════════════
  HashCrackX v2.0 — Main Menu
══════════════════════════════════════
  1. Identify Hash
  2. Dictionary Attack        (multi-threaded)
  3. Brute Force Attack       (multi-threaded)
  4. Salted Hash Crack        (dict + brute)
  5. Generate Hash            (with/without salt)
  6. Create Sample Wordlist
  7. Full Auto                (identify + crack)
  0. Exit
══════════════════════════════════════
```

### Cracking a Hash
```
[*] Dictionary Attack  (Multi-threaded)
    Target    : 5f4dcc3b5aa765d61d8327deb882cf99
    Wordlist  : /usr/share/wordlists/rockyou.txt
    Algorithm : MD5
    Threads   : 4

[+] PASSWORD FOUND!
    Password  : password
    Attempts  : 1
    Threads   : 4
    Time      : 0.00s
```

---

## 🛡️ Supported Platforms

| Platform | Status |
|---|---|
| Kali Linux | ✅ Recommended |
| Ubuntu / Debian | ✅ Supported |
| Windows | ✅ Supported |
| macOS | ✅ Supported |

---

## ⚠️ Legal Disclaimer

> This tool is developed for **educational purposes** and **authorized penetration testing only**.
> 
> - ✅ Use only on systems you **own** or have **written permission** to test
> - ✅ Always get a **signed scope agreement** before any VAPT engagement
> - ❌ Unauthorized use against systems is **illegal** and punishable by law
> - The developer is **not responsible** for any misuse of this tool

---

## 👨‍💻 Author

**Your Name**
- 🔗 LinkedIn: [your-linkedin](https://linkedin.com/in/yourprofile)
- 🐙 GitHub: [your-github](https://github.com/yourusername)
- 📧 Email: your@email.com

---

## 🌟 If you found this useful, give it a ⭐ on GitHub!

