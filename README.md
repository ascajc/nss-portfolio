# NSS Portfolio: Abdulla All Wachi

NSS weekly lab log: RSA/AES hybrid encryption, password hashing and TOTP, integrity checking, Wapiti scanning, malware triage and port scanning in Python.

Module: Network and System Security (IS53077A), Goldsmiths, University of London, 2026-27.

GitHub repository (same content, with the full commit history): https://github.com/ascajc/nss-portfolio

## About
This is my e-portfolio for the module's practical work. Each week has its own folder with the code I wrote, screenshots of it running, and a write-up covering what I did, how the technique works, what went wrong, and what it means for security.

## Weekly log
| Week | Lab | What it covers | Status |
|---|---|---|---|
| 1 | [CIA case studies and career research](week01-cia-and-careers/) | CIA triad applied to a real incident (Dyn DDoS); skills gap against three SOC Analyst job adverts | done |
| 2 | [RSA hybrid encryption over sockets](week02-rsa-hybrid-sockets/) | Client/server in Python: AES encrypts the message, RSA protects the AES key; peer career review | done |
| 3 | [Password security and 2FA](week03-passwords-hashing-totp/) | Strength checker, bcrypt hashing, salt and pepper, dictionary attack, TOTP codes, small auth system | done |
| 4 | [File integrity and malware detection](week04-integrity-and-malware-detection/) | Hash baseline, change detection, signature scanner, safe worm simulation, layered defence | done |
| 5 | [Web vulnerability scanning](week05-wapiti-web-scanning/) | Wapiti scan of a permitted practice site; each finding explained with its fix | done |
| 6 | [Static malware triage](week06-static-malware-triage/) | Hashes, strings, PE headers and imports, YARA rules, without running the file | done |
| 7 | [Recon and port scanning](week07-recon-and-port-scanning/) | WHOIS lookup, HTTP header recon, own socket port scanner compared with python-nmap | done |

## Repository layout
```
weekNN-topic/
  README.md       write-up and reflection for the week
  code/           scripts written for the lab
  screenshots/    evidence of each step running
```

## How to run the code
- Python 3.11+
- Install dependencies: `pip install -r requirements.txt` (added as labs need them)
- Each week's README lists the exact commands.

## Ethics
All scanning and testing was done only on systems I own or on practice targets built to be tested (e.g. Google Gruyere, OWASP Juice Shop). Malware analysis was static only and no samples are stored here.

## Keeping secrets out
The repository is public, so private keys, TOTP secrets and QR codes, `.env` files and malware samples are excluded in `.gitignore`.
