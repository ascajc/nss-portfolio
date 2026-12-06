# Week 5: Web vulnerability scanning

**Status:** done

## Aim
Use an automated black-box scanner, Wapiti, on a web app I have permission to test, read its report critically, and see what it finds and what it misses. This follows lecture 5 on web security (XSS, injection, sessions and cookies, OWASP). The target was my own instance of Google Gruyere, a deliberately insecure training app that the lab sheet names as the main target. I scanned no other site.

## What I did
1. **Installed Wapiti** in a Python virtual environment inside WSL (Ubuntu 26.04, Python 3.14). Version **Wapiti 3.3.5** ([screenshot 1](screenshots/01-install-version.png)).
2. **Created my Gruyere instance** and a throwaway account (`student1`, made-up password), then added a snippet so there were logged-in pages to scan ([home](screenshots/02a-gruyere-home.png), [new snippet](screenshots/02c-new-snippet.png), [my snippets](screenshots/02d-my-snippets.png)). The sign-up page sent my password in the URL ([screenshot 2b](screenshots/02b-signup-password-in-url.png)), which I noted as a first manual finding.
3. **Scan 1, logged out:** `./run_scan.sh <instance-url> logged_out` ([screenshot 3a](screenshots/03a-scan-logged-out.png)).
4. **Scan 2, logged in:** `./run_scan.sh <instance-url> logged_in student1 <password>`. The script logs in first and sends the session cookie with every request ([screenshot 3b](screenshots/03b-scan-logged-in-1.png), [3c](screenshots/03c-scan-logged-in-2.png)).
5. **Compared the two reports** with my own `summarise_report.py` ([findings.md](findings.md)).
6. **Checked the main finding by hand:** opened the reflected XSS URL myself in the browser ([screenshot 4a](screenshots/04a-xss-confirmed.png)).
7. **Looked for what the scanner missed:** saved a snippet with an `onmouseover` attribute, which the scanner had not tested ([screenshot 4b](screenshots/04b-stored-xss-missed.png)).

The instance number is blacked out in every screenshot and replaced with `<instance-url>` or `<id>` in the text, because this repo is public and anyone with the number could change my instance.

| File | What it does |
|---|---|
| [`code/run_scan.sh`](code/run_scan.sh) | Runs one Wapiti scan. Refuses any URL that isn't a Gruyere instance, keeps the scan inside my instance's folder (`--scope folder`), excludes the pages that shut down or wipe the instance, uses 4 parallel requests and a 15-minute limit, checks the HTTPS certificate and turns off Wapiti's automatic bug reports. For the logged-in scan it logs in with `curl` and passes the session cookie to Wapiti. Writes an HTML report to read and a JSON report to process |
| [`code/summarise_report.py`](code/summarise_report.py) | Reads one or two Wapiti JSON reports and prints the scan details, one line per finding (severity, type, method, path, parameter) and, for two reports, which findings appear in only one. `--markdown` prints tables |
| [`findings.md`](findings.md) | The output of `summarise_report.py` for both scans |

### How to run it
```
# in WSL Ubuntu
sudo apt install python3.14-venv
python3 -m venv ~/venvs/wapiti
source ~/venvs/wapiti/bin/activate
pip install wapiti3
cd week05-wapiti-web-scanning/code
./run_scan.sh https://google-gruyere.appspot.com/<id>/ logged_out
./run_scan.sh https://google-gruyere.appspot.com/<id>/ logged_in <user> <password>
python summarise_report.py reports/logged_out.json reports/logged_in.json --markdown
```

## How it works
- **Black-box scanning:** Wapiti has no access to the source code. It sees the app the way an attacker does, from the outside, in two phases. First it **crawls**: it loads the start page, follows every link and form it can find in scope and builds a list of URLs and inputs (the attack surface). Then each **attack module** (`sql`, `xss`, `exec`, `file`, `upload`, `redirect`, `ssrf`, `permanentxss` and others) sends payloads into every input and **analyses the responses** for signs that the payload worked.
- **How the XSS module decides:** it sent `uid=<ScRiPt>alert('wzb8e7rozh')</ScRiPt>`. The random string is a marker: if it comes back unchanged inside a `<script>` tag, the input was reflected without encoding, and the marker shows which request caused it. The mixed case `ScRiPt` gets past filters that only block the exact text `<script>`. HTML ignores case, so the browser still runs it.
- **Passive checks:** some findings need no attack. Wapiti reads the response headers and reports the security headers that are missing.
- **SSRF checks:** the `ssrf` module puts a URL for a server run by the Wapiti project (`wapiti3.ovh`) into each input, then asks that server whether my target ever contacted it. That is the only way a black-box scanner can see a request the target makes behind the scenes.
- **Logged-in scanning:** Gruyere keeps you logged in with a cookie (`GRUYERE=<number>|<user>||author`). With that cookie on every request, the crawler can reach pages that only exist for logged-in users.
- **Scope and safety:** `--scope folder` keeps the scan inside `/<id>/`, so other people's Gruyere instances on the same host are never touched. `-x` excludes `quitserver` and `reset`, because a crawler follows every link and would otherwise shut down or wipe the app it is testing.

## Results
| Finding | Severity | Found by | Checked | Fix |
|---|---|---|---|---|
| Reflected XSS, `snippets.gtl?uid=` | Medium (Wapiti) | Wapiti, both scans | **True positive**: `<script>alert(document.domain)</script>` in the URL ran in my browser and showed `google-gruyere.appspot.com` (4a) | Encode output for its context (HTML-encode `uid` before writing it into the page), validate `uid` as a username on the way in, and add a CSP |
| Reflected XSS, `deletesnippet?index=` | Medium (Wapiti) | Wapiti, **logged-in scan only** | Not checked by hand (time) | Same fix; `index` should also be validated as a number |
| No `X-Frame-Options` (clickjacking) | Low | Wapiti | True: the header is missing | `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'` |
| No Content Security Policy | Low | Wapiti | True | A CSP such as `script-src 'self'` with no inline scripts, as a second layer behind encoding |
| No HSTS | Low | Wapiti | True | `Strict-Transport-Security: max-age=31536000` so browsers never use plain HTTP |
| No `X-Content-Type-Options` | Low | Wapiti | True | `X-Content-Type-Options: nosniff` |
| **Stored XSS in snippets** | High (my rating) | **Me, by hand. Wapiti missed it** | **Confirmed**: `<a onmouseover="alert(document.cookie)">hover over me</a>` was saved and, on hover, showed my session cookie (4b) | Use an allow-list HTML sanitiser that removes every event-handler attribute, encode everything else, and mark the session cookie `HttpOnly` so scripts can't read it |
| **Password sent in the URL** at sign-up | Medium (my rating) | **Me, by hand** | **Confirmed**: `saveprofile?action=new&uid=student1&pw=...` (2b) | Send credentials in a POST body over HTTPS; never put secrets in a URL |

| | Logged out | Logged in |
|---|---|---|
| URLs and forms found | 6 | 8 |
| Findings | 5 | 6 |
| Time taken | about 1 minute | about 2 minutes |

Logging in found one extra page with a bug (`deletesnippet`). Both scans finished long before the 15-minute limit.

## Challenges and debugging
- **WSL couldn't make a virtual environment.** `python3 -m venv` failed with "ensurepip is not available", because Ubuntu splits the venv module into its own package. Installing `python3.14-venv` fixed it. I installed into a venv instead of the system Python so Wapiti's many dependencies can't break other tools.
- **I didn't know my Ubuntu password.** `sudo` asked for the password I set when WSL was first installed. The fallback is to reset it from Windows with `wsl -u root` and `passwd <user>`, which also shows that anyone with access to my Windows account is effectively root in WSL.
- **The "logged-out" scan logged itself in.** The attack request in screenshot 3a carries the cookie `GRUYERE=...|default||author`. While crawling, Wapiti filled in and submitted the sign-up form, which created an account called `default` and logged the scanner in. So scan 1 was not purely logged out, and the scanner changed the app's data without being asked.
- **The scanner deleted my snippet.** After the logged-in scan, my first snippet ("This is a test") was gone ([compare 2d with 4b](screenshots/02d-my-snippets.png)). Delete in Gruyere is a plain link (`deletesnippet?index=0`), and a crawler follows links, so it deleted the data while mapping the site. This is why scans should run against a copy, not the live system.
- **Logging in for Wapiti.** Wapiti's form-login options expect a normal login form, but Gruyere logs in with a GET URL. Logging in with `curl` and passing the cookie with `-C` was simpler and easier to check. The script stops with an error if no cookie comes back, so it can't silently scan logged out.
- **The SSL module was skipped:** "sslscan is not installed or not found in PATH". I didn't install it because Gruyere runs on Google's own HTTPS front end, which I don't control. On my own server I would install `sslscan` and include it.
- **Keeping the instance number out of a public repo.** Wapiti's reports and logs contain the full instance URL. The raw `reports/` and `sessions/` folders are git-ignored, `findings.md` replaces the number with `<id>`, and every screenshot was redacted before committing.

## Reflection
**What Wapiti did well.** In about three minutes it found a real reflected XSS and four missing security headers, and gave the exact request for each, so I could reproduce the XSS in one step. For a first pass over a big site that is useful: it covers every input it can reach the same way every time, which a person doing it by hand wouldn't.

**What it missed, and why.** I found two real problems by hand that the scan didn't report.
- **Stored XSS.** Gruyere's filter strips `<script>` but allows attributes like `onmouseover`, and that script only runs when a person moves the mouse. Wapiti's `permanentxss` module looks for its marker coming back in a form that runs straight away, so a payload that waits for a user action was invisible to it. This was the worst bug I found, because it is saved on the server and runs for everyone who views the page. It showed my session cookie, which is the "session hijacking" outcome from the lecture's XSS video (slide 19).
- **The password in the URL.** Nothing was "injected", so there was no response for a scanner to analyse. It is a design mistake, and seeing it needs someone who knows that URLs end up in browser history, server logs and the `Referer` header.

The crawl also limits everything after it. The scanner found only 6 to 8 URLs, and a module can only attack inputs the crawler reached. A clean report means "nothing found in what I could see", not "secure".

**True and false positives.** I checked the main XSS finding by hand and it was a true positive: my browser ran `alert(document.domain)` under Gruyere's origin. The header findings are true but Low: a missing header doesn't cause an attack by itself. A CSP, for example, would only limit what an XSS can do. I didn't check the `deletesnippet` XSS by hand, so in a real report I would mark it "unconfirmed" until someone does.

**Fixes, mapped to the lecture.** Every XSS here has the same root cause: user input written into HTML without encoding. The lecture's answer is to encode output for its context (slide 21) and keep that separate from input validation (slide 23). Validate on the way in, encode on the way out, and add a CSP as a second layer. All of these sit under OWASP's Injection category, and the missing headers are Security Misconfiguration.

**Scanners are not harmless.** Scanning my own copy made the side effects visible. The crawler created a user called `default`, deleted my snippet by following a delete link, and sent SSRF test URLs pointing to a third-party server (`wapiti3.ovh`), so some details about my target left my machine. On a real client's live site the same scan could fill the database with junk accounts or delete real records. That is why the lab sheet's first rule is "never scan a website without explicit permission", and why I would scan a staging copy, agree the scope in writing, and turn off the external SSRF endpoint or host my own.

**Link to my mini project.** My mini project detects attacks from logs. A scan like this one would show up there as hundreds of requests from one address, with `<script>` and SQL payloads in the parameters, in a few minutes. A rule on payload patterns plus request rate would catch Wapiti. It would not catch the one hand-crafted stored XSS request, which looks like a normal snippet. Scanning and log detection need each other.

**What I'd do next.** Check the `deletesnippet` XSS by hand, run `sslscan` against a server I control, and run OWASP ZAP (slide 9) on the same instance to see whether a second scanner finds the stored XSS. Above all, add manual testing for the bugs scanners can't see: access control (who is allowed to do what) and business-logic mistakes.

## References
Accessed 06/12/2026.
1. Week 5 seminar sheet, *Web Security* (NSSec_W05_Sem), and lecture 5 slides on web security.
2. Wapiti documentation. https://wapiti-scanner.github.io/
3. Google Gruyere: Web Application Exploits and Defenses. https://google-gruyere.appspot.com/
4. OWASP Cheat Sheet Series, *Cross Site Scripting Prevention Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
5. OWASP (2021) *OWASP Top 10: A03 Injection* and *A05 Security Misconfiguration*. https://owasp.org/Top10/
6. MDN Web Docs, *HTTP headers: Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options*. https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers
7. OWASP, *Information exposure through query strings in URL*. https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url
