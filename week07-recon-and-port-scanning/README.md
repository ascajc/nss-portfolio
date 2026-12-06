# Week 7: Recon and port scanning

**Status:** done

## Aim
Simulate the first two stages of a penetration test, **reconnaissance and scanning**, with Python, as the week 7 seminar sheet asks: a domain lookup (§1), a black-box check of what a web server reveals about itself (§2), a TCP port scanner (§3) and Nmap driven from Python with service version detection (§4). The sheet's rule is to test only systems I own or have written permission for (in the UK, the Computer Misuse Act 1990), so I built a small **local test lab** on `127.0.0.1` and scanned only that. The recon lookups in §1 only ask public registries and a lookup service about a documentation domain and an open-source project's domain; they never connect to the target. I also looked at every scan **from the target's side**, through the lab's connection log, to see what a defender would see.

## What I did
1. **Recon (§1)** on `example.com` (a domain reserved for documentation) and `python.org`: DNS, a real WHOIS lookup and the sheet's IP lookup ([screenshot 1](screenshots/01-recon-example.png), [screenshot 2](screenshots/02-recon-python-org.png)).
2. **Started my test lab**, three services on loopback only: a normal web server, one that hides its `Server` header, and a fake SSH service that lies about its version.
3. **Black-box header check (§2)** on both web servers, the sheet's way and with a raw socket ([screenshot 3](screenshots/03-headers.png)).
4. **Port scanning (§3)**, the sheet's scanner and my threaded scanner on ports 1 to 10,000 ([screenshot 4](screenshots/04-port-scanner.png)).
5. **Nmap from Python (§4):** the sheet's call (ports 1 to 10 with `-sV`), then ports 1 to 10,000 without version detection ([screenshot 5](screenshots/05-nmap.png)).
6. **Nmap `-sV` against my scanner** on ports 1 to 10,000, timed, with a check that both found the same open ports ([screenshot 6](screenshots/06-nmap-compare.png)).
7. **The target's view:** the lab log of everything Nmap and my scanner sent during step 6 ([screenshot 7](screenshots/07-lab-log.png)).

Versions: **Nmap 7.98, python-nmap 0.7.1**, Python 3.14.4 in WSL (Ubuntu 26.04).

| File | What it does |
|---|---|
| [`code/recon_lookup.py`](code/recon_lookup.py) | §1. DNS lookup (the sheet's `gethostbyname` plus every address), a **real WHOIS** query over TCP port 43 that starts at IANA and follows each referral down to the registrar, and the sheet's ipapi.co lookup. Each step is labelled passive or low-risk |
| [`code/lab_services.py`](code/lab_services.py) | The test lab. Port 8000: Python web server with its real `Server` header. Port 8081: the same server with the `Server` header removed (the sheet's "Server: Unknown" case). Port 2222: sends `SSH-2.0-OpenSSH_7.4` and closes, a fake banner for an old version with known CVEs, like a simple honeypot. Binds to 127.0.0.1 only, serves an empty temporary folder, logs one line per connection with the status code returned, and cleans up on Ctrl+C |
| [`code/header_grab.py`](code/header_grab.py) | §2. The sheet's `requests.head()` check, plus which headers **leak** information (`Server`, `X-Powered-By`, `Via`) and which **protective** headers are missing, then the same request by hand over a raw socket (banner grabbing). Refuses any host except loopback |
| [`code/port_scanner.py`](code/port_scanner.py) | §3. The sheet's scanner unchanged (4 ports, one at a time), and an improved one: any port range, 200 threads, open / **closed** (reset) / **filtered** (no answer) told apart, timing, optional JSON output. Loopback only |
| [`code/nmap_scan.py`](code/nmap_scan.py) | §4. The sheet's `nmap_scan()` function, with `--sheet` (its own example), `--no-version` (`-sT` only) and `--compare` (runs `-sV`, then my scanner on the same range, and checks the open ports match) |

### How to run it
```
# in WSL Ubuntu, two terminals, both in week07-recon-and-port-scanning/code
sudo apt install nmap python3-nmap python3-requests

# terminal 1: the test lab
python3 lab_services.py

# terminal 2
python3 recon_lookup.py example.com
python3 recon_lookup.py python.org
python3 header_grab.py http://127.0.0.1:8000/ http://127.0.0.1:8081/
python3 port_scanner.py --sheet
python3 port_scanner.py 1-10000
python3 nmap_scan.py --sheet
python3 nmap_scan.py 1-10000 --no-version
python3 nmap_scan.py 1-10000 --compare
```

## How it works
- **Passive vs active recon.** Passive recon gathers information without touching the target, so the target can't detect it: WHOIS asks the registries, ipapi.co is a third party. Active recon sends traffic to the target itself (banner grabbing, port scanning). It finds more, but it shows up in the target's logs, as screenshot 7 proves. DNS sits in between: my query goes to my own resolver, which may ask the domain's nameservers, so it's low-risk rather than fully passive.
- **WHOIS is a chain of referrals.** No single server knows every domain. `whois.iana.org` knows which registry runs each top-level domain (`.org` = Public Interest Registry). The registry knows the registrar (Gandi) and the dates. The registrar holds the most detail, such as the registrant organisation. My script follows the `refer:` and `Registrar WHOIS Server:` answers hop by hop over a plain TCP connection to port 43, with no WHOIS library. The sheet's script calls its ipapi.co lookup "WHOIS", but that is **IP geolocation**: it says who runs the IP address, not who owns the domain.
- **Banner grabbing.** Many services announce themselves: a web server sends a `Server` header, and an SSH server sends a version line as soon as you connect. An attacker reads the version and looks it up for known CVEs. `requests.head()` asks for the headers only. The raw-socket version sends the same `HEAD` request by hand to show what `requests` does underneath.
- **TCP connect scan.** `connect_ex()` tries the full 3-way handshake. It returns 0 if the port accepted (**open**), `ECONNREFUSED` if the host answered with a reset (**closed**: the host is up, nothing is listening), and times out if nothing answered (**filtered**: usually a firewall dropping the packets). The sheet's scanner only knows open or not. Mine runs 200 connections at once with a thread pool, so 10,000 ports take seconds instead of hours.
- **Nmap and `-sV`.** python-nmap is only a wrapper: it runs the `nmap` program and reads its XML output. Without root, Nmap can't send raw packets, so it does a connect scan (`-sT`), the same technique as my scanner. **Without `-sV`** the SERVICE column is only a lookup of the port number in Nmap's list of usual services. **With `-sV`** Nmap connects to each open port, reads what the service sends, then tries a series of probes (HTTP, SIP, RTSP, DNS, SMB, RDP, Java RMI, SQL Server and more) and matches the replies against its database of known services.
- **Test basis (sheet §2).** I wrote the lab, so I know everything about it (white box). I tested it black-box style: the tools were given only an address, and I compared what they worked out with what I knew was true.

## Results
**§1 Recon ([screenshots 1](screenshots/01-recon-example.png), [2](screenshots/02-recon-python-org.png)).**

| | example.com | python.org |
|---|---|---|
| DNS addresses | 2 IPv4 + 2 IPv6 | 4 IPv4 + 4 IPv6 |
| WHOIS chain | IANA only (IANA holds the domain itself) | IANA → Public Interest Registry → Gandi |
| Registrant | Internet Assigned Numbers Authority | Python Software Foundation, US (from Gandi) |
| Created / expires | 1992-01-01 | 1995-03-27 / 2033-03-28 |
| IP owner (ipapi.co) | **Cloudflare**, AS13335, San Francisco | **Fastly**, AS54113, San Francisco |

- The IP lookup names the **CDN**, not the domain owner: neither the PSF nor IANA runs the servers the name points to.
- The registry and the registrar disagree slightly: creation time 05:00 vs 03:00, update date 12/08/2026 vs 16/06/2026, and a different second nameserver. Each keeps its own copy.
- `gethostbyname()` returns just one of the addresses, and which one can change between runs (DNS round-robin).

**§2 Headers ([screenshot 3](screenshots/03-headers.png)).**

| | Port 8000 | Port 8081 |
|---|---|---|
| `Server` | `SimpleHTTP/0.6 Python/3.14.4` (software **and** exact version leaked) | Unknown (hidden) |
| Missing protective headers | HSTS, CSP, X-Frame-Options, X-Content-Type-Options | the same four |

**§3 Port scanning ([screenshot 4](screenshots/04-port-scanner.png)).**
- The sheet's scanner: ports 80, 443, 22 and 8080 all closed. That's correct, since none of my services use them.
- My scanner: 10,000 ports in **2.40 s** (4,164 ports/s), **3 open, 9,997 closed, 0 filtered**: exactly 2222, 8000 and 8081. The usual-service lookup (`getservbyport`) guessed "tproxy" for 8081 and had no name for the other two.

**§4 Nmap ([screenshots 5](screenshots/05-nmap.png), [6](screenshots/06-nmap-compare.png)).**

| Scan | Time | What it said about 2222 / 8000 / 8081 |
|---|---|---|
| Sheet's call, ports 1 to 10, `-sV` | 0.19 s | all 10 closed (nothing runs there) |
| Ports 1 to 10,000, `-sT` only | **0.24 s** | EtherNetIP-1 / http-alt / blackice-icecap (guesses from the port number) |
| Ports 1 to 10,000, `-sV` | **87.62 s** | **ssh, OpenSSH 7.4 protocol 2.0** / http, SimpleHTTPServer 0.6 Python 3.14.4 / blackice-icecap (no version) |
| My scanner, same range | 2.36 s | open, open, open: **same open ports as Nmap** |

- `-sV` **believed the fake banner** on 2222 and reported an old OpenSSH that isn't there.
- It identified 8000 from its real `Server` header, and **could not identify 8081** at all, so it fell back to the port-number guess.

**The target's view ([screenshot 7](screenshots/07-lab-log.png)).** The lab logged 44 connections during the run:
- The first lines are Nmap's connect scan finding the open ports. Each completed handshake reached the services and appears as "client hung up" or "sent banner".
- **8081 received about 30 probes, most of them 5 seconds apart**, from 22:55:04 to 22:56:25: HTTP `OPTIONS`, SIP, RTSP, DNS `version.bind`, an RDP cookie, SMB (`PC NETWORK PROGRAM 1`), Java RMI (`JRMI`), SQL Server (`MSSQLServer`), CORBA (`GIOP`) and more. Each got a `400 Bad Request`, which matched nothing in Nmap's database, so Nmap waited and tried the next probe.
- Two probes **name Nmap outright**: `Cookie: mstshash=nmap` and `GET /nmaplowercheck1796597784`.
- 8000 needed only a few HTTP probes, since its first reply already matched.
- My own scanner most likely appears only once, on 2222 at 22:56:25.780. It sends no data and closes normally, so the web servers had no request to log.

## Challenges and debugging
- **The sheet's `python.com` is not the Python website.** It's a separate domain owned by someone else, and its registrar's port 43 WHOIS server (pananames) no longer answers: many registrars have moved to **RDAP**, the JSON-over-HTTPS replacement for WHOIS. I switched to `example.com` (reserved for exactly this) and `python.org` (the real Python site). The script now reports a dead WHOIS server as "no answer" instead of crashing.
- **WHOIS referrals come in different formats.** Most give a hostname, but Gandi's came as a URL (`http://whois.gandi.net`). The script strips the scheme so it can follow the referral, and stops after 3 hops or when a server refers to itself, so a loop can't hang it.
- **Nothing to scan on `127.0.0.1`.** The sheet's ports 1 to 10 and 80/443/22/8080 were all closed on my PC, so the scanners had nothing to find and nothing to compare. I wrote `lab_services.py` so there are real services with known answers, and put a deliberate lie (the SSH banner) and a hidden header in it to test what the tools can and can't work out.
- **Keeping it legal by design.** Every active script refuses any target except loopback, the lab binds to `127.0.0.1` so it isn't reachable from my network, and the web servers serve an empty temporary folder that's deleted on exit.
- **My log printed every error reply twice.** In my first run, every 400 and 404 line in the lab log appeared twice with the same timestamp. Python's `http.server` calls `log_error()` and then `log_request()` for each error reply, and both went through my logging, so a reader would think Nmap sent each probe twice. I now log only in `log_request()`, which also adds the status code returned (`-> 400`), and `log_error()` does nothing. I tested the fix on a spare port, then re-ran step 6 for a clean screenshot 7.
- **`-sV` is slow.** It took 87.62 s against 0.24 s for the same ports. The log explains it: almost all the time went into 8081, where every probe got an answer that matched nothing, so Nmap waited about 5 s per probe and moved on. A hidden or unusual service costs an attacker time as well as information.
- **Nmap without sudo.** Without root, Nmap can't do its default SYN ("half-open") scan and falls back to a connect scan. I kept it that way: no extra privileges were needed, and it made the speed comparison with my scanner fair, since both use the same technique.

## Reflection
**A scanner reports what services say, not what they are.** The most important result this week is that Nmap's version detection, the step an attacker relies on to pick an exploit, confidently reported "OpenSSH 7.4" for a short Python script. `-sV` matches what a service sends against known patterns, so a service that lies is believed. Attackers rely on banners to find targets, and defenders can turn that against them: a fake old banner is what a honeypot shows to waste an attacker's time and record what they try. My 8081 server shows the quieter defence. Removing one header meant Nmap could only guess from the port number, and it spent about 80 seconds failing to fingerprint it. This is **security through obscurity**, so it isn't a fix on its own (the software is just as vulnerable), but it removes the free version information an attacker would look up first, which is why it's standard hardening.

**Every result needed checking against something I knew.** The port-number guesses (EtherNetIP-1, blackice-icecap, tproxy) were all wrong. The IP lookup named Cloudflare and Fastly, not the domain owners. The registry and the registrar gave different dates for the same domain. The lecture puts reconnaissance first because everything after it depends on it, and these results show that recon output is evidence to cross-check, not fact. In a real test I would confirm each finding by a second method before reporting it.

**Passive vs active, seen from the other side.** Reading the lab log changed how I see the methodology. The passive steps left nothing on the target. The active steps were loud: one `-sV` scan made over 40 connections, including probes for SMB, RDP and SQL Server against a web server, and two probes that contain the word `nmap`. Any IDS with Nmap signatures would raise an alert. This links to my mini project, where Suricata detects attacks: a scan like this is one of the easiest things for it to catch, which is why real attackers slow down, scan fewer ports and use passive recon first.

**What I'd improve.** Add an **RDAP** client so WHOIS works for registrars that no longer run port 43. Run the scans from a second VM against the lab, as root, to compare SYN scans with connect scans and see the difference in the logs. And check banners against the behaviour behind them: a real OpenSSH 7.4 would complete a key exchange, while my fake one hangs up.

## References
Accessed 06/12/2026.
1. Week 7 seminar sheet, *Networks and Systems Security, Penetration Testing* (NSSec_W07_Sem), and the week 6 lecture on penetration testing.
2. Lyon, G. *Nmap Reference Guide*, port scanning techniques and service and version detection. https://nmap.org/book/man.html
3. Lyon, G. (2009) *Nmap Network Scanning*, chapter 7, *Service and Application Version Detection*. https://nmap.org/book/vscan.html
4. Norman, A. *python-nmap*. https://pypi.org/project/python-nmap/
5. Daigle, L. (2004) *RFC 3912: WHOIS Protocol Specification*. IETF. https://www.rfc-editor.org/rfc/rfc3912
6. ICANN, *Registration Data Access Protocol (RDAP)*. https://www.icann.org/rdap
7. Python Software Foundation, *socket* and *http.server* documentation. https://docs.python.org/3/library/socket.html
8. UK Government, *Computer Misuse Act 1990*. https://www.legislation.gov.uk/ukpga/1990/18
9. MITRE ATT&CK, *T1046 Network Service Discovery* and *T1595 Active Scanning*. https://attack.mitre.org/techniques/T1046/
