# Wapiti findings, both scans

Made with `python code/summarise_report.py reports/logged_out.json reports/logged_in.json --markdown`. The instance number is replaced with `<id>`; the raw reports stay out of Git.

```
== logged_out
   target: https://google-gruyere.appspot.com/<id>/
   version: Wapiti 3.3.5
   date: Sun, 06 Dec 2026 16:47:12 +0000
   scope: folder
   auth: None
   crawled_pages_nbr: 6

```

| # | Severity | Type | Method | Path | Parameter |
|---|---|---|---|---|---|
| 1 | Medium | Reflected Cross Site Scripting | GET | `/<id>/snippets.gtl` | `uid` |
| 2 | Low | Clickjacking Protection | GET | `/<id>/` | `-` |
| 3 | Low | Content Security Policy Configuration | GET | `/<id>/` | `-` |
| 4 | Low | HTTP Strict Transport Security (HSTS) | GET | `/<id>/` | `-` |
| 5 | Low | MIME Type Confusion | GET | `/<id>/` | `-` |

**Logged in** (8 URLs crawled):

| # | Severity | Type | Method | Path | Parameter |
|---|---|---|---|---|---|
| 1 | Medium | Reflected Cross Site Scripting | GET | `/<id>/deletesnippet` | `index` |
| 2 | Medium | Reflected Cross Site Scripting | GET | `/<id>/snippets.gtl` | `uid` |
| 3 | Low | Clickjacking Protection | GET | `/<id>/` | `-` |
| 4 | Low | Content Security Policy Configuration | GET | `/<id>/` | `-` |
| 5 | Low | HTTP Strict Transport Security (HSTS) | GET | `/<id>/` | `-` |
| 6 | Low | MIME Type Confusion | GET | `/<id>/` | `-` |

```
== Compare: logged_out vs logged_in
   in both: 5
   only in logged_out: 0
   only in logged_in: 1
      Reflected Cross Site Scripting: GET /<id>/deletesnippet param=index

```
