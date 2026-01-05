# Phishing URL Checker (Python)

A small Python tool that evaluates a URL and provides a simple risk score (LOW / MEDIUM / HIGH)
based on common phishing indicators.

## What it checks
- HTTPS usage
- IP address as domain
- Unusually long URLs
- Too many subdomains
- Suspicious keywords (login, verify, update, etc.)
- URL shorteners (bit.ly, tinyurl, etc.)
- '@' character trick
- Double slash confusion in path

## Usage
```bash
python main.py