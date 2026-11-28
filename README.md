# email-auth-check

A small command-line tool that checks the email authentication records of a
domain: **SPF**, **DKIM**, **DMARC** and **MX**.

Built for system and network administrators who want a quick answer to a
common question: *is this domain correctly protected against email spoofing?*

## Why

On a helpdesk or messaging team you often need to check a domain's DNS
records: a user cannot receive mail, a marketing tool asks you to validate
SPF, or you want to know if your own domain enforces DMARC. This tool runs
the four checks in one shot and explains what it finds, without installing
anything.

## Requirements

- Python 3.6 or newer
- No dependencies: standard library only

## Usage

```bash
python3 emailcheck.py example.com
```

Options:

```bash
python3 emailcheck.py example.com --json            # machine-readable output
python3 emailcheck.py example.com --server 1.1.1.1  # query a specific resolver
```

## Example output

See [examples/gmail.txt](examples/gmail.txt) for a real run against gmail.com.

```
email-auth-check report for example.com
resolver: 8.8.8.8
============================================================

[MX]
  OK    MX: mail.example.com (priority 10)

[SPF]
  OK    SPF: v=spf1 include:_spf.example.com -all
  OK    SPF ends with -all (fail): strict

[DMARC]
  OK    DMARC: v=DMARC1; p=reject; rua=mailto:postmaster@example.com
  OK    DMARC policy p=reject: strongest protection

[DKIM]
  OK    DKIM key published for selector(s): default, google
```

## What it checks

- **MX**: the domain has mail servers and can receive email.
- **SPF**: exactly one record exists, the number of DNS lookups stays under
  the limit of 10, and the final `all` mechanism is not dangerously weak.
- **DMARC**: a record exists at `_dmarc.<domain>`, and the policy
  (`none` / `quarantine` / `reject`) is reported.
- **DKIM**: probes a list of common selectors at
  `<selector>._domainkey.<domain>`. DKIM selectors are not listed in DNS,
  so a negative result only means no common selector was found.

## How it works

The tool builds raw DNS queries over UDP with Python's `socket` and `struct`
modules and parses the answers itself, including name compression. There is
no third-party DNS library involved, which makes it easy to read and audit.

## Roadmap

- [ ] Check several domains from a file
- [ ] IPv6 resolvers
- [ ] MTA-STS and TLS-RPT checks
- [ ] Colored output

## License

MIT, see [LICENSE](LICENSE).
