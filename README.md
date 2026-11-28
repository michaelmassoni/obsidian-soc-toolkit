<div align="center">

SOC Toolkit for Obsidian
===

[![Latest release][release badge]][releases]
[![Obsidian 1.11.4+][obsidian badge]][install]
[![Built with TypeScript][ts badge]][ts]
[![License: GPL-3.0][license badge]][license]

An [Obsidian](https://obsidian.md) plugin for SOC analysts and cybersecurity professionals. Check the
reputation of IPs, domains and URLs with VirusTotal and AbuseIPDB, and defang or refang them, right
inside your notes.

[<img src="https://img.shields.io/badge/Install%20in%20Obsidian-7C3AED?style=for-the-badge&logo=obsidian&logoColor=white" alt="Install in Obsidian" height="40">][install]

</div>

## Why SOC Toolkit?

Investigation notes fill up with IOCs. Copying each one into VirusTotal and AbuseIPDB, then pasting
the verdict back, gets old fast.

- **Reputation in place.** Run one command and each IOC gets its VirusTotal and AbuseIPDB verdict
  written underneath it.
- **Defang and refang** a whole note or a selection, without breaking your formatting.
- **Careful with your data.** Private and reserved addresses, and domains you list, are never sent
  to third parties. URLs are only looked up, never submitted for scanning.

## Features

**Reputation analysis**
- Finds IPv4 and IPv6 addresses, domains and URLs in a note, including defanged ones
  (e.g. `8[.]8[.]8[.]8`, `evil[.]com`, `hxxps://evil[.]com/login`).
- Checks IPs with VirusTotal and AbuseIPDB, and domains and URLs with VirusTotal.
- Caches results to minimise API calls, and skips IOCs that are already annotated.
- Never sends private or reserved addresses (e.g. `10.0.0.0/8`, `192.168.0.0/16`, `fe80::/10`), or
  domains you list in settings, to third parties.
- Customisable output for each indicator type, with a preview, and optional links to the full
  VirusTotal or AbuseIPDB report.
- Works from the command palette, your hotkeys, or the right-click menu on highlighted text.

**Defanging and refanging**
- Defang or refang IPs, domains and URLs in the current note or a highlighted area with one command.
- Right-click options that only appear when they apply.
- Full defanging or last-dot defanging.
- Keeps your formatting, and leaves links, wikilinks, frontmatter and report links in annotations
  working.

**Example**

```
IOCs involved in incident:
- 8.8.8.8
  - VirusTotal: 0/94 vendors flagged as malicious
  - AbuseIPDB: 0% confidence of abuse, last reported 2d ago
- login-verify[.]com
  - VirusTotal: 7/94 vendors flagged as malicious, domain age 12d
- hxxps://login-verify[.]com/auth
  - VirusTotal: 9/95 vendors flagged as malicious
```

## Install

In Obsidian, open **Settings → Community plugins → Browse**, search for **SOC Toolkit**, then
**Install** and **Enable**. Or use the [install link][install]. It needs Obsidian 1.11.4 or later.

## Getting started

Reputation checks need API keys:

1. Get a [VirusTotal API key](https://www.virustotal.com/gui/join-us) and an
   [AbuseIPDB API key](https://www.abuseipdb.com/account/api).
2. Open **Settings → Community plugins → SOC Toolkit**.
3. For each key, choose an existing secret or create a new one and paste your key into it. Keys are
   kept in Obsidian's secret storage, not in the plugin's settings file.
4. Click **Test keys** to check both work.
5. Recommended: add your organisation's domains under **Indicators → Never look up**, so they're
   never sent to third parties.
6. Recommended: set hotkeys for the commands in **Settings → Hotkeys**.
7. Optional: choose which indicator types to detect, and customise the output for each under
   **Output** (IPs, Domains, URLs).

Then, in a note with IOCs:

- **Check reputation** with "Check reputation in current note", or highlight text and use "Check
  reputation in highlighted area" or the right-click **Check reputation**. Reputation data is added
  below each line.
- **Defang** with "Defang IOCs in current note" / "Defang IOCs in highlighted area" or the
  right-click **Defang IOCs**. **Refang** works the same way, which is handy for pasting IOCs into
  other tools.

## Good to know

- **One IOC per line.** The first IOC on each line is checked. Lines that already have an annotation
  underneath are skipped, so re-running a check only looks up new IOCs.
- **What a whole-note check ignores:** link targets, wikilinks, frontmatter, and domains that look
  like filenames (e.g. `notes.md`, `script.sh`) unless they're defanged. Highlight text to check
  these anyway.
- **API terms.** The free VirusTotal and AbuseIPDB APIs are for non-commercial use. If you use the
  plugin for work, check whether your organisation needs its own licensed keys.
- **Privacy.** IPs go to VirusTotal and AbuseIPDB, domains and URLs to VirusTotal, and nothing else
  leaves your vault. Results are cached locally. Keys saved by older versions are moved to secret
  storage automatically.

## Roadmap

- [x] IP reputation checking
- [x] IP defanging
- [x] URL and domain defanging
- [x] Domain and URL reputation analysis
- [ ] More providers (e.g. URLhaus)
- [ ] File hash analysis

## Contributing

Bug reports and ideas are welcome in [Issues](../../issues).

## License

[GPL-3.0](LICENSE).

[release badge]: https://img.shields.io/github/v/release/michaelmassoni/obsidian-soc-toolkit?style=for-the-badge&color=7C3AED
[releases]: https://github.com/michaelmassoni/obsidian-soc-toolkit/releases
[obsidian badge]: https://img.shields.io/badge/Obsidian-1.11.4%2B-7C3AED?style=for-the-badge&logo=obsidian&logoColor=white
[install]: https://obsidian.md/plugins?id=soc-toolkit
[ts badge]: https://img.shields.io/badge/Built%20with-TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white
[ts]: https://www.typescriptlang.org/
[license badge]: https://img.shields.io/badge/License-GPL--3.0-blue.svg?style=for-the-badge
[license]: LICENSE
