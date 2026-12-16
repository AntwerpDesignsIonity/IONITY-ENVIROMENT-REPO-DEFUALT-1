# Global compliance library

In-repo index of public AI, privacy, and intellectual-property sources for Ionity.

This repository is not the ionity.co.za website and it has no deploy for that site. The index does not publish https://ionity.co.za/compliance-global, https://ionity.co.za/world-standards, or a GDPR, POPIA, or WIPO page on the live site.

sally.ionity.co.za is not in this repository. `sally-ml-feed-manifest.json` is the metadata feed a later Sally page can point at. No Google Drive folder was created.

## Refresh

```bash
python3 compliance-library/sync_compliance.py
```

The script uses User-Agent `IonitySallyComplianceSync/1.0 (+https://ionity.co.za/compliance-global)`, checks robots.txt, hashes each tracked URL, refreshes snapshots, and flags content changes or a previous snapshot older than 14 days.

It does not send email and it does not call a webhook. Arguments `--webhook`, `--email`, and `--notify` are refused.

Public index entries are short summaries and links. Page snapshots stay under `snapshots/` for the internal ZIP and are not written as public articles.
