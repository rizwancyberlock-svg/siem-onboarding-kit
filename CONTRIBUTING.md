# Contributing

New log sources, better collection guidance, corrected sizing from real deployments and ingestion updates are all welcome.

1. Copy an existing `sources/*.toml` profile and fill in every section (all four SIEMs).
2. Keep sample events synthetic: RFC 5737 documentation IPs, private ranges and example.com domains only.
3. Run `python kit.py validate`, `python kit.py docs` and `python -m unittest discover -s tests`.
4. If you have real-world volume numbers, share them (anonymized) - sizing ranges improve with every deployment.
