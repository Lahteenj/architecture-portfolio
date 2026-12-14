Drop Palo Alto Networks logs here (this folder is mounted read-only into Tessera and git-ignored):

- **CSV export** from the web UI: Monitor > Logs > Traffic (or Threat) > Export to CSV  -> `*.csv`
- **Syslog file** in the default PAN-OS CSV format, e.g. from a syslog collector  -> `*.log`

Tessera reads the last 24 h (window selectable in the UI). Files contain home-network addresses:
they never leave this machine and are never committed.
