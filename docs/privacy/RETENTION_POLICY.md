# UTAVO Diagnostic Retention Policy
- **Local Queue:** <= 1 MiB total, <= 16 KiB/event, <= 7 days max age, <= 3 retries, batch size <= 25.
- **Disable:** Immediately clears all unsent local events.
- **Server Raw Retention Target:** 30 days enforced purge (verified locally; no production server currently deployed).
