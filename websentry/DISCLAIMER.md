# DISCLAIMER — READ BEFORE USE

WebSentry is provided for **education, defensive research and AUTHORIZED
security testing only**.

1. **Authorization is mandatory.** You may only scan systems you own or for
   which you hold explicit, written permission (contract, bug-bounty scope,
   or internal policy). The `--authorized` flag exists to make you think
   about this before every run — passing it is a legal declaration, not a
   formality.

2. **Unauthorized scanning is a crime** in most jurisdictions, including:
   - US: Computer Fraud and Abuse Act (18 U.S.C. 1030)
   - India: Information Technology Act, 2000 — Sections 43, 66
   - UK: Computer Misuse Act 1990
   - EU: NIS2 / national implementations, GDPR implications

3. **No warranty.** The software is provided "as is", without warranty of any
   kind. The authors are not liable for any damage, outage, legal exposure or
   misuse caused by running these tools.

4. **Active checks can affect targets.** Some tools send payloads that may be
   logged, may trigger IDS/WAF alerts, or (rarely, e.g. PUT probes) create a
   scratch file on the target. Use `--delay`, run low-rate scans against
   production, and never run time-based SQLi modules against fragile systems.

5. **Findings are leads, not verdicts.** Automated results require manual
   verification before being reported to any vendor or bug-bounty program.

If you cannot check every box above, do not run WebSentry.
