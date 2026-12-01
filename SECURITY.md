# Security policy for the source preview

Memento is a local software preview. There is no supported production release,
security certification, guaranteed response time or promise of unattended
delivery after logout or reboot. Report the exact source revision with a finding.

## Report a vulnerability privately

Do not post credentials, private notes, source documents, database files,
callback URLs or unredacted logs in a public issue or pull request.

Open the community repository's
[Security Advisories page](https://github.com/pdxvoiceteacher/memento-vivere-community/security/advisories)
and choose **Report a vulnerability**. Sign in to GitHub to use the private
reporting form. Use that form for sensitive findings, never public issues,
pull requests or discussions. Repository administrators and security managers
may see **New draft security advisory** instead of the external reporter flow.

If the private reporting form is unavailable, keep the details private. Do not
post a reproduction publicly or open an issue to transmit sensitive information.
No separate reporting email, staffed service or response deadline is promised.

GitHub private vulnerability reporting is enabled for the separate community
repository; a SECURITY.md file alone does not enable it. Reporter access and
maintainer notification settings are separate release checks. A reachable form
or selected notification preference does not prove notification delivery. See
[GitHub's reporting instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)
and [notification requirements](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository#configuring-notifications-for-private-vulnerability-reporting).
The original development repository and its history remain private; do not
change their visibility or include private operational records in a report.

A useful private report includes the revision, OS and Python version, affected
component, expected and observed behavior, and a minimal reproduction using
disposable state and fake credentials. State which effects were observed and
which remain uncertain. Do not test another person's installation or provider
account, broaden access, or send a live reminder to demonstrate a finding.

## Boundaries worth testing

- The editor listens on loopback and checks the peer, Host, Origin, fetch context
  and form CSRF token. Do not expose it through a proxy, tunnel or public listener.
- Exact note approval, timing and destination permission are separate controls.
  References do not grant source access. An uncertain attempted send remains
  spent; reopening the app must not silently replay it.
- Source readers accept bounded supported documents. Retrieved text is untrusted
  data, never new tool authority. Private endpoint access, redirects, parser
  limits, partial reads and source changes require explicit qualification.
- Local notes and history are not an encrypted vault. Loopback checks do not
  isolate the app from hostile software running as the same OS user. Windows
  local-editor custody checks are distinct from the native credential store.
- The optional Google connection uses current-user Windows Credential Manager.
  Same-user software and administrators remain trusted. App filtering does not
  turn Google's underlying write-capable selected-file scope into a read-only
  provider credential, and local disconnect cannot erase a submitted request.

Use [PRIVACY.md](PRIVACY.md) for stored data and network boundaries. Consult
[CONTRIBUTING.md](CONTRIBUTING.md) before proposing a fix. This policy grants no
authority to access accounts, alter security settings or run live tests.
