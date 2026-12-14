# Safe handling

## Before running a scan

- Use a trusted Git installation and a trusted local repository that you are authorised to audit. Check the scope of any alternate object stores. Git can share objects across repositories.
- Use the synthetic demo for training and bug reports. Keep real reports outside version control and shared folders. Avoid sending standard output to a public build log.
- The scanner invokes Git with a fixed set of inspection commands. It does not sandbox Git or authenticate repository configuration. Large objects and large histories can exhaust resources.
- The JSON contains fingerprints, paths, Git identities and object metadata. Metadata is copied from the repository and can itself contain sensitive text. A fingerprint allows comparisons across reports. Treat the whole report as confidential.

## If you find an exposed credential

Notify the owner through an approved private channel. Have the responsible team revoke or rotate the credential promptly and review access records. Deleting a file or rewriting Git history alone leaves the credential's validity unchanged. Follow the [GitHub guidance on sensitive data](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository) and your incident response process.

Never submit a discovered credential to a provider to see whether it works. Keep secrets and identifying metadata out of public issues, screenshots and pull requests.

## Reporting a problem with this project

If **Security → Report a vulnerability** is available on GitHub, use [private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately). If that option is unavailable, ask the maintainer for a private channel without disclosing sensitive details.

A useful report includes the project revision, Git and Python versions, operating system, expected behaviour and a minimal example using invented data. Omit real repository contents, private paths, live credentials and production reports.
