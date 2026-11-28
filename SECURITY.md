# Security policy

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting ("Report a vulnerability" on the Security tab) instead of opening a public issue. You should get a first response within 7 days.

## Data handling

- blastradius runs locally or in your CI runner. It sends nothing anywhere unless you pass `--explain`.
- With `--explain`, only the findings (rule id, resource address, attribute paths and short non-sensitive values) are sent to the configured OpenAI-compatible endpoint. Raw plans and manifests are never sent.
- Values marked sensitive in a Terraform plan, and Kubernetes `Secret` data, are never written into reports or PR comments. If you find a case where they leak, treat it as a security bug and report it privately.
