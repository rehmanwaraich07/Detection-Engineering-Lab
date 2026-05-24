# Tines Story: Elastic Alert Response

## Entry point
Use a **Webhook** action as the trigger. Tines’ Webhook action is the standard way to receive incoming webhook alerts. citeturn912908search0

## Actions
1. **Webhook** — receives the Elastic alert payload
2. **Transform** — normalize fields like hostname, user, rule.name, severity
3. **HTTP Request** — enrich with VirusTotal / GreyNoise / WHOIS
4. **HTTP Request** — send Slack notification
5. **HTTP Request** — create a TheHive case
6. **Condition** — continue only if approval is granted
7. **HTTP Request** — call LimaCharlie API to isolate the host
8. **HTTP Request** — write an audit record back to Elastic or a log index

Tines’ HTTP Request action is intended for REST API calls and web applications. citeturn912908search1

## Recommended webhook payload fields
- alert.rule.name
- alert.severity
- host.name
- user.name
- source.ip
- destination.ip
- process.command_line
- process.executable
- file.hash.sha256

## Recommended approval model
- Medium severity: notify only
- High severity: notify and create case
- Critical severity: notify, create case, and request approval for isolation

## Notes
- Keep the webhook secret in Tines.
- Keep Elastic API keys and LimaCharlie keys in Tines credentials.
- Use separate credentials per integration.
