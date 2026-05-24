# Detection-as-Code Pipeline with Elastic Stack, LimaCharlie, and Tines

This project is a production-style homelab build for detection engineering, validation, and response automation.

## Architecture

- **GitHub repo** is the source of truth for Sigma rules and deployment code.
- **GitHub Actions** validates rules on pull requests and deploys on merge to `main`.
- **Self-hosted Ubuntu runner** performs Sigma conversion and talks to the Elastic/Kibana API.
- **LimaCharlie sensors** collect endpoint telemetry from Windows and optional Linux hosts.
- **Elastic Stack** stores telemetry and runs the detection engine.
- **Tines** receives alerts through a webhook, enriches them, opens tickets, notifies Slack, and can isolate a host through LimaCharlie after approval. Tines’ Webhook action is designed to receive webhook alerts, and its HTTP Request action is meant for REST API calls. LimaCharlie also supports a Tines output destination, and its outputs are split into `event`, `detect`, `audit`, and `deployment` streams. Elastic’s detection APIs are part of the Kibana API and support create, retrieve, update, list, import, and export operations. citeturn912908search0turn912908search1turn495546search6turn495546search0turn857042view0turn752098view2

## Step 1: Build the lab

Create four VMs:

- Ubuntu 22.04 for Elastic
- Windows 10/11 for the victim/test host
- Optional Ubuntu Linux sensor host
- Ubuntu 22.04 self-hosted GitHub runner

Keep the Elastic and Tines secrets off the Windows host. The runner only needs network access to GitHub and Kibana, not direct access to every endpoint.

## Step 2: Install Elastic Stack

Install Elasticsearch and Kibana on Ubuntu. Use Kibana for the detection rule API because Elastic’s detection APIs live in Kibana, not Elasticsearch. Elastic documents programmatic creation and management of detection rules through the Kibana API. citeturn857042view0turn752098view2

## Step 3: Install LimaCharlie sensors

Install the LimaCharlie sensor on the Windows host and optional Linux host. Use the `event` stream for telemetry and optionally the `detect` stream if you later add LimaCharlie-native detections. LimaCharlie’s output model separates `event`, `detect`, `audit`, and `deployment` streams, so keep those roles clear in your design. citeturn495546search0turn495546search2turn495546search8

## Step 4: Send telemetry to Elastic

Configure a LimaCharlie output to Elastic for searchable telemetry. In the lab, send the event stream to Elasticsearch for storage and hunting.

## Step 5: Connect Elastic alerts to Tines

Build a rule action in Elastic that posts alert data to a Tines webhook. Tines Webhook actions are built to receive incoming webhook events, and Tines HTTP Request actions are for calling APIs like VirusTotal, Slack, TheHive, GitHub, or LimaCharlie. citeturn912908search0turn912908search1

## Step 6: Add automation in Tines

A good Tines flow for this lab is:

1. Webhook receives Elastic alert
2. Transform action normalizes the payload
3. HTTP Request action enriches with VirusTotal
4. HTTP Request action sends a Slack message
5. HTTP Request action creates a case in TheHive
6. Optional approval step
7. HTTP Request action isolates the host in LimaCharlie
8. HTTP Request action writes the response status back to Elastic or GitHub

LimaCharlie’s official Tines output documentation confirms that detections or events can be sent to Tines through an output destination. citeturn495546search6turn912908search0turn912908search1

## Step 7: Add GitHub CI/CD

The repository should validate Sigma syntax on every pull request and deploy only from `main`. Keep the deployment idempotent by using the stable `rule_id` field and updating existing rules instead of creating duplicates. Elastic’s detection rule API supports retrieving rules by `rule_id` or `id`, creating rules, updating rules, importing rules, and exporting rules. citeturn615743search0turn752098view2turn615743search4turn615743search8

## Step 8: Validate with Atomic Red Team

Run Atomic Red Team on the Windows host to generate realistic telemetry. That gives you a repeatable purple-team validation path for each Sigma rule, then Tines handles the response workflow.

## Repository structure

```text
detection-as-code/
├── .github/workflows/detection-ci.yml
├── scripts/deploy_to_elastic.py
├── scripts/validate_sigma.py
├── rules/
│   ├── windows/credential_access/lsass_process_access.yml
│   ├── windows/persistence/registry_run_key.yml
│   ├── windows/defense_evasion/powershell_encoded_command.yml
│   └── linux/command_and_control/suspicious_curl_wget.yml
├── docs/tines_story.md
└── detection-engineering-tines.drawio
```

## Notes on the corrected design

- Use **Kibana** for rule management.
- Use **LimaCharlie** for endpoint telemetry.
- Use **Tines** for response automation and approvals.
- Keep **GitHub** as the source of truth for detection content.
- Keep the rule `rule_id` stable so future redeploys remain clean and idempotent.

## Safe lab defaults

- Use a dedicated Elastic API key.
- Use a dedicated Tines webhook secret.
- Use a separate GitHub token for the self-hosted runner.
- Start with a single Windows host before expanding to Linux.

