# CloudSweep

Fast, strictly read-only CLI and MCP server to find and eliminate zombie AWS waste in seconds.

## What It Catches
- **Idle NAT Gateways** (~$32.85/mo each with zero outbound traffic over 7 days)
- **Unattached EBS Volumes & `gp2` -> `gp3` Upgrades** ($0.08-$0.10/GB-mo)
- **Orphaned Elastic IPv4 Addresses** ($3.65/mo each)
- **Never-Expiring CloudWatch Log Groups** ($0.03/GB-mo accumulated)

## Quick Start (Zero Install)
```bash
# Preview realistic output offline (no AWS credentials needed)
uvx cloudsweep demo

# Print the minimal read-only IAM policy
uvx cloudsweep policy

# Scan your AWS account
uvx cloudsweep scan
```

## AI Agent / MCP Mode
Print ready-to-paste JSON config for Claude Desktop, Cursor, or Gemini CLI:
```bash
uvx cloudsweep mcp-config
```

## Safety Guarantee
CloudSweep **never** executes destructive AWS API calls. Pro remediation exports generate a commented-out `cleanup.sh` script for human review.
