# CloudSweep

[![PyPI version](https://img.shields.io/pypi/v/cloudsweep)](https://pypi.org/project/cloudsweep/)
[![Python 3.11+](https://img.shields.io/pypi/pyversions/cloudsweep)](https://pypi.org/project/cloudsweep/)

Fast, strictly read-only AWS waste auditor CLI and MCP server. Find zombie cloud spend across regions in seconds—from your terminal or directly inside Claude Desktop, Cursor, or Gemini CLI.

![CloudSweep Demo Output](https://raw.githubusercontent.com/archivistofkhaeos/cloudsweep/main/assets/demo.png)

## What It Catches

- **Idle NAT Gateways** (~$32.85/mo each with zero outbound traffic over 7 days)
- **Unattached EBS Volumes & `gp2` → `gp3` Upgrades** ($0.08–$0.10/GB-mo)
- **Orphaned Elastic IPv4 Addresses** ($3.65/mo each)
- **Never-Expiring CloudWatch Log Groups** ($0.03/GB-mo accumulated)

## Quick Start (Zero Install)

```bash
# 1. Preview realistic output offline (no AWS credentials needed)
uvx cloudsweep demo

# 2. Print the minimal read-only IAM policy
uvx cloudsweep policy

# 3. Scan your AWS account
uvx cloudsweep scan
```

Prefer `pip`? Install globally with `pip install cloudsweep`.

## Free Preview vs. CloudSweep Pro ($49 One-Time)

| Feature | Free Preview | CloudSweep Pro ($49) |
| :--- | :---: | :---: |
| Multi-region AWS waste scan & monthly cost totals | Yes | Yes |
| Strictly read-only IAM policy generator | Yes | Yes |
| Full unmasked AWS Resource IDs & IPs | Masked | **Unlocked** |
| Safe, commented-out `cleanup.sh` remediation script | — | **Unlocked** |
| CSV / JSON audit exports | — | **Unlocked** |
| Full MCP server tool access for AI coding agents | Preview | **Unlocked** |

No subscriptions—buy once, keep forever: **[Get CloudSweep Pro ($49)](https://buy.polar.sh/polar_cl_BnHKRuw1KemJO7NX0p3720fvxZDfjVdjgd4pi3HygFk)**

After purchasing, activate on your machine:

```bash
uvx cloudsweep activate YOUR-LICENSE-KEY
```

## AI Agent / MCP Server Mode

Generate a ready-to-paste MCP config block for Claude Desktop, Cursor, or Gemini CLI:

```bash
uvx cloudsweep mcp-config
```

## Strictly Read-Only Safety Guarantee

CloudSweep **never** executes destructive AWS API calls—every scanner in [`src/cloudsweep/scanners/`](src/cloudsweep/scanners/) only performs `describe` / `list` / `get_metric_statistics` reads. Pro remediation exports generate a commented-out `cleanup.sh` script for human review before anything is touched.
