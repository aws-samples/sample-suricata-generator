# Infrastructure Export - Full Reference

> Part of the **Suricata Rule Generator for AWS Network Firewall**. This is the complete reference for exporting and deploying rule groups. For the overview and quick-start steps, see the [Infrastructure Export section in the README](../README.md#infrastructure-export).

The tool generates AWS Network Firewall resources in three formats: **Terraform (.tf)**, **CloudFormation (.cft)**, and **AWS Network Firewall (Direct Deploy)**.

## AWS Network Firewall Direct Deploy

![export_aws](../images/export_aws.png)

> Deploy rule groups directly to AWS without intermediate IaC files.

**How to Use:**
1. **File > Export** - Export Options dialog appears
2. **Select "AWS Network Firewall (Direct Deploy)"**
3. **Optional: Check "Export for testing (no blocking)"** - Deploy a copy that logs what each rule would do without blocking (see [Test Mode](#test-mode-no-blocking-works-with-all-export-formats))
4. **Optional: Run Analyzer** - Pre-validate rules before deployment
5. **Optional: Rule group capacity** - Raise it if the rule group will grow (see [Rule Group Capacity](#rule-group-capacity))
6. **Click Continue** - Configure deployment settings
7. **AWS Configuration Dialog:**
   - Rule group name (auto-sanitized from filename)
   - Real-time validation (AWS naming requirements)
   - Deployment summary (rules count, capacity, mode, region)
8. **Click Deploy** - Direct deployment to AWS Network Firewall

**Smart Name Handling:**
- Auto-sanitizes current filename for AWS compliance
- Real-time validation with visual feedback
- Character counter (128 char limit)
- AWS naming rules enforced:
  - Valid: a-z, A-Z, 0-9, - (hyphen)
  - Cannot start/end with hyphen
  - No consecutive hyphens (--)

**Overwrite Protection:**
- Detects existing rule groups before deployment
- Shows comprehensive confirmation dialog:
  - Existing capacity and rule count
  - Format detection (Standard 5-tuple vs Suricata)
  - Firewall associations (CRITICAL if attached)
  - Format conversion notice (if converting to Suricata)
  - When the capacity you entered differs from the existing one: for a group in a firewall policy, a note that its capacity stays as it is; for a group in no policy, an option to delete it first and create it again with the new capacity
- User must confirm before overwriting
- If the rules don't fit the existing group's capacity, the deploy stops before calling AWS and says so

**Pre-Deployment Options:**
- **Test Mode:** Export for testing (no blocking), same as the other exports. Direct Deploy includes the same warning comments in the rule group
- **Rule Validation:** Runs when you click Deploy (see [Pre-Export Rule Validation](#pre-export-rule-validation))
- **Analyze Before Export:** Run rule analyzer first
  - Shows summary (critical/warnings/info counts)
  - Option to view full report or continue
  - Helps catch issues before deployment

**Deployment Details:**
- Capacity from the Export Options window (used when the rule group is created)
- Shows target AWS region
- Preserves all variables (IPSets, PortSets, ReferenceSets)
- Uses STRICT_ORDER rule evaluation
- Adds version metadata to description

**Success Confirmation:**
- Shows deployed rule group details
- Displays ARN and status
- Clickable link to AWS Console
- Integrated with change tracking

**Benefits:**
- **Instant Deployment:** No intermediate files needed
- **Round-Trip Workflow:** Import -> Edit -> Deploy seamlessly
- **Safe Overwrites:** Clear warnings for live firewalls
- **Format Conversion:** Automatically handles Standard to Suricata conversion
- **Pre-Validation:** Optional analyzer check before deployment
- **Full Integration:** Works with test mode and change tracking

**Requirements:**
- boto3 installed: `pip install boto3`
- AWS credentials configured
- IAM permissions: `DescribeRuleGroup`, `CreateRuleGroup`, `UpdateRuleGroup`, `TagResource`, and `DeleteRuleGroup` (only for the delete-and-recreate option)
- See **Help > AWS Setup** for the complete setup guide

## Test Mode (No Blocking) (Works with ALL export formats)

![Export](../images/export.png)

> See what your rules would do in production, without blocking any traffic.

**Export for testing (no blocking)** produces a copy of your rule group that logs what each rule would do instead of doing it. The copy follows production's rule order, so the log shows which rule would have decided each connection and what it would have done. Your source file is never modified. For an overview and the results window, see [Test Mode Deployment in the README](../README.md#test-mode-deployment-new-in-v1260-overhauled-in-v2150).

**How to Use:**
1. **File > Export** - Export Options dialog appears
2. **Select Format** - Choose Terraform, CloudFormation, or AWS Direct Deploy
3. **Check "Export for testing (no blocking)"**
4. **Optional: Check "Emulate default drop: Application drop established (server-directed only)"** - see [Default Drop Emulation](#default-drop-emulation). It starts unchecked on every export.
5. **Review Preview** - See the first rules exactly as they will be exported (Terraform/CloudFormation only)
6. **Read Prerequisites** - The dialog states the firewall policy requirements and limits
7. **Export/Deploy** - Save the file or deploy directly to AWS

**What the Export Does:**
- **Pass rules** stay passes and also log: `[TEST-PASS]`. A pass still stops the rules after it, as in production.
- **Drop and reject rules** become alerts: `[TEST-DROP]`, `[TEST-REJECT]`. Once one matches, the later rules stay silent for that connection, because production would stop inspecting it.
- **Alert rules** log as `[TEST-ALERT]`. A rule whose message already starts with `[TEST` is left unchanged.
- **Rules production would never reach stay silent**, so they show as unused in a usage analysis, as they would in production.
- **IP-only rules** log on the same packets that production inspects. A rule that matches only on addresses and ports can match traffic in either direction, so test mode adds a reply-direction copy of it.
- **Rules added by test mode**: helper rules and the reply-direction copies get unused SIDs from the top of the SID range. A message that test mode adds ends in a tag: `{tm:reply-of 100045}` for the copy of SID 100045, `{tm:default-drop}` for the default drop emulation, `{tm:helper}` for helper rules (which never log). The export summary, capacity, the 2 MB size check and rule validation all include them, and validation errors still point to your file's line numbers.
- **Cannot be exported in test mode**: a file that uses flowbit names starting with `tmsim_`, or a rule message ending in a `{tm:...}` tag. The export says which line to change. A rule that fits the length limit in production but not with the test-mode additions is reported with a note to shorten its message or options.

**Action Preservation:**
- **[TEST-PASS]** -> Would have allowed traffic
- **[TEST-DROP]** -> Would have blocked traffic silently
- **[TEST-REJECT]** -> Would have blocked with TCP reset
- **[TEST-ALERT]** -> Was already alert (no change)
- **[TEST-DEFAULT-DROP]** -> The default drop emulation would have dropped this traffic

**Firewall policy requirements:**

The firewall **policy must have no default drop action** during a test run. A default drop would block traffic that the test only reports. Default alert actions are not needed (the export itself logs what they would). Only the exported rule group is simulated: other rule groups in the policy keep acting as they normally do.

### Default Drop Emulation

The policy's default drop action acts on traffic that no rule matched. Test mode can log that traffic as `[TEST-DEFAULT-DROP]`, so you can test a default-deny policy without enabling it. The option **Emulate default drop: Application drop established (server-directed only)** models that default action.

- Check it when your policy would use this default drop and the rule group has no drop rules of its own for unmatched traffic. Leave it unchecked if the policy uses no default drop.
- The emulation sees only the exported rule group, so traffic that another rule group in the policy would allow is logged as well.
- In Analyze Rule Usage its SIDs appear on the **Untracked** tab, like the log lines of a real default action.

**Known Limits** (also stated in the export):
- Only the exported rule group is simulated.
- A drop logs once per connection, while production may log it again on each later packet (for example TCP retries).
- An IP-only, plain application-layer or protocol-detection pass, or a protocol-detection alert, can log once after an earlier drop.
- A rule whose own message starts with `[TEST-` looks like test mode in a usage analysis even in production.

**CloudWatch Log Analysis:**
```
[TEST-PASS] Allow HTTPS to AWS services          <- Would have allowed
[TEST-DROP] Block SSH from internet              <- Would have blocked
[TEST-REJECT] Reject HTTP to direct IPs          <- Would have rejected
[TEST-ALERT] Monitor DNS tunneling               <- No change (already alert)
[TEST-DROP] Block range {tm:reply-of 100045}     <- Reply-direction copy of SID 100045
[TEST-DEFAULT-DROP] TLS request not passed {tm:default-drop}   <- Default drop emulation
```

**Reading the results:** Open the same rules file and choose **Tools > Analyze Rule Usage**. Test-mode log lines are recognized automatically: each rule shows its hits as logged in test mode, reply-direction copies are counted with their rule, and a notice states that the results come from a test-mode deployment. See [Test-Mode Deployments in the Rule Usage Analysis reference](cloudwatch_rule_usage_analysis.md#test-mode-deployments).

**Benefits:**
- **Zero Risk**: Source file never modified, and no traffic is blocked
- **Production Order**: The log shows what production would decide, rule by rule
- **Fast Iteration**: No manual rule editing needed
- **Clear Visibility**: See intended actions in CloudWatch
- **Confidence**: Validate before enforcing

**Workflow:**
1. Export with test mode -> Deploy to AWS
2. Generate normal traffic and monitor CloudWatch logs for `[TEST-DROP]`, `[TEST-PASS]`, etc., or run **Tools > Analyze Rule Usage**
3. Identify false positives from the log analysis
4. Export without test mode -> Deploy production rules

## Pre-Export Rule Validation

Terraform export, CloudFormation export, and Direct Deploy check the rules exactly as they will be exported, in this order:

1. **Undefined variables** (blocks): A variable used in a rule with no definition, including negated (`!$X`, `!@REF`) and grouped (`[$A,10.0.0.0/8]`) forms. `$HOME_NET` and `$EXTERNAL_NET` are exempt, because AWS defines them.
2. **Duplicate reference ARNs** (blocks, *new in v2.15.5*): Two `@` variables (Reference Sets or Container Associations) that point to the same ARN. AWS Network Firewall rejects such a rule group, so export or deploy stops with a message that lists each repeated ARN and the variables that use it. Keep one variable for each ARN and update the rules that use the others.
3. **Duplicate SIDs** (blocks, *new in v2.12.0*): Export or deploy stops until every SID is unique.
4. **Rules AWS would reject** (*new in v2.12.0*): One dialog lists every rule with an error by line number. Choose **Export anyway** (Terraform/CloudFormation), **Deploy anyway** (Direct Deploy, which warns that the deploy is likely to fail), or **Cancel**.

Cancel writes no file and makes no AWS call. For Direct Deploy, the configuration dialog stays open so you can fix the rules and try again.

In test mode, `reject` on an unsupported protocol isn't flagged, because drop and reject rules become alerts. The check runs on the exported rules, including the rules test mode adds, and errors point to your file's line numbers. Rule length is measured on the exported rule, including the `[TEST-ACTION]` message prefix.

For the full list of checks, see [Rule Validation in the README](../README.md#rule-validation-new-in-v2120).

## Rule Group Capacity

AWS Network Firewall sets a rule group's capacity when the group is created, and it can't be changed afterward. Each rule uses one unit, and the maximum is 30,000.

The **Rule group capacity** box in the Export Options window sets the value for all three formats. It starts at the number of rules as exported (in test mode, including the rules test mode adds) plus 100, and it follows the test-mode options until you type your own value. Continue is refused, with the window left open, when the value is not a whole number, is lower than the number of rules, or is higher than 30,000.

**Direct Deploy:**
- **New rule group**: created with the capacity you entered.
- **Existing rule group**: an update keeps the group's current capacity. If the rules no longer fit, the deploy stops before calling AWS and gives the capacity and the rule count.
- **Existing rule group in no firewall policy**: when the capacity you entered differs, the overwrite warning offers **Delete the existing rule group first, then create it with capacity N**. It is off by default. The app deletes the group, waits until AWS reports it gone (usually about two minutes, at most five), then creates it with the same name, so the ARN stays the same. The new group gets only the tags from your file. If the create fails after the delete, the message says so; deploy again to create it.
- **Change history** records the capacity the rule group really has.

**Terraform and CloudFormation:** the template uses the capacity you entered. Because capacity can't change in place, re-exporting a template with a different capacity for a rule group that already exists replaces it in Terraform (which can't finish while a firewall policy uses the group), and makes a CloudFormation stack update fail. Keep the same value when you re-export for an existing rule group.

To change the capacity of a rule group deployed with CloudFormation that is not attached to a firewall policy, first delete the existing stack, then deploy the new template as a new stack.

## Export Features

**What's Included (All Formats):**
- **Capacity**: Set in the Export Options window; defaults to the rule count plus 100 (see [Rule Group Capacity](#rule-group-capacity))
- **Variable Integration**: IP sets, port sets, reference sets
- **STRICT_ORDER**: Configured automatically
- **Version Info**: Generator version in metadata
- **Proper Escaping**: Handles special characters
- **Validation**: Blocks on undefined variables, duplicate reference ARNs and duplicate SIDs, then lists rules AWS would reject (see [Pre-Export Rule Validation](#pre-export-rule-validation))

**Format-Specific Features:**

**Terraform (.tf):**
- Complete resource definition with variables
- No size limits
- Best for large rule sets (500+ rules)
- Requires the hashicorp/aws provider 4.48.0 or later (stated in a comment at the top of the file; add the provider to your own `required_providers` block)

**CloudFormation (.cft):**
- JSON template with validation
- **51.2 KB Limit**: Warns if requires S3 upload
- **1 MB Limit**: Blocks if exceeds absolute maximum
- **Size Guidance**: Shows remaining capacity

**AWS Direct Deploy:**
- Immediate deployment to AWS
- Smart name sanitization
- Overwrite detection and confirmation
- Format conversion support
- Success confirmation with AWS Console link

**Terraform Example:**
```hcl
# Requires the hashicorp/aws provider version 4.48.0 or later.
# Declare it in your own required_providers block; it is not included here
# so this file can be added to a configuration that already declares it.
resource "aws_networkfirewall_rule_group" "suricata_rules" {
  capacity = 150
  type     = "STATEFUL"
  name     = "suricata-generator-rg"

  rule_group {
    stateful_rule_options {
      rule_order = "STRICT_ORDER"
    }
    rules_source {
      rules_string = <<-EOT
        pass tcp any any -> any 80 (msg:"Allow HTTP"; sid:100; rev:1;)
      EOT
    }
  }
}
```

## Deployment Workflows

**IaC Workflow (Terraform/CloudFormation):**
1. Generate rules in GUI
2. Define variables in Variables tab
3. Export as Terraform or CloudFormation
4. Deploy to AWS using your IaC pipeline
5. Re-import from AWS for future edits

**Direct Deploy Workflow (AWS):**
1. Generate rules in GUI
2. Define variables in Variables tab
3. File > Export > AWS Network Firewall (Direct Deploy)
4. Configure name and options
5. Click Deploy - instant deployment to AWS
6. Re-import from AWS for future edits

**Round-Trip Workflow:**
1. Import from AWS (browse or JSON file)
2. Edit rules in Suricata Generator
3. Export back to AWS (direct deploy)
4. Repeat as needed
