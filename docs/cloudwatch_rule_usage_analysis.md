# CloudWatch Rule Usage Analysis - Full Reference

> Part of the **Suricata Rule Generator for AWS Network Firewall**. This is the complete reference for the CloudWatch Rule Usage Analysis feature. For the overview and quick-start steps, see the [Rule Usage Analysis section in the README](../README.md#cloudwatch-rule-usage-analysis---rule-hit-counter--more-new-in-v1270).

The CloudWatch Rule Usage Analyzer queries AWS CloudWatch Logs to provide per-rule usage analytics - hit counts, unused-rule detection, shadow-rule hints, effectiveness rankings, and category intelligence - that complement AWS Network Firewall's built-in monitoring.

![CloudWatch Analysis](../images/usage_analysis.png)

## The Ten Analytical Views

**1. Summary Dashboard**
- Rule group health score (0-100) with visual gauge
- Quick statistics (unused, low-frequency, high-traffic, unlogged rules)
- Performance insights (Pareto analysis showing top performers)
- Priority recommendations ranked by impact

**2. Unused Rules Tab - Confirmed Unused**

![unused](../images/unused_rules.png)

- Rules deployed for at least the minimum days in production (default 14) with 0 hits - safe to remove
- A rule's age counts from when its current version was exported (see [Deployment-Aware Intelligence](#deployment-aware-intelligence))
- **Bulk Actions**: Delete or comment out selected rules
- **Color Coding**: Green background for confirmed unused status
- Shows line number, SID, age, message, and rule preview

**3. Unused Rules Tab - Recently Deployed**
- Rules deployed for less than the minimum (default 14 days) with 0 hits - too new to judge
- Also lists rules added after the last export, with Age shown as **Not deployed**: they are not in AWS yet, so they cannot have hits and are never suggested for removal
- **Warning Status**: Recommends waiting before removal
- **Color Coding**: Light yellow background for recent status
- Shows same columns as Confirmed Unused

**4. Unused Rules Tab - Unknown Age**
- Unknown age with 0 hits - manual review recommended
- **Information Status**: Deployment date unavailable (change tracking off, no export recorded yet, or a rule added by editing the `.suricata` file outside the app)
- **Color Coding**: Light gray background for unknown status
- Suggests enabling change tracking for future accuracy

**4b. Unused Rules Tab - Shadowed**
- Pass rules with the `alert` keyword that follow a `drop` or `reject` rule. They appear in the logs, but the action was decided by the earlier rule, so none of their hits took effect.
- **Why they are listed apart**: Each of their log lines says "allowed" for the rule but "drop" for the packet. These lines are left out of every figure (hits, percentages, categories, health score, Summary, Tiers, Search and exports), so the rule has no hits and would otherwise look unused or active by mistake.
- **Logged Hits column**: the number of log lines that were left out. In the Search tab and the statistics dialog a rule with only some lines left out shows "Logged hits: N (M took effect, K decided by an earlier rule)".
- Same controls as the other sub-tabs (Select All, Delete Selected, Comment Out Selected, Export, double-click to jump to the rule). Rules are shown in light blue-grey.
- **Which rules are affected**: only `pass` rules. Lines of `alert`, `drop` and `reject` rules, and of rules whose action is not known, are always counted. The rule's action comes from your rule file, additional local files or the managed rule group, not from the log.
- **Counted like unused rules** in the health score and the Tiers tab (Unused tier, with a note), but kept out of the unused counts and of "remove unused rules" recommendations.
- A deployment from **Export for testing (no blocking)** never blocks traffic, so this sub-tab is normally empty there.

**5. Low-Frequency Rules Tab**

![low_frequency](../images/low_frequency.png)

- Identifies rules with <10 hits in the analysis period
- **Staleness Indicators**: Color-coded by last hit timestamp
  - Very light yellow: <7 days ago
  - Light yellow: 7-14 days ago
  - Yellow-orange: 14-21 days ago
  - Orange: >21 days ago
- **Shadow Detection Hints**: May indicate rules blocked by earlier rules

**6. Rule Effectiveness Tab**

![effectiveness](../images/effectiveness.png)

- **Pareto Analysis**: Shows which rules handle most traffic
- **Top 20 Performers**: Rules sorted by hit count
- **Overly-Broad Detection**: Flags rules handling excessive traffic (>10%, >15%, >30%)
  - Critical (>30%): Immediate review recommended
  - High (>15%): Review soon
  - Medium (>10%): Consider reviewing
- **Actionable Recommendations**: Suggests splitting broad rules into specific ones

**7. Efficiency Tiers Tab**

![tiers](../images/tiers.png)

- Visual distribution of rules by usage level
- **Five Tiers**: Critical, High, Medium, Low, Unused
- **Bar Chart Visualization**: Color-coded bars showing rule distribution
- **Health Benchmarks**: Indicates healthy vs. problematic distributions
- **Tier Navigation**: Click to view rules in each category

**8. Search Tab**
- Quick SID lookup with detailed statistics
- Shows hits, percentage of traffic, last hit timestamp, rule age
- Recent searches for quick access
- Full rule display with contextual analysis

**9. Unlogged Rules Tab**

![unlogged](../images/unlogged.png)

- Shows rules that don't write to CloudWatch Logs
- **Pass rules without 'alert' keyword**: Cannot be tracked via CloudWatch
- **Drop/reject with 'noalert' keyword**: Logging explicitly suppressed
- May be actively processing traffic but won't show hits
- Excluded from health score calculations and unused detection
- Provides recommendations for enabling logging if needed

**10. Untracked Rules Tab**

![untracked](../images/untracked.png)

- Shows SIDs found in CloudWatch logs but not in your current file
- **Recently deleted/commented rules**: Still in logs during analysis timeframe
- **AWS default policy rules**: Alert/drop defaults not in your rule group
- Excluded from all analysis calculations
- Helps identify rules removed from file or applied by AWS policy

## AWS Managed Rule Group Analysis

![All Rules Analysis](../images/all_rules_analysis.png)

> **Complete firewall visibility** - analyze hit counts for ALL rules in your firewall policy, not just your custom rule groups!

When your AWS Network Firewall policy includes AWS managed rule groups (e.g., ThreatSignaturesPhishingActionOrder, MalwareDomainListActionOrder, BotNetCommandAndControlActionOrder), the analyzer can now include those managed rule SIDs alongside your custom rules - giving you a complete picture of your firewall's effectiveness.

**Adding Managed Rule Groups to Analysis:**
1. Open **Tools > Analyze Rule Usage**
2. Configure region, log group, and time range as usual
3. Click **"Browse Managed Rule Groups..."** in the new optional section
4. Browse all AWS managed rule groups available in your region
5. Check the managed rule groups attached to your firewall policy
6. Click **OK** - selected groups are fetched and SIDs extracted
7. Click **Analyze** - the analysis now includes both custom and managed SIDs

**Managed Rule Group Browser:**
- Multi-select checkbox interface for selecting multiple groups
- Displays rule count per group (e.g., ThreatSignaturesPhishing: 4,050 rules)
- Client-side search filtering by name
- Region inherited from the configuration dialog
- Selections remembered during the session for easy re-analysis

**New "All Rules" Tab (Tab 10):**
- Complete inventory of every rule (custom + managed) with hit counts
- Sortable columns: SID, Hits, Hits/Day, % Traffic, Last Hit, Source, Action, Message
- Filter by Source (custom file or specific managed rule group), Action, or Hits
- Color-coded: custom rules in black, managed rules in teal
- Export to text or HTML format

**Enhanced Summary Tab:**
- New "Analysis Scope" section showing custom rule count + managed rule group breakdown
- Per-group effectiveness summary: total rules, rules with hits, total hits
- Color legend explaining teal (managed) vs black (custom) distinction

**Search Tab Integration:**
- Searching for a managed rule SID shows the managed rule group name as the source

**Key Benefits:**
- **Complete Visibility**: See hit counts for ALL rules in your firewall policy
- **Managed Rule Group Effectiveness**: Determine which managed rule groups are actively triggering
- **Cost Optimization**: Identify managed rule groups with zero hits that could be removed to save capacity
- **Reduced Untracked Noise**: Managed SIDs no longer appear in the Untracked tab
- **No Additional CloudWatch Cost**: Same query runs - only post-processing is expanded
- **Persistent Cache**: Managed rule group data saved in `.stats` files for offline access

**Health Score:**
- Remains custom-rules-only to avoid distortion (users don't control managed rule content)
- Managed rule group effectiveness shown separately in the Summary tab

**IAM Permissions:**
- Requires `network-firewall:ListRuleGroups` and `network-firewall:DescribeRuleGroup` (read-only)
- Most users already have these from the Import feature

## Right-Click Quick Lookup

![right_click](../images/right_click.png)

After running analysis once, right-click any rule in the main table:
- **Context Menu**: "View CloudWatch Statistics"
- **Instant Results**: Shows cached stats without re-querying CloudWatch
- **Comprehensive Data**: Hits, percentage, last hit, rule age, category
- **Quick Refresh**: Option to re-run analysis if needed

## Deployment-Aware Intelligence

The analyzer integrates with your existing change tracking to provide **confidence-based recommendations**:

**With Change Tracking Enabled:**
- A rule's age counts from when its current version reached AWS, not from when you edited it. Change tracking records every edit and every successful export (Terraform, CloudFormation and AWS Direct Deploy), and the whole rule group is exported each time.
- The age is the number of days since the first export after the rule's last edit. A rule created on day 1 and first exported on day 15 is 0 days old on day 15.
- **Edited since the last export**: AWS still has the earlier version, so the age is that version's, and the Age column shows `(edited)` (for example `29 (edited)`).
- **Added after the last export**: the Age column shows **Not deployed** and the rule is listed under Recently Deployed, so it is never suggested for removal.
- **Unknown Age**: until an export is recorded. Turning change tracking off deletes the file's history, so after it is turned back on, ages start again from the next export. Turning on change tracking saves a starting snapshot of every rule in the file, so those rules get an age from the first export after that. A rule added by editing the `.suricata` file outside the app has no record and stays Unknown Age until it is edited in the app and exported.
- A Terraform or CloudFormation export counts from the day the file is exported; if you apply it later, the age includes the days before it was applied.
- Test exports (Export for testing) don't start a rule's age. When the analysis reads a test-mode deployment, it counts test exports instead.
- **Advanced Editor**: the change history records which rules the Advanced Editor added or changed (a renumbered rule counts as added), so those rules get an age the same way. It saves no rule snapshots, so its edits are not offered for rollback in the Rev dropdown.
- Rules from additional local files use their own `.history` files the same way.
- Separates recently deployed rules (less than the minimum days in production) from confirmed unused rules, and avoids recommending removal of rules still being tested

**Without Change Tracking:**
- All unused rules categorized as "Unknown Age"
- Recommends manual review before removal
- Still provides accurate hit counts and percentages

## Test-Mode Deployments

If you deployed a rule group exported with **Export for testing (no blocking)** (see [Test Mode in the Infrastructure Export reference](infrastructure_export.md#test-mode-no-blocking-works-with-all-export-formats)), open the same rules file and run the analysis as usual. Nothing needs to be switched on: test-mode log lines are recognized from their message (a `[TEST-...]` prefix or a `{tm:...}` tag at the end), per line. The analysis does not need to know when test mode was deployed.

**What changes in a test-mode analysis:**
- **Only test-mode activity counts for your file's rules.** Hits, last-hit times, percentages, categories and the health score come from test-mode lines only, even if the time range also covers a period when another version was deployed. The number of production hits left out is shown in the notice.
- **Other rules are counted as before** (selected AWS managed rule groups, additional local files, untracked SIDs), except that a SID with test-mode lines counts only those lines.
- **Actions come from your file.** A logged `[TEST-DROP]` line is an alert that did not block; the rule is shown with its own action, `drop`.
- **Reply-direction copies are folded into their rule.** For an IP-only rule, test mode adds a copy that matches the reply direction. Its hits are added to the rule it belongs to, so the count matches what production would log. The copies never appear as rows or as untracked SIDs. Hits on a copy of a rule that is not in the open file are reported in the notice and not counted.
- **Default drop emulation** log lines appear on the **Untracked** tab with their hits, hits per day, last hit and % of traffic, like a real default action's lines. The notice lists their SIDs. They do not start a test-mode analysis by themselves, because they can't be tied to one rule group.
- **Rules production would never reach appear as unused**, as in production.
- **The Categories tab** applies the same selection: category rules in your file count only their test-mode lines.
- **Editor links work as usual.** Rows are keyed by your file's SIDs.

**The test-mode notice** appears above the tabs, in the right-click **View CloudWatch Statistics** dialog, and at the top of every exported report (text and HTML). It says the rules did not block traffic and shows, where they apply:
- the test-mode activity period;
- the last test-mode export date (when change tracking is on and the file's history has one);
- the number of excluded production hits;
- the default drop emulation hits and SIDs, and that the emulation sees only the exported rule group;
- a suggestion to choose a custom range when test mode covers only part of the time range, because hits per day use the whole range;
- hits on copies of rules that are not in the open file, and hits from a newer test-mode export whose tag this version can't read (not counted).

**Unchanged for everyone else.** Without test-mode lines the analysis runs the same query as before and shows the same results with no notice. When the first query finds possible test-mode lines for your rules, one more query reads them.

**Limits:**
- A drop logs once per connection in test mode, while production may log it again on later packets, so drop-rule hit counts can be lower than a production analysis shows.
- A pass rule without the `alert` keyword doesn't log in production but does in test mode.
- A rule whose own message starts with `[TEST-` looks like test mode even in production.
- The analysis works in whole days, so a time range that includes a production period for the same rules leaves those hits out and reports how many.

## Key Features

**Efficient CloudWatch Querying:**
- **Server-Side Aggregation**: Processes millions of logs in AWS
- **Minimal Data Transfer**: Returns ~200KB for 10,000 rules
- **Two Queries**: Main SID aggregation query populates most tabs; a separate optimized category query powers the Categories tab
- **Cached Results**: Instant right-click lookups after initial analysis

**Smart Analysis:**
- **Unused Detection**: Set difference logic (100% accurate)
- **Percentage Calculations**: Shows each rule's share of total traffic
- **Hits Per Day**: Normalized metrics across time ranges
- **Broadness Detection**: Identifies rules handling excessive traffic

**Persistent Statistics:**
- **Save Button**: Save analysis results to `.stats` file for offline access
- **Auto-Load**: Statistics automatically loaded when opening rule files
- **Session Caching**: Loaded stats persist until new analysis run
- **Cached Prompt**: Shows "view cached or run new" dialog with saved data

**Export and Sharing:**
- **HTML Reports**: Professional formatted with color coding
- **Plain Text Reports**: Simple format for any text editor
- **Complete Data**: Includes all tabs and recommendations

## Real-World Benefits

**Capacity Optimization:**
```
Before: 10,150 rules consuming capacity
Analysis Results:
  - 275 confirmed unused rules (2.7%)
  - 89 low-frequency rules (<10 hits/30 days)

Actions Taken:
  - Removed 180 confirmed unused rules
  - Capacity freed: 1.8%
  - Monitoring remaining 95 for additional optimization
```

**Security Improvement:**
```
Effectiveness Tab Finding:
  - SID 100 handles 45% of total traffic
  - Rule: pass tcp $HOME_NET any -> any any (flow:established; ...)
  - Too broad - matches ALL established TCP

Recommendation:
  - Split into specific rules for known services
  - Improved security posture
  - Better visibility per service
```

**Shadow Rule Detection:**
```
Low-Frequency Tab Finding:
  - SID 5500: 3 hits in 30 days
  - Last hit: 18 days ago
  - Likely shadowed by earlier rule

Action:
  - Use Review Rules to find shadowing rule
  - Reorder or refine rules for better coverage
```

## Why This Is Invaluable

**Extending AWS Network Firewall Monitoring:**

This feature builds upon AWS Network Firewall's robust monitoring foundation by adding rule-level analytics:

**What This Feature Adds to Your AWS Monitoring:**
- **Data-Driven Decisions**: Remove rules confidently with evidence
- **Capacity Management**: Free up capacity by removing unused rules
- **Performance Insights**: Understand which rules do the heavy lifting
- **Security Validation**: Identify overly-broad rules needing refinement
- **Shadow Detection**: Find rules that may be blocked by earlier rules
- **Deployment Awareness**: Won't flag recently deployed rules as unused

## Use Cases

**Ongoing Optimization:**
- Run monthly to identify unused rules
- Monitor rule effectiveness over time
- Track impact of rule changes

**Pre-Deployment Validation:**
- Export the rule group with **Export for testing (no blocking)** and deploy it (see [Test-Mode Deployments](#test-mode-deployments))
- Deploy and run usage analysis
- Identify false positives before enforcing
- Export production version rule group IaC with confidence

**Capacity Planning:**
- Identify low-value rules for removal
- Make room for new rules without hitting 30,000 limit
- Prioritize most effective rules

**Security Audits:**
- Document which rules are actually protecting you
- Identify gaps in coverage
- Demonstrate compliance with usage data

## Technical Details

**CloudWatch Logs Insights Query:**
- Aggregates SID hit counts server-side
- Returns total hits and last hit timestamp per SID
- Efficient pagination for large rule groups (>10,000 rules)
- Typical query time: 10-60 seconds depending on time range

**Analysis Window:**
- 7 days: Fast analysis, recent trends
- 30 days: Balanced view (recommended default)
- 60 days: Longer-term patterns
- 90 days: Comprehensive historical view

**Privacy and Security:**
- **Read-Only**: Only queries logs, never modifies anything
- **Standard AWS Auth**: Uses same credentials as AWS CLI
- **No Stored Credentials**: Application never stores AWS credentials
- **Minimal Permissions**: Only CloudWatch Logs read access required

## Benefits Summary

- **Actionable Insights**: Priority-ranked recommendations with expected impact
- **Visual Analytics**: Health scores, charts, color-coded tables
- **Deep Visibility**: Understand your rule group performance
- **Cost Optimization**: Remove unnecessary rules, improve efficiency
- **Security Enhancement**: Identify and refine overly-broad rules
- **Time Savings**: Automated analysis vs. manual CloudWatch queries
- **Continuous Improvement**: Regular monitoring for ongoing optimization

> This feature complements the AWS Network Firewall [**Monitoring and Observability**](https://docs.aws.amazon.com/network-firewall/latest/developerguide/nwfw-using-dashboard.html) dashboard by providing insights into your Network Firewall's rule behavior vs. traffic behavior.
