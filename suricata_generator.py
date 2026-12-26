import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
import re
import os
import ipaddress
from typing import List, Dict, Optional, Tuple
import urllib.request
import urllib.error

from src.core.suricata_rule import SuricataRule
from src.analysis.rule_analyzer import RuleAnalyzer
from src.managers.file_manager import FileManager
from src.managers import test_mode_export
from src.managers.test_mode_export import convert_for_test_mode
from src.managers import rule_group_capacity
from src.importers.domain_importer import DomainImporter
from src.importers.stateful_rule_importer import StatefulRuleImporter
from src.importers.palo_alto_importer import PaloAltoImporter
from src.importers.squid_importer import SquidImporter
from src.managers.search_manager import SearchManager
from src.gui.ui_manager import UIManager
from src.analysis.flow_tester import FlowTester
from src.core.rule_filter import RuleFilter
from src.managers.template_manager import TemplateManager
from src.analysis.rule_usage_analyzer import RuleUsageAnalyzer, HAS_BOTO3
from src.aws.aws_session_manager import AWSSessionManager
from src.core.constants import SuricataConstants, classify_reference_arn
from src.core.sid_generator import suggest_next_sid
from src.core.version import get_main_version, get_analyzer_version, get_flow_tester_version, get_palo_alto_importer_version, get_mrg_version, get_squid_converter_version
from src.core.security_validator import security_validator, validate_rule_input, validate_file_operation
from src.gui.ai_assistant_panel import AIAssistantPanel, HAS_BOTO3 as HAS_BOTO3_AI

# Managed Rule Group (MRG) module - conditional import
try:
    from src.mrg import MRG_VERSION
    HAS_BOTO3_MRG = True
except ImportError:
    HAS_BOTO3_MRG = False

# The AWS Network Firewall `reject` allowlist (REJECT_CAPABLE_PROTOCOLS) and the
# is_reject_allowed() predicate live in src/core/aws_rule_constraints.py (shared
# with the Rule Analyzer). Re-exported here so existing imports keep working.
from src.core.aws_rule_constraints import (  # noqa: E402
    REJECT_CAPABLE_PROTOCOLS,
    is_reject_allowed,
)

# Header protocols on which AWS Network Firewall accepts the AWS category
# keywords, plus the helper, live in src/core/category_protocols.py (shared with
# the Insert Category UI). Re-exported here so existing imports keep working.
from src.core.category_protocols import (  # noqa: E402
    AWS_CATEGORY_ALLOWED_PROTOCOLS,
    is_category_protocol_allowed,
)

# Shared rule-validation module (also used by the Advanced Editor). Note:
# src/agent/rule_validator.py defines an unrelated RuleValidator; this module
# does not import it, so the name below always refers to the shared validator.
# Keyword data comes from load_keywords_data() (cached at module level). The
# variables source for both the rule-local and group APIs is self.variables,
# the app's {name: definition} dict -- no separate state is kept.
from src.analysis.rule_validator import (  # noqa: E402
    Finding,
    RULE_MAX_BYTES,
    RULE_WARN_BYTES,
    RuleValidator,
    load_keywords_data,
    make_finding,
    measure_rule_bytes,
)
from src.analysis.rule_validation_messages import (  # noqa: E402
    render_rule_length_warning,
    render_terse,
    render_verbose,
)


def _rule_keywords_data():
    """Return the parsed data/content_keywords.json (cached), or None if unavailable."""
    return load_keywords_data()


def first_rule_validation_error(action, protocol, src_net, src_port, direction,
                                dst_net, dst_port, message, content,
                                variables, keywords_data) -> Optional[Finding]:
    """Return the first rule-local ERROR finding for the given editor values, or None.

    Pure (no Tk): builds a throwaway SuricataRule from the values exactly as the
    main editor's save paths do (sid/rev are placeholders and are not validated
    here) and validates ``rule.to_string()`` -- the text that will be saved --
    with the shared validator's ``errors_for_rule``. Unknown keywords and group
    conditions (undefined variables, duplicate SIDs, flowbits) never produce a
    result here.
    """
    rule = SuricataRule(
        action=action,
        protocol=protocol,
        src_net=src_net,
        src_port=src_port,
        dst_net=dst_net,
        dst_port=dst_port,
        message=message,
        content=content,
        sid=SuricataConstants.SID_MIN,
        direction=direction,
        rev=1,
    )
    validator = RuleValidator(keywords_data, variables)
    errors = validator.errors_for_rule(rule.to_string())
    return errors[0] if errors else None


def paste_validation_comment(validator, parsed_rule, corrected_line) -> Optional[str]:
    """Return the paste comment-out text for a parsed rule, or None if it is clean.

    Pure (no Tk): runs the shared validator's rule-local ``errors_for_rule`` on
    ``parsed_rule.to_string()`` (the text that will be inserted). On any ERROR,
    returns ``# [VALIDATION ERROR: {terse message}] {corrected_line}`` using the
    first finding. Unknown keywords, warnings, and group conditions never
    produce a comment (errors_for_rule returns rule-local ERRORs only).
    """
    findings = validator.errors_for_rule(parsed_rule.to_string())
    if not findings:
        return None
    terse = render_terse(findings[0])
    return f"# [VALIDATION ERROR: {terse}] {corrected_line}"


class SuricataRuleGenerator:
    """Main application class for the Suricata Rule Generator GUI"""
    def __init__(self):
        # Initialize main window
        self.root = tk.Tk()
        
        # macOS fix: Disable transient() globally to prevent child windows from
        # disappearing when dragged to another monitor. On macOS, transient()
        # constrains child windows to the parent's screen space, which causes
        # windows to vanish on multi-monitor setups. This does not affect Windows/Linux.
        import platform
        if platform.system() == 'Darwin':
            tk.Toplevel.transient = lambda self, parent=None: None
        
        self.root.title("Suricata Rule Generator for AWS Network Firewall")
        self.root.geometry("1220x900")

        # macOS dark mode theme fix — ensure readable colors regardless of system theme
        self._apply_theme_colors()
        
        # Application state variables
        self.rules: List[SuricataRule] = []  # List of all rules
        self.current_file = None  # Currently opened file path
        self.modified = False  # Track if changes need saving
        self.selected_rule_index = None  # Index of currently selected rule
        self.undo_state = None  # Previous state for undo functionality
        self.placeholder_item = None  # Placeholder row for new rule insertion
        self.variables = {}  # Dictionary to store network variables
        self.tags = {}  # Dictionary to store AWS tags
        self._external_net_mismatch_warning = False  # Warning flag for $EXTERNAL_NET mismatch
        self.clipboard = []  # Clipboard for copy/paste functionality
        self.has_header = False  # Whether file has our header
        self.created_timestamp = None  # Original creation timestamp
        self.tracking_enabled = False  # Whether change tracking is enabled
        self.pending_history = []  # Pending history entries to write on save
        self.rule_guids = {}  # {sid: guid} mapping for active rules with GUID-based tracking
        # Session-only SID override anchor. Normally None -> SIDs are suggested
        # using the date-based scheme. When the user manually overrides a
        # suggested SID while adding a rule, this is set to that value and
        # subsequent interactive suggestions become anchor+1 (advancing each
        # time). Reset to None on any new-file operation (New/Open/import-as-new).
        self.sid_override_anchor = None
        self._last_suggested_sid = None  # The SID we most recently suggested (to detect overrides)
        self.config_file = self.get_safe_config_path()  # User config file
        self.aws_session = AWSSessionManager()  # AWS session manager with profile support
        self.rule_analyzer = RuleAnalyzer()  # Rule analysis engine
        self.file_manager = FileManager()  # File operations manager
        self.domain_importer = DomainImporter(self)  # Domain import functionality
        self.stateful_rule_importer = StatefulRuleImporter(self)  # Stateful rule group import functionality
        self.palo_alto_importer = PaloAltoImporter(self)  # Palo Alto configuration import functionality
        self.squid_importer = SquidImporter(self)  # Squid configuration import (converter loaded on first use)
        
        # Import domain_list_importer after domain_importer is initialized
        from src.importers.domain_list_importer import DomainListImporter
        self.domain_list_importer = DomainListImporter(self)  # AWS Domain List import functionality
        self.search_manager = SearchManager(self)  # Search functionality manager
        self.ui_manager = UIManager(self)  # UI components manager
        self.rule_filter = RuleFilter()  # Rule filtering manager
        self.template_manager = TemplateManager()  # Template management for rule generation
        self.usage_analyzer = RuleUsageAnalyzer(debug_force_pagination=False)  # Rule usage analyzer for CloudWatch integration
        
        # Traffic Analysis & VPC Endpoints (optional - requires boto3, intervaltree, requests)
        try:
            from src.aws.traffic_analyzer_ui import TrafficAnalyzerUI
            self.traffic_analyzer_ui = TrafficAnalyzerUI(self)
        except ImportError:
            self.traffic_analyzer_ui = None  # Dependencies not installed
        
        # Container Association Manager (optional - requires boto3)
        try:
            from src.aws.container_association_manager import (
                ContainerAssociationManager, HAS_BOTO3 as _HAS_CAM_BOTO3)
            self.container_association_manager = (
                ContainerAssociationManager(self) if _HAS_CAM_BOTO3 else None)
        except ImportError:
            self.container_association_manager = None
        
        # AI Rule Assistant panel (optional - requires boto3)
        self.ai_panel = None
        
        # MRG (Managed Rule Group) window tracking set
        self._mrg_windows = set()
        
        # Load user configuration
        self.load_config()
        
        # Build the user interface
        self.ui_manager.setup_ui()
        
        # Add default tags when program first opens (blank canvas)
        self.add_default_tags()
        
        # Always start with blank canvas - don't auto-load default rules or create headers
        self.refresh_table()
        self.ui_manager.show_rule_editor()
        self.set_default_editor_values()
        self.add_placeholder_row()  # Show placeholder by default
        
        # Refresh tags table to show default tags on initial load
        self.refresh_tags_table()

    def _apply_theme_colors(self):
        """Apply theme colors that work on both macOS dark mode and Windows/Linux.
        
        Detects macOS dark mode and sets explicit foreground/background colors
        on ttk widgets so text is always readable.
        """
        import platform
        import subprocess
        
        is_dark = False
        if platform.system() == 'Darwin':
            try:
                result = subprocess.run(
                    ['defaults', 'read', '-g', 'AppleInterfaceStyle'],
                    capture_output=True, text=True
                )
                is_dark = 'Dark' in result.stdout
            except Exception:
                pass
        
        if is_dark:
            style = ttk.Style()
            # Treeview (rule tables, analysis results)
            style.configure("Treeview",
                background="#2d2d2d",
                foreground="#ffffff",
                fieldbackground="#2d2d2d",
                selectbackground="#ff9900",
                selectforeground="#000000",
            )
            style.configure("Treeview.Heading",
                background="#3d3d3d",
                foreground="#ffffff",
            )
            style.map("Treeview",
                background=[("selected", "#ff9900")],
                foreground=[("selected", "#000000")],
            )
            # Store colors for child windows to use
            self._theme_colors = {
                'bg': '#1e1e1e', 'fg': '#ffffff',
                'field_bg': '#2d2d2d', 'heading_bg': '#3d3d3d',
                'select_bg': '#ff9900', 'select_fg': '#000000',
                'is_dark': True,
            }
        else:
            self._theme_colors = {
                'bg': '#ffffff', 'fg': '#000000',
                'field_bg': '#ffffff', 'heading_bg': '#e0e0e0',
                'select_bg': '#0078d4', 'select_fg': '#ffffff',
                'is_dark': False,
            }
    
    def auto_detect_variables(self):
        """Auto-detect variables from current rules and populate Variables tab
        
        Scans all rules for network variables (starting with $ or @) and adds them
        to the variables dictionary with sensible defaults. HOME_NET gets RFC1918
        private address space by default. $EXTERNAL_NET is ignored as it's implicitly
        defined by AWS Network Firewall as the inverse of $HOME_NET.
        
        Also removes variables that are no longer used in any rules.
        """
        detected_vars = set()
        
        # PHASE 1: Scan all rules to detect which variables are actually being used
        # This ensures we only create/maintain variables that are referenced in the ruleset
        for rule in self.rules:
            # Skip non-rule lines (comments and blank lines don't have network/port fields)
            if getattr(rule, 'is_comment', False) or getattr(rule, 'is_blank', False):
                continue
            
            # Check network fields for variable references ($HOME_NET, @ALLOW_LIST, etc.)
            if rule.src_net.startswith(('$', '@')):
                detected_vars.add(rule.src_net)
            if rule.dst_net.startswith(('$', '@')):
                detected_vars.add(rule.dst_net)
            
            # Check port fields for variable references ($WEB_PORTS, etc.)
            # Note: @ variables not allowed for ports per AWS Network Firewall requirements
            if rule.src_port.startswith(('$', '@')):
                detected_vars.add(rule.src_port)
            if rule.dst_port.startswith(('$', '@')):
                detected_vars.add(rule.dst_port)
        
        # Keep $EXTERNAL_NET in detected_vars if it's used, so we can define it properly
        # detected_vars.discard('$EXTERNAL_NET')  # Don't discard - we'll handle it below
        
        # PHASE 2: Clean up unused variables (but preserve variables with definitions)
        # Remove variables that are:
        # 1. Not used in any rules AND
        # 2. Have no definition (empty or whitespace only)
        # Keep variables that have definitions even if not currently used (user may add them soon)
        # Always keep $EXTERNAL_NET and $HOME_NET (core variables)
        current_vars = list(self.variables.keys())  # Copy keys since we're modifying dict
        for var in current_vars:
            if var not in detected_vars and var not in ['$EXTERNAL_NET', '$HOME_NET']:
                # Extract definition (handle both new dict format and legacy string format)
                var_def = self.variables[var].get("definition", "") if isinstance(self.variables[var], dict) else self.variables[var]
                if not var_def.strip():
                    # Variable is unused and has no definition - safe to remove
                    del self.variables[var]
                # If variable has a definition, keep it even if not currently used in rules
        
        # Determine the file-level type to assign to any NEW @ variables detected
        # in this pass, based on the CURRENT variables (existing @ vars) so all
        # newly-created @ vars inherit the same type consistently:
        #   - container if the file already contains a stored-container @ var
        #   - reference if the file already contains any @ var (stored-reference/untyped)
        #   - reference by default when there are no @ vars yet (preserves behavior)
        # Container associations get no default value (R16.4) - only a type marker.
        active_mode = self.file_manager.active_reference_mode(self.variables)
        new_at_type = "container" if active_mode == "container" else "reference"

        # PHASE 3: Create new variables with sensible defaults
        # For each detected variable that doesn't exist yet, create it with appropriate defaults
        for var in detected_vars:
            if var not in self.variables:
                if var == '$HOME_NET':
                    # Default to RFC1918 private address space
                    # AWS Network Firewall requires brackets for multiple CIDRs
                    self.variables[var] = {
                        "definition": "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]",
                        "description": ""
                    }
                elif var == '$EXTERNAL_NET':
                    # Will be auto-defined in Phase 4 based on $HOME_NET
                    # This ensures $EXTERNAL_NET is always the inverse of $HOME_NET
                    pass
                elif var.startswith('@'):
                    # New @ reference variable - create with empty definition (no
                    # auto-populated default, even for containers per R16.4) and
                    # tag it with the file-level type determined above (R12.2-12.4).
                    self.variables[var] = {
                        "definition": "",
                        "description": "",
                        "type": new_at_type
                    }
                else:
                    # Unknown $ variable - create with empty definition for user to fill in
                    self.variables[var] = {
                        "definition": "",
                        "description": ""
                    }
        
        # PHASE 4: Auto-define $EXTERNAL_NET as the inverse of $HOME_NET
        # AWS Network Firewall best practice: $EXTERNAL_NET should be the negation of $HOME_NET
        # This prevents policy conflicts where rules for $HOME_NET and $EXTERNAL_NET overlap
        # Example: If $HOME_NET=[10.0.0.0/8,172.16.0.0/12], then $EXTERNAL_NET=[!10.0.0.0/8,!172.16.0.0/12]
        if '$HOME_NET' in self.variables:
            # Extract $HOME_NET definition (handle both new dict format and legacy string format)
            home_net_data = self.variables['$HOME_NET']
            if isinstance(home_net_data, dict):
                home_net_def = home_net_data.get("definition", "")
            else:
                home_net_def = home_net_data
            
            if home_net_def.strip():
                # Generate the expected $EXTERNAL_NET as negation of $HOME_NET
                expected_external_net_def = self._negate_cidr_list(home_net_def)

                # Check if $EXTERNAL_NET already exists with a non-empty definition
                existing_ext_data = self.variables.get('$EXTERNAL_NET')
                existing_ext_def = ''
                if existing_ext_data:
                    if isinstance(existing_ext_data, dict):
                        existing_ext_def = existing_ext_data.get("definition", "")
                    else:
                        existing_ext_def = existing_ext_data

                if not existing_ext_def.strip():
                    # No existing definition — auto-set as negation
                    self.variables['$EXTERNAL_NET'] = {
                        "definition": expected_external_net_def,
                        "description": "Auto-defined as negation of $HOME_NET"
                    }
                    self._external_net_mismatch_warning = False
                else:
                    # Existing definition — check if it matches expected negation
                    if existing_ext_def.strip() == expected_external_net_def.strip():
                        self._external_net_mismatch_warning = False
                    else:
                        # Mismatch: user set a custom $EXTERNAL_NET that differs from negation
                        self._external_net_mismatch_warning = True
                        # Clear the auto-defined description since it's no longer accurate
                        if isinstance(self.variables.get('$EXTERNAL_NET'), dict):
                            if self.variables['$EXTERNAL_NET'].get('description') == 'Auto-defined as negation of $HOME_NET':
                                self.variables['$EXTERNAL_NET']['description'] = ''
            else:
                self._external_net_mismatch_warning = False
        else:
            self._external_net_mismatch_warning = False
        
        # Refresh variables table display
        self.refresh_variables_table()
    
    def _negate_cidr_list(self, cidr_list: str) -> str:
        """Negate a CIDR list to create the inverse definition
        
        Converts $HOME_NET CIDRs to their negation for $EXTERNAL_NET.
        Examples:
        - "10.0.0.0/8" -> "!10.0.0.0/8"
        - "[10.0.0.0/8,172.16.0.0/12]" -> "[!10.0.0.0/8,!172.16.0.0/12]"
        
        Args:
            cidr_list: CIDR specification string
            
        Returns:
            Negated CIDR specification string
        """
        cidr_list = cidr_list.strip()
        
        # Handle bracketed lists
        if cidr_list.startswith('[') and cidr_list.endswith(']'):
            # Extract inner content
            inner_content = cidr_list[1:-1]
            # Split by comma and negate each CIDR
            cidrs = [cidr.strip() for cidr in inner_content.split(',')]
            negated_cidrs = []
            for cidr in cidrs:
                if cidr and not cidr.startswith('!'):
                    negated_cidrs.append(f'!{cidr}')
                else:
                    # Already negated or empty, keep as is
                    negated_cidrs.append(cidr)
            return f"[{','.join(negated_cidrs)}]"
        else:
            # Single CIDR - just prepend with !
            if not cidr_list.startswith('!'):
                return f'!{cidr_list}'
            else:
                return cidr_list
    
    def _on_home_net_changed(self):
        """Auto-update $EXTERNAL_NET when $HOME_NET is modified.
        
        Only updates $EXTERNAL_NET if it's currently tracking $HOME_NET
        (i.e., the mismatch warning is not active). If the user has
        customized $EXTERNAL_NET, it's left unchanged.
        """
        if self._external_net_mismatch_warning:
            # User has a custom $EXTERNAL_NET — don't overwrite it
            return
        
        home_net_data = self.variables.get('$HOME_NET')
        if not home_net_data:
            return
        
        if isinstance(home_net_data, dict):
            home_net_def = home_net_data.get('definition', '')
        else:
            home_net_def = home_net_data
        
        if home_net_def.strip():
            negated = self._negate_cidr_list(home_net_def)
            self.variables['$EXTERNAL_NET'] = {
                'definition': negated,
                'description': 'Auto-defined as negation of $HOME_NET'
            }
    
    def refresh_variables_table(self):
        """Refresh the variables table display"""
        # Clear existing items
        for item in self.variables_tree.get_children():
            self.variables_tree.delete(item)
        
        # Configure grey tag for $EXTERNAL_NET
        self.variables_tree.tag_configure("external_net", foreground="#808080")
        # Configure yellow warning tag for $EXTERNAL_NET mismatch
        self.variables_tree.tag_configure("ext_net_warning", background="#FFFACD")
        
        # Analyze variable usage to determine correct types
        variable_usage = self.file_manager.analyze_variable_usage(self.rules)
        
        # Add variables to table with usage-based type detection
        for var, var_data in sorted(self.variables.items()):
            var_type = self.file_manager.get_variable_type_from_usage(var, variable_usage, self.variables)
            
            # Extract definition and description from new dict format (with backward compatibility)
            if isinstance(var_data, dict):
                definition = var_data.get("definition", "")
                description = var_data.get("description", "")
            else:
                # Legacy format: string value (backward compatibility)
                definition = var_data
                description = ""
            
            # If variable has a definition but shows as "IP Set", check if it's actually a port definition
            if var_type == "IP Set" and definition and var.startswith('$'):
                # Try to infer if this is actually a port set by checking the definition format
                if self.ui_manager._looks_like_port_definition(definition):
                    var_type = "Port Set"
            
            if var == '$EXTERNAL_NET':
                # Determine tags based on warning state
                if self._external_net_mismatch_warning:
                    row_tags = ("ext_net_warning",)
                else:
                    row_tags = ("external_net",)

                if definition.strip():
                    item = self.variables_tree.insert("", tk.END, values=(var, var_type, definition, description), tags=row_tags)
                else:
                    display_definition = "(auto-defined by AWS Network Firewall)"
                    auto_description = "Automatically managed by AWS"
                    item = self.variables_tree.insert("", tk.END, values=(var, var_type, display_definition, auto_description), tags=row_tags)
            else:
                item = self.variables_tree.insert("", tk.END, values=(var, var_type, definition, description))

        # Keep the Add Reference / Add Container button states in sync with the
        # Reference_Exclusivity_Rule after every table refresh (R4).
        self.update_reference_button_states()

    def update_reference_button_states(self):
        """Enable/disable the two @-style Add buttons per the Reference_Exclusivity_Rule.

        AWS requires a rule group's IPSet references to be either all traditional
        references or all container associations, never a mix (R4). This method
        greys out the button that would introduce the opposite type:

        - Reference @ variable(s) present -> disable "Add Container Association"
        - Container @ variable(s) present -> disable "Add Reference"
        - Neither present -> enable both

        A disabled button gets an explanatory tooltip describing why (R4.5).
        Called after add/edit/delete, file open, import, New File, and Advanced
        Editor sync. Guarded so early calls (before the buttons exist) are no-ops.
        """
        add_reference_btn = getattr(self, 'add_reference_btn', None)
        add_container_btn = getattr(self, 'add_container_btn', None)
        if add_reference_btn is None or add_container_btn is None:
            return

        try:
            mode = self.file_manager.active_reference_mode(self.variables)

            reference_disabled_hint = (
                "Disabled: this file already uses container associations. "
                "AWS requires a rule group's references to be all container "
                "associations or all traditional references, not a mix. Delete "
                "the container association variables to re-enable this."
            )
            container_disabled_hint = (
                "Disabled: this file already uses traditional references. "
                "AWS requires a rule group's references to be all container "
                "associations or all traditional references, not a mix. Delete "
                "the reference variables to re-enable this."
            )

            if mode == "container":
                # Containers present -> only allow adding more containers.
                add_reference_btn.config(state="disabled")
                add_container_btn.config(state="normal")
                self._set_reference_button_tooltip(add_reference_btn, reference_disabled_hint)
                self._set_reference_button_tooltip(add_container_btn, None)
            elif mode == "reference":
                # References present -> only allow adding more references.
                add_reference_btn.config(state="normal")
                add_container_btn.config(state="disabled")
                self._set_reference_button_tooltip(add_reference_btn, None)
                self._set_reference_button_tooltip(add_container_btn, container_disabled_hint)
            else:
                # Neither type present -> both enabled (e.g. New File).
                add_reference_btn.config(state="normal")
                add_container_btn.config(state="normal")
                self._set_reference_button_tooltip(add_reference_btn, None)
                self._set_reference_button_tooltip(add_container_btn, None)
        except Exception:
            # Never let button-state bookkeeping break a refresh.
            pass

    def _set_reference_button_tooltip(self, widget, text):
        """Attach or remove a hover tooltip explaining why an Add button is disabled.

        A lightweight tooltip consistent with the existing tkinter tooltip
        patterns in this project. Passing text=None removes any existing
        tooltip so an enabled button shows no hint.
        """
        # Remove any previously attached tooltip bindings/state.
        existing = getattr(widget, '_ref_tooltip_state', None)
        if existing is not None:
            try:
                widget.unbind('<Enter>', existing.get('enter_id'))
                widget.unbind('<Leave>', existing.get('leave_id'))
            except Exception:
                pass
            window = existing.get('window')
            if window is not None:
                try:
                    if window.winfo_exists():
                        window.destroy()
                except Exception:
                    pass
            widget._ref_tooltip_state = None

        if not text:
            return

        state = {'window': None, 'enter_id': None, 'leave_id': None}

        def show(event):
            if state['window'] is not None:
                return
            try:
                tip = tk.Toplevel(widget)
                tip.wm_overrideredirect(True)
                tip.wm_geometry(f"+{event.x_root + 10}+{event.y_root + 10}")
                label = tk.Label(
                    tip, text=text, background="lightyellow", relief="solid",
                    borderwidth=1, font=("TkDefaultFont", 9), justify=tk.LEFT,
                    wraplength=320
                )
                label.pack()
                state['window'] = tip
            except Exception:
                state['window'] = None

        def hide(event=None):
            window = state['window']
            if window is not None:
                try:
                    if window.winfo_exists():
                        window.destroy()
                except Exception:
                    pass
                state['window'] = None

        state['enter_id'] = widget.bind('<Enter>', show, add='+')
        state['leave_id'] = widget.bind('<Leave>', hide, add='+')
        widget._ref_tooltip_state = state

    def refresh_tags_table(self):
        """Refresh the AWS tags table display"""
        # Safety check: Only refresh if tags_tree exists (UI has been initialized)
        if not hasattr(self, 'tags_tree'):
            return
        
        # Clear existing items
        for item in self.tags_tree.get_children():
            self.tags_tree.delete(item)
        
        # Populate with current tags (sorted by key)
        for key in sorted(self.tags.keys()):
            value = self.tags[key]
            self.tags_tree.insert("", tk.END, values=(key, value))
    
    def get_variable_type(self, var_name):
        """Determine variable type based on usage context"""
        # Use the file manager's sophisticated type detection
        variable_usage = self.file_manager.analyze_variable_usage(self.rules)
        return self.file_manager.get_variable_type_from_usage(var_name, variable_usage)
    
    
    def validate_cidr_list(self, cidr_list):
        """Validate CIDR list with bracket requirement for multiple values
        
        AWS Network Firewall requires brackets for multiple CIDR blocks.
        Accepts formats like: 
        - Single CIDR: 192.168.1.0/24
        - Multiple CIDRs: [192.168.1.0/24,192.168.2.0/24]
        - With negation: [192.168.1.0/24,!172.16.0.0/12]
        
        Args:
            cidr_list: CIDR specification string
        
        Returns:
            bool: True if format and CIDR blocks are valid
        """
        if not cidr_list.strip():
            return True  # Empty is valid
        
        cidr_spec = cidr_list.strip()
        
        # Check if contains comma (multiple values)
        if ',' in cidr_spec:
            # Multiple values MUST be enclosed in brackets
            if not (cidr_spec.startswith('[') and cidr_spec.endswith(']')):
                return False  # Multiple CIDRs require brackets
            # Remove brackets and validate contents
            inner_content = cidr_spec[1:-1].strip()
            cidrs = [cidr.strip() for cidr in inner_content.split(',')]
        elif cidr_spec.startswith('[') and cidr_spec.endswith(']'):
            # Bracketed single value is also valid
            inner_content = cidr_spec[1:-1].strip()
            cidrs = [inner_content]
        else:
            # Single CIDR without brackets
            cidrs = [cidr_spec]
        
        # Validate each CIDR block
        for cidr in cidrs:
            if not cidr:
                return False  # Empty CIDR not valid
            if cidr.startswith('!'):
                cidr = cidr[1:]  # Remove negation for validation
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                return False
        return True
    
    def validate_port_list(self, port_list):
        """Validate comma-separated port list with support for ranges and negation
        
        Suricata requires port ranges and complex port specifications to be enclosed in brackets.
        Accepts formats like: 80, [443,8080:8090], [80:100,!85], any, $WEB_PORTS
        
        Args:
            port_list: Port specification string
        
        Returns:
            bool: True if all port specifications are valid
        """
        if not port_list.strip():
            return True  # Empty is valid
        
        port_spec = port_list.strip()
        
        # Handle 'any' keyword
        if port_spec.lower() == 'any':
            return True  # 'any' is always valid
        
        # Handle port variables starting with $ (only $ variables allowed for ports)
        if port_spec.startswith('$'):
            # Check for double prefix ($$) which is invalid
            if port_spec.startswith('$$'):
                return False
            # Valid variable format: $ followed by alphanumeric/underscore characters
            if len(port_spec) > 1 and port_spec[1:].replace('_', '').isalnum():
                return True
            else:
                return False
        
        # Reject @ variables for ports (AWS Network Firewall requirement)
        if port_spec.startswith('@'):
            return False  # @REFERENCE variables not allowed for ports
        
        # Check if this is a bracketed specification
        if port_spec.startswith('[') and port_spec.endswith(']'):
            # Remove brackets and validate the contents
            inner_content = port_spec[1:-1].strip()
            return self._validate_bracketed_port_content(inner_content)
        
        # Check if this is a single port number (allowed without brackets)
        try:
            port_num = int(port_spec)
            return 1 <= port_num <= 65535
        except ValueError:
            pass
        
        # Check if this is a single negated port (e.g., !22) — valid without brackets
        if port_spec.startswith('!') and len(port_spec) > 1:
            try:
                port_num = int(port_spec[1:])
                return 1 <= port_num <= 65535
            except ValueError:
                pass
        
        # Check if this contains range operators or commas (requires brackets)
        if ':' in port_spec or ',' in port_spec:
            return False  # Ranges and complex specs require brackets
        
        # If we get here, it's an invalid specification
        return False
    
    def _validate_bracketed_port_content(self, content):
        """Validate the content inside port brackets
        
        Args:
            content: The content inside the brackets
            
        Returns:
            bool: True if the bracketed content is valid
        """
        if not content.strip():
            return False  # Empty brackets not valid
        
        # Split by commas to handle multiple port specs
        port_specs = [spec.strip() for spec in content.split(',')]
        
        for spec in port_specs:
            if not spec:
                continue  # Skip empty specs
            
            # Handle negation
            if spec.startswith('!'):
                spec = spec[1:].strip()
                if not spec:
                    return False  # Empty negation not valid
                
                # Check if negated spec is 'any'
                if spec.lower() == 'any':
                    continue  # !any is valid
                
                # Check if negated spec is a variable (only $ allowed)
                if spec.startswith('$'):
                    # Validate variable format
                    if spec.startswith('$$'):
                        return False  # Double $$ prefix invalid
                    if len(spec) > 1 and spec[1:].replace('_', '').isalnum():
                        continue  # !$VARIABLE is valid
                    else:
                        return False  # Invalid variable format
                if spec.startswith('@'):
                    return False  # !@VARIABLE not allowed for ports
            
            # Handle 'any' keyword
            if spec.lower() == 'any':
                continue
            
            # Handle variables (only $ allowed)
            if spec.startswith('$'):
                # Validate variable format
                if spec.startswith('$$'):
                    return False  # Double $$ prefix invalid
                if len(spec) > 1 and spec[1:].replace('_', '').isalnum():
                    continue  # $VARIABLE is valid
                else:
                    return False  # Invalid variable format
            if spec.startswith('@'):
                return False  # @ variables not allowed for ports
            
            # Handle port ranges (e.g., 8080:8090)
            if ':' in spec:
                try:
                    start, end = spec.split(':', 1)
                    start_port = int(start.strip())
                    end_port = int(end.strip())
                    if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535 and start_port <= end_port):
                        return False
                except ValueError:
                    return False
            else:
                # Single port validation
                try:
                    port_num = int(spec)
                    if not (1 <= port_num <= 65535):
                        return False
                except ValueError:
                    return False
        
        return True
    
    
    
    def calculate_rule_statistics(self, actual_rules=None):
        """Calculate comprehensive rule statistics for colored status bar display
        
        Analyzes all rules to provide real-time statistics including:
        - Action counts (pass, drop, reject, alert) for colored labels
        - SID range (min/max) for capacity planning
        - Undefined variables count for configuration warnings
        - Protocol distribution for rule composition analysis
        - Unique reference sets count for IP Set References tracking
        
        Args:
            actual_rules: Pre-filtered list of actual rules (optional)
        
        Returns:
            dict: Comprehensive statistics dictionary with nested categories
        """
        stats = {
            'actions': {'pass': 0, 'drop': 0, 'reject': 0, 'alert': 0},
            'protocols': {'dcerpc': 0, 'dhcp': 0, 'dns': 0, 'ftp': 0, 'http': 0, 'http2': 0, 'icmp': 0, 'ikev2': 0, 'imap': 0, 'ip': 0, 'krb5': 0, 'msn': 0, 'ntp': 0, 'quic': 0, 'smb': 0, 'smtp': 0, 'ssh': 0, 'tcp': 0, 'tftp': 0, 'tls': 0, 'udp': 0, 'other': 0},
            'sid_range': {'min': None, 'max': None},
            'undefined_vars': 0,
            'reference_sets': 0
        }
        stats = {
            'actions': {'pass': 0, 'drop': 0, 'reject': 0, 'alert': 0},
            'protocols': {protocol: 0 for protocol in SuricataConstants.SUPPORTED_PROTOCOLS},
            'sid_range': {'min': None, 'max': None},
            'undefined_vars': 0,
            'reference_sets': 0,
            'container_associations': 0,
            'reference_mode': 'none'
        }
        stats['protocols']['other'] = 0  # Add 'other' category for unsupported protocols
        
        sids = []
        used_vars = set()
        
        # Use provided actual_rules or filter if not provided
        rules_to_analyze = actual_rules if actual_rules is not None else [r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        for rule in rules_to_analyze:
                # Action counts
                action = rule.action.lower()
                if action in stats['actions']:
                    stats['actions'][action] += 1
                
                # Protocol counts
                protocol = rule.protocol.lower()
                if protocol in stats['protocols']:
                    stats['protocols'][protocol] += 1
                else:
                    stats['protocols']['other'] += 1
                
                # SID tracking
                sids.append(rule.sid)
                
                # Variable usage
                if rule.src_net.startswith(('$', '@')):
                    used_vars.add(rule.src_net)
                if rule.dst_net.startswith(('$', '@')):
                    used_vars.add(rule.dst_net)
                if rule.src_port.startswith(('$', '@')):
                    used_vars.add(rule.src_port)
                if rule.dst_port.startswith(('$', '@')):
                    used_vars.add(rule.dst_port)
        
        # Calculate SID range
        if sids:
            stats['sid_range']['min'] = min(sids)
            stats['sid_range']['max'] = max(sids)
        
        # Count undefined variables (exclude $EXTERNAL_NET as it's implicitly defined by AWS Network Firewall)
        undefined_vars = []
        for var in used_vars:
            if var not in self.variables:
                undefined_vars.append(var)
            else:
                # Handle both old string format and new dict format for backward compatibility
                var_data = self.variables[var]
                if isinstance(var_data, dict):
                    var_def = var_data.get("definition", "")
                else:
                    var_def = var_data
                if not var_def.strip():
                    undefined_vars.append(var)
        undefined_vars = [var for var in undefined_vars if var != '$EXTERNAL_NET']
        stats['undefined_vars'] = len(undefined_vars)
        
        # Count @ variables split by type. Container associations and
        # traditional references have separate AWS limits (30 vs 5) and are
        # mutually exclusive within a rule group. 'reference_sets' now means
        # the traditional-reference count (stored-reference or untyped @);
        # 'container_associations' counts stored-container @ variables.
        at_vars = [var for var in self.variables.keys() if var.startswith('@')]
        container_associations = [
            var for var in at_vars
            if self.file_manager.resolve_reference_type(var, self.variables) == "Container"
        ]
        reference_sets = [var for var in at_vars if var not in container_associations]
        stats['container_associations'] = len(container_associations)
        stats['reference_sets'] = len(reference_sets)
        stats['reference_mode'] = self.file_manager.active_reference_mode(self.variables)
        
        return stats
    
    def update_status_bar(self, displayed_count=None):
        """Update status bar with capacity, colored action counts, and warnings
        
        Displays comprehensive status information including:
        - Rule capacity count for AWS Network Firewall planning
        - Colored action count labels (green/red/purple/blue) OR filter info if filters active
        - SID range information for uniqueness tracking
        - Undefined variables warnings in orange
        - Search status when active
        - File modification status
        - Filter status when filters are active
        
        Args:
            displayed_count: Number of rules displayed (for filter info), None if no filtering
        """
        # Cache filtered rules to avoid repeated filtering
        actual_rules = [r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        capacity = len(actual_rules)
        
        # Get rule action statistics using cached rules
        stats = self.calculate_rule_statistics(actual_rules)
        
        # Update main status text (capacity and file status)
        status_text = f"Capacity: {capacity}"
        
        # Add file status
        if self.modified:
            status_text += " | Modified"
        elif self.current_file:
            status_text += " | Ready"
        else:
            status_text += " | New"
        
        # Add tracking status if relevant
        if self.tracking_enabled:
            status_text += " | Tracking: ON"
        
        # Add search status if active
        search_status = self.search_manager.get_search_status()
        if search_status:
            status_text += f" | {search_status}"
        
        self.status_label.config(text=status_text)
        
        # Update additional info labels
        if capacity > 0:
            # SID range info
            if stats['sid_range']['min'] and stats['sid_range']['max']:
                self.sid_label.config(text=f" | SIDs: {stats['sid_range']['min']}-{stats['sid_range']['max']}")
                self.sid_label.pack(side=tk.LEFT, pady=2)
            else:
                self.sid_label.pack_forget()
            
            # Undefined variables warning
            if stats['undefined_vars'] > 0:
                self.vars_label.config(text=f" | {stats['undefined_vars']} undefined vars")
                self.vars_label.pack(side=tk.LEFT, pady=2)
            else:
                self.vars_label.pack_forget()
        else:
            self.sid_label.pack_forget()
            self.vars_label.pack_forget()
        
        # Check if filters are active and handle status bar display accordingly
        filters_active = self.rule_filter.is_active()
        
        if filters_active and displayed_count is not None:
            # Filters are active - show filter information
            # Hide action count labels (they'll be replaced by filter info)
            self.pass_label.pack_forget()
            self.drop_label.pack_forget()
            self.reject_label.pack_forget()
            self.alert_label.pack_forget()
            
            # Show filter status label with count and description
            total_rules = len(self.rules)
            filter_desc = self.rule_filter.get_filter_description()
            
            # Create filter status text
            filter_text = f" | Showing {displayed_count} of {total_rules} rules"
            if filter_desc:
                filter_text += f" | Filters: {filter_desc}"
            
            # Use filter_label (will be created in ui_manager) with same color as SID label
            if hasattr(self, 'filter_label'):
                self.filter_label.config(text=filter_text)
                self.filter_label.pack(side=tk.LEFT, pady=2)
        else:
            # No filters active - show normal action count labels
            if hasattr(self, 'filter_label'):
                self.filter_label.pack_forget()
            
            # Update colored action count labels
            if capacity > 0:
                actions = stats['actions']
                # Show colored labels with counts
                if actions['pass'] > 0:
                    self.pass_label.config(text=f" | Pass: {actions['pass']}")
                    self.pass_label.pack(side=tk.LEFT, pady=2)
                else:
                    self.pass_label.pack_forget()
                
                if actions['drop'] > 0:
                    self.drop_label.config(text=f" | Drop: {actions['drop']}")
                    self.drop_label.pack(side=tk.LEFT, pady=2)
                else:
                    self.drop_label.pack_forget()
                
                if actions['reject'] > 0:
                    self.reject_label.config(text=f" | Reject: {actions['reject']}")
                    self.reject_label.pack(side=tk.LEFT, pady=2)
                else:
                    self.reject_label.pack_forget()
                
                if actions['alert'] > 0:
                    self.alert_label.config(text=f" | Alert: {actions['alert']}")
                    self.alert_label.pack(side=tk.LEFT, pady=2)
                else:
                    self.alert_label.pack_forget()
            else:
                # Hide all colored labels when no rules
                self.pass_label.pack_forget()
                self.drop_label.pack_forget()
                self.reject_label.pack_forget()
                self.alert_label.pack_forget()
        
        # Update the reference counter label (type-aware). When the file
        # contains container associations, show the container counter against
        # its 30 limit and hide the IP Set References indicator; otherwise show
        # the IP Set References counter against its 5 limit (including the
        # 0/5 empty state). The two indicators are mutually exclusive - a single
        # label with switched text guarantees both are never shown at once (R13).
        container_count = stats['container_associations']
        if container_count > 0:
            self.refs_label.config(text=f" | Container Associations: {container_count}/30")
        else:
            reference_count = stats['reference_sets']
            self.refs_label.config(text=f" | IP Set References: {reference_count}/5")
        self.refs_label.pack(side=tk.LEFT, pady=2)
    
    def get_safe_config_path(self):
        """Get safe config file path with validation"""
        import tempfile
        try:
            home_dir = os.path.expanduser("~")
            if os.path.isdir(home_dir) and os.access(home_dir, os.W_OK):
                return os.path.join(home_dir, ".suricata_generator_config.json")
        except (OSError, ValueError):
            pass
        return os.path.join(tempfile.gettempdir(), "suricata_generator_config.json")
    
    def load_config(self):
        """Load user configuration from file"""
        # Always start with tracking disabled
        self.tracking_enabled = False
    
    def save_config(self):
        """Save user configuration to file"""
        try:
            import json
            config = {
                'tracking_enabled': self.tracking_enabled
            }
            # Ensure config directory exists
            config_dir = os.path.dirname(self.config_file)
            if not os.path.exists(config_dir):
                os.makedirs(config_dir)
            
            with open(self.config_file, 'w', encoding='utf-8') as f:
                json.dump(config, f, indent=2)
        except PermissionError:
            pass  # Cannot write to config directory - continue without saving
        except OSError:
            pass  # File system error - continue without saving
        except (TypeError, ValueError):
            pass  # Other errors - continue without saving
    
    def toggle_tracking(self):
        """Toggle change tracking on/off"""
        history_deleted = False
        if self.tracking_enabled and not self.tracking_menu_var.get():
            # Turning tracking off deletes this file's change history (after
            # confirmation), so turning it back on later starts a fresh one.
            ok, history_deleted = self._delete_change_history_for_tracking_off()
            if not ok:
                self.tracking_menu_var.set(True)  # cancelled or failed: stays on
                return
        self.tracking_enabled = self.tracking_menu_var.get()
        self.save_config()
        
        # If enabling tracking, add header
        if self.tracking_enabled and not self.has_header:
            self.rules = self.file_manager.create_header(self.rules)
            self.has_header = True
            self.refresh_table()
            self.modified = True
        
        # If enabling tracking, create baseline snapshots for all existing rules
        # BUT only if there's no existing legacy history file (or it's already v2.0)
        if self.tracking_enabled:
            actual_rules = [r for r in self.rules 
                           if not getattr(r, 'is_comment', False) 
                           and not getattr(r, 'is_blank', False)]
            
            if actual_rules:
                from src.managers.revision_manager import RevisionManager
                
                # Determine history filename
                if self.current_file:
                    history_filename = self.current_file.replace('.suricata', '.history')
                    if not history_filename.endswith('.history'):
                        history_filename += '.history'
                else:
                    # For unsaved files, use temporary history
                    import tempfile
                    temp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'user_files')
                    if not os.path.exists(temp_dir):
                        temp_dir = tempfile.gettempdir()
                    history_filename = os.path.join(temp_dir, '_unsaved_.history')
                
                # Check if history file exists BEFORE creating RevisionManager
                history_file_exists = os.path.exists(history_filename)
                
                # For NEW files (no history exists), always create baseline snapshots (v2.0)
                # For EXISTING files, check if upgrade needed
                if not history_file_exists:
                    # New file - use v2.0 format
                    revision_manager = RevisionManager(history_filename)
                    # Create baseline snapshots for all current rules with GUIDs
                    import datetime
                    timestamp = datetime.datetime.now().isoformat()
                    
                    baseline_entries = []
                    for rule in actual_rules:
                        # Generate GUID for this rule
                        rule_guid = revision_manager.generate_rule_guid()
                        self.rule_guids[rule.sid] = rule_guid
                        
                        baseline_details = {
                            'sid': rule.sid,
                            'message': rule.message
                        }
                        
                        # Create snapshot entry with GUID
                        snapshot_entry = revision_manager.save_change_with_snapshot(
                            rule,
                            'baseline_snapshot',
                            baseline_details,
                            self.get_version_number(),
                            timestamp,
                            rule_guid=rule_guid
                        )
                        
                        baseline_entries.append(snapshot_entry)
                    
                    # CRITICAL FIX: Write baseline snapshots immediately to _unsaved_.history (or real file)
                    # This ensures the history file exists on disk so ui_manager can detect v2.0 format
                    if baseline_entries:
                        success = revision_manager.write_pending_snapshots(baseline_entries)
                        if not success:
                            # If write fails, add to pending_history as fallback
                            self.pending_history.extend(baseline_entries)
                else:
                    # Existing file - check if v2.0 or needs upgrade
                    revision_manager = RevisionManager(history_filename)
                    needs_upgrade, version = revision_manager.detect_format_and_upgrade_needed()
                    
                    # Only create baseline snapshots if v2.0 format
                    if not needs_upgrade:
                        # Create baseline snapshots for all current rules with GUIDs
                        import datetime
                        timestamp = datetime.datetime.now().isoformat()
                        
                        for rule in actual_rules:
                            # Generate GUID for this rule
                            rule_guid = revision_manager.generate_rule_guid()
                            self.rule_guids[rule.sid] = rule_guid
                            
                            baseline_details = {
                                'sid': rule.sid,
                                'message': rule.message
                            }
                            
                            # Create snapshot entry with GUID (deferred - stored in pending_history)
                            snapshot_entry = revision_manager.save_change_with_snapshot(
                                rule,
                                'baseline_snapshot',
                                baseline_details,
                                self.get_version_number(),
                                timestamp,
                                rule_guid=rule_guid
                            )
                            
                            # Add to pending_history (will be written on file save)
                            self.pending_history.append(snapshot_entry)
        
        # Update status bar to show tracking state
        self.update_status_bar()
        
        # Show confirmation message
        status = "enabled" if self.tracking_enabled else "disabled"
        if self.tracking_enabled:
            actual_rule_count = len([r for r in self.rules 
                                    if not getattr(r, 'is_comment', False) 
                                    and not getattr(r, 'is_blank', False)])
            if actual_rule_count > 0:
                messagebox.showinfo("Change Tracking", 
                    f"Change tracking has been {status}.\n\n"
                    f"Baseline snapshots created for {actual_rule_count} rules.\n"
                    f"You can now roll back to their current revisions.")
            else:
                messagebox.showinfo("Change Tracking", f"Change tracking has been {status}.")
        else:
            message = f"Change tracking has been {status}."
            if history_deleted:
                message += "\n\nThe change history was deleted."
            messagebox.showinfo("Change Tracking", message)
        
        # Show the new state in the Change History tab
        if hasattr(self, 'history_text') and hasattr(self, 'ui_manager'):
            try:
                self.ui_manager.refresh_history_display()
            except tk.TclError:
                pass
    
    def _history_path_for_current_file(self):
        """Path of the open file's .history file (``_unsaved_.history`` in the
        user_files or temp folder for a file that was never saved)."""
        if self.current_file:
            history_filename = self.current_file.replace('.suricata', '.history')
            if not history_filename.endswith('.history'):
                history_filename += '.history'
            return history_filename
        import tempfile
        temp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'user_files')
        if not os.path.exists(temp_dir):
            temp_dir = tempfile.gettempdir()
        return os.path.join(temp_dir, '_unsaved_.history')
    
    def _delete_change_history_for_tracking_off(self):
        """Confirm, then delete the open file's change history.
        
        Deletes the .history file (or ``_unsaved_.history``) and clears the
        unsaved history entries and rule IDs, so turning tracking back on
        starts a fresh history and no old entry is written into it. Other
        files' histories are not touched.
        
        Returns:
            tuple: (ok, deleted). ok is False when the user cancelled or the
            file could not be deleted; tracking then stays on.
        """
        history_filename = self._history_path_for_current_file()
        file_exists = os.path.exists(history_filename)
        pending_count = len(self.pending_history)
        
        if file_exists or pending_count:
            saved_count = 0
            if file_exists:
                try:
                    from src.managers.revision_manager import RevisionManager
                    saved_count = len(RevisionManager(history_filename).changes)
                except Exception:
                    saved_count = 0
            total = saved_count + pending_count
            if self.current_file:
                what = os.path.basename(history_filename)
            else:
                what = "the change history of this unsaved file"
            if total:
                what += f" ({total} {'entry' if total == 1 else 'entries'})"
            proceed = messagebox.askokcancel(
                "Turn Off Change Tracking",
                "Turning off change tracking deletes this file's change history:\n\n"
                f"    {what}\n\n"
                "Rules can no longer be rolled back to earlier revisions, and "
                "Analyze Rule Usage will not know the rules' ages. This cannot be "
                "undone. To keep a copy, copy the .history file before you continue.\n\n"
                "If you turn change tracking back on later, a new history starts.\n\n"
                "Delete the change history and turn off change tracking?",
                icon=messagebox.WARNING, default=messagebox.CANCEL)
            if not proceed:
                return False, False
            if file_exists:
                try:
                    os.remove(history_filename)
                except OSError as e:
                    messagebox.showerror(
                        "Change Tracking",
                        f"Could not delete the change history file:\n{history_filename}\n\n"
                        f"{e}\n\nChange tracking is still on.")
                    return False, False
        
        self.pending_history.clear()
        self.rule_guids = {}
        return True, bool(file_exists or pending_count)
    
    def check_and_enable_existing_tracking(self):
        """Check for existing history file and auto-enable tracking if found"""
        if not self.current_file:
            return
            
        history_filename = self.current_file.replace('.suricata', '.history')
        if not history_filename.endswith('.history'):
            history_filename += '.history'
            
        if os.path.exists(history_filename):
            try:
                # Enable change tracking
                self.tracking_enabled = True
                self.tracking_menu_var.set(True)
                
                # Update status bar to show tracking state
                self.update_status_bar()
                
                # Refresh history display if tab exists
                if hasattr(self, 'history_text'):
                    self.ui_manager.refresh_history_display()
                    
            except (OSError, IOError, json.JSONDecodeError):
                # If there's an error, just continue without tracking
                pass
    
    def add_history_entry(self, action, details=None, count=None):
        """Add entry to pending history (only if tracking enabled)"""
        if not self.tracking_enabled:
            return
        
        import datetime
        
        # Count current rules for before/after tracking
        rule_count = len([r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)])
        
        entry = {
            'timestamp': datetime.datetime.now().isoformat(),
            'version': self.get_version_number(),
            'action': action,
            'rule_count_before': rule_count
        }
        
        if details:
            entry['details'] = details
        if count is not None:
            entry['count'] = count
        
        self.pending_history.append(entry)
    

    
    def write_last_export_entry_to_history(self):
        """Write the export entry just added to pending history straight to the
        .history file.
        
        Exports don't mark the rules file as modified, so a pending export
        entry used to be lost when the app was closed without saving again.
        Analyze Rule Usage dates rules from these entries. Only the export
        entry is written: other pending entries still wait for the next save,
        as the rules file does. If the write fails, the entry stays pending
        and is written on the next save.
        """
        if not self.tracking_enabled or not self.pending_history:
            return
        entry = self.pending_history[-1]
        if entry.get('action') not in ('production_export', 'test_export'):
            return
        from src.managers.rule_file_io import append_history_entries
        if append_history_entries(self._history_path_for_current_file(), [entry]):
            self.pending_history.pop()
            if hasattr(self, 'history_text') and hasattr(self, 'ui_manager'):
                try:
                    self.ui_manager.refresh_history_display()
                except tk.TclError:
                    pass
    
    def load_rules_from_file(self, filename: str):
        """Load rules from a .suricata file and companion files (.var, .history, .stats)"""
        try:
            if not os.path.exists(filename):
                raise FileNotFoundError(f"File not found: {filename}")
            
            if not os.access(filename, os.R_OK):
                raise PermissionError(f"Cannot read file: {filename}")
            
            self.rules, self.variables, self.has_header, self.created_timestamp = self.file_manager.load_rules_from_file(filename)
            self.refresh_table()
            self.auto_detect_variables()
            self._invalidate_ai_cache()
            
            # Check for associated .stats file and load if found
            self.load_stats_file_if_exists(filename)
            
        except FileNotFoundError as e:
            messagebox.showerror("File Not Found", str(e))
        except PermissionError as e:
            messagebox.showerror("Permission Error", str(e))
        except UnicodeDecodeError as e:
            messagebox.showerror("File Encoding Error", f"Cannot read file due to encoding issues: {filename}\n\nPlease ensure the file is saved in UTF-8 format.")
        except Exception as e:
            messagebox.showerror("Error Loading File", f"Failed to load rules from {filename}:\n\n{str(e)}")
    
    def load_stats_file_if_exists(self, rule_filename):
        """Load associated .stats file if it exists
        
        Args:
            rule_filename: The main rule file path
        """
        # Build stats filename
        stats_filename = rule_filename.replace('.suricata', '.stats')
        if not stats_filename.endswith('.stats'):
            stats_filename += '.stats'
        
        if os.path.exists(stats_filename):
            try:
                self.ui_manager.load_stats_from_file(stats_filename)
            except Exception as e:
                # Don't block file loading if stats file has issues
                # Just print warning to console
                print(f"Warning: Failed to load stats file: {str(e)}")
    

    def refresh_table(self, preserve_selection=True):
        """Refresh the rules table display with current rule data
        
        Rebuilds the entire table with color coding and proper formatting.
        Handles comments, blank lines, and regular rules with appropriate styling.
        Applies active filters to hide non-matching rules.
        
        Args:
            preserve_selection: Whether to restore selection after refresh
        """
        # Clear search results when table is refreshed
        self.search_manager.close_search()
        
        # Preserve current selection to restore after refresh (only if requested)
        selection = self.tree.selection()
        selected_index = None
        if selection and preserve_selection:
            selected_index = self.tree.index(selection[0])
        
        # Clear all existing table items including any placeholder
        self.tree.delete(*self.tree.get_children())
        self.placeholder_item = None
        
        # Track displayed count for filter status
        displayed_count = 0
        
        # Populate table with current rules (apply filtering)
        for i, rule in enumerate(self.rules):
            line_num = i + 1
            
            # Apply filter - skip rules that don't match
            if not self.rule_filter.matches(rule):
                continue
            
            displayed_count += 1
            
            # Handle different rule types with appropriate display
            # IMPORTANT: Always provide 5 values to match column structure (even when SIG Type hidden)
            if getattr(rule, 'is_blank', False):
                # Blank line - show line number only, all other columns empty
                values = (line_num, "", "", "", "")
                tag = ""
            elif getattr(rule, 'is_comment', False):
                # Comment line - show in first few columns, comment text in last column
                values = (line_num, "", "COMMENT", "", rule.comment_text)
                tag = "comment"
            else:
                # Regular Suricata rule - Line, SigType, Action, Protocol, and combined Rule Data
                if rule.original_options:
                    # Use original options to maintain exact formatting
                    options_str = f"({rule.original_options};)" if not rule.original_options.endswith(';') else f"({rule.original_options})"
                else:
                    # Fallback: reconstruct options if original not available
                    options_parts = []
                    if rule.message:
                        options_parts.append(f'msg:"{rule.message}"')
                    if rule.content:
                        options_parts.append(rule.content)
                    options_parts.append(f'sid:{rule.sid}')
                    options_parts.append(f'rev:{rule.rev}')
                    options_str = f"({'; '.join(options_parts)};)" if options_parts else ""
                
                # Format combined rule data: source src_port direction destination dst_port (options)
                rule_data = f"{rule.src_net} {rule.src_port} {rule.direction} {rule.dst_net} {rule.dst_port} {options_str}"
                
                # Calculate SIG type for this rule (if classification available)
                sig_type_label = ""
                if hasattr(self, 'show_sigtype_var') and self.show_sigtype_var.get():
                    detailed_type = self.rule_analyzer.get_detailed_suricata_rule_type(rule)
                    sig_type_label = self.rule_analyzer.get_display_label_for_type(detailed_type)
                
                # Always use 5-column format to match table structure
                values = (
                    line_num,
                    sig_type_label,
                    rule.action,
                    rule.protocol,
                    rule_data
                )
                # Apply color coding based on action type
                tag = f"action_{rule.action}" if rule.action in ["pass", "alert", "drop", "reject"] else ""
            
            # Insert row into table with appropriate styling
            item = self.tree.insert("", tk.END, values=values, tags=(tag,))
            
            # Restore selection if this was the previously selected item and preservation is enabled
            if selected_index is not None and i == selected_index and preserve_selection:
                self.tree.selection_set(item)
        
        # Force UI update to ensure changes are visible
        self.root.update()
        self.root.update_idletasks()
        
        # Update status bar after table refresh (pass displayed_count for filter info)
        self.update_status_bar(displayed_count=displayed_count)
    
    def move_rule_up(self):
        """Move selected rule up by one position"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a rule to move.")
            return
        
        # Get ACTUAL line number from tree (critical when filters active)
        selected_item = selection[0]
        values = self.tree.item(selected_item, 'values')
        if values and values[0]:
            rule_index = int(values[0]) - 1  # Convert 1-based to 0-based
        else:
            messagebox.showerror("Error", "Could not determine rule position.")
            return
        
        # Bounds check
        if rule_index < 0 or rule_index >= len(self.rules):
            messagebox.showerror("Error", f"Invalid rule position: {rule_index + 1}")
            return
        
        if rule_index == 0:
            messagebox.showinfo("Info", "Rule is already at the top.")
            return
        
        # Save state for undo
        self.save_undo_state()
        
        # Add history entry
        self.add_history_entry('rule_moved', {'direction': 'up', 'from_line': rule_index + 1, 'to_line': rule_index})
        
        # Swap rules
        self.rules[rule_index], self.rules[rule_index - 1] = self.rules[rule_index - 1], self.rules[rule_index]
        self.refresh_table()
        
        # Reselect the moved rule
        items = self.tree.get_children()
        if rule_index - 1 < len(items):
            self.tree.selection_set(items[rule_index - 1])
        
        self.modified = True
        self.update_status_bar()
        self._invalidate_ai_cache()
    
    def move_rule_down(self):
        """Move selected rule down by one position"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a rule to move.")
            return
        
        # Get ACTUAL line number from tree (critical when filters active)
        selected_item = selection[0]
        values = self.tree.item(selected_item, 'values')
        if values and values[0]:
            rule_index = int(values[0]) - 1  # Convert 1-based to 0-based
        else:
            messagebox.showerror("Error", "Could not determine rule position.")
            return
        
        if rule_index >= len(self.rules) - 1:
            messagebox.showinfo("Info", "Rule is already at the bottom.")
            return
        
        # Save state for undo
        self.save_undo_state()
        
        # Add history entry
        self.add_history_entry('rule_moved', {'direction': 'down', 'from_line': rule_index + 1, 'to_line': rule_index + 2})
        
        # Swap rules
        self.rules[rule_index], self.rules[rule_index + 1] = self.rules[rule_index + 1], self.rules[rule_index]
        self.refresh_table()
        
        # Reselect the moved rule
        items = self.tree.get_children()
        if rule_index + 1 < len(items):
            self.tree.selection_set(items[rule_index + 1])
        
        self.modified = True
        self.update_status_bar()
        self._invalidate_ai_cache()
    
    def get_next_available_sid(self, start_sid: int = None) -> int:
        """Get the next available (non-conflicting) SID.

        Routes through the shared date-based generator so any caller gets a SID
        consistent with the rest of the application. The ``start_sid`` argument
        is retained for backward compatibility but is no longer used to seed a
        legacy sequential range.
        """
        return suggest_next_sid(self._active_sids())
    
    def _active_sids(self) -> set:
        """Return the set of SIDs in use by real rules (excluding comments/blank)."""
        return {rule.sid for rule in self.rules
                if not getattr(rule, 'is_comment', False)
                and not getattr(rule, 'is_blank', False)}

    def _next_anchored_sid(self, anchor: int, used: set) -> int:
        """Return the next SID continuing a manual sequence from ``anchor``.

        Yields ``anchor + 1``, skipping any SID already in ``used`` and staying
        within the valid range. Shared by interactive authoring and internal
        clipboard paste so the "continue the user's sequence" logic lives in one
        place.
        """
        candidate = anchor + 1
        while candidate in used and candidate < SuricataConstants.SID_MAX:
            candidate += 1
        return candidate

    def suggest_interactive_sid(self) -> int:
        """Suggest the next SID for interactive rule authoring.

        Honors the session override anchor: if the user previously overrode a
        suggested SID, suggestions continue from anchor+1 (skipping any SIDs
        already in use). Otherwise falls back to the date-based scheme.

        The suggested value is remembered in ``self._last_suggested_sid`` so a
        later manual override can be detected by comparing against it.
        """
        used = self._active_sids()

        if self.sid_override_anchor is not None:
            suggestion = self._next_anchored_sid(self.sid_override_anchor, used)
        else:
            suggestion = suggest_next_sid(used)

        self._last_suggested_sid = suggestion
        return suggestion

    def note_sid_choice(self, saved_sid: int) -> None:
        """Record the SID actually saved for a newly-authored rule.

        If it differs from the value we suggested, treat it as a manual
        override and (re-)anchor the session sequence to that value. If it
        matches the suggestion, advance the anchor when one is active so the
        next suggestion continues the sequence.
        """
        if self._last_suggested_sid is not None and saved_sid != self._last_suggested_sid:
            # Manual override -> (re-)anchor to the user's chosen value.
            self.sid_override_anchor = saved_sid
        elif self.sid_override_anchor is not None:
            # User accepted an anchored suggestion -> advance the anchor.
            self.sid_override_anchor = saved_sid
        # else: no anchor and suggestion accepted -> stay date-based.
        self._last_suggested_sid = None

    def reset_sid_anchor(self) -> None:
        """Reset the session SID override anchor (called on new-file operations)."""
        self.sid_override_anchor = None
        self._last_suggested_sid = None

    def validate_unique_sid(self, sid: int, exclude_index: int = -1) -> bool:
        """Check if SID is unique (excluding the rule at exclude_index)"""
        for i, rule in enumerate(self.rules):
            # Skip comment and blank rules as they don't have meaningful SIDs
            if getattr(rule, 'is_comment', False) or getattr(rule, 'is_blank', False):
                continue
            if i != exclude_index and rule.sid == sid:
                return False
        return True
    
    def validate_total_rule_length(self, rule: SuricataRule) -> bool:
        """Validate the AWS rule length (RULE_TOO_LONG; R12.4, R13.9).

        AWS Network Firewall rejects a rule of 8,192 bytes or more (max 8,191),
        measured by ``measure_rule_bytes``. Fails with the verbose
        RULE_TOO_LONG dialog; warns above RULE_WARN_BYTES (7,691).
        
        Args:
            rule: SuricataRule object to validate
            
        Returns:
            bool: True if rule length is valid, False otherwise
        """
        # Measured the AWS way (R13.9): header-only variable expansion, UTF-8
        # bytes, @ reference fields and the injected gid included. The old
        # global str.replace (which also rewrote $ text in msg/content) is gone.
        total_length = measure_rule_bytes(rule, self.variables)

        if total_length > RULE_MAX_BYTES:
            title, body = render_verbose(make_finding(
                "RULE_TOO_LONG",
                params={"length": total_length, "max": RULE_MAX_BYTES}))
            messagebox.showerror(title, body)
            return False

        # Warn if approaching limit (within 500 bytes)
        if total_length > RULE_WARN_BYTES:
            title, body = render_rule_length_warning(
                total_length, RULE_MAX_BYTES - total_length)
            messagebox.showwarning(title, body)

        return True
    
    def validate_ip_set_references(self, new_rule: Optional[SuricataRule] = None, 
                                   exclude_index: int = -1) -> bool:
        """Validate total @ references don't exceed the AWS limit (type-aware)
        
        AWS Network Firewall allows a maximum of 5 traditional IP Set
        References or 30 Container Association references (@ variables) per
        rule group. The applicable limit depends on the file's active
        reference type: Reference mode caps at 5, Container mode caps at 30.
        Because the Reference_Exclusivity_Rule prevents both types from
        coexisting, exactly one limit applies per call.
        
        Args:
            new_rule: Optional new rule being added/modified
            exclude_index: Index of rule being modified (to exclude from count)
            
        Returns:
            bool: True if the @ reference count is valid, False otherwise
        """
        # Collect all IP Set References (@ variables) from current rules
        reference_sets = set()
        
        for i, rule in enumerate(self.rules):
            # Skip comment and blank rules
            if getattr(rule, 'is_comment', False) or getattr(rule, 'is_blank', False):
                continue
            
            # Skip the rule being modified
            if i == exclude_index:
                continue
            
            # Check source network
            if rule.src_net.startswith('@'):
                reference_sets.add(rule.src_net)
            
            # Check destination network
            if rule.dst_net.startswith('@'):
                reference_sets.add(rule.dst_net)
        
        # If we're adding/modifying a rule, include its references
        if new_rule:
            if new_rule.src_net.startswith('@'):
                reference_sets.add(new_rule.src_net)
            if new_rule.dst_net.startswith('@'):
                reference_sets.add(new_rule.dst_net)
        
        # Determine the active reference type and its AWS limit. Exclusivity
        # guarantees a single active mode, so exactly one limit applies here.
        mode = self.file_manager.active_reference_mode(self.variables)
        if mode == "container":
            limit = 30
            type_name = "Container Associations"
        else:
            # "reference" and "none" both use the traditional 5-reference cap
            limit = 5
            type_name = "IP Set References"
        
        # Check if we exceed the limit
        total_references = len(reference_sets)
        
        if total_references > limit:
            # Build list of references for error message
            ref_list = '\n'.join([f"  • {ref}" for ref in sorted(reference_sets)])
            
            if mode == "container":
                remediation = (
                    f"To fix this issue:\n"
                    f"• Consolidate multiple container associations where possible\n"
                    f"• Remove unused Container Association references from rules"
                )
            else:
                remediation = (
                    f"To fix this issue:\n"
                    f"• Consolidate multiple IP sets into fewer sets\n"
                    f"• Use $ variables instead of @ references where possible\n"
                    f"• Remove unused IP Set References from rules"
                )
            
            messagebox.showerror(
                "AWS Network Firewall Quota Violation",
                f"{type_name} exceed AWS Network Firewall limit!\n\n"
                f"Total {type_name}: {total_references}\n"
                f"AWS limit: {limit} per rule group\n\n"
                f"Current references:\n{ref_list}\n\n"
                f"{remediation}"
            )
            return False
        
        # Warn if at limit
        if total_references == limit:
            ref_list = '\n'.join([f"  • {ref}" for ref in sorted(reference_sets)])
            messagebox.showwarning(
                f"{type_name} Limit Reached",
                f"You have reached the AWS Network Firewall limit!\n\n"
                f"Total {type_name}: {limit} (at maximum)\n\n"
                f"Current references:\n{ref_list}\n\n"
                f"Cannot add more {type_name} (@) without\n"
                f"removing or consolidating existing ones."
            )
        
        return True
    
    def validate_network_field(self, value: str, field_name: str, show_error: bool = True) -> bool:
        """Validate network field (source/dest network) with full Suricata CIDR range support

        Handles 'any', variables ($/@), single CIDR/IP, negation (e.g. !$HOME_NET,
        !192.168.1.0/24), bracketed groups, and negated groups (e.g. ![1.1.1.1]).

        Set show_error=False for silent validation (e.g. during paste) so no
        messagebox popups are raised on failure.
        """
        value = value.strip()
        
        # Allow 'any'
        if value.lower() == 'any':
            return True
        
        # Validate simple variables using the helper that checks for proper format
        if (value.startswith('$') or value.startswith('@')) and not value.startswith(('$[', '@[')) and '[' not in value:
            # Use the validation helper to ensure proper variable format (no $$, @@, etc.)
            return self._validate_single_network_item(value, field_name, show_error=show_error)
        
        # Check if it's a bracketed group expression
        if value.startswith('[') and value.endswith(']'):
            return self._validate_network_group(value[1:-1], field_name, show_error=show_error)
        
        # Check if it's a negated expression
        if value.startswith('!'):
            negated_value = value[1:].strip()
            if negated_value.startswith('[') and negated_value.endswith(']'):
                # Negated group: ![1.1.1.1, 1.1.1.2]
                return self._validate_network_group(negated_value[1:-1], field_name, show_error=show_error)
            else:
                # Simple negation: !192.168.1.0/24 or !$HOME_NET
                return self._validate_single_network_item(negated_value, field_name, show_error=show_error)
        
        # Check if it's a simple CIDR or single IP
        if self._validate_single_network_item(value, field_name, show_error=False):
            return True
        
        # If none of the above, it's invalid
        if show_error:
            messagebox.showerror("Network Validation Error", 
                f"{field_name} must be one of:\n" +
                "• 'any'\n" +
                "• Variable: $HOME_NET or @REFERENCE_SET\n" +
                "• Single CIDR: 192.168.1.0/24\n" +
                "• Negation: !192.168.1.0/24 or !$HOME_NET\n" +
                "• Group: [10.0.0.0/24, !10.0.0.5]\n" +
                "• Variable group: [$EXTERNAL_NET, !$HOME_NET]\n" +
                "• Negated group: ![1.1.1.1, 1.1.1.2]")
        return False
    
    def _validate_network_group(self, group_content: str, field_name: str, show_error: bool = True) -> bool:
        """Validate the contents of a network group [item1, item2, ...]"""
        if not group_content.strip():
            if show_error:
                messagebox.showerror("Network Validation Error", 
                    f"{field_name} contains empty brackets. Groups must contain at least one network specification.")
            return False
        
        # Split by commas and validate each item
        items = [item.strip() for item in group_content.split(',')]
        
        for item in items:
            if not item:
                if show_error:
                    messagebox.showerror("Network Validation Error", 
                        f"{field_name} contains empty item in group. Remove extra commas.")
                return False
            
            # Handle negated items within group
            if item.startswith('!'):
                item = item[1:].strip()
                if not item:
                    if show_error:
                        messagebox.showerror("Network Validation Error", 
                            f"{field_name} contains empty negation in group.")
                    return False
            
            # Validate the individual item
            if not self._validate_single_network_item(item, field_name, show_error=show_error):
                return False
        
        return True
    
    def _validate_single_network_item(self, value: str, field_name: str, show_error: bool = True) -> bool:
        """Validate a single network item (CIDR, IP, or variable)"""
        value = value.strip()
        
        # Allow 'any'
        if value.lower() == 'any':
            return True
        
        # Validate variables - must start with exactly one $ or @ followed by valid characters
        if value.startswith('$') or value.startswith('@'):
            # Check for double prefix ($$, @@) which is invalid
            if value.startswith('$$') or value.startswith('@@'):
                if show_error:
                    messagebox.showerror("Network Validation Error", 
                        f"Invalid variable in {field_name}: '{value}'\n\n" +
                        "Variables must start with exactly one $ or @ character (e.g., $HOME_NET, @REFERENCE_SET)")
                return False
            
            # Valid variable format: $ or @ followed by alphanumeric/underscore characters
            # Pattern: ^[$@][A-Za-z0-9_]+$
            if len(value) > 1 and value[1:].replace('_', '').isalnum():
                return True
            else:
                if show_error:
                    messagebox.showerror("Network Validation Error", 
                        f"Invalid variable format in {field_name}: '{value}'\n\n" +
                        "Variables must be alphanumeric with underscores (e.g., $HOME_NET, @MY_SET_1)")
                return False
        
        # Check if it's a valid CIDR or IP
        try:
            ipaddress.ip_network(value, strict=False)
            return True
        except ValueError:
            if show_error:
                messagebox.showerror("Network Validation Error", 
                    f"Invalid network specification in {field_name}: '{value}'\n\n" +
                    "Must be a valid IP address or CIDR block (e.g., 192.168.1.0/24)")
            return False
    
    def validate_port_field(self, value: str, field_name: str) -> bool:
        """Validate port field (source/dest port)"""
        value = value.strip()
        
        # Allow 'any'
        if value.lower() == 'any':
            return True
        
        # AWS Network Firewall requires port variables to use $ prefix only
        if value.startswith('$'):
            return True
        
        # Reject @ prefix for port variables (AWS Network Firewall compatibility)
        if value.startswith('@'):
            messagebox.showerror("AWS Network Firewall Validation Error", 
                f"{field_name} contains an invalid variable prefix.\n\n" +
                "AWS Network Firewall requires port variables to use $ prefix only.\n" +
                f"Change '{value}' to use $ prefix instead (e.g., ${value[1:]}).")
            return False
        
        # Validate using existing port list validation logic
        if not self.validate_port_list(value):
            messagebox.showerror("Port Validation Error", 
                f"{field_name} must be:\n" +
                "- 'any'\n" +
                "- A port variable starting with $ (e.g., $WEB_PORTS)\n" +
                "- A valid port number (1-65535)\n" +
                "- Port ranges and lists MUST use brackets:\n" +
                "  • Port range: [8080:8090]\n" +
                "  • Multiple ports: [80,443,8080]\n" +
                "  • Complex specs: [80:100,!85]\n\n" +
                "Suricata syntax requires brackets for all port ranges and complex port specifications.")
            return False
        
        return True
    
    def validate_rule_compat(self) -> bool:
        """Block saving a rule that has a rule-local validation error.

        Reads the rule editor's fields, runs the shared validator through
        first_rule_validation_error(), and on the first ERROR shows its verbose
        dialog. Returns True if the rule is OK to save, False otherwise.
        """
        finding = first_rule_validation_error(
            self.action_var.get(),
            self.protocol_var.get(),
            self.src_net_var.get(),
            self.src_port_var.get(),
            self.direction_var.get(),
            self.dst_net_var.get(),
            self.dst_port_var.get(),
            self.message_var.get(),
            self.content_var.get(),
            self.variables,
            _rule_keywords_data(),
        )
        if finding is not None:
            messagebox.showerror(*render_verbose(finding))
            return False
        return True
    
    def add_rule(self):
        """Add a new rule"""
        # Ask for line number
        max_line = len(self.rules) + 1
        line_num = simpledialog.askinteger(
            "Add Rule", 
            f"Enter line number (1-{max_line}):", 
            minvalue=1, 
            maxvalue=max_line,
            initialvalue=max_line
        )
        
        if line_num is None:
            return
        
        # Convert to 0-based index
        insert_index = line_num - 1
        
        # Auto-generate SID (date-based scheme, honoring any session override anchor)
        next_sid = self.suggest_interactive_sid()
        
        # Create a new rule with default values (protocol-based content)
        default_protocol = "tcp"
        default_content = "" if default_protocol.lower() in ["udp", "icmp"] else "flow: to_server"
        
        new_rule = SuricataRule(
            action="pass",
            protocol=default_protocol,
            src_net="$HOME_NET",
            src_port="any",
            dst_net="$EXTERNAL_NET",
            dst_port="any",
            message="",
            content=default_content,
            sid=next_sid
        )
        
        # Show edit dialog with new rule
        updated_rule = self.show_edit_rule_dialog("Add Rule", new_rule)
        if updated_rule:
            if self.validate_unique_sid(updated_rule.sid):
                if insert_index >= len(self.rules):
                    self.rules.append(updated_rule)
                else:
                    self.rules.insert(insert_index, updated_rule)
                # Track the chosen SID for session override-anchor behavior
                self.note_sid_choice(updated_rule.sid)
                self.refresh_table()
                self.modified = True
                self._invalidate_ai_cache()
                messagebox.showinfo("Success", f"Rule added at line {line_num} successfully.")
            else:
                messagebox.showerror("Error", f"SID {updated_rule.sid} is already in use. Please choose a different SID.")
    
    def insert_rule(self):
        """Insert a new rule at selected position"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a position to insert the rule.")
            return
        
        # Get the actual line number from tree (important when filters are active)
        selected_item = selection[0]
        values = self.tree.item(selected_item, 'values')
        if values and values[0]:
            # Convert 1-based line number to 0-based index
            insert_index = int(values[0]) - 1
        else:
            messagebox.showerror("Error", "Could not determine insert position.")
            return
        
        # Auto-generate SID (date-based scheme, honoring any session override anchor)
        next_sid = self.suggest_interactive_sid()
        
        # Create a new rule with default values (protocol-based content)
        default_protocol = "tcp"
        default_content = "" if default_protocol.lower() in ["udp", "icmp"] else "flow: to_server"
        
        new_rule = SuricataRule(
            action="pass",
            protocol=default_protocol,
            src_net="$HOME_NET",
            src_port="any",
            dst_net="any",
            dst_port="any",
            message="",
            content=default_content,
            sid=next_sid
        )
        
        # Show edit dialog with new rule
        updated_rule = self.show_edit_rule_dialog("Insert Rule", new_rule)
        if updated_rule:
            if self.validate_unique_sid(updated_rule.sid):
                # Track the chosen SID for session override-anchor behavior
                self.note_sid_choice(updated_rule.sid)
                # Save state for undo
                self.save_undo_state()
                
                # If tracking enabled, check format version before saving snapshot
                if self.tracking_enabled:
                    from src.managers.revision_manager import RevisionManager
                    
                    # Build history filename (works for both saved and unsaved files)
                    if self.current_file:
                        history_filename = self.current_file.replace('.suricata', '.history')
                        if not history_filename.endswith('.history'):
                            history_filename += '.history'
                    else:
                        # Use temporary filename for unsaved files
                        import tempfile
                        temp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'user_files')
                        if not os.path.exists(temp_dir):
                            temp_dir = tempfile.gettempdir()
                        history_filename = os.path.join(temp_dir, '_unsaved_.history')
                    
                    # Check if history file exists on disk
                    history_file_exists = os.path.exists(history_filename)
                    
                    # CRITICAL BUG FIX: Also check if baseline snapshots exist in pending_history
                    # This handles the case where tracking was enabled on a new file (snapshots in pending_history, not on disk)
                    has_pending_snapshots = any(
                        'rule_snapshot' in entry.get('details', {})
                        for entry in self.pending_history
                    )
                    
                    # Determine if we should create snapshot
                    if not history_file_exists and has_pending_snapshots:
                        # New file with baseline snapshots in pending_history - v2.0 mode
                        should_create_snapshot = True
                        revision_manager = RevisionManager(history_filename)
                    elif not history_file_exists:
                        # New file without baseline snapshots - will be v2.0 when created
                        should_create_snapshot = True
                        revision_manager = RevisionManager(history_filename)
                    else:
                        # Existing file - check format version on disk
                        revision_manager = RevisionManager(history_filename)
                        needs_upgrade, version = revision_manager.detect_format_and_upgrade_needed()
                        should_create_snapshot = not needs_upgrade
                    
                    # Only save snapshots if format is v2.0 (user accepted upgrade or new file)
                    if should_create_snapshot:
                        # Generate GUID for new rule
                        rule_guid = revision_manager.generate_rule_guid()
                        self.rule_guids[updated_rule.sid] = rule_guid
                        
                        # Save baseline snapshot for newly created rule (Rev 1)
                        history_details = {
                            'line': insert_index + 1,
                            'sid': updated_rule.sid,
                            'action': updated_rule.action,
                            'message': updated_rule.message
                        }
                        
                        # Create snapshot entry with GUID (deferred - stored in pending_history)
                        snapshot_entry = revision_manager.save_change_with_snapshot(
                            updated_rule,
                            'rule_added',
                            history_details,
                            self.get_version_number(),
                            rule_guid=rule_guid
                        )
                        
                        # Add to pending_history (will be written on file save)
                        self.pending_history.append(snapshot_entry)
                    else:
                        # Legacy v1.0 format - use regular history entry (pending until save)
                        rule_details = {
                            'line': insert_index + 1, 
                            'rule_text': updated_rule.to_string()
                        }
                        self.add_history_entry('rule_added', rule_details)
                else:
                    # Tracking disabled - use regular history entry
                    rule_details = {
                        'line': insert_index + 1, 
                        'rule_text': updated_rule.to_string()
                    }
                    self.add_history_entry('rule_added', rule_details)
                
                self.rules.insert(insert_index, updated_rule)
                self.refresh_table()
                self.modified = True
                self._invalidate_ai_cache()
                messagebox.showinfo("Success", f"Rule inserted at line {insert_index + 1} successfully.")
            else:
                messagebox.showerror("Error", f"SID {updated_rule.sid} is already in use. Please choose a different SID.")
    
    def edit_selected_rule(self):
        """Edit the selected rule"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a rule to edit.")
            return
        
        # Get ACTUAL line number from tree (critical when filters active)
        selected_item = selection[0]
        values = self.tree.item(selected_item, 'values')
        if values and values[0]:
            rule_index = int(values[0]) - 1  # Convert 1-based to 0-based
        else:
            messagebox.showerror("Error", "Could not determine rule position.")
            return
        
        rule = self.rules[rule_index]
        
        # Check if this is a comment and handle appropriately
        if getattr(rule, 'is_comment', False):
            # Show comment edit dialog
            updated_comment = self.show_edit_comment_dialog("Edit Comment", rule.comment_text)
            if updated_comment is not None:
                # Save state for undo
                self.save_undo_state()
                
                # Update the comment
                rule.comment_text = updated_comment
                self.refresh_table()
                self.modified = True
                messagebox.showinfo("Success", f"Comment at line {rule_index + 1} updated successfully.")
        elif getattr(rule, 'is_blank', False):
            # Blank lines can't be edited
            messagebox.showinfo("Info", "Blank lines cannot be edited.")
        else:
            # Show regular rule edit dialog
            updated_rule = self.show_edit_rule_dialog("Edit Rule", rule)
            if updated_rule:
                if self.validate_unique_sid(updated_rule.sid, rule_index):
                    # Capture detailed changes for history logging
                    original_rule = self.rules[rule_index]
                    changes = self.compare_rules_for_changes(original_rule, updated_rule)
                    
                    # Check if ONLY the message field changed (for filtering out message-only changes)
                    message_only_change = (
                        original_rule.action == updated_rule.action and
                        original_rule.protocol == updated_rule.protocol and
                        original_rule.src_net == updated_rule.src_net and
                        original_rule.src_port == updated_rule.src_port and
                        original_rule.direction == updated_rule.direction and
                        original_rule.dst_net == updated_rule.dst_net and
                        original_rule.dst_port == updated_rule.dst_port and
                        original_rule.content == updated_rule.content and
                        original_rule.sid == updated_rule.sid and
                        original_rule.message != updated_rule.message
                    )
                    
                    # Skip tracking if only message changed
                    if message_only_change:
                        # Still update the rule but don't track the change
                        self.rules[rule_index] = updated_rule
                        self.refresh_table()
                        self.modified = True
                        self.auto_detect_variables()
                        self.update_status_bar()
                        self._invalidate_ai_cache()
                        messagebox.showinfo("Success", f"Rule at line {rule_index + 1} updated successfully.")
                        return
                    
                    # Save state for undo
                    self.save_undo_state()
                    
                    # Check if fields actually changed (to determine if we should increment rev)
                    fields_changed = (
                        original_rule.action != updated_rule.action or
                        original_rule.protocol != updated_rule.protocol or
                        original_rule.src_net != updated_rule.src_net or
                        original_rule.src_port != updated_rule.src_port or
                        original_rule.direction != updated_rule.direction or
                        original_rule.dst_net != updated_rule.dst_net or
                        original_rule.dst_port != updated_rule.dst_port or
                        original_rule.content != updated_rule.content or
                        original_rule.sid != updated_rule.sid
                    )
                    
                    # If tracking enabled and fields changed, create snapshot for v2.0 format
                    if self.tracking_enabled and fields_changed:
                        from src.managers.revision_manager import RevisionManager
                        
                        # Build history filename
                        if self.current_file:
                            history_filename = self.current_file.replace('.suricata', '.history')
                            if not history_filename.endswith('.history'):
                                history_filename += '.history'
                        else:
                            # Use temporary filename for unsaved files
                            import tempfile
                            temp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'user_files')
                            if not os.path.exists(temp_dir):
                                temp_dir = tempfile.gettempdir()
                            history_filename = os.path.join(temp_dir, '_unsaved_.history')
                        
                        # Check if history file exists on disk
                        history_file_exists = os.path.exists(history_filename)
                        
                        # Check if baseline snapshots exist in pending_history
                        has_pending_snapshots = any(
                            entry.get('action') == 'baseline_snapshot' and 'rule_snapshot' in entry.get('details', {})
                            for entry in self.pending_history
                        )
                        
                        # Determine if we should create snapshot
                        if not history_file_exists:
                            should_create_snapshot = True
                            revision_manager = RevisionManager(history_filename)
                        elif has_pending_snapshots:
                            should_create_snapshot = True
                            revision_manager = RevisionManager(history_filename)
                        else:
                            revision_manager = RevisionManager(history_filename)
                            needs_upgrade, version = revision_manager.detect_format_and_upgrade_needed()
                            should_create_snapshot = not needs_upgrade
                        
                        if should_create_snapshot:
                            # Get or generate GUID for this rule
                            if original_rule.sid in self.rule_guids:
                                rule_guid = self.rule_guids[original_rule.sid]
                            else:
                                rule_guid = revision_manager.generate_rule_guid()
                                self.rule_guids[original_rule.sid] = rule_guid
                            
                            # If SID changed, update GUID mapping
                            if original_rule.sid != updated_rule.sid:
                                self.rule_guids[updated_rule.sid] = rule_guid
                                if original_rule.sid in self.rule_guids:
                                    del self.rule_guids[original_rule.sid]
                            
                            # Prepare details for history entry
                            history_details = {
                                'line': rule_index + 1,
                                'sid': updated_rule.sid,
                                'action': updated_rule.action,
                                'message': updated_rule.message,
                                'changes': changes
                            }
                            
                            # Create snapshot entry with GUID (deferred - stored in pending_history)
                            snapshot_entry = revision_manager.save_change_with_snapshot(
                                updated_rule,
                                'rule_modified',
                                history_details,
                                self.get_version_number(),
                                rule_guid=rule_guid
                            )
                            
                            # Add to pending_history (will be written on file save)
                            self.pending_history.append(snapshot_entry)
                        else:
                            # Legacy v1.0 format - use regular history entry
                            history_details = {
                                'line': rule_index + 1, 
                                'rule_text': updated_rule.to_string(),
                                'action': updated_rule.action,
                                'sid': updated_rule.sid,
                                'message': updated_rule.message
                            }
                            if changes:
                                history_details['changes'] = changes
                            self.add_history_entry('rule_modified', history_details)
                    else:
                        # Tracking disabled or no fields changed - use regular history entry
                        history_details = {
                            'line': rule_index + 1, 
                            'rule_text': updated_rule.to_string(),
                            'action': updated_rule.action,
                            'sid': updated_rule.sid,
                            'message': updated_rule.message
                        }
                        if changes:
                            history_details['changes'] = changes
                        self.add_history_entry('rule_modified', history_details)
                    
                    self.rules[rule_index] = updated_rule
                    self.refresh_table()
                    self.modified = True
                    # Auto-detect variables after rule changes
                    self.auto_detect_variables()
                    self.update_status_bar()
                    self._invalidate_ai_cache()
                    messagebox.showinfo("Success", f"Rule at line {rule_index + 1} updated successfully.")
                else:
                    messagebox.showerror("Error", f"SID {updated_rule.sid} is already in use. Please choose a different SID.")
    
    def delete_selected_rule(self):
        """Delete the selected rule(s)"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select one or more rules to delete.")
            return
        
        count = len(selection)
        rule_text = "rule" if count == 1 else "rules"
        if messagebox.askyesno("Confirm Delete", f"Are you sure you want to delete the {count} selected {rule_text}?"):
            # Save state for undo
            self.save_undo_state()
            
            # Get ACTUAL indices using line numbers from tree (critical when filters active)
            indices = []
            for item in selection:
                values = self.tree.item(item, 'values')
                if values and values[0]:
                    # Convert 1-based line number to 0-based index
                    actual_index = int(values[0]) - 1
                    indices.append(actual_index)
            
            # Capture complete rule details before deletion
            deleted_rules = []
            for index in indices:
                if index < len(self.rules):
                    rule = self.rules[index]
                    if not getattr(rule, 'is_comment', False) and not getattr(rule, 'is_blank', False):
                        deleted_rules.append({
                            'line': index + 1, 
                            'rule_text': rule.to_string()
                        })
            
            # Add history entries for each deleted rule
            for rule_info in deleted_rules:
                self.add_history_entry('rule_deleted', rule_info)
            
            # Sort indices in reverse order to delete from end to beginning
            indices.sort(reverse=True)
            
            # Delete rules in reverse order to maintain correct indices
            for index in indices:
                del self.rules[index]
            
            self.refresh_table()
            self.modified = True
            self._invalidate_ai_cache()
            # Don't call update_status_bar() here - refresh_table() already called it with proper displayed_count
    
    
    def create_rule_from_form(self, show_errors=True) -> Optional[SuricataRule]:
        """Create a SuricataRule object from form data"""
        try:
            sid_str = self.sid_var.get().strip()
            if not sid_str:
                if show_errors:
                    messagebox.showerror("Error", "SID is required.")
                return None
            
            sid = int(sid_str)
            if not (SuricataConstants.SID_MIN <= sid <= SuricataConstants.SID_MAX):
                if show_errors:
                    messagebox.showerror("Error", f"SID must be between {SuricataConstants.SID_MIN} and {SuricataConstants.SID_MAX}.")
                return None
            
            # Get rev value (should be set from UI or default to 1)
            rev_str = self.rev_var.get().strip() if hasattr(self, 'rev_var') and self.rev_var.get().strip() else "1"
            try:
                rev = int(rev_str)
                if rev < 1:
                    rev = 1
            except (ValueError, AttributeError):
                rev = 1
            
            return SuricataRule(
                action=self.action_var.get(),
                protocol=self.protocol_var.get(),
                src_net=self.src_net_var.get(),
                src_port=self.src_port_var.get(),
                dst_net=self.dst_net_var.get(),
                dst_port=self.dst_port_var.get(),
                message=self.message_var.get(),
                content=self.content_var.get().rstrip(';'),
                sid=sid,
                rev=rev
            )
        except (ValueError, AttributeError):
            if show_errors:
                messagebox.showerror("Error", "SID must be a valid number.")
            return None
    

    

    

    
    def new_file(self):
        """Create a new file"""
        if self.modified and not self.ask_save_changes():
            return
        self.reset_to_new_file()

    def reset_to_new_file(self):
        """Reset the editor to a new, untitled file (no prompt).

        The steps File > New performs after its unsaved-changes prompt: clear
        rules, variables and tags, turn change tracking off (and sync its menu
        item), reset the SID anchor and AI session, add the default tags, and
        leave the editor untitled. Also used by the Squid import, which
        prompts when it starts and then imports into a new file.
        """
        # Disable change tracking for new content operations
        self.tracking_enabled = False
        self.tracking_menu_var.set(False)
        
        self.rules.clear()
        self.variables.clear()
        self.tags.clear()
        self.has_header = False
        self.created_timestamp = None
        self.pending_history.clear()
        self._invalidate_ai_cache()

        # Reset the session SID override anchor for the new file context
        self.reset_sid_anchor()

        # Reset AI Rule Assistant history for the new file context
        if self.ai_panel is not None:
            self.ai_panel.reset_session()
        
        # Create header for new files only if tracking enabled
        if self.tracking_enabled:
            self.create_header()
            self.add_history_entry('file_created')
        
        # Add default tags for new files
        self.add_default_tags()
        
        self.refresh_table()
        self.auto_detect_variables()
        self.refresh_tags_table()
        self.current_file = None
        self.modified = False
        self.update_status_bar()
        self.root.title("Suricata Rule Generator for AWS Network Firewall")
        
        # Force UI update to reset scrollbar state
        self.root.update_idletasks()
        
        # Show rule editor with default values and add placeholder for new rule insertion
        self.ui_manager.show_rule_editor()
        self.set_default_editor_values()
        self.selected_rule_index = len(self.rules)  # Set to insert after header if present
        self.add_placeholder_row()  # Show placeholder by default
    
    def add_default_tags(self):
        """Add default tag to new files (only if not already present)
        
        Automatically adds:
        - ManagedBy: SuricataGenerator
        
        Tag is only added if it doesn't already exist (preserves user edits).
        """
        # Add ManagedBy tag if not present
        if 'ManagedBy' not in self.tags:
            self.tags['ManagedBy'] = 'SuricataGenerator'
            
            # Track change if tracking enabled
            if self.tracking_enabled:
                self.add_history_entry('tag_added', {
                    'key': 'ManagedBy',
                    'value': 'SuricataGenerator',
                    'source': 'default'
                })
    
    def open_file(self):
        """Open an existing .suricata file"""
        if self.modified and not self.ask_save_changes():
            return
        
        # Check for unsaved pending history changes
        if self.tracking_enabled and self.pending_history:
            if not self.ask_save_pending_changes():
                return
        
        filename = filedialog.askopenfilename(
            title="Open Suricata Rules File",
            filetypes=[("Suricata files", "*.suricata"), ("All files", "*.*")]
        )
        
        if filename:
            self._load_file_into_editor(filename)

    def _load_file_into_editor(self, filename):
        """Load ``filename`` into the main editor (shared by File ▸ Open and the
        jump-to-finding-rule different-file jump).

        This is the VERBATIM post-``askopenfilename`` body ``open_file`` used to
        run, factored out so both callers open files identically. It preserves
        every step in order, including the v1.0 ``.var`` upgrade path that
        legitimately sets ``modified = True`` — it is NOT an unconditional
        ``modified = False``. The caller must select any target row only AFTER
        this returns, since it finishes with
        ``refresh_table(preserve_selection=False)``.
        """
        # Clear pending history from previous file
        self.pending_history.clear()
        
        # Reset the session SID override anchor for the new file context
        self.reset_sid_anchor()
        
        # Reset file session flag for upgrade prompt
        if hasattr(self, '_file_upgrade_prompted'):
            delattr(self, '_file_upgrade_prompted')

        # Reset AI Rule Assistant history for the new file context
        if self.ai_panel is not None:
            self.ai_panel.reset_session()
        
        self.load_rules_from_file(filename)
        self.current_file = filename
        self.modified = False
        self.selected_rule_index = None
        
        # Load tags from .var file and detect if upgrading from v1.0
        var_filename = filename.replace('.suricata', '.var')
        if not var_filename.endswith('.var'):
            var_filename += '.var'
        
        # Detect .var file format before loading
        was_v1_format = False
        if os.path.exists(var_filename):
            try:
                with open(var_filename, 'r', encoding='utf-8') as f:
                    import json
                    raw_data = json.load(f)
                # Use file_manager's format detection
                format_version = self.file_manager.detect_var_format(raw_data)
                was_v1_format = (format_version == '1.0')
            except:
                pass  # If can't read/parse, assume v2.0 or missing
        
        # Load tags from .var file
        _, self.tags = self.file_manager.load_variables_file(filename)
        
        # If upgrading from v1.0 format, add default ManagedBy tag
        if was_v1_format and 'ManagedBy' not in self.tags:
            self.tags['ManagedBy'] = 'SuricataGenerator'
            # Mark as modified so user knows to save the upgrade
            self.modified = True
        
        # Refresh tags table to display loaded tags
        self.refresh_tags_table()
        
        # Check for existing history file and auto-enable tracking
        self.check_and_enable_existing_tracking()
        
        # Load GUIDs from history if tracking enabled
        if self.tracking_enabled:
            history_filename = self.current_file.replace('.suricata', '.history')
            if not history_filename.endswith('.history'):
                history_filename += '.history'
            
            if os.path.exists(history_filename):
                from src.managers.revision_manager import RevisionManager
                revision_manager = RevisionManager(history_filename)
                self.rule_guids = revision_manager.extract_rule_guids()
        
        # Check if upgrade needed for revision tracking (only show once per file session)
        if self.tracking_enabled:
            history_filename = self.current_file.replace('.suricata', '.history')
            if not history_filename.endswith('.history'):
                history_filename += '.history'
            
            if os.path.exists(history_filename):
                from src.managers.revision_manager import RevisionManager
                revision_manager = RevisionManager(history_filename)
                needs_upgrade, version = revision_manager.detect_format_and_upgrade_needed()
                
                # Show upgrade prompt once per file session
                if needs_upgrade and not getattr(self, '_file_upgrade_prompted', False):
                    self._file_upgrade_prompted = True
                    self.show_history_upgrade_prompt(revision_manager)
        
        self.update_status_bar()
        # Refresh table without preserving selection to enable click-to-insert
        self.refresh_table(preserve_selection=False)
        self.root.title(f"Suricata Rule Generator - {os.path.basename(filename)}")
        # Set up rule editor for new rule insertion
        self.ui_manager.show_rule_editor()
        self.set_default_editor_values()

    def _select_rule_row(self, in_group_line):
        """Select/scroll the main rules-table row for a 1-based ``in_group_line``.

        Reuses ``show_jump_to_line_dialog``'s selection/scroll pattern: the
        0-based child index ``in_group_line - 1`` into ``tree.get_children()``;
        when out of range, fall back to ``self.placeholder_item`` if present,
        else the last item, else do nothing (empty tree). (jump-to-finding-rule)
        """
        index = in_group_line - 1
        all_items = self.tree.get_children()
        if 0 <= index < len(all_items):
            target_item = all_items[index]
            self.tree.selection_set(target_item)
            self.tree.focus(target_item)
            self.tree.see(target_item)
            return
        # Out of range — placeholder first, then last item, else nothing.
        if self.placeholder_item:
            self.tree.selection_set(self.placeholder_item)
            self.tree.focus(self.placeholder_item)
            self.tree.see(self.placeholder_item)
        elif all_items:
            last_item = all_items[-1]
            self.tree.selection_set(last_item)
            self.tree.focus(last_item)
            self.tree.see(last_item)

    def _select_rule_by_sid(self, expected_sid):
        """Select the rules-table row whose real rule has ``expected_sid``.

        ``self.rules`` is index-aligned with ``self.tree`` children (refresh_table
        inserts one row per entry in order, including comment/blank rows), so the
        matching rule's list index is also its tree-row index. Comment and blank
        entries are skipped (a comment/blank ``SuricataRule`` defaults ``sid`` to
        1 and must never be matched). Returns True when a unique real rule with
        that SID was found and selected, False otherwise (no SID given, no match,
        or a defensive error) so the caller can fall back to line navigation.
        (jump-to-finding-rule feature.)
        """
        if expected_sid is None:
            return False
        try:
            items = self.tree.get_children()
            for index, rule in enumerate(self.rules):
                if getattr(rule, 'is_comment', False) or getattr(rule, 'is_blank', False):
                    continue
                if getattr(rule, 'sid', None) != expected_sid:
                    continue
                if index >= len(items):
                    return False
                target_item = items[index]
                self.tree.selection_set(target_item)
                self.tree.focus(target_item)
                self.tree.see(target_item)
                return True
        except (tk.TclError, AttributeError):
            return False
        return False

    def jump_to_finding_rule(self, file_path, in_group_line, expected_sid,
                             report_window):
        """Jump from a report finding to its referenced rule in the main editor.

        Same-file: select the row only (no prompt, no reload). Different-file:
        guard the file's existence, run File ▸ Open's full save gate (both
        ``ask_save_changes`` and ``ask_save_pending_changes``) — a Cancel at
        either gate, a failed save, or a missing/unloadable file aborts cleanly
        (report stays open, no file switched). On proceed, load the file via
        ``_load_file_into_editor``, then SID-verify and select the row, then
        close THIS report window and raise the main window. Scoped to the main
        rules-table editor only (jump-to-finding-rule feature).
        """
        # 1. Classify same-file vs different-file by normalized absolute path.
        same = False
        if self.current_file:
            try:
                same = (os.path.normcase(os.path.abspath(file_path))
                        == os.path.normcase(os.path.abspath(self.current_file)))
            except (TypeError, ValueError):
                same = False

        if not same:
            # 3a. Missing file -> non-fatal, abort, leave report open (Req 8.1).
            if not os.path.exists(file_path):
                messagebox.showerror(
                    "File Not Found",
                    "The rule group file could not be found:\n{path}".format(
                        path=file_path))
                return
            # 3b. Full save gate, exactly like open_file. Cancel at either gate
            # (or a failed save) is a clean abort (Req 6.6, 7).
            if self.modified and not self.ask_save_changes():
                return
            if (self.tracking_enabled and self.pending_history
                    and not self.ask_save_pending_changes()):
                return
            # 4. Open the target file. A load error surfaces its own messagebox;
            # abort without closing the report (Req 8.2).
            try:
                self._load_file_into_editor(file_path)
            except Exception:
                return

        # 5. Select the referenced rule. Prefer matching the finding's SID in
        # the now-loaded group: the analyzer's in_group_line counts file lines
        # (including comments/blank lines), which does NOT reliably equal the
        # rules-table row index, so a SID match lands on the exact rule
        # regardless of that skew. Fall back to line-based navigation only when
        # no real rule carries the expected SID (truly stale/changed file) or
        # the finding carried no SID.
        if not self._select_rule_by_sid(expected_sid):
            self._select_rule_row(in_group_line)

        # 6. Close ONLY this report window, then raise the main window.
        try:
            if report_window is not None and report_window.winfo_exists():
                report_window.destroy()
        except tk.TclError:
            pass
        try:
            self.root.lift()
            self.root.focus_force()
        except tk.TclError:
            pass

    def save_file(self):
        """Save the current file"""
        if not self.current_file:
            return self.save_as_file()
        
        return self.save_rules_to_file(self.current_file)
    
    def save_as_file(self):
        """Save the file with a new name"""
        filename = filedialog.asksaveasfilename(
            title="Save Suricata Rules File",
            defaultextension=".suricata",
            filetypes=[("Suricata files", "*.suricata"), ("All files", "*.*")]
        )
        
        if filename:
            if self.save_rules_to_file(filename):
                self.current_file = filename
                self.root.title(f"Suricata Rule Generator - {os.path.basename(filename)}")
                return True
        return False
    
    def save_rules_to_file(self, filename: str) -> bool:
        """Save rules to a file with variable validation and atomic save process"""
        try:
            # Validate filename
            if not filename or not filename.strip():
                raise ValueError("Filename cannot be empty")
            
            # Check directory permissions
            directory = os.path.dirname(os.path.abspath(filename))
            if not os.path.exists(directory):
                raise FileNotFoundError(f"Directory does not exist: {directory}")
            
            if not os.access(directory, os.W_OK):
                raise PermissionError(f"Cannot write to directory: {directory}")
            
            # Rule validation BEFORE any side effect (history migration, write),
            # so Cancel leaves nothing changed. Hard errors first (R10.8):
            # duplicate SIDs and undefined variables block the save.
            hard_error = self.file_manager.find_hard_save_error(self.rules, self.variables)
            if hard_error:
                messagebox.showerror("Validation Error", hard_error)
                return False
            
            # Then the aggregate of rule errors AWS would reject: one
            # acknowledge dialog, never a hard block (R10.1-R10.4).
            try:
                offenders = self.file_manager.collect_rule_group_errors(self.rules, self.variables)
            except Exception as e:
                import logging
                logging.getLogger(__name__).error(
                    "Rule validation failed during save", exc_info=True)
                messagebox.showerror("Save Error", f"Failed to save rules to {filename}:\n\n{str(e)}")
                return False
            if offenders and not self._confirm_rule_errors(offenders, "save"):
                return False
            
            # CRITICAL: If tracking enabled and this is first save, migrate _unsaved_.history
            if self.tracking_enabled and not self.current_file:
                import tempfile
                temp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'user_files')
                if not os.path.exists(temp_dir):
                    temp_dir = tempfile.gettempdir()
                unsaved_history = os.path.join(temp_dir, '_unsaved_.history')
                
                # If _unsaved_.history exists, move/rename it to the new filename
                if os.path.exists(unsaved_history):
                    target_history = filename.replace('.suricata', '.history')
                    if not target_history.endswith('.history'):
                        target_history += '.history'
                    
                    try:
                        # Copy/rename the unsaved history to the new filename
                        import shutil
                        shutil.move(unsaved_history, target_history)
                    except (OSError, IOError):
                        pass  # If move fails, continue anyway
            
            success = self.file_manager.save_rules_to_file(
                filename, self.rules, self.variables, self.tags,
                self.has_header, self.tracking_enabled, self.pending_history
            )
            
            if success:
                # Reload GUIDs from saved history file BEFORE clearing pending_history
                # This ensures we capture GUIDs from all snapshots including those just written
                if self.tracking_enabled and filename:
                    history_filename = filename.replace('.suricata', '.history')
                    if not history_filename.endswith('.history'):
                        history_filename += '.history'
                    
                    if os.path.exists(history_filename):
                        from src.managers.revision_manager import RevisionManager
                        revision_manager = RevisionManager(history_filename)
                        self.rule_guids = revision_manager.extract_rule_guids()
                
                # NOW clear pending_history after GUIDs have been reloaded
                if self.tracking_enabled and self.pending_history:
                    self.pending_history.clear()
                
                self.modified = False
                
                # CRITICAL FIX: Refresh table to display updated header timestamp
                # The header's "Last Modified" timestamp was updated during save_rules_to_file,
                # but the UI needs to be refreshed to show the new value
                self.refresh_table(preserve_selection=True)
                
                self.update_status_bar()
                messagebox.showinfo("Success", f"Rules saved to {filename}")
                return True
            
        except ValueError as e:
            messagebox.showerror("Validation Error", str(e))
        except FileNotFoundError as e:
            messagebox.showerror("Directory Error", str(e))
        except PermissionError as e:
            messagebox.showerror("Permission Error", str(e))
        except OSError as e:
            messagebox.showerror("File System Error", f"Cannot save file: {str(e)}")
        except Exception as e:
            messagebox.showerror("Save Error", f"Failed to save rules to {filename}:\n\n{str(e)}")
        
        return False
    
    def _confirm_rule_errors(self, offenders, context, parent=None) -> bool:
        """Show ONE aggregate dialog listing rule errors; return the user's choice.

        Used by disk save ("save"), export ("export"), and direct deploy
        ("deploy") (R10.1-R10.3, R14.2, R14.3). ``offenders`` is the
        ``[(line_number, code, terse_message)]`` list from
        ``FileManager.collect_rule_group_errors``. Returns True only when the
        user clicks the proceed button; Cancel and closing the window are both
        Cancel. ``parent`` defaults to the main window.

        Per ui-conventions.md: resizable Toplevel with minsize(), buttons
        packed BOTTOM first, no transient(), grab_set(), wait_window() guarded
        by winfo_exists(), read-only Text with mouse-wheel and copy bindings.
        """
        if not offenders:
            return True
        if parent is None:
            parent = self.root

        proceed_labels = {
            "save": "Save anyway",
            "export": "Export anyway",
            "deploy": "Deploy anyway",
        }
        titles = {
            "save": "Rule Errors - Save",
            "export": "Rule Errors - Export",
            "deploy": "Rule Errors - Deploy",
        }
        proceed_text = proceed_labels.get(context, "Continue")

        count = len(offenders)
        heading = f"{count} rule(s) have errors that AWS Network Firewall will reject"
        detail_lines = []
        if context == "deploy":
            detail_lines.append(
                "AWS Network Firewall will reject these rules, so the deploy is likely to fail.")
        detail_lines.append(
            "Review the list below. Cancel to go back and fix the rules, or "
            f"click '{proceed_text}' to continue.")

        result = [False]

        dialog = tk.Toplevel(parent)
        dialog.title(titles.get(context, "Rule Errors"))
        dialog.geometry("720x420")
        dialog.minsize(480, 300)
        dialog.resizable(True, True)
        # NOTE: no transient() call — per ui-conventions.md rule 3.
        try:
            dialog.geometry("+%d+%d" % (
                parent.winfo_rootx() + 100,
                parent.winfo_rooty() + 80
            ))
        except tk.TclError:
            pass

        def on_proceed():
            result[0] = True
            dialog.destroy()

        def on_cancel():
            result[0] = False
            dialog.destroy()

        # ── Buttons packed at BOTTOM first (ui-conventions rule 5) ──
        button_frame = ttk.Frame(dialog)
        button_frame.pack(side=tk.BOTTOM, fill=tk.X, padx=15, pady=(0, 15))
        ttk.Button(button_frame, text="Cancel", command=on_cancel).pack(side=tk.RIGHT)
        ttk.Button(button_frame, text=proceed_text, command=on_proceed).pack(
            side=tk.RIGHT, padx=(0, 5))

        # ── Content ──
        main_frame = ttk.Frame(dialog)
        main_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=15, pady=15)

        ttk.Label(main_frame, text=heading, font=("TkDefaultFont", 11, "bold"),
                  wraplength=660, justify=tk.LEFT).pack(anchor=tk.W, pady=(0, 6))
        for line in detail_lines:
            ttk.Label(main_frame, text=line, wraplength=660,
                      justify=tk.LEFT).pack(anchor=tk.W, pady=(0, 4))

        text_frame = ttk.Frame(main_frame)
        text_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True, pady=(6, 0))
        scrollbar = ttk.Scrollbar(text_frame, orient=tk.VERTICAL)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        text = tk.Text(text_frame, wrap=tk.WORD, height=12, yscrollcommand=scrollbar.set)
        text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.config(command=text.yview)

        for line_number, _code, message in sorted(offenders, key=lambda o: o[0]):
            text.insert(tk.END, f"Line {line_number}: {message}\n")
        text.config(state=tk.DISABLED)

        def on_mousewheel(event):
            if event.num == 4:  # macOS/Linux scroll up
                text.yview_scroll(-3, "units")
            elif event.num == 5:  # macOS/Linux scroll down
                text.yview_scroll(3, "units")
            else:  # Windows/Linux
                text.yview_scroll(int(-1 * (event.delta / 120)), "units")
            return "break"

        def copy_selection(event=None):
            try:
                sel = text.get(tk.SEL_FIRST, tk.SEL_LAST)
                dialog.clipboard_clear()
                dialog.clipboard_append(sel)
            except tk.TclError:
                pass
            return "break"

        text.bind("<MouseWheel>", on_mousewheel)
        text.bind("<Button-4>", on_mousewheel)
        text.bind("<Button-5>", on_mousewheel)
        text.bind("<Control-c>", copy_selection)
        text.bind("<Command-c>", copy_selection)

        # Window close (X) and Escape are Cancel.
        dialog.protocol("WM_DELETE_WINDOW", on_cancel)
        dialog.bind("<Escape>", lambda e: on_cancel())

        try:
            dialog.grab_set()
        except tk.TclError:
            pass

        if dialog.winfo_exists():
            dialog.wait_window()
        return result[0]

    def _check_rules_before_export(self, test_mode, context, parent=None,
                                   default_drop=False) -> bool:
        """Validate the rules exactly as they will be exported/deployed (R14).

        Shared by Terraform export, CloudFormation export (``context="export"``)
        and direct deploy (``context="deploy"``, ``parent`` = AWS config
        dialog). Validates the output of ``_prepare_rules_for_export`` so test
        mode (drop/reject -> ``alert``) cannot produce
        ``REJECT_UNSUPPORTED_PROTOCOL`` (R14.4). In test mode, findings are
        mapped back to the open file's line numbers (Added_Rules shift the
        exported rows), and a rule-length error caused only by the test-mode
        additions gets a note. Duplicate SIDs are a hard
        block (R14.5); every other rule error goes to ONE aggregate
        acknowledge dialog (R14.2). Returns True to proceed, False to abort.
        The undefined-variable hard block is the caller's (it runs first,
        with export/deploy wording).
        """
        # Parent error dialogs to the AWS config dialog when given (deploy),
        # else let messagebox use the default root.
        err_kw = {'parent': parent} if parent is not None else {}
        try:
            export_rules = self.file_manager._prepare_rules_for_export(
                self.rules, test_mode, default_drop)
            hard_error = self.file_manager.find_hard_save_error(
                export_rules, self.variables, check_variables=False)
        except Exception as e:
            import logging
            logging.getLogger(__name__).error(
                "Rule validation failed before %s", context, exc_info=True)
            messagebox.showerror("Export Error", str(e), **err_kw)
            return False
        if hard_error:
            messagebox.showerror("Duplicate SIDs", hard_error, **err_kw)
            return False

        try:
            offenders = self.file_manager.collect_rule_group_errors(export_rules, self.variables)
            if test_mode:
                offenders = self.file_manager.map_test_mode_offenders(
                    offenders, export_rules, self.rules, self.variables)
        except Exception as e:
            import logging
            logging.getLogger(__name__).error(
                "Rule validation failed before %s", context, exc_info=True)
            messagebox.showerror("Export Error", str(e), **err_kw)
            return False
        if not offenders:
            return True
        return self._confirm_rule_errors(offenders, context, parent)
    
    

    

    

    
    
    
    def copy_selected_rules(self):
        """Copy selected rules to clipboard"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select one or more rules to copy.")
            return
        
        # Get selected rule indices - use line numbers from tree when filters active
        indices = []
        for item in selection:
            # Get the line number from the first column (actual line number in file)
            values = self.tree.item(item, 'values')
            if values and values[0]:
                # Convert 1-based line number to 0-based index
                actual_index = int(values[0]) - 1
                indices.append(actual_index)
        
        internal_rules = []  # Rules with new SIDs for internal clipboard
        original_rules = []  # Rules with original SIDs for system clipboard
        
        for index in sorted(indices):
            if index < len(self.rules):
                rule = self.rules[index]
                
                # Create copies for both clipboards
                if getattr(rule, 'is_comment', False):
                    # Comments - same for both clipboards
                    internal_rule = SuricataRule()
                    internal_rule.is_comment = True
                    internal_rule.comment_text = rule.comment_text
                    internal_rules.append(internal_rule)
                    original_rules.append(rule)  # Use original rule object
                elif getattr(rule, 'is_blank', False):
                    # Blank lines - same for both clipboards
                    internal_rule = SuricataRule()
                    internal_rule.is_blank = True
                    internal_rules.append(internal_rule)
                    original_rules.append(rule)  # Use original rule object
                else:
                    # Regular rules - different SIDs for each clipboard.
                    # Internal clipboard: fresh date-based SID to avoid conflicts.
                    # (Note: paste_rules re-assigns SIDs at paste time; this keeps
                    # the internal clipboard's SIDs sane/consecutive in the interim.)
                    used_for_copy = {r.sid for r in self.rules
                                     if not getattr(r, 'is_comment', False)
                                     and not getattr(r, 'is_blank', False)}
                    used_for_copy.update(
                        ir.sid for ir in internal_rules
                        if not getattr(ir, 'is_comment', False)
                        and not getattr(ir, 'is_blank', False)
                    )
                    new_sid = suggest_next_sid(used_for_copy)
                    
                    internal_rule = SuricataRule(
                        action=rule.action,
                        protocol=rule.protocol,
                        src_net=rule.src_net,
                        src_port=rule.src_port,
                        dst_net=rule.dst_net,
                        dst_port=rule.dst_port,
                        message=rule.message,
                        content=rule.content,
                        sid=new_sid,
                        direction=rule.direction,
                        original_options=rule.original_options,
                        rev=rule.rev  # Preserve rev from source rule
                    )
                    internal_rules.append(internal_rule)
                    original_rules.append(rule)  # Use original rule object with original SID
        
        # Store internal clipboard (with new SIDs for conflict-free pasting)
        self.clipboard = internal_rules
        
        # Copy to system clipboard (with original SIDs as displayed in table)
        rule_strings = []
        for rule in original_rules:
            if getattr(rule, 'is_comment', False):
                rule_strings.append(rule.comment_text)
            elif getattr(rule, 'is_blank', False):
                rule_strings.append('')
            else:
                rule_strings.append(rule.to_string())
        
        clipboard_text = '\n'.join(rule_strings)
        self.root.clipboard_clear()
        self.root.clipboard_append(clipboard_text)
        
        # Track what we last copied so we can detect external clipboard content
        self._last_copied_text = clipboard_text
        
        # Enable paste button
        if hasattr(self, 'paste_button'):
            self.paste_button.config(state="normal")
        
        # Copy operations are not tracked - only paste operations are tracked for better usefulness
        count = len(internal_rules)
        
        rule_text = "rule" if count == 1 else "rules"
        messagebox.showinfo("Copy", f"Copied {count} {rule_text} to clipboard.")
    
    def get_system_clipboard_content(self) -> Optional[str]:
        """Safely get content from system clipboard"""
        try:
            content = self.root.clipboard_get()
            return content
        except tk.TclError:
            return None  # No clipboard content or access denied
    
    
    def parse_clipboard_text(self, clipboard_text: str) -> List[SuricataRule]:
        """Parse clipboard text into SuricataRule objects with auto-conversion for port brackets"""
        rules = []
        lines = clipboard_text.strip().split('\n')
        # Shared rule validator, built lazily once per call (not per line)
        validator = None
        
        for line in lines:
            line = line.strip()
            if not line:
                # Blank line
                blank_rule = SuricataRule()
                blank_rule.is_blank = True
                rules.append(blank_rule)
            elif line.startswith('#'):
                # Comment line
                comment_rule = SuricataRule()
                comment_rule.is_comment = True
                comment_rule.comment_text = line
                rules.append(comment_rule)
            else:
                # Auto-convert port ranges to bracket format before parsing
                corrected_line = self.file_manager._auto_correct_port_brackets(line)
                
                # Try to parse as Suricata rule
                parsed_rule = SuricataRule.from_string(corrected_line)
                if parsed_rule:
                    # If rule doesn't have rev keyword, set default rev=1
                    if not re.search(r'rev:\d+', corrected_line):
                        parsed_rule.rev = 1
                    
                    # Normalize keyword ordering immediately (WYSIWYG behavior)
                    # Reconstruct original_options with msg first for consistent display
                    options_parts = []
                    if parsed_rule.message:
                        options_parts.append(f'msg:"{parsed_rule.message}"')
                    if parsed_rule.content:
                        content_cleaned = parsed_rule.content.rstrip(';')
                        options_parts.append(content_cleaned)
                    options_parts.append(f'sid:{parsed_rule.sid}')
                    options_parts.append(f'rev:{parsed_rule.rev}')
                    parsed_rule.original_options = '; '.join(options_parts)
                    
                    # Validate the parsed rule has valid syntax
                    validation_errors = []
                    
                    # Validate action
                    if parsed_rule.action.lower() not in SuricataConstants.SUPPORTED_ACTIONS:
                        validation_errors.append(f"invalid action '{parsed_rule.action}'")
                    
                    # Validate protocol
                    if parsed_rule.protocol.lower() not in SuricataConstants.SUPPORTED_PROTOCOLS:
                        validation_errors.append(f"invalid protocol '{parsed_rule.protocol}'")
                    
                    # Validate source network (silent validation for paste)
                    # Use validate_network_field so negation (!$HOME_NET), groups, and
                    # negated groups (![...]) are accepted just like the rule editor.
                    if not self.validate_network_field(parsed_rule.src_net, "Source Network", show_error=False):
                        validation_errors.append(f"invalid source network '{parsed_rule.src_net}'")
                    
                    # Validate destination network (silent validation for paste)
                    if not self.validate_network_field(parsed_rule.dst_net, "Dest Network", show_error=False):
                        validation_errors.append(f"invalid destination network '{parsed_rule.dst_net}'")
                    
                    # Validate source port (suppress messagebox errors during validation)
                    if not self.validate_port_list(parsed_rule.src_port):
                        validation_errors.append(f"invalid source port '{parsed_rule.src_port}'")
                    
                    # Validate destination port (suppress messagebox errors during validation)
                    if not self.validate_port_list(parsed_rule.dst_port):
                        validation_errors.append(f"invalid destination port '{parsed_rule.dst_port}'")
                    
                    # If there are validation errors, comment out the rule
                    if validation_errors:
                        error_rule = SuricataRule()
                        error_rule.is_comment = True
                        error_summary = ', '.join(validation_errors)
                        error_rule.comment_text = f"# [VALIDATION ERROR: {error_summary}] {corrected_line}"
                        rules.append(error_rule)
                    else:
                        # Field checks passed - run the shared rule-local
                        # keyword/content checks (no dialogs; R9). One
                        # validator per parse_clipboard_text call.
                        if validator is None:
                            validator = RuleValidator(load_keywords_data(), self.variables)
                        comment_text = paste_validation_comment(validator, parsed_rule, corrected_line)
                        if comment_text is not None:
                            error_rule = SuricataRule()
                            error_rule.is_comment = True
                            error_rule.comment_text = comment_text
                            rules.append(error_rule)
                        else:
                            # Valid rule - add it
                            rules.append(parsed_rule)
                else:
                    # Malformed rule - insert as comment with error note
                    error_rule = SuricataRule()
                    error_rule.is_comment = True
                    error_rule.comment_text = f"# [PARSE ERROR] {corrected_line}"
                    rules.append(error_rule)
        
        return rules
    
    
    def assign_safe_sids(self, new_rules: List[SuricataRule]) -> None:
        """Assign safe SIDs to avoid conflicts with existing rules
        
        Only reassigns SIDs when there's an actual conflict. Preserves original
        SIDs when they don't conflict with existing rules. When a conflict is
        found, the replacement SID uses the date-based scheme (YYMMDDNNNN),
        allocated consecutively across the pasted batch so multiple conflicting
        rules get sequential same-day SIDs without colliding with each other.
        """
        import re
        
        # Build set of SIDs from existing rules in the program
        existing_sids = {rule.sid for rule in self.rules 
                         if not getattr(rule, 'is_comment', False) 
                         and not getattr(rule, 'is_blank', False)}
        
        # Also include ALL SIDs from the new rules being pasted so a renumbered
        # SID never collides with a later (as-yet-unprocessed) rule in the batch.
        all_new_sids = {rule.sid for rule in new_rules 
                        if not getattr(rule, 'is_comment', False) 
                        and not getattr(rule, 'is_blank', False)}
        
        # Complete picture of every SID currently spoken for.
        all_sids_in_use = existing_sids | all_new_sids
        
        for rule in new_rules:
            if getattr(rule, 'is_comment', False) or getattr(rule, 'is_blank', False):
                continue
            
            if rule.sid in existing_sids:
                # Conflict detected - allocate a fresh date-based SID that does not
                # collide with anything already in use (existing or in-batch).
                new_sid = suggest_next_sid(all_sids_in_use)
                
                rule.sid = new_sid
                # Update original_options to reflect new SID
                if rule.original_options:
                    rule.original_options = re.sub(r'sid:\d+', f'sid:{new_sid}', rule.original_options)
                
                # Mark the new SID as taken. We intentionally do NOT free the old
                # SID: a duplicate of it may appear later in this same batch, and
                # it may also still belong to an existing rule.
                all_sids_in_use.add(new_sid)
                existing_sids.add(new_sid)
            else:
                # No conflict - keep original SID and add to existing set
                existing_sids.add(rule.sid)

    def paste_rules(self):
        """Paste rules from clipboard at selected position or end"""
        # Determine paste position using ACTUAL line numbers (critical when filters active)
        selection = self.tree.selection()
        if selection:
            selected_item = selection[0]
            values = self.tree.item(selected_item, 'values')
            if values and values[0]:
                # Convert 1-based line number to 0-based index, then +1 for "after"
                paste_index = int(values[0])
            else:
                paste_index = len(self.rules)  # Fallback to end if can't determine position
        else:
            paste_index = len(self.rules)  # At end if no selection
        
        # Enhanced clipboard logic - check both internal and system clipboard
        rules_to_paste = []
        source = "internal"
        
        # Get system clipboard content first to compare
        system_content = self.get_system_clipboard_content()
        
        # Check if we should prefer system clipboard over internal clipboard
        use_system_clipboard = False
        
        if system_content and system_content.strip():
            # Check if system clipboard has different content than what we last copied
            if hasattr(self, '_last_copied_text'):
                # If system clipboard content is different from our last copy, prefer system
                if system_content.strip() != self._last_copied_text.strip():
                    use_system_clipboard = True
            else:
                # No record of last copy, check if system content looks like rules
                if any(keyword in system_content.lower() for keyword in ['alert', 'drop', 'pass', 'reject', 'sid:', '->', 'tcp', 'udp', 'http']):
                    use_system_clipboard = True
        
        if use_system_clipboard and system_content:
            # Use system clipboard for external rules
            rules_to_paste = self.parse_clipboard_text(system_content)
            if rules_to_paste:
                # Assign safe SIDs to avoid conflicts
                self.assign_safe_sids(rules_to_paste)
                source = "external"
        elif self.clipboard:
            # Use internal clipboard - but still need to create deep copies and reassign SIDs
            import copy
            import re
            rules_to_paste = []
            
            # SIDs currently in use, tracked as we allocate so a multi-rule paste
            # gets consecutive, non-conflicting SIDs.
            sids_in_use = {rule.sid for rule in self.rules
                           if not getattr(rule, 'is_comment', False)
                           and not getattr(rule, 'is_blank', False)}
            
            # Internal-clipboard paste is an extension of interactive authoring, so
            # it honors the session override anchor: when the user has been
            # hand-numbering (e.g. 100, 101, 102), pasting their own rules continues
            # that sequence (103, 104, ...) and advances the anchor. With no anchor,
            # fall back to the date-based scheme.
            for rule in self.clipboard:
                rule_copy = copy.deepcopy(rule)
                
                # Assign new SID for non-comment/non-blank rules
                if not getattr(rule_copy, 'is_comment', False) and not getattr(rule_copy, 'is_blank', False):
                    if self.sid_override_anchor is not None:
                        # Continue the manual sequence, skipping occupied SIDs, and
                        # advance the anchor so subsequent pastes/rules continue on.
                        new_sid = self._next_anchored_sid(self.sid_override_anchor, sids_in_use)
                        self.sid_override_anchor = new_sid
                    else:
                        new_sid = suggest_next_sid(sids_in_use)
                    
                    rule_copy.sid = new_sid
                    sids_in_use.add(new_sid)
                    # Update original_options with new SID
                    if rule_copy.original_options:
                        rule_copy.original_options = re.sub(r'sid:\d+', f'sid:{new_sid}', rule_copy.original_options)
                
                rules_to_paste.append(rule_copy)
            source = "internal"
        elif system_content:
            # Fallback to system clipboard even if it doesn't look like rules
            rules_to_paste = self.parse_clipboard_text(system_content)
            if rules_to_paste:
                # Assign safe SIDs to avoid conflicts
                self.assign_safe_sids(rules_to_paste)
                source = "external"
        
        if not rules_to_paste:
            messagebox.showwarning("Warning", "No rules in clipboard to paste.")
            return
        
        # Calculate count early for use in history entries
        count = len(rules_to_paste)
        
        # Validate port fields in pasted rules before inserting
        invalid_rules = []
        for i, rule in enumerate(rules_to_paste):
            # Skip comments and blank lines
            if getattr(rule, 'is_comment', False) or getattr(rule, 'is_blank', False):
                continue
            
            # Validate source and destination ports
            if not self.validate_port_list(rule.src_port):
                invalid_rules.append(f"Rule {i+1}: Invalid source port '{rule.src_port}'")
            if not self.validate_port_list(rule.dst_port):
                invalid_rules.append(f"Rule {i+1}: Invalid destination port '{rule.dst_port}'")
        
        # If there are invalid port fields, show error and cancel paste
        if invalid_rules:
            error_msg = "Cannot paste rules with invalid port fields:\n\n" + "\n".join(invalid_rules[:5])
            if len(invalid_rules) > 5:
                error_msg += f"\n... and {len(invalid_rules) - 5} more validation errors"
            error_msg += "\n\nPlease fix the port fields in the source and try again."
            messagebox.showerror("Port Validation Error", error_msg)
            return
        
        # Save state for undo
        self.save_undo_state()
        
        # If tracking enabled, create baseline snapshots for pasted rules at their current rev
        if self.tracking_enabled:
            from src.managers.revision_manager import RevisionManager
            
            # Build history filename
            if self.current_file:
                history_filename = self.current_file.replace('.suricata', '.history')
                if not history_filename.endswith('.history'):
                    history_filename += '.history'
            else:
                # Use temporary filename for unsaved files
                import tempfile
                temp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'user_files')
                if not os.path.exists(temp_dir):
                    temp_dir = tempfile.gettempdir()
                history_filename = os.path.join(temp_dir, '_unsaved_.history')
            
            # Check if history file exists on disk
            history_file_exists = os.path.exists(history_filename)
            
            # CRITICAL BUG FIX: Also check if baseline snapshots exist in pending_history
            # This handles the case where tracking was enabled on a new file (snapshots in pending_history, not on disk)
            has_pending_snapshots = any(
                'rule_snapshot' in entry.get('details', {})
                for entry in self.pending_history
            )
            
            # Determine if we should create snapshot
            if not history_file_exists and has_pending_snapshots:
                # New file with baseline snapshots in pending_history - v2.0 mode
                should_create_snapshot = True
                revision_manager = RevisionManager(history_filename)
            elif not history_file_exists:
                # New file without baseline snapshots - will be v2.0 when created
                should_create_snapshot = True
                revision_manager = RevisionManager(history_filename)
            else:
                # Existing file - check format version on disk
                revision_manager = RevisionManager(history_filename)
                needs_upgrade, version = revision_manager.detect_format_and_upgrade_needed()
                should_create_snapshot = not needs_upgrade
            
            # Only save snapshots if format is v2.0 (user accepted upgrade or new file)
            if should_create_snapshot:
                # Create baseline snapshots for all pasted rules (skip comments/blanks)
                import datetime
                timestamp = datetime.datetime.now().isoformat()
                
                for rule in rules_to_paste:
                    if not getattr(rule, 'is_comment', False) and not getattr(rule, 'is_blank', False):
                        # Generate GUID for this pasted rule
                        rule_guid = revision_manager.generate_rule_guid()
                        self.rule_guids[rule.sid] = rule_guid
                        
                        # Save baseline snapshot for pasted rule at its current rev
                        history_details = {
                            'line': paste_index + 1,
                            'sid': rule.sid,
                            'action': rule.action,
                            'message': rule.message
                        }
                        
                        # Create snapshot entry with GUID (deferred - stored in pending_history)
                        snapshot_entry = revision_manager.save_change_with_snapshot(
                            rule,
                            'rule_added',
                            history_details,
                            self.get_version_number(),
                            timestamp,
                            rule_guid=rule_guid
                        )
                        
                        # Add to pending_history (will be written on file save)
                        self.pending_history.append(snapshot_entry)
            else:
                # Legacy v1.0 format - use regular history entry (pending until save)
                # Collect details about pasted rules for better tracking
                pasted_rules_details = []
                for rule in rules_to_paste:
                    if getattr(rule, 'is_comment', False):
                        pasted_rules_details.append({'type': 'comment', 'text': rule.comment_text[:50] + '...' if len(rule.comment_text) > 50 else rule.comment_text})
                    elif getattr(rule, 'is_blank', False):
                        pasted_rules_details.append({'type': 'blank'})
                    else:
                        pasted_rules_details.append({'type': 'rule', 'action': rule.action, 'sid': rule.sid, 'message': rule.message[:30] + '...' if len(rule.message) > 30 else rule.message})
                
                self.add_history_entry('rules_pasted', {'line': paste_index + 1, 'count': count, 'rules': pasted_rules_details})
        else:
            # Tracking disabled - use regular history entry
            # Collect details about pasted rules for better tracking
            pasted_rules_details = []
            for rule in rules_to_paste:
                if getattr(rule, 'is_comment', False):
                    pasted_rules_details.append({'type': 'comment', 'text': rule.comment_text[:50] + '...' if len(rule.comment_text) > 50 else rule.comment_text})
                elif getattr(rule, 'is_blank', False):
                    pasted_rules_details.append({'type': 'blank'})
                else:
                    pasted_rules_details.append({'type': 'rule', 'action': rule.action, 'sid': rule.sid, 'message': rule.message[:30] + '...' if len(rule.message) > 30 else rule.message})
            
            self.add_history_entry('rules_pasted', {'line': paste_index + 1, 'count': count, 'rules': pasted_rules_details})
        
        # Insert rules from clipboard
        for i, rule in enumerate(rules_to_paste):
            self.rules.insert(paste_index + i, rule)
        
        self.refresh_table()
        self.modified = True
        # Auto-detect variables after paste operation. Paste preserves @/$
        # variable references verbatim (R11.2) and auto_detect only creates
        # entries for undefined @ vars (typed per the file's active mode); it
        # never renames or reclassifies an existing referenced variable.
        self.auto_detect_variables()
        self.update_status_bar()
        self._invalidate_ai_cache()

        # Paste exclusivity (R11.3): if the resulting @ variable set mixes
        # container and reference types, warn consistently with the other
        # invalid-paste messageboxes above rather than silently leaving a
        # mixed-type file. auto_detect assigns a single file-level type, so a
        # true mix implies pre-existing mixed state; guard defensively per R11.3.
        is_valid, exclusivity_message = self.file_manager._check_reference_exclusivity(self.variables)
        if not is_valid:
            messagebox.showwarning(
                "Reference-Type Exclusivity Warning",
                "The pasted rules resulted in a file that mixes container "
                "association and traditional reference variables.\n\n"
                f"{exclusivity_message}"
            )
            return

        # Show appropriate success message based on source
        rule_text = "rule" if count == 1 else "rules"
        source_text = " from external source" if source == "external" else ""
        
        # Use paste_index which was calculated before table refresh
        if paste_index < len(self.rules) - count:  # If we pasted before the end
            position_text = f"after line {paste_index}"
        else:
            position_text = "at end of file"
        
        messagebox.showinfo("Paste", f"Pasted {count} {rule_text}{source_text} {position_text}.")
    
    def deselect_item(self, item):
        """Deselect a tree item"""
        try:
            self.tree.selection_remove(item)
            self.selected_rule_index = None
            self.ui_manager.hide_all_editor_fields()
        except tk.TclError:
            pass
    

    
    def import_domain_list(self):
        """Import domain list with source selection (file or AWS)"""
        # Show source selection dialog
        source = self.domain_list_importer.show_import_source_dialog()
        
        if source == 'file':
            # File import - use existing bulk import dialog
            self.domain_importer.show_bulk_import_dialog()
        
        elif source == 'aws':
            # AWS import workflow - now returns list of rule groups
            rule_groups_list = self.domain_list_importer.browse_aws_domain_lists()
            if rule_groups_list:
                # Handle single or multiple selections
                if len(rule_groups_list) == 1:
                    # Single selection - use existing single import method
                    self.domain_list_importer.import_from_aws(rule_groups_list[0])
                else:
                    # Multiple selections - use new multi-import method
                    self.domain_list_importer.import_from_aws_multi(rule_groups_list)
    
    def on_closing(self):
        """Handle application closing"""
        if self.modified and not self.ask_save_changes():
            return
        self.root.destroy()

    def export_file(self):
        """Export rules as Terraform, CloudFormation, or AWS direct deploy with optional test mode"""
        if not self.rules:
            messagebox.showwarning("Warning", "No rules to export.")
            return
        
        # STEP 1: Show export options dialog FIRST
        export_options = self.show_export_options_dialog()
        if not export_options:
            return  # User cancelled
        
        export_format = export_options['format']  # 'terraform', 'cloudformation', or 'aws'
        test_mode = export_options['test_mode']  # True or False
        default_drop = bool(test_mode and export_options.get('default_drop', False))
        run_analyzer = export_options.get('run_analyzer', False)  # True or False
        # Validated in the Export Options window (whole number, at least the
        # rule count, at most the AWS maximum).
        capacity = export_options.get('capacity')

        # STEP 1.2: A test-mode conversion error (reserved flowbit name,
        # tag-like message, no free SIDs) stops the export before any file
        # write or AWS call.
        if test_mode:
            conversion = convert_for_test_mode(self.rules, default_drop=default_drop)
            if conversion.error:
                messagebox.showerror("Cannot Export in Test Mode", conversion.error)
                return
        
        # STEP 1.5: Run analyzer if requested (before proceeding to export)
        if run_analyzer:
            # Run EXISTING analyzer (no changes to analyzer itself)
            actual_rules = [r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
            
            # Create progress dialog for analysis
            progress_dialog = tk.Toplevel(self.root)
            progress_dialog.title("Analyzing Rules")
            progress_dialog.geometry("400x170")
            progress_dialog.transient(self.root)
            progress_dialog.grab_set()
            progress_dialog.resizable(False, False)
            
            # Center the progress dialog
            progress_dialog.geometry("+%d+%d" % (self.root.winfo_rootx() + 200, self.root.winfo_rooty() + 200))
            
            # Progress frame
            progress_frame = ttk.Frame(progress_dialog)
            progress_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
            
            # Status label
            status_label = ttk.Label(progress_frame, text=f"Analyzing {len(actual_rules)} rules for conflicts...")
            status_label.pack(pady=(0, 10))
            
            # Progress bar
            progress_bar = ttk.Progressbar(progress_frame, mode='determinate', length=350)
            progress_bar.pack(pady=(0, 10))
            
            # Progress text label
            progress_text = ttk.Label(progress_frame, text="0%")
            progress_text.pack(pady=(0, 10))
            
            # Cancel button
            cancel_requested = [False]
            
            def on_cancel():
                cancel_requested[0] = True
                progress_dialog.destroy()
            
            cancel_button = ttk.Button(progress_frame, text="Cancel", command=on_cancel)
            cancel_button.pack()
            
            # Force dialog to display
            progress_dialog.update()
            
            # Perform analysis
            conflicts = self.rule_analyzer.analyze_rule_conflicts(
                self.rules, self.variables, 
                progress_bar, progress_text, progress_dialog, cancel_requested
            )
            
            # Close progress dialog
            try:
                progress_dialog.destroy()
            except:
                pass
            
            # Check if cancelled
            if cancel_requested[0]:
                return
            
            # Count conflicts by severity through the SAME helper the report
            # status bar uses, so the pre-export summary dialog and the report
            # window agree exactly (two-axis Category/Severity model). This
            # reads each finding's per-item severity (incl. the Informational
            # protocol-layering reframe) and counts every category, instead of
            # the former hand-maintained bucketing that mis-filed all
            # protocol-layering as warning and omitted some AWS categories.
            summary_counts = self._summarize_conflict_counts(conflicts)
            critical_count = summary_counts['critical']
            warning_count = summary_counts['warning']
            info_count = summary_counts['info']
            
            # Show summary dialog with categorized counts
            choice = self.show_export_analysis_summary(critical_count, warning_count, info_count, conflicts)
            
            if choice == 'view_report':
                self.show_analysis_report(conflicts)
                return  # Stop export flow, let user review
            elif choice == 'cancel':
                return  # User wants to fix issues first
            # else 'continue' - proceed with export
        
        # STEP 2: Handle AWS export format separately
        if export_format == 'aws':
            # Show AWS configuration dialog
            self.show_aws_rule_group_config_dialog(test_mode, default_drop, capacity)
            return
        
        # STEP 2.5: Prompt for the rule group name to embed in the IaC template
        # (Terraform/CloudFormation). Mirrors the Direct Deploy name dialog
        # (filename-based suggestion + AWS-name validation) without the region
        # selector or Help button. Cancelling aborts the export.
        rule_group_name = self.show_iac_rule_group_name_dialog(
            export_format, test_mode, default_drop, capacity=capacity)
        if not rule_group_name:
            return  # User cancelled
        
        # STEP 2.6: Block on undefined variables (same check as Direct Deploy).
        undefined_vars = self._get_undefined_variables()
        if undefined_vars:
            var_list = '\n'.join(f"  • {var}" for var in undefined_vars)
            messagebox.showerror(
                "Undefined Variables",
                f"Cannot export with undefined variables:\n\n{var_list}\n\n"
                "Please define these variables in the Variables tab before exporting."
            )
            return

        # STEP 2.62: Block when two @ variables share one ARN; AWS rejects
        # the rule group (same check as Direct Deploy).
        arns_ok, duplicate_message = self.file_manager._check_duplicate_reference_arns(
            self.variables)
        if not arns_ok:
            messagebox.showerror("Duplicate Reference ARNs", duplicate_message)
            return
        
        # STEP 2.65: Duplicate-SID hard block, then ONE aggregate acknowledge
        # dialog for rule errors AWS would reject, validated on the rules as
        # exported (test-mode conversion applied) (R14.1, R14.2, R14.4, R14.5).
        if not self._check_rules_before_export(test_mode, "export",
                                               default_drop=default_drop):
            return
        
        # STEP 2.7: Enforce the AWS 2 MB rules-string limit before writing the
        # template. Applies to both Terraform and CloudFormation (this is the
        # Network Firewall RulesString limit, independent of the
        # CloudFormation template-size checks below).
        within_limit, size_bytes, max_bytes = self.file_manager.check_rules_string_size(
            self.rules, test_mode, default_drop
        )
        if not within_limit:
            messagebox.showerror(
                "Rules Too Large",
                f"The rules string is {size_bytes:,} bytes, which exceeds the AWS "
                f"Network Firewall limit of {max_bytes:,} bytes (2 MB).\n\n"
                f"The export has been cancelled. To reduce the size:\n"
                f"• Remove or consolidate rules\n"
                f"• Shorten rule messages and content\n"
                f"• Split the rules across multiple rule groups"
            )
            return
        
        # STEP 3: Show file save dialog with appropriate defaults for Terraform/CloudFormation.
        # Seed the default filename from the chosen rule group name.
        if export_format == 'terraform':
            file_extension = ".tf"
            filetypes = [("Terraform files", "*.tf"), ("All files", "*.*")]
            initial_filename = f"{rule_group_name}.tf"
        else:  # cloudformation
            file_extension = ".cft"
            filetypes = [("CloudFormation templates", "*.cft"), ("All files", "*.*")]
            initial_filename = f"{rule_group_name}.cft"
        
        filename = filedialog.asksaveasfilename(
            title="Export Infrastructure Template",
            initialfile=initial_filename,
            filetypes=filetypes,
            defaultextension=file_extension
        )
        
        if filename:
            # STEP 2.9: Warn when container references exceed the AWS limit of 30
            # (R7.5). Non-blocking: allow the user to proceed (AWS is authoritative).
            # The template generators are pure (no UI), so the warning lives here.
            if self.variables and self.file_manager.active_reference_mode(self.variables) == "container":
                container_count = sum(
                    1 for name, entry in self.variables.items()
                    if name.startswith('@') and isinstance(entry, dict)
                    and entry.get("type") == "container"
                )
                if container_count > 30:
                    proceed = messagebox.askyesno(
                        "Container Association Limit Exceeded",
                        f"This rule group has {container_count} container association "
                        f"references, but AWS Network Firewall allows at most 30 per "
                        f"rule group.\n\nAWS will reject the deployment if it exceeds "
                        f"the limit.\n\nDo you want to continue with the export anyway?"
                    )
                    if not proceed:
                        return

            # STEP 3: Generate content with test_mode parameter and tags.
            # The pure generators raise ValueError on a mixed reference/container
            # file (Reference_Exclusivity_Rule, R7.4); surface it and abort.
            try:
                if export_format == "terraform":
                    content = self.file_manager.generate_terraform_template(
                        self.rules, self.variables, self.tags, test_mode=test_mode,
                        default_drop=default_drop, rule_group_name=rule_group_name,
                        capacity=capacity
                    )
                else:  # cloudformation
                    content = self.file_manager.generate_cloudformation_template(
                        self.rules, self.variables, self.tags, test_mode=test_mode,
                        default_drop=default_drop, rule_group_name=rule_group_name,
                        capacity=capacity
                    )
            except ValueError as e:
                messagebox.showerror("Reference-Type Exclusivity Violation", str(e))
                return

            # AWS CloudFormation Quota Validation (Priority 1 & 2)
            # Validate CloudFormation template size against AWS limits
            if export_format == "cloudformation":
                template_size = len(content.encode('utf-8'))
                rule_count = len([r for r in self.rules if not getattr(r, 'is_comment', False) 
                                 and not getattr(r, 'is_blank', False)])
                
                # Check against 1 MB S3 limit (hard limit)
                if template_size > 1048576:  # 1 MB
                    messagebox.showerror(
                        "CloudFormation Template Too Large",
                        f"CloudFormation template size: {template_size:,} bytes ({template_size/1024/1024:.2f} MB)\n"
                        f"AWS S3 limit: 1,048,576 bytes (1 MB)\n\n"
                        f"Your template with {rule_count} rules exceeds the maximum "
                        f"CloudFormation template size.\n\n"
                        f"This template cannot be deployed to AWS.\n\n"
                        f"Solutions:\n"
                        f"• Reduce rule count (currently {rule_count} rules)\n"
                        f"• Use Terraform export instead (no size limits)\n"
                        f"• Split rules into multiple rule groups"
                    )
                    return
                
                # Check against 51.2 KB direct API limit (requires S3)
                elif template_size > 51200:  # 51.2 KB
                    response = messagebox.askyesno(
                        "CloudFormation Template Requires S3",
                        f"CloudFormation template size: {template_size:,} bytes ({template_size/1024:.1f} KB)\n"
                        f"Direct API limit: 51,200 bytes (51.2 KB)\n\n"
                        f"⚠️ This template is too large for direct API deployment.\n"
                        f"You MUST upload it to S3 before deploying.\n\n"
                        f"Deployment steps:\n"
                        f"1. Upload template to S3 bucket\n"
                        f"2. Deploy using S3 URL:\n"
                        f"   aws cloudformation create-stack --template-url s3://...\n\n"
                        f"S3 limit: 1,048,576 bytes (1 MB)\n"
                        f"Your template: {template_size:,} bytes ({(template_size/1048576)*100:.1f}% of S3 limit)\n\n"
                        f"Continue with export?\n"
                        f"(Template will be saved but requires S3 upload before deployment)"
                    )
                    if not response:
                        return
                
                # Warn if approaching 51.2 KB limit but still safe for direct API
                elif template_size > 45000:  # Within 6 KB of limit
                    messagebox.showwarning(
                        "CloudFormation Template Approaching Size Limit",
                        f"CloudFormation template size: {template_size:,} bytes ({template_size/1024:.1f} KB)\n"
                        f"Direct API limit: 51,200 bytes (51.2 KB)\n"
                        f"Remaining: {51200 - template_size:,} bytes\n\n"
                        f"Your template is approaching the direct API size limit.\n"
                        f"Consider using Terraform export for larger rule sets."
                    )
            
            try:
                # Validate directory permissions before writing
                directory = os.path.dirname(os.path.abspath(filename))
                if not os.path.exists(directory):
                    raise FileNotFoundError(f"Directory does not exist: {directory}")
                
                if not os.access(directory, os.W_OK):
                    raise PermissionError(f"Cannot write to directory: {directory}")
                
                # Use newline='' to prevent Python from converting \n to \r\n on Windows
                # This ensures Unix line endings (LF) are preserved in the exported file
                with open(filename, 'w', encoding='utf-8', newline='') as f:
                    f.write(content)
                
                # STEP 4: Log export if tracking enabled
                if self.tracking_enabled:
                    export_details = {
                        'format': export_format,
                        'test_mode': test_mode,
                        'filename': os.path.basename(filename),
                        'rule_count': len([r for r in self.rules 
                                          if not getattr(r, 'is_comment', False) 
                                          and not getattr(r, 'is_blank', False)])
                    }
                    # Capacity written to the template (Req 10.3)
                    if capacity is not None:
                        export_details['capacity'] = capacity
                    if test_mode:
                        export_details['precedence_simulation'] = True
                        export_details['default_drop_emulation'] = default_drop
                    action = 'test_export' if test_mode else 'production_export'
                    self.add_history_entry(action, export_details)
                    self.write_last_export_entry_to_history()
                
                # STEP 5: Show appropriate success message
                if test_mode:
                    format_display = "Terraform" if export_format == "terraform" else "CloudFormation"
                    added = self._test_mode_counts(default_drop)[1]
                    messagebox.showinfo(
                        "Test Export Complete",
                        test_mode_export.success_message(
                            "Successfully exported %s template for testing." % format_display,
                            os.path.basename(filename), added)
                    )
                else:
                    messagebox.showinfo("Success", f"Successfully exported {export_format.title()} template to {filename}")
                
            except FileNotFoundError as e:
                messagebox.showerror("Directory Error", str(e))
            except PermissionError as e:
                messagebox.showerror("Permission Error", str(e))
            except OSError as e:
                messagebox.showerror("File System Error", f"Cannot write export file: {str(e)}")
            except Exception as e:
                messagebox.showerror("Export Error", f"Failed to export {export_format} template to {filename}:\n\n{str(e)}")
    
    def show_export_options_dialog(self):
        """Show export options dialog with format, test mode, analyzer option, and prerequisite warning
        
        Returns:
            dict: {'format': 'terraform'|'cloudformation'|'aws', 'test_mode': bool,
                   'default_drop': bool, 'run_analyzer': bool, 'capacity': int}
            or None if cancelled. 'capacity' is the validated rule group
            capacity from the "Rule group capacity" box.
        """
        dialog = tk.Toplevel(self.root)
        dialog.title("Export Options")
        dialog.geometry("520x350")  # Initial size (resized to fit when test mode changes)
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(True, True)
        
        # Center dialog
        dialog.geometry("+%d+%d" % (
            self.root.winfo_rootx() + 250,
            self.root.winfo_rooty() + 200
        ))
        
        main_frame = ttk.Frame(dialog)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Format selection
        ttk.Label(main_frame, text="Export Format:", 
                 font=("TkDefaultFont", 10, "bold")).pack(anchor=tk.W, pady=(0, 10))
        
        format_var = tk.StringVar(value='terraform')
        ttk.Radiobutton(main_frame, text="Terraform (.tf)", 
                       variable=format_var, value='terraform').pack(anchor=tk.W, padx=20)
        ttk.Radiobutton(main_frame, text="CloudFormation (.cft)", 
                       variable=format_var, value='cloudformation').pack(anchor=tk.W, padx=20, pady=(5, 0))
        
        # AWS option - disable if boto3 not installed
        aws_frame = ttk.Frame(main_frame)
        aws_frame.pack(fill=tk.X, pady=(5, 0))
        
        aws_radio = ttk.Radiobutton(aws_frame, text="AWS Network Firewall (Direct Deploy)", 
                       variable=format_var, value='aws')
        aws_radio.pack(anchor=tk.W, padx=20)
        
        if not HAS_BOTO3:
            aws_radio.config(state='disabled')
            ttk.Label(aws_frame,
                     text="Requires boto3 - run: pip install boto3",
                     font=("TkDefaultFont", 9), foreground="#999999").pack(anchor=tk.W, padx=(45, 0))
        
        # Separator
        ttk.Separator(main_frame, orient=tk.HORIZONTAL).pack(fill=tk.X, pady=15)
        
        # Options section
        ttk.Label(main_frame, text="Options:", 
                 font=("TkDefaultFont", 10, "bold")).pack(anchor=tk.W, pady=(0, 5))
        
        test_mode_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            main_frame,
            text=test_mode_export.OPTION_LABEL,
            variable=test_mode_var
        ).pack(anchor=tk.W, padx=20)
        
        info_label = ttk.Label(
            main_frame,
            text=test_mode_export.OPTION_INFO,
            font=("TkDefaultFont", 8),
            foreground="#666666"
        )
        info_label.pack(anchor=tk.W, padx=40, pady=(2, 0))
        
        # Default drop emulation (shown only while test mode is checked; a new
        # variable each time the dialog opens, so it always starts unchecked)
        default_drop_var = tk.BooleanVar(value=False)
        default_drop_frame = ttk.Frame(main_frame)
        ttk.Checkbutton(
            default_drop_frame,
            text=test_mode_export.DEFAULT_DROP_OPTION_LABEL.replace(
                "Application drop ", "Application drop\n"),
            variable=default_drop_var
        ).pack(anchor=tk.W)
        ttk.Label(
            default_drop_frame,
            text=test_mode_export.DEFAULT_DROP_OPTION_INFO,
            font=("TkDefaultFont", 8),
            foreground="#666666",
            wraplength=380,
            justify=tk.LEFT
        ).pack(anchor=tk.W, padx=(20, 0), pady=(2, 0))
        
        # Analyzer option
        run_analyzer_var = tk.BooleanVar(value=False)
        analyzer_check = ttk.Checkbutton(
            main_frame,
            text="Analyze rules before export",
            variable=run_analyzer_var
        )
        analyzer_check.pack(anchor=tk.W, padx=20, pady=(5, 0))
        
        analyzer_info_label = ttk.Label(
            main_frame,
            text="Run rule conflict analysis before proceeding with export",
            font=("TkDefaultFont", 8),
            foreground="#666666"
        )
        analyzer_info_label.pack(anchor=tk.W, padx=40, pady=(2, 0))
        
        # Rule group capacity (fixed by AWS when the group is created). The
        # default follows the options until the user edits the box.
        def current_rule_count():
            test_mode = test_mode_var.get()
            return rule_group_capacity.export_rule_count(
                self.rules, test_mode, bool(test_mode and default_drop_var.get()))
        
        capacity_frame = ttk.Frame(main_frame)
        capacity_frame.pack(anchor=tk.W, padx=20, pady=(8, 0))
        ttk.Label(capacity_frame, text="Rule group capacity:").pack(side=tk.LEFT)
        capacity_var = tk.StringVar(
            value=str(rule_group_capacity.default_capacity(
                rule_group_capacity.export_rule_count(self.rules, False, False))))
        ttk.Entry(capacity_frame, textvariable=capacity_var, width=10).pack(
            side=tk.LEFT, padx=(5, 0))
        
        capacity_user_edited = [False]
        capacity_setting = [False]
        
        def on_capacity_write(*args):
            if not capacity_setting[0]:
                capacity_user_edited[0] = True
        
        capacity_var.trace_add('write', on_capacity_write)
        
        def refresh_default_capacity():
            if capacity_user_edited[0]:
                return
            capacity_setting[0] = True
            try:
                capacity_var.set(str(rule_group_capacity.default_capacity(current_rule_count())))
            finally:
                capacity_setting[0] = False
        
        # Preview frame (shows when test mode checked)
        preview_frame = ttk.LabelFrame(main_frame, text="Preview (first rules as exported)")
        preview_text = tk.Text(preview_frame, height=4, wrap=tk.NONE, 
                              font=("Consolas", 8), state=tk.DISABLED)
        preview_scroll = ttk.Scrollbar(preview_frame, orient=tk.HORIZONTAL, 
                                       command=preview_text.xview)
        preview_text.configure(xscrollcommand=preview_scroll.set)
        preview_text.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=5, pady=5)
        preview_scroll.pack(side=tk.BOTTOM, fill=tk.X, padx=5, pady=(0, 5))
        
        # Prerequisite disclaimer frame (shows only when test mode checked)
        disclaimer_frame = ttk.LabelFrame(main_frame, text="\u26a0\ufe0f  Test Mode Prerequisites")
        
        disclaimer_label = ttk.Label(
            disclaimer_frame,
            text=test_mode_export.prerequisites_panel_text(),
            font=("TkDefaultFont", 8),
            foreground="#D97706",  # Orange
            justify=tk.LEFT,
            wraplength=420
        )
        disclaimer_label.pack(anchor=tk.W, padx=10, pady=10)
        
        # Help link
        def open_aws_docs():
            try:
                import webbrowser
                webbrowser.open("https://docs.aws.amazon.com/network-firewall/latest/developerguide/suricata-rule-evaluation-order.html")
            except ImportError:
                messagebox.showinfo("Documentation", 
                    "Please visit: https://docs.aws.amazon.com/network-firewall/latest/developerguide/suricata-rule-evaluation-order.html")
            except Exception:
                pass  # Silently fail - link is optional
        
        help_link = ttk.Label(
            disclaimer_frame,
            text="AWS Docs: Rule Evaluation Order",
            font=("TkDefaultFont", 8, "underline"),
            foreground="blue",
            cursor="hand2"
        )
        help_link.pack(anchor=tk.W, padx=10, pady=(0, 10))
        help_link.bind("<Button-1>", lambda e: open_aws_docs())
        
        def fit_dialog():
            """Resize the dialog to its content (keeps its position)."""
            try:
                dialog.update_idletasks()
                dialog.geometry("%dx%d" % (max(520, dialog.winfo_reqwidth()),
                                           dialog.winfo_reqheight()))
            except tk.TclError:
                pass
        
        # Show/hide the test-mode widgets based on the checkbox
        def on_test_mode_change():
            if test_mode_var.get():
                update_preview()
                default_drop_frame.pack(anchor=tk.W, padx=36, pady=(5, 0),
                                        before=analyzer_check)
                preview_frame.pack(fill=tk.X, pady=(10, 0), before=button_frame)
                disclaimer_frame.pack(fill=tk.X, pady=(10, 0), before=button_frame)
            else:
                default_drop_frame.pack_forget()
                preview_frame.pack_forget()
                disclaimer_frame.pack_forget()
            refresh_default_capacity()
            fit_dialog()
        
        def update_preview():
            """Show the first Test_Rules exactly as they will be exported."""
            lines = test_mode_export.preview_lines(
                convert_for_test_mode(self.rules, default_drop=default_drop_var.get()))
            preview_text.config(state=tk.NORMAL)
            preview_text.delete(1.0, tk.END)
            preview_text.insert(tk.END, "\n".join(lines))
            preview_text.config(state=tk.DISABLED)
        
        def on_default_drop_change():
            if test_mode_var.get():
                update_preview()
            refresh_default_capacity()
        
        test_mode_var.trace_add('write', lambda *args: on_test_mode_change())
        default_drop_var.trace_add('write', lambda *args: on_default_drop_change())
        
        # Buttons
        result = [None]
        
        def on_continue():
            test_mode = test_mode_var.get()
            capacity, capacity_error = rule_group_capacity.validate_capacity(
                capacity_var.get(), current_rule_count())
            if capacity_error:
                messagebox.showerror("Invalid Capacity", capacity_error, parent=dialog)
                # The popup took the grab; give it back and keep the window open.
                try:
                    if dialog.winfo_exists():
                        dialog.grab_set()
                except tk.TclError:
                    pass
                return
            result[0] = {
                'format': format_var.get(),
                'test_mode': test_mode,
                'default_drop': bool(test_mode and default_drop_var.get()),
                'run_analyzer': run_analyzer_var.get(),
                'capacity': capacity
            }
            dialog.destroy()
        
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(pady=(15, 0))
        
        ttk.Button(button_frame, text="Continue", 
                  command=on_continue, width=10).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Cancel", 
                  command=dialog.destroy, width=10).pack(side=tk.LEFT, padx=5)
        
        # Open at content size (the capacity row needs more than the old
        # fixed height) and keep the buttons visible when resized smaller.
        fit_dialog()
        try:
            dialog.minsize(520, dialog.winfo_reqheight())
        except tk.TclError:
            pass
        
        dialog.wait_window()
        return result[0]
    
    def show_export_analysis_summary(self, critical: int, warnings: int, info_count: int, 
                                    conflicts: list) -> str:
        """Show lightweight summary of analysis results
        
        Args:
            critical: Total count of issues (used as total when warnings/info_count are 0)
            warnings: Count of warnings (0 if not categorized)
            info_count: Count of informational findings (0 if not categorized)
            conflicts: Full conflicts list (for View Report button)
            
        Returns:
            str: 'view_report', 'continue', or 'cancel'
        """
        
        dialog = tk.Toplevel(self.root)
        dialog.title("Rule Analysis Results")
        dialog.geometry("450x280")
        dialog.transient(self.root)
        dialog.grab_set()
        
        main_frame = ttk.Frame(dialog)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Status
        ttk.Label(main_frame, text="✓ Analysis Complete", 
                 font=("TkDefaultFont", 11, "bold")).pack(pady=(0, 15))
        
        # Findings summary
        findings_frame = ttk.LabelFrame(main_frame, text="Findings")
        findings_frame.pack(fill=tk.X, pady=(0, 15))
        
        # Always show categorized breakdown with all 3 categories
        findings_text = (
            f"• Critical Issues: {critical}\n"
            f"• Warnings: {warnings}\n"
            f"• Informational: {info_count}"
        )
        
        ttk.Label(findings_frame, text=findings_text, 
                 font=("TkDefaultFont", 10)).pack(padx=15, pady=15)
        
        # Message
        ttk.Label(main_frame, 
                 text="You can review the full report now or proceed with export.",
                 font=("TkDefaultFont", 9)).pack(pady=(0, 20))
        
        # Buttons
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(fill=tk.X)
        
        result = [None]
        
        def on_view():
            result[0] = 'view_report'
            dialog.destroy()
        
        def on_continue():
            result[0] = 'continue'
            dialog.destroy()
        
        def on_cancel():
            result[0] = 'cancel'
            dialog.destroy()
        
        ttk.Button(button_frame, text="View Report", 
                  command=on_view).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Continue", 
                  command=on_continue).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Cancel", 
                  command=on_cancel).pack(side=tk.RIGHT, padx=5)
        
        dialog.wait_window()
        return result[0]
    
    def sanitize_rule_group_name(self, filename: str) -> str:
        """Convert filename to AWS-compliant rule group name
        
        AWS Requirements:
        - 1-128 characters
        - Valid: a-z, A-Z, 0-9, - (hyphen)
        - Cannot start/end with hyphen
        - No consecutive hyphens (--)
        
        Args:
            filename: Original filename (may include .suricata extension)
            
        Returns:
            str: AWS-compliant rule group name
        """
        
        # Step 1: Remove file extension
        if filename.endswith('.suricata'):
            name = filename[:-9]  # Remove .suricata
        else:
            name = filename
        
        # Step 2: Replace invalid characters with hyphens
        # Valid: alphanumeric and hyphen
        # Invalid: spaces, underscores, special chars → all become hyphens
        sanitized = ''
        for char in name:
            if char.isalnum():
                sanitized += char
            elif char in (' ', '_', '.'):
                sanitized += '-'
            # else: skip invalid characters
        
        # Step 3: Remove consecutive hyphens
        while '--' in sanitized:
            sanitized = sanitized.replace('--', '-')
        
        # Step 4: Remove leading/trailing hyphens
        sanitized = sanitized.strip('-')
        
        # Step 5: Ensure not empty (fallback)
        if not sanitized:
            sanitized = 'suricata-generator-rg'
        
        # Step 6: Truncate to 128 characters
        if len(sanitized) > 128:
            sanitized = sanitized[:128]
            # Re-check trailing hyphen after truncation
            sanitized = sanitized.rstrip('-')
        
        # Preserve the filename's original capitalization. AWS rule group names
        # are case-sensitive and allow A-Z (see validate_rule_group_name's
        # ^[a-zA-Z0-9-]+$), so forcing lowercase here silently altered the name
        # the user intended (e.g. "StatefulRuleGroup" -> "statefulrulegroup").
        return sanitized
    
    def validate_rule_group_name(self, name: str) -> Tuple[bool, str]:
        """Validate AWS rule group name
        
        Args:
            name: Name to validate
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not name:
            return (False, "Rule group name is required")
        
        if len(name) > 128:
            return (False, "Name cannot exceed 128 characters")
        
        if not re.match(r'^[a-zA-Z0-9-]+$', name):
            return (False, "Only a-z, A-Z, 0-9, and - allowed")
        
        if name.startswith('-'):
            return (False, "Cannot start with hyphen")
        
        if name.endswith('-'):
            return (False, "Cannot end with hyphen")
        
        if '--' in name:
            return (False, "Cannot contain consecutive hyphens (--)")
        
        return (True, "Valid rule group name")
    
    def _get_undefined_variables(self) -> list:
        """Return variables used by the current rules that lack a definition.

        Shared by the Direct Deploy and IaC (Terraform/CloudFormation) export
        paths so all three block on undefined variables identically. A
        variable is undefined if it is used in a rule but missing from
        ``self.variables`` or defined with an empty value. Detection covers
        negated and grouped header forms (R13.11.1); ``$EXTERNAL_NET`` and
        ``$HOME_NET`` are excluded because AWS Network Firewall defines them
        implicitly (R13.11.2). Same helper as the disk-save hard check;
        returned sorted.
        """
        return self.file_manager.find_undefined_variables(self.rules, self.variables)
    
    def show_iac_rule_group_name_dialog(self, export_format: str, test_mode: bool,
                                        default_drop: bool = False,
                                        capacity: Optional[int] = None) -> Optional[str]:
        """Prompt for the rule group name to embed in a Terraform/CloudFormation export.

        Mirrors the name section of the Direct Deploy dialog (filename-based
        suggestion, live AWS-name validation, requirements box) but omits the
        Region selector and Help button, which are only relevant to a live
        deploy. Region is resolved at apply/deploy time by the IaC tooling, and
        generating a template needs no AWS credentials.

        Per ui-conventions.md: no transient() call, minsize() set, buttons
        packed BOTTOM before content, resizable by default.

        Args:
            export_format: 'terraform' or 'cloudformation' (used in the title).
            test_mode: If True, seed the name with a '-test' suffix.
            default_drop: Test mode with the default drop emulation (summary).
            capacity: Capacity chosen in Export Options (summary line).

        Returns:
            The chosen AWS-compliant rule group name, or None if cancelled.
        """
        # Suggest a name from the current filename (same logic as Direct Deploy).
        if self.current_file:
            base_name = os.path.basename(self.current_file)
            suggested_name = self.sanitize_rule_group_name(base_name)
        else:
            suggested_name = "suricata-generator-rg"
        if test_mode:
            suggested_name = f"{suggested_name}-test"

        format_label = "Terraform" if export_format == "terraform" else "CloudFormation"

        result = [None]

        dialog = tk.Toplevel(self.root)
        dialog.title(f"{format_label} Export - Rule Group Name")
        dialog.geometry("560x430")
        dialog.minsize(520, 400)
        dialog.grab_set()
        # NOTE: no transient() call — per ui-conventions.md rule 3.

        # Center dialog relative to the main window.
        dialog.geometry("+%d+%d" % (
            self.root.winfo_rootx() + 150,
            self.root.winfo_rooty() + 100
        ))

        # ── Buttons packed at BOTTOM first (ui-conventions rule 5) ──
        button_frame = ttk.Frame(dialog)
        button_frame.pack(side=tk.BOTTOM, fill=tk.X, padx=20, pady=(0, 15))

        export_button = ttk.Button(button_frame, text="Export", state="normal")

        # ── Content ──
        main_frame = ttk.Frame(dialog)
        main_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=20, pady=20)

        ttk.Label(main_frame, text=f"Export {format_label} Rule Group",
                  font=("TkDefaultFont", 12, "bold")).pack(pady=(0, 15))

        # Name input section
        name_frame = ttk.LabelFrame(main_frame, text="Rule Group Name")
        name_frame.pack(fill=tk.X, pady=(0, 15))

        name_input_frame = ttk.Frame(name_frame)
        name_input_frame.pack(fill=tk.X, padx=10, pady=10)

        ttk.Label(name_input_frame, text="Name:").pack(side=tk.LEFT, padx=(0, 5))

        validation_frame = ttk.Frame(name_input_frame)
        validation_frame.pack(side=tk.LEFT, fill=tk.X, expand=True)

        name_var = tk.StringVar(value=suggested_name)
        name_entry = ttk.Entry(validation_frame, textvariable=name_var, width=50)
        name_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)

        validation_icon = ttk.Label(validation_frame, text="\u2713", foreground="green")
        validation_icon.pack(side=tk.LEFT, padx=(5, 0))

        char_count_label = ttk.Label(name_frame, text="0/128 characters",
                                     font=("TkDefaultFont", 8), foreground="#666666")
        char_count_label.pack(anchor=tk.E, padx=10, pady=(0, 5))

        validation_msg = ttk.Label(name_frame, text="Valid rule group name",
                                   font=("TkDefaultFont", 8), foreground="green")
        validation_msg.pack(anchor=tk.W, padx=10, pady=(0, 5))

        # Requirements section
        req_frame = ttk.LabelFrame(main_frame, text="AWS Requirements")
        req_frame.pack(fill=tk.X, pady=(0, 15))
        req_text = (
            "\u2022 1-128 characters\n"
            "\u2022 Valid characters: a-z, A-Z, 0-9, - (hyphen)\n"
            "\u2022 Cannot start or end with hyphen\n"
            "\u2022 Cannot contain consecutive hyphens (--)"
        )
        ttk.Label(req_frame, text=req_text, font=("TkDefaultFont", 9),
                  justify=tk.LEFT).pack(anchor=tk.W, padx=10, pady=10)

        # Summary section (no region line — not applicable to IaC export)
        summary_frame = ttk.LabelFrame(main_frame, text="Export Summary")
        summary_frame.pack(fill=tk.X, pady=(0, 5))

        summary_text = "\n".join(
            "\u2022 " + line for line in self._export_summary_lines(
                test_mode, default_drop, capacity))
        ttk.Label(summary_frame, text=summary_text, font=("TkDefaultFont", 9),
                  justify=tk.LEFT).pack(anchor=tk.W, padx=10, pady=10)

        # Real-time validation
        def validate_name(*args):
            name = name_var.get()
            char_count_label.config(text=f"{len(name)}/128 characters")
            is_valid, msg = self.validate_rule_group_name(name)
            if is_valid:
                validation_icon.config(text="\u2713", foreground="green")
                validation_msg.config(text=msg, foreground="green")
                name_entry.config(foreground="black")
                export_button.config(state="normal")
            else:
                validation_icon.config(text="\u2717", foreground="red")
                validation_msg.config(text=msg, foreground="red")
                name_entry.config(foreground="red")
                export_button.config(state="disabled")

        name_var.trace_add('write', validate_name)
        validate_name()

        def on_export():
            name = name_var.get().strip()
            is_valid, _ = self.validate_rule_group_name(name)
            if not is_valid:
                return
            result[0] = name
            dialog.destroy()

        export_button.config(command=on_export)
        export_button.pack(side=tk.RIGHT, padx=(0, 5))
        ttk.Button(button_frame, text="Cancel", command=dialog.destroy).pack(side=tk.RIGHT)

        name_entry.focus()
        name_entry.select_range(0, tk.END)
        # Enter submits when valid.
        dialog.bind('<Return>', lambda e: on_export())

        dialog.wait_window()
        return result[0]
    
    def show_aws_rule_group_config_dialog(self, test_mode: bool, default_drop: bool = False,
                                          capacity: Optional[int] = None):
        """Show AWS configuration dialog with pre-validation
        
        Args:
            test_mode: True if test mode export, False for production
            default_drop: Test mode with the default drop emulation
            capacity: Capacity chosen in Export Options, used when the rule
                group is created
        """
        # Check for unsaved changes and prompt to save
        if self.modified:
            response = messagebox.askyesno(
                "Unsaved Changes",
                "You have unsaved changes.\n\n"
                "Would you like to save your file before deploying to AWS?\n\n"
                "Recommended: Yes (preserves change history and file state)",
                icon='question'
            )
            
            if response:  # Yes - save first
                if not self.save_file():
                    return  # Save failed or cancelled
            # No - proceed without saving
        
        # Check boto3 availability
        if not HAS_BOTO3:
            response = messagebox.askyesno(
                "boto3 Required",
                "AWS deployment requires the 'boto3' library.\n\n"
                "Would you like to see installation instructions?"
            )
            if response:
                self.ui_manager.show_boto3_install_help()
            return
        
        # Pre-populate rule group name
        if self.current_file:
            # Use current filename
            base_name = os.path.basename(self.current_file)
            sanitized_name = self.sanitize_rule_group_name(base_name)
        else:
            # Use default name for unsaved files
            sanitized_name = "suricata-generator-rg"
        
        # Append "-test" suffix if test mode is enabled
        if test_mode:
            sanitized_name = f"{sanitized_name}-test"
        
        # Create dialog
        dialog = tk.Toplevel(self.root)
        dialog.title("AWS Network Firewall - Deploy Rule Group")
        dialog.geometry("650x580")  # Increased height for region selector
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(True, False)
        
        # Center dialog
        dialog.geometry("+%d+%d" % (
            self.root.winfo_rootx() + 150,
            self.root.winfo_rooty() + 100
        ))
        
        # Main frame
        main_frame = ttk.Frame(dialog)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Title
        ttk.Label(main_frame, text="Deploy to AWS Network Firewall",
                 font=("TkDefaultFont", 12, "bold")).pack(pady=(0, 15))
        
        # Region selector section
        region_frame = ttk.LabelFrame(main_frame, text="AWS Region")
        region_frame.pack(fill=tk.X, pady=(0, 15))
        
        region_selector_frame = ttk.Frame(region_frame)
        region_selector_frame.pack(fill=tk.X, padx=10, pady=10)
        
        ttk.Label(region_selector_frame, text="Region:").pack(side=tk.LEFT, padx=(0, 5))
        
        # Get default region from aws_session manager
        default_region = self.aws_session.get_default_region()
        
        # All AWS standard commercial regions (excludes China and GovCloud)
        aws_regions = [
            # US Regions
            'us-east-1', 'us-east-2', 'us-west-1', 'us-west-2',
            # Canada Regions
            'ca-central-1', 'ca-west-1',
            # Europe Regions
            'eu-west-1', 'eu-west-2', 'eu-west-3', 'eu-central-1', 'eu-central-2',
            'eu-north-1', 'eu-south-1', 'eu-south-2',
            # Asia Pacific Regions
            'ap-south-1', 'ap-south-2', 'ap-southeast-1', 'ap-southeast-2',
            'ap-southeast-3', 'ap-southeast-4', 'ap-northeast-1', 'ap-northeast-2',
            'ap-northeast-3', 'ap-east-1',
            # South America Regions
            'sa-east-1',
            # Middle East Regions
            'me-south-1', 'me-central-1',
            # Africa Regions
            'af-south-1',
            # Israel Regions
            'il-central-1'
        ]
        
        selected_region_var = tk.StringVar(value=default_region)
        region_combo = ttk.Combobox(region_selector_frame, textvariable=selected_region_var,
                                    values=aws_regions, state="readonly", width=20)
        region_combo.pack(side=tk.LEFT)
        
        # Name input section
        name_frame = ttk.LabelFrame(main_frame, text="Rule Group Name")
        name_frame.pack(fill=tk.X, pady=(0, 15))
        
        name_input_frame = ttk.Frame(name_frame)
        name_input_frame.pack(fill=tk.X, padx=10, pady=10)
        
        ttk.Label(name_input_frame, text="Name:").pack(side=tk.LEFT, padx=(0, 5))
        
        # Validation indicator frame
        validation_frame = ttk.Frame(name_input_frame)
        validation_frame.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        # Text entry with validation
        name_var = tk.StringVar(value=sanitized_name)
        name_entry = ttk.Entry(validation_frame, textvariable=name_var, width=50)
        name_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        # Validation indicator (✓ or ✗)
        validation_icon = ttk.Label(validation_frame, text="✓", foreground="green")
        validation_icon.pack(side=tk.LEFT, padx=(5, 0))
        
        # Character counter
        char_count_label = ttk.Label(name_frame, text="0/128 characters",
                                     font=("TkDefaultFont", 8), foreground="#666666")
        char_count_label.pack(anchor=tk.E, padx=10, pady=(0, 5))
        
        # Validation message
        validation_msg = ttk.Label(name_frame, text="Valid rule group name",
                                  font=("TkDefaultFont", 8), foreground="green")
        validation_msg.pack(anchor=tk.W, padx=10, pady=(0, 5))
        
        # Requirements section
        req_frame = ttk.LabelFrame(main_frame, text="AWS Requirements")
        req_frame.pack(fill=tk.X, pady=(0, 15))
        
        req_text = (
            "• 1-128 characters\n"
            "• Valid characters: a-z, A-Z, 0-9, - (hyphen)\n"
            "• Cannot start or end with hyphen\n"
            "• Cannot contain consecutive hyphens (--)"
        )
        ttk.Label(req_frame, text=req_text, font=("TkDefaultFont", 9),
                 justify=tk.LEFT).pack(anchor=tk.W, padx=10, pady=10)
        
        # Summary section
        summary_frame = ttk.LabelFrame(main_frame, text="Deployment Summary")
        summary_frame.pack(fill=tk.X, pady=(0, 15))
        
        # Calculate statistics (test mode: the converted rules, Added_Rules included)
        summary_lines = self._export_summary_lines(test_mode, default_drop, capacity)
        mode_text = test_mode_export.MODE_LABEL if test_mode else "Production"
        
        # Create summary with some values bolded for emphasis
        summary_label = tk.Text(summary_frame, wrap=tk.WORD, font=("TkDefaultFont", 9),
                               height=len(summary_lines) + 1, width=50, relief=tk.FLAT,
                               cursor="arrow", borderwidth=0, highlightthickness=0)
        summary_label.pack(anchor=tk.W, padx=10, pady=10)
        
        # Configure tags for bold text
        summary_label.tag_configure("bold", font=("TkDefaultFont", 9, "bold"))
        
        # Function to update summary with current region
        def update_summary(*args):
            """Update deployment summary with selected region"""
            current_region = selected_region_var.get()
            
            summary_label.config(state=tk.NORMAL)
            summary_label.delete(1.0, tk.END)
            
            # Insert summary text with selective bolding (the mode value)
            for line in summary_lines:
                if line == "Export mode: " + mode_text:
                    summary_label.insert(tk.END, "• Export mode: ")
                    summary_label.insert(tk.END, mode_text, "bold")
                    summary_label.insert(tk.END, "\n")
                else:
                    summary_label.insert(tk.END, "• " + line + "\n")
            summary_label.insert(tk.END, "• Target region: ")
            summary_label.insert(tk.END, current_region, "bold")
            
            summary_label.config(state=tk.DISABLED)
        
        # Initial summary display
        update_summary()
        
        # Bind region change to update summary
        selected_region_var.trace_add('write', update_summary)
        
        # Buttons
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(fill=tk.X, pady=(10, 0))
        
        # Will be enabled/disabled based on validation
        deploy_button = ttk.Button(button_frame, text="Deploy", state="normal")
        
        # Real-time validation
        def validate_name(*args):
            """Validate rule group name in real-time"""
            name = name_var.get()
            
            # Update character counter
            char_count_label.config(text=f"{len(name)}/128 characters")
            
            # Validate
            is_valid, error_msg = self.validate_rule_group_name(name)
            
            # Update UI based on validation
            if is_valid:
                validation_icon.config(text="✓", foreground="green")
                validation_msg.config(text=error_msg, foreground="green")
                name_entry.config(foreground="black")
                deploy_button.config(state="normal")
            else:
                validation_icon.config(text="✗", foreground="red")
                validation_msg.config(text=error_msg, foreground="red")
                name_entry.config(foreground="red")
                deploy_button.config(state="disabled")
        
        # Bind validation
        name_var.trace_add('write', validate_name)
        
        # Initial validation
        validate_name()
        
        # Deploy button handler
        def on_deploy():
            """Handle Deploy button click with validation and overwrite detection"""
            rule_group_name = name_var.get().strip()
            
            # Validate name one final time
            is_valid, _ = self.validate_rule_group_name(rule_group_name)
            if not is_valid:
                return
            
            # Check for undefined variables (same validation as Terraform/CloudFormation export)
            undefined_vars = self._get_undefined_variables()
            if undefined_vars:
                var_list = '\n'.join(f"  • {var}" for var in undefined_vars)
                messagebox.showerror(
                    "Undefined Variables",
                    f"Cannot deploy with undefined variables:\n\n{var_list}\n\n"
                    "Please define these variables in the Variables tab before deploying."
                )
                return
            # Two @ variables sharing one ARN: AWS rejects the rule group
            # (same check as Terraform/CloudFormation export).
            arns_ok, duplicate_message = self.file_manager._check_duplicate_reference_arns(
                self.variables)
            if not arns_ok:
                messagebox.showerror("Duplicate Reference ARNs", duplicate_message,
                                     parent=dialog)
                try:
                    if dialog.winfo_exists():
                        dialog.grab_set()
                except tk.TclError:
                    pass
                return
            
            # Duplicate-SID hard block, then the aggregate acknowledge dialog
            # warning that the deploy is likely to fail (R14.1-R14.5). On
            # Cancel the config dialog stays open and no AWS call is made.
            proceed = self._check_rules_before_export(test_mode, "deploy", parent=dialog,
                                                      default_drop=default_drop)
            if not proceed:
                # The confirm/error dialog took the grab; give it back.
                try:
                    if dialog.winfo_exists():
                        dialog.grab_set()
                except tk.TclError:
                    pass
                return
            
            # Close config dialog
            dialog.destroy()
            
            # Get selected region
            selected_region = selected_region_var.get()
            
            # Proceed with deployment with selected region and tags
            self.file_manager.deploy_to_aws(
                self.rules, 
                self.variables, 
                self.tags,
                rule_group_name, 
                test_mode,
                self,
                selected_region,
                default_drop=default_drop,
                capacity=capacity
            )
        
        deploy_button.config(command=on_deploy)
        
        def show_aws_help():
            """Open AWS setup guide"""
            self.ui_manager.show_aws_setup_help(default_tab='iam')
        
        ttk.Button(button_frame, text="Help", command=show_aws_help).pack(side=tk.LEFT)
        ttk.Button(button_frame, text="Cancel", command=dialog.destroy).pack(side=tk.RIGHT)
        deploy_button.pack(side=tk.RIGHT, padx=(0, 5))
        
        # Focus on name entry
        name_entry.focus()
        name_entry.select_range(0, tk.END)

    
    def _test_mode_counts(self, default_drop=False):
        """(Source_Rule count, Added_Rule count) for a test-mode export.

        The added count is 0 when the conversion fails; the export path shows
        that error separately.
        """
        rule_count = len([r for r in self.rules
                          if not getattr(r, 'is_comment', False)
                          and not getattr(r, 'is_blank', False)])
        conversion = convert_for_test_mode(self.rules, default_drop=default_drop)
        added = 0 if conversion.error else conversion.added_rule_count
        return rule_count, added

    def _export_summary_lines(self, test_mode, default_drop=False, capacity=None):
        """Summary lines (without bullets) for the export/deploy dialogs.

        The capacity line shows the value chosen in Export Options. Without
        one, it shows the default: the rule rows as exported (in test mode the
        converted rules, Added_Rules included) plus the usual buffer.
        """
        if not test_mode:
            rule_count = len([r for r in self.rules
                              if not getattr(r, 'is_comment', False)
                              and not getattr(r, 'is_blank', False)])
            if capacity is None:
                capacity = rule_count + SuricataConstants.CAPACITY_BUFFER
            return [f"Rules to export: {rule_count}",
                    "Export mode: Production",
                    f"Capacity: {capacity}"]
        rule_count, added = self._test_mode_counts(default_drop)
        rules_text = f"{rule_count} (+ {added} test mode)" if added else f"{rule_count}"
        if capacity is None:
            capacity = rule_count + added + SuricataConstants.CAPACITY_BUFFER
        return [f"Rules to export: {rules_text}",
                f"Export mode: {test_mode_export.MODE_LABEL}",
                f"Default drop emulation: {'On' if default_drop else 'Off'}",
                f"Capacity: {capacity}"]

    def get_version_number(self) -> str:
        """Get current version number"""
        return get_main_version()
    
    
    
    def ask_save_changes(self) -> bool:
        """Ask user if they want to save changes"""
        if not self.modified:
            return True
        
        result = messagebox.askyesnocancel("Save Changes", "Do you want to save changes before continuing?")
        if result is True:
            return self.save_file()
        elif result is False:
            return True
        else:  # Cancel
            return False
    
    def ask_save_pending_changes(self) -> bool:
        """Ask user if they want to save pending history changes"""
        if not self.pending_history:
            return True
        
        result = messagebox.askyesnocancel("Save Pending Changes", 
            "You have unsaved change history. Do you want to save the current file to preserve the change history before continuing?")
        if result is True:
            return self.save_file()
        elif result is False:
            return True
        else:  # Cancel
            return False
    

    
    def show_edit_comment_dialog(self, title: str, comment_text: str) -> Optional[str]:
        """Show a dialog for editing comment text"""
        dialog = tk.Toplevel(self.root)
        dialog.title(title)
        dialog.geometry("600x150")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(True, False)
        
        # Center the dialog
        dialog.geometry("+%d+%d" % (self.root.winfo_rootx() + 50, self.root.winfo_rooty() + 50))
        
        result = [None]
        
        # Main frame
        main_frame = ttk.Frame(dialog)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Comment label
        ttk.Label(main_frame, text="Comment text:").pack(anchor=tk.W, pady=(0, 5))
        
        # Comment entry - extract just the comment part without the # prefix
        display_text = comment_text
        if comment_text.startswith('#'):
            display_text = comment_text[1:].lstrip()
        
        comment_var = tk.StringVar(value=display_text)
        comment_entry = ttk.Entry(main_frame, textvariable=comment_var, width=80)
        comment_entry.pack(fill=tk.X, pady=(0, 10))
        comment_entry.focus()
        comment_entry.select_range(0, tk.END)
        
        # Buttons frame
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(fill=tk.X)
        
        def on_ok():
            updated_text = comment_var.get().strip()
            # Ensure the comment starts with # and a space
            if updated_text:
                if not updated_text.startswith('#'):
                    updated_text = f"# {updated_text}"
                elif updated_text.startswith('#') and len(updated_text) > 1 and updated_text[1] != ' ':
                    updated_text = f"# {updated_text[1:]}"
            else:
                updated_text = "#"
            
            result[0] = updated_text
            dialog.destroy()
        
        def on_cancel():
            dialog.destroy()
        
        ttk.Button(button_frame, text="OK", command=on_ok).pack(side=tk.RIGHT, padx=(5, 0))
        ttk.Button(button_frame, text="Cancel", command=on_cancel).pack(side=tk.RIGHT)
        
        # Bind Enter key
        dialog.bind('<Return>', lambda e: on_ok())
        
        dialog.wait_window()
        return result[0]
    
    def show_edit_rule_dialog(self, title: str, rule: SuricataRule) -> Optional[SuricataRule]:
        """Show a dialog for editing all rule fields"""
        dialog = tk.Toplevel(self.root)
        dialog.title(title)
        dialog.geometry("500x450")
        dialog.transient(self.root)
        dialog.grab_set()
        
        result = [None]
        
        # Create variables
        action_var = tk.StringVar(value=rule.action)
        protocol_var = tk.StringVar(value=rule.protocol)
        src_net_var = tk.StringVar(value=rule.src_net)
        src_port_var = tk.StringVar(value=rule.src_port)
        dst_net_var = tk.StringVar(value=rule.dst_net)
        dst_port_var = tk.StringVar(value=rule.dst_port)
        message_var = tk.StringVar(value=rule.message)
        content_var = tk.StringVar(value=rule.content)
        sid_var = tk.StringVar(value=str(rule.sid))
        rev_var = tk.StringVar(value=str(rule.rev))
        
        # Form frame
        form_frame = ttk.Frame(dialog)
        form_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        row = 0
        # Action and Protocol
        ttk.Label(form_frame, text="Action:").grid(row=row, column=0, sticky=tk.W, padx=5, pady=2)
        action_combo = ttk.Combobox(form_frame, textvariable=action_var, values=["pass", "alert", "drop", "reject"], state="readonly", width=12)
        action_combo.grid(row=row, column=1, sticky=tk.W, padx=5, pady=2)
        
        ttk.Label(form_frame, text="Protocol:").grid(row=row, column=2, sticky=tk.W, padx=5, pady=2)
        protocol_combo = ttk.Combobox(form_frame, textvariable=protocol_var, values=SuricataConstants.SUPPORTED_PROTOCOLS, state="readonly", width=12)
        protocol_combo.grid(row=row, column=3, sticky=tk.W, padx=5, pady=2)
        
        # Add protocol change callback to update content field for new rules
        def on_dialog_protocol_change(event):
            protocol = protocol_var.get().lower()
            # Only auto-update content if this is a new rule with default content
            current_content = content_var.get()
            if current_content in ["flow: to_server", ""]:
                if protocol in ["udp", "icmp"]:
                    content_var.set("")
                else:
                    content_var.set("flow: to_server")
        
        protocol_combo.bind('<<ComboboxSelected>>', on_dialog_protocol_change)
        
        # Source Network and Port
        row += 1
        ttk.Label(form_frame, text="Source Network:").grid(row=row, column=0, sticky=tk.W, padx=5, pady=2)
        ttk.Entry(form_frame, textvariable=src_net_var, width=15).grid(row=row, column=1, sticky=tk.W, padx=5, pady=2)
        
        ttk.Label(form_frame, text="Source Port:").grid(row=row, column=2, sticky=tk.W, padx=5, pady=2)
        ttk.Entry(form_frame, textvariable=src_port_var, width=15).grid(row=row, column=3, sticky=tk.W, padx=5, pady=2)
        
        # Destination Network and Port
        row += 1
        ttk.Label(form_frame, text="Dest Network:").grid(row=row, column=0, sticky=tk.W, padx=5, pady=2)
        ttk.Entry(form_frame, textvariable=dst_net_var, width=15).grid(row=row, column=1, sticky=tk.W, padx=5, pady=2)
        
        ttk.Label(form_frame, text="Dest Port:").grid(row=row, column=2, sticky=tk.W, padx=5, pady=2)
        ttk.Entry(form_frame, textvariable=dst_port_var, width=15).grid(row=row, column=3, sticky=tk.W, padx=5, pady=2)
        
        # Message
        row += 1
        ttk.Label(form_frame, text="Message:").grid(row=row, column=0, sticky=tk.W, padx=5, pady=2)
        message_entry = ttk.Entry(form_frame, textvariable=message_var, width=50)
        message_entry.grid(row=row, column=1, columnspan=3, sticky=tk.W+tk.E, padx=5, pady=2)
        
        # Content
        row += 1
        ttk.Label(form_frame, text="Content:").grid(row=row, column=0, sticky=tk.W, padx=5, pady=2)
        ttk.Entry(form_frame, textvariable=content_var, width=50).grid(row=row, column=1, columnspan=3, sticky=tk.W+tk.E, padx=5, pady=2)
        
        # SID and REV
        row += 1
        ttk.Label(form_frame, text="SID:").grid(row=row, column=0, sticky=tk.W, padx=5, pady=2)
        ttk.Entry(form_frame, textvariable=sid_var, width=15).grid(row=row, column=1, sticky=tk.W, padx=5, pady=2)
        
        ttk.Label(form_frame, text="Rev:").grid(row=row, column=2, sticky=tk.W, padx=5, pady=2)
        ttk.Entry(form_frame, textvariable=rev_var, width=5, state="readonly").grid(row=row, column=3, sticky=tk.W, padx=5, pady=2)
        
        # Configure column weights
        form_frame.columnconfigure(1, weight=1)
        form_frame.columnconfigure(3, weight=1)
        
        # Focus on message field
        message_entry.focus()
        message_entry.select_range(0, tk.END)
        
        # Buttons
        button_frame = ttk.Frame(dialog)
        button_frame.pack(pady=10)
        
        def on_ok():
            try:
                # Validate rule inputs for security
                try:
                    validate_rule_input(
                        message=message_var.get(),
                        content=content_var.get()
                    )
                except ValueError as e:
                    messagebox.showerror("Security Validation Error", str(e))
                    return
                
                sid = int(sid_var.get().strip())
                if not (SuricataConstants.SID_MIN <= sid <= SuricataConstants.SID_MAX):
                    messagebox.showerror("Error", f"SID must be between {SuricataConstants.SID_MIN} and {SuricataConstants.SID_MAX}.")
                    return
                
                # Validate port fields
                if not self.validate_port_field(src_port_var.get(), "Source Port"):
                    return
                if not self.validate_port_field(dst_port_var.get(), "Dest Port"):
                    return
                
                # For INSERT operations (Add/Insert Rule), always keep rev at 1
                # For EDIT operations, increment rev if fields changed
                if "Insert" in title or "Add" in title:
                    # INSERT operation - new rule always starts at rev 1
                    new_rev = 1
                else:
                    # EDIT operation - check if fields changed
                    original_rule = rule
                    fields_changed = (
                        original_rule.action != action_var.get() or
                        original_rule.protocol != protocol_var.get() or
                        original_rule.src_net != src_net_var.get() or
                        original_rule.src_port != src_port_var.get() or
                        original_rule.dst_net != dst_net_var.get() or
                        original_rule.dst_port != dst_port_var.get() or
                        original_rule.content != content_var.get() or
                        original_rule.sid != sid
                    )
                    
                    # Increment rev if any non-message fields changed
                    new_rev = rule.rev + 1 if fields_changed else rule.rev
                
                updated_rule = SuricataRule(
                    action=action_var.get(),
                    protocol=protocol_var.get(),
                    src_net=src_net_var.get(),
                    src_port=src_port_var.get(),
                    dst_net=dst_net_var.get(),
                    dst_port=dst_port_var.get(),
                    message=message_var.get(),
                    content=content_var.get().rstrip(';'),
                    sid=sid,
                    rev=new_rev
                )
                result[0] = updated_rule
                dialog.destroy()
            except ValueError:
                messagebox.showerror("Error", "SID must be a valid number.")
        
        def on_cancel():
            dialog.destroy()
        
        ttk.Button(button_frame, text="OK", command=on_ok).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Cancel", command=on_cancel).pack(side=tk.LEFT, padx=5)
        
        # Bind Enter key
        dialog.bind('<Return>', lambda e: on_ok())
        
        dialog.wait_window()
        return result[0]
    
    
    def clear_editor_fields(self):
        """Clear all editor fields"""
        self.action_var.set("pass")
        self.protocol_var.set("tcp")
        self.src_net_var.set("$HOME_NET")
        self.src_port_var.set("any")
        self.dst_net_var.set("$EXTERNAL_NET")
        self.dst_port_var.set("any")
        self.message_var.set("")
        self.content_var.set("")
        self.sid_var.set("")
        self.comment_var.set("")
        self.ui_manager.hide_all_editor_fields()
    
    def set_default_editor_values(self):
        """Set default values in editor fields for new file"""
        self.action_var.set("pass")
        protocol = self.protocol_var.get()
        self.protocol_var.set("tcp")
        self.src_net_var.set("$HOME_NET")
        self.src_port_var.set("any")
        self.direction_var.set("->")
        self.dst_net_var.set("any")
        self.dst_port_var.set("any")
        self.message_var.set("")
        
        # Set Content Keywords based on protocol - empty for udp/icmp, "flow: to_server" for others
        current_protocol = self.protocol_var.get().lower()
        if current_protocol in ["udp", "icmp"]:
            self.content_var.set("")
        else:
            self.content_var.set("flow: to_server")
        
        self.sid_var.set(str(self.suggest_interactive_sid()))
        if hasattr(self, 'rev_var'):
            self.rev_var.set("1")
        
        # Update Insert Category button state after setting protocol to tcp
        if hasattr(self, 'ui_manager'):
            self.ui_manager.update_category_button_state()
    
    def save_rule_changes(self):
        """Save changes from editor fields to the selected rule or insert new rule
        
        Handles both editing existing rules and inserting new rules from the editor.
        Performs validation for SID uniqueness and network field formats.
        Supports comments, regular rules, and blank lines.
        """
        # Handle insertion of new rules when index is at or beyond current rules
        if (self.selected_rule_index is not None and 
            (self.selected_rule_index >= len(self.rules) or len(self.rules) == 0)):
            self.insert_new_rule_from_editor()
            return
        
        # Validate that a rule is selected
        if self.selected_rule_index is None:
            messagebox.showwarning("Warning", "No rule selected to save changes.")
            return
        
        # Store line number early (before any operations that might clear selected_rule_index)
        updated_line_num = self.selected_rule_index + 1
        
        rule = self.rules[self.selected_rule_index]
        
        # Handle blank lines - replace with new rule
        if getattr(rule, 'is_blank', False):
            # Blank line selected - replace it with a new rule
            try:
                # Validate rule inputs for security
                try:
                    validate_rule_input(
                        message=self.message_var.get(),
                        content=self.content_var.get()
                    )
                except ValueError as e:
                    messagebox.showerror("Security Validation Error", str(e))
                    return
                
                # Validate SID
                sid_str = self.sid_var.get().strip()
                if not sid_str:
                    messagebox.showerror("Error", "SID is required.")
                    return
                
                sid = int(sid_str)
                if not (SuricataConstants.SID_MIN <= sid <= SuricataConstants.SID_MAX):
                    messagebox.showerror("Error", f"SID must be between {SuricataConstants.SID_MIN} and {SuricataConstants.SID_MAX}.")
                    return
                
                # Enforce SID uniqueness. This replaces a blank line with a new
                # rule; blank/comment rows are excluded by validate_unique_sid, so
                # no index needs to be excluded here.
                if not self.validate_unique_sid(sid):
                    messagebox.showerror("Error", f"SID {sid} is already in use. Please choose a different SID.")
                    return
                
                # Validate network fields
                if not self.validate_network_field(self.src_net_var.get(), "Source Network"):
                    return
                if not self.validate_network_field(self.dst_net_var.get(), "Dest Network"):
                    return
                
                # Validate port fields
                if not self.validate_port_field(self.src_port_var.get(), "Source Port"):
                    return
                if not self.validate_port_field(self.dst_port_var.get(), "Dest Port"):
                    return
                
                # Block rule-local keyword/protocol errors (shared validator:
                # category protocols, reject allowlist, keyword checks)
                if not self.validate_rule_compat():
                    return
                
                # Create new rule from editor fields
                options_parts = []
                if self.message_var.get():
                    options_parts.append(f'msg:"{self.message_var.get()}"')
                if self.content_var.get():
                    content_cleaned = self.content_var.get().rstrip(';')
                    options_parts.append(content_cleaned)
                options_parts.append(f'sid:{sid}')
                options_parts.append(f'rev:1')
                original_options = '; '.join(options_parts)
                
                new_rule = SuricataRule(
                    action=self.action_var.get(),
                    protocol=self.protocol_var.get(),
                    src_net=self.src_net_var.get(),
                    src_port=self.src_port_var.get(),
                    dst_net=self.dst_net_var.get(),
                    dst_port=self.dst_port_var.get(),
                    message=self.message_var.get(),
                    content=self.content_var.get(),
                    sid=sid,
                    direction=self.direction_var.get(),
                    original_options=original_options
                )
                
                # AWS Network Firewall Quota Validation (Priority 1 & 2)
                # Validate total rule length with variable expansion
                if not self.validate_total_rule_length(new_rule):
                    return
                
                # Validate IP Set References don't exceed 5
                if not self.validate_ip_set_references(new_rule, exclude_index=self.selected_rule_index):
                    return
                
                # Save state for undo
                self.save_undo_state()
                
                # If tracking enabled, check format version before saving snapshot
                if self.tracking_enabled:
                    from src.managers.revision_manager import RevisionManager
                    
                    # Build history filename even if file not saved yet
                    if self.current_file:
                        history_filename = self.current_file.replace('.suricata', '.history')
                        if not history_filename.endswith('.history'):
                            history_filename += '.history'
                    else:
                        # Use temporary filename for unsaved files
                        import tempfile
                        temp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'user_files')
                        if not os.path.exists(temp_dir):
                            temp_dir = tempfile.gettempdir()
                        history_filename = os.path.join(temp_dir, '_unsaved_.history')
                    
                    # Check if history file exists BEFORE creating RevisionManager
                    history_file_exists = os.path.exists(history_filename)
                    
                    # For NEW files (no history exists), use v2.0 format with snapshots
                    # For EXISTING files, check if upgrade needed
                    if not history_file_exists:
                        # New file - use v2.0 format
                        revision_manager = RevisionManager(history_filename)
                        # Generate GUID for new rule
                        rule_guid = revision_manager.generate_rule_guid()
                        self.rule_guids[new_rule.sid] = rule_guid
                        
                        # Save baseline snapshot for newly created rule (Rev 1)
                        history_details = {
                            'line': self.selected_rule_index + 1,
                            'sid': new_rule.sid,
                            'action': new_rule.action,
                            'message': new_rule.message
                        }
                        
                        # Create snapshot entry with GUID (deferred - stored in pending_history)
                        snapshot_entry = revision_manager.save_change_with_snapshot(
                            new_rule,
                            'rule_added',
                            history_details,
                            self.get_version_number(),
                            rule_guid=rule_guid
                        )
                        
                        # Add to pending_history (will be written on file save)
                        self.pending_history.append(snapshot_entry)
                    else:
                        # Existing file - check if v2.0 or needs upgrade
                        revision_manager = RevisionManager(history_filename)
                        needs_upgrade, version = revision_manager.detect_format_and_upgrade_needed()
                        
                        if not needs_upgrade:
                            # v2.0 format - create snapshot
                            rule_guid = revision_manager.generate_rule_guid()
                            self.rule_guids[new_rule.sid] = rule_guid
                            
                            history_details = {
                                'line': self.selected_rule_index + 1,
                                'sid': new_rule.sid,
                                'action': new_rule.action,
                                'message': new_rule.message
                            }
                            
                            snapshot_entry = revision_manager.save_change_with_snapshot(
                                new_rule,
                                'rule_added',
                                history_details,
                                self.get_version_number(),
                                rule_guid=rule_guid
                            )
                            
                            self.pending_history.append(snapshot_entry)
                        else:
                            # v1.0 format - use regular history entry
                            rule_details = {
                                'line': self.selected_rule_index + 1, 
                                'rule_text': new_rule.to_string()
                            }
                            self.add_history_entry('rule_added', rule_details)
                else:
                    # Tracking disabled - use regular history entry
                    rule_details = {
                        'line': self.selected_rule_index + 1, 
                        'rule_text': new_rule.to_string()
                    }
                    self.add_history_entry('rule_added', rule_details)
                
                # Replace the blank line with the new rule
                self.rules[self.selected_rule_index] = new_rule
                
                # Track the chosen SID for session override-anchor behavior
                self.note_sid_choice(new_rule.sid)
                
                # Refresh and auto-detect variables
                self.refresh_table()
                self.modified = True
                self.auto_detect_variables()
                self.update_status_bar()
                self._invalidate_ai_cache()
                
                messagebox.showinfo("Success", f"Rule added at line {updated_line_num} successfully.")
                
            except ValueError:
                messagebox.showerror("Error", "SID must be a valid number.")
            return
        
        if getattr(rule, 'is_comment', False):
            # Validate comment text for security
            try:
                validate_rule_input(comment=self.comment_var.get())
            except ValueError as e:
                messagebox.showerror("Security Validation Error", str(e))
                return
            
            # Check if user removed the "#" character (uncommented the rule)
            new_text = self.comment_var.get().strip()
            if new_text and not new_text.startswith('#'):
                # User removed comment marker - try to parse as a rule
                potential_rule = SuricataRule.from_string(new_text)
                
                if potential_rule:
                    # Successfully parsed - validate the rule
                    validation_errors = self._validate_parsed_rule(potential_rule)
                    
                    if not validation_errors:
                        # Valid rule - convert from comment to active rule
                        # Save state for undo
                        self.save_undo_state()
                        
                        # Replace the comment with the parsed rule
                        self.rules[self.selected_rule_index] = potential_rule
                        
                        self.refresh_table()
                        self.modified = True
                        self.auto_detect_variables()
                        self.update_status_bar()
                        self._invalidate_ai_cache()
                        
                        # Reselect the updated rule
                        items = self.tree.get_children()
                        if self.selected_rule_index is not None and self.selected_rule_index < len(items):
                            self.tree.selection_set(items[self.selected_rule_index])
                        
                        messagebox.showinfo("Success", f"Comment at line {updated_line_num} converted to active rule successfully.")
                        return
                    else:
                        # Invalid rule - show error and keep as comment with error marker
                        error_summary = ', '.join(validation_errors)
                        messagebox.showerror("Validation Error", 
                            f"Cannot uncomment line {updated_line_num}.\n\n"
                            f"Validation errors: {error_summary}\n\n"
                            "The line will remain commented.")
                        # Update comment text with error marker
                        rule.comment_text = f"# [VALIDATION ERROR: {error_summary}] {new_text}"
                        self.refresh_table()
                        self.modified = True
                        self.update_status_bar()
                        return
                else:
                    # Failed to parse - show error and keep as comment with error marker
                    messagebox.showerror("Parse Error",
                        f"Cannot uncomment line {updated_line_num}.\n\n"
                        "Failed to parse as valid Suricata rule.\n\n"
                        "The line will remain commented.")
                    rule.comment_text = f"# [PARSE ERROR] {new_text}"
                    self.refresh_table()
                    self.modified = True
                    self.update_status_bar()
                    return
            
            # Save state for undo
            self.save_undo_state()
            
            # Normal comment update (user didn't remove "#")
            rule.comment_text = self.comment_var.get()
            self.refresh_table()
            self.modified = True
            self.update_status_bar()
            
            # Reselect the updated comment
            items = self.tree.get_children()
            if self.selected_rule_index is not None and self.selected_rule_index < len(items):
                self.tree.selection_set(items[self.selected_rule_index])
            
            messagebox.showinfo("Success", f"Comment at line {updated_line_num} updated successfully.")
        else:
            # Save rule
            try:
                # Validate rule inputs for security
                try:
                    validate_rule_input(
                        message=self.message_var.get(),
                        content=self.content_var.get()
                    )
                except ValueError as e:
                    messagebox.showerror("Security Validation Error", str(e))
                    return
                
                # Validate SID
                sid_str = self.sid_var.get().strip()
                if not sid_str:
                    messagebox.showerror("Error", "SID is required.")
                    return
                
                sid = int(sid_str)
                if not (SuricataConstants.SID_MIN <= sid <= SuricataConstants.SID_MAX):
                    messagebox.showerror("Error", f"SID must be between {SuricataConstants.SID_MIN} and {SuricataConstants.SID_MAX}.")
                    return
                
                # Check for duplicate SID (excluding current rule)
                # Skip validation if SID hasn't actually changed from current rule
                original_rule_sid = self.rules[self.selected_rule_index].sid
                if sid != original_rule_sid:
                    # SID is changing, need to validate uniqueness
                    if not self.validate_unique_sid(sid, self.selected_rule_index):
                        messagebox.showerror("Error", f"SID {sid} is already in use. Please choose a different SID.")
                        return
                
                # Validate network fields
                if not self.validate_network_field(self.src_net_var.get(), "Source Network"):
                    return
                if not self.validate_network_field(self.dst_net_var.get(), "Dest Network"):
                    return
                
                # Validate port fields
                if not self.validate_port_field(self.src_port_var.get(), "Source Port"):
                    return
                if not self.validate_port_field(self.dst_port_var.get(), "Dest Port"):
                    return
                
                # Block rule-local keyword/protocol errors (shared validator:
                # category protocols, reject allowlist, keyword checks)
                if not self.validate_rule_compat():
                    return
                
                # Check if any non-message fields changed to determine if rev should increment
                original_rule = self.rules[self.selected_rule_index]
                fields_changed = (
                    original_rule.action != self.action_var.get() or
                    original_rule.protocol != self.protocol_var.get() or
                    original_rule.src_net != self.src_net_var.get() or
                    original_rule.src_port != self.src_port_var.get() or
                    original_rule.dst_net != self.dst_net_var.get() or
                    original_rule.dst_port != self.dst_port_var.get() or
                    original_rule.content != self.content_var.get() or
                    original_rule.sid != sid
                )
                
                # Check if ONLY the message field changed (for filtering out message-only changes)
                message_only_change = (
                    not fields_changed and 
                    original_rule.message != self.message_var.get()
                )
                
                # Check if NO changes were made at all (including message)
                no_changes = (
                    not fields_changed and
                    not message_only_change
                )
                
                # If no changes at all, just show info message and return
                if no_changes:
                    messagebox.showinfo("No Changes", "No changes detected. The rule remains unchanged.")
                    return
                
                # Skip tracking if only message changed
                if message_only_change:
                    # Still update the rule but don't track the change
                    new_rev = original_rule.rev  # Don't increment rev for message-only changes
                    
                    # Create updated rule - reconstruct original_options from editor fields for message-only changes too
                    options_parts = []
                    if self.message_var.get():
                        options_parts.append(f'msg:"{self.message_var.get()}"')
                    if self.content_var.get():
                        # Strip trailing semicolon from content to prevent double semicolons
                        content_cleaned = self.content_var.get().rstrip(';')
                        options_parts.append(content_cleaned)
                    options_parts.append(f'sid:{sid}')
                    options_parts.append(f'rev:{new_rev}')
                    new_original_options = '; '.join(options_parts)
                    
                    updated_rule = SuricataRule(
                        action=self.action_var.get(),
                        protocol=self.protocol_var.get(),
                        src_net=self.src_net_var.get(),
                        src_port=self.src_port_var.get(),
                        dst_net=self.dst_net_var.get(),
                        dst_port=self.dst_port_var.get(),
                        message=self.message_var.get(),
                        content=self.content_var.get(),
                        sid=sid,
                        direction=self.direction_var.get(),
                        original_options=new_original_options,
                        rev=new_rev
                    )
                    
                    # Update the rule in the list without tracking
                    self.rules[self.selected_rule_index] = updated_rule
                    self.refresh_table()
                    self.modified = True
                    self.auto_detect_variables()
                    self.update_status_bar()
                    self._invalidate_ai_cache()
                    
                    # Reselect the updated rule
                    items = self.tree.get_children()
                    if self.selected_rule_index is not None and self.selected_rule_index < len(items):
                        self.tree.selection_set(items[self.selected_rule_index])
                    
                    messagebox.showinfo("Success", f"Rule at line {self.selected_rule_index + 1} updated successfully.")
                    return
                
                # Increment rev if any non-message fields changed
                new_rev = original_rule.rev + 1 if fields_changed else original_rule.rev
                
                # Create updated rule - reconstruct original_options from editor fields
                options_parts = []
                if self.message_var.get():
                    options_parts.append(f'msg:"{self.message_var.get()}"')
                if self.content_var.get():
                    # Strip trailing semicolon from content to prevent double semicolons
                    content_cleaned = self.content_var.get().rstrip(';')
                    options_parts.append(content_cleaned)
                options_parts.append(f'sid:{sid}')
                options_parts.append(f'rev:{new_rev}')
                new_original_options = '; '.join(options_parts)
                
                updated_rule = SuricataRule(
                    action=self.action_var.get(),
                    protocol=self.protocol_var.get(),
                    src_net=self.src_net_var.get(),
                    src_port=self.src_port_var.get(),
                    dst_net=self.dst_net_var.get(),
                    dst_port=self.dst_port_var.get(),
                    message=self.message_var.get(),
                    content=self.content_var.get(),
                    sid=sid,
                    direction=self.direction_var.get(),
                    original_options=new_original_options,
                    rev=new_rev
                )
                
                # AWS Network Firewall Quota Validation (Priority 1 & 2)
                # Validate total rule length with variable expansion
                if not self.validate_total_rule_length(updated_rule):
                    return
                
                # Validate IP Set References don't exceed 5
                if not self.validate_ip_set_references(updated_rule, exclude_index=self.selected_rule_index):
                    return
                
                # Save state for undo
                self.save_undo_state()
                
                # Capture detailed changes for history logging
                original_rule = self.rules[self.selected_rule_index]
                changes = self.compare_rules_for_changes(original_rule, updated_rule)
                
                # If tracking enabled and rev changed, check format version before saving snapshot
                if self.tracking_enabled and fields_changed:
                    from src.managers.revision_manager import RevisionManager
                    
                    # Build history filename even if file not saved yet
                    if self.current_file:
                        history_filename = self.current_file.replace('.suricata', '.history')
                        if not history_filename.endswith('.history'):
                            history_filename += '.history'
                    else:
                        # Use temporary filename for unsaved files
                        import tempfile
                        temp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'user_files')
                        if not os.path.exists(temp_dir):
                            temp_dir = tempfile.gettempdir()
                        history_filename = os.path.join(temp_dir, '_unsaved_.history')
                    
                    # Check if history file exists on disk
                    history_file_exists = os.path.exists(history_filename)
                    
                    # CRITICAL BUG FIX: Also check if baseline snapshots exist in pending_history
                    # This handles the case where tracking was enabled on a new file (snapshots in pending_history, not on disk)
                    has_pending_snapshots = any(
                        entry.get('action') == 'baseline_snapshot' and 'rule_snapshot' in entry.get('details', {})
                        for entry in self.pending_history
                    )
                    
                    # For NEW files with baseline snapshots in pending_history, use v2.0 format
                    # For NEW files without baseline snapshots, use v2.0 format (new tracking)
                    # For EXISTING files, check format on disk
                    if not history_file_exists:
                        # New file - use v2.0 format (snapshots enabled)
                        should_create_snapshot = True
                    else:
                        # Existing file - check format version on disk
                        revision_manager = RevisionManager(history_filename)
                        needs_upgrade, version = revision_manager.detect_format_and_upgrade_needed()
                        should_create_snapshot = not needs_upgrade  # Only if v2.0 format
                    
                    # Create RevisionManager for snapshot creation
                    if not history_file_exists or should_create_snapshot:
                        revision_manager = RevisionManager(history_filename)
                    
                    # Save snapshots if appropriate (new file or v2.0 format)
                    if should_create_snapshot:
                        # Get or generate GUID for this rule
                        if original_rule.sid in self.rule_guids:
                            rule_guid = self.rule_guids[original_rule.sid]
                        else:
                            # New rule or loaded from file without GUID
                            rule_guid = revision_manager.generate_rule_guid()
                            self.rule_guids[original_rule.sid] = rule_guid
                        
                        # If SID changed, update GUID mapping (NO transfer needed with GUID!)
                        if original_rule.sid != updated_rule.sid:
                            # Move GUID to new SID - maintains rule identity
                            self.rule_guids[updated_rule.sid] = rule_guid
                            if original_rule.sid in self.rule_guids:
                                del self.rule_guids[original_rule.sid]
                        
                        # Prepare details for history entry
                        history_details = {
                            'line': self.selected_rule_index + 1,
                            'sid': updated_rule.sid,
                            'action': updated_rule.action,
                            'message': updated_rule.message,
                            'changes': changes
                        }
                        
                        # Create snapshot entry with GUID (deferred - stored in pending_history)
                        snapshot_entry = revision_manager.save_change_with_snapshot(
                            updated_rule,
                            'rule_modified',
                            history_details,
                            self.get_version_number(),
                            rule_guid=rule_guid
                        )
                        
                        # Add to pending_history (will be written on file save)
                        self.pending_history.append(snapshot_entry)
                    else:
                        # Legacy v1.0 format - use regular history entry (pending until save)
                        history_details = {
                            'line': self.selected_rule_index + 1, 
                            'rule_text': updated_rule.to_string(),
                            'action': updated_rule.action,
                            'sid': updated_rule.sid,
                            'message': updated_rule.message
                        }
                        
                        # Include detailed changes if any were captured
                        if changes:
                            history_details['changes'] = changes
                        
                        self.add_history_entry('rule_modified', history_details)
                else:
                    # Fallback to regular history entry if tracking disabled or no fields changed
                    history_details = {
                        'line': self.selected_rule_index + 1, 
                        'rule_text': updated_rule.to_string(),
                        'action': updated_rule.action,
                        'sid': updated_rule.sid,
                        'message': updated_rule.message
                    }
                    
                    # Include detailed changes if any were captured
                    if changes:
                        history_details['changes'] = changes
                    
                    self.add_history_entry('rule_modified', history_details)
                
                # Store line number before refresh (for message and reselection)
                updated_line_num = self.selected_rule_index + 1
                
                # Update the rule in the list
                self.rules[self.selected_rule_index] = updated_rule
                
                # Check if rule matches current filters
                filters_active = self.rule_filter.is_active()
                rule_matches_filters = self.rule_filter.matches(updated_rule)
                
                # If filters are active and updated rule doesn't match, clear filters
                if filters_active and not rule_matches_filters:
                    self.ui_manager.clear_filters()
                    messagebox.showinfo("Success", 
                        f"Rule at line {updated_line_num} updated successfully.\n\n" +
                        "Note: Filters were cleared because the updated rule no longer matches the active filter criteria.")
                    return
                
                self.refresh_table()
                self.modified = True
                # Auto-detect variables after rule changes
                self.auto_detect_variables()
                self.update_status_bar()
                self._invalidate_ai_cache()
                
                # Reselect the updated rule
                items = self.tree.get_children()
                if self.selected_rule_index is not None and self.selected_rule_index < len(items):
                    self.tree.selection_set(items[self.selected_rule_index])
                    
                    # CRITICAL: Use after_idle to refresh rev dropdown AFTER TreeviewSelect event completes
                    # This ensures the event handler finishes and then we refresh with the updated rule
                    if self.tracking_enabled and fields_changed:
                        # Create a copy of the updated_rule reference for the lambda
                        updated_rule_ref = updated_rule
                        self.root.after_idle(lambda: self.ui_manager.populate_rev_dropdown(updated_rule_ref))
                
                messagebox.showinfo("Success", f"Rule at line {updated_line_num} updated successfully.")
                
            except ValueError:
                messagebox.showerror("Error", "SID must be a valid number.")
    
    def compare_rules_for_changes(self, original_rule, updated_rule):
        """Compare two rules and return detailed information about what changed
        
        Args:
            original_rule: The original SuricataRule object
            updated_rule: The updated SuricataRule object
            
        Returns:
            dict: Dictionary containing detailed change information
        """
        changes = {}
        
        # Compare each field and track changes (exclude rev changes per user requirements)
        if original_rule.action != updated_rule.action:
            changes['action'] = {'from': original_rule.action, 'to': updated_rule.action}
        
        if original_rule.protocol != updated_rule.protocol:
            changes['protocol'] = {'from': original_rule.protocol, 'to': updated_rule.protocol}
        
        if original_rule.src_net != updated_rule.src_net:
            changes['src_net'] = {'from': original_rule.src_net, 'to': updated_rule.src_net}
        
        if original_rule.src_port != updated_rule.src_port:
            changes['src_port'] = {'from': original_rule.src_port, 'to': updated_rule.src_port}
        
        if original_rule.direction != updated_rule.direction:
            changes['direction'] = {'from': original_rule.direction, 'to': updated_rule.direction}
        
        if original_rule.dst_net != updated_rule.dst_net:
            changes['dst_net'] = {'from': original_rule.dst_net, 'to': updated_rule.dst_net}
        
        if original_rule.dst_port != updated_rule.dst_port:
            changes['dst_port'] = {'from': original_rule.dst_port, 'to': updated_rule.dst_port}
        
        if original_rule.message != updated_rule.message:
            changes['message'] = {'from': original_rule.message, 'to': updated_rule.message}
        
        if original_rule.content != updated_rule.content:
            changes['content'] = {'from': original_rule.content, 'to': updated_rule.content}
        
        if original_rule.sid != updated_rule.sid:
            changes['sid'] = {'from': original_rule.sid, 'to': updated_rule.sid}
        
        # Note: rev changes are intentionally excluded from change tracking per user requirements
        
        return changes
    
    def save_undo_state(self):
        """Save current state for undo functionality and track pending history checkpoint"""
        import copy
        self.undo_state = copy.deepcopy(self.rules)
        
        # CRITICAL: Track the current length of pending_history at this checkpoint
        # This allows undo_last_change() to remove any snapshots added after this point
        if self.tracking_enabled:
            self.undo_pending_history_checkpoint = len(self.pending_history)
        else:
            self.undo_pending_history_checkpoint = 0
    
    def undo_last_change(self):
        """Undo the last change made to the rules and remove undone pending snapshots"""
        if self.undo_state is None:
            messagebox.showinfo("Undo", "No changes to undo.")
            return
        
        # Track whether we removed uncommitted changes
        removed_pending_changes = False
        
        # CRITICAL: Remove pending snapshots added after the undo checkpoint
        # This ensures undone changes don't appear in the revision history dropdown
        if self.tracking_enabled and hasattr(self, 'undo_pending_history_checkpoint'):
            checkpoint = self.undo_pending_history_checkpoint
            
            # Remove any pending history entries added after the checkpoint
            # These are the snapshots for changes that are being undone
            if len(self.pending_history) > checkpoint:
                # Truncate pending_history to the checkpoint length
                self.pending_history = self.pending_history[:checkpoint]
                removed_pending_changes = True
        
        # Restore the previous state
        self.rules = self.undo_state
        self.undo_state = None
        
        # DESIGN DECISION: Only add undo entry if we're undoing committed changes
        # If we removed pending changes, don't add the undo entry (clean slate)
        # This keeps pending changes clean - as if the change never happened
        if not removed_pending_changes:
            # Undoing a committed change (already saved to disk)
            # Add undo entry to audit trail (will be saved on next file save)
            current_rule_count = len([r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)])
            
            self.add_history_entry('undo_performed', {
                'rules_before': current_rule_count,
                'rules_after': current_rule_count,
                'rules_changed': 0
            })
        
        self.refresh_table()
        self.modified = True
        self.update_status_bar()
        self._invalidate_ai_cache()
    
    def on_tree_click(self, event):
        """Handle clicks on the tree to manage rule selection and insertion
        
        This method handles three types of clicks:
        1. Empty area clicks - show placeholder for new rule insertion
        2. Placeholder clicks - set up editor for new rule creation
        3. Existing rule clicks - select rule or toggle selection for copy/paste workflow
        """
        # Determine if click is on an existing item or empty area
        item = self.tree.identify_row(event.y)
        if not item:
            # Click in empty area below rules - just clear selection and hide editor
            self.tree.selection_remove(self.tree.selection())  # Clear any selection
            if not self.placeholder_item:  # Only add if doesn't exist
                self.add_placeholder_row()  # Add placeholder
            self.selected_rule_index = None  # Clear selection
            self.ui_manager.hide_all_editor_fields()  # Hide editor for empty area clicks
        elif item == self.placeholder_item:
            # Click on placeholder - keep it and set up for new rule insertion
            self.tree.selection_remove(self.tree.selection())  # Clear any selection
            self.selected_rule_index = len(self.rules)  # Set insertion point
            self.ui_manager.show_rule_editor()  # Show editor fields
            self.set_default_editor_values()  # Populate with defaults
            # Update category button state after setting default protocol to tcp
            self.ui_manager.update_category_button_state()
            # Auto-generate next available SID for convenience (date-based, honors anchor)
            self.sid_var.set(str(self.suggest_interactive_sid()))
        else:
            # Check if clicking on already selected item to toggle selection
            current_selection = self.tree.selection()
            if len(current_selection) == 1 and current_selection[0] == item:
                # Toggle off - deselect the item and schedule deselection after event processing
                # Use after_idle to avoid conflict with TreeviewSelect event
                self.root.after_idle(lambda: self.deselect_item(item))
                return
            
            # Click on existing rule - clean up placeholder only if it exists
            if self.placeholder_item:
                self.remove_placeholder_row()
    
    def insert_new_rule_from_editor(self):
        """Insert a new rule from the editor fields"""
        try:
            # Validate rule inputs for security
            try:
                validate_rule_input(
                    message=self.message_var.get(),
                    content=self.content_var.get()
                )
            except ValueError as e:
                messagebox.showerror("Security Validation Error", str(e))
                return
            
            # Validate SID
            sid_str = self.sid_var.get().strip()
            if not sid_str:
                messagebox.showerror("Error", "SID is required.")
                return
            
            sid = int(sid_str)
            if not (SuricataConstants.SID_MIN <= sid <= SuricataConstants.SID_MAX):
                messagebox.showerror("Error", f"SID must be between {SuricataConstants.SID_MIN} and {SuricataConstants.SID_MAX}.")
                return
            
            # Enforce SID uniqueness (this path inserts a NEW rule, so no rule is excluded)
            if not self.validate_unique_sid(sid):
                messagebox.showerror("Error", f"SID {sid} is already in use. Please choose a different SID.")
                return
            
            # Validate network fields
            if not self.validate_network_field(self.src_net_var.get(), "Source Network"):
                return
            if not self.validate_network_field(self.dst_net_var.get(), "Dest Network"):
                return
            
            # Validate port fields
            if not self.validate_port_field(self.src_port_var.get(), "Source Port"):
                return
            if not self.validate_port_field(self.dst_port_var.get(), "Dest Port"):
                return
            
            # Block rule-local keyword/protocol errors (shared validator:
            # category protocols, reject allowlist, keyword checks)
            if not self.validate_rule_compat():
                return
            
            # Create new rule from editor fields
            options_parts = []
            if self.message_var.get():
                options_parts.append(f'msg:"{self.message_var.get()}"')
            if self.content_var.get():
                # Strip trailing semicolon from content to prevent double semicolons
                content_cleaned = self.content_var.get().rstrip(';')
                options_parts.append(content_cleaned)
            options_parts.append(f'sid:{sid}')
            options_parts.append(f'rev:1')
            original_options = '; '.join(options_parts)
            
            new_rule = SuricataRule(
                action=self.action_var.get(),
                protocol=self.protocol_var.get(),
                src_net=self.src_net_var.get(),
                src_port=self.src_port_var.get(),
                dst_net=self.dst_net_var.get(),
                dst_port=self.dst_port_var.get(),
                message=self.message_var.get(),
                content=self.content_var.get(),
                sid=sid,
                direction=self.direction_var.get(),
                original_options=original_options
            )
            
            # AWS Network Firewall Quota Validation (Priority 1 & 2)
            # Validate total rule length with variable expansion
            if not self.validate_total_rule_length(new_rule):
                return
            
            # Validate IP Set References don't exceed 5
            if not self.validate_ip_set_references(new_rule):
                return
            
            # Save state for undo
            self.save_undo_state()
            
            # If tracking enabled, check format version before saving snapshot
            if self.tracking_enabled:
                from src.managers.revision_manager import RevisionManager
                
                # Build history filename even if file not saved yet
                if self.current_file:
                    history_filename = self.current_file.replace('.suricata', '.history')
                    if not history_filename.endswith('.history'):
                        history_filename += '.history'
                else:
                    # Use temporary filename for unsaved files
                    import tempfile
                    temp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'user_files')
                    if not os.path.exists(temp_dir):
                        temp_dir = tempfile.gettempdir()
                    history_filename = os.path.join(temp_dir, '_unsaved_.history')
                
                # Check if history file exists on disk
                history_file_exists = os.path.exists(history_filename)
                
                # CRITICAL BUG FIX: Also check if baseline snapshots exist in pending_history
                # This handles the case where tracking was enabled on a new file (snapshots in pending_history, not on disk)
                has_pending_snapshots = any(
                    entry.get('action') == 'baseline_snapshot' and 'rule_snapshot' in entry.get('details', {})
                    for entry in self.pending_history
                )
                
                # For NEW files with baseline snapshots in pending_history, use v2.0 format
                # For NEW files without baseline snapshots, use v2.0 format (new tracking)
                # For EXISTING files, check format on disk
                if not history_file_exists:
                    # New file - use v2.0 format (snapshots enabled)
                    should_create_snapshot = True
                    revision_manager = RevisionManager(history_filename)
                elif has_pending_snapshots:
                    # Has pending baseline snapshots - already in v2.0 mode
                    should_create_snapshot = True
                    revision_manager = RevisionManager(history_filename)
                else:
                    # Existing file - check format version on disk
                    revision_manager = RevisionManager(history_filename)
                    needs_upgrade, version = revision_manager.detect_format_and_upgrade_needed()
                    should_create_snapshot = not needs_upgrade
                
                if should_create_snapshot:
                    # Generate GUID for new rule
                    rule_guid = revision_manager.generate_rule_guid()
                    self.rule_guids[new_rule.sid] = rule_guid
                    
                    # Save baseline snapshot for newly created rule (Rev 1)
                    history_details = {
                        'line': self.selected_rule_index + 1,
                        'sid': new_rule.sid,
                        'action': new_rule.action,
                        'message': new_rule.message
                    }
                    
                    # Create snapshot entry with GUID (deferred - stored in pending_history)
                    snapshot_entry = revision_manager.save_change_with_snapshot(
                        new_rule,
                        'rule_added',
                        history_details,
                        self.get_version_number(),
                        rule_guid=rule_guid
                    )
                    
                    # Add to pending_history (will be written on file save)
                    self.pending_history.append(snapshot_entry)
                else:
                    # v1.0 format - use regular history entry
                    rule_details = {
                        'line': self.selected_rule_index + 1, 
                        'rule_text': new_rule.to_string()
                    }
                    self.add_history_entry('rule_added', rule_details)
            else:
                # Fallback to regular history entry if tracking disabled
                rule_details = {
                    'line': self.selected_rule_index + 1, 
                    'rule_text': new_rule.to_string()
                }
                self.add_history_entry('rule_added', rule_details)
            
            # Insert the rule
            self.rules.insert(self.selected_rule_index, new_rule)
            
            # Track the chosen SID for session override-anchor behavior
            self.note_sid_choice(new_rule.sid)
            
            # If filters are active and new rule doesn't match, temporarily clear filters so user can see their new rule
            filters_were_active = self.rule_filter.is_active()
            if filters_were_active and not self.rule_filter.matches(new_rule):
                # Clear filters temporarily
                self.ui_manager.clear_filters()
                messagebox.showinfo("Success", 
                    f"Rule inserted successfully at line {self.selected_rule_index + 1}.\n\n" +
                    "Note: Filters were cleared because the new rule didn't match the active filter criteria.")
            else:
                self.refresh_table(preserve_selection=False)
                messagebox.showinfo("Success", f"Rule inserted successfully. Click below the last rule to add another.")
            
            self.modified = True
            # Auto-detect variables after rule insertion
            self.auto_detect_variables()
            self._invalidate_ai_cache()
            
            # Clear selection and set up for next insertion
            self.tree.selection_remove(self.tree.selection())
            
            # Remove existing placeholder first, then add new one
            self.remove_placeholder_row()
            self.add_placeholder_row()
            self.selected_rule_index = len(self.rules)  # Set to end for next insertion
            
            # Set up editor for next rule with new SID (date-based, honors anchor)
            self.set_default_editor_values()
            self.sid_var.set(str(self.suggest_interactive_sid()))
            
        except ValueError:
            messagebox.showerror("Error", "SID must be a valid number.")
    
    def insert_comment(self):
        """Insert a comment at selected position or end"""
        selection = self.tree.selection()
        if selection:
            # Get the actual line number from tree (important when filters are active)
            selected_item = selection[0]
            values = self.tree.item(selected_item, 'values')
            if values and values[0]:
                # Convert 1-based line number to 0-based index
                insert_index = int(values[0]) - 1
            else:
                messagebox.showerror("Error", "Could not determine insert position.")
                return
        else:
            insert_index = len(self.rules)
        
        # Create custom dialog for comment input
        dialog = tk.Toplevel(self.root)
        dialog.title("Insert Comment")
        dialog.geometry("800x120")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(True, False)
        
        # Center the dialog
        dialog.geometry("+%d+%d" % (self.root.winfo_rootx() + 50, self.root.winfo_rooty() + 50))
        
        result = [None]
        
        # Label
        ttk.Label(dialog, text="Enter comment text:").pack(pady=10)
        
        # Text entry
        comment_var = tk.StringVar(value="<insert comment here>")
        entry = ttk.Entry(dialog, textvariable=comment_var, width=100)
        entry.pack(fill=tk.X, padx=10, pady=5)
        entry.focus()
        entry.select_range(0, tk.END)
        
        # Buttons
        button_frame = ttk.Frame(dialog)
        button_frame.pack(pady=10)
        
        def on_ok():
            result[0] = comment_var.get()
            dialog.destroy()
        
        def on_cancel():
            dialog.destroy()
        
        ttk.Button(button_frame, text="OK", command=on_ok).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Cancel", command=on_cancel).pack(side=tk.LEFT, padx=5)
        
        # Bind Enter key
        dialog.bind('<Return>', lambda e: on_ok())
        
        dialog.wait_window()
        
        if result[0] is not None:
            # Validate comment text for security
            try:
                validate_rule_input(comment=result[0])
            except ValueError as e:
                messagebox.showerror("Security Validation Error", str(e))
                return
            
            # Save state for undo
            self.save_undo_state()
            
            # Create comment rule
            comment_rule = SuricataRule()
            comment_rule.is_comment = True
            comment_rule.comment_text = f"# {result[0]}"
            
            # Insert comment
            self.rules.insert(insert_index, comment_rule)
            self.refresh_table()
            self.modified = True
            self.update_status_bar()
            self._invalidate_ai_cache()
            
            messagebox.showinfo("Success", f"Comment inserted at line {insert_index + 1} successfully.")
    
    def add_placeholder_row(self):
        """Add a placeholder row at the end for new rule insertion"""
        if self.placeholder_item:
            return  # Already exists
        
        line_num = len(self.rules) + 1
        values = (line_num, "", "", "<click to add rule>")
        self.placeholder_item = self.tree.insert("", tk.END, values=values, tags=("comment",))
        
        # Force UI update to ensure placeholder is visible
        self.root.update_idletasks()
    
    def on_column_resize(self, event):
        """Handle column resize events to restore placeholder row"""
        self.restore_placeholder_if_needed()
    
    def on_tree_configure(self, event):
        """Handle tree configure events (including after redraw) to restore placeholder"""
        # Use after_idle to avoid duplicate placeholders during rapid events
        self.root.after_idle(self.restore_placeholder_if_needed)
    
    def restore_placeholder_if_needed(self):
        """Restore placeholder row if conditions are met"""
        if len(self.rules) > 0 and not self.placeholder_item:
            # Only restore if placeholder doesn't exist
            self.root.after_idle(self.add_placeholder_row)
    
    def on_double_click(self, event):
        """Handle double-click events on tree items"""
        item = self.tree.identify_row(event.y)
        if item == self.placeholder_item:
            # Double-click on placeholder - show insert rule dialog
            self.insert_rule()
        else:
            # Double-click on regular rule - show edit dialog
            self.edit_selected_rule()
    
    def on_key_down(self, event):
        """Handle Down arrow key to navigate to placeholder when at last rule"""
        # Only handle if the tree has focus
        if self.root.focus_get() != self.tree:
            return
        
        selection = self.tree.selection()
        if not selection or not self.placeholder_item:
            return
        
        selected_item = selection[0]
        all_items = self.tree.get_children()
        
        # If we have rules and a placeholder
        if len(all_items) >= 2:
            # Check if we're on the last actual rule (not the placeholder)
            last_rule_item = all_items[-2]  # Second to last (placeholder is last)
            if selected_item == last_rule_item:
                # Move to placeholder
                self.tree.selection_set(self.placeholder_item)
                self.tree.focus(self.placeholder_item)
                return 'break'
    
    def on_key_end(self, event):
        """Handle End key to navigate to placeholder"""
        # Only handle if the tree has focus
        if self.root.focus_get() != self.tree:
            return
        
        if self.placeholder_item:
            self.tree.selection_set(self.placeholder_item)
            self.tree.focus(self.placeholder_item)
            self.tree.see(self.placeholder_item)  # Scroll to show the placeholder
            return 'break'
    
    def on_key_home(self, event):
        """Handle Home key to navigate to first line"""
        # Only handle if the tree has focus
        if self.root.focus_get() != self.tree:
            return
        
        all_items = self.tree.get_children()
        if all_items:
            first_item = all_items[0]
            self.tree.selection_set(first_item)
            self.tree.focus(first_item)
            self.tree.see(first_item)  # Scroll to show the first item
            return 'break'
    
    def on_delete_key(self, event):
        """Handle Delete key - only delete rules when tree view has focus"""
        # Only delete rules if the tree view has focus
        if self.root.focus_get() == self.tree:
            self.delete_selected_rule()
        # If focus is elsewhere (like text entry fields), let the default behavior handle it
    
    def select_all_rules(self):
        """Select all rules in the tree (excludes placeholder)"""
        # Clear any existing selection first
        self.tree.selection_remove(self.tree.selection())
        
        all_items = self.tree.get_children()
        if all_items:
            # Filter out placeholder item if it exists
            items_to_select = [item for item in all_items if item != self.placeholder_item]
            if items_to_select:
                # Add each item to selection
                for item in items_to_select:
                    self.tree.selection_add(item)
                # Focus on first selected item
                self.tree.focus(items_to_select[0])
    
    def remove_placeholder_row(self):
        """Remove the placeholder row if it exists"""
        if self.placeholder_item:
            try:
                self.tree.delete(self.placeholder_item)
            except tk.TclError:
                pass  # Item may already be deleted
            self.placeholder_item = None
    
    def on_space_key(self, event):
        """Handle Space key - only toggle rules when tree view has focus"""
        # Only toggle rules if the tree view has focus
        if self.root.focus_get() == self.tree:
            self.toggle_rule_disabled()
            return 'break'  # Prevent default space behavior
        # If focus is elsewhere, let the default behavior handle it
    
    def toggle_rule_disabled(self):
        """Toggle selected rules between enabled (rule) and disabled (comment) state.

        Uses a simple # toggle approach:
        - If ALL selected non-blank lines are comments: remove one # from each (uncomment one level)
        - If ANY selected non-blank line is a rule: add # to all selected lines (comment one level)

        This handles mixed selections (rules + legitimate comments) gracefully by
        blindly adding/removing a single # character without attempting to parse
        comment text back into rules.
        """
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select one or more rules to toggle.")
            return

        # Save state for undo
        self.save_undo_state()

        # Get ACTUAL indices using line numbers from tree (critical when filters active)
        indices = []
        for item in selection:
            values = self.tree.item(item, 'values')
            if values and values[0]:
                # Convert 1-based line number to 0-based index
                actual_index = int(values[0]) - 1
                indices.append(actual_index)

        # Determine toggle direction: check if ALL non-blank selected lines are comments
        all_comments = True
        for index in indices:
            if index < len(self.rules):
                rule = self.rules[index]
                if getattr(rule, 'is_blank', False):
                    continue  # Skip blank lines for this determination
                if not getattr(rule, 'is_comment', False):
                    all_comments = False
                    break

        # Track changes for history
        enabled_rules = []
        disabled_rules = []
        commented_count = 0
        uncommented_count = 0

        # Process each selected rule
        for index in indices:
            if index < len(self.rules):
                rule = self.rules[index]

                if getattr(rule, 'is_blank', False):
                    # Skip blank lines
                    continue

                if all_comments:
                    # UNCOMMENT: Remove one # from the beginning of each comment line
                    if getattr(rule, 'is_comment', False):
                        comment_text = rule.comment_text
                        if comment_text.startswith('# '):
                            new_text = comment_text[2:]  # Remove "# "
                        elif comment_text.startswith('#'):
                            new_text = comment_text[1:]  # Remove "#"
                        else:
                            continue  # Nothing to remove

                        # Try to parse the result as a rule
                        restored_rule = SuricataRule.from_string(new_text.strip())
                        if restored_rule:
                            # Successfully parsed as a valid rule
                            validation_errors = self._validate_parsed_rule(restored_rule)
                            if not validation_errors:
                                self.rules[index] = restored_rule
                                enabled_rules.append({
                                    'line': index + 1,
                                    'action': restored_rule.action,
                                    'sid': restored_rule.sid,
                                    'message': restored_rule.message
                                })
                                uncommented_count += 1
                                continue

                        # Not a valid rule - keep as a comment with one fewer #
                        if new_text.strip():
                            # Still has content - check if it's still a comment (starts with #)
                            if new_text.strip().startswith('#'):
                                rule.comment_text = new_text.strip()
                            else:
                                # Content doesn't start with # but isn't a valid rule
                                # Keep it as a comment with the original text
                                rule.comment_text = f"# {new_text.strip()}"
                        else:
                            # Empty after removing # - convert to blank line
                            rule.comment_text = ""
                            rule.is_blank = True
                            rule.is_comment = False
                        uncommented_count += 1
                else:
                    # COMMENT: Add # to the beginning of each line
                    if getattr(rule, 'is_comment', False):
                        # Already a comment - add another # to the beginning
                        comment_text = rule.comment_text
                        if comment_text.startswith('#'):
                            rule.comment_text = f"#{comment_text}"
                        else:
                            rule.comment_text = f"# {comment_text}"
                        commented_count += 1
                    else:
                        # Convert rule to comment (disable)
                        comment_rule = SuricataRule()
                        comment_rule.is_comment = True
                        comment_rule.comment_text = f"# {rule.to_string()}"
                        self.rules[index] = comment_rule
                        disabled_rules.append({
                            'line': index + 1,
                            'action': rule.action,
                            'sid': rule.sid,
                            'message': rule.message
                        })
                        commented_count += 1

        # Add history entries for tracking
        if enabled_rules:
            self.add_history_entry('rules_enabled', {'count': len(enabled_rules), 'rules': enabled_rules})
        if disabled_rules:
            self.add_history_entry('rules_disabled', {'count': len(disabled_rules), 'rules': disabled_rules})

        # Refresh table and update status
        self.refresh_table()
        self.modified = True
        self.update_status_bar()
        self._invalidate_ai_cache()

        # Show feedback message
        total_toggled = len(enabled_rules) + len(disabled_rules) + commented_count - len(disabled_rules) + uncommented_count - len(enabled_rules)
        # Simplify: total is commented_count + uncommented_count
        total_toggled = commented_count + uncommented_count
        if total_toggled > 0:
            if all_comments:
                line_text = "line" if total_toggled == 1 else "lines"
                messagebox.showinfo("Toggle Complete", f"Uncommented {total_toggled} {line_text} (removed one # level).")
            else:
                line_text = "line" if total_toggled == 1 else "lines"
                messagebox.showinfo("Toggle Complete", f"Commented {total_toggled} {line_text} (added # prefix).")
    
    def _validate_parsed_rule(self, rule: SuricataRule) -> list:
        """Validate a parsed rule for common syntax errors
        
        Args:
            rule: SuricataRule object to validate
            
        Returns:
            List of validation error messages (empty if valid)
        """
        errors = []
        
        # Validate action
        if rule.action.lower() not in SuricataConstants.SUPPORTED_ACTIONS:
            errors.append(f"invalid action '{rule.action}'")
        
        # Validate protocol
        if rule.protocol.lower() not in SuricataConstants.SUPPORTED_PROTOCOLS:
            errors.append(f"invalid protocol '{rule.protocol}'")
        
        # Validate source port (basic check)
        if not self.validate_port_list(rule.src_port):
            errors.append(f"invalid source port '{rule.src_port}'")
        
        # Validate destination port (basic check)
        if not self.validate_port_list(rule.dst_port):
            errors.append(f"invalid destination port '{rule.dst_port}'")
        
        return errors
    
    def on_ctrl_g_key(self, event):
        """Handle Ctrl+G key - only show dialog when tree view has focus"""
        # Only show dialog if the tree view has focus
        if self.root.focus_get() == self.tree:
            self.show_jump_to_line_dialog()
            return 'break'  # Prevent default behavior
        # If focus is elsewhere, let the default behavior handle it
    
    def show_jump_to_line_dialog(self):
        """Show dialog to jump to a specific line number"""
        dialog = tk.Toplevel(self.root)
        dialog.title("Go to Line")
        dialog.geometry("300x120")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)
        
        # Center the dialog
        dialog.geometry("+%d+%d" % (self.root.winfo_rootx() + 200, self.root.winfo_rooty() + 200))
        
        # Calculate total lines (including comments and blanks)
        total_lines = len(self.rules)
        if self.placeholder_item:
            total_lines += 1  # Include placeholder in count
        
        ttk.Label(dialog, text=f"Line number (1-{total_lines}):").pack(pady=10)
        
        line_var = tk.StringVar()
        entry = ttk.Entry(dialog, textvariable=line_var, width=10)
        entry.pack(pady=5)
        entry.focus()
        
        button_frame = ttk.Frame(dialog)
        button_frame.pack(pady=10)
        
        def on_go():
            try:
                line_num = int(line_var.get().strip())
                if line_num < 1:
                    messagebox.showerror("Error", "Line number must be 1 or greater.")
                    return
                
                # Convert to 0-based index
                target_index = line_num - 1
                
                # Get all tree items
                all_items = self.tree.get_children()
                
                if target_index < len(all_items):
                    # Jump to the specified line
                    target_item = all_items[target_index]
                    self.tree.selection_set(target_item)
                    self.tree.focus(target_item)
                    self.tree.see(target_item)
                else:
                    # Line number exceeds available lines - jump to placeholder if it exists
                    if self.placeholder_item:
                        self.tree.selection_set(self.placeholder_item)
                        self.tree.focus(self.placeholder_item)
                        self.tree.see(self.placeholder_item)
                    else:
                        # No placeholder, jump to last line
                        if all_items:
                            last_item = all_items[-1]
                            self.tree.selection_set(last_item)
                            self.tree.focus(last_item)
                            self.tree.see(last_item)
                
                dialog.destroy()
                
            except ValueError:
                messagebox.showerror("Error", "Please enter a valid line number.")
        
        def on_cancel():
            dialog.destroy()
        
        ttk.Button(button_frame, text="Go", command=on_go).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Cancel", command=on_cancel).pack(side=tk.LEFT, padx=5)
        
        # Bind Enter key
        dialog.bind('<Return>', lambda e: on_go())
    

    

    
    def show_sid_management(self):
        """Show SID Management dialog for bulk SID renumbering"""
        if not self.rules:
            messagebox.showinfo("SID Management", "No rules to manage.")
            return
        
        # Determine which rules to work with - selected rules or all rules
        selection = self.tree.selection()
        if selection:
            # Use selected rules - get ACTUAL indices using line numbers (critical when filters active)
            selected_indices = []
            for item in selection:
                values = self.tree.item(item, 'values')
                if values and values[0]:
                    selected_indices.append(int(values[0]) - 1)  # Convert 1-based to 0-based
            
            selected_rules = [self.rules[i] for i in selected_indices if i < len(self.rules)]
            actual_rules = [r for r in selected_rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
            scope_default = "selected"
        else:
            # Use all rules
            actual_rules = [r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
            scope_default = "all"
        
        if not actual_rules:
            messagebox.showinfo("SID Management", "No rules with SIDs to manage.")
            return
        
        dialog = tk.Toplevel(self.root)
        dialog.title("SID Management")
        dialog.geometry("600x650")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)
        
        # Center the dialog
        dialog.geometry("+%d+%d" % (self.root.winfo_rootx() + 100, self.root.winfo_rooty() + 50))
        
        # Main frame
        main_frame = ttk.Frame(dialog)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        # Title
        title_label = ttk.Label(main_frame, text="Bulk SID Renumbering", font=("TkDefaultFont", 12, "bold"))
        title_label.pack(pady=(0, 15))
        
        # Current SID info
        current_sids = [r.sid for r in actual_rules]
        min_sid = min(current_sids)
        max_sid = max(current_sids)
        info_frame = ttk.LabelFrame(main_frame, text="Current SID Information")
        info_frame.pack(fill=tk.X, pady=(0, 15))
        
        scope_text = "Selected Rules" if scope_default == "selected" else "All Rules"
        ttk.Label(info_frame, text=f"Scope: {scope_text}").pack(anchor=tk.W, padx=10, pady=2)
        ttk.Label(info_frame, text=f"Total Rules: {len(actual_rules)}").pack(anchor=tk.W, padx=10, pady=2)
        ttk.Label(info_frame, text=f"Current SID Range: {min_sid} - {max_sid}").pack(anchor=tk.W, padx=10, pady=2)
        ttk.Label(info_frame, text=f"SID Gaps: {max_sid - min_sid + 1 - len(actual_rules)}").pack(anchor=tk.W, padx=10, pady=(2, 10))
        
        # Renumbering options
        options_frame = ttk.LabelFrame(main_frame, text="Renumbering Options")
        options_frame.pack(fill=tk.X, pady=(0, 15))
        
        # Starting SID
        start_frame = ttk.Frame(options_frame)
        start_frame.pack(fill=tk.X, padx=10, pady=5)
        ttk.Label(start_frame, text="Starting SID:").pack(side=tk.LEFT)
        start_var = tk.StringVar(value="100")
        start_entry = ttk.Entry(start_frame, textvariable=start_var, width=10)
        start_entry.pack(side=tk.LEFT, padx=(10, 0))
        
        # Increment
        increment_frame = ttk.Frame(options_frame)
        increment_frame.pack(fill=tk.X, padx=10, pady=5)
        ttk.Label(increment_frame, text="Increment:").pack(side=tk.LEFT)
        increment_var = tk.StringVar(value="10")
        increment_entry = ttk.Entry(increment_frame, textvariable=increment_var, width=10)
        increment_entry.pack(side=tk.LEFT, padx=(10, 0))
        ttk.Label(increment_frame, text="(gap between SIDs)", font=("TkDefaultFont", 8)).pack(side=tk.LEFT, padx=(5, 0))
        
        # Scope options
        scope_frame = ttk.LabelFrame(main_frame, text="Scope")
        scope_frame.pack(fill=tk.X, pady=(0, 15))
        
        scope_var = tk.StringVar(value=scope_default)
        
        # Create radio buttons with conditional state
        all_radio = ttk.Radiobutton(scope_frame, text="All rules", variable=scope_var, value="all")
        all_radio.pack(anchor=tk.W, padx=10, pady=2)
        
        selected_radio = ttk.Radiobutton(scope_frame, text="Selected rules only", variable=scope_var, value="selected")
        selected_radio.pack(anchor=tk.W, padx=10, pady=2)
        
        # Disable appropriate options based on selection state
        if selection:  # Rules are selected
            all_radio.config(state="disabled")
        else:  # No rules selected
            selected_radio.config(state="disabled")
        
        # Action type scope with dropdown
        action_frame = ttk.Frame(scope_frame)
        action_frame.pack(fill=tk.X, padx=10, pady=2)
        
        action_radio = ttk.Radiobutton(action_frame, text="Rules by action type:", variable=scope_var, value="action")
        action_radio.pack(side=tk.LEFT)
        
        # Get available actions from current rules
        all_rules = [r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        available_actions = sorted(list(set(r.action for r in all_rules)))
        
        action_var = tk.StringVar(value=available_actions[0] if available_actions else "pass")
        action_combo = ttk.Combobox(action_frame, textvariable=action_var, values=available_actions, 
                                   state="readonly", width=10)
        action_combo.pack(side=tk.LEFT, padx=(10, 0))
        
        # Conflict check section
        conflict_frame = ttk.Frame(main_frame)
        conflict_frame.pack(fill=tk.X, pady=(0, 10))
        
        check_button = ttk.Button(conflict_frame, text="Check for Conflicts")
        check_button.pack(side=tk.LEFT)
        
        conflict_status = ttk.Label(conflict_frame, text="", font=("TkDefaultFont", 9))
        conflict_status.pack(side=tk.LEFT, padx=(10, 0))
        
        # Preview section
        preview_frame = ttk.LabelFrame(main_frame, text="Preview")
        preview_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 15))
        
        preview_text = tk.Text(preview_frame, height=8, wrap=tk.WORD, font=("Consolas", 9))
        preview_scrollbar = ttk.Scrollbar(preview_frame, orient=tk.VERTICAL, command=preview_text.yview)
        preview_text.configure(yscrollcommand=preview_scrollbar.set)
        
        preview_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(5, 0), pady=5)
        preview_scrollbar.pack(side=tk.RIGHT, fill=tk.Y, pady=5)
        
        # Update preview function (placeholder)
        def update_preview():
            preview_text.delete(1.0, tk.END)
            try:
                start_sid = int(start_var.get())
                increment = int(increment_var.get())
                scope = scope_var.get()
                
                preview_text.insert(tk.END, f"Preview: Starting SID {start_sid}, increment {increment}\n")
                
                # Determine which rules to preview based on scope
                if scope == "all":
                    preview_rules = actual_rules
                    preview_text.insert(tk.END, f"Scope: All rules\n\n")
                elif scope == "selected":
                    preview_rules = actual_rules  # actual_rules already filtered for selected
                    preview_text.insert(tk.END, f"Scope: Selected rules\n\n")
                elif scope == "action":
                    selected_action = action_var.get()
                    all_rules_for_action = [r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
                    preview_rules = [r for r in all_rules_for_action if r.action == selected_action]
                    preview_text.insert(tk.END, f"Scope: {selected_action.upper()} rules only ({len(preview_rules)} rules)\n\n")
                else:
                    preview_rules = []
                
                # Show first few examples
                rules_to_show = preview_rules[:5]
                current_sid = start_sid
                
                for i, rule in enumerate(rules_to_show):
                    old_sid = rule.sid
                    preview_text.insert(tk.END, f"Rule {i+1}: SID {old_sid} → {current_sid} ({rule.action})\n")
                    current_sid += increment
                
                if len(preview_rules) > 5:
                    preview_text.insert(tk.END, f"... and {len(preview_rules) - 5} more rules\n")
                elif len(preview_rules) == 0:
                    preview_text.insert(tk.END, "No rules match the selected scope\n")
                    
            except ValueError:
                preview_text.insert(tk.END, "Invalid input values")
        
        # Conflict detection function
        def check_conflicts():
            try:
                start_sid = int(start_var.get())
                increment = int(increment_var.get())
                scope = scope_var.get()
                
                # Get all actual rules (non-comment, non-blank)
                all_actual_rules = [r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
                
                # Determine which rules would be renumbered based on scope
                if scope == "all":
                    rules_to_renumber = all_actual_rules
                elif scope == "selected":
                    rules_to_renumber = actual_rules
                elif scope == "action":
                    selected_action = action_var.get()
                    rules_to_renumber = [r for r in all_actual_rules if r.action == selected_action]
                else:
                    rules_to_renumber = []
                
                # Get SIDs of rules that would be renumbered (to exclude from conflict check)
                renumber_sids = set(r.sid for r in rules_to_renumber)
                
                # Get SIDs of all existing rules that would NOT be renumbered
                existing_sids = set(r.sid for r in all_actual_rules if r.sid not in renumber_sids)
                
                # Calculate new SIDs and check for conflicts
                conflicts = []
                current_sid = start_sid
                for i, rule in enumerate(rules_to_renumber):
                    if current_sid in existing_sids:
                        # Find the conflicting rule
                        conflicting_rule = next(r for r in all_actual_rules if r.sid == current_sid and r.sid not in renumber_sids)
                        rule_line = self.rules.index(conflicting_rule) + 1
                        conflicts.append((current_sid, rule_line))
                    current_sid += increment
                
                # Update status display
                if conflicts:
                    conflict_status.config(text=f"⚠️ {len(conflicts)} conflicts detected", foreground="orange")
                    show_conflict_dialog(conflicts, start_sid, increment)
                else:
                    conflict_status.config(text="✅ No conflicts", foreground="green")
                    
            except ValueError:
                conflict_status.config(text="❌ Invalid input values", foreground="red")
        
        # Conflict resolution dialog
        def show_conflict_dialog(conflicts, start_sid, increment):
            conflict_dialog = tk.Toplevel(dialog)
            conflict_dialog.title("SID Conflicts Detected")
            conflict_dialog.geometry("500x350")
            conflict_dialog.transient(dialog)
            conflict_dialog.grab_set()
            
            # Center on parent dialog
            conflict_dialog.geometry("+%d+%d" % (dialog.winfo_rootx() + 50, dialog.winfo_rooty() + 50))
            
            main_cf = ttk.Frame(conflict_dialog)
            main_cf.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
            
            # Warning header
            ttk.Label(main_cf, text="⚠️ SID Conflicts Detected", font=("TkDefaultFont", 12, "bold")).pack(pady=(0, 10))
            
            # Conflict details
            details_frame = ttk.LabelFrame(main_cf, text="Conflicts")
            details_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 15))
            
            details_text = tk.Text(details_frame, height=6, wrap=tk.WORD, font=("Consolas", 9))
            details_scroll = ttk.Scrollbar(details_frame, orient=tk.VERTICAL, command=details_text.yview)
            details_text.configure(yscrollcommand=details_scroll.set)
            
            details_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
            details_scroll.pack(side=tk.RIGHT, fill=tk.Y, pady=5)
            
            # Show conflict details
            details_text.insert(tk.END, "The requested renumbering would create these conflicts:\n\n")
            for new_sid, rule_line in conflicts:
                details_text.insert(tk.END, f"• SID {new_sid} would be assigned to multiple rules (conflict with line {rule_line})\n")
            
            details_text.config(state=tk.DISABLED)
            
            # Resolution options
            resolution_frame = ttk.LabelFrame(main_cf, text="Choose Resolution")
            resolution_frame.pack(fill=tk.X, pady=(0, 15))
            
            resolution_var = tk.StringVar(value="skip")
            ttk.Radiobutton(resolution_frame, text="Skip conflicting SIDs (find next available)", 
                           variable=resolution_var, value="skip").pack(anchor=tk.W, padx=10, pady=2)
            
            # Calculate safe starting SID (beyond all existing SIDs that won't be renumbered)
            all_existing_sids = set(r.sid for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False))
            safe_start = max(all_existing_sids) + 10 if all_existing_sids else start_sid
            ttk.Radiobutton(resolution_frame, text=f"Start at SID {safe_start} (no conflicts)", 
                           variable=resolution_var, value="restart").pack(anchor=tk.W, padx=10, pady=2)
            
            ttk.Radiobutton(resolution_frame, text="Overwrite existing rules (⚠️ will modify other rules)", 
                           variable=resolution_var, value="overwrite").pack(anchor=tk.W, padx=10, pady=2)
            
            # Buttons
            button_cf = ttk.Frame(main_cf)
            button_cf.pack(fill=tk.X)
            
            def apply_resolution():
                """Apply the selected conflict resolution strategy"""
                resolution = resolution_var.get()
                if resolution == "restart":
                    # Update starting SID to safe value and refresh preview
                    start_var.set(str(safe_start))
                    update_preview()
                    conflict_resolution["strategy"] = "restart"
                elif resolution == "skip":
                    # Store strategy for Apply logic to handle
                    conflict_resolution["strategy"] = "skip"
                elif resolution == "overwrite":
                    # Store strategy for Apply logic to handle
                    conflict_resolution["strategy"] = "overwrite"
                
                conflict_dialog.destroy()
            
            ttk.Button(button_cf, text="Apply", command=apply_resolution).pack(side=tk.RIGHT, padx=(5, 0))
            ttk.Button(button_cf, text="Cancel", command=conflict_dialog.destroy).pack(side=tk.RIGHT)
        
        # Function to clear conflict status when settings change
        def clear_conflict_status(*args):
            conflict_status.config(text="", foreground="black")
            update_preview()
        
        # Bind button command
        check_button.config(command=check_conflicts)
        
        # Bind update events to clear status and update preview
        start_var.trace_add('write', clear_conflict_status)
        increment_var.trace_add('write', clear_conflict_status)
        scope_var.trace_add('write', clear_conflict_status)
        action_var.trace_add('write', clear_conflict_status)
        
        # Initial preview
        update_preview()
        
        # Store conflict resolution strategy
        conflict_resolution = {"strategy": "none"}
        
        # Buttons
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(fill=tk.X, pady=(10, 0))
        
        def on_apply():
            """Apply the SID renumbering with conflict resolution"""
            try:
                start_sid = int(start_var.get())
                increment = int(increment_var.get())
                scope = scope_var.get()
                
                # Validate input values
                if start_sid < SuricataConstants.SID_MIN or start_sid > SuricataConstants.SID_MAX:
                    messagebox.showerror("Error", f"Starting SID must be between {SuricataConstants.SID_MIN} and {SuricataConstants.SID_MAX}.")
                    return
                if increment < 1 or increment > 1000:
                    messagebox.showerror("Error", "Increment must be between 1 and 1000.")
                    return
                
                # Get all actual rules (non-comment, non-blank)
                all_actual_rules = [r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
                
                # Determine which rules to renumber based on scope
                if scope == "all":
                    rules_to_renumber = all_actual_rules
                    scope_description = "all rules"
                elif scope == "selected":
                    rules_to_renumber = actual_rules
                    scope_description = "selected rules"
                elif scope == "action":
                    selected_action = action_var.get()
                    rules_to_renumber = [r for r in all_actual_rules if r.action == selected_action]
                    scope_description = f"{selected_action} rules"
                else:
                    messagebox.showerror("Error", "Please select a valid scope.")
                    return
                
                if not rules_to_renumber:
                    messagebox.showwarning("Warning", "No rules found matching the selected scope.")
                    return
                
                # Final confirmation dialog
                rule_count = len(rules_to_renumber)
                confirm_msg = f"Apply SID renumbering to {rule_count} {scope_description}?\n\n"
                confirm_msg += f"Starting SID: {start_sid}\n"
                confirm_msg += f"Increment: {increment}\n\n"
                confirm_msg += "This operation can be undone with Ctrl+Z."
                
                if not messagebox.askyesno("Confirm SID Renumbering", confirm_msg):
                    return
                
                # Save state for undo functionality (critical for bulk operations)
                self.save_undo_state()
                
                # Close main dialog and show progress dialog
                dialog.destroy()
                
                # Create progress dialog
                progress_dialog = tk.Toplevel(self.root)
                progress_dialog.title("Renumbering SIDs")
                progress_dialog.geometry("400x120")
                progress_dialog.transient(self.root)
                progress_dialog.grab_set()
                progress_dialog.resizable(False, False)
                
                # Center the progress dialog
                progress_dialog.geometry("+%d+%d" % (self.root.winfo_rootx() + 200, self.root.winfo_rooty() + 200))
                
                # Progress frame
                progress_frame = ttk.Frame(progress_dialog)
                progress_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
                
                # Status label
                status_label = ttk.Label(progress_frame, text=f"Renumbering {rule_count} rules...")
                status_label.pack(pady=(0, 10))
                
                # Progress bar
                progress_bar = ttk.Progressbar(progress_frame, mode='determinate', length=350)
                progress_bar.pack(pady=(0, 10))
                
                # Progress text label
                progress_text = ttk.Label(progress_frame, text="0%")
                progress_text.pack()
                
                # Force dialog to display
                progress_dialog.update()
                
                # Apply the SID renumbering with conflict resolution
                current_sid = start_sid
                updated_count = 0
                all_existing_sids = set(r.sid for r in all_actual_rules)
                
                for idx, rule in enumerate(rules_to_renumber):
                    # Update progress bar
                    progress = ((idx + 1) / rule_count) * 100
                    progress_bar['value'] = progress
                    progress_text.config(text=f"{int(progress)}% ({idx + 1}/{rule_count} rules)")
                    progress_dialog.update()
                    # Handle conflict resolution strategies
                    if conflict_resolution["strategy"] == "skip":
                        # Skip conflicting SIDs - find next available
                        while current_sid in all_existing_sids and current_sid != rule.sid:
                            current_sid += 1
                            if current_sid > 999999999:  # Prevent infinite loop
                                messagebox.showerror("Error", "Cannot find available SID - reached maximum SID value.")
                                return
                    elif conflict_resolution["strategy"] == "overwrite":
                        # Overwrite existing SIDs - update conflicting rules first
                        existing_rule_with_sid = next((r for r in all_actual_rules if r.sid == current_sid and r != rule), None)
                        if existing_rule_with_sid:
                            # Find a safe SID for the displaced rule
                            safe_sid = max(all_existing_sids) + 1
                            
                            # CRITICAL BUG FIX: Update GUID mapping for displaced rule
                            if existing_rule_with_sid.sid in self.rule_guids:
                                displaced_guid = self.rule_guids[existing_rule_with_sid.sid]
                                self.rule_guids[safe_sid] = displaced_guid
                                del self.rule_guids[existing_rule_with_sid.sid]
                            
                            existing_rule_with_sid.sid = safe_sid
                            if existing_rule_with_sid.original_options:
                                import re
                                existing_rule_with_sid.original_options = re.sub(r'sid:\d+', f'sid:{safe_sid}', existing_rule_with_sid.original_options)
                            all_existing_sids.add(safe_sid)
                            updated_count += 1
                    
                    # Only update if SID is actually changing
                    if rule.sid != current_sid:
                        old_sid = rule.sid
                        
                        # Remove old SID from tracking set
                        all_existing_sids.discard(rule.sid)
                        
                        # CRITICAL BUG FIX: Update GUID mapping before changing SID
                        # This maintains the connection between the rule and its revision history
                        if old_sid in self.rule_guids:
                            rule_guid = self.rule_guids[old_sid]
                            self.rule_guids[current_sid] = rule_guid
                            del self.rule_guids[old_sid]
                        
                        # Update the rule's SID
                        rule.sid = current_sid
                        
                        # Update the original_options string to maintain proper formatting
                        if rule.original_options:
                            import re
                            rule.original_options = re.sub(r'sid:\d+', f'sid:{current_sid}', rule.original_options)
                        
                        # Add new SID to tracking set
                        all_existing_sids.add(current_sid)
                        updated_count += 1
                    
                    # Move to next SID for next rule
                    current_sid += increment
                
                # Close progress dialog
                progress_dialog.destroy()
                
                # Refresh the UI to show changes
                self.refresh_table()
                self.modified = True
                self.update_status_bar()
                
                # Show completion message
                if updated_count > 0:
                    messagebox.showinfo("SID Renumbering Complete", 
                                      f"Successfully renumbered {updated_count} of {rule_count} rules.\n\n"
                                      f"Use Ctrl+Z to undo if needed.")
                else:
                    messagebox.showinfo("SID Renumbering Complete", 
                                      "No SID changes were needed - all rules already had the target SIDs.")
                
            except ValueError as e:
                messagebox.showerror("Error", "Invalid input values. Please check Starting SID and Increment fields.")
            except ValueError as e:
                messagebox.showerror("Input Error", "Invalid input values. Please check Starting SID and Increment fields.")
            except OverflowError:
                messagebox.showerror("Input Error", "SID values are too large.")
            except Exception as e:
                messagebox.showerror("SID Management Error", f"An error occurred during SID renumbering: {str(e)}")
        
        def on_cancel():
            dialog.destroy()
        
        ttk.Button(button_frame, text="Apply", command=on_apply).pack(side=tk.RIGHT, padx=(5, 0))
        ttk.Button(button_frame, text="Cancel", command=on_cancel).pack(side=tk.RIGHT)
        
        # Focus on starting SID entry
        start_entry.focus()
        start_entry.select_range(0, tk.END)
    

    
    def analyze_advanced_editor_changes(self, original_rules, new_rules):
        """Analyze changes made in Advanced Editor and return summary
        
        Args:
            original_rules: List of rules before Advanced Editor
            new_rules: List of rules after Advanced Editor
            
        Returns:
            dict: Summary of changes with statistics and details
        """
        # Count actual rules (non-comment, non-blank)
        original_actual = [r for r in original_rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        new_actual = [r for r in new_rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        original_count = len(original_actual)
        new_count = len(new_actual)
        
        # Calculate basic statistics
        rules_added = new_count - original_count if new_count > original_count else 0
        rules_deleted = original_count - new_count if original_count > new_count else 0
        
        # Track modified rules by comparing SIDs
        original_sids = {r.sid: r for r in original_actual}
        new_sids = {r.sid: r for r in new_actual}
        
        rules_modified = 0
        for sid, new_rule in new_sids.items():
            if sid in original_sids:
                original_rule = original_sids[sid]
                # Check if rule content changed (excluding rev)
                if (original_rule.action != new_rule.action or
                    original_rule.protocol != new_rule.protocol or
                    original_rule.src_net != new_rule.src_net or
                    original_rule.src_port != new_rule.src_port or
                    original_rule.dst_net != new_rule.dst_net or
                    original_rule.dst_port != new_rule.dst_port or
                    original_rule.content != new_rule.content or
                    original_rule.message != new_rule.message):
                    rules_modified += 1
        
        # Calculate SID ranges
        original_sid_range = None
        new_sid_range = None
        if original_actual:
            original_sids_list = [r.sid for r in original_actual]
            original_sid_range = (min(original_sids_list), max(original_sids_list))
        if new_actual:
            new_sids_list = [r.sid for r in new_actual]
            new_sid_range = (min(new_sids_list), max(new_sids_list))
        
        # Calculate action distribution changes
        original_actions = {}
        for rule in original_actual:
            action = rule.action.lower()
            original_actions[action] = original_actions.get(action, 0) + 1
        
        new_actions = {}
        for rule in new_actual:
            action = rule.action.lower()
            new_actions[action] = new_actions.get(action, 0) + 1
        
        # SIDs added or changed, for rule ages in Analyze Rule Usage (the
        # Advanced Editor saves no per-rule snapshots). A rule counts as
        # changed when its full rule text differs, including its rev; a
        # renumbered rule shows up as an added SID.
        added_sids = sorted(sid for sid in new_sids if sid not in original_sids)
        modified_sids = sorted(
            sid for sid, new_rule in new_sids.items()
            if sid in original_sids and new_rule.to_string() != original_sids[sid].to_string()
        )
        
        return {
            'rules_before': original_count,
            'rules_after': new_count,
            'rules_added': rules_added,
            'rules_deleted': rules_deleted,
            'rules_modified': rules_modified,
            'added_sids': added_sids,
            'modified_sids': modified_sids,
            'original_sid_range': original_sid_range,
            'new_sid_range': new_sid_range,
            'original_actions': original_actions,
            'new_actions': new_actions
        }
    
    def add_advanced_editor_history(self, change_summary):
        """Add history entry for Advanced Editor changes
        
        Implements hybrid approach: small changes (1-2 rules) are tracked individually
        with special marking, larger changes get a summary entry.
        
        Args:
            change_summary: Dictionary containing change statistics
        """
        if not self.tracking_enabled:
            return
        
        total_changes = (change_summary['rules_added'] + 
                        change_summary['rules_deleted'] + 
                        change_summary['rules_modified'])
        
        # Which SIDs were added / changed (used for rule ages; see
        # src/analysis/deployment_age.py). Every list is recorded in some entry.
        added_sids = list(change_summary.get('added_sids') or [])
        modified_sids = list(change_summary.get('modified_sids') or [])
        entries_before = len(self.pending_history)
        
        # For small changes (1-2 rules), track individually but mark as from Advanced Editor
        if total_changes <= 2:
            # Generate individual entries with special marking
            if change_summary['rules_added'] > 0:
                details = {
                    'count': change_summary['rules_added'],
                    'source': 'advanced_editor',
                    'rules_before': change_summary['rules_before'],
                    'rules_after': change_summary['rules_after']
                }
                if added_sids:
                    details['added_sids'] = added_sids
                    added_sids = []
                self.add_history_entry('advanced_editor_rules_added', details)
            
            if change_summary['rules_deleted'] > 0:
                details = {
                    'count': change_summary['rules_deleted'],
                    'source': 'advanced_editor',
                    'rules_before': change_summary['rules_before'],
                    'rules_after': change_summary['rules_after']
                }
                self.add_history_entry('advanced_editor_rules_deleted', details)
            
            if change_summary['rules_modified'] > 0:
                details = {
                    'count': change_summary['rules_modified'],
                    'source': 'advanced_editor',
                    'rules_before': change_summary['rules_before'],
                    'rules_after': change_summary['rules_after']
                }
                if modified_sids:
                    details['modified_sids'] = modified_sids
                    modified_sids = []
                self.add_history_entry('advanced_editor_rules_modified', details)
        else:
            # For larger changes, create a summary entry
            details = {
                'rules_before': change_summary['rules_before'],
                'rules_after': change_summary['rules_after'],
                'rules_added': change_summary['rules_added'],
                'rules_deleted': change_summary['rules_deleted'],
                'rules_modified': change_summary['rules_modified'],
                'net_change': change_summary['rules_after'] - change_summary['rules_before']
            }
            
            # Add SID range info if available
            if change_summary['original_sid_range']:
                details['original_sid_range'] = f"{change_summary['original_sid_range'][0]}-{change_summary['original_sid_range'][1]}"
            if change_summary['new_sid_range']:
                details['new_sid_range'] = f"{change_summary['new_sid_range'][0]}-{change_summary['new_sid_range'][1]}"
            
            # Add action distribution changes if significant
            if change_summary['original_actions'] or change_summary['new_actions']:
                details['action_changes'] = {
                    'before': change_summary['original_actions'],
                    'after': change_summary['new_actions']
                }
            
            if added_sids:
                details['added_sids'] = added_sids
            if modified_sids:
                details['modified_sids'] = modified_sids
            added_sids, modified_sids = [], []
            self.add_history_entry('advanced_editor_bulk_changes', details)
        
        # SIDs not recorded above (for example a renumbered rule, which leaves
        # the counts unchanged): attach them to the last entry written here,
        # or write one entry for them.
        if added_sids or modified_sids:
            if len(self.pending_history) > entries_before:
                last_details = self.pending_history[-1].setdefault('details', {})
                if added_sids:
                    last_details['added_sids'] = sorted(set(last_details.get('added_sids', [])) | set(added_sids))
                if modified_sids:
                    last_details['modified_sids'] = sorted(set(last_details.get('modified_sids', [])) | set(modified_sids))
            else:
                details = {
                    'count': len(added_sids) + len(modified_sids),
                    'source': 'advanced_editor',
                    'rules_before': change_summary['rules_before'],
                    'rules_after': change_summary['rules_after']
                }
                if added_sids:
                    details['added_sids'] = added_sids
                if modified_sids:
                    details['modified_sids'] = modified_sids
                self.add_history_entry('advanced_editor_rules_modified', details)
    
    def _serialize_rule(self, rule):
        """Convert SuricataRule to JSON-serializable dict"""
        return {
            'is_blank': getattr(rule, 'is_blank', False),
            'is_comment': getattr(rule, 'is_comment', False),
            'comment_text': getattr(rule, 'comment_text', ''),
            'action': getattr(rule, 'action', ''),
            'protocol': getattr(rule, 'protocol', ''),
            'src_net': getattr(rule, 'src_net', ''),
            'src_port': getattr(rule, 'src_port', ''),
            'direction': getattr(rule, 'direction', ''),
            'dst_net': getattr(rule, 'dst_net', ''),
            'dst_port': getattr(rule, 'dst_port', ''),
            'message': getattr(rule, 'message', ''),
            'content': getattr(rule, 'content', ''),
            'sid': getattr(rule, 'sid', 0),
            'rev': getattr(rule, 'rev', 1),
            'original_options': getattr(rule, 'original_options', '')
        }
    
    def _deserialize_rule(self, rule_dict):
        """Convert JSON dict back to SuricataRule"""
        rule = SuricataRule()
        rule.is_blank = rule_dict.get('is_blank', False)
        rule.is_comment = rule_dict.get('is_comment', False)
        rule.comment_text = rule_dict.get('comment_text', '')
        rule.action = rule_dict.get('action', '')
        rule.protocol = rule_dict.get('protocol', '')
        rule.src_net = rule_dict.get('src_net', '')
        rule.src_port = rule_dict.get('src_port', '')
        rule.direction = rule_dict.get('direction', '')
        rule.dst_net = rule_dict.get('dst_net', '')
        rule.dst_port = rule_dict.get('dst_port', '')
        rule.message = rule_dict.get('message', '')
        rule.content = rule_dict.get('content', '')
        rule.sid = rule_dict.get('sid', 0)
        rule.rev = rule_dict.get('rev', 1)
        rule.original_options = rule_dict.get('original_options', '')
        return rule
    
    def show_advanced_editor(self):
        """Show the Advanced Editor (wxPython/Scintilla) via subprocess
        
        Launches advanced_editor.py as a separate process with wxPython/Scintilla.
        Includes graceful degradation for users without wxPython installed.
        """
        import subprocess
        import sys
        import tempfile
        import os
        import json
        
        # Check if wxPython is available by checking advanced_editor.py
        editor_path = os.path.join(os.path.dirname(__file__), 'src', 'gui', 'advanced_editor.py')
        if not os.path.exists(editor_path):
            messagebox.showerror("Error", "Advanced editor file not found.")
            return
        
        # Save original state before opening editor
        original_rules = self.rules.copy()
        
        # Create temp files for data exchange
        temp_dir = tempfile.gettempdir()
        input_file = os.path.join(temp_dir, f'suricata_editor_input_{os.getpid()}.json')
        output_file = os.path.join(temp_dir, f'suricata_editor_output_{os.getpid()}.json')
        
        # Serialize rules and variables to JSON
        editor_data = {
            'rules': [self._serialize_rule(r) for r in self.rules],
            'variables': self.variables.copy(),
            'current_file': self.current_file,
            'tracking_enabled': self.tracking_enabled
        }
        
        try:
            # Write input data
            with open(input_file, 'w', encoding='utf-8') as f:
                json.dump(editor_data, f, indent=2)
            
            # Launch advanced editor as subprocess
            result = subprocess.run(
                [sys.executable, editor_path, input_file, output_file],
                capture_output=True,
                text=True
            )
            
            # Graceful degradation: Check for wxPython not installed error
            if 'wxPython not installed' in result.stderr or 'wxPython not installed' in result.stdout:
                messagebox.showerror(
                    "Advanced Editor Unavailable",
                    "The Advanced Editor requires wxPython for code folding support.\n\n"
                    "Install with: pip install wxPython\n\n"
                    "See README.md for platform-specific installation instructions."
                )
                return
            
            if result.returncode != 0:
                # Editor was cancelled or had error
                if result.returncode == 1:
                    # User clicked Cancel - this is normal
                    return
                else:
                    messagebox.showwarning(
                        "Advanced Editor",
                        "Editor encountered an error or was cancelled."
                    )
                    return
            
            # Read result if editor completed successfully
            if os.path.exists(output_file):
                with open(output_file, 'r', encoding='utf-8') as f:
                    result_data = json.load(f)
                
                if result_data.get('ok'):
                    # Deserialize rules from result
                    edited_rules = [self._deserialize_rule(r) for r in result_data['rules']]
                    
                    # Analyze changes for history tracking
                    change_summary = self.analyze_advanced_editor_changes(original_rules, edited_rules)
                    if change_summary:
                        self.add_advanced_editor_history(change_summary)
                    
                    # Update rules and variables
                    self.rules = edited_rules
                    self.variables = result_data['variables'].copy()
                    
                    # Refresh UI
                    self.refresh_table()
                    self.auto_detect_variables()
                    # Explicitly refresh the Reference/Container Add button
                    # states so button greying reflects the synced @ variable
                    # types (R10.4). auto_detect_variables() -> refresh_variables_table()
                    # already calls this, but the explicit call keeps the R10.4
                    # sync-back wiring self-documenting and robust to changes in
                    # that chain; it is idempotent.
                    self.update_reference_button_states()
                    self.modified = True
                    self.update_status_bar()
                    self._invalidate_ai_cache()
        
        except Exception as e:
            messagebox.showerror(
                "Advanced Editor Error",
                f"Failed to launch Advanced Editor:\n\n{str(e)}"
            )
        
        finally:
            # Cleanup temp files
            for temp_file in [input_file, output_file]:
                if os.path.exists(temp_file):
                    try:
                        os.remove(temp_file)
                    except:
                        pass  # Best effort cleanup
    
    def show_send_feedback(self):
        """Open Help > Send Feedback (opens a GitHub issue form in the browser)."""
        from src.gui.feedback_dialog import open_feedback_dialog
        open_feedback_dialog(self.root)
    
    def show_about(self):
        """Show About dialog with version information and release notes from RELEASE_NOTES.md"""
        # Try to read release notes from file
        release_notes = self.load_release_notes()
        
        # Create custom dialog for better formatting
        dialog = tk.Toplevel(self.root)
        dialog.title("About Suricata Rule Generator")
        dialog.geometry("700x500")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)
        
        # Center the dialog
        dialog.geometry("+%d+%d" % (self.root.winfo_rootx() + 100, self.root.winfo_rooty() + 50))
        
        # Main frame
        main_frame = ttk.Frame(dialog)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Text widget with scrollbar
        text_frame = ttk.Frame(main_frame)
        text_frame.pack(fill=tk.BOTH, expand=True)
        
        text_widget = tk.Text(text_frame, wrap=tk.WORD, font=("TkDefaultFont", 9), 
                             state=tk.DISABLED, bg=dialog.cget('bg'))
        scrollbar = ttk.Scrollbar(text_frame, orient=tk.VERTICAL, command=text_widget.yview)
        text_widget.configure(yscrollcommand=scrollbar.set)
        
        text_widget.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Configure text tags for formatting
        text_widget.tag_configure("bold", font=("TkDefaultFont", 9, "bold"))
        text_widget.tag_configure("hyperlink", foreground="blue", underline=True)
        text_widget.tag_configure("hyperlink_hover", foreground="purple", underline=True)
        
        # Insert text with formatting
        text_widget.config(state=tk.NORMAL)
        
        # Insert title
        text_widget.insert(tk.END, "Suricata Rule Generator for AWS Network Firewall\n")
        
        # Insert authors heading
        text_widget.insert(tk.END, "Authors:\n")
        
        # Insert Brian's author line with bolded name and hyperlink
        brian_name_start = text_widget.index(tk.INSERT)
        text_widget.insert(tk.END, "Brian Westmoreland")
        brian_name_end = text_widget.index(tk.INSERT)
        text_widget.tag_add("bold", brian_name_start, brian_name_end)
        
        text_widget.insert(tk.END, " (")
        
        brian_linkedin_start = text_widget.index(tk.INSERT)
        text_widget.insert(tk.END, "LinkedIn")
        brian_linkedin_end = text_widget.index(tk.INSERT)
        text_widget.tag_add("hyperlink", brian_linkedin_start, brian_linkedin_end)
        text_widget.tag_add("brian_linkedin", brian_linkedin_start, brian_linkedin_end)
        
        text_widget.insert(tk.END, ")\n")
        
        # Insert Jesse's author line with bolded name and hyperlink
        jesse_name_start = text_widget.index(tk.INSERT)
        text_widget.insert(tk.END, "Jesse Lepich")
        jesse_name_end = text_widget.index(tk.INSERT)
        text_widget.tag_add("bold", jesse_name_start, jesse_name_end)
        
        text_widget.insert(tk.END, " (")
        
        jesse_linkedin_start = text_widget.index(tk.INSERT)
        text_widget.insert(tk.END, "LinkedIn")
        jesse_linkedin_end = text_widget.index(tk.INSERT)
        text_widget.tag_add("hyperlink", jesse_linkedin_start, jesse_linkedin_end)
        text_widget.tag_add("jesse_linkedin", jesse_linkedin_start, jesse_linkedin_end)
        
        text_widget.insert(tk.END, ")\n")
        
        # Insert Chaitanya's author line with bolded name and hyperlink
        chaitanya_name_start = text_widget.index(tk.INSERT)
        text_widget.insert(tk.END, "Chaitanya C")
        chaitanya_name_end = text_widget.index(tk.INSERT)
        text_widget.tag_add("bold", chaitanya_name_start, chaitanya_name_end)
        
        text_widget.insert(tk.END, " (")
        
        chaitanya_linkedin_start = text_widget.index(tk.INSERT)
        text_widget.insert(tk.END, "LinkedIn")
        chaitanya_linkedin_end = text_widget.index(tk.INSERT)
        text_widget.tag_add("hyperlink", chaitanya_linkedin_start, chaitanya_linkedin_end)
        text_widget.tag_add("chaitanya_linkedin", chaitanya_linkedin_start, chaitanya_linkedin_end)
        
        text_widget.insert(tk.END, ")\n")
        
        # Insert Fasi's author line with bolded name and hyperlink
        fasi_name_start = text_widget.index(tk.INSERT)
        text_widget.insert(tk.END, "Fasi Mohammed")
        fasi_name_end = text_widget.index(tk.INSERT)
        text_widget.tag_add("bold", fasi_name_start, fasi_name_end)
        
        text_widget.insert(tk.END, " (")
        
        fasi_linkedin_start = text_widget.index(tk.INSERT)
        text_widget.insert(tk.END, "LinkedIn")
        fasi_linkedin_end = text_widget.index(tk.INSERT)
        text_widget.tag_add("hyperlink", fasi_linkedin_start, fasi_linkedin_end)
        text_widget.tag_add("fasi_linkedin", fasi_linkedin_start, fasi_linkedin_end)
        
        text_widget.insert(tk.END, ")\n")
        
        # Insert version (unbolded)
        text_widget.insert(tk.END, f"\nVersion {self.get_version_number()}")
        text_widget.insert(tk.END, f"\n  Rule Analyzer v{get_analyzer_version()}")
        text_widget.insert(tk.END, f"\n  Flow Tester v{get_flow_tester_version()}")
        text_widget.insert(tk.END, f"\n  Palo Alto Importer v{get_palo_alto_importer_version()}")
        text_widget.insert(tk.END, f"\n  Squid Converter v{get_squid_converter_version()}")
        text_widget.insert(tk.END, f"\n  Managed Rule Group Generator v{get_mrg_version()}")

        text_widget.insert(tk.END, "\n\n")
        
        # Insert release notes
        text_widget.insert(tk.END, f"{release_notes}\n\n")
        
        # Insert additional documentation info
        text_widget.insert(tk.END, 
            "For complete documentation and usage instructions,\n"
            "see the README.md file in the project directory.\n\n"
            "For complete release notes and version history,\n"
            "see the RELEASE_NOTES.md file in the project directory."
        )
        
        # Configure hyperlink behavior for Brian's LinkedIn
        def on_brian_hyperlink_click(event):
            import webbrowser
            webbrowser.open("https://www.linkedin.com/in/brian-westmoreland-b55b755/")
        
        # Configure hyperlink behavior for Jesse's LinkedIn
        def on_jesse_hyperlink_click(event):
            import webbrowser
            webbrowser.open("https://www.linkedin.com/in/jesselepich/")
        
        # Configure hyperlink behavior for Chaitanya's LinkedIn
        def on_chaitanya_hyperlink_click(event):
            import webbrowser
            webbrowser.open("https://www.linkedin.com/in/chaitanya-c-681a6a166/")
        
        # Configure hyperlink behavior for Fasi's LinkedIn
        def on_fasi_hyperlink_click(event):
            import webbrowser
            webbrowser.open("https://www.linkedin.com/in/mdfasi/")
        
        # Hover highlighting is applied only to the link under the mouse by
        # adding the "hyperlink_hover" tag to that link's own text range,
        # rather than reconfiguring the shared "hyperlink" tag (which would
        # recolor every author's link at once).
        text_widget.tag_raise("hyperlink_hover", "hyperlink")
        
        def make_hyperlink_hover_handlers(link_tag):
            def on_enter(event):
                text_widget.config(cursor="hand2")
                ranges = text_widget.tag_ranges(link_tag)
                if ranges:
                    text_widget.tag_add("hyperlink_hover", *ranges)
            
            def on_leave(event):
                text_widget.config(cursor="")
                text_widget.tag_remove("hyperlink_hover", "1.0", tk.END)
            
            return on_enter, on_leave
        
        # Bind click and per-link hover events for each author's LinkedIn
        for link_tag, on_click in (
            ("brian_linkedin", on_brian_hyperlink_click),
            ("jesse_linkedin", on_jesse_hyperlink_click),
            ("chaitanya_linkedin", on_chaitanya_hyperlink_click),
            ("fasi_linkedin", on_fasi_hyperlink_click),
        ):
            on_enter, on_leave = make_hyperlink_hover_handlers(link_tag)
            text_widget.tag_bind(link_tag, "<Button-1>", on_click)
            text_widget.tag_bind(link_tag, "<Enter>", on_enter)
            text_widget.tag_bind(link_tag, "<Leave>", on_leave)
        
        text_widget.config(state=tk.DISABLED)
        
        # OK button
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(fill=tk.X, pady=(15, 0))
        
        ttk.Button(button_frame, text="OK", command=dialog.destroy).pack(side=tk.RIGHT)
        
        # Focus on OK button
        dialog.focus_set()
    
    def load_release_notes(self):
        """Load and parse release notes from RELEASE_NOTES.md file"""
        try:
            # Get the directory where the script is located
            script_dir = os.path.dirname(os.path.abspath(__file__))
            release_notes_path = os.path.join(script_dir, "RELEASE_NOTES.md")
            
            with open(release_notes_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # Extract the first two versions (current and previous) for the About dialog
            lines = content.split('\n')
            release_text = "Release Notes:\n\n"
            version_count = 0
            
            for line in lines:
                if line.startswith('## Version') and version_count < 2:
                    version_count += 1
                    # Add blank line before second version for separation
                    if version_count > 1:
                        release_text += "\n"
                    release_text += line.replace('## ', '') + ":\n"
                elif line.startswith('### ') and version_count <= 2:
                    release_text += "\u2022 " + line.replace('### ', '') + "\n"
                elif line.startswith('- **') and version_count <= 2:
                    # Convert markdown bullet to unicode bullet
                    release_text += "  " + line.replace('- **', '\u2022 ').replace('**:', ':') + "\n"
                elif line.startswith('---') and version_count >= 2:
                    break
            
            return release_text.strip()
            
        except (OSError, IOError, UnicodeDecodeError):
            # Fallback if file can't be read
            return "Release Notes:\n\nUnable to load release notes from RELEASE_NOTES.md file."
    
    def review_firewall_policy(self):
        """Entry point for the Review Firewall Policy feature.

        Reads a live AWS Network Firewall policy (via ``FirewallPolicyDialog``)
        and runs the multi-group rule review plus the policy-level
        best-practice checks against it, surfacing the results in the existing
        Review Results window with a prepended Policy Overview / Policy Findings
        region.

        Mirrors ``_review_rules_multi_group`` end to end, but sources the
        ``PolicySet`` from the firewall dialog instead of the Policy_Set config
        splash. Mutates NO editor/disk/AWS state: it operates only on the facts
        and policy_set the dialog returns and on the service's analysis copies
        (Req 1.6, 9.2). The firewall path has its own dialog, so it does NOT
        touch ``self._policy_set_session`` (the Review-Rules-only session cache).
        """
        # Defensive boto3 re-check at invocation (mirrors show_ai_assistant and
        # the other AWS features), even though the Tools menu already gates on
        # the same HAS_BOTO3 symbol (Req 1.4).
        if not HAS_BOTO3:
            messagebox.showinfo(
                "Review Firewall Policy",
                "Reviewing a live AWS Network Firewall policy requires boto3.\n\n"
                "Install with: pip install boto3",
            )
            return

        # Local imports to avoid module-load-time coupling (mirrors how the
        # service and dialogs are imported inside _review_rules_multi_group).
        from src.analysis.policy_review import PolicyReviewService
        from src.analysis.policy_best_practice import PolicyBestPracticeChecker
        from src.gui.firewall_policy_dialog import FirewallPolicyDialog
        from src.analysis.policy_facts import not_analyzed_refs

        # Source the (facts, PolicySet) from the firewall dialog. Cancel/close
        # returns None → no window, no analysis, no state change (Req 6.10, 9.2).
        dialog_result = FirewallPolicyDialog(self.root, self.aws_session).show()
        if dialog_result is None:
            return
        facts, policy_set = dialog_result

        # No analyzable rules in the assembled set → today's "no rules" message,
        # no results window (Req 1.6).
        analyzable_count = policy_set.total_analyzable_rules()
        if analyzable_count == 0:
            messagebox.showinfo("Analysis", "No rules to analyze.")
            return

        # Large-analysis guard (Req 6.9) — reused VERBATIM from
        # _review_rules_multi_group. The pairwise shadowing cost grows with the
        # square of the analyzable rule count.
        if analyzable_count > 30000:
            proceed = messagebox.askyesno(
                "Large Analysis",
                f"This policy set has {analyzable_count:,} analyzable rules. "
                "Conflict analysis compares rules pairwise, so the time grows "
                "with the square of the rule count and may take a long time.\n\n"
                "Do you want to proceed?",
            )
            if not proceed:
                return  # Declined — back out, no analysis.
        elif analyzable_count > 10000:
            messagebox.showinfo(
                "Large Analysis",
                f"This policy set has {analyzable_count:,} analyzable rules. "
                "Conflict analysis compares rules pairwise, so this may take a "
                "while. You can cancel from the progress dialog if needed.",
            )

        # Build the same cancellable progress dialog the other paths use.
        progress_dialog, progress_bar, progress_text, cancel_requested = \
            self._build_analysis_progress_dialog(analyzable_count)

        # Run the multi-group review through the service (analysis copies only).
        service = PolicyReviewService(self.rule_analyzer, self.file_manager)
        result = service.run(
            policy_set,
            progress_bar=progress_bar,
            progress_text=progress_text,
            progress_dialog=progress_dialog,
            cancel_requested=cancel_requested,
        )

        # Close the progress dialog if still open.
        try:
            progress_dialog.destroy()
        except Exception:
            pass  # Dialog may already be closed by the cancel button.

        if result.cancelled:
            messagebox.showinfo("Analysis Cancelled", "Rule analysis was cancelled by user.")
            return

        # Attribute findings back to their source groups (annotates in place).
        service.attribute_findings(result)

        # Policy-level best-practice checks over the ingested facts + policy_set
        # (Req 6.1). Facts-driven; independent of the rule-group findings.
        checker = PolicyBestPracticeChecker()
        policy_findings = checker.run(facts, policy_set)

        # Facts-ONLY AI context (Req 6.6) — NEVER the policy_findings.
        ai_policy_context = {
            "default_actions": facts.stateful_default_actions,
            "rule_order": facts.rule_order,
            "stream_exception": facts.stream_exception_policy,
        }

        # Build the structured policy_set_header dict for the report generators.
        current = result.policy_set.current_group()
        policy_set_header = {
            "groups": [
                {
                    "name": group.name,
                    "is_current": (group is current),
                    "analyzable_rule_count": group.analyzable_rule_count(),
                }
                for group in result.policy_set.ordered_groups()
            ],
            "home_net": result.home_net_chosen,
            "home_net_differed": result.home_net_differed,
            # Where the policy-level $HOME_NET came from (None: the open file)
            # and the groups that override it with their own value.
            "home_net_source": result.policy_set.home_net_source,
            "home_net_detail": result.policy_set.home_net_detail,
            "group_home_nets": [
                (group.name, (group.variables.get("$HOME_NET") or {}).get("definition"))
                for group in result.policy_set.ordered_groups()
                if isinstance(group.variables.get("$HOME_NET"), dict)
                and (group.variables.get("$HOME_NET") or {}).get("definition")
            ],
            # Stateful groups AWS evaluates but this review did not analyze.
            "not_analyzed": [
                {"name": ref.name, "priority": ref.priority, "reason": reason}
                for ref, reason in not_analyzed_refs(
                    facts,
                    {group.origin_path for group in result.policy_set.ordered_groups()},
                )
            ],
        }

        # Build combined display rules for the AI tab: map each analysis-copy
        # rule back to its untouched original (via _original_rule) so the user
        # sees un-namespaced rule text; fall back to the copy if no original.
        combined_rules = [
            getattr(rule, '_original_rule', rule)
            for rule in result.combined.rules
        ]

        # Per-group markers for the AI tab (Req 8.6): combined_rules is the
        # concatenation of each ordered group's rows in Group_Order, so each
        # group contributes len(group.rules) consecutive rows. ``order`` is the
        # 1-based Group_Order index.
        group_markers = [
            {
                "name": group.name,
                "order": idx + 1,
                "rule_count": len(group.rules),
            }
            for idx, group in enumerate(result.policy_set.ordered_groups())
        ]

        # Best-effort merged variables view for the AI tab (current group wins
        # on conflict).
        ai_variables = {}
        for group in result.policy_set.ordered_groups():
            if group is current:
                continue
            for key, value in (group.variables or {}).items():
                ai_variables.setdefault(key, value)
        if current is not None:
            for key, value in (current.variables or {}).items():
                ai_variables[key] = value
        if result.policy_set.policy_home_net and "$HOME_NET" not in ai_variables:
            ai_variables["$HOME_NET"] = {
                "definition": result.policy_set.policy_home_net, "description": ""}

        self.show_analysis_report(
            result.findings,
            attribution=True,
            policy_set=result.policy_set,
            policy_set_header=policy_set_header,
            combined_rules=combined_rules,
            ai_variables=ai_variables,
            group_markers=group_markers,
            policy_facts=facts,
            policy_findings=policy_findings,
            ai_policy_context=ai_policy_context,
        )

    def review_rules(self, allow_multi_group=False):
        """Analyze rules for conflicts and shadowing issues.

        Args:
            allow_multi_group: When ``False`` (the default, used by every
                existing programmatic caller — post-import "run analyzer",
                pre-export analysis, etc.), this runs today's exact
                single-group review over ``self.rules`` with no configuration
                splash screen (Req 1.8, 1.9). It is passed ``True`` ONLY from
                the Tools > Review Rules menu item, which opts into the
                multi-rule-group configuration flow (Req 1.2).
        """
        if allow_multi_group:
            self._review_rules_multi_group()
            return

        # ── Single-group path (verbatim today's behavior) ───────────────
        if not self.rules:
            messagebox.showinfo("Analysis", "No rules to analyze.")
            return
        
        # Use variables from Variables tab, or get from user if none defined
        variables = dict(self.variables)  # Copy current variables
        
        # Check if we have undefined variables (handle both dict and string formats)
        undefined_vars = []
        for var, var_data in variables.items():
            if isinstance(var_data, dict):
                definition = var_data.get("definition", "")
            else:
                definition = var_data
            if not definition.strip():
                undefined_vars.append(var)
        
        if undefined_vars:
            # Show dialog to define missing variables
            additional_vars = self.get_variable_definitions(undefined_vars)
            if additional_vars is None:
                return  # User cancelled
            variables.update(additional_vars)
        
        # Filter actual rules for progress calculation
        actual_rules = [r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        # Create the cancellable progress dialog (shared with the multi-group
        # path via a small helper so cancel/progress behavior stays identical).
        progress_dialog, progress_bar, progress_text, cancel_requested = \
            self._build_analysis_progress_dialog(len(actual_rules))
        
        # Perform analysis using the rule analyzer with progress updates
        conflicts = self.rule_analyzer.analyze_rule_conflicts(self.rules, variables, progress_bar, progress_text, progress_dialog, cancel_requested)
        
        # Close progress dialog if still open
        try:
            progress_dialog.destroy()
        except:
            pass  # Dialog may already be closed by cancel button
        
        # Only show results if analysis wasn't cancelled
        if not cancel_requested[0]:
            self.show_analysis_report(conflicts)
        else:
            messagebox.showinfo("Analysis Cancelled", "Rule analysis was cancelled by user.")

    def _build_analysis_progress_dialog(self, actual_rule_count):
        """Build the cancellable "Analyzing Rules" progress dialog.

        Extracted verbatim from the single-group path so the multi-group path
        reuses the exact same progress/cancel dialog (Req 6.5, 11.6). The
        pre-existing ``transient()`` / ``grab_set()`` usage is preserved as-is.

        Args:
            actual_rule_count: Number of analyzable rules (for the status label).

        Returns:
            ``(progress_dialog, progress_bar, progress_text, cancel_requested)``
            where ``cancel_requested`` is a single-element list flag matching the
            analyzer's cancellation convention.
        """
        progress_dialog = tk.Toplevel(self.root)
        progress_dialog.title("Analyzing Rules")
        progress_dialog.geometry("400x170")
        progress_dialog.transient(self.root)
        progress_dialog.grab_set()
        progress_dialog.resizable(False, False)

        # Center the progress dialog
        progress_dialog.geometry("+%d+%d" % (self.root.winfo_rootx() + 200, self.root.winfo_rooty() + 200))

        # Progress frame
        progress_frame = ttk.Frame(progress_dialog)
        progress_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)

        # Status label
        status_label = ttk.Label(progress_frame, text=f"Analyzing {actual_rule_count} rules for conflicts...")
        status_label.pack(pady=(0, 10))

        # Progress bar
        progress_bar = ttk.Progressbar(progress_frame, mode='determinate', length=350)
        progress_bar.pack(pady=(0, 10))

        # Progress text label
        progress_text = ttk.Label(progress_frame, text="0%")
        progress_text.pack(pady=(0, 10))

        # Cancel button
        cancel_requested = [False]  # Use list to allow modification in nested function

        def on_cancel():
            cancel_requested[0] = True
            progress_dialog.destroy()

        cancel_button = ttk.Button(progress_frame, text="Cancel", command=on_cancel)
        cancel_button.pack()

        # Force dialog to display
        progress_dialog.update()

        return progress_dialog, progress_bar, progress_text, cancel_requested

    def _review_rules_multi_group(self):
        """Multi-rule-group review entry (Tools > Review Rules).

        Opens the Policy_Set configuration splash screen seeded with the
        Current_Group, then — on Analyze — runs the assembled Policy_Set through
        ``PolicyReviewService`` and shows the attributed results in the existing
        Review Results window. Editor state and files on disk are never mutated
        (Req 6.6, 10.2, 10.3): the service operates on analysis copies.
        """
        # Local imports to avoid module-load-time coupling (mirrors how the AI
        # tab is imported inside show_analysis_report).
        from src.analysis.policy_review import PolicyReviewService
        from src.gui.policy_set_dialog import PolicySetDialog

        # Build the Current_Group source and the loading service (no editor
        # state held by the service).
        service = PolicyReviewService(self.rule_analyzer, self.file_manager)
        current_group_source = service.make_current_group(
            self.rules, self.variables, self.current_file
        )

        # Open the configuration dialog, restoring any session-retained set.
        dialog = PolicySetDialog(
            self.root,
            service,
            current_group_source,
            existing_policy_set=getattr(self, '_policy_set_session', None),
        )
        policy_set = dialog.show()
        if policy_set is None:
            return  # Cancelled — no window, no analysis.

        # Session retention (Req 3.3): remember the assembled set for next open.
        self._policy_set_session = policy_set

        # No analyzable rules in the assembled set → today's "no rules" message,
        # no results window (Req 1.6, 10.5). Note we do NOT early-return on an
        # empty self.rules before the dialog (Req 1.7): the user may add local
        # groups in the dialog, so the only empty check that applies is on the
        # assembled set here.
        analyzable_count = policy_set.total_analyzable_rules()
        if analyzable_count == 0:
            messagebox.showinfo("Analysis", "No rules to analyze.")
            return

        # Undefined-variable prompt over the assembled set (Req 5.5). Reuse the
        # existing single-group prompt logic faithfully: gather undefined names
        # across all groups' variables (the service namespaces per group, so
        # unresolved names stay conservative regardless). If the user cancels
        # the prompt, back out without analyzing.
        undefined_vars = []
        for group in policy_set.ordered_groups():
            for var, var_data in (group.variables or {}).items():
                if isinstance(var_data, dict):
                    definition = var_data.get("definition", "")
                else:
                    definition = var_data
                if not (definition or "").strip() and var not in undefined_vars:
                    undefined_vars.append(var)
        additional_vars = None
        if undefined_vars:
            additional_vars = self.get_variable_definitions(undefined_vars)
            if additional_vars is None:
                return  # User cancelled the variable prompt.

        # Large-analysis guard (Req 11.4, 11.5, 11.6): the pairwise shadowing
        # cost grows with the square of the analyzable rule count.
        if analyzable_count > 30000:
            proceed = messagebox.askyesno(
                "Large Analysis",
                f"This policy set has {analyzable_count:,} analyzable rules. "
                "Conflict analysis compares rules pairwise, so the time grows "
                "with the square of the rule count and may take a long time.\n\n"
                "Do you want to proceed?",
            )
            if not proceed:
                return  # Declined — back out, no analysis (Req 11.5).
        elif analyzable_count > 10000:
            messagebox.showinfo(
                "Large Analysis",
                f"This policy set has {analyzable_count:,} analyzable rules. "
                "Conflict analysis compares rules pairwise, so this may take a "
                "while. You can cancel from the progress dialog if needed.",
            )

        # Build the same cancellable progress dialog the single-group path uses.
        progress_dialog, progress_bar, progress_text, cancel_requested = \
            self._build_analysis_progress_dialog(analyzable_count)

        # Run the multi-group review through the service.
        result = service.run(
            policy_set,
            progress_bar=progress_bar,
            progress_text=progress_text,
            progress_dialog=progress_dialog,
            cancel_requested=cancel_requested,
            # Values entered for undefined variables (applied to analysis
            # copies only; the groups themselves are unchanged).
            variable_overrides=additional_vars,
        )

        # Close the progress dialog if still open.
        try:
            progress_dialog.destroy()
        except Exception:
            pass  # Dialog may already be closed by the cancel button.

        if result.cancelled:
            messagebox.showinfo("Analysis Cancelled", "Rule analysis was cancelled by user.")
            return

        # Attribute findings back to their source groups (annotates in place).
        service.attribute_findings(result)

        # Build the structured policy_set_header dict for the report generators.
        current = result.policy_set.current_group()
        policy_set_header = {
            "groups": [
                {
                    "name": group.name,
                    "is_current": (group is current),
                    "analyzable_rule_count": group.analyzable_rule_count(),
                }
                for group in result.policy_set.ordered_groups()
            ],
            "home_net": result.home_net_chosen,
            "home_net_differed": result.home_net_differed,
            # Where the policy-level $HOME_NET came from (None: the open file)
            # and the groups that override it with their own value.
            "home_net_source": result.policy_set.home_net_source,
            "home_net_detail": result.policy_set.home_net_detail,
            "group_home_nets": [
                (group.name, (group.variables.get("$HOME_NET") or {}).get("definition"))
                for group in result.policy_set.ordered_groups()
                if isinstance(group.variables.get("$HOME_NET"), dict)
                and (group.variables.get("$HOME_NET") or {}).get("definition")
            ],
        }

        # Build combined display rules for the AI tab: map each analysis-copy
        # rule back to its untouched original (via _original_rule) so the user
        # sees un-namespaced rule text; fall back to the copy if no original.
        combined_rules = [
            getattr(rule, '_original_rule', rule)
            for rule in result.combined.rules
        ]

        # Build the per-group markers for the AI tab (Req 8.6). ``combined_rules``
        # is the concatenation of each ordered group's rows in Group_Order, so
        # each group contributes exactly ``len(group.rules)`` consecutive rows
        # (comment/blank rows included). That per-group row count is precisely
        # what ``AIAnalysisTab._build_analysis_rules`` uses to partition
        # ``combined_rules`` and place a "# === Group ... ===" marker before
        # each group's slice. ``order`` is the 1-based Group_Order index.
        group_markers = [
            {
                "name": group.name,
                "order": idx + 1,
                "rule_count": len(group.rules),
            }
            for idx, group in enumerate(result.policy_set.ordered_groups())
        ]

        # Best-effort variables view for the AI tab: a merged view across groups
        # with the current group's values winning on conflict (the AI tab is
        # semantic, not precise resolution — see design "Modified: ai_analysis_tab").
        ai_variables = {}
        for group in result.policy_set.ordered_groups():
            if group is current:
                continue
            for key, value in (group.variables or {}).items():
                ai_variables.setdefault(key, value)
        if current is not None:
            for key, value in (current.variables or {}).items():
                ai_variables[key] = value

        self.show_analysis_report(
            result.findings,
            attribution=True,
            policy_set=result.policy_set,
            policy_set_header=policy_set_header,
            combined_rules=combined_rules,
            ai_variables=ai_variables,
            group_markers=group_markers,
        )
    
    def get_variable_definitions(self, undefined_vars=None):
        """Get definitions for undefined variables.

        For ``$`` variables the returned value is the entered string (CIDR /
        port definition), preserving the historical shape. For ``@`` variables
        the user may additionally choose whether the variable is a traditional
        Reference or a Container association; those are returned in dict form
        ``{"definition": value, "description": "", "type": "reference"|"container"}``
        so the stored type survives (R12.5). If the entered value matches the
        container association ARN pattern the variable is auto-reclassified as a
        container regardless of the selector (R12.6). Before returning, the
        combined set of the file's existing @ variables plus the newly typed @
        entries is checked for reference-type exclusivity; a violating set is
        rejected with a warning and the dialog is kept open (R12.7 / R16.2).
        """
        if undefined_vars is None:
            # Find all variables used in rules
            variables = set()
            for rule in self.rules:
                if getattr(rule, 'is_comment', False) or getattr(rule, 'is_blank', False):
                    continue
                if rule.src_net.startswith('$') or rule.src_net.startswith('@'):
                    variables.add(rule.src_net)
                if rule.dst_net.startswith('$') or rule.dst_net.startswith('@'):
                    variables.add(rule.dst_net)
            undefined_vars = list(variables)
        
        if not undefined_vars:
            return {}  # No variables to define
        
        # Default type for @ variables follows the file's current active mode:
        # container mode -> Container; reference/none -> Reference (R12.2-12.4).
        active_mode = self.file_manager.active_reference_mode(self.variables)
        default_at_type = "Container" if active_mode == "container" else "Reference"

        # Create dialog for variable definitions
        dialog = tk.Toplevel(self.root)
        dialog.title("Define Network Variables")
        dialog.geometry("620x400")
        dialog.transient(self.root)
        dialog.grab_set()
        
        result = [None]
        var_entries = {}
        # Per-@-variable type selector StringVars ("Reference" | "Container").
        var_type_selectors = {}
        
        # Instructions
        ttk.Label(dialog, text="Define values for network variables (leave blank to skip). For @ variables, choose Reference or Container.").pack(pady=10)
        
        # Scrollable frame for variables
        canvas = tk.Canvas(dialog)
        scrollbar = ttk.Scrollbar(dialog, orient="vertical", command=canvas.yview)
        scrollable_frame = ttk.Frame(canvas)
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        
        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        # Add variable entry fields
        for var in sorted(undefined_vars):
            frame = ttk.Frame(scrollable_frame)
            frame.pack(fill=tk.X, padx=10, pady=2)
            
            ttk.Label(frame, text=f"{var}:", width=15).pack(side=tk.LEFT)
            entry = ttk.Entry(frame, width=30)
            entry.pack(side=tk.LEFT, padx=(5, 0))
            var_entries[var] = entry

            if var.startswith('@'):
                # Type selector for @ variables only ($ vars unchanged).
                type_var = tk.StringVar(value=default_at_type)
                type_combo = ttk.Combobox(
                    frame, textvariable=type_var, width=10, state="readonly",
                    values=("Reference", "Container"),
                )
                type_combo.pack(side=tk.LEFT, padx=(5, 0))
                var_type_selectors[var] = type_var
            else:
                # Add common defaults for the well-known $ network variables.
                if var in ['$HOME_NET', '$INTERNAL_NET']:
                    entry.insert(0, "192.168.0.0/16")
                elif var in ['$EXTERNAL_NET', '$INTERNET']:
                    entry.insert(0, "!192.168.0.0/16")
        
        canvas.pack(side="left", fill="both", expand=True, padx=(10, 0), pady=10)
        scrollbar.pack(side="right", fill="y", pady=10)
        
        # Buttons
        button_frame = ttk.Frame(dialog)
        button_frame.pack(fill=tk.X, padx=10, pady=10)
        
        def on_ok():
            var_defs = {}
            for var, entry in var_entries.items():
                value = entry.get().strip()
                if not value:
                    continue
                if var.startswith('@'):
                    # Determine chosen type, then auto-reclassify to container
                    # when the entered value clearly is a container ARN (R12.6).
                    chosen = var_type_selectors[var].get()
                    var_type = "container" if chosen == "Container" else "reference"
                    if classify_reference_arn(value) == "container":
                        var_type = "container"
                    var_defs[var] = {
                        "definition": value,
                        "description": "",
                        "type": var_type,
                    }
                else:
                    var_defs[var] = value

            # Exclusivity gate (R12.7): the file's existing @ variables merged
            # with the newly typed @ entries must not mix container and
            # reference types. Do not silently create a mixed set.
            merged = dict(self.variables)
            merged.update({k: v for k, v in var_defs.items() if k.startswith('@')})
            ok, message = self.file_manager._check_reference_exclusivity(merged)
            if not ok:
                messagebox.showwarning("Reference Type Conflict", message, parent=dialog)
                return  # Keep dialog open so the user can correct their choices.

            result[0] = var_defs
            dialog.destroy()
        
        def on_cancel():
            dialog.destroy()
        
        ttk.Button(button_frame, text="Analyze", command=on_ok).pack(side=tk.RIGHT, padx=(5, 0))
        ttk.Button(button_frame, text="Cancel", command=on_cancel).pack(side=tk.RIGHT)
        
        dialog.wait_window()
        return result[0]
    


    
    def _invalidate_ai_cache(self):
        """Invalidate the AI analysis cache when rules or variables change.

        Called from rule add/edit/delete/reorder operations and variable
        changes so that the next AI analysis request triggers a fresh LLM
        invocation.  This is a non-critical operation — failures are
        silently ignored to avoid disrupting the primary workflow.
        """
        try:
            if (hasattr(self, '_ai_analysis_tab')
                    and self._ai_analysis_tab is not None
                    and hasattr(self._ai_analysis_tab, '_ai_analyzer')
                    and self._ai_analysis_tab._ai_analyzer is not None):
                self._ai_analysis_tab._ai_analyzer.invalidate_cache()
        except Exception:
            pass  # Non-critical — never block the main workflow

    @staticmethod
    def _summarize_conflict_counts(conflicts):
        """Return severity-only finding counts for the analysis status bar.

        Sums each Finding's per-Finding Severity (``sev``) across ALL
        categories into three headline counts plus the grand total
        (the Badge_Verifiability_Invariant, Requirement 3.2):

          * critical = Findings whose Severity is Critical, across every category
          * warning  = Findings whose Severity is Warning, across every category
          * info     = Findings whose Severity is Informational, across every
                       category (an Informational Protocol_Layering finding
                       counts here, Requirement 3.7)
          * total    = critical + warning + info = every Finding across all
                       categories

        There is NO ``protocol_layering`` badge: Protocol Layering is a Category
        value only (Requirement 3.1). The Severity is read from each Finding's
        ``sev`` (a ``Severity`` enum, whose ``.value`` is
        ``critical``/``warning``/``informational``); if ``sev`` is absent the
        legacy ``severity`` string is used, then an Informational default, so a
        finding is never dropped from the total.

        Returns a dict with keys: total, critical, warning, info. Missing
        categories are treated as empty, so this is safe for a partial/cancelled
        conflicts dict too.
        """
        counts = {'total': 0, 'critical': 0, 'warning': 0, 'info': 0}
        items_iter = conflicts.items() if hasattr(conflicts, 'items') else []
        for _key, items in items_iter:
            for finding in (items or []):
                getter = getattr(finding, 'get', None)
                sev = getter('sev') if getter else None
                # Normalize to one of critical/warning/info.
                value = getattr(sev, 'value', None)
                if value is None and getter:
                    value = finding.get('severity')
                if value in ('critical', 'warning'):
                    bucket = value
                else:
                    # 'info', 'informational', a category-name literal (e.g.
                    # 'protocol_layering'), or None all fall to info.
                    bucket = 'info'
                counts[bucket] += 1
                counts['total'] += 1
        return counts

    @staticmethod
    def _fold_policy_findings_into_counts(counts, policy_findings):
        """Add the policy-level best-practice findings into the status counts.

        ``counts`` is the dict returned by ``_summarize_conflict_counts``.
        ``policy_findings`` is the list of ``PolicyFinding`` objects produced by
        the Review Firewall Policy feature (or ``None`` for every other review).
        Each finding's severity is mapped to the matching headline bucket —
        ``critical`` -> critical (🚨), ``warning`` -> warning (⚠️),
        ``informational`` -> info (ℹ️) — and the grand total is incremented so
        the bottom-bar icons account for both the rule-group conflicts and the
        policy-level findings.

        Returns a NEW dict; the input is not mutated. When ``policy_findings``
        is falsy the input counts are returned unchanged, so the single-group
        and local multi-group paths are unaffected.
        """
        if not policy_findings:
            return counts

        # Map a PolicyFinding severity string to a headline bucket key.
        # These string values are the SEV_* constants in
        # src/analysis/policy_best_practice.py ("critical"/"warning"/
        # "informational"); an unrecognized severity falls into info so a
        # finding is never silently lost from the total.
        bucket_for = {
            'critical': 'critical',
            'warning': 'warning',
            'informational': 'info',
        }

        merged = dict(counts)
        for finding in policy_findings:
            severity = getattr(finding, 'severity', None)
            bucket = bucket_for.get(severity, 'info')
            merged[bucket] = merged.get(bucket, 0) + 1
            merged['total'] = merged.get('total', 0) + 1
        return merged

    @staticmethod
    def _attach_status_tooltip(widget, text):
        """Attach a lightweight hover tooltip to a status-bar Label.

        Uses the project's simple tkinter tooltip pattern (a borderless
        Toplevel shown on <Enter>, destroyed on <Leave>). Positioned from
        the widget's root coordinates so it is safe on ``tk.Label`` (unlike
        bbox('insert'), which only works on text/entry widgets). Guarded so
        a destroyed widget or missing display never raises.
        """
        state = {'window': None}

        def show(_event=None):
            if state['window'] is not None or not text:
                return
            try:
                if not widget.winfo_exists():
                    return
                x = widget.winfo_rootx() + 12
                y = widget.winfo_rooty() + widget.winfo_height() + 4
                tw = tk.Toplevel(widget)
                tw.wm_overrideredirect(True)
                tw.wm_geometry(f"+{x}+{y}")
                tk.Label(tw, text=text, justify=tk.LEFT,
                         background="#ffffe0", relief=tk.SOLID, borderwidth=1,
                         font=("TkDefaultFont", 8)).pack()
                state['window'] = tw
            except tk.TclError:
                state['window'] = None

        def hide(_event=None):
            tw = state['window']
            if tw is not None:
                try:
                    tw.destroy()
                except tk.TclError:
                    pass
                state['window'] = None

        widget.bind('<Enter>', show, add='+')
        widget.bind('<Leave>', hide, add='+')
        # Hide if the widget itself is destroyed (window closed).
        widget.bind('<Destroy>', hide, add='+')

    def _build_static_status_info(self, status_bar, conflicts, policy_set,
                                  policy_findings=None):
        """Populate the left side of the Static Analysis status bar.

        Lays out, left-aligned on the shared bottom bar:
            Rules: N  |  Findings: N   🚨 C   ⚠️ W   ℹ️ I  [ |  Policy: G groups ]
        The severity counts are color-coded (dark-mode aware). The
        ``Policy: G groups`` segment is shown only for a multi-group review
        (``policy_set`` provided); it is omitted for a single-group review.

        When ``policy_findings`` (the Review Firewall Policy policy-level
        best-practice findings) is provided, each one is folded into the
        headline severity counts and the grand total so the icons at the
        bottom reflect BOTH the rule-group conflicts and the policy-level
        findings. ``None`` (the single-group / local multi-group path) leaves
        the counts exactly as they are today.
        """
        counts = self._summarize_conflict_counts(conflicts)
        counts = self._fold_policy_findings_into_counts(counts, policy_findings)
        total_rules = len([
            r for r in self.rules
            if not getattr(r, 'is_comment', False)
            and not getattr(r, 'is_blank', False)
        ])

        # The segments live inside a dedicated left-aligned sub-frame so the
        # IgnorableReportView can clear and rebuild just the counts on every
        # ignore-set change (Req 6.6) without disturbing the action buttons on
        # the same bottom bar. ``status_bar`` is the shared bar; ``info_frame``
        # owns only the left info labels.
        info_frame = tk.Frame(status_bar)
        info_frame.pack(side=tk.LEFT)
        status_bar = info_frame

        # Dark-mode aware palette (ui-conventions.md pattern).
        import platform as _plat
        import subprocess as _sp
        is_dark = False
        if _plat.system() == 'Darwin':
            try:
                _r = _sp.run(['defaults', 'read', '-g', 'AppleInterfaceStyle'],
                             capture_output=True, text=True)
                is_dark = 'Dark' in _r.stdout
            except Exception:
                pass
        if is_dark:
            c_crit, c_warn, c_info, c_proto, c_muted = (
                '#FF5252', '#FFB74D', '#64B5F6', '#B0BEC5', '#9E9E9E')
        else:
            c_crit, c_warn, c_info, c_proto, c_muted = (
                '#D32F2F', '#E65100', '#1565C0', '#37474F', '#555555')

        pady = 3
        def _seg(text, fg=None, padx=(6, 0), tooltip=None):
            lbl = tk.Label(status_bar, text=text, anchor=tk.W)
            if fg is not None:
                lbl.config(fg=fg)
            lbl.pack(side=tk.LEFT, padx=padx, pady=pady)
            if tooltip:
                self._attach_status_tooltip(lbl, tooltip)
            return lbl

        _seg(f"Rules: {total_rules}", padx=(8, 0),
             tooltip="Total rules analyzed (excludes comment and blank rows)")
        _seg("|", fg=c_muted)
        _seg(f"Findings: {counts['total']}",
             tooltip="Total findings across all categories")
        _seg(f"🚨 {counts['critical']}", fg=c_crit, padx=(10, 0),
             tooltip="Critical")
        _seg(f"⚠️ {counts['warning']}", fg=c_warn,
             tooltip="Warning")
        _seg(f"ℹ️ {counts['info']}", fg=c_info,
             tooltip="Informational")

        # Multi-group only: show the policy group count.
        if policy_set is not None:
            try:
                group_count = policy_set.total_group_count()
            except Exception:
                group_count = None
            if group_count:
                _seg("|", fg=c_muted, padx=(10, 0))
                _seg(f"Policy: {group_count} groups")

        # Return the info sub-frame so the caller (the IgnorableReportView
        # on_counts_changed callback) can destroy + rebuild just the counts
        # on every ignore-set change.
        return info_frame

    def show_analysis_report(self, conflicts, *, attribution=None,
                             policy_set=None, policy_set_header=None,
                             combined_rules=None, ai_variables=None,
                             group_markers=None, policy_facts=None,
                             policy_findings=None, ai_policy_context=None):
        """Show analysis results in a tabbed notebook window.

        Creates a Toplevel with a ttk.Notebook containing:
          - "Static Analysis" tab  — the existing text-based report
          - "AI Analysis" tab      — AIAnalysisTab for Bedrock-powered analysis

        Per ui-conventions.md:
          - No transient() call (Req 20.3)
          - minsize() set (Req 20.2)
          - Buttons packed BOTTOM before content
          - Window is resizable by default

        Args (all keyword-only, all default ``None`` → today's exact behavior):
            attribution: On/off flag forwarded to the report generators; when
                truthy the Static tab renders per-finding group attribution
                (findings carry their own ``_attribution`` annotation). When
                ``None`` the report is byte-for-byte identical to today (Req 8.1).
            policy_set: The assembled Policy_Set (multi-group only). Reserved for
                callers/tests; the report header is driven by
                ``policy_set_header``.
            policy_set_header: Structured dict describing the policy-set summary
                header (groups, home_net, home_net_differed) forwarded to the
                generators in place of the single ``File:`` line (Req 8.2, 8.3).
            combined_rules: Combined display rules (originals) for the AI tab so
                it reasons about the whole policy (Req 8.5).
            ai_variables: Best-effort merged variables view for the AI tab.
            group_markers: Ordered list of group descriptors
                (``{"name", "order", "rule_count"}``) used by the AI tab to
                insert ``# === Group ... ===`` comment marker rows into the
                combined stream so the analyzer sees group membership (Req 8.6).
                ``None`` in the single-group path.
            policy_facts: Ingested ``PolicyFacts`` (Review Firewall Policy path
                only). When present (together with ``policy_findings``), the
                Static tab prepends a Policy Overview + Policy Findings region
                ABOVE the unchanged rule-group report, and the Save buttons
                carry the same region into exported HTML/PDF (Req 7.6, 7.10).
            policy_findings: Policy-level best-practice findings
                (``List[PolicyFinding]``) rendered under the overview.
            ai_policy_context: Facts-only dict threaded into the AI tab's
                ``analyze(policy_context=...)`` call (Req 6.6). NEVER carries the
                ``policy_findings``.
            When all three of ``policy_facts``/``policy_findings``/
            ``ai_policy_context`` are ``None`` (every existing caller), behavior
            is byte-for-byte identical to today.
        """
        # Local import to avoid circular dependency (ai_analysis_tab
        # uses TYPE_CHECKING guard for SuricataRuleGenerator)
        from src.gui.ai_analysis_tab import AIAnalysisTab

        report_window = tk.Toplevel(self.root)
        report_window.title("Rule Analysis Report")
        # Open the report window at the same height as the main program window
        # so the (now taller) header + findings areas get the same vertical real
        # estate without the user having to resize. Use the main window's live
        # height when it is realized, falling back to its configured height, so
        # a user who resized the main window carries that height over. Width
        # keeps the report's own default.
        try:
            self.root.update_idletasks()
            main_height = self.root.winfo_height()
            if main_height <= 1:
                # Not yet realized — fall back to the configured main height.
                main_height = self.root.winfo_reqheight()
        except tk.TclError:
            main_height = 900
        report_height = main_height if main_height > 1 else 900
        report_window.geometry("900x{height}".format(height=report_height))
        report_window.minsize(800, 500)
        # NOTE: no transient() call — per Req 20.3 / ui-conventions.md rule 3

        # ── Status bar: info (left) + action buttons (right), one line ──
        # A single bordered bottom bar (like the main editor status bar)
        # packed side=tk.BOTTOM FIRST so its fixed-height strip is reserved
        # before the report area expands into the remaining space. This lets
        # the report stretch (rule: expand=True below) while GUARANTEEING the
        # action buttons never get pushed off-screen on macOS (rule 5 +
        # ui-conventions history). Buttons live on the right of this same bar.
        status_bar = tk.Frame(report_window, relief=tk.SUNKEN, bd=1)
        status_bar.pack(side=tk.BOTTOM, fill=tk.X)

        # Action buttons (right-aligned). The Save buttons forward the
        # multi-group context so exported HTML/PDF matches the on-screen
        # report (Req 9.1-9.4); with all kwargs None they are identical to today.
        ttk.Button(status_bar, text="Close",
                   command=report_window.destroy).pack(side=tk.RIGHT, padx=(4, 6), pady=3)
        def _restore_report_focus():
            """Bring the Rule Analysis Report back to the front after an export.

            The native Save file dialog and the success/error messagebox hand
            focus back to the main application window when they close, leaving
            the report window hidden behind it. Re-raise and focus the report
            window so the user lands back on it after Save as HTML / PDF.
            Scheduled on ``after(0, ...)`` so it runs once the dialog/messagebox
            event has fully settled; guarded with ``winfo_exists`` so a closed
            window never raises (ui-conventions rule 4).
            """
            def _lift():
                try:
                    if report_window.winfo_exists():
                        report_window.lift()
                        report_window.focus_force()
                except tk.TclError:
                    pass
            try:
                report_window.after(0, _lift)
            except tk.TclError:
                pass

        # Holder for the IgnorableReportView (built below into the Static tab).
        # The Save buttons route the view's filtered_findings() so exports
        # exclude currently-ignored findings; when the ignore set is empty the
        # view returns the SAME conflicts object so single-group exports stay
        # byte-for-byte identical (Req 6.1, 6.2, 8.1, 8.2). Falls back to the
        # original ``conflicts`` if the view was not built.
        report_view_holder = {'view': None}

        def _export_conflicts():
            view = report_view_holder['view']
            if view is not None:
                try:
                    return view.filtered_findings()
                except Exception:
                    return conflicts
            return conflicts

        def _on_save_pdf():
            self.save_report_pdf(
                _export_conflicts(), attribution=attribution,
                policy_set_header=policy_set_header,
                policy_facts=policy_facts,
                policy_findings=policy_findings)
            _restore_report_focus()

        def _on_save_html():
            self.save_report_html(
                _export_conflicts(), attribution=attribution,
                policy_set_header=policy_set_header,
                policy_facts=policy_facts,
                policy_findings=policy_findings)
            _restore_report_focus()

        ttk.Button(status_bar, text="Save as PDF",
                   command=_on_save_pdf).pack(side=tk.RIGHT, padx=4, pady=3)
        ttk.Button(status_bar, text="Save as HTML",
                   command=_on_save_html).pack(side=tk.RIGHT, padx=4, pady=3)

        # Info segments (left-aligned): Rules | Findings + severity counts
        # [ | Policy: N groups ]. Populated by the shared helper so counts
        # stay consistent with the report body. ``policy_findings`` (Review
        # Firewall Policy) is folded into the severity counts; it is None for
        # every other review, leaving the counts unchanged.
        #
        # The helper returns the left info sub-frame; a mutable holder lets the
        # IgnorableReportView's on_counts_changed callback destroy + rebuild
        # just the counts from the VISIBLE findings on every ignore-set change
        # (Req 6.3-6.6). Policy findings are always folded back in so they stay
        # counted in every ignore state (Req 6.4).
        status_info_holder = {
            'frame': self._build_static_status_info(
                status_bar, conflicts, policy_set,
                policy_findings=policy_findings)
        }

        def _refresh_status_counts(filtered_findings):
            old = status_info_holder.get('frame')
            if old is not None:
                try:
                    old.destroy()
                except tk.TclError:
                    pass
            try:
                status_info_holder['frame'] = self._build_static_status_info(
                    status_bar, filtered_findings, policy_set,
                    policy_findings=policy_findings)
            except tk.TclError:
                status_info_holder['frame'] = None

        # ── Notebook ─────────────────────────────────────────────────
        notebook = ttk.Notebook(report_window)
        notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=(10, 0))

        # ── Tab 1: Static Analysis ───────────────────────────────────
        static_tab = ttk.Frame(notebook)
        notebook.add(static_tab, text="Static Analysis")

        # The former read-only tk.Text block is replaced by an
        # IgnorableReportView (master-detail table + detail pane) that owns the
        # per-window session-only ignore set. Every hiding decision routes
        # through the UI-free src.analysis.finding_filter; the analyzer is never
        # re-run and the AI tab (below) still receives the FULL unfiltered
        # findings (Req 7). The view calls on_counts_changed on construction and
        # on every ignore-set change so the status bar tracks the VISIBLE
        # findings (Req 6.3-6.6).
        from src.gui.ignorable_report_view import IgnorableReportView

        # Report_Header text = ONLY the header portion of today's generator
        # output (title, generated/version, file-or-policy-set header,
        # disclaimer, and the Total Rules / Total Conflicts summary). The
        # per-finding body is presented as table rows + the detail pane, so the
        # header region must NOT include it, otherwise the full report would be
        # duplicated above the table. The generator's header block always ends
        # with the "Total Conflicts Found: N" line followed by a blank line;
        # everything after that is the per-finding body, which we drop here.
        _full_report = self.generate_analysis_report(
            conflicts, attribution=attribution,
            policy_set_header=policy_set_header)
        report_header_text = self._extract_report_header(_full_report)

        # Policy region (Review Firewall Policy path only): rendered above the
        # table by the view, never filtered (Req 14.3, 14.5). None for every
        # other review.
        policy_overview_text = None
        policy_findings_text = None
        if policy_facts is not None:
            from src.gui.policy_findings_render import (
                format_policy_overview_text, format_policy_findings_text)
            policy_overview_text = format_policy_overview_text(policy_facts)
            policy_findings_text = format_policy_findings_text(policy_findings)

        # Single-group identity fallback group name (used only when findings
        # carry no _attribution, i.e. attribution is falsy). Derived from the
        # current file basename so the ignored-rules list / context menu read
        # naturally; display-only .suricata stripping happens in the view.
        single_group_name = None
        if not attribution:
            import os as _os
            if self.current_file:
                single_group_name = _os.path.basename(self.current_file)
            else:
                single_group_name = "current file"

        # Group_Name -> File_Path map for the jump-to-finding-rule Edit items.
        # Pure path lookup computed once here so it covers all four callers
        # uniformly (single-group, multi-group, firewall, Export ▸ View Report).
        from src.analysis.finding_filter import resolve_group_files
        group_files = resolve_group_files(
            single_group_name, self.current_file, policy_set)

        report_view_holder['view'] = IgnorableReportView(
            static_tab, self, conflicts,
            attribution=attribution,
            single_group_name=single_group_name,
            report_header_text=report_header_text,
            policy_overview_text=policy_overview_text,
            policy_findings_text=policy_findings_text,
            policy_findings=policy_findings,
            on_counts_changed=_refresh_status_counts,
            group_files=group_files,
            report_window=report_window)

        # ── Tab 2: AI Analysis ───────────────────────────────────────
        # When multi-group context is provided, feed the AI tab the combined
        # display rules + merged variables + per-group markers so it reasons
        # about the whole policy and can see group membership (Req 8.5, 8.6).
        # Task 8 (8.1/8.2) added the optional constructor args
        # ``rules=``/``variables=``/``group_markers=``, so no TypeError guard is
        # needed anymore.
        if combined_rules is not None:
            self._ai_analysis_tab = AIAnalysisTab(
                notebook, self, conflicts,
                rules=combined_rules, variables=ai_variables,
                group_markers=group_markers,
                policy_context=ai_policy_context)
        else:
            # Single-group / default path: unchanged from today. ``ai_policy_context``
            # defaults to ``None`` so the AI prompt/cache key stay identical.
            self._ai_analysis_tab = AIAnalysisTab(
                notebook, self, conflicts,
                policy_context=ai_policy_context)
    
    def generate_analysis_report(self, conflicts, *, attribution=None,
                                 policy_set_header=None):
        """Generate formatted analysis report with timestamp and version info.

        ``attribution`` and ``policy_set_header`` are forwarded to the analyzer's
        generator; both default ``None`` → today's single-group output unchanged
        (Req 9.3).
        """
        total_rules = len([r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)])
        return self.rule_analyzer.generate_analysis_report(
            conflicts, total_rules, self.current_file, self.get_version_number(),
            attribution=attribution, policy_set_header=policy_set_header)

    @staticmethod
    def _extract_report_header(full_report):
        """Return only the header portion of a generated analysis report.

        The analyzer's report is a header block followed by the per-finding
        body. The header always ends with the ``Total Conflicts Found: N`` line;
        the Report_Header region of the IgnorableReportView shows only that
        block (the per-finding body is rendered as table rows + the detail
        pane). We keep everything up to and including the ``Total Conflicts
        Found`` line and drop the rest. If that marker is ever absent (defensive
        — e.g. a future format change), the full report is returned unchanged so
        no header information is lost.
        """
        if not full_report:
            return full_report or ""
        marker = "Total Conflicts Found:"
        idx = full_report.find(marker)
        if idx == -1:
            return full_report
        # Extend to the end of the marker's line so "Total Conflicts Found: N"
        # is kept whole.
        line_end = full_report.find("\n", idx)
        if line_end == -1:
            return full_report
        return full_report[:line_end]

    def save_report_html(self, conflicts, *, attribution=None,
                         policy_set_header=None, policy_facts=None,
                         policy_findings=None):
        """Save analysis report as HTML file.

        Forwards ``attribution``/``policy_set_header`` into the HTML generator so
        the exported report carries the policy-level header + attribution
        (Req 9.1, 9.2, 9.3, 9.4). ``policy_facts``/``policy_findings`` (Review
        Firewall Policy path) prepend the policy region to the exported HTML.
        Defaults ``None`` → today's export unchanged.
        """
        filename = filedialog.asksaveasfilename(
            title="Save Analysis Report as HTML",
            defaultextension=".html",
            filetypes=[("HTML files", "*.html"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                html_content = self.generate_html_report(
                    conflicts, attribution=attribution,
                    policy_set_header=policy_set_header,
                    policy_facts=policy_facts,
                    policy_findings=policy_findings)
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(html_content)
                messagebox.showinfo("Success", f"Report saved as {filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to save HTML report: {str(e)}")
    
    def save_report_pdf(self, conflicts, *, attribution=None,
                        policy_set_header=None, policy_facts=None,
                        policy_findings=None):
        """Save analysis report as PDF file.

        Forwards ``attribution``/``policy_set_header`` into the HTML generator so
        the exported PDF carries the policy-level header + attribution
        (Req 9.1, 9.2, 9.3, 9.4). ``policy_facts``/``policy_findings`` (Review
        Firewall Policy path) prepend the policy region to the HTML the PDF is
        derived from. Defaults ``None`` → today's export unchanged.
        """
        try:
            import webbrowser
            import tempfile
            import os
            
            # Generate HTML first
            html_content = self.generate_html_report(
                conflicts, attribution=attribution,
                policy_set_header=policy_set_header,
                policy_facts=policy_facts,
                policy_findings=policy_findings)
            
            # Create temporary HTML file
            with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False, encoding='utf-8') as temp_file:
                temp_file.write(html_content)
                temp_file.flush()  # Ensure content is written to disk before using file path
                temp_html_path = temp_file.name
            
            # Open in browser for user to print to PDF
            webbrowser.open('file://' + os.path.abspath(temp_html_path))
            messagebox.showinfo("PDF Export", "Report opened in browser. Use browser's Print > Save as PDF function to create PDF.")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export PDF: {str(e)}")
    
    def generate_html_report(self, conflicts, *, attribution=None,
                             policy_set_header=None, policy_facts=None,
                             policy_findings=None):
        """Generate HTML formatted analysis report.

        ``attribution`` and ``policy_set_header`` are forwarded to the analyzer's
        HTML generator; both default ``None`` → today's single-group output
        unchanged (Req 9.3). When ``policy_facts`` is present (Review Firewall
        Policy path), the policy overview + findings HTML is PREPENDED above the
        unchanged rule-group HTML (Req 7.3, 7.9, 7.10).
        """
        total_rules = len([r for r in self.rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)])
        html_report = self.rule_analyzer.generate_html_report(
            conflicts, total_rules, self.current_file, self.get_version_number(),
            attribution=attribution, policy_set_header=policy_set_header)
        if policy_facts is not None:
            from src.gui.policy_findings_render import (
                format_policy_overview_html, format_policy_findings_html)
            return (format_policy_overview_html(policy_facts)
                    + format_policy_findings_html(policy_findings)
                    + html_report)
        return html_report
    
    

    
    def find_first_rule_position(self) -> int:
        """Find the position of the first actual rule (after comments and blank lines)
        
        Returns:
            int: Index of first rule position (0-based)
        """
        for i, rule in enumerate(self.rules):
            # Skip comments and blank lines
            if getattr(rule, 'is_comment', False) or getattr(rule, 'is_blank', False):
                continue
            # Found first actual rule
            return i
        
        # No rules found, insert at beginning
        return 0
    
    def deselect_item(self, item):
        """Deselect an item and update UI state"""
        self.tree.selection_remove(item)
        self.selected_rule_index = None
        self.ui_manager.hide_all_editor_fields()
    

    
    
    
    def show_template_dialog(self):
        """Show template selection dialog for inserting rules from templates"""
        # Check if template file exists and templates loaded
        if not self.template_manager.templates:
            messagebox.showwarning("Templates Unavailable", 
                "No templates found. Please ensure rule_templates.json exists in the program directory.")
            return
        
        # Create selection dialog
        dialog = tk.Toplevel(self.root)
        dialog.title("Insert Rules From Template")
        dialog.geometry("800x600")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)
        
        # Center the dialog
        dialog.geometry("+%d+%d" % (self.root.winfo_rootx() + 100, self.root.winfo_rooty() + 50))
        
        # Main frame
        main_frame = ttk.Frame(dialog)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        # Title
        title_label = ttk.Label(main_frame, text="Insert Rules From Template", 
                               font=("TkDefaultFont", 12, "bold"))
        title_label.pack(pady=(0, 15))
        
        # Category filter
        category_frame = ttk.Frame(main_frame)
        category_frame.pack(fill=tk.X, pady=(0, 10))
        ttk.Label(category_frame, text="Category:").pack(side=tk.LEFT, padx=(0, 5))
        category_var = tk.StringVar(value="All Categories")
        category_combo = ttk.Combobox(category_frame, textvariable=category_var,
                                     state="readonly", width=20)
        category_combo.pack(side=tk.LEFT)
        
        # Get all categories
        categories = self.template_manager.get_templates_by_category()
        category_list = ["All Categories"] + sorted(categories.keys())
        category_combo['values'] = category_list
        
        # Template list frame
        list_frame = ttk.LabelFrame(main_frame, text="Select Template")
        list_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 15))
        
        # Create listbox with scrollbar
        listbox_frame = ttk.Frame(list_frame)
        listbox_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        templates_listbox = tk.Listbox(listbox_frame, font=("TkDefaultFont", 10))
        scrollbar = ttk.Scrollbar(listbox_frame, orient=tk.VERTICAL, command=templates_listbox.yview)
        templates_listbox.configure(yscrollcommand=scrollbar.set)
        
        templates_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Store template IDs with listbox items
        template_ids = []
        
        def populate_templates(category_filter="All Categories"):
            """Populate template listbox based on category filter"""
            templates_listbox.delete(0, tk.END)
            template_ids.clear()
            
            if category_filter == "All Categories":
                # Show all templates grouped by category
                for category in sorted(categories.keys()):
                    # Add category header (non-selectable, just for display)
                    templates_listbox.insert(tk.END, f"▼ {category}")
                    templates_listbox.itemconfig(tk.END, {'bg': '#E0E0E0', 'fg': '#424242'})
                    
                    # Add templates under this category with icons
                    for template in sorted(categories[category], key=lambda t: t['name']):
                        icon = template.get('icon', '')
                        display_text = f"    {icon} {template['name']}" if icon else f"    {template['name']}"
                        templates_listbox.insert(tk.END, display_text)
                        template_ids.append(template['id'])
            else:
                # Show only templates in selected category with icons
                for template in sorted(categories[category_filter], key=lambda t: t['name']):
                    icon = template.get('icon', '')
                    display_text = f"{icon} {template['name']}" if icon else template['name']
                    templates_listbox.insert(tk.END, display_text)
                    template_ids.append(template['id'])
        
        # Initial population
        populate_templates()
        
        # Bind category change to repopulate
        category_combo.bind('<<ComboboxSelected>>', lambda e: populate_templates(category_var.get()))
        
        # Description frame
        desc_frame = ttk.Frame(main_frame)
        desc_frame.pack(fill=tk.X, pady=(0, 15))
        
        desc_text = tk.Text(desc_frame, height=4, wrap=tk.WORD, font=("TkDefaultFont", 9), 
                           relief=tk.FLAT, bg='white')
        desc_text.pack(fill=tk.X)
        desc_text.insert(tk.END, "Select a template from the list above.")
        desc_text.config(state=tk.DISABLED)
        
        # Update description when selection changes
        def on_template_select(event):
            selection = templates_listbox.curselection()
            if not selection:
                return
            
            selected_index = selection[0]
            # Check if this is a category header (grey background)
            try:
                bg_color = templates_listbox.itemcget(selected_index, 'bg')
                if bg_color == '#E0E0E0':
                    # Category header - ignore
                    return
            except:
                pass
            
            # Find corresponding template ID
            # Count actual template items before this selection (skip category headers)
            template_index = 0
            for i in range(selected_index + 1):
                try:
                    bg = templates_listbox.itemcget(i, 'bg')
                    if bg != '#E0E0E0':
                        template_index += 1
                except:
                    template_index += 1
            
            template_index -= 1  # Adjust for 0-based indexing
            
            if 0 <= template_index < len(template_ids):
                template_id = template_ids[template_index]
                template = self.template_manager.get_template(template_id)
                
                if template:
                    desc_text.config(state=tk.NORMAL)
                    desc_text.delete(1.0, tk.END)
                    # Add icon to description if available
                    icon = template.get('icon', '')
                    if icon:
                        desc_text.insert(tk.END, f"{icon} ")
                    desc_text.insert(tk.END, f"{template['description']}\n\n")
                    desc_text.insert(tk.END, f"Category: {template.get('category', 'Uncategorized')} | ")
                    desc_text.insert(tk.END, f"Complexity: {template.get('complexity', 'N/A').title()}")
                    desc_text.config(state=tk.DISABLED)
        
        templates_listbox.bind('<<ListboxSelect>>', on_template_select)
        
        # Buttons
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(fill=tk.X)
        
        def on_next():
            """Handle Next button - show template-specific dialog"""
            selection = templates_listbox.curselection()
            if not selection:
                messagebox.showwarning("No Selection", "Please select a template first.")
                return
            
            selected_index = selection[0]
            # Check if this is a category header
            try:
                bg_color = templates_listbox.itemcget(selected_index, 'bg')
                if bg_color == '#E0E0E0':
                    messagebox.showwarning("Invalid Selection", "Please select a template, not a category header.")
                    return
            except:
                pass
            
            # Find template ID
            template_index = 0
            for i in range(selected_index + 1):
                try:
                    bg = templates_listbox.itemcget(i, 'bg')
                    if bg != '#E0E0E0':
                        template_index += 1
                except:
                    template_index += 1
            template_index -= 1
            
            if 0 <= template_index < len(template_ids):
                template_id = template_ids[template_index]
                dialog.destroy()
                self.show_template_application_dialog(template_id)
        
        ttk.Button(button_frame, text="Next >", command=on_next).pack(side=tk.RIGHT, padx=(5, 0))
        ttk.Button(button_frame, text="Cancel", command=dialog.destroy).pack(side=tk.RIGHT)
    
    def show_template_application_dialog(self, template_id: str):
        """Show dialog for applying template with parameter collection
        
        Args:
            template_id: Template identifier
        """
        template = self.template_manager.get_template(template_id)
        if not template:
            messagebox.showerror("Error", "Template not found.")
            return
        
        # Check if template has parameters
        has_parameters = bool(template.get('parameters'))
        
        if has_parameters:
            # Show parameter collection dialog first
            parameters = self.show_template_parameters_dialog(template)
            if parameters is None:
                return  # User cancelled
            # Then show preview/apply dialog
            self.show_template_preview_dialog(template_id, parameters)
        else:
            # Policy template - show preview/apply dialog directly
            self.show_template_preview_dialog(template_id, {})
    
    def show_template_parameters_dialog(self, template):
        """Show dialog for collecting template parameters
        
        Args:
            template: Template dictionary
            
        Returns:
            Dict with parameter values or None if cancelled
        """
        dialog = tk.Toplevel(self.root)
        # Add icon to dialog title if available
        icon = template.get('icon', '')
        dialog_title = f"{icon} {template['name']}" if icon else template['name']
        dialog.title(dialog_title)
        dialog.geometry("900x720")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(True, True)
        
        # Center the dialog
        dialog.geometry("+%d+%d" % (self.root.winfo_rootx() + 200, self.root.winfo_rooty() + 100))
        
        # Main frame
        main_frame = ttk.Frame(dialog)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        # Title with icon
        title_text = f"{icon} {template['name']}" if icon else template['name']
        title_label = ttk.Label(main_frame, text=title_text, 
                               font=("TkDefaultFont", 12, "bold"))
        title_label.pack(pady=(0, 5))
        
        # Description
        desc_label = ttk.Label(main_frame, text=template['description'], 
                              font=("TkDefaultFont", 9), wraplength=550)
        desc_label.pack(pady=(0, 15))
        
        # Scrollable parameters frame (increased height for country tabs)
        canvas = tk.Canvas(main_frame, height=450)
        scrollbar = ttk.Scrollbar(main_frame, orient=tk.VERTICAL, command=canvas.yview)
        params_frame = ttk.Frame(canvas)
        
        params_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        
        canvas.create_window((0, 0), window=params_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Store parameter widgets
        param_widgets = {}
        
        # Create UI for each parameter
        for param in template.get('parameters', []):
            param_type = param['type']
            param_name = param['name']
            
            # Parameter frame
            param_container = ttk.LabelFrame(params_frame, text=param.get('description', param_name))
            param_container.pack(fill=tk.X, padx=5, pady=10)
            
            if param_type == 'radio':
                # Radio button parameter
                var = tk.StringVar(value=param['options'][0]['value'])
                param_widgets[param_name] = var
                
                for option in param['options']:
                    ttk.Radiobutton(param_container, 
                                   text=option['label'],
                                   variable=var,
                                   value=option['value']).pack(anchor=tk.W, padx=10, pady=2)
            
            elif param_type == 'checkbox':
                # Checkbox parameter
                var = tk.BooleanVar(value=param.get('default', False))
                param_widgets[param_name] = var
                
                ttk.Checkbutton(param_container,
                               text=param.get('label', param_name),
                               variable=var).pack(anchor=tk.W, padx=10, pady=5)
            
            elif param_type == 'text_input':
                # Text input parameter
                var = tk.StringVar(value='')
                
                label_text = param.get('label', param_name)
                ttk.Label(param_container, text=label_text).pack(anchor=tk.W, padx=10, pady=(5, 2))
                
                entry = ttk.Entry(param_container, textvariable=var, width=50)
                entry.pack(fill=tk.X, padx=10, pady=(0, 5))
                
                # Store both var and entry widget for validation
                param_widgets[param_name] = {'var': var, 'entry': entry}
                
                if param.get('placeholder'):
                    entry.insert(0, param['placeholder'])
                    entry.config(foreground='grey')
                    
                    def on_focus_in(e, entry=entry, ph=param['placeholder']):
                        if entry.get() == ph:
                            entry.delete(0, tk.END)
                            entry.config(foreground='black')
                    
                    def on_focus_out(e, entry=entry, ph=param['placeholder']):
                        if not entry.get():
                            entry.insert(0, ph)
                            entry.config(foreground='grey')
                    
                    entry.bind('<FocusIn>', on_focus_in)
                    entry.bind('<FocusOut>', on_focus_out)
                
                # Add hint if available
                if param.get('description'):
                    ttk.Label(param_container, text=param['description'],
                             font=("TkDefaultFont", 8), foreground='#666666').pack(anchor=tk.W, padx=10, pady=(0, 5))
            
            elif param_type == 'multi_select_port':
                # Multi-select port parameter
                port_vars = {}
                param_widgets[param_name] = port_vars
                
                # Add Select All / None buttons
                button_frame = ttk.Frame(param_container)
                button_frame.pack(fill=tk.X, padx=10, pady=5)
                
                def select_all_ports():
                    for var in port_vars.values():
                        var.set(True)
                
                def select_none_ports():
                    for var in port_vars.values():
                        var.set(False)
                
                ttk.Button(button_frame, text="Select All", command=select_all_ports, width=10).pack(side=tk.LEFT, padx=(0, 5))
                ttk.Button(button_frame, text="None", command=select_none_ports, width=10).pack(side=tk.LEFT)
                
                # Create checkboxes for each port
                for option in param['options']:
                    var = tk.BooleanVar(value=option.get('default_checked', False))
                    port_vars[option['value']] = var
                    
                    # Format: "DNS (53) - DNS tunneling"
                    label_text = f"{option['label']}"
                    if option.get('description'):
                        label_text += f" - {option['description']}"
                    
                    ttk.Checkbutton(param_container, text=label_text, 
                                   variable=var).pack(anchor=tk.W, padx=10, pady=1)
            
            elif param_type == 'multi_select_protocol':
                # Multi-select protocol parameter
                protocol_vars = {}
                param_widgets[param_name] = protocol_vars
                
                # Add Select All / None buttons
                button_frame = ttk.Frame(param_container)
                button_frame.pack(fill=tk.X, padx=10, pady=5)
                
                def select_all_protocols():
                    for var in protocol_vars.values():
                        var.set(True)
                
                def select_none_protocols():
                    for var in protocol_vars.values():
                        var.set(False)
                
                ttk.Button(button_frame, text="Select All", command=select_all_protocols, width=10).pack(side=tk.LEFT, padx=(0, 5))
                ttk.Button(button_frame, text="None", command=select_none_protocols, width=10).pack(side=tk.LEFT)
                
                # Create checkboxes for each protocol
                for option in param['options']:
                    var = tk.BooleanVar(value=option.get('default_checked', False))
                    protocol_vars[option['value']] = var
                    
                    # Format: "TLS (HTTPS) - TCP/443"
                    transport = option.get('transport', 'tcp').upper()
                    port = option.get('port', 'any')
                    label_text = f"{option['label']} - {transport}/{port}"
                    if option.get('description'):
                        label_text += f" ({option['description']})"
                    
                    ttk.Checkbutton(param_container, text=label_text, 
                                   variable=var).pack(anchor=tk.W, padx=10, pady=1)
            
            elif param_type == 'multi_select_extension':
                # Multi-select file extension parameter
                extension_vars = {}
                param_widgets[param_name] = extension_vars
                
                # Add Select All / None buttons
                button_frame = ttk.Frame(param_container)
                button_frame.pack(fill=tk.X, padx=10, pady=5)
                
                def select_all_extensions():
                    for var in extension_vars.values():
                        var.set(True)
                
                def select_none_extensions():
                    for var in extension_vars.values():
                        var.set(False)
                
                ttk.Button(button_frame, text="Select All", command=select_all_extensions, width=10).pack(side=tk.LEFT, padx=(0, 5))
                ttk.Button(button_frame, text="None", command=select_none_extensions, width=10).pack(side=tk.LEFT)
                
                # Create checkboxes for each extension
                for option in param['options']:
                    var = tk.BooleanVar(value=option.get('default_checked', False))
                    extension_vars[option['value']] = var
                    
                    # Format: "Executable (.exe)"
                    label_text = option['label']
                    
                    ttk.Checkbutton(param_container, text=label_text, 
                                   variable=var).pack(anchor=tk.W, padx=10, pady=1)
            
            elif param_type == 'multi_select_method':
                # Multi-select HTTP method parameter
                method_vars = {}
                param_widgets[param_name] = method_vars
                
                # Add Select All / None buttons
                button_frame = ttk.Frame(param_container)
                button_frame.pack(fill=tk.X, padx=10, pady=5)
                
                def select_all_methods():
                    for var in method_vars.values():
                        var.set(True)
                
                def select_none_methods():
                    for var in method_vars.values():
                        var.set(False)
                
                ttk.Button(button_frame, text="Select All", command=select_all_methods, width=10).pack(side=tk.LEFT, padx=(0, 5))
                ttk.Button(button_frame, text="None", command=select_none_methods, width=10).pack(side=tk.LEFT)
                
                # Create checkboxes for each method
                for option in param['options']:
                    var = tk.BooleanVar(value=option.get('default_checked', False))
                    method_vars[option['value']] = var
                    
                    # Format: "PUT - Upload/modify resources"
                    label_text = f"{option['label']}"
                    if option.get('description'):
                        label_text += f" - {option['description']}"
                    
                    ttk.Checkbutton(param_container, text=label_text, 
                                   variable=var).pack(anchor=tk.W, padx=10, pady=1)
            
            elif param_type == 'multi_select_country':
                # Multi-select country parameter with dropdown and two-panel layout
                # Region selector frame
                selector_frame = ttk.Frame(param_container)
                selector_frame.pack(fill=tk.X, padx=10, pady=5)
                
                ttk.Label(selector_frame, text="Region:", font=("TkDefaultFont", 9, "bold")).pack(side=tk.LEFT, padx=(0, 10))
                
                # Region dropdown
                region_var = tk.StringVar()
                
                # Group countries by region. A country may belong to MULTIPLE
                # groups: if it declares a "regions" list, it is placed under each
                # (e.g. China under "Asia" AND a custom group); otherwise it
                # falls back to its single "region" field. Selection state is
                # shared by country code across all groups (see selected_countries
                # below), so ticking a country under one group shows it ticked
                # under every group it belongs to.
                regions = {}
                for option in param['options']:
                    memberships = option.get('regions') or [option.get('region', 'Other')]
                    for region in memberships:
                        if region not in regions:
                            regions[region] = []
                        regions[region].append(option)
                
                # Dropdown groups are DATA-DRIVEN: the known geographic regions come
                # first in a preferred order, then any other groups found in the
                # template (e.g. a custom group) are appended alphabetically. This
                # means new groups can be added purely by tagging countries in the
                # template JSON, with no code change here.
                _preferred_order = ['Asia', 'Americas', 'Africa', 'Middle East', 'Europe', 'Oceania']
                region_list = [r for r in _preferred_order if r in regions]
                region_list += sorted(r for r in regions if r not in _preferred_order)
                region_var.set(region_list[0] if region_list else "")
                
                region_combo = ttk.Combobox(selector_frame, textvariable=region_var,
                                           values=region_list, state="readonly", width=20)
                region_combo.pack(side=tk.LEFT)
                
                # Country count label
                count_label = ttk.Label(selector_frame, text="", font=("TkDefaultFont", 8), foreground="#666666")
                count_label.pack(side=tk.LEFT, padx=(10, 0))
                
                # Select All / Clear All buttons for the currently displayed region.
                # Commands are wired after populate_region/update_selected_panel are
                # defined below (they operate on the current region's checkboxes).
                select_all_btn = ttk.Button(selector_frame, text="Select All")
                select_all_btn.pack(side=tk.LEFT, padx=(15, 0))
                clear_all_btn = ttk.Button(selector_frame, text="Clear All")
                clear_all_btn.pack(side=tk.LEFT, padx=(5, 0))
                
                # Two-panel layout
                panels_frame = ttk.Frame(param_container)
                panels_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
                
                # LEFT PANEL: Countries in selected region
                left_panel = ttk.LabelFrame(panels_frame, text="Countries in Selected Region")
                left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 5))
                
                # Scrollable canvas for left panel
                left_canvas = tk.Canvas(left_panel)
                left_scrollbar = ttk.Scrollbar(left_panel, orient=tk.VERTICAL, command=left_canvas.yview)
                left_content = ttk.Frame(left_canvas)
                
                left_content.bind(
                    "<Configure>",
                    lambda e: left_canvas.configure(scrollregion=left_canvas.bbox("all"))
                )
                
                left_canvas.create_window((0, 0), window=left_content, anchor="nw")
                left_canvas.configure(yscrollcommand=left_scrollbar.set)
                
                left_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
                left_scrollbar.pack(side=tk.RIGHT, fill=tk.Y, pady=5)
                
                # Enable mousewheel scrolling for left panel
                def on_left_mousewheel(event):
                    left_canvas.yview_scroll(int(-1*(event.delta/120)), "units")
                
                left_canvas.bind("<Enter>", lambda e: left_canvas.bind("<MouseWheel>", on_left_mousewheel))
                left_canvas.bind("<Leave>", lambda e: left_canvas.unbind("<MouseWheel>"))
                
                # RIGHT PANEL: Selected countries summary
                right_panel = ttk.LabelFrame(panels_frame, text="Selected Countries")
                right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=False, padx=(5, 0))
                right_panel.config(width=250)
                
                # Selected count label
                selected_count_label = ttk.Label(right_panel, text="0 selected", 
                                                font=("TkDefaultFont", 9, "bold"), foreground="#1976D2")
                selected_count_label.pack(pady=(5, 5))
                
                # Scrollable canvas for right panel
                right_canvas = tk.Canvas(right_panel, width=230)
                right_scrollbar = ttk.Scrollbar(right_panel, orient=tk.VERTICAL, command=right_canvas.yview)
                right_content = ttk.Frame(right_canvas)
                
                right_content.bind(
                    "<Configure>",
                    lambda e: right_canvas.configure(scrollregion=right_canvas.bbox("all"))
                )
                
                right_canvas.create_window((0, 0), window=right_content, anchor="nw")
                right_canvas.configure(yscrollcommand=right_scrollbar.set)
                
                right_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
                right_scrollbar.pack(side=tk.RIGHT, fill=tk.Y, pady=5)
                
                # Enable mousewheel scrolling for right panel
                def on_right_mousewheel(event):
                    right_canvas.yview_scroll(int(-1*(event.delta/120)), "units")
                
                right_canvas.bind("<Enter>", lambda e: right_canvas.bind("<MouseWheel>", on_right_mousewheel))
                right_canvas.bind("<Leave>", lambda e: right_canvas.unbind("<MouseWheel>"))
                
                # Global storage for selections across ALL regions
                selected_countries = {}  # {code: {'label': ..., 'region': ...}}
                
                # Store current region checkboxes
                current_checkboxes = {}
                
                def update_selected_panel():
                    """Update right panel showing all selected countries"""
                    # Clear existing items
                    for widget in right_content.winfo_children():
                        widget.destroy()
                    
                    # Update count
                    count = len(selected_countries)
                    selected_count_label.config(text=f"{count} selected")
                    
                    if not selected_countries:
                        ttk.Label(right_content, text="No countries selected",
                                 font=("TkDefaultFont", 8, "italic"), foreground="#666666").pack(padx=5, pady=20)
                        return
                    
                    # Show each selected country with remove button
                    for code in sorted(selected_countries.keys()):
                        country_info = selected_countries[code]
                        
                        # Create frame for this country
                        country_frame = ttk.Frame(right_content)
                        country_frame.pack(fill=tk.X, padx=5, pady=2)
                        
                        # Country label (name and code)
                        label_text = f"{country_info['label']} ({code})"
                        country_label = ttk.Label(country_frame, text=label_text, 
                                                 font=("TkDefaultFont", 8))
                        country_label.pack(side=tk.LEFT, fill=tk.X, expand=True)
                        
                        # Remove button
                        def make_remove_command(c):
                            def remove():
                                del selected_countries[c]
                                # Update checkbox if in current region
                                if c in current_checkboxes:
                                    current_checkboxes[c].set(False)
                                # Refresh right panel
                                update_selected_panel()
                            return remove
                        
                        remove_btn = ttk.Button(country_frame, text="✕", width=2,
                                               command=make_remove_command(code))
                        remove_btn.pack(side=tk.RIGHT)
                
                def populate_region(region_name):
                    """Populate left panel with countries in selected region"""
                    # Clear existing checkboxes
                    for widget in left_content.winfo_children():
                        widget.destroy()
                    current_checkboxes.clear()
                    
                    # Get countries for this region
                    region_countries = regions.get(region_name, [])
                    
                    # Update count label
                    count_label.config(text=f"({len(region_countries)} countries)")
                    
                    if not region_countries:
                        ttk.Label(left_content, text="No countries in this region",
                                 font=("TkDefaultFont", 8, "italic")).pack(padx=10, pady=20)
                        return
                    
                    # Add checkbox for each country
                    for country in region_countries:
                        code = country['value']
                        label = country['label']
                        
                        # Check if already selected
                        is_selected = code in selected_countries
                        
                        var = tk.BooleanVar(value=is_selected)
                        current_checkboxes[code] = var
                        
                        # Format: "China (CN)"
                        label_text = f"{label} ({code})"
                        
                        # Checkbox with change handler
                        def make_checkbox_handler(c, lbl, rgn):
                            def on_change():
                                if current_checkboxes[c].get():
                                    # Add to selected
                                    selected_countries[c] = {
                                        'label': lbl,
                                        'region': rgn
                                    }
                                else:
                                    # Remove from selected
                                    if c in selected_countries:
                                        del selected_countries[c]
                                # Update right panel
                                update_selected_panel()
                            return on_change
                        
                        cb = ttk.Checkbutton(left_content, text=label_text, variable=var,
                                            command=make_checkbox_handler(code, label, region_name))
                        cb.pack(anchor=tk.W, padx=10, pady=1)
                
                # Wire Select All / Clear All to act on the CURRENTLY displayed region.
                # Select All ticks and selects every country shown for the current
                # region; Clear All unticks and removes them. Selection state is
                # shared by code, so a country selected under another region is not
                # affected by clearing the displayed region (and vice versa).
                def select_all_displayed():
                    region_countries = regions.get(region_var.get(), [])
                    for country in region_countries:
                        code = country['value']
                        selected_countries[code] = {
                            'label': country['label'],
                            'region': region_var.get(),
                        }
                        if code in current_checkboxes:
                            current_checkboxes[code].set(True)
                    update_selected_panel()
                
                def clear_all_displayed():
                    region_countries = regions.get(region_var.get(), [])
                    for country in region_countries:
                        code = country['value']
                        if code in selected_countries:
                            del selected_countries[code]
                        if code in current_checkboxes:
                            current_checkboxes[code].set(False)
                    update_selected_panel()
                
                select_all_btn.config(command=select_all_displayed)
                clear_all_btn.config(command=clear_all_displayed)
                
                # Populate initial region
                if region_list:
                    populate_region(region_list[0])
                
                # Bind region change event
                region_combo.bind('<<ComboboxSelected>>', lambda e: populate_region(region_var.get()))
                
                # Initial update of selected panel
                update_selected_panel()
                
                # Store the selected_countries dict in param_widgets for collection
                param_widgets[param_name] = selected_countries
            
            elif param_type == 'multi_select_category':
                # Multi-select category parameter with group dropdown and two-panel layout
                # Category selector frame
                selector_frame = ttk.Frame(param_container)
                selector_frame.pack(fill=tk.X, padx=10, pady=5)
                
                ttk.Label(selector_frame, text="Category Group:", font=("TkDefaultFont", 9, "bold")).pack(side=tk.LEFT, padx=(0, 10))
                
                # Group dropdown
                group_var = tk.StringVar()
                
                # Group categories by category_group metadata
                groups = {}
                for option in param['options']:
                    group = option.get('category_group', 'Other')
                    if group not in groups:
                        groups[group] = []
                    groups[group].append(option)
                
                # Define group order
                group_list = ['Security Threats', 'Restricted Content', 'Productivity', 'Financial', 
                             'Business/Professional', 'Lifestyle']
                # Only include groups that have categories
                group_list = [g for g in group_list if g in groups]
                group_var.set(group_list[0] if group_list else "")
                
                group_combo = ttk.Combobox(selector_frame, textvariable=group_var,
                                          values=group_list, state="readonly", width=25)
                group_combo.pack(side=tk.LEFT)
                
                # Category count label
                count_label = ttk.Label(selector_frame, text="", font=("TkDefaultFont", 8), foreground="#666666")
                count_label.pack(side=tk.LEFT, padx=(10, 0))
                
                # Two-panel layout
                panels_frame = ttk.Frame(param_container)
                panels_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
                
                # LEFT PANEL: Categories in selected group
                left_panel = ttk.LabelFrame(panels_frame, text="Categories in Selected Group")
                left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 5))
                
                # Scrollable canvas for left panel
                left_canvas = tk.Canvas(left_panel)
                left_scrollbar = ttk.Scrollbar(left_panel, orient=tk.VERTICAL, command=left_canvas.yview)
                left_content = ttk.Frame(left_canvas)
                
                left_content.bind(
                    "<Configure>",
                    lambda e: left_canvas.configure(scrollregion=left_canvas.bbox("all"))
                )
                
                left_canvas.create_window((0, 0), window=left_content, anchor="nw")
                left_canvas.configure(yscrollcommand=left_scrollbar.set)
                
                left_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
                left_scrollbar.pack(side=tk.RIGHT, fill=tk.Y, pady=5)
                
                # Enable mousewheel scrolling for left panel
                def on_left_mousewheel(event):
                    left_canvas.yview_scroll(int(-1*(event.delta/120)), "units")
                
                left_canvas.bind("<Enter>", lambda e: left_canvas.bind("<MouseWheel>", on_left_mousewheel))
                left_canvas.bind("<Leave>", lambda e: left_canvas.unbind("<MouseWheel>"))
                
                # RIGHT PANEL: Selected categories summary
                right_panel = ttk.LabelFrame(panels_frame, text="Selected Categories")
                right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=False, padx=(5, 0))
                right_panel.config(width=250)
                
                # Selected count label
                selected_count_label = ttk.Label(right_panel, text="0 selected", 
                                                font=("TkDefaultFont", 9, "bold"), foreground="#1976D2")
                selected_count_label.pack(pady=(5, 5))
                
                # Scrollable canvas for right panel
                right_canvas = tk.Canvas(right_panel, width=230)
                right_scrollbar = ttk.Scrollbar(right_panel, orient=tk.VERTICAL, command=right_canvas.yview)
                right_content = ttk.Frame(right_canvas)
                
                right_content.bind(
                    "<Configure>",
                    lambda e: right_canvas.configure(scrollregion=right_canvas.bbox("all"))
                )
                
                right_canvas.create_window((0, 0), window=right_content, anchor="nw")
                right_canvas.configure(yscrollcommand=right_scrollbar.set)
                
                right_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
                right_scrollbar.pack(side=tk.RIGHT, fill=tk.Y, pady=5)
                
                # Enable mousewheel scrolling for right panel
                def on_right_mousewheel(event):
                    right_canvas.yview_scroll(int(-1*(event.delta/120)), "units")
                
                right_canvas.bind("<Enter>", lambda e: right_canvas.bind("<MouseWheel>", on_right_mousewheel))
                right_canvas.bind("<Leave>", lambda e: right_canvas.unbind("<MouseWheel>"))
                
                # Global storage for selections across ALL groups
                selected_categories = {}  # {category_value: {'label': ..., 'group': ...}}
                
                # Store current group checkboxes
                current_checkboxes = {}
                
                def update_selected_panel():
                    """Update right panel showing all selected categories"""
                    # Clear existing items
                    for widget in right_content.winfo_children():
                        widget.destroy()
                    
                    # Update count
                    count = len(selected_categories)
                    selected_count_label.config(text=f"{count} selected")
                    
                    if not selected_categories:
                        ttk.Label(right_content, text="No categories selected",
                                 font=("TkDefaultFont", 8, "italic"), foreground="#666666").pack(padx=5, pady=20)
                        return
                    
                    # Show each selected category with remove button
                    for cat_value in sorted(selected_categories.keys()):
                        cat_info = selected_categories[cat_value]
                        
                        # Create frame for this category
                        cat_frame = ttk.Frame(right_content)
                        cat_frame.pack(fill=tk.X, padx=5, pady=2)
                        
                        # Category label (just the name)
                        label_text = cat_info['label']
                        cat_label = ttk.Label(cat_frame, text=label_text, 
                                             font=("TkDefaultFont", 8))
                        cat_label.pack(side=tk.LEFT, fill=tk.X, expand=True)
                        
                        # Remove button
                        def make_remove_command(c):
                            def remove():
                                del selected_categories[c]
                                # Update checkbox if in current group
                                if c in current_checkboxes:
                                    current_checkboxes[c].set(False)
                                # Refresh right panel
                                update_selected_panel()
                            return remove
                        
                        remove_btn = ttk.Button(cat_frame, text="✕", width=2,
                                               command=make_remove_command(cat_value))
                        remove_btn.pack(side=tk.RIGHT)
                
                def populate_group(group_name):
                    """Populate left panel with categories in selected group"""
                    # Clear existing checkboxes
                    for widget in left_content.winfo_children():
                        widget.destroy()
                    current_checkboxes.clear()
                    
                    # Get categories for this group
                    group_categories = groups.get(group_name, [])
                    
                    # Update count label
                    count_label.config(text=f"({len(group_categories)} categories)")
                    
                    if not group_categories:
                        ttk.Label(left_content, text="No categories in this group",
                                 font=("TkDefaultFont", 8, "italic")).pack(padx=10, pady=20)
                        return
                    
                    # Add checkbox for each category
                    for category in group_categories:
                        cat_value = category['value']
                        label = category['label']
                        
                        # Check if already selected
                        is_selected = cat_value in selected_categories
                        
                        var = tk.BooleanVar(value=is_selected)
                        current_checkboxes[cat_value] = var
                        
                        # Checkbox with change handler
                        def make_checkbox_handler(cv, lbl, grp):
                            def on_change():
                                if current_checkboxes[cv].get():
                                    # Add to selected
                                    selected_categories[cv] = {
                                        'label': lbl,
                                        'group': grp
                                    }
                                else:
                                    # Remove from selected
                                    if cv in selected_categories:
                                        del selected_categories[cv]
                                # Update right panel
                                update_selected_panel()
                            return on_change
                        
                        cb = ttk.Checkbutton(left_content, text=label, variable=var,
                                            command=make_checkbox_handler(cat_value, label, group_name))
                        cb.pack(anchor=tk.W, padx=10, pady=1)
                    
                    # Add Select All / None buttons for the current group
                    button_frame = ttk.Frame(left_content)
                    button_frame.pack(fill=tk.X, padx=10, pady=5)
                    
                    def select_all_in_group():
                        for cat in group_categories:
                            cat_value = cat['value']
                            if cat_value in current_checkboxes:
                                current_checkboxes[cat_value].set(True)
                                selected_categories[cat_value] = {
                                    'label': cat['label'],
                                    'group': group_name
                                }
                        update_selected_panel()
                    
                    def select_none_in_group():
                        for cat in group_categories:
                            cat_value = cat['value']
                            if cat_value in current_checkboxes:
                                current_checkboxes[cat_value].set(False)
                                if cat_value in selected_categories:
                                    del selected_categories[cat_value]
                        update_selected_panel()
                    
                    ttk.Button(button_frame, text="Select All in Group", 
                              command=select_all_in_group, width=18).pack(side=tk.LEFT, padx=(0, 5))
                    ttk.Button(button_frame, text="None", 
                              command=select_none_in_group, width=10).pack(side=tk.LEFT)
                
                # Populate initial group
                if group_list:
                    populate_group(group_list[0])
                
                # Bind group change event
                group_combo.bind('<<ComboboxSelected>>', lambda e: populate_group(group_var.get()))
                
                # Initial update of selected panel (no pre-selections)
                update_selected_panel()
                
                # Store the selected_categories dict in param_widgets for collection
                param_widgets[param_name] = selected_categories
        
        # Buttons
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(fill=tk.X, pady=(10, 0))
        
        result = [None]
        
        def on_next():
            """Validate and collect parameters"""
            params = {}
            
            # Validate and collect each parameter
            for param in template.get('parameters', []):
                param_name = param['name']
                param_type = param['type']
                
                if param_type == 'radio':
                    params[param_name] = param_widgets[param_name].get()
                
                elif param_type == 'checkbox':
                    params[param_name] = param_widgets[param_name].get()
                
                elif param_type == 'text_input':
                    entry_widget = param_widgets[param_name]['entry']
                    value = param_widgets[param_name]['var'].get()
                    
                    # Check if text is greyed out (placeholder still shown)
                    # Only treat as empty if it's the placeholder AND greyed out
                    if value == param.get('placeholder', '') and entry_widget.cget('foreground') == 'grey':
                        value = ''
                    
                    # Validate required
                    if param.get('required') and not value:
                        messagebox.showerror("Validation Error", 
                            f"{param.get('label', param_name)} is required.")
                        return
                    
                    # Validate pattern if specified
                    if value and param.get('pattern'):
                        import re
                        if not re.match(param['pattern'], value):
                            error_msg = param.get('validation_message', f"Invalid format for {param_name}")
                            messagebox.showerror("Validation Error", error_msg)
                            return
                    
                    # Validate length
                    if value:
                        if param.get('min_length') and len(value) < param['min_length']:
                            messagebox.showerror("Validation Error",
                                f"{param.get('label', param_name)} must be at least {param['min_length']} characters.")
                            return
                        if param.get('max_length') and len(value) > param['max_length']:
                            messagebox.showerror("Validation Error",
                                f"{param.get('label', param_name)} must be no more than {param['max_length']} characters.")
                            return
                    
                    params[param_name] = value
                
                elif param_type == 'multi_select_port':
                    # Collect selected ports
                    port_vars = param_widgets[param_name]
                    selected = [port_val for port_val, var in port_vars.items() if var.get()]
                    
                    # Validate minimum selections
                    min_selections = param.get('min_selections', 1)
                    if len(selected) < min_selections:
                        messagebox.showerror("Validation Error",
                            f"Please select at least {min_selections} port(s).")
                        return
                    
                    params[param_name] = selected
                
                elif param_type == 'multi_select_protocol':
                    # Collect selected protocols
                    protocol_vars = param_widgets[param_name]
                    selected = [protocol_val for protocol_val, var in protocol_vars.items() if var.get()]
                    
                    # Validate minimum selections
                    min_selections = param.get('min_selections', 1)
                    if len(selected) < min_selections:
                        messagebox.showerror("Validation Error",
                            f"Please select at least {min_selections} protocol(s).")
                        return
                    
                    params[param_name] = selected
                
                elif param_type == 'multi_select_extension':
                    # Collect selected file extensions
                    extension_vars = param_widgets[param_name]
                    selected = [ext_val for ext_val, var in extension_vars.items() if var.get()]
                    
                    # Validate minimum selections
                    min_selections = param.get('min_selections', 1)
                    if len(selected) < min_selections:
                        messagebox.showerror("Validation Error",
                            f"Please select at least {min_selections} file extension(s).")
                        return
                    
                    params[param_name] = selected
                
                elif param_type == 'multi_select_method':
                    # Collect selected HTTP methods
                    method_vars = param_widgets[param_name]
                    selected = [method_val for method_val, var in method_vars.items() if var.get()]
                    
                    # Validate minimum selections
                    min_selections = param.get('min_selections', 1)
                    if len(selected) < min_selections:
                        messagebox.showerror("Validation Error",
                            f"Please select at least {min_selections} HTTP method(s).")
                        return
                    
                    params[param_name] = selected
                
                elif param_type == 'multi_select_country':
                    # Collect selected countries from the global selected_countries dict
                    # (not from country_vars which are just the current region checkboxes)
                    selected = list(param_widgets[param_name].keys())
                    
                    # Validate minimum selections
                    min_selections = param.get('min_selections', 1)
                    if len(selected) < min_selections:
                        messagebox.showerror("Validation Error",
                            f"Please select at least {min_selections} country/countries.")
                        return
                    
                    params[param_name] = selected
                
                elif param_type == 'multi_select_category':
                    # Collect selected categories from the global selected_categories dict
                    # (not from current_checkboxes which are just the current group checkboxes)
                    selected = list(param_widgets[param_name].keys())
                    
                    # Validate minimum selections
                    min_selections = param.get('min_selections', 1)
                    if len(selected) < min_selections:
                        messagebox.showerror("Validation Error",
                            f"Please select at least {min_selections} category/categories.")
                        return
                    
                    params[param_name] = selected
            
            result[0] = params
            dialog.destroy()
        
        ttk.Button(button_frame, text="Next >", command=on_next).pack(side=tk.RIGHT, padx=(5, 0))
        ttk.Button(button_frame, text="Cancel", command=dialog.destroy).pack(side=tk.RIGHT)
        
        dialog.wait_window()
        return result[0]
    
    def show_template_preview_dialog(self, template_id: str, parameters: dict):
        """Show preview and apply dialog for template
        
        Args:
            template_id: Template identifier
            parameters: Collected parameter values
        """
        template = self.template_manager.get_template(template_id)
        if not template:
            messagebox.showerror("Error", "Template not found.")
            return
        
        # Create application dialog for policy template
        dialog = tk.Toplevel(self.root)
        # Add icon to dialog title if available
        icon = template.get('icon', '')
        dialog_title = f"{icon} {template['name']}" if icon else template['name']
        dialog.title(dialog_title)
        dialog.geometry("700x500")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(True, True)
        
        # Center the dialog
        dialog.geometry("+%d+%d" % (self.root.winfo_rootx() + 150, self.root.winfo_rooty() + 100))
        
        # Main frame
        main_frame = ttk.Frame(dialog)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        # Title and description with icon
        title_text = f"{icon} {template['name']}" if icon else template['name']
        title_label = ttk.Label(main_frame, text=title_text, 
                               font=("TkDefaultFont", 12, "bold"))
        title_label.pack(pady=(0, 5))
        
        desc_label = ttk.Label(main_frame, text=template['description'], 
                              font=("TkDefaultFont", 9), wraplength=650)
        desc_label.pack(pady=(0, 15))
        
        # Test mode checkbox
        test_mode_var = tk.BooleanVar(value=False)
        test_mode_frame = ttk.Frame(main_frame)
        test_mode_frame.pack(fill=tk.X, pady=(0, 15))
        
        ttk.Checkbutton(test_mode_frame, text="Test Mode (use 'alert' action for all rules)",
                       variable=test_mode_var).pack(anchor=tk.W)
        ttk.Label(test_mode_frame, 
                 text="When enabled, all generated rules will use 'alert' action instead of their default actions.",
                 font=("TkDefaultFont", 8), foreground="#666666").pack(anchor=tk.W, padx=(20, 0))
        
        # Preview frame
        preview_frame = ttk.LabelFrame(main_frame, text="Rule Preview")
        preview_frame.pack(fill=tk.BOTH, expand=False, pady=(0, 15))
        
        preview_text = tk.Text(preview_frame, wrap=tk.NONE, font=("Consolas", 9), height=12)
        preview_scrollbar = ttk.Scrollbar(preview_frame, orient=tk.VERTICAL, command=preview_text.yview)
        preview_h_scrollbar = ttk.Scrollbar(preview_frame, orient=tk.HORIZONTAL, command=preview_text.xview)
        preview_text.configure(yscrollcommand=preview_scrollbar.set, xscrollcommand=preview_h_scrollbar.set)
        
        preview_text.grid(row=0, column=0, sticky="nsew")
        preview_scrollbar.grid(row=0, column=1, sticky="ns")
        preview_h_scrollbar.grid(row=1, column=0, sticky="ew")
        
        preview_frame.grid_rowconfigure(0, weight=1)
        preview_frame.grid_columnconfigure(0, weight=1)
        
        # SID entry frame
        sid_frame = ttk.Frame(main_frame)
        sid_frame.pack(fill=tk.X, pady=(0, 15))
        
        ttk.Label(sid_frame, text="Starting SID:").pack(side=tk.LEFT, padx=(0, 5))
        
        # Get suggested starting SID. Pass an anchor-aware suggester so computed
        # starting SIDs continue the user's manual sequence when a session
        # override anchor is active (falling back to the date-based scheme
        # otherwise). The Default Block template's predefined reserved SIDs are
        # NOT affected — the template manager returns those verbatim.
        existing_sids = {r.sid for r in self.rules 
                        if not getattr(r, 'is_comment', False) 
                        and not getattr(r, 'is_blank', False)}
        suggested_sid = self.template_manager.get_suggested_starting_sid(
            template, existing_sids,
            sid_suggester=lambda _sids: self.suggest_interactive_sid())
        
        sid_var = tk.StringVar(value=str(suggested_sid))
        sid_entry = ttk.Entry(sid_frame, textvariable=sid_var, width=10)
        sid_entry.pack(side=tk.LEFT, padx=(0, 10))
        
        ttk.Label(sid_frame, text=f"(Next available: {suggested_sid})", 
                 font=("TkDefaultFont", 8), foreground="#666666").pack(side=tk.LEFT)
        
        # Update preview function
        def update_preview():
            """Update preview based on test mode checkbox"""
            try:
                start_sid = int(sid_var.get())
                test_mode = test_mode_var.get()
                
                # Generate preview (use collected parameters)
                preview = self.template_manager.preview_rules(template_id, parameters, start_sid, test_mode)
                
                # Count rules to be generated (consider conditional rules and dual insertion)
                temp_rules = self.template_manager.apply_template(template_id, parameters, start_sid, test_mode)
                
                # Calculate rule count based on result type
                if isinstance(temp_rules, dict) and 'top_rules' in temp_rules:
                    # Dual insertion template
                    rule_count = len(temp_rules['top_rules']) + len(temp_rules['bottom_rules'])
                else:
                    # Standard template
                    rule_count = len(temp_rules)
                
                preview_text.config(state=tk.NORMAL)
                preview_text.delete(1.0, tk.END)
                preview_text.insert(tk.END, f"This will create {rule_count} rule(s):\n\n")
                preview_text.insert(tk.END, preview)
                
                # Add notes if available
                if template.get('notes'):
                    preview_text.insert(tk.END, f"\n\nNotes:\n{template['notes']}")
                
                preview_text.config(state=tk.DISABLED)
            except ValueError:
                preview_text.config(state=tk.NORMAL)
                preview_text.delete(1.0, tk.END)
                preview_text.insert(tk.END, "Invalid starting SID")
                preview_text.config(state=tk.DISABLED)
        
        # Initial preview
        update_preview()
        
        # Bind changes to update preview
        test_mode_var.trace_add('write', lambda *args: update_preview())
        sid_var.trace_add('write', lambda *args: update_preview())
        
        # Buttons
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(fill=tk.X)
        
        def on_apply():
            """Apply the template"""
            try:
                start_sid = int(sid_var.get())
                
                # Validate SID
                if not (SuricataConstants.SID_MIN <= start_sid <= SuricataConstants.SID_MAX):
                    messagebox.showerror("Error", 
                        f"Starting SID must be between {SuricataConstants.SID_MIN} and {SuricataConstants.SID_MAX}.")
                    return
                
                # Generate rules from template (use collected parameters)
                test_mode = test_mode_var.get()
                result = self.template_manager.apply_template(template_id, parameters, start_sid, test_mode)
                
                if not result:
                    messagebox.showerror("Error", "Failed to generate rules from template.")
                    return
                
                # Check if this is a dual insertion template
                if isinstance(result, dict) and 'top_rules' in result:
                    top_rules = result['top_rules']
                    bottom_rules = result['bottom_rules']
                    
                    if not top_rules and not bottom_rules:
                        messagebox.showerror("Error", "Failed to generate rules from template.")
                        return
                    
                    # Save undo state BEFORE making changes
                    self.save_undo_state()
                    
                    # Insert top rules at the beginning (after comments/blank lines)
                    if top_rules:
                        top_insert_position = self.find_first_rule_position()
                        
                        # Insert comment headers
                        comment1 = SuricataRule()
                        comment1.is_comment = True
                        comment1.comment_text = "# Silently allow TCP 3-way handshake to be setup by $HOME_NET clients"
                        self.rules.insert(top_insert_position, comment1)
                        
                        comment2 = SuricataRule()
                        comment2.is_comment = True
                        comment2.comment_text = "# Do not move this section, it's important that this be at the top of the entire firewall ruleset to reduce rule conflicts"
                        self.rules.insert(top_insert_position + 1, comment2)
                        
                        # Insert first 2 TCP handshake rules
                        self.rules.insert(top_insert_position + 2, top_rules[0])
                        self.rules.insert(top_insert_position + 3, top_rules[1])
                        
                        # Add blank line
                        blank1 = SuricataRule()
                        blank1.is_blank = True
                        self.rules.insert(top_insert_position + 4, blank1)
                        
                        # Add comment for JA3 rules
                        comment3 = SuricataRule()
                        comment3.is_comment = True
                        comment3.comment_text = "# Silently turn on JA3/S hash logging for all other tls alert rules (like sid:999991)"
                        self.rules.insert(top_insert_position + 5, comment3)
                        
                        # Insert remaining JA3 logging rules (rules 3 and 4)
                        self.rules.insert(top_insert_position + 6, top_rules[2])
                        self.rules.insert(top_insert_position + 7, top_rules[3])
                        
                        # Add comment indicating where user rules begin
                        comment4 = SuricataRule()
                        comment4.is_comment = True
                        comment4.comment_text = "# ---Insert user rules beginning here---"
                        self.rules.insert(top_insert_position + 8, comment4)
                        
                        # Add blank line after top rules section
                        blank2 = SuricataRule()
                        blank2.is_blank = True
                        self.rules.insert(top_insert_position + 9, blank2)
                    
                    # Insert bottom rules at the end
                    bottom_insert_position = len(self.rules)
                    for i, rule in enumerate(bottom_rules):
                        self.rules.insert(bottom_insert_position + i, rule)
                    
                    # If tracking enabled, create baseline snapshots for all template rules
                    if self.tracking_enabled:
                        from src.managers.revision_manager import RevisionManager
                        
                        # Build history filename
                        if self.current_file:
                            history_filename = self.current_file.replace('.suricata', '.history')
                            if not history_filename.endswith('.history'):
                                history_filename += '.history'
                        else:
                            # Use temporary filename for unsaved files
                            import tempfile
                            temp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'user_files')
                            if not os.path.exists(temp_dir):
                                temp_dir = tempfile.gettempdir()
                            history_filename = os.path.join(temp_dir, '_unsaved_.history')
                        
                        # Check if history file exists on disk
                        history_file_exists = os.path.exists(history_filename)
                        
                        # CRITICAL BUG FIX: Also check if baseline snapshots exist in pending_history
                        # This handles the case where tracking was enabled on a new file (snapshots in pending_history, not on disk)
                        has_pending_snapshots = any(
                            'rule_snapshot' in entry.get('details', {})
                            for entry in self.pending_history
                        )
                        
                        # Determine if we should create snapshot
                        if not history_file_exists and has_pending_snapshots:
                            # New file with baseline snapshots in pending_history - v2.0 mode
                            should_create_snapshot = True
                            revision_manager = RevisionManager(history_filename)
                        elif not history_file_exists:
                            # New file without baseline snapshots - will be v2.0 when created
                            should_create_snapshot = True
                            revision_manager = RevisionManager(history_filename)
                        else:
                            # Existing file - check format version on disk
                            revision_manager = RevisionManager(history_filename)
                            needs_upgrade, version = revision_manager.detect_format_and_upgrade_needed()
                            should_create_snapshot = not needs_upgrade
                        
                        # Only save snapshots if format is v2.0 (user accepted upgrade or new file)
                        if should_create_snapshot:
                            # Create baseline snapshots for all inserted rules (skip comments/blanks)
                            import datetime
                            timestamp = datetime.datetime.now().isoformat()
                            
                            all_template_rules = top_rules + bottom_rules
                            for rule in all_template_rules:
                                if not getattr(rule, 'is_comment', False) and not getattr(rule, 'is_blank', False):
                                    # Generate GUID for this template rule
                                    rule_guid = revision_manager.generate_rule_guid()
                                    self.rule_guids[rule.sid] = rule_guid
                                    
                                    # Save baseline snapshot for template rule (Rev 1)
                                    history_details = {
                                        'line': 0,  # Line number not meaningful for dual insertion
                                        'sid': rule.sid,
                                        'action': rule.action,
                                        'message': rule.message
                                    }
                                    
                                    # Create snapshot entry with GUID (deferred - stored in pending_history)
                                    snapshot_entry = revision_manager.save_change_with_snapshot(
                                        rule,
                                        'rule_added',
                                        history_details,
                                        self.get_version_number(),
                                        timestamp,
                                        rule_guid=rule_guid
                                    )
                                    
                                    # Add to pending_history (will be written on file save)
                                    self.pending_history.append(snapshot_entry)
                        else:
                            # Legacy v1.0 format - use regular history entry (pending until save)
                            total_rules = len(top_rules) + len(bottom_rules)
                            self.add_history_entry('template_applied', {
                                'template_name': template['name'],
                                'rule_count': total_rules,
                                'top_rules_count': len(top_rules),
                                'bottom_rules_count': len(bottom_rules),
                                'test_mode': test_mode,
                                'insertion_type': 'dual'
                            })
                    else:
                        # Tracking disabled - use regular history entry
                        total_rules = len(top_rules) + len(bottom_rules)
                        self.add_history_entry('template_applied', {
                            'template_name': template['name'],
                            'rule_count': total_rules,
                            'top_rules_count': len(top_rules),
                            'bottom_rules_count': len(bottom_rules),
                            'test_mode': test_mode,
                            'insertion_type': 'dual'
                        })
                    
                    # Update UI
                    self.refresh_table()
                    self.auto_detect_variables()
                    self.modified = True
                    self.update_status_bar()
                    
                    # Close dialog and show success
                    dialog.destroy()
                    
                    total_rules = len(top_rules) + len(bottom_rules)
                    rule_text = "rule" if total_rules == 1 else "rules"
                    test_text = " (Test Mode)" if test_mode else ""
                    messagebox.showinfo("Template Applied", 
                        f"Successfully added {total_rules} {rule_text} from template{test_text}.\n\n"
                        f"• {len(top_rules)} rules inserted at TOP of file\n"
                        f"• {len(bottom_rules)} rules inserted at BOTTOM of file\n\n"
                        "Use Ctrl+Z to undo if needed.")
                else:
                    # Standard single insertion
                    template_rules = result
                    
                    # Determine insertion point
                    insertion_point = template.get('insertion_point')
                    if insertion_point == 'end':
                        insert_position = len(self.rules)
                    else:
                        # Insert at current position or after selected rule
                        if self.selected_rule_index is not None:
                            insert_position = self.selected_rule_index + 1
                        else:
                            insert_position = len(self.rules)
                    
                    # Save undo state BEFORE making changes
                    self.save_undo_state()
                    
                    # Insert rules atomically
                    for i, rule in enumerate(template_rules):
                        self.rules.insert(insert_position + i, rule)
                    
                    # If tracking enabled, create baseline snapshots for all template rules
                    if self.tracking_enabled:
                        from src.managers.revision_manager import RevisionManager
                        
                        # Build history filename
                        if self.current_file:
                            history_filename = self.current_file.replace('.suricata', '.history')
                            if not history_filename.endswith('.history'):
                                history_filename += '.history'
                        else:
                            # Use temporary filename for unsaved files
                            import tempfile
                            temp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'user_files')
                            if not os.path.exists(temp_dir):
                                temp_dir = tempfile.gettempdir()
                            history_filename = os.path.join(temp_dir, '_unsaved_.history')
                        
                        # Check if history file exists on disk
                        history_file_exists = os.path.exists(history_filename)
                        
                        # CRITICAL BUG FIX: Also check if baseline snapshots exist in pending_history
                        # This handles the case where tracking was enabled on a new file (snapshots in pending_history, not on disk)
                        has_pending_snapshots = any(
                            'rule_snapshot' in entry.get('details', {})
                            for entry in self.pending_history
                        )
                        
                        # Determine if we should create snapshot
                        if not history_file_exists and has_pending_snapshots:
                            # New file with baseline snapshots in pending_history - v2.0 mode
                            should_create_snapshot = True
                            revision_manager = RevisionManager(history_filename)
                        elif not history_file_exists:
                            # New file without baseline snapshots - will be v2.0 when created
                            should_create_snapshot = True
                            revision_manager = RevisionManager(history_filename)
                        else:
                            # Existing file - check format version on disk
                            revision_manager = RevisionManager(history_filename)
                            needs_upgrade, version = revision_manager.detect_format_and_upgrade_needed()
                            should_create_snapshot = not needs_upgrade
                        
                        # Only save snapshots if format is v2.0 (user accepted upgrade or new file)
                        if should_create_snapshot:
                            # Create baseline snapshots for all inserted rules (skip comments/blanks)
                            import datetime
                            timestamp = datetime.datetime.now().isoformat()
                            
                            for rule in template_rules:
                                if not getattr(rule, 'is_comment', False) and not getattr(rule, 'is_blank', False):
                                    # Generate GUID for this template rule
                                    rule_guid = revision_manager.generate_rule_guid()
                                    self.rule_guids[rule.sid] = rule_guid
                                    
                                    # Save baseline snapshot for template rule (Rev 1)
                                    history_details = {
                                        'line': insert_position + 1,
                                        'sid': rule.sid,
                                        'action': rule.action,
                                        'message': rule.message
                                    }
                                    
                                    # Create snapshot entry with GUID (deferred - stored in pending_history)
                                    snapshot_entry = revision_manager.save_change_with_snapshot(
                                        rule,
                                        'rule_added',
                                        history_details,
                                        self.get_version_number(),
                                        timestamp,
                                        rule_guid=rule_guid
                                    )
                                    
                                    # Add to pending_history (will be written on file save)
                                    self.pending_history.append(snapshot_entry)
                        else:
                            # Legacy v1.0 format - use regular history entry (pending until save)
                            self.add_history_entry('template_applied', {
                                'template_name': template['name'],
                                'rule_count': len(template_rules),
                                'start_sid': template_rules[0].sid if template_rules else start_sid,
                                'end_sid': template_rules[-1].sid if template_rules else start_sid,
                                'test_mode': test_mode,
                                'insertion_point': insert_position + 1
                            })
                    else:
                        # Tracking disabled - use regular history entry
                        self.add_history_entry('template_applied', {
                            'template_name': template['name'],
                            'rule_count': len(template_rules),
                            'start_sid': template_rules[0].sid if template_rules else start_sid,
                            'end_sid': template_rules[-1].sid if template_rules else start_sid,
                            'test_mode': test_mode,
                            'insertion_point': insert_position + 1
                        })
                    
                    # Update UI
                    self.refresh_table()
                    self.auto_detect_variables()
                    self.modified = True
                    self.update_status_bar()
                    
                    # Close dialog and show success
                    dialog.destroy()
                    
                    rule_text = "rule" if len(template_rules) == 1 else "rules"
                    test_text = " (Test Mode)" if test_mode else ""
                    messagebox.showinfo("Template Applied", 
                        f"Successfully added {len(template_rules)} {rule_text} from template{test_text}.\n\n"
                        f"SID range: {template_rules[0].sid} - {template_rules[-1].sid}\n\n"
                        "Use Ctrl+Z to undo if needed.")
                
            except ValueError:
                messagebox.showerror("Error", "Starting SID must be a valid number.")
            except Exception as e:
                messagebox.showerror("Template Error", f"Failed to apply template:\n\n{str(e)}")
        
        ttk.Button(button_frame, text="Apply", command=on_apply).pack(side=tk.RIGHT, padx=(5, 0))
        ttk.Button(button_frame, text="Cancel", command=dialog.destroy).pack(side=tk.RIGHT)
    
    def show_history_upgrade_prompt(self, revision_manager):
        """Show upgrade prompt for legacy .history file"""
        
        rule_count = len([r for r in self.rules 
                         if not getattr(r, 'is_comment', False) 
                         and not getattr(r, 'is_blank', False)])
        
        response = messagebox.askyesno(
            "Upgrade Change Tracking",
            f"Enable rollback capability?\n\n"
            f"Your .history file uses an older format.\n"
            f"Upgrading will enable per-rule rollback for:\n\n"
            f"• {rule_count} current rules in this file\n"
            f"• Future rule modifications\n\n"
            f"Note: Past changes remain in history but\n"
            f"cannot be rolled back (no snapshots exist).\n\n"
            f"Upgrade now?"
        )
        
        if response:
            # Show progress bar if many rules
            if rule_count > 10000:
                self.upgrade_with_progress(revision_manager)
            else:
                success = revision_manager.upgrade_history_format(
                    self.rules, self.get_version_number()
                )
                if success:
                    # Load GUIDs from the upgraded history file
                    self.rule_guids = revision_manager.extract_rule_guids()
                    messagebox.showinfo("Success", 
                        f"{rule_count} rules upgraded with baseline snapshots.")
                else:
                    messagebox.showerror("Upgrade Failed",
                        "Failed to upgrade history file.\n\n"
                        "Your existing history remains intact.\n"
                        "You can try upgrading again later.")
    
    def upgrade_with_progress(self, revision_manager):
        """Upgrade history with progress bar for large rule sets"""
        rule_count = len([r for r in self.rules 
                         if not getattr(r, 'is_comment', False) 
                         and not getattr(r, 'is_blank', False)])
        
        # Create progress dialog
        progress_dialog = tk.Toplevel(self.root)
        progress_dialog.title("Creating Baseline Snapshots")
        progress_dialog.geometry("400x140")
        progress_dialog.transient(self.root)
        progress_dialog.grab_set()
        progress_dialog.resizable(False, False)
        
        # Center the progress dialog
        progress_dialog.geometry("+%d+%d" % (
            self.root.winfo_rootx() + 200,
            self.root.winfo_rooty() + 200
        ))
        
        # Progress frame
        progress_frame = ttk.Frame(progress_dialog)
        progress_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Status label
        status_label = ttk.Label(progress_frame, 
                                text=f"Processing: 0 / {rule_count} rules")
        status_label.pack(pady=(0, 10))
        
        # Progress bar
        progress_bar = ttk.Progressbar(progress_frame, mode='determinate', length=350)
        progress_bar.pack(pady=(0, 10))
        
        # Progress text label
        progress_text = ttk.Label(progress_frame, text="0%")
        progress_text.pack()
        
        # Force dialog to display
        progress_dialog.update()
        
        # Progress callback
        def progress_callback(current, total):
            progress = (current / total) * 100
            progress_bar['value'] = progress
            progress_text.config(text=f"{int(progress)}%")
            status_label.config(text=f"Processing: {current} / {total} rules")
            progress_dialog.update()
        
        # Perform upgrade
        success = revision_manager.upgrade_history_format(
            self.rules, 
            self.get_version_number(),
            progress_callback
        )
        
        # Close progress dialog
        progress_dialog.destroy()
        
        # Show result
        if success:
            # Load GUIDs from the upgraded history file
            self.rule_guids = revision_manager.extract_rule_guids()
            messagebox.showinfo("Success", 
                f"{rule_count} rules upgraded with baseline snapshots.")
        else:
            messagebox.showerror("Upgrade Failed",
                "Failed to upgrade history file.\n\n"
                "Your existing history remains intact.\n"
                "You can try upgrading again later.")
    
    def on_closing(self):
        """Handle application closing"""
        # Close guard: check for open MRG windows (filter out already-destroyed ones)
        if self._mrg_windows:
            live_windows = set()
            for win in self._mrg_windows:
                try:
                    if hasattr(win, '_window') and win._window.winfo_exists():
                        live_windows.add(win)
                except Exception:
                    pass
            self._mrg_windows = live_windows
            
            if self._mrg_windows:
                result = messagebox.askyesno(
                    "MRG Windows Open",
                    "MRG windows are still open. Close all windows?")
                if not result:
                    return
                for win in list(self._mrg_windows):
                    win.force_close()
                self._mrg_windows.clear()
        
        if self.modified and not self.ask_save_changes():
            return
        
        # Clean up temporary _unsaved_.history file if it exists
        try:
            import tempfile
            temp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'user_files')
            if not os.path.exists(temp_dir):
                temp_dir = tempfile.gettempdir()
            unsaved_history = os.path.join(temp_dir, '_unsaved_.history')
            
            if os.path.exists(unsaved_history):
                os.remove(unsaved_history)
        except (OSError, IOError):
            pass  # Cleanup is best-effort, don't raise errors
        
        self.root.destroy()
    
    def show_ai_assistant(self):
        """Open or bring to front the AI Rule Assistant panel."""
        if not HAS_BOTO3_AI:
            messagebox.showinfo(
                "AI Rule Assistant",
                "AI Rule Assistant requires boto3.\n\nInstall with: pip install boto3"
            )
            return
        
        if self.ai_panel is None:
            self.ai_panel = AIAssistantPanel(self)
        self.ai_panel.show()
    
    # ─── Managed Rule Group (MRG) Integration ─────────────────────────────

    def _receive_mrg_rules(self, parsed_rules, home_net=None, external_net=None):
        """Callback that receives rules from MRG window and injects into main editor.
        
        Converts ParsedRule objects to SuricataRule objects via SuricataRule.from_string(),
        replaces the main rule table, auto-detects variables, and sets untitled/modified state.
        
        Args:
            parsed_rules: List of ParsedRule objects from the MRG build.
            home_net: Optional $HOME_NET value (comma-separated CIDRs) from MRG config.
            external_net: Optional $EXTERNAL_NET value (comma-separated CIDRs) from MRG config.
        """
        if self.modified and not self.ask_save_changes():
            return
        
        from src.core.suricata_rule import SuricataRule
        suricata_rules = []
        for pr in parsed_rules:
            sr = SuricataRule.from_string(pr.raw)
            if sr:
                suricata_rules.append(sr)
        
        self.rules = suricata_rules
        self.current_file = None
        self.modified = True
        self.refresh_table()
        self.auto_detect_variables()

        # Overwrite $HOME_NET if provided by MRG
        if home_net:
            self.variables['$HOME_NET'] = {
                'definition': home_net,
                'description': 'Set by Managed Rule Group Generator'
            }
            # If $EXTERNAL_NET was not explicitly provided, auto-calculate as negation
            if not external_net:
                negated = self._negate_cidr_list(home_net)
                self.variables['$EXTERNAL_NET'] = {
                    'definition': negated,
                    'description': 'Auto-defined as negation of $HOME_NET'
                }

        # Overwrite $EXTERNAL_NET if explicitly provided by MRG
        if external_net:
            self.variables['$EXTERNAL_NET'] = {
                'definition': external_net,
                'description': 'Set by Managed Rule Group Generator'
            }

        # Refresh the variables tab
        self.refresh_variables_table()

        self.root.title("Suricata Rule Generator for AWS Network Firewall")
    
    def _open_mrg_new(self):
        """Open a new MRG configuration window (lazy import for startup performance)."""
        from src.mrg.mrg_window import MRGWindow
        window = MRGWindow(
            parent=self.root,
            session_manager=self.aws_session,
            send_to_editor_callback=self._receive_mrg_rules,
        )
        self._mrg_windows.add(window)
    
    def _open_mrg_file(self):
        """Open a file dialog for .mrg files and load the selected configuration."""
        filepath = filedialog.askopenfilename(
            title="Open MRG Configuration",
            filetypes=[("MRG Configuration", "*.mrg"), ("All Files", "*.*")],
        )
        if not filepath:
            return
        
        from src.mrg.mrg_window import MRGWindow
        window = MRGWindow(
            parent=self.root,
            session_manager=self.aws_session,
            send_to_editor_callback=self._receive_mrg_rules,
            mrg_filepath=filepath,
        )
        self._mrg_windows.add(window)
    
    def _browse_mrg_configs(self):
        """Open the browse deployed configurations dialog."""
        from src.mrg.gui.browse_configs_dialog import browse_deployed_configs
        browse_deployed_configs(
            parent=self.root,
            session_manager=self.aws_session,
        )
    
    def _full_mrg_teardown(self):
        """Remove ALL MRG infrastructure in a selected region."""
        from tkinter import simpledialog
        
        # Valid AWS regions that support Network Firewall
        valid_regions = [
            'us-east-1', 'us-east-2', 'us-west-1', 'us-west-2',
            'ca-central-1',
            'eu-central-1', 'eu-west-1', 'eu-west-2', 'eu-west-3', 'eu-north-1',
            'ap-northeast-1', 'ap-northeast-2', 'ap-northeast-3',
            'ap-southeast-1', 'ap-southeast-2', 'ap-south-1',
            'sa-east-1',
        ]
        
        region = simpledialog.askstring(
            "Full Teardown - Select Region",
            "Enter AWS region for teardown:\n\n"
            "Common regions: us-east-1, us-west-2, eu-west-1",
            initialvalue='us-east-1',
            parent=self.root)
        if not region or not region.strip():
            return
        region = region.strip()
        
        if region not in valid_regions:
            messagebox.showerror(
                "Invalid Region",
                "'{}' is not a valid AWS region.\n\n"
                "Valid regions:\n{}".format(region, ', '.join(valid_regions)),
                parent=self.root)
            return
        
        profile = self.aws_session.display_name
        msg = (
            "FULL TEARDOWN - Remove ALL Managed Rule Generator infrastructure?\n\n"
            "This will delete in region '{}':\n"
            "- Lambda function\n"
            "- IAM role and policy\n"
            "- All SNS subscriptions\n"
            "- Notification topic\n\n"
            "Profile: {}\n\n"
            "This action cannot be undone!".format(region, profile))
        
        if not messagebox.askyesno("Confirm Full Teardown", msg, icon='warning',
                                   parent=self.root):
            return
        
        delete_rgs = messagebox.askyesno(
            "Delete Rule Groups?",
            "Also delete all MRG-managed rule groups and backups?",
            parent=self.root)
        
        from src.mrg.gui.deploy_dialog import full_teardown
        success = full_teardown(
            self.root, self.aws_session, region,
            delete_rule_groups=delete_rgs, delete_backups=delete_rgs,
        )

        if success:
            messagebox.showinfo(
                "Teardown Complete",
                "All MRG infrastructure in '{}' has been removed.\n\n"
                "Note: Any .mrg configuration files previously deployed to this "
                "region will still show deployment metadata until they are "
                "re-opened in the MRG window and re-saved or re-deployed.".format(region),
                parent=self.root)
    
    def show_container_association_manager(self):
        """Open the Container Association Manager (Tools menu)."""
        if not self.container_association_manager:
            messagebox.showinfo(
                "boto3 Required",
                "Managing container associations requires boto3.\n\n"
                "Install with: pip install boto3\n\n"
                "See Help > AWS Setup for details.")
            return
        self.container_association_manager.start()

    def show_pcap_tester(self):
        """Open a file dialog to select rules and a PCAP file, then test."""
        from src.agent.pcap_tester import PcapTester
        from src.agent.models import PcapTestResult
        import threading

        # Build a string of all current rules (skip comments and blanks)
        rule_strings = []
        for rule in self.rules:
            if not getattr(rule, "is_comment", False) and not getattr(rule, "is_blank", False):
                rule_strings.append(rule.to_string())

        if not rule_strings:
            messagebox.showinfo("Test Rules with PCAP", "No rules to test. Add rules first.")
            return

        # Ask user to select a PCAP file
        pcap_path = filedialog.askopenfilename(
            title="Select PCAP File",
            filetypes=[
                ("PCAP files", "*.pcap *.pcapng"),
                ("All files", "*.*"),
            ],
        )
        if not pcap_path:
            return

        combined_rules = "\n".join(rule_strings)

        def _run():
            tester = PcapTester()
            result = tester.test_rule(combined_rules, pcap_path)
            self.root.after(0, lambda: self._show_pcap_results(result, pcap_path))

        threading.Thread(target=_run, daemon=True).start()
        self.update_status_bar("Testing rules with PCAP…")

    def _show_pcap_results(self, result, pcap_path):
        """Display PCAP test results in a dialog."""
        import os
        filename = os.path.basename(pcap_path)

        if result.error:
            if "not found" in result.error.lower():
                messagebox.showinfo(
                    "PCAP Test",
                    "PCAP testing requires Suricata to be installed.\n\n"
                    "Install with:\n"
                    "  brew install suricata (macOS)\n"
                    "  apt install suricata (Linux)"
                )
            else:
                messagebox.showerror("PCAP Test Error", result.error)
        elif result.triggered:
            details = f"File: {filename}\n"
            details += f"Alerts: {result.alert_count}\n\n"
            for alert in result.alerts[:20]:
                src = alert.get("src_ip", "?")
                dst = alert.get("dest_ip", "?")
                sig = alert.get("alert", {}).get("signature", "")
                details += f"  {src} → {dst}  {sig}\n"
            if result.alert_count > 20:
                details += f"\n  … and {result.alert_count - 20} more."
            messagebox.showinfo("PCAP Test Results", details)
        else:
            messagebox.showinfo(
                "PCAP Test Results",
                f"File: {filename}\n\nNo matches — no rules triggered on this PCAP file."
            )
        self.update_status_bar("PCAP test complete.")

    def run(self):
        """Start the application"""
        self.root.mainloop()

if __name__ == "__main__":
    app = SuricataRuleGenerator()
    app.run()
