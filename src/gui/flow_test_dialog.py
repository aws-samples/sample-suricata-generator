"""
Test Flow dialog (Tools > Test Flow).

Collects one connection, prompts for undefined variables, runs the UI-free
Flow Tester engine (src/analysis/flow_tester.py) and shows the verdict, the
warnings, a per-packet flow diagram and the Matched Rules table.
"""

from __future__ import annotations

import ipaddress
import platform
import subprocess
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Dict, List, Optional

from src.analysis.flow_packets import (
    DEFAULT_DROP_ESTABLISHED_APP, DEFAULT_NONE, HTTP_METHODS, PROTOCOLS, TCP_PROTOCOLS,
    UDP_PROTOCOLS, TestConnection,
)
from src.analysis.flow_rules import find_undefined_variables
from src.analysis.flow_tester import DEFAULT_ACTION_LABELS, FlowTester

NOTE_TEXT = ("Simulates one connection against this rule group in strict order, with the variables "
             "shown in Rule Variables (or entered when prompted). Rules Test Flow can't evaluate "
             "(categories, fingerprints, IP set references, geoip) are listed in orange and treated "
             "as not matching.")

DEFAULT_PORTS = {
    "tcp": "443", "udp": "53", "ssh": "22", "smtp": "25", "ftp": "21", "imap": "143",
    "http2": "443", "ntp": "123", "dhcp": "67", "tftp": "69", "smb": "445", "dcerpc": "135",
    "krb5": "88", "ikev2": "500", "msn": "1863", "http": "80", "tls": "443", "dns": "53",
}

DEFAULT_ACTION_CHOICES = [DEFAULT_NONE, DEFAULT_DROP_ESTABLISHED_APP]


def _detect_dark_mode() -> bool:
    if platform.system() != "Darwin":
        return False
    try:
        result = subprocess.run(["defaults", "read", "-g", "AppleInterfaceStyle"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                universal_newlines=True)
        return "Dark" in result.stdout
    except Exception:
        return False


_LIGHT = {
    "pass": "#2E7D32", "drop": "#D32F2F", "reject": "#7B1FA2", "alert": "#1976D2",
    "final_bg": "#FFFF99", "unknown_fg": "#FF8800", "unknown_bg": "#FFF8E1",
    "canvas_bg": "#FFFFFF", "text": "#212121", "muted": "#9E9E9E", "note": "#666666",
    "warn": "#B26A00", "pure_ack": "#EF6C00", "highlight": "#FFF59D",
}
_DARK = {
    "pass": "#81C784", "drop": "#EF9A9A", "reject": "#CE93D8", "alert": "#90CAF9",
    "final_bg": "#4D4A00", "unknown_fg": "#FFB74D", "unknown_bg": "#3A2E17",
    "canvas_bg": "#1E1E1E", "text": "#E0E0E0", "muted": "#8A8A8A", "note": "#AAAAAA",
    "warn": "#FFB74D", "pure_ack": "#FFA726", "highlight": "#5A5500",
}


def open_test_flow_dialog(app):
    """Open the Test Flow dialog for the main application ``app``."""
    if not app.rules:
        messagebox.showinfo("Test Flow", "No rules to test against. Please add some rules first.")
        return None
    return TestFlowDialog(app)


def _bind_mousewheel(widget, scroll):
    def on_wheel(event):
        if getattr(event, "num", None) == 4:
            scroll(-3)
        elif getattr(event, "num", None) == 5:
            scroll(3)
        elif event.delta:
            scroll(int(-1 * (event.delta / 120)) or (-1 if event.delta > 0 else 1))
        return "break"
    widget.bind("<MouseWheel>", on_wheel)
    widget.bind("<Button-4>", on_wheel)
    widget.bind("<Button-5>", on_wheel)


class TestFlowDialog(object):
    """The Test Flow window. Prompted variable values live as long as it does."""
    __test__ = False

    def __init__(self, app):
        self.app = app
        self.colors = _DARK if _detect_dark_mode() else _LIGHT
        self.answers = {}  # type: Dict[str, str]
        self.result = None
        self.packet_lines = {}  # type: Dict[int, List[int]]

        root = app.root
        dialog = tk.Toplevel(root)
        self.dialog = dialog
        dialog.title("Test Flow Against Rules")
        dialog.geometry("1000x920")
        dialog.minsize(820, 640)
        dialog.resizable(True, True)
        try:
            dialog.geometry("+%d+%d" % (root.winfo_rootx() + 50, root.winfo_rooty() + 50))
        except tk.TclError:
            pass
        dialog.grab_set()

        # Buttons first, at the bottom, so they stay visible at any size.
        bottom = ttk.Frame(dialog)
        bottom.pack(side=tk.BOTTOM, fill=tk.X, padx=15, pady=(0, 12))
        ttk.Button(bottom, text="Close", command=dialog.destroy).pack(side=tk.RIGHT)

        main = ttk.Frame(dialog)
        main.pack(fill=tk.BOTH, expand=True, padx=15, pady=(12, 6))
        self._build_header(main)
        self._build_inputs(main)
        self._build_results(main)

    # ------------------------------------------------------------------
    def _build_header(self, main):
        from src.core.version import get_flow_tester_version
        ttk.Label(main, text="Test Flow Against Rules",
                  font=("TkDefaultFont", 12, "bold")).pack(pady=(0, 4))
        ttk.Label(main, text=NOTE_TEXT, font=("TkDefaultFont", 8, "italic"),
                  foreground=self.colors["note"], wraplength=900,
                  justify=tk.CENTER).pack(pady=(0, 2))
        ttk.Label(main, text="Flow Tester Version: %s" % get_flow_tester_version(),
                  font=("TkDefaultFont", 8), foreground=self.colors["muted"]).pack(pady=(0, 8))

    def _build_inputs(self, main):
        frame = ttk.LabelFrame(main, text="Flow Information")
        frame.pack(fill=tk.X, pady=(0, 8))
        fields = ttk.Frame(frame)
        fields.pack(fill=tk.X, padx=10, pady=(8, 4))

        self.src_ip = tk.StringVar(value="192.168.1.100")
        self.src_port = tk.StringVar(value="12345")
        self.dst_ip = tk.StringVar(value="8.8.8.8")
        self.dst_port = tk.StringVar(value="443")
        self.protocol = tk.StringVar(value="tcp")
        self.app_value = tk.StringVar(value="")
        self.method = tk.StringVar(value="GET")
        self.default_label = tk.StringVar(value=DEFAULT_ACTION_LABELS[DEFAULT_NONE])

        ttk.Label(fields, text="Source IP:").grid(row=0, column=0, sticky=tk.W, padx=5, pady=4)
        ttk.Entry(fields, textvariable=self.src_ip, width=20).grid(row=0, column=1, sticky=tk.W, padx=5)
        ttk.Label(fields, text="Source Port:").grid(row=0, column=2, sticky=tk.W, padx=(20, 5))
        self.src_port_entry = ttk.Entry(fields, textvariable=self.src_port, width=10)
        self.src_port_entry.grid(row=0, column=3, sticky=tk.W, padx=5)

        ttk.Label(fields, text="Dest IP:").grid(row=1, column=0, sticky=tk.W, padx=5, pady=4)
        ttk.Entry(fields, textvariable=self.dst_ip, width=20).grid(row=1, column=1, sticky=tk.W, padx=5)
        ttk.Label(fields, text="Dest Port:").grid(row=1, column=2, sticky=tk.W, padx=(20, 5))
        self.dst_port_entry = ttk.Entry(fields, textvariable=self.dst_port, width=10)
        self.dst_port_entry.grid(row=1, column=3, sticky=tk.W, padx=5)

        ttk.Label(fields, text="Protocol:").grid(row=2, column=0, sticky=tk.W, padx=5, pady=4)
        combo = ttk.Combobox(fields, textvariable=self.protocol, values=list(PROTOCOLS),
                             state="readonly", width=10)
        combo.grid(row=2, column=1, sticky=tk.W, padx=5)
        combo.bind("<<ComboboxSelected>>", self._on_protocol_change)
        self.app_label = ttk.Label(fields, text="URL/Domain:")
        self.app_entry = ttk.Entry(fields, textvariable=self.app_value, width=32)
        self.method_label = ttk.Label(fields, text="Method:")
        self.method_combo = ttk.Combobox(fields, textvariable=self.method, values=list(HTTP_METHODS),
                                         state="readonly", width=9)

        ttk.Label(fields, text="Default action:").grid(row=3, column=0, sticky=tk.W, padx=5, pady=4)
        ttk.Combobox(fields, textvariable=self.default_label, state="readonly", width=52,
                     values=[DEFAULT_ACTION_LABELS[c] for c in DEFAULT_ACTION_CHOICES]).grid(
            row=3, column=1, columnspan=4, sticky=tk.W, padx=5)

        self.test_button = ttk.Button(frame, text="Test Flow", command=self.run_test)
        self.test_button.pack(pady=(2, 8))

    def _build_results(self, main):
        c = self.colors
        frame = ttk.LabelFrame(main, text="Test Results")
        frame.pack(fill=tk.BOTH, expand=True)

        final = ttk.Frame(frame)
        final.pack(fill=tk.X, padx=8, pady=(6, 2))
        ttk.Label(final, text="Final result:", font=("TkDefaultFont", 10, "bold")).pack(
            side=tk.LEFT, anchor=tk.N, padx=(0, 6))
        self.final_label = ttk.Label(final, text="(not tested yet)", wraplength=820,
                                     justify=tk.LEFT, font=("TkDefaultFont", 10, "bold"))
        self.final_label.pack(side=tk.LEFT, fill=tk.X, expand=True)

        # Warnings, diagram and table share one paned window, so each divider can be dragged.
        # The warnings pane is only in the paned window while there are warnings.
        paned = ttk.PanedWindow(frame, orient=tk.VERTICAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        self.paned = paned

        warn_frame = ttk.Frame(paned)
        self.warn_frame = warn_frame
        self.warnings_text = tk.Text(warn_frame, height=4, wrap=tk.WORD, relief=tk.FLAT,
                                     font=("TkDefaultFont", 9), foreground=c["warn"],
                                     background=c["canvas_bg"])
        warn_scroll = ttk.Scrollbar(warn_frame, orient=tk.VERTICAL, command=self.warnings_text.yview)
        self.warnings_text.configure(yscrollcommand=warn_scroll.set, state=tk.DISABLED)
        self.warnings_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        warn_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.warnings_text.bind("<Control-c>", self._copy_warnings)
        self.warnings_text.bind("<Command-c>", self._copy_warnings)
        _bind_mousewheel(self.warnings_text,
                         lambda n: self.warnings_text.yview_scroll(n, "units"))

        diagram = ttk.Frame(paned)
        paned.add(diagram, weight=1)
        ttk.Label(diagram, text="Flow Diagram:", font=("TkDefaultFont", 10, "bold")).pack(
            anchor=tk.W, pady=(0, 3))
        canvas_frame = ttk.Frame(diagram)
        canvas_frame.pack(fill=tk.BOTH, expand=True)
        self.canvas = tk.Canvas(canvas_frame, height=250, bg=c["canvas_bg"], relief=tk.SUNKEN, bd=1,
                                highlightthickness=0)
        canvas_scroll = ttk.Scrollbar(canvas_frame, orient=tk.VERTICAL, command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=canvas_scroll.set)
        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        canvas_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        _bind_mousewheel(self.canvas, lambda n: self.canvas.yview_scroll(n, "units"))
        self.canvas.bind("<Motion>", self._on_canvas_motion)
        self.canvas.bind("<Leave>", lambda e: self._clear_hover())
        self.canvas.bind("<Configure>", lambda e: self._redraw())

        table = ttk.Frame(paned)
        paned.add(table, weight=2)
        ttk.Label(table, text="Matched Rules (file order):",
                  font=("TkDefaultFont", 10, "bold")).pack(anchor=tk.W, pady=(0, 3))
        container = ttk.Frame(table)
        container.pack(fill=tk.BOTH, expand=True)
        columns = ("Line", "Packets", "Effect", "Type", "Action", "Protocol", "Rule")
        tree = ttk.Treeview(container, columns=columns, show="headings", height=6)
        self.tree = tree
        headings = {"Rule": "Rule Details"}
        widths = {"Line": 55, "Packets": 70, "Effect": 360, "Type": 90, "Action": 65,
                  "Protocol": 70, "Rule": 420}
        for col in columns:
            tree.heading(col, text=headings.get(col, col))
            tree.column(col, width=widths[col], stretch=(col == "Rule"))
        tree.tag_configure("pass", foreground=c["pass"])
        tree.tag_configure("drop", foreground=c["drop"])
        tree.tag_configure("reject", foreground=c["reject"])
        tree.tag_configure("alert", foreground=c["alert"])
        tree.tag_configure("unknown", foreground=c["unknown_fg"], background=c["unknown_bg"])
        tree.tag_configure("final", background=c["final_bg"])
        vscroll = ttk.Scrollbar(container, orient=tk.VERTICAL, command=tree.yview)
        hscroll = ttk.Scrollbar(container, orient=tk.HORIZONTAL, command=tree.xview)
        tree.configure(yscrollcommand=vscroll.set, xscrollcommand=hscroll.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vscroll.grid(row=0, column=1, sticky="ns")
        hscroll.grid(row=1, column=0, sticky="ew")
        container.grid_rowconfigure(0, weight=1)
        container.grid_columnconfigure(0, weight=1)
        _bind_mousewheel(tree, lambda n: tree.yview_scroll(n, "units"))
        tree.bind("<Double-1>", self._on_double_click)

    # ------------------------------------------------------------------
    def _on_protocol_change(self, event=None):
        proto = self.protocol.get().lower()
        if proto in ("icmp", "ip"):
            self.src_port_entry.config(state="disabled")
            self.dst_port_entry.config(state="disabled")
        else:
            self.src_port_entry.config(state="normal")
            self.dst_port_entry.config(state="normal")
            if not self.src_port.get().strip():
                self.src_port.set("12345")
            if proto in DEFAULT_PORTS:
                self.dst_port.set(DEFAULT_PORTS[proto])
        if proto in ("http", "tls"):
            self.app_label.config(text="URL/Domain:")
            self.app_value.set("www.example.com/path" if proto == "http" else "www.example.com")
        elif proto == "dns":
            self.app_label.config(text="Query Name:")
            self.app_value.set("example.com")
        if proto in ("http", "tls", "dns"):
            self.app_label.grid(row=2, column=2, sticky=tk.W, padx=(20, 5))
            self.app_entry.grid(row=2, column=3, columnspan=2, sticky=tk.W, padx=5)
        else:
            self.app_label.grid_remove()
            self.app_entry.grid_remove()
            self.app_value.set("")
        if proto == "http":
            self.method_label.grid(row=2, column=5, sticky=tk.W, padx=(15, 5))
            self.method_combo.grid(row=2, column=6, sticky=tk.W, padx=5)
        else:
            self.method_label.grid_remove()
            self.method_combo.grid_remove()

    def _error(self, text):
        messagebox.showerror("Validation Error", text, parent=self.dialog)

    def _read_connection(self) -> Optional[TestConnection]:
        src_ip, dst_ip = self.src_ip.get().strip(), self.dst_ip.get().strip()
        if not src_ip or not dst_ip:
            self._error("Source and destination IP addresses are required.")
            return None
        try:
            ipaddress.ip_address(src_ip)
            ipaddress.ip_address(dst_ip)
        except ValueError as exc:
            self._error("Invalid IP address: %s" % exc)
            return None
        proto = self.protocol.get().lower()
        src_port = dst_port = None
        if proto in TCP_PROTOCOLS or proto in UDP_PROTOCOLS:
            ports = []
            for name, value in (("Source", self.src_port.get()), ("Destination", self.dst_port.get())):
                text = value.strip()
                if not text.isdigit() or not 1 <= int(text) <= 65535:
                    self._error("%s port must be a number between 1 and 65535." % name)
                    return None
                ports.append(int(text))
            src_port, dst_port = ports
        value = self.app_value.get().strip()
        if proto in ("http", "tls") and not value:
            self._error("%s protocol requires a URL/Domain. Please enter a domain like "
                        "'www.example.com' or 'www.example.com/path'." % proto.upper())
            return None
        label = self.default_label.get()
        default = next((k for k, v in DEFAULT_ACTION_LABELS.items() if v == label), DEFAULT_NONE)
        return TestConnection(src_ip, src_port, dst_ip, dst_port, proto, value,
                              http_method=self.method.get() or "GET", default_action=default)

    def _test_variables(self) -> Optional[dict]:
        """The file's variables plus prompted values; None if the user cancels."""
        variables = dict(self.app.variables or {})
        variables.update(self.answers)
        missing = find_undefined_variables(self.app.rules, variables)
        if missing:
            entered = self.app.get_variable_definitions(missing)
            try:
                if self.dialog.winfo_exists():
                    self.dialog.grab_set()
            except tk.TclError:
                pass
            if entered is None:
                return None
            for name, value in entered.items():
                if isinstance(value, dict):
                    value = value.get("definition", "")
                if name.startswith("$") and str(value).strip():
                    self.answers[name] = str(value).strip()
            variables.update(self.answers)
        return variables

    def run_test(self):
        conn = self._read_connection()
        if conn is None:
            return
        variables = self._test_variables()
        if variables is None:
            return
        self.test_button.state(["disabled"])
        self.dialog.config(cursor="watch")
        try:
            self.dialog.update_idletasks()
            tester = FlowTester(self.app.rules, variables, self.app.rule_analyzer)
            self.result = tester.run(conn)
            self._show_result()
        except Exception as exc:
            messagebox.showerror("Flow Test Error",
                                 "An error occurred during flow testing:\n\n%s\n\nPlease check "
                                 "your inputs and try again." % exc, parent=self.dialog)
        finally:
            try:
                self.test_button.state(["!disabled"])
                self.dialog.config(cursor="")
            except tk.TclError:
                pass

    # ------------------------------------------------------------------
    def _show_result(self):
        result, c = self.result, self.colors
        color = c["pass"] if result.verdict == "ALLOWED" else c["drop"]
        self.final_label.config(text=result.summary, foreground=color)

        self.warnings_text.config(state=tk.NORMAL)
        self.warnings_text.delete("1.0", tk.END)
        self.warnings_text.insert(tk.END, "\n".join("\u26a0 " + w for w in result.warnings))
        self.warnings_text.config(state=tk.DISABLED)
        self._show_warnings_pane(bool(result.warnings))

        tree = self.tree
        tree.delete(*tree.get_children())
        self.packet_lines = {}
        for packet in result.packets:
            self.packet_lines[packet.index] = [line for line, _eff in packet.hits]
        for hit in result.hits:
            effect = hit.effect
            if hit.could_change:
                effect += " \u00b7 could change the result"
            if hit.flowbits:
                effect += " \u00b7 " + ", ".join(hit.flowbits)
            tags = ["unknown"] if hit.effect.startswith("Not evaluated") else [hit.action]
            if hit.deciding:
                tags.append("final")
            tree.insert("", tk.END, values=(hit.line, ", ".join(str(p) for p in hit.packets), effect,
                                            hit.rule_type, hit.action.upper(), hit.protocol.upper(),
                                            hit.details), tags=tuple(tags))
        if result.decided_by_default:
            tree.insert("", tk.END, values=(
                "Default", str(result.decided_at), "Blocked", "", "DROP", "",
                "Default action: %s" % DEFAULT_ACTION_LABELS[result.default_action]),
                tags=("drop", "final"))
        if not tree.get_children():
            tree.insert("", tk.END, values=("", "", "", "", "", "", "No rules matched this flow"))
        self._redraw()

    def _show_warnings_pane(self, show):
        """Add the warnings pane above the diagram, or remove it when there are no warnings."""
        present = str(self.warn_frame) in [str(p) for p in self.paned.panes()]
        if show and not present:
            self.paned.insert(0, self.warn_frame, weight=0)
        elif not show and present:
            self.paned.forget(self.warn_frame)

    def _redraw(self):
        canvas, result, c = self.canvas, self.result, self.colors
        canvas.delete("all")
        if result is None:
            return
        width = max(canvas.winfo_width(), 760)
        left, right = 70, width - 330
        canvas.create_text(left, 16, text="Source %s" % result.src, anchor=tk.W,
                           font=("TkDefaultFont", 9, "bold"), fill=c["text"])
        canvas.create_text(right, 16, text="Destination %s" % result.dst, anchor=tk.E,
                           font=("TkDefaultFont", 9, "bold"), fill=c["text"])
        y = 52
        for packet in result.packets:
            tag = "pkt_%d" % packet.index
            dash = ()
            mark = ""
            if packet.status == "passed":
                color, mark = c["pass"], "\u2713 "
            elif packet.status == "blocked":
                reject = (result.action == "reject" and not result.decided_by_default)
                color, mark = (c["reject"] if reject else c["drop"]), "\u2717 "
            elif packet.status == "dropped (pure ACK)":
                color, mark = c["pure_ack"], "\u2717 "
            elif packet.status == "not inspected":
                color, dash = c["pass"], (2, 3)
            else:  # not sent
                color, dash = c["muted"], (5, 4)
            start, end = (left, right) if packet.to_server else (right, left)
            width_px = 3 if packet.deciding else 2
            canvas.create_text(20, y, text=str(packet.index), anchor=tk.W, fill=c["text"],
                               font=("TkDefaultFont", 9, "bold"), tags=(tag,))
            canvas.create_line(start, y, end, y, arrow=tk.LAST, width=width_px, fill=color,
                               dash=dash, tags=(tag, "arrow"))
            canvas.create_text((left + right) // 2, y - 10, text=packet.label, fill=color,
                               font=("TkDefaultFont", 9), tags=(tag,))
            status = mark + packet.decision
            if packet.deciding:
                status += "   \u25c0 here"
            canvas.create_text(right + 15, y, text=status, anchor=tk.W, fill=color,
                               font=("TkDefaultFont", 9, "bold" if packet.deciding else "normal"),
                               tags=(tag,))
            y += 40
        canvas.configure(scrollregion=(0, 0, width, y))

    def _on_canvas_motion(self, event):
        if self.result is None:
            return
        x, y = self.canvas.canvasx(event.x), self.canvas.canvasy(event.y)
        index = None
        for item in self.canvas.find_overlapping(x - 4, y - 6, x + 4, y + 6):
            for tag in self.canvas.gettags(item):
                if tag.startswith("pkt_"):
                    index = int(tag[4:])
        self._clear_hover()
        if index is None:
            return
        for item in self.canvas.find_withtag("pkt_%d" % index):
            if self.canvas.type(item) == "line":
                self.canvas.itemconfig(item, width=4)
        lines = set(self.packet_lines.get(index, []))
        rows = [row for row in self.tree.get_children()
                if str(self.tree.item(row, "values")[0]) in {str(n) for n in lines}]
        if self.result.decided_by_default and index == self.result.decided_at:
            rows += [row for row in self.tree.get_children()
                     if str(self.tree.item(row, "values")[0]) == "Default"]
        if rows:
            self.tree.selection_set(rows)
            self.tree.see(rows[0])

    def _clear_hover(self):
        if self.result is None:
            return
        deciding = {p.index for p in self.result.packets if p.deciding}
        for item in self.canvas.find_withtag("arrow"):
            tags = self.canvas.gettags(item)
            index = next((int(t[4:]) for t in tags if t.startswith("pkt_")), None)
            self.canvas.itemconfig(item, width=3 if index in deciding else 2)
        selection = self.tree.selection()
        if selection:
            self.tree.selection_remove(selection)

    def _copy_warnings(self, event=None):
        try:
            text = self.warnings_text.get(tk.SEL_FIRST, tk.SEL_LAST)
            self.dialog.clipboard_clear()
            self.dialog.clipboard_append(text)
        except tk.TclError:
            pass
        return "break"

    def _on_double_click(self, event):
        row = self.tree.identify_row(event.y)
        if not row:
            return
        values = self.tree.item(row, "values")
        try:
            line = int(values[0])
        except (ValueError, TypeError, IndexError):
            return
        self.dialog.destroy()
        main_tree = self.app.tree
        items = main_tree.get_children()
        if 0 <= line - 1 < len(items):
            target = items[line - 1]
            main_tree.selection_remove(main_tree.selection())
            main_tree.selection_set(target)
            main_tree.focus(target)
            main_tree.see(target)
            self.app.root.lift()
            self.app.root.focus_force()
