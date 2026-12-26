"""Help > About SIG Types: what the SIG type labels mean on AWS Network Firewall.

SIGTYPE_HELP holds the dialog text as (tag, text) pairs so it can be tested without a
display; open_sigtype_help() builds the window (ui-conventions: resizable with minsize,
no transient(), buttons packed first, copy and mouse-wheel bindings, light/dark colors).
"""

from __future__ import annotations

import platform as _plat
import subprocess as _sp
import tkinter as tk
import webbrowser
from tkinter import font as tkfont
from tkinter import ttk

SURICATA_RULE_TYPES_URL = "https://docs.suricata.io/en/latest/rules/rule-types.html"


def _type_row(label, lines):
    """One row of the Types table: the label (bold monospace), then its text."""
    return [("type", "  " + label), ("body", " " * (13 - len(label)) + lines + "\n")]


SIGTYPE_HELP = [
    ("title", "SIG Types on AWS Network Firewall\n"),
    ("body", "\n"),
    ("body",
     "Each rule gets a signature type (SIG type) from its keywords. On AWS Network Firewall with\n"
     "strict rule order, every packet is checked against the rules in file order. The type never\n"
     "moves a rule up or down. It decides two things:\n"
     "  \u2022 When the rule can match a packet.\n"
     "  \u2022 What its action covers: only the packet it matched (packet scope) or the whole flow\n"
     "    (flow scope). A pass with flow scope ends inspection of the flow. A pass with packet\n"
     "    scope lets only that packet through.\n"),
    ("body", "\n"),
    ("section", "Types\n"),
]
SIGTYPE_HELP += _type_row(
    "IPONLY",
    "Checked on the first packet in each direction (the client's first packet and\n"
    "               the server's first reply). Flow scope. Addresses and ports only, or with\n"
    "               ip_proto, flowbits:set or threshold.")
SIGTYPE_HELP += _type_row(
    "LIKE_IPONLY",
    "An IP-only rule with a negated address, for example ![10.0.0.0/8]. Checked on\n"
    "               every packet. Flow scope.")
SIGTYPE_HELP += _type_row(
    "PDONLY",
    "app-layer-protocol, with no flow option other than to_server or to_client.\n"
    "               Checked on the first data packet in each direction. Flow scope.")
SIGTYPE_HELP += _type_row(
    "PKT",
    "Checked on every packet that fits its flow options. Packet scope. Rules on\n"
    "               ip, tcp, udp or icmp with a flow keyword, flowbits:isset or isnotset, or a\n"
    "               per-packet keyword such as flags, itype, icode, ttl, dsize or geoip; also\n"
    "               app-layer-protocol with flow:established.")
SIGTYPE_HELP += _type_row(
    "PKT_STREAM",
    "content with startswith or depth. Checked on packets with payload. Flow scope.")
SIGTYPE_HELP += _type_row(
    "STREAM",
    "content without a sticky buffer. Checked on packets with payload. Flow scope.")
SIGTYPE_HELP += _type_row(
    "APPLAYER",
    "An application protocol in the protocol field (tls, http, dns, ...) with no\n"
    "               sticky buffer or content, even with flow:established or flowbits. Checked on\n"
    "               every packet once the protocol is known. Flow scope.")
SIGTYPE_HELP += _type_row(
    "APP_TX",
    "Sticky buffers such as tls.sni, http.host or dns.query. Checked on the packet\n"
    "               that carries that data (TLS ClientHello, HTTP request, DNS query). Flow scope.")
SIGTYPE_HELP += _type_row(
    "DEONLY",
    "decode-event. Checked on packets with decoder events. Packet scope.")
SIGTYPE_HELP += [
    ("body", "\n"),
    ("section", "What this means for rule order\n"),
    ("body",
     "  \u2022 An IP-only drop acts on the client's first packet, before any application data exists,\n"
     "    so it blocks the flow wherever it sits relative to application-layer rules.\n"
     "  \u2022 A tcp drop with no 'established' flow option, or a geoip drop, matches the handshake\n"
     "    packets, so it also blocks before application-layer rules can match.\n"
     "  \u2022 On the packet that carries the application data, file order decides between packet\n"
     "    rules and application-layer rules.\n"
     "  \u2022 A packet-scope pass covers only the packets it matches. If another rule drops the\n"
     "    replies, the connection fails.\n"
     "  \u2022 Use Tools > Review Rule Groups to find rule pairs where type and order interact.\n"),
    ("body", "\n"),
    ("section", "AWS Network Firewall and the Suricata documentation\n"),
    ("body",
     "  These labels follow what AWS Network Firewall does, checked with live tests. Where that\n"
     "  differs from the Suricata documentation, the label follows AWS Network Firewall. Example:\n"
     "  the Suricata documentation says flow:established turns an application-protocol rule into\n"
     "  a packet rule. On AWS Network Firewall, pass tls ... (flow:established; ...) keeps flow\n"
     "  scope, so it is labeled APPLAYER.\n"),
    ("body", "\n"),
    ("body", "For the Suricata background, see:\n"),
    ("link", SURICATA_RULE_TYPES_URL + "\n"),
]


def sigtype_help_text():
    """The dialog text as plain text."""
    return "".join(text for _tag, text in SIGTYPE_HELP)


def _is_dark_mode():
    if _plat.system() == 'Darwin':
        try:
            r = _sp.run(['defaults', 'read', '-g', 'AppleInterfaceStyle'],
                        capture_output=True, text=True)
            return 'Dark' in r.stdout
        except Exception:
            pass
    return False


_LIGHT = {"bg": "#ffffff", "fg": "#1a1a1a", "section": "#1a1a1a", "type": "#1f3a93",
          "link": "#0645ad"}
_DARK = {"bg": "#1e1e1e", "fg": "#e6e6e6", "section": "#ffffff", "type": "#8ab4f8",
         "link": "#8ab4f8"}


def open_sigtype_help(root):
    """Open the About SIG Types window; returns the Toplevel."""
    colors = _DARK if _is_dark_mode() else _LIGHT
    dialog = tk.Toplevel(root)
    dialog.title("About Suricata SIG Types")
    dialog.geometry("760x640")
    dialog.minsize(620, 420)
    dialog.resizable(True, True)
    try:
        dialog.geometry("+%d+%d" % (root.winfo_rootx() + 100, root.winfo_rooty() + 50))
    except tk.TclError:
        pass

    main = ttk.Frame(dialog)
    main.pack(fill=tk.BOTH, expand=True, padx=16, pady=16)

    # Buttons first, at the bottom, so they stay visible at any size.
    buttons = ttk.Frame(main)
    buttons.pack(side=tk.BOTTOM, fill=tk.X, pady=(12, 0))
    ttk.Button(buttons, text="OK", command=dialog.destroy).pack(side=tk.RIGHT)

    text_frame = ttk.Frame(main)
    text_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True)
    # Monospace (the Types table is column-aligned), derived from the named font.
    mono = tkfont.nametofont("TkFixedFont").copy()
    mono.configure(size=9)
    mono_bold = mono.copy()
    mono_bold.configure(weight="bold")
    dialog._sigtype_fonts = (mono, mono_bold)  # keep references
    text = tk.Text(text_frame, wrap=tk.NONE, font=mono, bg=colors["bg"],
                   fg=colors["fg"], insertbackground=colors["fg"], relief=tk.FLAT,
                   padx=8, pady=8)
    yscroll = ttk.Scrollbar(text_frame, orient=tk.VERTICAL, command=text.yview)
    xscroll = ttk.Scrollbar(text_frame, orient=tk.HORIZONTAL, command=text.xview)
    text.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
    yscroll.pack(side=tk.RIGHT, fill=tk.Y)
    xscroll.pack(side=tk.BOTTOM, fill=tk.X)
    text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

    text.tag_configure("title", font=("TkDefaultFont", 14, "bold"), foreground=colors["section"])
    text.tag_configure("section", font=("TkDefaultFont", 11, "bold"), foreground=colors["section"],
                       spacing1=6)
    text.tag_configure("type", font=mono_bold, foreground=colors["type"])
    text.tag_configure("body", font=mono)
    text.tag_configure("link", foreground=colors["link"], underline=True)
    for tag, segment in SIGTYPE_HELP:
        text.insert(tk.END, segment, tag)

    text.tag_bind("link", "<Button-1>", lambda e: webbrowser.open(SURICATA_RULE_TYPES_URL))
    text.tag_bind("link", "<Enter>", lambda e: text.config(cursor="hand2"))
    text.tag_bind("link", "<Leave>", lambda e: text.config(cursor=""))
    text.config(state=tk.DISABLED)

    def copy_selection(event=None):
        try:
            sel = text.get(tk.SEL_FIRST, tk.SEL_LAST)
            dialog.clipboard_clear()
            dialog.clipboard_append(sel)
        except tk.TclError:
            pass
        return "break"

    def on_mousewheel(event):
        if event.num == 4:
            text.yview_scroll(-3, "units")
        elif event.num == 5:
            text.yview_scroll(3, "units")
        else:
            text.yview_scroll(int(-1 * (event.delta / 120)), "units")
        return "break"

    text.bind("<Control-c>", copy_selection)
    text.bind("<Command-c>", copy_selection)
    text.bind("<MouseWheel>", on_mousewheel)
    text.bind("<Button-4>", on_mousewheel)
    text.bind("<Button-5>", on_mousewheel)
    dialog.bind("<Escape>", lambda e: dialog.destroy())
    try:
        dialog.grab_set()
    except tk.TclError:
        pass
    text.focus_set()
    return dialog
