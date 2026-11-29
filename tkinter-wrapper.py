from __future__ import annotations

import queue
import threading
import tkinter as tk
from tkinter import font as tkfont, messagebox, ttk
from typing import Optional

from commands import CommandError, CommandRegistry
from cheetoChat import (
    ChatEvent,
    PeerChat,
    Server,
    decrypt_with_password,
)


class PeerChatGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("PeerChat")
        self.ui_scale = min(
            2.0,
            max(
                1.0,
                min(
                    root.winfo_screenwidth() / 1920,
                    root.winfo_screenheight() / 1080,
                ),
            ),
        )
        self._scale_named_fonts()
        self.root.geometry(
            f"{self._scaled(760)}x{self._scaled(560)}"
        )
        self.root.minsize(self._scaled(580), self._scaled(420))
        self._configure_dark_theme()

        self.chat: Optional[PeerChat] = None
        self.servers: dict[str, Server] = {}
        self.events: queue.Queue[ChatEvent] = queue.Queue()
        self.is_connected = False
        self.busy = False
        self.command_registry = CommandRegistry()

        self.command_registry.register(
            "help",
            self._show_help,
            description="List available slash commands",
            usage="/help",
        )

        self.username_var = tk.StringVar()
        self.mode_var = tk.StringVar(value="Public chat")
        self.server_var = tk.StringVar()
        self.server_name_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.request_message_var = tk.StringVar()

        self._build_ui()
        self._set_connected_ui(False)
        self.root.after(100, self._process_events)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------

    def _scaled(self, value: int) -> int:
        return round(value * self.ui_scale)

    def _scale_named_fonts(self):
        for name in (
            "TkDefaultFont",
            "TkTextFont",
            "TkFixedFont",
            "TkMenuFont",
            "TkHeadingFont",
            "TkCaptionFont",
            "TkSmallCaptionFont",
            "TkIconFont",
            "TkTooltipFont",
        ):
            try:
                font = tkfont.nametofont(name, root=self.root)
            except tk.TclError:
                continue
            size = int(font.cget("size"))
            font.configure(
                size=(1 if size > 0 else -1)
                * self._scaled(abs(size))
            )

    def _configure_dark_theme(self):
        background = "#181a1f"
        surface = "#23262d"
        surface_alt = "#2b2f38"
        border = "#3a3f4a"
        text = "#e6e8ec"
        muted = "#aab0ba"
        accent = "#4c8dff"
        accent_active = "#6a9fff"
        disabled = "#836262"

        self.root.configure(background=background)

        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(
            ".", background=surface, foreground=text, fieldbackground=surface_alt,
            bordercolor=border, lightcolor=border, darkcolor=border,
        )
        style.configure("TFrame", background=background)
        style.configure(
            "TLabelframe", background=background, foreground=text,
            bordercolor=border, borderwidth=1,
        )
        style.configure(
            "TLabelframe.Label", background=background, foreground=text,
            font=("TkDefaultFont", self._scaled(9), "bold"),
        )
        style.configure("TLabel", background=background, foreground=text)
        style.configure(
            "TEntry", fieldbackground=surface_alt, foreground=text,
            insertcolor=text, bordercolor=border,
        )
        style.map(
            "TEntry",
            fieldbackground=[
                ("disabled", surface),
                ("readonly", surface_alt),
                ("!disabled", surface_alt),
            ],
            foreground=[
                ("disabled", disabled),
                ("!disabled", text),
            ],
        )
        style.configure(
            "TCombobox", fieldbackground=surface_alt, foreground=text,
            background=surface_alt, arrowcolor=text, bordercolor=border,
            insertcolor=text,
        )
        style.map(
            "TCombobox",
            fieldbackground=[
                ("disabled", surface),
                ("readonly", surface_alt),
            ],
            foreground=[
                ("disabled", disabled),
                ("!disabled", text),
            ],
            selectbackground=[("readonly", accent)],
            selectforeground=[("readonly", text)],
        )
        self.root.option_add("*TCombobox*Listbox.background", surface_alt)
        self.root.option_add("*TCombobox*Listbox.foreground", text)
        self.root.option_add("*TCombobox*Listbox.selectBackground", accent)
        self.root.option_add("*TCombobox*Listbox.selectForeground", text)

        style.configure(
            "TButton", background=surface_alt, foreground=text,
            bordercolor=border, focuscolor=accent,
            padding=(self._scaled(10), self._scaled(5)),
        )
        style.map(
            "TButton",
            background=[
                ("disabled", surface),
                ("pressed", accent),
                ("active", accent_active),
            ],
            foreground=[
                ("disabled", disabled),
                ("!disabled", text),
            ],
            bordercolor=[
                ("active", accent_active),
                ("pressed", accent),
                ("!active", border),
            ],
        )
        style.configure(
            "TScrollbar", background=surface_alt, troughcolor=background,
            bordercolor=border, arrowcolor=text,
        )
        style.map(
            "TScrollbar",
            background=[
                ("pressed", accent),
                ("active", accent_active),
            ],
        )

        self._dark_colors = {
            "background": background,
            "surface": surface,
            "surface_alt": surface_alt,
            "text": text,
            "muted": muted,
        }

    def _build_ui(self):
        outer = ttk.Frame(self.root, padding=self._scaled(10))
        outer.pack(fill=tk.BOTH, expand=True)

        connection = ttk.LabelFrame(
            outer, text="Connection", padding=self._scaled(10)
        )
        connection.pack(fill=tk.X)

        ttk.Label(connection, text="Username").grid(row=0, column=0, sticky="w")
        self.username_entry = ttk.Entry(
            connection, textvariable=self.username_var, width=18
        )
        self.username_entry.grid(
            row=0, column=1, padx=(self._scaled(6), self._scaled(16)),
            sticky="ew"
        )

        ttk.Label(connection, text="Mode").grid(row=0, column=2, sticky="w")
        self.mode_combo = ttk.Combobox(
            connection,
            textvariable=self.mode_var,
            values=("Public chat", "Join private chat", "Create private chat"),
            state="readonly",
            width=20,
        )
        self.mode_combo.grid(
            row=0, column=3, padx=self._scaled(6), sticky="ew"
        )
        self.mode_combo.bind("<<ComboboxSelected>>", self._mode_changed)

        self.scan_button = ttk.Button(
            connection, text="Scan", command=self._scan_servers
        )
        self.scan_button.grid(row=0, column=4, padx=(self._scaled(8), 0))

        ttk.Label(connection, text="Private server").grid(
            row=1, column=0, sticky="w", pady=(self._scaled(10), 0)
        )
        self.server_combo = ttk.Combobox(
            connection, textvariable=self.server_var, state="readonly", width=28
        )
        self.server_combo.grid(
            row=1, column=1, columnspan=2,
            padx=(self._scaled(6), self._scaled(16)),
            pady=(self._scaled(10), 0), sticky="ew"
        )

        ttk.Label(connection, text="Server name").grid(
            row=1, column=3, sticky="w", pady=(self._scaled(10), 0)
        )
        self.server_name_entry = ttk.Entry(
            connection, textvariable=self.server_name_var, width=20
        )
        self.server_name_entry.grid(
            row=1, column=4, padx=(self._scaled(6), 0),
            pady=(self._scaled(10), 0), sticky="ew"
        )

        ttk.Label(connection, text="Password").grid(
            row=2, column=0, sticky="w", pady=(self._scaled(10), 0)
        )
        self.password_entry = ttk.Entry(
            connection, textvariable=self.password_var, show="*", width=22
        )
        self.password_entry.grid(
            row=2, column=1, padx=(self._scaled(6), self._scaled(16)),
            pady=(self._scaled(10), 0), sticky="ew"
        )

        ttk.Label(connection, text="Password request message").grid(
            row=2, column=2, columnspan=2, sticky="w",
            pady=(self._scaled(10), 0)
        )
        self.request_entry = ttk.Entry(
            connection, textvariable=self.request_message_var, width=24
        )
        self.request_entry.grid(
            row=2, column=4, padx=(self._scaled(6), 0),
            pady=(self._scaled(10), 0), sticky="ew"
        )

        self.connect_button = ttk.Button(
            connection, text="Connect", command=self._connect
        )
        self.connect_button.grid(
            row=3, column=0, pady=(self._scaled(12), 0), sticky="ew"
        )

        self.request_button = ttk.Button(
            connection, text="Request password", command=self._request_password
        )
        self.request_button.grid(
            row=3, column=1, columnspan=2,
            padx=(self._scaled(6), self._scaled(16)),
            pady=(self._scaled(12), 0), sticky="ew"
        )

        self.disconnect_button = ttk.Button(
            connection, text="Disconnect", command=self._disconnect
        )
        self.disconnect_button.grid(
            row=3, column=3, columnspan=2,
            padx=(self._scaled(6), 0), pady=(self._scaled(12), 0),
            sticky="ew"
        )

        for col in (1, 3, 4):
            connection.columnconfigure(col, weight=1)

        chat_frame = ttk.LabelFrame(
            outer, text="Messages", padding=self._scaled(8)
        )
        chat_frame.pack(
            fill=tk.BOTH, expand=True, pady=(self._scaled(10), 0)
        )

        text_frame = ttk.Frame(chat_frame)
        text_frame.pack(fill=tk.BOTH, expand=True)

        self.transcript = tk.Text(
            text_frame,
            wrap=tk.WORD,
            state=tk.DISABLED,
            height=16,
            padx=self._scaled(8),
            pady=self._scaled(8),
            background=self._dark_colors["surface_alt"],
            foreground=self._dark_colors["text"],
            insertbackground=self._dark_colors["text"],
            selectbackground=self._dark_colors["surface"],
            selectforeground=self._dark_colors["text"],
            highlightthickness=self._scaled(1),
            highlightbackground=self._dark_colors["surface"],
            highlightcolor="#4c8dff",
            relief=tk.FLAT,
            borderwidth=0,
        )
        scrollbar = ttk.Scrollbar(
            text_frame, orient=tk.VERTICAL, command=self.transcript.yview
        )
        self.transcript.configure(yscrollcommand=scrollbar.set)
        self.transcript.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        send_frame = ttk.Frame(chat_frame)
        send_frame.pack(fill=tk.X, pady=(self._scaled(8), 0))

        self.message_var = tk.StringVar()
        self.message_entry = ttk.Entry(
            send_frame, textvariable=self.message_var
        )
        self.message_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.message_entry.bind("<Return>", self._send_message)

        self.send_button = ttk.Button(
            send_frame, text="Send", command=self._send_message
        )
        self.send_button.pack(side=tk.LEFT, padx=(self._scaled(6), 0))

        status_frame = ttk.Frame(outer)
        status_frame.pack(fill=tk.X, pady=(self._scaled(8), 0))
        self.status_var = tk.StringVar(value="Not connected")
        ttk.Label(status_frame, textvariable=self.status_var).pack(side=tk.LEFT)

    # ------------------------------------------------------------------
    # Threading and events
    # ------------------------------------------------------------------

    def _run_background(self, description: str, function):
        if self.busy:
            return
        self.busy = True
        self.status_var.set(description)
        self._update_controls()

        def worker():
            try:
                function()
            except Exception as exc:
                self.events.put(ChatEvent("_operation_error", {
                    "description": description,
                    "error": exc,
                }))
            finally:
                self.events.put(ChatEvent("_operation_finished", {}))

        threading.Thread(target=worker, daemon=True).start()

    def _queue_chat_event(self, event: ChatEvent):
        self.events.put(event)

    def _process_events(self):
        try:
            while True:
                event = self.events.get_nowait()
                self._handle_event(event)
        except queue.Empty:
            pass
        self.root.after(100, self._process_events)

    def _handle_event(self, event: ChatEvent):
        data = event.data

        if event.type == "_operation_error":
            messagebox.showerror(
                data.get("description", "Operation failed"),
                str(data.get("error", "Unknown error")),
                parent=self.root,
            )
            self.status_var.set("Operation failed")
            return

        if event.type == "_operation_finished":
            self.busy = False
            if self.is_connected:
                self.status_var.set("Connected")
            elif self.status_var.get() not in ("Not connected", "Disconnected"):
                self.status_var.set("Not connected")
            self._update_controls()
            return

        if event.type == "connected":
            self.is_connected = True
            mode = data.get("mode", "chat")
            server = data.get("server")
            self.status_var.set(
                f"Connected to {server}" if server else f"Connected ({mode})"
            )
            self._append_system(
                f"Connected as {self.username_var.get().strip()}."
            )
            self._set_connected_ui(True)
            return

        if event.type == "disconnected":
            self.is_connected = False
            self.status_var.set("Disconnected")
            self._append_system("Disconnected.")
            self._set_connected_ui(False)
            return

        if event.type == "message":
            self._append(data.get("message", ""))
            return

        if event.type == "broadcast":
            self._append_system(
                f"BROADCAST from {data.get('username', '?')}: "
                f"{data.get('message', '')}"
            )
            return

        if event.type == "whisper":
            self._append_system(
                f"WHISPER from {data.get('username', '?')}: "
                f"{data.get('message', '')}"
            )
            return

        if event.type == "server_discovered":
            server = data["server"]
            self.servers[server.name] = server
            self._refresh_server_list()
            return

        if event.type == "password_request":
            username = data.get("username", "Unknown")
            message = data.get("message", "")
            accepted = messagebox.askyesno(
                "Password request",
                f"{username} ({data.get('ip', 'unknown IP')}) is requesting "
                f"the password for {self.chat.server_name if self.chat else 'your server'}.\n\n"
                f"Message: {message}\n\n"
                "Sharing the password gives this person access to the private chat. "
                "Only accept if you trust them.",
                parent=self.root,
            )
            if self.chat:
                action = (
                    self.chat.accept_password_request
                    if accepted else self.chat.decline_password_request
                )
                self._run_background("Responding to password request...", action)
            return

        if event.type == "password_response":
            self._handle_password_response(data)
            return

        if event.type == "password_request_declined":
            self._append_system("Your password request was declined.")
            messagebox.showinfo(
                "Request declined", "The server's members declined your request.",
                parent=self.root,
            )
            return

        if event.type == "password_request_sent":
            self._append_system(
                f"Password request sent for server '{data.get('server', '')}'."
            )
            return

        if event.type == "error":
            self._append_system(f"Network error: {data.get('error')}")
            return

    # ------------------------------------------------------------------
    # Connection actions
    # ------------------------------------------------------------------

    def _mode_changed(self, _event=None):
        self._update_controls()

    def _scan_servers(self):
        if self.is_connected:
            return
        username = self.username_var.get().strip()
        if not username:
            messagebox.showwarning("Username required", "Enter a username first.")
            return

        if self.chat is None:
            try:
                self.chat = PeerChat(username)
                self.chat.on("*", self._queue_chat_event)
            except Exception as exc:
                messagebox.showerror("Could not initialise chat", str(exc))
                return
        elif self.chat.username != username:
            messagebox.showwarning(
                "Username changed",
                "The username cannot be changed after scanning. Restart the GUI to use another username.",
            )
            return

        def scan():
            found = self.chat.discover_servers(timeout=3.0)
            self.events.put(ChatEvent("_servers_found", {"servers": found}))

        self._run_background("Scanning for servers...", scan)

    def _connect(self):
        if self.is_connected:
            return

        username = self.username_var.get().strip()
        if not username:
            messagebox.showwarning("Username required", "Enter a username.")
            return

        try:
            if self.chat is None:
                self.chat = PeerChat(username)
                self.chat.on("*", self._queue_chat_event)
            elif self.chat.username != username:
                raise ValueError(
                    "The username cannot be changed after the client has been created. "
                    "Restart the GUI to change it."
                )
        except Exception as exc:
            messagebox.showerror("Invalid connection details", str(exc))
            return

        mode = self.mode_var.get()
        password = self.password_var.get()

        if mode == "Public chat":
            self._run_background(
                "Connecting to public chat...", self.chat.connect_public
            )

        elif mode == "Create private chat":
            name = self.server_name_var.get().strip()
            if not name or not password:
                messagebox.showwarning(
                    "Missing details", "Enter a server name and password."
                )
                return
            self._run_background(
                "Creating private chat...",
                lambda: self.chat.create_private(name, password),
            )

        elif mode == "Join private chat":
            name = self.server_var.get()
            server = self.servers.get(name)
            if not server:
                messagebox.showwarning(
                    "Select a server", "Scan for servers and select one first."
                )
                return
            if not password:
                messagebox.showwarning(
                    "Password required", "Enter the server password."
                )
                return
            self._run_background(
                "Connecting to private chat...",
                lambda: self.chat.connect_private(server, password),
            )

    def _request_password(self):
        if self.is_connected:
            messagebox.showwarning(
                "Already connected", "Disconnect before requesting a password."
            )
            return

        username = self.username_var.get().strip()
        server = self.servers.get(self.server_var.get())
        if not username:
            messagebox.showwarning("Username required", "Enter a username.")
            return
        if not server:
            messagebox.showwarning(
                "Select a server", "Scan for servers and select one first."
            )
            return

        message = self.request_message_var.get().strip()
        if "/" in message:
            messagebox.showwarning(
                "Invalid message", "The request message cannot contain '/'."
            )
            return

        try:
            if self.chat is None:
                self.chat = PeerChat(username)
                self.chat.on("*", self._queue_chat_event)
            elif self.chat.username != username:
                raise ValueError("Restart the GUI to change the username.")
        except Exception as exc:
            messagebox.showerror("Could not initialise chat", str(exc))
            return

        self._run_background(
            "Sending password request...",
            lambda: self.chat.request_password(server, message),
        )

    def _handle_password_response(self, data: dict):
        if self.chat is None:
            return

        username = self.chat.username
        server_name = data.get("server", "")
        request_message = data.get("request_message", "")
        encrypted_password = data.get("encrypted_password", "")

        def finish_join():
            password = decrypt_with_password(
                encrypted_password, username + request_message
            )
            server = self.servers.get(server_name)
            if server is None:
                # The checksum was discovered during scanning and is needed
                # to verify the recovered password.
                raise RuntimeError(
                    "The server checksum is no longer available. Scan again."
                )
            self.chat.disconnect()
            self.chat.connect_private(server, password)
            self.root.after(0, lambda: self.password_var.set(password))

        self._run_background("Verifying received password...", finish_join)

    def _disconnect(self):
        if self.chat is None:
            return
        self._run_background("Disconnecting...", self.chat.disconnect)

    # ------------------------------------------------------------------
    # Chat actions and display
    # ------------------------------------------------------------------

    def _show_help(self, arguments: list[str]):
        if arguments:
            raise CommandError("Usage: /help")
        self._append_system(self.command_registry.format_help())

    def _send_message(self, _event=None):
        message = self.message_var.get()
        if not message.strip() or not self.is_connected or self.busy:
            return
        self.message_var.set("")
        try:
            if not self.command_registry.dispatch(message):
                if self.chat is None:
                    raise RuntimeError("The chat connection is not available.")
                self.chat.send_message(message)
        except Exception as exc:
            messagebox.showerror(
                "Could not process input", str(exc), parent=self.root
            )

    def _append(self, message: str):
        self.transcript.configure(state=tk.NORMAL)
        self.transcript.insert(tk.END, message + "\n")
        self.transcript.see(tk.END)
        self.transcript.configure(state=tk.DISABLED)

    def _append_system(self, message: str):
        self._append(f"-- {message}")

    def _refresh_server_list(self):
        names = list(self.servers)
        self.server_combo.configure(values=names)
        if names and self.server_var.get() not in self.servers:
            self.server_var.set(names[0])

    # ------------------------------------------------------------------
    # UI state and shutdown
    # ------------------------------------------------------------------

    def _set_connected_ui(self, connected: bool):
        self.is_connected = connected
        self._update_controls()

    def _update_controls(self):
        connected = self.is_connected
        busy = self.busy
        mode = self.mode_var.get()

        self.connect_button.configure(
            state=tk.DISABLED if connected or busy else tk.NORMAL
        )
        self.disconnect_button.configure(
            state=tk.NORMAL if connected and not busy else tk.DISABLED
        )
        self.scan_button.configure(
            state=tk.NORMAL if not connected and not busy else tk.DISABLED
        )
        self.request_button.configure(
            state=tk.NORMAL
            if not connected and not busy and mode == "Join private chat"
            else tk.DISABLED
        )
        self.send_button.configure(
            state=tk.NORMAL if connected and not busy else tk.DISABLED
        )
        self.message_entry.configure(
            state=tk.NORMAL if connected and not busy else tk.DISABLED
        )

        self.server_combo.configure(
            state="readonly"
            if not connected and not busy and mode == "Join private chat"
            else tk.DISABLED
        )
        self.server_name_entry.configure(
            state=tk.NORMAL
            if not connected and not busy and mode == "Create private chat"
            else tk.DISABLED
        )
        self.password_entry.configure(
            state=tk.NORMAL
            if not connected and not busy and mode in (
                "Join private chat", "Create private chat"
            )
            else tk.DISABLED
        )
        self.request_entry.configure(
            state=tk.NORMAL
            if not connected and not busy and mode == "Join private chat"
            else tk.DISABLED
        )
        self.username_entry.configure(
            state=tk.DISABLED if self.chat is not None else tk.NORMAL
        )
        self.mode_combo.configure(
            state="disabled" if connected or busy else "readonly"
        )

    def _on_close(self):
        if self.chat is not None:
            try:
                self.chat.disconnect()
            except Exception:
                pass
        self.root.destroy()


def main():
    root = tk.Tk()
    PeerChatGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()