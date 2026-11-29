"""
peerchat.py - event-driven UDP peer-to-peer chat library.

The library has no terminal or GUI dependency. Create a PeerChat instance,
register event handlers, connect, and call its methods from your application.

This keeps the original protocol and encryption format for compatibility.
See the security note at the bottom before using it for anything sensitive.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional


DEFAULT_PORT = 50008
DEFAULT_BROADCAST_IP = "255.255.255.255"


# ---------------------------------------------------------------------------
# Encryption helpers (kept compatible with the original program)
# ---------------------------------------------------------------------------

def _derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    master_key = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt,
        iterations=600_000, dklen=64
    )
    return master_key[:32], master_key[32:]


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    stream = bytearray()
    counter = 0
    while len(stream) < length:
        stream.extend(hashlib.sha256(
            enc_key + nonce + counter.to_bytes(8, "big")
        ).digest())
        counter += 1
    return bytes(stream[:length])


def encrypt_with_password(message: str, password: str) -> str:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(password, salt)
    plaintext = message.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(
        mac_key, salt + nonce + ciphertext, hashlib.sha256
    ).digest()
    return base64.urlsafe_b64encode(
        salt + nonce + tag + ciphertext
    ).decode("ascii")


def decrypt_with_password(token: str, password: str) -> str:
    try:
        data = base64.urlsafe_b64decode(token.encode("ascii"))
    except Exception as exc:
        raise ValueError("Invalid encrypted message.") from exc

    if len(data) < 64:
        raise ValueError("Invalid encrypted message.")

    salt, nonce, tag, ciphertext = (
        data[:16], data[16:32], data[32:64], data[64:]
    )
    enc_key, mac_key = _derive_keys(password, salt)
    expected_tag = hmac.new(
        mac_key, salt + nonce + ciphertext, hashlib.sha256
    ).digest()

    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Wrong password or corrupted message.")

    stream = _keystream(enc_key, nonce, len(ciphertext))
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream))
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Decrypted data is not valid UTF-8.") from exc


def get_local_ip() -> str:
    """Return the LAN address selected by the system's default route."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Public data types
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Server:
    name: str
    checksum: str = ""


@dataclass
class ChatEvent:
    """An event delivered to a callback registered with PeerChat.on()."""
    type: str
    data: dict[str, Any] = field(default_factory=dict)


EventHandler = Callable[[ChatEvent], None]


# ---------------------------------------------------------------------------
# Main library class
# ---------------------------------------------------------------------------

class PeerChat:
    """
    Event-driven client for the original PeerChat UDP protocol.

    Common events:
        connected, disconnected, message, broadcast, whisper,
        server_discovered, password_request, password_request_accepted,
        password_request_declined, error, debug

    Callback handlers run on the networking thread. GUI applications should
    dispatch UI updates onto their GUI's main thread.
    """

    def __init__(
        self,
        username: str,
        *,
        port: int = DEFAULT_PORT,
        broadcast_ip: str = DEFAULT_BROADCAST_IP,
        on_event: Optional[EventHandler] = None,
        debug: bool = False,
    ):
        username = username.strip()
        if not username:
            raise ValueError("A username is required.")
        if "/" in username:
            raise ValueError("Usernames cannot contain '/'.")

        self.username = username
        self.port = port
        self.broadcast_ip = broadcast_ip
        self.debug = debug

        self.local_ip = get_local_ip()
        self.private_mode = False
        self.server_name: Optional[str] = None
        self.server_password: Optional[str] = None
        self.server_checksum: Optional[str] = None

        self._socket: Optional[socket.socket] = None
        self._stop_event = threading.Event()
        self._listener_thread: Optional[threading.Thread] = None
        self._pinger_thread: Optional[threading.Thread] = None
        self._send_lock = threading.Lock()
        self._handlers: dict[str, list[EventHandler]] = {}
        self._pending_request: Optional[dict[str, str]] = None
        self._pending_password_request: Optional[dict[str, str]] = None
        self._connected = False

        if on_event is not None:
            self.on("*", on_event)

    @property
    def connected(self) -> bool:
        return self._connected

    def on(self, event_type: str, callback: EventHandler) -> None:
        """Register a callback. Use '*' to receive every event."""
        if not callable(callback):
            raise TypeError("callback must be callable")
        self._handlers.setdefault(event_type, []).append(callback)

    def off(self, event_type: str, callback: EventHandler) -> None:
        """Remove a previously registered callback."""
        handlers = self._handlers.get(event_type, [])
        if callback in handlers:
            handlers.remove(callback)

    def _emit(self, event_type: str, **data: Any) -> None:
        event = ChatEvent(event_type, data)
        callbacks = (
            list(self._handlers.get(event_type, []))
            + list(self._handlers.get("*", []))
        )
        for callback in callbacks:
            try:
                callback(event)
            except Exception:
                # A UI callback must not be able to kill the network listener.
                pass

    # ------------------------------------------------------------------
    # Socket and discovery
    # ------------------------------------------------------------------

    def _create_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.bind(("0.0.0.0", self.port))
        except OSError:
            sock.close()
            raise
        sock.settimeout(0.25)
        return sock

    def discover_servers(self, timeout: float = 3.0) -> list[Server]:
        """
        Listen for private-server announcements and return discovered servers.

        Call this before connect_private(). The instance keeps the socket open
        so it can subsequently be used for the chat connection.
        """
        if self._connected:
            raise RuntimeError("Cannot scan while connected.")
        if timeout < 0:
            raise ValueError("timeout must be zero or greater.")

        if self._socket is None:
            self._socket = self._create_socket()

        found: dict[str, Server] = {
            "Default (no encryption)": Server("Default (no encryption)", ""),
            "Create server": Server("Create server", ""),
        }
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            try:
                data, _addr = self._socket.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError as exc:
                self._emit("error", error=exc)
                break

            try:
                message = data.decode("utf-8")
            except UnicodeDecodeError:
                continue

            if message.startswith("SRVPING/"):
                parts = message.split("/", 2)
                if len(parts) != 3:
                    continue
                name, checksum = parts[1], parts[2]
                if name not in found:
                    server = Server(name, checksum)
                    found[name] = server
                    self._emit("server_discovered", server=server)

        return list(found.values())

    def connect_public(self) -> None:
        """Connect to the unencrypted public chat."""
        self._start(private=False)
        self._send_raw(
            f"{self.username} joined the public chat"
        )
        self._emit("connected", username=self.username, mode="public")

    def create_private(self, server_name: str, password: str) -> None:
        """Create a private chat and begin announcing it on the LAN."""
        self._validate_server_name(server_name)
        if not password:
            raise ValueError("A server password is required.")
        checksum = encrypt_with_password("69420", password)
        self.server_name = server_name
        self.server_password = password
        self.server_checksum = checksum
        self._start(private=True)
        self._send_private(f"{self.username} joined {server_name}")
        self._emit(
            "connected", username=self.username, mode="private",
            server=server_name
        )

    def connect_private(self, server: Server, password: str) -> None:
        """Join a discovered private server using its password."""
        self._validate_server_name(server.name)
        if not password:
            raise ValueError("A server password is required.")
        if not server.checksum:
            raise ValueError("This server has no valid password checksum.")

        if decrypt_with_password(server.checksum, password) != "69420":
            raise ValueError("Incorrect server password.")

        self.server_name = server.name
        self.server_password = password
        self.server_checksum = server.checksum
        self._start(private=True)
        self._send_private(f"{self.username} joined {server.name}")
        self._emit(
            "connected", username=self.username, mode="private",
            server=server.name
        )

    @staticmethod
    def _validate_server_name(name: str) -> None:
        if not name or "/" in name:
            raise ValueError("Server names must be non-empty and cannot contain '/'.")

    def _start(self, *, private: bool) -> None:
        if self._connected:
            raise RuntimeError("Already connected. Disconnect first.")
        if self._socket is None:
            self._socket = self._create_socket()

        self.private_mode = private
        self._stop_event.clear()
        self._connected = True
        self._listener_thread = threading.Thread(
            target=self._listen, name="PeerChat-listener", daemon=True
        )
        self._listener_thread.start()

        if private:
            self._pinger_thread = threading.Thread(
                target=self._ping_servers,
                name="PeerChat-server-announcer",
                daemon=True,
            )
            self._pinger_thread.start()

    # ------------------------------------------------------------------
    # Sending messages
    # ------------------------------------------------------------------

    def _send_raw(self, message: str, address: Optional[tuple[str, int]] = None):
        if self._socket is None:
            raise RuntimeError("The chat socket is not open.")
        payload = message.encode("utf-8")
        target = address or (self.broadcast_ip, self.port)
        with self._send_lock:
            self._socket.sendto(payload, target)

    def _send_private(self, plaintext: str) -> None:
        if not self.server_name or self.server_password is None:
            raise RuntimeError("Not connected to a private server.")
        self._send_raw(
            self.server_name + encrypt_with_password(
                plaintext, self.server_password
            )
        )

    def send_message(self, message: str) -> None:
        """Send a normal chat message."""
        self._require_connection()
        if not message.strip():
            return
        if self.private_mode:
            self._send_private(f"[{self.username}]: {message}")
        else:
            self._send_raw(f"PUBCHAT/[{self.username}]: {message}")

    def send_broadcast(self, message: str) -> None:
        """Send a public broadcast visible to clients in either chat mode."""
        self._require_connection()
        self._send_raw(f"BROADCAST/{self.username}/{message}")

    def send_whisper(self, target_username: str, message: str) -> None:
        """
        Send a password-based whisper. The recipient uses their username
        as the decryption password, matching the original protocol.
        """
        self._require_connection()
        if not target_username or "/" in target_username or "/" in message:
            raise ValueError("Whisper target and message cannot contain '/'.")
        encrypted = encrypt_with_password(
            f"{self.username}/{message}", target_username
        )
        self._send_raw(f"WHISPER/{encrypted}")

    def send_raw(self, message: str) -> None:
        """Send a raw protocol payload (advanced use)."""
        self._require_connection()
        self._send_raw(message)

    def _require_connection(self) -> None:
        if not self._connected or self._socket is None:
            raise RuntimeError("Not connected.")

    # ------------------------------------------------------------------
    # Password request protocol
    # ------------------------------------------------------------------

    def request_password(self, server: Server, message: str) -> None:
        """
        Ask members of a private server to share its password.

        This sends the request only. A response is delivered as a
        'password_response' or 'password_request_declined' event. The
        requesting application can then handle the supplied response.
        """
        if self._connected:
            raise RuntimeError("Disconnect before requesting a server password.")
        self._validate_server_name(server.name)
        if "/" in self.username or "/" in message:
            raise ValueError("Username and request message cannot contain '/'.")
        if not self._socket:
            self._socket = self._create_socket()
        self._pending_request = {
            "server": server.name,
            "message": message,
        }
        self._start(private=False)
        self._send_raw(f"PSWDRQ/{self.username}/{server.name}/{message}")
        self._emit(
            "password_request_sent", server=server.name, message=message
        )

    def accept_password_request(self) -> None:
        """Send the current incoming request the private server password."""
        self._require_connection()
        if not self.private_mode or self.server_password is None:
            raise RuntimeError("Only a private-server member can accept requests.")
        request = self._pending_password_request
        if not request:
            raise RuntimeError("There is no pending password request.")

        encrypted = encrypt_with_password(
            self.server_password,
            request["username"] + request["message"]
        )
        self._send_raw(
            f"PSWDRP/{request['username']}/{encrypted}",
            (request["ip"], self.port),
        )
        self._pending_password_request = None
        self._emit("password_request_accepted", username=request["username"])

    def decline_password_request(self) -> None:
        """Decline the current incoming password request."""
        self._require_connection()
        request = self._pending_password_request
        if not request:
            raise RuntimeError("There is no pending password request.")
        self._send_raw(
            f"PSWDDC/{request['username']}/{self.server_name or ''}"
        )
        self._pending_password_request = None
        self._emit("password_request_declined", username=request["username"])

    @property
    def pending_password_request(self) -> Optional[dict[str, str]]:
        """A copy of the current incoming password request, if any."""
        return dict(self._pending_password_request) if self._pending_password_request else None

    # ------------------------------------------------------------------
    # Receiving messages
    # ------------------------------------------------------------------

    def _listen(self) -> None:
        while not self._stop_event.is_set():
            sock = self._socket
            if sock is None:
                break
            try:
                data, address = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError as exc:
                if not self._stop_event.is_set():
                    self._emit("error", error=exc)
                break

            try:
                message = data.decode("utf-8")
                self._handle_packet(message, address)
            except Exception as exc:
                self._emit("error", error=exc, source=address)

    def _handle_packet(self, message: str, address: tuple[str, int]) -> None:
        if message.startswith("SRVPING/"):
            return

        if message.startswith("BROADCAST/"):
            parts = message.split("/", 2)
            if len(parts) == 3:
                self._emit(
                    "broadcast", username=parts[1], message=parts[2],
                    address=address[0]
                )
            return

        if message.startswith("PSWDRQ/"):
            parts = message.split("/", 3)
            if len(parts) == 4 and self.private_mode and parts[2] == self.server_name:
                request = {
                    "username": parts[1],
                    "message": parts[3],
                    "ip": address[0],
                }
                self._pending_password_request = request
                self._emit("password_request", **request)
            return

        if message.startswith("PSWDRP/"):
            parts = message.split("/", 2)
            if len(parts) == 3 and self._pending_request:
                if parts[1] == self.username:
                    self._emit(
                        "password_response",
                        encrypted_password=parts[2],
                        server=self._pending_request["server"],
                        request_message=self._pending_request["message"],
                    )
            return

        if message.startswith("PSWDDC/"):
            parts = message.split("/", 2)
            if len(parts) == 3 and self._pending_request:
                if (parts[1] == self.username
                        and parts[2] == self._pending_request["server"]):
                    self._emit("password_request_declined", server=parts[2])
                    self._pending_request = None
            return

        if message.startswith("WHISPER/"):
            try:
                decoded = decrypt_with_password(message[len("WHISPER/"):], self.username)
                parts = decoded.split("/", 1)
                if len(parts) == 2:
                    self._emit(
                        "whisper", username=parts[0], message=parts[1],
                        address=address[0]
                    )
            except ValueError:
                if self.debug:
                    self._emit("debug", message="Received a whisper not intended for this user.")
            return

        if message.startswith("PUBCHAT/"):
            self._emit(
                "message", message=message[len("PUBCHAT/"):],
                mode="public", address=address[0]
            )
            return

        if self.private_mode and self.server_name and self.server_password:
            if message.startswith(self.server_name):
                token = message[len(self.server_name):]
                try:
                    plaintext = decrypt_with_password(token, self.server_password)
                    self._emit(
                        "message", message=plaintext,
                        mode="private", server=self.server_name,
                        address=address[0]
                    )
                except ValueError:
                    if self.debug:
                        self._emit("debug", message="Received an invalid private message.")
            elif self.debug:
                self._emit("debug", message="Received an unrecognised packet.")

    def _ping_servers(self) -> None:
        while not self._stop_event.wait(1.0):
            if not self.server_name or not self.server_checksum:
                continue
            try:
                self._send_raw(
                    f"SRVPING/{self.server_name}/{self.server_checksum}"
                )
            except OSError as exc:
                if not self._stop_event.is_set():
                    self._emit("error", error=exc)

    # ------------------------------------------------------------------
    # Lifecycle and settings
    # ------------------------------------------------------------------

    def set_debug(self, enabled: bool) -> None:
        self.debug = bool(enabled)
        self._emit("debug_changed", enabled=self.debug)

    def disconnect(self) -> None:
        """Announce departure, stop background threads and close the socket."""
        if not self._connected and self._socket is None:
            return

        was_connected = self._connected
        self._stop_event.set()

        if was_connected and self._socket is not None:
            try:
                if self.private_mode and self.server_name and self.server_password:
                    self._send_private(f"{self.username} left {self.server_name}")
                elif not self.private_mode:
                    self._send_raw(f"{self.username} left the public chat")
            except OSError:
                pass

        sock, self._socket = self._socket, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

        current = threading.current_thread()
        for thread in (self._listener_thread, self._pinger_thread):
            if thread and thread is not current and thread.is_alive():
                thread.join(timeout=1.0)

        self._listener_thread = None
        self._pinger_thread = None
        self._connected = False
        self.private_mode = False
        self._pending_password_request = None
        self._pending_request = None
        self._emit("disconnected")

    close = disconnect

    def __enter__(self) -> "PeerChat":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.disconnect()


__all__ = [
    "PeerChat", "Server", "ChatEvent",
    "encrypt_with_password", "decrypt_with_password", "get_local_ip",
]
