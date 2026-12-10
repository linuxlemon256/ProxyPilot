from __future__ import annotations

import select
import socket
import socketserver
import threading

import paramiko


class _ForwardServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, transport, remote_address):
        self.transport = transport
        self.remote_address = remote_address
        super().__init__(address, _ForwardHandler)


class _ForwardHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        transport = self.server.transport
        if not transport.is_active():
            return
        try:
            channel = transport.open_channel(
                "direct-tcpip",
                self.server.remote_address,
                self.request.getpeername(),
                timeout=10,
            )
        except (OSError, paramiko.SSHException):
            return
        if channel is None:
            return

        client_open = True
        remote_open = True
        try:
            while client_open or remote_open:
                read_from = []
                if client_open:
                    read_from.append(self.request)
                if remote_open:
                    read_from.append(channel)
                readable, _, _ = select.select(read_from, [], [], 1.0)
                for source in readable:
                    try:
                        data = source.recv(32768)
                    except OSError:
                        data = b""
                    if not data:
                        if source is self.request:
                            client_open = False
                            try:
                                channel.shutdown_write()
                            except (OSError, EOFError):
                                remote_open = False
                        else:
                            remote_open = False
                            try:
                                self.request.shutdown(socket.SHUT_WR)
                            except OSError:
                                client_open = False
                        continue
                    try:
                        if source is self.request:
                            channel.sendall(data)
                        else:
                            self.request.sendall(data)
                    except (OSError, EOFError, paramiko.SSHException):
                        client_open = False
                        remote_open = False
                        break
        finally:
            channel.close()


class PasswordSshTunnel:
    """Password-authenticated SSH local forward with strict known_hosts checking."""

    def __init__(
        self,
        host: str,
        ssh_port: int,
        username: str,
        password: str,
        local_port: int,
        remote_host: str,
        remote_port: int,
        event_queue,
        bind_address: str = "",
    ) -> None:
        self.host = host
        self.ssh_port = ssh_port
        self.username = username
        self._password = password
        self.local_port = local_port
        self.remote_host = remote_host
        self.remote_port = remote_port
        self.event_queue = event_queue
        self.bind_address = str(bind_address or "").strip()
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._client: paramiko.SSHClient | None = None
        self._server: _ForwardServer | None = None
        self._server_thread: threading.Thread | None = None
        self._transport: paramiko.Transport | None = None

    @property
    def is_ready(self) -> bool:
        return self._ready_event.is_set() and self.is_alive

    @property
    def is_alive(self) -> bool:
        return self._thread.is_alive() and not self._stop_event.is_set()

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self._client:
            self._client.close()
        self._password = ""
        if self._thread.is_alive():
            self._thread.join(timeout=3)

    def _run(self) -> None:
        try:
            client = paramiko.SSHClient()
            client.load_system_host_keys()
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            self._client = client
            bound_sock = None
            if self.bind_address:
                bound_sock = socket.create_connection(
                    (self.host, self.ssh_port),
                    timeout=12,
                    source_address=(self.bind_address, 0),
                )
            client.connect(
                hostname=self.host,
                port=self.ssh_port,
                username=self.username,
                password=self._password,
                sock=bound_sock,
                allow_agent=False,
                look_for_keys=False,
                timeout=12,
                banner_timeout=12,
                auth_timeout=12,
            )
            self._password = ""
            transport = client.get_transport()
            if transport is None or not transport.is_active():
                raise RuntimeError("SSH connected but did not create an active transport.")
            transport.set_keepalive(30)
            self._transport = transport
            self._server = _ForwardServer(
                ("127.0.0.1", self.local_port),
                transport,
                (self.remote_host, self.remote_port),
            )
            self._server_thread = threading.Thread(
                target=self._server.serve_forever,
                kwargs={"poll_interval": 0.2},
                daemon=True,
            )
            self._server_thread.start()
            self._ready_event.set()
            self.event_queue.put(("ready", None, None))

            while not self._stop_event.wait(0.5):
                if not transport.is_active():
                    raise RuntimeError("The SSH connection was closed by the server.")
        except paramiko.ssh_exception.AuthenticationException:
            self.event_queue.put(("error", "err_password_auth_failed", {}))
        except paramiko.ssh_exception.BadHostKeyException:
            self.event_queue.put(("error", "err_host_key_changed", {}))
        except paramiko.ssh_exception.SSHException as exc:
            detail = str(exc)
            if "not found in known_hosts" in detail:
                self.event_queue.put(
                    (
                        "error",
                        "err_host_key_unknown",
                        {
                            "port": self.ssh_port,
                            "user": self.username,
                            "host": self.host,
                        },
                    )
                )
            else:
                self.event_queue.put(
                    ("error", "err_ssh_protocol", {"error": detail or "SSH protocol error."})
                )
        except OSError as exc:
            self.event_queue.put(("error", "err_network", {"error": str(exc)}))
        except Exception as exc:
            self.event_queue.put(("error", "err_tunnel", {"error": str(exc)}))
        finally:
            self._password = ""
            if self._server:
                self._server.server_close()
            if self._client:
                self._client.close()
            self.event_queue.put(("stopped", None, None))
