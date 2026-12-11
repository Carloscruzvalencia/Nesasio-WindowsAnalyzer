import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest

BASE_APP = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if BASE_APP not in sys.path:
    sys.path.insert(0, BASE_APP)

import net_etw
import win_api


class TestNesasioMetricsLive(unittest.TestCase):
    def test_01_protected_windows_processes_and_services(self):
        procs, stats = win_api.get_system_processes_snapshot()
        self.assertGreater(len(procs), 25, "Debe enumerar todos los procesos activos del kernel")
        # Procesos protegidos/kernel obligatorios en Windows
        for must_have in ("system", "registry", "csrss", "services", "lsass", "svchost"):
            self.assertIn(must_have, procs, f"Falta proceso protegido de Windows: {must_have}")

        # System (PID 4) debe tener Handles y Disk I/O reales > 0 incluso sin OpenProcess
        sys_pid = procs["system"][0]
        h_cnt, _ram, _cpu, rd_b, wr_b = stats[sys_pid]
        self.assertGreater(h_cnt, 100, "System debe reportar Handles reales desde el kernel")
        self.assertGreater(rd_b + wr_b, 0, "System debe reportar E/S acumulada real desde el kernel")

        # Servicios Win32 + Drivers protegidos (0x3B)
        svcs = win_api.get_all_services()
        self.assertGreaterEqual(len(svcs), 250, "Debe enumerar servicios Windows + drivers protegidos")

        # Desglose de svchost por servicio
        by_pid = win_api.get_running_services_by_pid()
        mapped = sum(1 for spid in procs["svchost"] if spid in by_pid)
        self.assertGreater(mapped, 0, "Los svchost activos deben mapearse a sus servicios Windows")
        print(
            f"[OK] Procesos kernel: {sum(len(v) for v in procs.values())} ({len(procs)} nombres) | "
            f"Servicios+Drivers: {len(svcs)} | svchost mapeados: {mapped}/{len(procs['svchost'])}"
        )

    def test_02_live_disk_io_measurement(self):
        my_pid = os.getpid()
        _, stats_before = win_api.get_system_processes_snapshot()
        io_before = stats_before[my_pid][3] + stats_before[my_pid][4]

        # Escribir y leer 4 MB reales en disco temporal
        payload = os.urandom(1024 * 1024)
        fd, tmp = tempfile.mkstemp(prefix="nesasio_io_test_")
        try:
            with os.fdopen(fd, "wb") as f:
                for _ in range(4):
                    f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            with open(tmp, "rb") as f:
                while f.read(1024 * 1024):
                    pass
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

        _, stats_after = win_api.get_system_processes_snapshot()
        io_delta = (stats_after[my_pid][3] + stats_after[my_pid][4]) - io_before
        self.assertGreaterEqual(io_delta, 4 * 1024 * 1024, f"Delta de Disco E/S insuficiente: {io_delta}")
        print(f"[OK] Disco E/S real medido en PID {my_pid}: +{io_delta / (1024 * 1024):.2f} MB (esperado >= 4.00 MB)")

    def test_03_live_tcp_connection_detection(self):
        my_pid = os.getpid()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)

        received = []

        def _accept():
            conn, _ = srv.accept()
            try:
                data = b""
                while len(data) < 262144:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                received.append(len(data))
                time.sleep(0.4)
            finally:
                conn.close()

        t = threading.Thread(target=_accept, daemon=True)
        t.start()
        cli = socket.create_connection(("127.0.0.1", port), timeout=3)
        try:
            cli.sendall(b"X" * 262144)
            tcp_map = win_api.get_tcp_connections_by_pid()
            self.assertIn(my_pid, tcp_map, "La conexión TCP de prueba debe aparecer en get_tcp_connections_by_pid()")
            ep, st = tcp_map[my_pid]
            self.assertEqual(st, "ESTABLISHED")
            self.assertIn("127.0.0.1:", ep)
            print(f"[OK] Conexión TCP en vivo detectada en PID {my_pid}: {ep} ({st})")
        finally:
            cli.close()
            t.join(timeout=3)
            srv.close()
        self.assertEqual(received, [262144])

    def test_04_etw_packet_parser_tcp_udp_ipv4_ipv6(self):
        # Payloads binarios sintéticos idénticos a Microsoft-Windows-Kernel-Network
        ip4_dst = socket.inet_aton("142.250.184.14")
        ip4_src = socket.inet_aton("192.168.1.50")
        p_tcp4_send = struct.pack("<II", 4242, 65536) + ip4_dst + ip4_src + struct.pack(">HH", 443, 51234)
        p_udp4_recv = struct.pack("<II", 7777, 1350) + ip4_dst + ip4_src + struct.pack(">HH", 443, 58900)

        ip6_dst = socket.inet_pton(socket.AF_INET6, "2a00:1450:4003:80d::200e")
        ip6_src = socket.inet_pton(socket.AF_INET6, "fe80::1")
        p_udp6_recv = struct.pack("<II", 7777, 4096) + ip6_dst + ip6_src + struct.pack(">HH", 443, 49573)

        r1 = net_etw.parse_kernel_net_event(10, p_tcp4_send)
        self.assertEqual(r1, (4242, 65536, True, "142.250.184.14:443", "ESTABLISHED"))

        r2 = net_etw.parse_kernel_net_event(43, p_udp4_recv)
        self.assertEqual(r2, (7777, 1350, False, "142.250.184.14:443", "UDP/QUIC"))

        r3 = net_etw.parse_kernel_net_event(59, p_udp6_recv)
        self.assertEqual(r3, (7777, 4096, False, "[2a00:1450:4003:80d::200e]:443", "UDP/QUIC"))

        # Evento no-red debe devolver None
        self.assertIsNone(net_etw.parse_kernel_net_event(99, p_tcp4_send))
        print("[OK] Parser ETW verificado para TCPv4, UDPv4/QUIC y UDPv6/QUIC con aislamiento estricto por PID")

    def test_04b_net_usage_store_persistence(self):
        with tempfile.TemporaryDirectory(prefix="nesasio_hist_") as td:
            s1 = net_etw.NetUsageStore(td)
            s1.add_tx_rx("opera", 512 * 1024, 1024 * 1024)
            s1.flush(force=True)
            # Simular cierre y reapertura de la app
            s2 = net_etw.NetUsageStore(td)
            day_b, mon_b = s2.get_totals("opera")
            d_tx, d_rx = s2.get_today_tx_rx()
            self.assertEqual(day_b, 1536 * 1024)
            self.assertEqual(mon_b, 1536 * 1024)
            self.assertEqual((d_tx, d_rx), (512 * 1024, 1024 * 1024))
            print(f"[OK] Persistencia Red Hoy/Mes/Env/Rec verificada tras reinicio: {day_b} B (Env={d_tx}, Rec={d_rx})")

    def test_05_live_etw_capture_if_admin(self):
        if not win_api.is_admin():
            print("[INFO] Test ETW en vivo omitido (esta terminal no es Admin; Nesasio.bat se ejecuta elevado)")
            return
        mon = net_etw.EtwNetworkMonitor()
        self.assertTrue(mon.start(), "EtwNetworkMonitor debe iniciar correctamente como Administrador")
        try:
            my_pid = os.getpid()
            # Enviar tráfico UDP real por loopback
            u_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u_srv.bind(("127.0.0.1", 0))
            u_port = u_srv.getsockname()[1]
            u_cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for _ in range(32):
                u_cli.sendto(b"A" * 1024, ("127.0.0.1", u_port))
                u_srv.recvfrom(2048)
            u_cli.close()
            u_srv.close()
            time.sleep(1.5)
            totals, remotes = mon.snapshot()
            tx, rx = totals.get(my_pid, (0, 0))
            self.assertGreaterEqual(tx, 32768)
            self.assertGreaterEqual(rx, 32768)
            print(f"[OK] ETW Kernel en vivo capturó UDP real en PID {my_pid}: TX={tx} B, RX={rx} B, remote={remotes.get(my_pid)}")
        finally:
            mon.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
