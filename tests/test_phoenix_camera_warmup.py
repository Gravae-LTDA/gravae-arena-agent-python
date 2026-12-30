"""Primeira foto da camera depois do boot: nunca gera aperto e nunca insiste."""
import ast
import hashlib
import http.server
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import camera_quality  # noqa: E402

SOURCE = ROOT / 'phoenix_daemon.py'
T0 = 1_800_000_000.0


def load(tmp):
    tree = ast.parse(SOURCE.read_text())
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'CameraPhotoWarmup')
    alerts = MagicMock()
    scope = {'os': os, 're': re, 'json': json, 'time': time, 'hashlib': hashlib,
             'log': MagicMock(), 'alerts': alerts, 'LOG_DIR': Path(tmp)}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[])), str(SOURCE), 'exec'), scope)
    return scope['CameraPhotoWarmup'], alerts


def monitor(host='10.0.0.1', mid='cam1', password='s%40nha', path='/Streaming/Channels/101', mode='start'):
    return {'mid': mid, 'mode': mode, 'host': host,
            'details': json.dumps({'auto_host': f'rtsp://admin:{password}@{host}:554{path}',
                                   'muser': 'admin', 'mpass': password})}


class Cam:
    """Camera de mentira: guarda todo pedido que recebe."""
    def __init__(self):
        self.uptime = 100
        self.channel = '102'
        self.calls = []
        self.error = None
        self.photo_status = 200
        self.passwords = []

    def client(self, host, user, password):
        self.passwords.append(password)
        return self

    def request(self, method, uri, **kw):
        self.calls.append((method, uri))
        if self.error:
            raise camera_quality.CameraError(self.error)
        if uri == '/ISAPI/System/status':
            return (200, f'<DeviceStatus><deviceUpTime>{int(self.uptime)}</deviceUpTime></DeviceStatus>')
        if uri.endswith('/tracks/103'):
            return (200, f'<SrcUrl>rtsp://localhost/ISAPI/Streaming/channels/{self.channel}</SrcUrl>')
        return (self.photo_status, 'jpg')

    @property
    def photos(self):
        return [u for _, u in self.calls if u.endswith('/picture')]


class Warmup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.W, self.alerts = load(self.tmp)
        self.cam = Cam()
        self.new()

    def new(self):
        self.w = self.W()
        self.w._client = self.cam.client

    def simulate(self, seconds, reboot_every=None, start=0, step=60):
        for t in range(start, start + seconds, step):
            self.cam.uptime = (t % reboot_every) if reboot_every else 100 + t
            self.w.check([monitor()], now=T0 + t)

    def test_uma_foto_por_boot(self):
        self.simulate(86400)
        self.assertEqual(self.cam.photos, ['/ISAPI/Streaming/channels/102/picture'])

    def test_nova_foto_depois_de_reiniciar(self):
        self.simulate(3600)
        for i, up in enumerate((5, 65, 125)):
            self.cam.uptime = up
            self.w.check([monitor()], now=T0 + 3600 + i * 60)
        self.assertEqual(len(self.cam.photos), 2)

    def test_dois_reinicios_seguidos_ganham_foto_cada(self):
        # Smash, 29/12/2026: reinicio 1 min depois de uma foto ficava sem a nova.
        self.w.check([monitor()], now=T0)
        for boot in (T0 + 45, T0 + 345):
            for t in range(15, 300, 60):
                self.cam.uptime = t
                self.w.check([monitor()], now=boot + t)
        self.assertEqual(len(self.cam.photos), 3)

    def test_espera_a_camera_estabilizar(self):
        self.cam.uptime = 20
        self.w.check([monitor()], now=T0)
        self.assertEqual(self.cam.photos, [])

    def test_so_faz_get_nunca_aperto(self):
        self.simulate(86400, reboot_every=700)
        self.assertEqual({m for m, _ in self.cam.calls}, {'GET'})
        self.assertFalse([u for _, u in self.cam.calls if 'IO' in u or 'ftp' in u.lower() or 'trigger' in u])

    def test_boot_loop_em_qualquer_ritmo_fica_no_teto_do_dia(self):
        for every in (50, 90, 130, 300, 700, 1300, 2000, 5000):
            with self.subTest(every=every):
                self.setUp()
                self.simulate(86400, reboot_every=every, step=30)
                self.assertLessEqual(len(self.cam.photos), self.W.MAX_PHOTOS_PER_DAY)

    def test_boot_loop_alerta_uma_vez_e_volta_quando_estabiliza(self):
        self.simulate(7200, reboot_every=300, step=30)
        loops = [c for c in self.alerts.add.call_args_list if c.args[0] == 'camera_reboot_loop']
        self.assertEqual(len(loops), 1)
        before = len(self.cam.photos)
        for t in range(0, 7200, 60):
            self.cam.uptime = t
            self.w.check([monitor()], now=T0 + 7200 + t)
        self.assertEqual(len(self.cam.photos), before + 1)

    def test_reiniciar_o_phoenix_nao_zera_as_travas(self):
        for t in range(0, 7200, 60):
            self.cam.uptime = 100 + t
            self.new()
            self.w.check([monitor()], now=T0 + t)
        self.assertEqual(len(self.cam.photos), 1)

    def test_senha_errada_tenta_uma_vez(self):
        self.cam.error = 'CAMERA_AUTH_FAILED'
        for t in range(0, 7200, 60):
            self.new()
            self.w.check([monitor()], now=T0 + t)
        self.assertEqual(len(self.cam.calls), 1)
        self.cam.error = None
        self.w.check([monitor(password='nova')], now=T0 + 7300)
        self.assertEqual(len(self.cam.photos), 1)

    def test_foto_falhando_respeita_intervalo_e_teto(self):
        self.cam.photo_status = 503
        self.simulate(3600)
        self.assertLessEqual(len(self.cam.photos), 6)
        self.simulate(82800, start=3600)
        self.assertLessEqual(len(self.cam.photos), 6)

    def test_camera_fora_do_ar_nao_conta(self):
        self.cam.error = 'CAMERA_UNREACHABLE'
        self.simulate(600)
        self.cam.error = None
        self.simulate(120, start=600)
        self.assertEqual(len(self.cam.photos), 1)

    def test_deriva_de_relogio_nao_e_reboot(self):
        for t in range(0, 40 * 86400, 600):
            self.cam.uptime = 100 + t * 1.0001
            self.w.check([monitor()], now=T0 + t)
        self.assertEqual(len(self.cam.photos), 1)

    def test_ignora_outra_marca_parado_e_repete_host(self):
        self.w.check([monitor(path='/cam/realmonitor'), monitor(mode='stop')], now=T0)
        self.assertEqual(self.cam.calls, [])
        self.w.check([monitor(), monitor(mid='cam1b')], now=T0)
        self.assertEqual(len(self.cam.photos), 1)
        self.assertEqual(self.cam.passwords, ['s@nha'])

    def test_camera_sem_isapi_fica_um_dia_em_paz(self):
        self.cam.request = lambda m, u, **k: (self.cam.calls.append((m, u)), (404, ''))[1]
        self.simulate(86000)
        self.assertEqual(len(self.cam.calls), 1)

    def test_canal_desconhecido_usa_101(self):
        self.cam.channel = '999'
        self.w.check([monitor()], now=T0)
        self.assertEqual(self.cam.photos, ['/ISAPI/Streaming/channels/101/picture'])

    def test_estado_nao_guarda_senha(self):
        self.simulate(120)
        text = (Path(self.tmp) / 'camera_warmup.json').read_text()
        self.assertNotIn('nha', text)

    def test_estado_corrompido_nao_derruba(self):
        (Path(self.tmp) / 'camera_warmup.json').write_text('[1,')
        self.new()
        self.w.check([monitor()], now=T0)
        self.assertEqual(len(self.cam.photos), 1)

    def test_http_de_verdade_com_senha_errada_manda_senha_uma_vez(self):
        sent = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.headers.get('Authorization'):
                    sent.append(self.path)
                self.send_response(401)
                self.send_header('WWW-Authenticate', 'Digest qop="auth", realm="IP Camera", nonce="x"')
                self.send_header('Content-Length', '0')
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(('127.0.0.1', 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.w._client = lambda h, u, p: camera_quality.CameraHttp('127.0.0.1', u, p, port=srv.server_port, timeout=3)
        for t in range(0, 600, 60):
            self.w.check([monitor()], now=T0 + t)
        srv.shutdown()
        srv.server_close()
        self.assertEqual(len(sent), 1)


if __name__ == '__main__':
    unittest.main()
