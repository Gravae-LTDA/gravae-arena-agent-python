"""camera_quality: digest de uma tentativa, Hikvision/Intelbras falsas por HTTP e rotas."""
import hashlib
import re
import sys
import threading
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, unquote, urlparse

for _name in ('RPi', 'RPi.GPIO'):
    sys.modules.setdefault(_name, types.ModuleType(_name))

import camera_quality as cq  # noqa: E402

REALM, NONCE, USER, PASS = 'IP Camera(Teste)', 'abc123', 'admin', 'Senha123'


def _md5(s):
    return hashlib.md5(s.encode()).hexdigest()


class FakeCamera(BaseHTTPRequestHandler):
    """Câmera de mentira: digest MD5 qop=auth; marca escolhida pelo servidor."""
    protocol_version = 'HTTP/1.0'

    def log_message(self, *a):
        pass

    def _ok_auth(self):
        h = self.headers.get('Authorization') or ''
        if not h.startswith('Digest '):
            return False
        p = dict((k, a or b) for k, a, b in re.findall(r'(\w+)=(?:"([^"]*)"|([^\s,]+))', h))
        srv = self.server
        if srv.single_use:
            # Intelbras/Dahua: só o nonce do último desafio vale, e uma vez.
            if p.get('nonce') != srv.nonce:
                return False
            srv.nonce = None
        nonce = p.get('nonce') if srv.single_use else NONCE
        ha1 = _md5(f'{p["username"]}:{REALM}:{srv.password}')
        ha2 = _md5(f'{self.command}:{p["uri"]}')
        return p['response'] == _md5(f'{ha1}:{nonce}:{p["nc"]}:{p["cnonce"]}:{p["qop"]}:{ha2}')

    def _send(self, code, body='', headers=None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def _handle(self):
        srv = self.server
        path = urlparse(self.path).path
        known = srv.routes(self.path)
        if known is None:
            return self._send(404, 'not found')
        srv.log.append((self.command, self.path, bool(self.headers.get('Authorization'))))
        if not self._ok_auth():
            if self.headers.get('Authorization'):
                srv.auth_failures += 1
            nonce = NONCE
            if srv.single_use:
                srv.counter += 1
                nonce = srv.nonce = f'n{srv.counter}'
            return self._send(401, '', {'WWW-Authenticate': f'Digest realm="{REALM}", qop="auth", nonce="{nonce}", opaque="", algorithm=MD5'})
        length = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(length).decode() if length else ''
        return self._send(200, srv.answer(self.command, self.path, path, body))

    do_GET = do_PUT = _handle


CAPS = ('<StreamingChannel><Video>'
        '<videoResolutionWidth opt="2688,1920,1280">2688</videoResolutionWidth>'
        '<videoResolutionHeight opt="1520,1080,720">1520</videoResolutionHeight>'
        '<maxFrameRate opt="{fps}">2500</maxFrameRate>'
        '</Video></StreamingChannel>')

CHANNEL = ('<?xml version="1.0" encoding="UTF-8"?>\n<StreamingChannel xmlns="http://www.hikvision.com/ver20/XMLSchema">'
           '<id>101</id><Video><enabled>true</enabled><videoCodecType>H.265</videoCodecType>'
           '<videoResolutionWidth>1920</videoResolutionWidth><videoResolutionHeight>1080</videoResolutionHeight>'
           '<videoQualityControlType>VBR</videoQualityControlType><constantBitRate>2048</constantBitRate>'
           '<maxFrameRate>2500</maxFrameRate><GovLength>100</GovLength>'
           '<SmartCodec><enabled>true</enabled></SmartCodec></Video></StreamingChannel>')


class Hik:
    def __init__(self, fps_by_height=None, put_status='1'):
        self.channel = CHANNEL
        self.fps_by_height = fps_by_height or {1520: '3000,2500,2000', 1080: '3000,2500', 720: '3000'}
        self.put_status = put_status
        self.reboots = 0

    def routes(self, raw):
        p = urlparse(raw).path
        return True if p.startswith('/ISAPI/') else None

    def answer(self, method, raw, path, body):
        if path == '/ISAPI/System/deviceInfo':
            return '<DeviceInfo><model>DS-2CD2143G2-LIS2U</model><firmwareVersion>V5.7</firmwareVersion><serialNumber>X1</serialNumber></DeviceInfo>'
        if path == '/ISAPI/Streaming/channels/101' and method == 'GET':
            return self.channel
        if path == '/ISAPI/Streaming/channels/101' and method == 'PUT':
            self.channel = body
            return f'<ResponseStatus><statusCode>{self.put_status}</statusCode></ResponseStatus>'
        if path == '/ISAPI/Streaming/channels/101/capabilities':
            h = int(re.search(r'<videoResolutionHeight>(\d+)<', self.channel).group(1))
            return CAPS.format(fps=self.fps_by_height[h])
        if path == '/ISAPI/Image/channels/1/powerLineFrequency':
            return '<PowerLineFrequency><powerLineFrequencyMode>60hz</powerLineFrequencyMode></PowerLineFrequency>'
        if path == '/ISAPI/System/reboot':
            self.reboots += 1
            return '<ResponseStatus><statusCode>1</statusCode></ResponseStatus>'
        return ''


class Intelbras:
    def __init__(self):
        self.config = {'Width': '1280', 'Height': '720', 'FPS': '15', 'BitRate': '1024', 'GOP': '30',
                       'Compression': 'H.265', 'BitRateControl': 'VBR'}
        self.sets = []

    def routes(self, raw):
        return True if urlparse(raw).path.startswith('/cgi-bin/') else None

    def answer(self, method, raw, path, body):
        q = urlparse(raw).query
        if 'getDeviceType' in q:
            return 'type=VIP 3230 B SL\r\n'
        if 'getVendor' in q:
            return 'vendor=Intelbras\r\n'
        if 'getSoftwareVersion' in q:
            return 'version=2.800\r\n'
        if 'getConfigCaps' in q:
            return 'caps[0].MainFormat[0].Video.ResolutionTypes=1080P,1_3M(1280x960),720P\r\ncaps[0].MainFormat[0].Video.FPSMax=30\r\n'
        if 'action=getConfig' in q:
            return ''.join(f'table.Encode[0].MainFormat[0].Video.{k}={v}\r\n' for k, v in self.config.items())
        if 'action=setConfig' in q:
            params = parse_qs(q)
            self.sets.append(params)
            for k, v in params.items():
                k = unquote(k)
                if k.startswith('Encode[0].MainFormat[0].Video.'):
                    self.config[k.rsplit('.', 1)[1]] = v[0]
            return 'OK\r\n'
        return ''


def serve(handler_obj, password=PASS, single_use=False):
    srv = ThreadingHTTPServer(('127.0.0.1', 0), FakeCamera)
    srv.single_use, srv.nonce, srv.counter = single_use, None, 0
    srv.routes, srv.answer, srv.password = handler_obj.routes, handler_obj.answer, password
    srv.log, srv.auth_failures = [], 0
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def monitor(port_host='127.0.0.1'):
    return {'mid': 'cancha01_camera01', 'host': port_host,
            'details': '{"muser": "admin", "mpass": "Senha123", "auto_host": "rtsp://admin:Senha123@127.0.0.1:554/x"}'}


class CameraQualityTest(unittest.TestCase):
    def setUp(self):
        self.log_patch = mock.patch.object(cq, 'LOG_PATH', '/tmp/gravae-test-camera-quality.log')
        self.log_patch.start()

    def tearDown(self):
        self.log_patch.stop()
        for s in getattr(self, '_servers', []):
            s.shutdown()
            s.server_close()

    def start(self, fake, password=PASS, single_use=False):
        srv = serve(fake, password, single_use)
        self._servers = getattr(self, '_servers', []) + [srv]
        return srv

    def test_hik_max_picks_largest_with_30fps_h264_cbr_gop60_smartcodec_off(self):
        fake = Hik()
        srv = self.start(fake)
        r = cq.apply_quality(monitor(), 'MAX', brand='hikvision', http_port=srv.server_port)
        self.assertEqual((r['applied']['width'], r['applied']['height'], r['applied']['fps']), (2688, 1520, 30))
        self.assertEqual((r['applied']['codec'], r['applied']['control'], r['applied']['bitrateKbps'], r['applied']['gop']), ('H.264', 'CBR', 6144, 60))
        self.assertFalse(r['applied']['smartCodec'])
        self.assertTrue(r['changed'])
        self.assertIn('xmlns="http://www.hikvision.com/ver20/XMLSchema"', fake.channel)

    def test_hik_max_falls_back_to_24_when_max_res_cannot_do_30(self):
        fake = Hik(fps_by_height={1520: '2000,1500', 1080: '2500,2400', 720: '3000'})
        srv = self.start(fake)
        r = cq.apply_quality(monitor(), 'MAX', brand='hikvision', http_port=srv.server_port)
        # Nunca abaixo de 1080p no MAX: 1080p@25 em vez de 720p@30.
        self.assertEqual((r['applied']['height'], r['applied']['fps'], r['applied']['gop']), (1080, 25, 50))

    def test_hik_fhd_and_hd(self):
        srv = self.start(Hik())
        r = cq.apply_quality(monitor(), 'HD', brand='hikvision', http_port=srv.server_port)
        self.assertEqual((r['applied']['width'], r['applied']['height'], r['applied']['bitrateKbps']), (1280, 720, 2048))
        r = cq.apply_quality(monitor(), 'FHD', brand='hikvision', http_port=srv.server_port)
        self.assertEqual((r['applied']['width'], r['applied']['height'], r['applied']['fps']), (1920, 1080, 30))

    def test_hik_reboot_required_reboots_only_if_allowed(self):
        fake = Hik(put_status='7')
        srv = self.start(fake)
        r = cq.apply_quality(monitor(), 'FHD', brand='hikvision', http_port=srv.server_port, allow_reboot=False)
        self.assertIn('REBOOT_REQUIRED', r['warnings'])
        self.assertEqual(fake.reboots, 0)
        r = cq.apply_quality(monitor(), 'FHD', brand='hikvision', http_port=srv.server_port)
        self.assertTrue(r['rebooted'])
        self.assertEqual(fake.reboots, 1)

    def test_wrong_password_is_tried_once_and_stops(self):
        srv = self.start(Hik(), password='outra')
        with self.assertRaises(cq.CameraError) as ctx:
            cq.apply_quality(monitor(), 'MAX', brand='hikvision', http_port=srv.server_port)
        self.assertEqual(ctx.exception.code, 'CAMERA_AUTH_FAILED')
        self.assertEqual(srv.auth_failures, 1)

    def test_detects_hikvision_without_password(self):
        srv = self.start(Hik())
        info = cq.camera_info(monitor(), http_port=srv.server_port)
        self.assertEqual((info['brand'], info['model']), ('hikvision', 'DS-2CD2143G2-LIS2U'))
        probes = [e for e in srv.log if not e[2]]
        self.assertTrue(probes)

    def test_intelbras_detect_and_apply(self):
        fake = Intelbras()
        srv = self.start(fake)
        info = cq.camera_info(monitor(), http_port=srv.server_port)
        self.assertEqual((info['brand'], info['model']), ('intelbras', 'VIP 3230 B SL'))
        r = cq.apply_quality(monitor(), 'MAX', brand='intelbras', http_port=srv.server_port)
        self.assertEqual(r['applied'], {'width': 1920, 'height': 1080, 'fps': 30, 'bitrateKbps': 4096, 'gop': 60,
                                        'codec': 'H.264', 'control': 'CBR'})
        self.assertEqual(r['warnings'], [])

    def test_single_use_nonce_like_intelbras(self):
        # Campo (Country Club, VIP-1230-D-G5): nonce reaproveitado volta 401.
        fake = Intelbras()
        srv = self.start(fake, single_use=True)
        r = cq.apply_quality(monitor(), 'FHD', brand='intelbras', http_port=srv.server_port)
        self.assertEqual((r['applied']['width'], r['applied']['fps']), (1920, 30))
        self.assertEqual(srv.auth_failures, 0)

    def test_unreachable_camera(self):
        with self.assertRaises(cq.CameraError) as ctx:
            cq.camera_info(monitor(), brand='hikvision', http_port=1)
        self.assertEqual(ctx.exception.code, 'CAMERA_UNREACHABLE')

    def test_target_from_auto_host_when_details_missing(self):
        m = {'host': '', 'details': {'auto_host': 'rtsp://admin:S%40nha@10.0.0.5:554/x'}}
        self.assertEqual(cq.camera_target(m), ('10.0.0.5', 'admin', 'S@nha'))
        with self.assertRaises(cq.CameraError):
            cq.camera_target({'host': '10.0.0.5', 'details': {}})

    def test_target_decodes_url_encoded_mpass(self):
        # Cadastro grava a senha codificada para URL ('@' -> '%40'); a câmera quer a original.
        m = {'host': '192.168.0.191', 'details': {'muser': 'admin', 'mpass': '%40S3g708090'}}
        self.assertEqual(cq.camera_target(m), ('192.168.0.191', 'admin', '@S3g708090'))
        plain = {'host': '192.168.0.191', 'details': {'muser': 'admin', 'mpass': 'abc%zz'}}
        self.assertEqual(cq.camera_target(plain)[2], 'abc%zz')

    def test_invalid_quality(self):
        with self.assertRaises(cq.CameraError) as ctx:
            cq.apply_quality(monitor(), 'ULTRA', brand='hikvision')
        self.assertEqual(ctx.exception.code, 'INVALID_QUALITY')

    def test_bitrate_grows_with_resolution(self):
        self.assertEqual([cq.bitrate_for('MAX', r) for r in [(1920, 1080), (2688, 1520), (3840, 2160)]], [4096, 6144, 8192])
        self.assertEqual(cq.bitrate_for('HD', (1280, 720)), 2048)

    def test_dahua_named_resolutions(self):
        kv = cq.parse_kv('caps.MainFormat[0].Video.ResolutionTypes=4M,1080P,1_3M(1280x960),720P\n')
        self.assertEqual(cq.dahua_resolutions(kv)[0], (2560, 1440))


class CameraQualityRoutesTest(unittest.TestCase):
    def setUp(self):
        import gravae_agent
        self.agent = gravae_agent

    def test_version_and_update_list(self):
        self.assertEqual(self.agent.VERSION, '4.4.2')
        source = open(self.agent.__file__).read()
        self.assertIn('("camera_quality.py", f"{GITHUB_RAW_URL}/camera_quality.py")', source)

    def test_apply_restarts_only_this_monitor_when_changed(self):
        mon = {'success': True, 'monitor': monitor()}
        with mock.patch.object(self.agent, 'shinobi_monitor_get', return_value=mon), \
                mock.patch.object(cq, 'apply_quality', return_value={'success': True, 'changed': True, 'rebooted': False}) as apply, \
                mock.patch.object(self.agent, 'shinobi_monitor_restart', return_value={'success': True, 'accepted': True}) as restart:
            payload, code = self.agent.handle_camera_quality('/camera/quality', data={'mid': 'cancha01_camera01', 'quality': 'MAX', 'brand': 'hikvision'})
        self.assertEqual(code, 200)
        self.assertEqual(apply.call_args.args[1], 'MAX')
        restart.assert_called_once()
        self.assertTrue(payload['monitorRestart']['success'])

    def test_no_restart_when_rebooted_or_unchanged(self):
        mon = {'success': True, 'monitor': monitor()}
        for result in ({'changed': True, 'rebooted': True}, {'changed': False, 'rebooted': False}):
            with mock.patch.object(self.agent, 'shinobi_monitor_get', return_value=mon), \
                    mock.patch.object(cq, 'apply_quality', return_value=result), \
                    mock.patch.object(self.agent, 'shinobi_monitor_restart') as restart:
                self.agent.handle_camera_quality('/camera/quality', data={'mid': 'm1', 'quality': 'HD'})
            restart.assert_not_called()

    def test_errors(self):
        payload, code = self.agent.handle_camera_quality('/camera/quality', data={'mid': '../x'})
        self.assertEqual((payload['errorCode'], code), ('INVALID_CAMERA_REQUEST', 400))
        with mock.patch.object(self.agent, 'shinobi_monitor_get', return_value={'success': False}):
            payload, code = self.agent.handle_camera_quality('/camera/info', query={'mid': ['m1']})
        self.assertEqual(code, 404)
        with mock.patch.object(self.agent, 'shinobi_monitor_get', return_value={'success': True, 'monitor': monitor()}), \
                mock.patch.object(cq, 'apply_quality', side_effect=cq.CameraError('CAMERA_AUTH_FAILED')):
            payload, code = self.agent.handle_camera_quality('/camera/quality', data={'mid': 'm1', 'quality': 'MAX'})
        self.assertEqual((payload['errorCode'], code), ('CAMERA_AUTH_FAILED', 401))


if __name__ == '__main__':
    unittest.main()
