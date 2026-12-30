"""Phoenix press-audit: evidencia de video alem de Events, status acumulado
na janela e sem contagem dupla. Carrega a classe do fonte via ast."""
import ast
import glob
import json
import os
import re
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock
from unittest.mock import MagicMock

SOURCE = Path(__file__).resolve().parents[1] / 'phoenix_daemon.py'


def load(tmp):
    tree = ast.parse(SOURCE.read_text())
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'PressToVideoAuditor')
    alerts = MagicMock()
    scope = {'os': os, 're': re, 'json': json, 'glob': glob, 'subprocess': subprocess,
             'datetime': datetime, 'timedelta': timedelta, 'Path': Path,
             'log': MagicMock(), 'alerts': alerts, 'LOG_DIR': Path(tmp)}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[])), str(SOURCE), 'exec'), scope)
    A = scope['PressToVideoAuditor']
    A.VIDEOS_DIRS = (Path(tmp) / 'videos',)
    return A, alerts


def fmt(dt):
    return dt.strftime('%Y-%m-%d %H:%M:%S')


class PressAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.A, self.alerts = load(self.tmp)
        self.now = datetime.now().replace(microsecond=0)
        self.a = self.A()
        self.a.last_ts = fmt(self.now - timedelta(hours=1))
        self.presses = []
        self.events = {}
        self.sql = {'Videos': '', 'Logs': ''}
        self.a._recent_presses = lambda since: [p for p in self.presses if p[0] >= since]
        self.a._label_to_mids = lambda: {'Campo 1': ['campo01_camera01'], 'Campo 2': ['campo02_camera01']}
        self.a._events_since = lambda since: self.events

        def mysql(q):
            return self.sql['Videos'] if 'FROM Videos' in q else self.sql['Logs']
        self.a._mysql = mysql

    def status(self):
        return json.loads((Path(self.tmp) / 'press_audit.json').read_text())

    def test_lost_when_no_event_and_no_video(self):
        t = self.now - timedelta(minutes=10)
        self.presses = [(t, 'Campo 1')]
        self.assertTrue(self.a.check())
        self.assertEqual(self.status()['lost'], 1)

    def test_video_row_without_event_is_not_lost(self):
        t = self.now - timedelta(minutes=10)
        self.presses = [(t, 'Campo 1')]
        self.sql['Videos'] = 'campo01_camera01\t%s\n' % fmt(t - timedelta(seconds=25))
        self.assertFalse(self.a.check())
        self.assertEqual(self.status()['lost'], 0)

    def test_uploaded_video_in_logs_utc_counts(self):
        t = self.now - timedelta(minutes=10)
        self.presses = [(t, 'Campo 1')]
        utc = (t - timedelta(seconds=20)).astimezone().astimezone(tz=__import__('datetime').timezone.utc)
        info = {'type': 'Video Deleted', 'msg': {'video': {'mid': 'campo01_camera01', 'size': 15000000,
                'time': utc.strftime('%Y-%m-%dT%H:%M:%S.000Z')}}}
        self.sql['Logs'] = json.dumps(info) + '\n'
        self.assertFalse(self.a.check())

    def test_zero_byte_video_does_not_count(self):
        t = self.now - timedelta(minutes=10)
        self.presses = [(t, 'Campo 1')]
        d = Path(self.tmp) / 'videos' / 'ArenaX' / 'campo01_camera01'
        d.mkdir(parents=True)
        (d / ((t - timedelta(seconds=25)).strftime('%Y-%m-%dT%H-%M-%S') + '.mp4')).write_bytes(b'')
        self.assertTrue(self.a.check())
        (d / ((t - timedelta(seconds=24)).strftime('%Y-%m-%dT%H-%M-%S') + '.mp4')).write_bytes(b'x')
        self.a.last_ts = fmt(self.now - timedelta(hours=1))
        self.assertFalse(self.a.check())

    def test_status_accumulates_and_no_double_count(self):
        t1 = self.now - timedelta(minutes=20)
        self.presses = [(t1, 'Campo 1')]
        self.a.check()
        # rodada seguinte: so' um aperto novo e bom no campo 2
        t2 = self.now - timedelta(minutes=10)
        self.presses = [(t1, 'Campo 1'), (t2, 'Campo 2')]
        self.events = {'campo02_camera01': [t2]}
        self.a.check()
        st = self.status()
        self.assertEqual(st['audited'], 2)   # t1 nao foi re-auditado
        self.assertEqual(st['lost'], 1)      # perda de t1 continua visivel
        self.assertEqual(st['byCourt'], {'Campo 1': 1})

    def test_future_presses_suspend_audit(self):
        # daemon em UTC numa Pi em -03: hora do aperto 3 h no futuro
        self.presses = [(self.now + timedelta(hours=3), 'Campo 1')]
        self.a._recent_presses = lambda since: self.presses
        self.assertFalse(self.a.check())
        self.assertEqual(self.alerts.add.call_args[0][0], 'press_audit_clock_skew')
        self.assertFalse((Path(self.tmp) / 'press_audit.json').exists())

    def test_le_todos_os_formatos_de_daemon(self):
        casos = {
            "tupla": "26: [\n    ('http://localhost:8080/K/motion/Ke/q1_c1?data={plug:GPIO26,confidence:100}', 'q1_c1'),\n],",
            "dict": "19: {'url': \"http://127.0.0.1:8080/K/motion/Ke/q1_c1?data={plug:Quadra1,confidence:197.4}\", 'label': \"q1_c1\"},",
            "concatenada": '26: [("http://localhost:8080/" + K + "/motion/" + GROUP_KEY + "/q1_c1?data={plug:GPIO26}", "q1_c1")],',
            "json na url": """('http://localhost:8080/K/motion/Ke/q1_c1?data={"plug":"camera1","name":"stairs"}', 'q1_c1'),""",
            "espaco no rotulo": "('http://127.0.0.1:8080/K/motion/Ke/q1_c1?data={plug:Quadra1}', ' q1_c1'),",
        }
        for nome, txt in casos.items():
            with self.subTest(nome):
                self.assertEqual(self.A._parse_triggers(txt), {'q1_c1': ['q1_c1']})

    def test_lista_de_cameras_com_um_rotulo_so(self):
        txt = """19: {'urls': [
            "http://127.0.0.1:8080/K/motion/Ke/campo01_camera01?data={plug:Quadra1}",
            "http://127.0.0.1:8080/K/motion/Ke/campo01_camera02?data={plug:Quadra1}",
        ], 'label': "Campo 1 (cam1+cam2)"},
        26: {'url': "http://127.0.0.1:8080/K/motion/Ke/campo02_camera01?data={plug:Quadra1}", 'label': "Campo 2"},
        label = cfg['label']"""
        self.assertEqual(self.A._parse_triggers(txt), {
            'Campo 1 (cam1+cam2)': ['campo01_camera01', 'campo01_camera02'], 'Campo 2': ['campo02_camera01']})

    def test_rotulo_que_ja_e_o_mid(self):
        t = self.now - timedelta(minutes=10)
        self.presses = [(t, 'padel01_camera01')]
        self.a._monitores = lambda: {'padel01_camera01'}
        self.assertTrue(self.a.check())
        self.assertEqual(self.status()['lost'], 1)

    def test_duas_pastas_usa_a_do_log_em_uso(self):
        for pasta, idade in (('Gravae', 86400), ('Replayme', 0)):
            d = Path(self.tmp) / pasta / 'logs'
            d.mkdir(parents=True)
            (d / 'button_presses_details.txt').write_text('')
            os.utime(d / 'button_presses_details.txt', (1e9 - idade, 1e9 - idade))
            (d.parent / 'button-daemon.py').write_text('')
        real = glob.glob
        achar = lambda p: sorted(real(p.replace('/home/*/Documents', self.tmp)))
        with mock.patch.object(glob, 'glob', achar):
            self.assertIn('/Replayme/', str(self.a._press_log()))
            self.assertIn('/Replayme/', self.a._daemon_files()[0])

    def test_botao_sem_rotulo_nao_inventa_um(self):
        self.assertEqual(self.A._parse_triggers("5: {'url': 'http://h/K/motion/Ke/q1_c1?data={}', 'gpio': 5},"), {})

    def test_botao_de_duas_cameras_acusa_a_que_falhou(self):
        t = self.now - timedelta(minutes=10)
        self.presses = [(t, 'Campo 1, Campo 2')]
        self.events = {'campo01_camera01': [t]}
        self.assertTrue(self.a.check())
        self.assertIn('campo02_camera01', self.status()['examples'][0])
        self.assertNotIn('campo01_camera01', self.status()['examples'][0])

    def test_aperto_sem_camera_conhecida_aparece_no_status(self):
        t = self.now - timedelta(minutes=10)
        self.presses = [(t, 'Quadra X'), (t + timedelta(seconds=30), 'Campo 1, Quadra X')]
        self.assertFalse(self.a.check())
        st = self.status()
        self.assertEqual((st['audited'], st['lost'], st['unaudited']), (0, 0, 2))
        self.assertEqual(st['unauditedByCourt'], {'Quadra X': 1, 'Campo 1, Quadra X': 1})
        # o historico acumula na janela
        self.presses = [(self.now - timedelta(minutes=5), 'Quadra X')]
        self.a.check()
        self.assertEqual(self.status()['unaudited'], 3)


if __name__ == '__main__':
    unittest.main()
