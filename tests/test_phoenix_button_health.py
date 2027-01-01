"""Phoenix button-health: video fantasma e botao preso, sem acusar arena cheia nem
botao com fiacao invertida. Carrega a classe do fonte via ast."""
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
T0 = datetime(2026, 12, 20, 0, 0, 0)
Q = 'quadra02_camera01'


def load(tmp):
    tree = ast.parse(SOURCE.read_text())
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'ButtonHealthWatcher')
    alerts = MagicMock()
    scope = {'os': os, 're': re, 'json': json, 'glob': glob, 'subprocess': subprocess,
             'datetime': datetime, 'timedelta': timedelta, 'log': MagicMock(),
             'alerts': alerts, 'LOG_DIR': Path(tmp)}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[])), str(SOURCE), 'exec'), scope)
    return scope['ButtonHealthWatcher'], alerts


class ButtonHealth(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        cls, self.alerts = load(self.tmp)
        self.w = cls()
        self.presses = []
        self.low = {}
        self.now = T0
        self.w._read_presses = lambda: [p for p in self.presses if p[0] <= self.now]
        self.w._low_now = lambda: self.low(self.now) if callable(self.low) else self.low

    def run_until(self, fim, passo=10):
        while self.now < fim:
            self.now += timedelta(minutes=passo)
            self.w.check(self.now)

    def status(self):
        return json.loads((Path(self.tmp) / 'button_health.json').read_text())

    def tipos(self):
        return [c[0][0] for c in self.alerts.add.call_args_list]

    def por_hora(self, horas, dias=1, n=1, q=Q):
        self.presses += [(T0 + timedelta(days=d, hours=h, minutes=5 + i), '19', q)
                         for d in range(dias) for h in horas for i in range(n)]
        self.presses.sort(key=lambda p: p[0])

    # ---- video fantasma
    def test_dispara_em_todas_as_horas(self):
        self.por_hora(range(24), dias=3, n=4)
        self.run_until(T0 + timedelta(days=1))
        p = self.status()['phantom'][0]
        self.assertEqual((p['button'], p['gpio'], p['hours24h'], p['presses24h']), (Q, '19', 24, 96))
        self.assertEqual(self.tipos(), ['phantom_button'])
        # continua: repete 1x por dia, nao a cada rodada
        self.run_until(T0 + timedelta(days=3))
        self.assertEqual(self.tipos(), ['phantom_button'] * 3)

    def test_arena_cheia_nao_e_fantasma(self):
        # ArenaByd: 223 apertos em 24 h, em 7 horas. Maior normal medido: 16 horas.
        self.por_hora(range(17, 24), dias=3, n=32)
        self.por_hora(range(7, 23), dias=3, n=6, q='quadra01_camera01')
        self.run_until(T0 + timedelta(days=3), 30)
        self.assertEqual(self.status()['phantom'], [])
        self.alerts.add.assert_not_called()

    def test_encerra_quando_para(self):
        self.por_hora(range(24), n=4)
        self.run_until(T0 + timedelta(hours=33))
        self.assertEqual(len(self.status()['phantom']), 1)   # 15 h na janela: ainda segura
        self.run_until(T0 + timedelta(hours=36))
        self.assertEqual(self.status()['phantom'], [])

    # ---- botao preso
    def test_botao_usado_que_travou(self):
        self.por_hora([18, 19, 20])
        travou = T0 + timedelta(days=1, hours=7)
        self.low = lambda now: {Q: '19'} if now >= travou else {}
        self.run_until(travou + timedelta(hours=23))
        self.assertEqual(self.status()['held'], [])
        self.run_until(travou + timedelta(hours=25))
        self.assertEqual(self.status()['held'][0]['lastPress'], '2026-12-20 20:05:00')
        self.assertEqual(self.tipos(), ['button_held'])

    def test_fiacao_invertida_nao_e_defeito(self):
        # Copacabana: LOW em repouso, usado a noite, arena fechada no Natal (4 dias).
        self.low = {Q: '19'}
        self.por_hora([18, 19, 20])
        self.run_until(T0 + timedelta(days=5), 30)
        self.assertEqual(self.status()['held'], [])
        self.alerts.add.assert_not_called()

    def test_reinicio_nao_apaga_a_marca_de_invertido(self):
        self.por_hora([18, 19, 20])
        reinicio = T0 + timedelta(days=1)
        self.low = lambda now: {} if now == reinicio else {Q: '19'}
        self.run_until(T0 + timedelta(days=3))
        self.assertEqual(self.status()['held'], [])

    def test_entrada_sem_botao_nao_acusa(self):
        self.low = {'quadra09': '6'}
        self.run_until(T0 + timedelta(days=3), 30)
        self.assertEqual(self.status()['held'], [])

    def test_botao_de_duas_cameras_casa_pelo_gpio(self):
        self.por_hora([1], q='q1_c1, q1_c2')
        self.low = {'q1_c1': '19'}
        self.run_until(T0 + timedelta(hours=26))
        self.assertEqual([h['button'] for h in self.status()['held']], ['q1_c1, q1_c2'])

    def test_consertado_sai_do_status(self):
        self.por_hora([1])
        conserto = T0 + timedelta(days=3)
        self.low = lambda now: {Q: '19'} if T0 + timedelta(hours=3) <= now < conserto else {}
        self.run_until(conserto - timedelta(minutes=10), 10)
        self.assertEqual(len(self.status()['held']), 1)
        self.run_until(conserto + timedelta(minutes=10))
        self.assertEqual(self.status()['held'], [])

    def test_phoenix_parado_recomeca_a_contagem(self):
        self.por_hora([1])
        self.low = {Q: '19'}
        self.run_until(T0 + timedelta(hours=20))
        self.now += timedelta(hours=10)   # Pi desligada
        self.w.check(self.now)
        self.assertEqual(self.status()['held'], [])

    def test_journal_ilegivel_nao_muda_nada(self):
        self.por_hora([1])
        self.low = {Q: '19'}
        self.run_until(T0 + timedelta(hours=10))
        antes = self.w._load()['buttons'][Q]['lowSince']
        self.low = None
        self.run_until(T0 + timedelta(hours=11))
        self.assertEqual(self.w._load()['buttons'][Q]['lowSince'], antes)


class Fontes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cls, _ = load(self.tmp)
        self.w = self.cls()

    def test_formatos_do_log_e_pasta_em_uso(self):
        for pasta, mtime, txt in (
                ('Gravae', 1e9, '2026-01-01 10:00:00 - Velho\n'),
                ('Replayme', 2e9, 'lixo\n2026-12-30 16:04:40 - quadra03_camera01\n'
                                  '\x002026-12-30 20:07:44 - GPIO21 - Quadra 1\n')):
            d = Path(self.tmp) / pasta / 'logs'
            d.mkdir(parents=True)
            f = d / 'button_presses_details.txt'
            f.write_text(txt)
            os.utime(f, (mtime, mtime))
        real = glob.glob
        with mock.patch.object(glob, 'glob', lambda p: real(p.replace('/home/*/Documents', self.tmp))):
            lidos = [(g, l) for _, g, l in self.w._read_presses()]
        self.assertEqual(lidos, [(None, 'quadra03_camera01'), ('21', 'Quadra 1')])

    def test_formatos_do_aviso_de_low(self):
        txt = ('[ALERT] 2027-01-01 00:12:59 quadra02_camera01 (GPIO19) stuck LOW ~20s\n'
               '[ALERT] Quadra 2 (GPIO26) stuck LOW ~20s\n'
               '[HB] 2027-01-01 00:13:43 alive | GPIOs: 20, 22\n')
        r = MagicMock(returncode=0, stdout=txt.encode())
        with mock.patch.object(subprocess, 'run', return_value=r):
            self.assertEqual(self.w._low_now(), {'quadra02_camera01': '19', 'Quadra 2': '26'})
        with mock.patch.object(subprocess, 'run', side_effect=OSError):
            self.assertIsNone(self.w._low_now())


if __name__ == '__main__':
    unittest.main()
