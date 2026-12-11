import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('GRAVAE_CROP_MODE_ROOT', tempfile.mkdtemp(prefix='crop-mode-test-'))
import crop_mode as cm  # noqa: E402

# Outro teste pode ter importado o módulo antes (gravae_agent): nunca escrever em /var/lib.
cm.ROOT = Path(tempfile.mkdtemp(prefix='crop-mode-test-'))

P = cm.merged_params({})


def local(h, m=0):
    """Epoch de hoje às h:m no horário local."""
    t = time.localtime()
    return time.mktime((t.tm_year, t.tm_mon, t.tm_mday, h, m, 0, 0, 0, -1))


class PlannerTest(unittest.TestCase):
    def test_opens_at_previous_empty_check_and_closes_at_first_empty(self):
        p = cm.Planner(P)
        self.assertEqual(p.check(1000, False), [])
        self.assertEqual(p.check(1300, True), [])
        self.assertEqual(p.session_start, 1000)  # checagem vazia anterior
        self.assertEqual(p.check(1600, True), [])
        self.assertEqual(p.check(1900, False), [(1000, 1900)])
        self.assertIsNone(p.session_start)

    def test_without_previous_empty_check_uses_pre_roll(self):
        p = cm.Planner(P)
        p.check(5000, True)
        self.assertEqual(p.session_start, 5000 - P['preRollSeconds'])

    def test_max_file_splits_without_gap(self):
        p = cm.Planner(P)
        p.check(0, False)
        p.check(300, True)
        self.assertEqual(p.tick(3000), [])
        self.assertEqual(p.tick(3700), [(0, 3600)])
        self.assertEqual(p.session_start, 3600)
        self.assertEqual(p.check(5400, False), [(3600, 5400)])

    def test_two_confirm_checks_need_two_positives_and_bigger_buffer(self):
        p = cm.Planner(dict(P, confirmChecks=2))
        p.check(0, False)
        p.check(300, True)
        self.assertIsNone(p.session_start)
        p.check(600, True)
        self.assertEqual(p.session_start, 0)
        p2 = cm.Planner(dict(P, confirmChecks=2))
        p2.check(300, True)
        p2.check(600, False)  # uma positiva isolada não abre
        self.assertIsNone(p2.session_start)

    def test_two_absence_checks_tolerate_one_false_empty(self):
        p = cm.Planner(dict(P, absenceChecks=2))
        p.check(0, False)
        p.check(300, True)
        self.assertEqual(p.check(600, False), [])
        self.assertEqual(p.check(900, True), [])
        self.assertEqual(p.check(1200, False), [])
        self.assertEqual(p.check(1500, False), [(0, 1500)])

    def test_close_cuts_at_given_time(self):
        p = cm.Planner(P)
        p.check(0, False)
        p.check(300, True)
        self.assertEqual(p.close(1000), [(0, 1000)])
        self.assertEqual(p.close(2000), [])

    def test_snapshot_round_trip(self):
        p = cm.Planner(P)
        p.check(0, False)
        p.check(300, True)
        q = cm.Planner(P, json.loads(json.dumps(p.snapshot())))
        self.assertEqual(q.check(600, False), [(0, 600)])

    def test_keep_since(self):
        p = cm.Planner(P)
        self.assertEqual(p.keep_since(10000), 10000 - P['preRollSeconds'] - 10)
        p.check(9000, False)
        p.check(9300, True)
        self.assertEqual(p.keep_since(20000), 9000 - cm.SEGMENT_SECONDS)


class WindowTest(unittest.TestCase):
    def test_default_window_is_five_to_midnight(self):
        w = {'start': '05:00', 'end': '00:00'}
        self.assertFalse(cm.in_window(local(4, 59), w))
        self.assertTrue(cm.in_window(local(5, 0), w))
        self.assertTrue(cm.in_window(local(23, 59), w))
        self.assertFalse(cm.in_window(local(0, 30), w))

    def test_daytime_window(self):
        w = {'start': '08:00', 'end': '18:00'}
        self.assertTrue(cm.in_window(local(12), w))
        self.assertFalse(cm.in_window(local(19), w))


class SegmentsTest(unittest.TestCase):
    def test_lists_complete_segments_and_selects_by_time(self):
        with tempfile.TemporaryDirectory() as d:
            b = 1765400000
            for t in (b, b + 5, b + 10, b + 15):
                Path(d, f'{t}.ts').write_bytes(b'x')
            Path(d, 'lixo.ts').write_bytes(b'x')
            items = cm.segments(d)
            self.assertEqual([t for t, _ in items], [b, b + 5, b + 10])  # o último ainda está sendo escrito
            self.assertEqual([t for t, _ in cm.select_segments(items, b + 3, b + 10)], [b, b + 5])


class ApplyValidationTest(unittest.TestCase):
    def payload(self, **kw):
        base = {'activationId': 'a1', 'version': 2, 'expiresAt': None, 'params': {'detectionIntervalSeconds': 1},
                'monitors': [{'monitorId': 'quadra01_camera01', 'incidentId': 'i-1', 'closeAt': None}]}
        base.update(kw)
        return base

    def test_accepts_and_clamps_params(self):
        d = cm.validate_apply(self.payload())
        self.assertEqual(d['params']['detectionIntervalSeconds'], 30)
        self.assertEqual(d['monitors'][0]['monitorId'], 'quadra01_camera01')

    def test_rejects_bad_input(self):
        for bad in (self.payload(version=0), self.payload(activationId='a/b'), self.payload(expiresAt='ontem'),
                    self.payload(monitors=[{'monitorId': '../x', 'incidentId': 'i'}]),
                    self.payload(monitors=[{'monitorId': 'q_camera1', 'incidentId': 'i'}, {'monitorId': 'q_camera1', 'incidentId': 'j'}])):
            with self.assertRaises(ValueError):
                cm.validate_apply(bad)

    def test_effective_close_is_earliest(self):
        m = {'closeAt': '2026-12-10T20:00:00Z'}
        self.assertEqual(cm.effective_close(m, {'expiresAt': '2026-12-10T19:00:00Z'}), cm.parse_iso('2026-12-10T19:00:00Z'))
        self.assertEqual(cm.effective_close({'closeAt': None}, {'expiresAt': None}), None)

    def test_apply_refuses_without_install_and_ignores_older_version(self):
        with mock.patch.object(cm, 'installed', return_value=False):
            with self.assertRaises(ValueError):
                cm.apply(self.payload())
        cm.atomic_json(cm.ROOT / 'state.json', cm.validate_apply(self.payload(version=5)))
        with mock.patch.object(cm, 'installed', return_value=True), mock.patch.object(cm, 'status', return_value={'ok': 1}) as st, \
                mock.patch.object(cm.subprocess, 'run') as run:
            cm.apply(self.payload(version=3))
            run.assert_not_called()
            st.assert_called_once()
        self.assertEqual(cm.read_json(cm.ROOT / 'state.json')['version'], 5)


class PolygonTest(unittest.TestCase):
    def test_point_in_polygon(self):
        square = [(0.2, 0.2), (0.8, 0.2), (0.8, 0.8), (0.2, 0.8)]
        self.assertTrue(cm.point_in_polygon(0.5, 0.5, square))
        self.assertFalse(cm.point_in_polygon(0.9, 0.5, square))


class UploaderTest(unittest.TestCase):
    def manifest(self):
        return {'incidentId': 'i1', 'monitorId': 'q_camera1', 'sourceFileName': 'f.mp4', 'file': '/tmp/f.mp4', 'recordedAt': 'a', 'endedAt': 'b',
                'durationSeconds': 1.0, 'sizeBytes': 10, 'checksum': 'c' * 64, 'contentType': 'video/mp4', 'receipt': None}

    def uploader(self, responses):
        u = cm.Uploader.__new__(cm.Uploader)
        u.base = 'https://api.example'
        calls = []

        def post(path, payload=None):
            calls.append(path)
            return responses.pop(0)
        u.post = post
        u.put = mock.Mock()
        return u, calls

    def test_happy_path_creates_puts_and_completes(self):
        u, calls = self.uploader([(201, {'courtRecordingId': 'r1', 'uploadUrl': 'https://r2/x', 'headers': {'Content-Type': 'video/mp4'}}), (200, {})])
        saved = []
        u.deliver(self.manifest(), P, saved.append)
        self.assertEqual(calls, ['/internal/court-recordings', '/internal/court-recordings/r1/upload-complete'])
        u.put.assert_called_once()
        self.assertEqual(saved[-1], {'courtRecordingId': 'r1', 'stage': 'uploaded'})

    def test_already_uploaded_goes_straight_to_complete(self):
        u, calls = self.uploader([(409, {'code': 'COURT_RECORDING_ALREADY_UPLOADED', 'details': {'courtRecordingId': 'r9'}}), (200, {})])
        u.deliver(self.manifest(), P, lambda r: None)
        self.assertEqual(calls[-1], '/internal/court-recordings/r9/upload-complete')
        u.put.assert_not_called()

    def test_outside_incident_is_permanent(self):
        u, _ = self.uploader([(422, {'code': 'COURT_RECORDING_OUTSIDE_INCIDENT'})])
        with self.assertRaises(cm.PermanentError):
            u.deliver(self.manifest(), P, lambda r: None)

    def test_missing_object_resets_receipt_for_new_url(self):
        u, _ = self.uploader([(424, {'code': 'SOURCE_OBJECT_NOT_FOUND'})])
        m = self.manifest()
        m['receipt'] = {'courtRecordingId': 'r1', 'stage': 'uploaded'}
        saved = []
        with self.assertRaises(OSError):
            u.deliver(m, P, saved.append)
        self.assertEqual(saved, [None])

    def test_queue_failed_counts_as_delivered(self):
        u, _ = self.uploader([(201, {'courtRecordingId': 'r1', 'uploadUrl': 'https://r2/x'}), (424, {'code': 'COURT_RECORDING_QUEUE_FAILED'})])
        u.deliver(self.manifest(), P, lambda r: None)

    def test_server_error_is_transient(self):
        u, _ = self.uploader([(503, {})])
        with self.assertRaises(OSError):
            u.deliver(self.manifest(), P, lambda r: None)


class ModelUploadTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='crop-mode-install-'))
        self.data = os.urandom(1000)
        import hashlib
        for name, value in (('INSTALL_DIR', self.dir), ('MODEL_FILE', self.dir / 'yolo11n.onnx'), ('MODEL_PART', self.dir / 'yolo11n.onnx.part'),
                            ('MODEL_SIZE', len(self.data)), ('MODEL_SHA256', hashlib.sha256(self.data).hexdigest())):
            patcher = mock.patch.object(cm, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(cm, 'platform_supported', return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_chunks_complete_only_after_checksum(self):
        self.assertEqual(cm.receive_model(0, self.data[:400]), {'received': 400, 'size': 1000, 'complete': False})
        self.assertFalse(cm.model_present())
        self.assertEqual(cm.receive_model(400, self.data[400:])['complete'], True)
        self.assertEqual(cm.MODEL_FILE.read_bytes(), self.data)
        self.assertFalse(cm.MODEL_PART.exists())
        # Já instalado: novo envio é no-op.
        self.assertTrue(cm.receive_model(0, b'x')['complete'])

    def test_offset_zero_restarts_and_gap_is_refused(self):
        cm.receive_model(0, self.data[:400])
        with self.assertRaises(cm.Failure) as ctx:
            cm.receive_model(500, self.data[500:])
        self.assertEqual(ctx.exception.code, 'CROP_MODE_MODEL_OFFSET')
        cm.receive_model(0, self.data[:100])
        self.assertEqual(cm.MODEL_PART.stat().st_size, 100)

    def test_wrong_bytes_are_discarded(self):
        cm.receive_model(0, self.data[:500])
        with self.assertRaises(cm.Failure) as ctx:
            cm.receive_model(500, bytes(500))
        self.assertEqual(ctx.exception.code, 'CROP_MODE_MODEL_CHECKSUM')
        self.assertFalse(cm.MODEL_PART.exists())
        self.assertFalse(cm.MODEL_FILE.exists())
        with self.assertRaises(cm.Failure) as ctx:
            cm.receive_model(0, self.data + b'extra')
        self.assertEqual(ctx.exception.code, 'CROP_MODE_MODEL_CHECKSUM')

    def test_32_bit_is_unsupported(self):
        with mock.patch.object(cm, 'platform_supported', return_value=False):
            for call in (lambda: cm.receive_model(0, b'x'), cm.start_install, cm.install_blocking):
                with self.assertRaises(cm.Failure) as ctx:
                    call()
                self.assertEqual(ctx.exception.code, 'CROP_MODE_UNSUPPORTED_PLATFORM')

    def test_install_requires_model(self):
        with self.assertRaises(cm.Failure) as ctx:
            cm.start_install()
        self.assertEqual(ctx.exception.code, 'CROP_MODE_MODEL_MISSING')

    def run_install(self, fail=None):
        cm.receive_model(0, self.data)
        calls = []

        def run(args, **kwargs):
            calls.append(args)
            return mock.Mock(returncode=1 if fail and fail in ' '.join(map(str, args)) else 0, stdout='', stderr='boom')
        unit = self.dir / 'unit.service'
        root = self.dir / 'state'
        with mock.patch.object(cm.subprocess, 'run', side_effect=run), mock.patch.object(cm.shutil, 'which', return_value='/usr/bin/x'), \
                mock.patch.object(cm, 'SERVICE_FILE', unit), mock.patch.object(cm, 'ROOT', root):
            (self.dir / 'venv/bin').mkdir(parents=True, exist_ok=True)
            (self.dir / 'venv/bin/python').write_text('')
            steps = []
            try:
                cm.install_blocking(progress=lambda step, pct: steps.append(step))
            finally:
                self.unit_written = unit.exists()
        return calls, steps

    def test_install_copies_code_verifies_model_and_enables_service(self):
        calls, steps = self.run_install()
        self.assertEqual(steps, ['packages', 'code', 'venv', 'pip', 'verify', 'service', None])
        self.assertTrue(cm.code_current())
        self.assertTrue(self.unit_written)
        self.assertIn(str(cm.MODEL_FILE), calls[-4])  # teste real do modelo antes do serviço
        self.assertEqual(calls[-2:], [['systemctl', 'enable', 'gravae-crop-mode'], ['systemctl', 'restart', 'gravae-crop-mode']])
        self.assertFalse(any('apt-get' in c for c in calls))

    def test_install_failure_never_writes_service(self):
        with self.assertRaises(cm.Failure) as ctx:
            self.run_install(fail='InferenceSession')
        self.assertEqual(ctx.exception.code, 'INSTALL_FAILED')
        self.assertFalse(self.unit_written)

    def test_async_install_reports_progress_and_result(self):
        cm.receive_model(0, self.data)
        with mock.patch.object(cm, '_install', {'state': 'idle'}), mock.patch.object(cm.threading, 'Thread') as thread:
            started = cm.start_install()
            self.assertTrue(started['started'])
            self.assertEqual(cm.install_status()['state'], 'running')
            self.assertFalse(cm.start_install()['started'])  # uma por vez
            with mock.patch.object(cm, 'install_blocking', side_effect=cm.Failure('INSTALL_FAILED', 'pip')):
                cm._install_worker(*thread.call_args.kwargs['args'])
            self.assertEqual(cm.install_status()['state'], 'failed')
            self.assertEqual(cm.install_status()['errorCode'], 'INSTALL_FAILED')
            with mock.patch.object(cm, 'install_blocking'):
                cm.start_install()
                cm._install_worker(None)
            self.assertEqual(cm.install_status()['state'], 'done')

    def test_sync_code_is_noop_without_install_and_restarts_enabled_service(self):
        with mock.patch.object(cm.subprocess, 'run') as run:
            self.assertFalse(cm.sync_installed_code())
            run.assert_not_called()
        (self.dir / 'crop_mode.py').write_text('# velho')
        with mock.patch.object(cm.subprocess, 'run', return_value=mock.Mock(stdout='enabled\n')) as run:
            self.assertTrue(cm.sync_installed_code())
            self.assertTrue(cm.code_current())
            self.assertEqual(run.call_args_list[-1].args[0], ['systemctl', 'restart', 'gravae-crop-mode'])
            self.assertFalse(cm.sync_installed_code())


class StatusTest(unittest.TestCase):
    def test_status_on_untouched_pi_creates_nothing(self):
        root = Path(tempfile.mkdtemp()) / 'nunca-criada'
        with mock.patch.object(cm, 'ROOT', root), mock.patch.object(cm, 'service_state', return_value='inactive'), \
                mock.patch.object(cm, 'clock_synced', return_value=True), mock.patch.object(cm, 'installed', return_value=False):
            out = cm.status('4.3.0')
        self.assertFalse(root.exists())
        self.assertEqual((out['installed'], out['activationId'], out['version'], out['monitors'], out['agentVersion']), (False, None, 0, [], '4.3.0'))
        self.assertIn('install', out)
        self.assertGreater(out['diskFreeBytes'], 0)


if __name__ == '__main__':
    unittest.main()
