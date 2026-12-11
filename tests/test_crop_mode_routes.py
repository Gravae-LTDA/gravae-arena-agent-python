"""Rotas /crop-mode/* do agente: repasse ao crop_mode e formato de erro do instalador."""
import sys
import types
import unittest
from unittest import mock

for _name in ('RPi', 'RPi.GPIO'):
    sys.modules.setdefault(_name, types.ModuleType(_name))

import gravae_agent  # noqa: E402
import crop_mode  # noqa: E402


class CropModeRoutesTest(unittest.TestCase):
    def test_version_is_4_3_0_and_module_ships_with_update(self):
        self.assertEqual(gravae_agent.VERSION, '4.3.0')

    def test_status_passes_agent_version(self):
        with mock.patch.object(crop_mode, 'status', return_value={'installed': False}) as status:
            self.assertEqual(gravae_agent.handle_crop_mode('/crop-mode/status'), ({'installed': False}, 200))
        status.assert_called_once_with('4.3.0')

    def test_apply_strips_op_and_waits_briefly(self):
        with mock.patch.object(crop_mode, 'apply', return_value={'version': 2}) as apply:
            payload, code = gravae_agent.handle_crop_mode('/crop-mode/apply', data={'op': 'apply', 'activationId': 'a', 'version': 2})
        self.assertEqual((payload, code), ({'version': 2}, 200))
        self.assertEqual(apply.call_args.args[0], {'activationId': 'a', 'version': 2})
        self.assertLessEqual(apply.call_args.kwargs['wait_seconds'], 10)

    def test_errors_use_installer_format(self):
        cases = [(crop_mode.Failure('CROP_MODE_NOT_INSTALLED', 'x'), 409), (crop_mode.Failure('CROP_MODE_UNSUPPORTED_PLATFORM'), 422),
                 (ValueError('INVALID_CROP_MODE_REQUEST'), 400), (ValueError('texto livre'), 400)]
        for error, http in cases:
            with self.subTest(error=error), mock.patch.object(crop_mode, 'apply', side_effect=error):
                payload, code = gravae_agent.handle_crop_mode('/crop-mode/apply', data={})
                self.assertEqual(code, http)
                self.assertRegex(payload['errorCode'], r'^[A-Z_]+$')
        with mock.patch.object(crop_mode, 'start_install', side_effect=RuntimeError('segredo')):
            payload, code = gravae_agent.handle_crop_mode('/crop-mode/install')
        self.assertEqual((payload, code), ({'errorCode': 'INSTALL_FAILED', 'detail': 'RuntimeError'}, 500))

    def test_model_chunk_reads_offset_header(self):
        with mock.patch.object(crop_mode, 'receive_model', return_value={'complete': False}) as receive:
            gravae_agent.handle_crop_mode('/crop-mode/model', raw=b'abc', headers={'X-Crop-Mode-Offset': '1024'})
            receive.assert_called_once_with(1024, b'abc')
            gravae_agent.handle_crop_mode('/crop-mode/model', raw=b'abc', headers={})
            self.assertEqual(receive.call_args.args[0], -1)

    def test_install_status_does_not_start_anything(self):
        with mock.patch.object(crop_mode, 'start_install') as start, mock.patch.object(crop_mode, 'service_state', return_value='inactive'):
            payload, code = gravae_agent.handle_crop_mode('/crop-mode/install-status')
        start.assert_not_called()
        self.assertEqual(code, 200)
        self.assertIn('install', payload)

    def test_update_file_list_includes_crop_mode(self):
        source = open(gravae_agent.__file__).read()
        self.assertIn('("crop_mode.py", f"{GITHUB_RAW_URL}/crop_mode.py")', source)


if __name__ == '__main__':
    unittest.main()
