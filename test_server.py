"""Offline protocol checks. No printer, configuration or network required."""
import base64
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
import server


def exchange(requests):
    feed = ''.join(json.dumps(dict(jsonrpc='2.0', **r)) + '\n' for r in requests)
    with patch('sys.stdin', io.StringIO(feed)), patch('sys.stdout', io.StringIO()) as out:
        server.server()
        return [json.loads(line) for line in out.getvalue().splitlines()]


def call(name):
    return dict(id=1, method='tools/call', params={'name': name, 'arguments': {}})


class ServerTests(unittest.TestCase):
    def test_initialize(self):
        init, tools = exchange([dict(id=1, method='initialize', params={'protocolVersion':'2025-06-18'}),
                                dict(method='notifications/initialized'), dict(id=2, method='tools/list')])
        self.assertEqual(init['result']['protocolVersion'], '2025-06-18')
        self.assertEqual([t['name'] for t in tools['result']['tools']], ['h2d_status', 'h2d_camera'])

    def test_unknown(self):
        self.assertIn('error', exchange([call('start_print')])[0])

    def test_tool_results(self):
        with patch.object(server, 'status', return_value={'mc_percent': 44}), patch.object(server, 'camera', return_value=b'\xff\xd8jpeg'):
            a,b=exchange([call('h2d_status'),call('h2d_camera')])
        self.assertEqual(json.loads(a['result']['content'][0]['text'])['mc_percent'],44)
        self.assertEqual(base64.b64decode(b['result']['content'][0]['data']), b'\xff\xd8jpeg')

    def test_no_secret_in_error(self):
        with patch.object(server,'camera',side_effect=ValueError('private-marker')):
            r=exchange([call('h2d_camera')])[0]
        self.assertTrue(r['result']['isError'])
        self.assertNotIn('private-marker',str(r))

    def test_mqtt_framing(self):
        for n in [0,127,128,16384]:
            data=b'a'*n
            self.assertEqual(server.message(io.BytesIO(server.packet(48,data))), (48,data))
        with self.assertRaises(EOFError):
            server.message(io.BytesIO(b'\x30\x04x'))

    def test_identity(self):
        with tempfile.TemporaryDirectory() as root:
            f=Path(root)/'dummy.json'
            f.write_text(json.dumps(dict(host='192.0.2.5',serial='TESTUNIT01',ca='demo',access_code='placeholder')))
            f.chmod(0o600)
            conn=MagicMock()
            conn.getpeercert.return_value={'subject':((('commonName','OTHER'),),)}
            with patch.object(server,'CONFIG',f), patch('ssl.SSLContext') as ctx, patch('socket.create_connection'), patch('subprocess.check_output',return_value='DIRECT'):
                ctx.return_value.wrap_socket.return_value=conn
                with self.assertRaisesRegex(ValueError,'identity'):
                    server.connect(8883)
                conn.close.assert_called_once()
                conn.sendall.assert_not_called()

    def test_config_privacy(self):
        with tempfile.TemporaryDirectory() as root:
            f=Path(root)/'dummy.json'
            f.touch()
            f.chmod(0o644)
            with patch.object(server,'CONFIG',f), self.assertRaises(PermissionError):
                server.connect(8883)

if __name__=='__main__':
    unittest.main()
