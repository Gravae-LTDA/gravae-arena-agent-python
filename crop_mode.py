#!/usr/bin/env python3
"""CropMode na Raspberry: grava a quadra sozinho quando a botoeira falha.

Vem junto com o agente (4.3.0+), mas não faz nada sozinho: atualizar o agente
não instala venv nem liga serviço. O Ops é o único que conversa com este módulo,
pelas rotas `/crop-mode/*` do agente (`gravae_agent.py`):

* `POST /crop-mode/model` recebe o detector em pedaços (sha256 fixado aqui);
* `POST /crop-mode/install` instala em segundo plano (venv com numpy +
  onnxruntime, teste do modelo, serviço systemd) e `GET /crop-mode/install-status`
  acompanha;
* `GET /crop-mode/status` e `POST /crop-mode/apply` leem e gravam o estado
  desejado completo e versionado.

O daemon (`crop_mode.py run`, serviço `gravae-crop-mode`) faz o resto:

* grava o stream principal de cada câmera ativa em segmentos de 5 s
  (`ffmpeg -c copy`, áudio em AAC), só dentro da janela de operação;
* a cada `detectionIntervalSeconds` olha os últimos segmentos com um detector
  leve de pessoas (YOLO nano em ONNX, CPU) e decide se a quadra está ocupada;
* abre a gravação na checagem vazia anterior (pre-roll), fecha na primeira
  checagem vazia, no teto de duração (o próximo arquivo começa no mesmo ponto,
  sem lacuna), no fim da janela, no `closeAt` da câmera ou no `expiresAt`;
* concatena os segmentos num MP4, confere com ffprobe, calcula o sha256 e sobe
  pelas rotas da contingência (`/internal/court-recordings`) com o token do
  device. O arquivo local só é apagado depois do `upload-complete`.

Tudo o que importa fica em disco (`/var/lib/gravae-crop-mode`): reinício e falta
de internet não desligam o CropMode; a data de desativação vale mesmo offline.
Contrato com o Ops: `docs/crop-mode.md`.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

CROP_MODE_VERSION = '1.1.0'
ROOT = Path(os.environ.get('GRAVAE_CROP_MODE_ROOT', '/var/lib/gravae-crop-mode'))
INSTALL_DIR = Path('/opt/gravae-crop-mode')
MODEL_FILE = INSTALL_DIR / 'yolo11n.onnx'
MODEL_PART = INSTALL_DIR / 'yolo11n.onnx.part'
# YOLO11n (classe pessoa) exportado em ONNX. O Ops envia os bytes; só este
# arquivo exato é aceito.
MODEL_SHA256 = 'ca129f6124fd8c029badfcb24d198b261a47df5b7f0aa9de2e8652521718c978'
MODEL_SIZE = 10741342
MODEL_CHUNK_MAX = 4 * 1024 ** 2
SERVICE_NAME = 'gravae-crop-mode'
SERVICE_FILE = Path('/etc/systemd/system/gravae-crop-mode.service')
SUPPORTED_MACHINES = ('aarch64', 'x86_64')
DEVICE_CLIENT_CONFIG = Path('/etc/gravae/device-client.json')
UPLOAD_CONFIG = Path('/etc/gravae/direct-upload.json')
LIVE_ACTIVE_FILE = Path('/run/gravae-live.active')
BACKEND_USER_AGENT = 'gravae-crop-mode/' + CROP_MODE_VERSION
MONITOR_ID = re.compile(r'^[A-Za-z0-9_-]{1,128}$')
SEGMENT_SECONDS = 5
MIN_FREE_BYTES = 2 * 1024 ** 3
DEFAULT_PARAMS = {
    'detectionIntervalSeconds': 300,
    'activeWindow': {'start': '05:00', 'end': '00:00'},
    'confirmChecks': 1,
    'absenceChecks': 1,
    'preRollSeconds': 300,
    'maxFileSeconds': 3600,
    'minFileSeconds': 300,
    'uploadBytesPerSecond': 2 * 1024 ** 2,
    'liveUploadBytesPerSecond': 512 * 1024,
    'confidence': 0.35,
    'roi': None,
}


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------

def iso(ts):
    return None if ts is None else datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def parse_iso(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()
    except ValueError:
        return None


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + '.new')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(value, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, path)


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return default


def hhmm(value, fallback):
    if isinstance(value, str) and re.fullmatch(r'([01]\d|2[0-3]):[0-5]\d', value):
        h, m = value.split(':')
        return int(h) * 60 + int(m)
    return fallback


def in_window(ts, window):
    """Janela em horário LOCAL da Pi (fuso da arena). `end` <= `start` cruza a meia-noite;
    05:00–00:00 = das 5h até a meia-noite."""
    start = hhmm((window or {}).get('start'), 5 * 60)
    end = hhmm((window or {}).get('end'), 0)
    local = time.localtime(ts)
    minute = local.tm_hour * 60 + local.tm_min
    if start == end:
        return True
    if start < end:
        return start <= minute < end
    return minute >= start or minute < end


def merged_params(raw):
    params = dict(DEFAULT_PARAMS)
    if isinstance(raw, dict):
        for key in DEFAULT_PARAMS:
            if key in raw:
                params[key] = raw[key]
    for key, low, high in (('detectionIntervalSeconds', 30, 3600), ('confirmChecks', 1, 5), ('absenceChecks', 1, 5),
                           ('preRollSeconds', 0, 1800), ('maxFileSeconds', 300, 3600), ('minFileSeconds', 0, 3600),
                           ('uploadBytesPerSecond', 65536, 100 * 1024 ** 2), ('liveUploadBytesPerSecond', 16384, 100 * 1024 ** 2)):
        try:
            params[key] = min(high, max(low, int(params[key])))
        except (TypeError, ValueError):
            params[key] = DEFAULT_PARAMS[key]
    try:
        params['confidence'] = min(0.9, max(0.1, float(params['confidence'])))
    except (TypeError, ValueError):
        params['confidence'] = DEFAULT_PARAMS['confidence']
    if not isinstance(params.get('activeWindow'), dict):
        params['activeWindow'] = DEFAULT_PARAMS['activeWindow']
    return params


# ---------------------------------------------------------------------------
# Estado desejado (escrito pelo `apply`) e validação do que vem do Ops
# ---------------------------------------------------------------------------

def validate_apply(data):
    if not isinstance(data, dict):
        raise ValueError('INVALID_CROP_MODE_REQUEST')
    activation = data.get('activationId')
    version = data.get('version')
    if not isinstance(activation, str) or not re.fullmatch(r'[A-Za-z0-9-]{1,64}', activation):
        raise ValueError('INVALID_CROP_MODE_REQUEST')
    if not isinstance(version, int) or version < 1:
        raise ValueError('INVALID_CROP_MODE_REQUEST')
    expires = data.get('expiresAt')
    if expires is not None and parse_iso(expires) is None:
        raise ValueError('INVALID_CROP_MODE_REQUEST')
    monitors = data.get('monitors')
    if not isinstance(monitors, list) or len(monitors) > 32:
        raise ValueError('INVALID_CROP_MODE_REQUEST')
    clean = []
    for m in monitors:
        if not isinstance(m, dict) or not isinstance(m.get('monitorId'), str) or not MONITOR_ID.match(m['monitorId']):
            raise ValueError('INVALID_CROP_MODE_REQUEST')
        if not isinstance(m.get('incidentId'), str) or not re.fullmatch(r'[A-Za-z0-9-]{1,64}', m['incidentId']):
            raise ValueError('INVALID_CROP_MODE_REQUEST')
        close_at = m.get('closeAt')
        if close_at is not None and parse_iso(close_at) is None:
            raise ValueError('INVALID_CROP_MODE_REQUEST')
        clean.append({'monitorId': m['monitorId'], 'incidentId': m['incidentId'], 'closeAt': close_at})
    if len({m['monitorId'] for m in clean}) != len(clean):
        raise ValueError('INVALID_CROP_MODE_REQUEST')
    return {'activationId': activation, 'version': version, 'expiresAt': expires,
            'params': merged_params(data.get('params')), 'monitors': clean, 'appliedAt': iso(time.time())}


def effective_close(monitor, desired):
    """Horário em que a câmera deve parar: o mais cedo entre `closeAt` e `expiresAt`."""
    times = [t for t in (parse_iso(monitor.get('closeAt')), parse_iso(desired.get('expiresAt'))) if t is not None]
    return min(times) if times else None


# ---------------------------------------------------------------------------
# Decisão de abrir/fechar (pura, testada em test_crop_mode.py)
# ---------------------------------------------------------------------------

class Planner:
    """Estado de uma câmera entre checagens. Devolve cortes `(start, end)` a gravar."""

    def __init__(self, params, saved=None):
        self.params = params
        saved = saved or {}
        self.session_start = saved.get('sessionStart')
        self.positives = int(saved.get('positives') or 0)
        self.negatives = int(saved.get('negatives') or 0)
        self.last_empty = saved.get('lastEmptyAt')

    def snapshot(self):
        return {'sessionStart': self.session_start, 'positives': self.positives, 'negatives': self.negatives, 'lastEmptyAt': self.last_empty}

    def buffer_seconds(self):
        """Quanto vídeo guardar antes de abrir: pre-roll mais as checagens de confirmação."""
        return self.params['preRollSeconds'] + self.params['detectionIntervalSeconds'] * (self.params['confirmChecks'] - 1)

    def check(self, now, occupied):
        cuts = []
        if occupied:
            self.negatives = 0
            if self.session_start is None:
                self.positives += 1
                if self.positives >= self.params['confirmChecks']:
                    earliest = now - self.buffer_seconds()
                    self.session_start = max(earliest, self.last_empty) if self.last_empty is not None else earliest
                    self.positives = 0
        else:
            self.positives = 0
            self.last_empty = now
            if self.session_start is not None:
                self.negatives += 1
                if self.negatives >= self.params['absenceChecks']:
                    cuts.append((self.session_start, now))
                    self.session_start = None
                    self.negatives = 0
        return cuts

    def tick(self, now):
        """Teto de duração: corta e continua do mesmo ponto, sem lacuna."""
        cuts = []
        limit = self.params['maxFileSeconds']
        while self.session_start is not None and now - self.session_start >= limit:
            end = self.session_start + limit
            cuts.append((self.session_start, end))
            self.session_start = end
        return cuts

    def close(self, at):
        cuts = []
        if self.session_start is not None and at > self.session_start:
            cuts.append((self.session_start, at))
        self.session_start = None
        self.positives = self.negatives = 0
        return cuts

    def keep_since(self, now):
        """Segmentos anteriores a isto podem ser apagados."""
        if self.session_start is not None:
            return self.session_start - SEGMENT_SECONDS
        return now - self.buffer_seconds() - 2 * SEGMENT_SECONDS


# ---------------------------------------------------------------------------
# Segmentos
# ---------------------------------------------------------------------------

def segments(folder):
    """Segmentos completos ordenados: [(inicio_epoch, path)]. O mais novo está sendo escrito."""
    items = []
    for path in Path(folder).glob('*.ts'):
        if re.fullmatch(r'\d{9,11}', path.stem):
            items.append((int(path.stem), path))
    items.sort()
    return items[:-1] if items else []


def select_segments(items, start, end):
    return [(t, p) for t, p in items if t + SEGMENT_SECONDS > start and t < end]


# ---------------------------------------------------------------------------
# Detector de pessoas (YOLO nano ONNX, CPU)
# ---------------------------------------------------------------------------

class Detector:
    SIZE = 640

    def __init__(self, model=MODEL_FILE):
        import numpy  # noqa: F401  (falha cedo se faltar)
        import onnxruntime as ort
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.session = ort.InferenceSession(str(model), sess_options=options, providers=['CPUExecutionProvider'])
        self.input = self.session.get_inputs()[0].name

    @staticmethod
    def frames(segment, count=3):
        """Até `count` quadros RGB 640x640 (letterbox) do segmento, mais o tamanho original."""
        import numpy as np
        size = Detector.SIZE
        probe = subprocess.run(['ffprobe', '-v', 'error', '-select_streams', 'v:0', '-show_entries', 'stream=width,height',
                                '-of', 'json', str(segment)], capture_output=True, text=True, timeout=30)
        stream = (json.loads(probe.stdout or '{}').get('streams') or [{}])[0]
        width, height = int(stream.get('width') or 0), int(stream.get('height') or 0)
        if not width or not height:
            return [], (0, 0)
        vf = f'fps=1,scale={size}:{size}:force_original_aspect_ratio=decrease,pad={size}:{size}:-1:-1:color=0x727272'
        out = subprocess.run(['ffmpeg', '-nostdin', '-loglevel', 'error', '-i', str(segment), '-vf', vf, '-frames:v', str(count),
                              '-f', 'rawvideo', '-pix_fmt', 'rgb24', 'pipe:1'], capture_output=True, timeout=60).stdout
        frame = size * size * 3
        return [np.frombuffer(out[i:i + frame], dtype=np.uint8).reshape(size, size, 3) for i in range(0, len(out) - frame + 1, frame)], (width, height)

    def people(self, frame, original, confidence, roi=None):
        import numpy as np
        blob = (frame.astype(np.float32) / 255.0).transpose(2, 0, 1)[None]
        pred = np.squeeze(self.session.run(None, {self.input: blob})[0]).T
        scores = pred[:, 4]  # classe 0 = pessoa
        keep = scores >= confidence
        boxes, scores = pred[keep, :4], scores[keep]
        if not len(boxes):
            return 0
        xyxy = np.stack([boxes[:, 0] - boxes[:, 2] / 2, boxes[:, 1] - boxes[:, 3] / 2, boxes[:, 0] + boxes[:, 2] / 2, boxes[:, 1] + boxes[:, 3] / 2], axis=1)
        chosen = nms(xyxy, scores, 0.45)
        if not roi:
            return len(chosen)
        width, height = original
        scale = min(self.SIZE / width, self.SIZE / height)
        pad_x, pad_y = (self.SIZE - width * scale) / 2, (self.SIZE - height * scale) / 2
        count = 0
        for i in chosen:
            # Ponto dos pés (centro de baixo da caixa), em coordenadas normalizadas da imagem original.
            fx = ((xyxy[i, 0] + xyxy[i, 2]) / 2 - pad_x) / scale / width
            fy = (xyxy[i, 3] - pad_y) / scale / height
            if point_in_polygon(fx, fy, roi):
                count += 1
        return count


def nms(boxes, scores, threshold):
    import numpy as np
    order = scores.argsort()[::-1]
    keep = []
    while order.size:
        i = order[0]
        keep.append(int(i))
        xx1 = np.maximum(boxes[i, 0], boxes[order[1:], 0])
        yy1 = np.maximum(boxes[i, 1], boxes[order[1:], 1])
        xx2 = np.minimum(boxes[i, 2], boxes[order[1:], 2])
        yy2 = np.minimum(boxes[i, 3], boxes[order[1:], 3])
        inter = np.maximum(0, xx2 - xx1) * np.maximum(0, yy2 - yy1)
        area = lambda j: (boxes[j, 2] - boxes[j, 0]) * (boxes[j, 3] - boxes[j, 1])
        iou = inter / (area(i) + area(order[1:]) - inter + 1e-9)
        order = order[1:][iou < threshold]
    return keep


def point_in_polygon(x, y, polygon):
    inside = False
    n = len(polygon)
    for i in range(n):
        x1, y1 = polygon[i]
        x2, y2 = polygon[(i + 1) % n]
        if (y1 > y) != (y2 > y) and x < (x2 - x1) * (y - y1) / ((y2 - y1) or 1e-12) + x1:
            inside = not inside
    return inside


# ---------------------------------------------------------------------------
# Gravação (um ffmpeg por câmera, só enquanto ativa e dentro da janela)
# ---------------------------------------------------------------------------

def rtsp_timeout_flag():
    try:
        text = subprocess.run(['ffmpeg', '-hide_banner', '-h', 'demuxer=rtsp'], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        text = ''
    return '-stimeout' if '-stimeout' in text else '-timeout'


class Recorder:
    def __init__(self, monitor_id, source, folder):
        self.monitor_id, self.source, self.folder = monitor_id, source, Path(folder)
        self.process = None
        self.started = 0.0
        self.failures = 0

    def command(self):
        flag = rtsp_timeout_flag()
        return ['ffmpeg', '-nostdin', '-loglevel', 'error', '-rtsp_transport', self.source.get('rtspTransport') or 'tcp', flag, '10000000',
                '-i', self.source['rtspUrl'], '-map', '0:v:0', '-map', '0:a:0?', '-c:v', 'copy', '-c:a', 'aac', '-b:a', '64k',
                '-f', 'segment', '-segment_time', str(SEGMENT_SECONDS), '-segment_format', 'mpegts', '-strftime', '1',
                str(self.folder / '%s.ts')]

    def ensure(self):
        if self.process and self.process.poll() is None:
            return
        if self.process:
            self.failures += 1
        # Backoff simples para câmera fora do ar.
        if time.time() - self.started < min(60, 5 * self.failures):
            return
        self.folder.mkdir(parents=True, exist_ok=True)
        self.started = time.time()
        self.process = subprocess.Popen(self.command(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process = None

    def healthy(self):
        """Algum segmento novo nos últimos 30 s."""
        newest = max((p.stat().st_mtime for p in self.folder.glob('*.ts')), default=0)
        return time.time() - newest < 30


def build_file(monitor_id, incident_id, cut, items, params):
    """Concatena os segmentos do corte num MP4. Devolve o manifesto ou None (curto demais/sem vídeo)."""
    start, end = cut
    chosen = select_segments(items, start, end)
    if not chosen:
        return None
    recorded_at = chosen[0][0]
    outbox = ROOT / 'outbox'
    outbox.mkdir(parents=True, exist_ok=True)
    name = f'contingency-{incident_id}-{recorded_at}.mp4'
    target = outbox / name
    listing = outbox / (name + '.txt')
    listing.write_text(''.join(f"file '{p}'\n" for _, p in chosen))
    try:
        subprocess.run(['ffmpeg', '-nostdin', '-loglevel', 'error', '-y', '-f', 'concat', '-safe', '0', '-i', str(listing),
                        '-c', 'copy', '-bsf:a', 'aac_adtstoasc', '-movflags', '+faststart', str(target)],
                       check=True, capture_output=True, timeout=1800)
    finally:
        listing.unlink(missing_ok=True)
    probe = subprocess.run(['ffprobe', '-v', 'error', '-show_entries', 'format=duration', '-of', 'json', str(target)],
                           capture_output=True, text=True, timeout=60)
    duration = float((json.loads(probe.stdout or '{}').get('format') or {}).get('duration') or 0)
    if duration < max(1, params['minFileSeconds']):
        target.unlink(missing_ok=True)
        return None
    digest = hashlib.sha256()
    with open(target, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(chunk)
    manifest = {'incidentId': incident_id, 'monitorId': monitor_id, 'sourceFileName': name, 'file': str(target),
                'recordedAt': iso(recorded_at), 'endedAt': iso(recorded_at + duration), 'durationSeconds': round(duration, 3),
                'sizeBytes': target.stat().st_size, 'checksum': digest.hexdigest(), 'contentType': 'video/mp4',
                'attempts': 0, 'nextAttemptAt': 0, 'receipt': None}
    atomic_json(outbox / (name + '.json'), manifest)
    return manifest


# ---------------------------------------------------------------------------
# Upload pelas rotas da contingência
# ---------------------------------------------------------------------------

class PermanentError(Exception):
    pass


class Uploader:
    def __init__(self):
        self.upload = read_json(UPLOAD_CONFIG, {}) or {}
        self.base = str(self.upload.get('backendUrl') or '').rstrip('/')

    def token(self):
        path = DEVICE_CLIENT_CONFIG
        if path.stat().st_mode & 0o077:
            raise PermanentError('DEVICE_TOKEN_FILE_NOT_PRIVATE')
        settings = json.loads(path.read_text())
        return settings.get('deviceToken') or settings.get('deviceGatewayToken')

    def post(self, path, payload=None):
        if urllib.parse.urlsplit(self.base).scheme != 'https':
            raise PermanentError('HTTPS_BACKEND_REQUIRED')
        body = json.dumps(payload).encode() if payload is not None else b''
        request = urllib.request.Request(self.base + path, body, {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + self.token(),
                                                                 'User-Agent': BACKEND_USER_AGENT}, method='POST')
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                raw = response.read(1024 * 1024)
                return response.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as error:
            raw = error.read(64 * 1024)
            error.close()
            try:
                return error.code, json.loads(raw)
            except ValueError:
                return error.code, {}

    def put(self, url, file, headers, size, params):
        if urllib.parse.urlsplit(url).scheme != 'https' or any(c in url for c in '\r\n"'):
            raise PermanentError('INVALID_UPLOAD_URL')
        header_args = []
        for key, value in (headers or {'Content-Type': 'video/mp4'}).items():
            if not isinstance(key, str) or not isinstance(value, str) or ':' in key or any(c in key + value for c in '\r\n\x00'):
                raise PermanentError('INVALID_UPLOAD_HEADERS')
            header_args += ['--header', f'{key}: {value}']
        rate = params['liveUploadBytesPerSecond'] if LIVE_ACTIVE_FILE.exists() else params['uploadBytesPerSecond']
        max_time = int(size / max(1, rate) * 2) + 600
        process = subprocess.run(['curl', '--silent', '--fail', '--proto', '=https', '--connect-timeout', '15', '--max-time', str(max_time),
                                  '--limit-rate', str(rate), '--upload-file', file, *header_args, '--config', '-'],
                                 input=f'url = "{url}"\n', text=True, capture_output=True, timeout=max_time + 30)
        if process.returncode:
            raise OSError('UPLOAD_FAILED')

    def deliver(self, manifest, params, save):
        """Uma tentativa completa. Lança OSError (transitório) ou PermanentError."""
        receipt = manifest.get('receipt') or {}
        if receipt.get('stage') != 'uploaded':
            payload = {k: manifest[k] for k in ('incidentId', 'monitorId', 'sourceFileName', 'recordedAt', 'endedAt', 'durationSeconds', 'sizeBytes', 'checksum', 'contentType')}
            status, body = self.post('/internal/court-recordings', payload)
            code = body.get('code') if isinstance(body, dict) else None
            if status == 409 and code == 'COURT_RECORDING_ALREADY_UPLOADED':
                recording_id = ((body.get('details') or {}).get('courtRecordingId'))
                if not recording_id:
                    raise PermanentError('COURT_RECORDING_ID_MISSING')
                receipt = {'courtRecordingId': recording_id, 'stage': 'uploaded'}
                save(receipt)
            elif status in (401, 403, 404, 409, 422):
                raise PermanentError(code or f'HTTP_{status}')
            elif status >= 300:
                raise OSError(code or f'HTTP_{status}')
            else:
                receipt = {'courtRecordingId': body['courtRecordingId'], 'stage': 'upload_pending'}
                save(receipt)
                if body.get('method', 'PUT') != 'PUT':
                    raise PermanentError('UNSUPPORTED_UPLOAD_METHOD')
                self.put(body['uploadUrl'], manifest['file'], body.get('headers'), manifest['sizeBytes'], params)
                receipt = {'courtRecordingId': body['courtRecordingId'], 'stage': 'uploaded'}
                save(receipt)
        recording = urllib.parse.quote(receipt['courtRecordingId'], safe='')
        status, body = self.post(f'/internal/court-recordings/{recording}/upload-complete')
        code = body.get('code') if isinstance(body, dict) else None
        if status == 424 and code == 'COURT_RECORDING_QUEUE_FAILED':
            return  # O arquivo já está no R2; o job de manutenção do backend republica sozinho.
        if status == 424 and code == 'SOURCE_OBJECT_NOT_FOUND':
            save(None)  # O PUT não chegou: pede URL nova e envia de novo.
            raise OSError(code)
        if status >= 300:
            raise OSError(code or f'HTTP_{status}')

    def report_fail(self, manifest, code):
        receipt = manifest.get('receipt') or {}
        if receipt.get('courtRecordingId'):
            recording = urllib.parse.quote(receipt['courtRecordingId'], safe='')
            try:
                self.post(f'/internal/court-recordings/{recording}/upload-fail', {'errorCode': code, 'errorMessage': 'Falha definitiva no envio pela Raspberry'})
            except Exception:
                pass


def pending_manifests():
    out = []
    for path in sorted((ROOT / 'outbox').glob('*.mp4.json')):
        manifest = read_json(path)
        if isinstance(manifest, dict) and Path(manifest.get('file', '')).exists():
            out.append((path, manifest))
    return out


def upload_loop(stop, params_ref, errors):
    uploader = None
    while not stop.is_set():
        try:
            uploader = uploader or Uploader()
            for path, manifest in pending_manifests():
                if stop.is_set() or manifest.get('nextAttemptAt', 0) > time.time():
                    continue

                def save(receipt, path=path, manifest=manifest):
                    manifest['receipt'] = receipt
                    atomic_json(path, manifest)
                try:
                    uploader.deliver(manifest, params_ref['params'], save)
                    Path(manifest['file']).unlink(missing_ok=True)
                    path.unlink(missing_ok=True)
                    errors.pop(manifest['monitorId'], None)
                except PermanentError as error:
                    uploader.report_fail(manifest, str(error))
                    failed = ROOT / 'failed'
                    failed.mkdir(parents=True, exist_ok=True)
                    shutil.move(manifest['file'], failed / Path(manifest['file']).name)
                    manifest['error'] = str(error)
                    atomic_json(failed / path.name, manifest)
                    path.unlink(missing_ok=True)
                    errors[manifest['monitorId']] = ('UPLOAD_REJECTED', str(error))
                except Exception as error:
                    manifest['attempts'] = int(manifest.get('attempts') or 0) + 1
                    manifest['nextAttemptAt'] = time.time() + min(900, 15 * 2 ** min(6, manifest['attempts'] - 1))
                    manifest['lastError'] = str(error)[:120]
                    atomic_json(path, manifest)
        except Exception:
            pass
        stop.wait(10)


# ---------------------------------------------------------------------------
# Daemon
# ---------------------------------------------------------------------------

def disk_free():
    path = ROOT
    while not path.exists() and path != path.parent:
        path = path.parent
    stat = os.statvfs(path)
    return stat.f_bavail * stat.f_frsize


def camera_source(monitor_id):
    monitors = (read_json(DEVICE_CLIENT_CONFIG, {}) or {}).get('monitors') or {}
    source = monitors.get(monitor_id) or {}
    return source if source.get('rtspUrl') else None


class Daemon:
    def __init__(self):
        self.recorders = {}
        self.planners = {}
        self.runtime = read_json(ROOT / 'runtime.json', {}) or {}
        self.errors = {}
        self.detector = None
        self.detector_error = None
        self.next_check = {}
        self.stop = threading.Event()
        self.params_ref = {'params': dict(DEFAULT_PARAMS)}

    def get_detector(self):
        if self.detector is None and self.detector_error is None:
            try:
                self.detector = Detector()
            except Exception as error:
                self.detector_error = f'{type(error).__name__}'
        return self.detector

    def occupied(self, monitor_id, params):
        """True/False, ou None se não deu para olhar (sem segmento ou sem detector)."""
        items = segments(ROOT / 'segments' / monitor_id)
        if not items:
            return None, None
        detector = self.get_detector()
        if not detector:
            return None, None
        best = 0
        for _, segment in items[-2:]:
            frames, original = Detector.frames(segment)
            for frame in frames:
                best = max(best, detector.people(frame, original, params['confidence'], params.get('roi')))
        return best > 0, best

    def finalize(self, monitor_id, incident_id, cuts, params):
        items = segments(ROOT / 'segments' / monitor_id)
        for cut in cuts:
            try:
                build_file(monitor_id, incident_id, cut, items, params)
            except Exception as error:
                self.errors[monitor_id] = ('FILE_BUILD_FAILED', type(error).__name__)

    def prune(self, monitor_id, keep_since):
        for start, path in segments(ROOT / 'segments' / monitor_id):
            if start + SEGMENT_SECONDS < keep_since:
                path.unlink(missing_ok=True)

    def run_once(self):
        now = time.time()
        desired = read_json(ROOT / 'state.json', {}) or {}
        params = merged_params(desired.get('params'))
        self.params_ref['params'] = params
        monitors = {m['monitorId']: m for m in desired.get('monitors') or []}
        window = in_window(now, params['activeWindow'])
        free = disk_free()

        for monitor_id in list(self.recorders):
            if monitor_id not in monitors:
                self.recorders.pop(monitor_id).stop()

        for monitor_id, m in monitors.items():
            planner = self.planners.get(monitor_id)
            if planner is None:
                planner = self.planners[monitor_id] = Planner(params, (self.runtime.get(monitor_id) or {}).get('planner'))
            planner.params = params
            info = self.runtime.setdefault(monitor_id, {})
            info['incidentId'] = m['incidentId']
            close_at = effective_close(m, desired)
            cuts = []
            if close_at is not None and now >= close_at:
                cuts += planner.close(close_at)
                info['state'] = 'CLOSED'
                info['closedAt'] = info.get('closedAt') or iso(close_at)
            elif not window:
                # Primeira volta depois do fim da janela (o ciclo é de 5 s).
                cuts += planner.close(now)
                info['state'] = 'IDLE'
            elif free < MIN_FREE_BYTES:
                cuts += planner.close(now)
                info['state'] = 'FAILED'
                self.errors[monitor_id] = ('DISK_LOW', f'{free // 1024 ** 2} MB livres')
            else:
                source = camera_source(monitor_id)
                if not source:
                    info['state'] = 'FAILED'
                    self.errors[monitor_id] = ('CAMERA_SOURCE_MISSING', 'Câmera sem RTSP na configuração do device')
                else:
                    recorder = self.recorders.get(monitor_id)
                    if recorder is None:
                        recorder = self.recorders[monitor_id] = Recorder(monitor_id, source, ROOT / 'segments' / monitor_id)
                    recorder.ensure()
                    cuts += planner.tick(now)
                    if now >= self.next_check.get(monitor_id, 0) and segments(ROOT / 'segments' / monitor_id):
                        self.next_check[monitor_id] = now + params['detectionIntervalSeconds']
                        occupied, people = self.occupied(monitor_id, params)
                        info['lastCheckAt'] = iso(now)
                        info['lastPeople'] = people
                        if occupied is not None:
                            cuts += planner.check(now, occupied)
                    if self.detector_error:
                        self.errors[monitor_id] = ('DETECTOR_UNAVAILABLE', self.detector_error)
                    elif monitor_id in self.recorders and not recorder.healthy() and time.time() - recorder.started > 45:
                        self.errors[monitor_id] = ('CAMERA_UNREACHABLE', 'Sem vídeo da câmera há mais de 30 s')
                    elif self.errors.get(monitor_id, ('',))[0] in ('CAMERA_UNREACHABLE', 'DETECTOR_UNAVAILABLE', 'DISK_LOW', 'CAMERA_SOURCE_MISSING'):
                        self.errors.pop(monitor_id, None)
                    info['state'] = 'FAILED' if monitor_id in self.errors and self.errors[monitor_id][0] != 'UPLOAD_REJECTED' else \
                        ('RECORDING' if planner.session_start is not None else 'MONITORING')
            if info['state'] in ('CLOSED', 'IDLE') or (info['state'] == 'FAILED' and self.errors.get(monitor_id, ('',))[0] == 'DISK_LOW'):
                recorder = self.recorders.pop(monitor_id, None)
                if recorder:
                    recorder.stop()
            if cuts:
                self.finalize(monitor_id, m['incidentId'], cuts, params)
            info['recordingSince'] = iso(planner.session_start)
            info['planner'] = planner.snapshot()
            error = self.errors.get(monitor_id)
            info['errorCode'], info['errorMessage'] = (error if error else (None, None))
            self.prune(monitor_id, planner.keep_since(now) if info['state'] not in ('CLOSED', 'IDLE') else now + SEGMENT_SECONDS)

        # Câmeras que saíram do estado desejado: fecha o que estava aberto e limpa.
        for monitor_id in [k for k in self.runtime if k not in monitors and not k.startswith('_')]:
            info = self.runtime.pop(monitor_id)
            planner = self.planners.pop(monitor_id, None)
            if planner and info.get('incidentId'):
                self.finalize(monitor_id, info['incidentId'], planner.close(now), params)
            shutil.rmtree(ROOT / 'segments' / monitor_id, ignore_errors=True)

        self.runtime['_meta'] = {'activationId': desired.get('activationId'), 'version': desired.get('version', 0), 'updatedAt': iso(now), 'inWindow': window}
        atomic_json(ROOT / 'runtime.json', self.runtime)

    def run(self):
        ROOT.mkdir(parents=True, exist_ok=True)
        signal.signal(signal.SIGTERM, lambda *_: self.stop.set())
        threading.Thread(target=upload_loop, args=(self.stop, self.params_ref, self.errors), daemon=True).start()
        # Reinício: a sessão aberta antes da queda é fechada no último segmento íntegro.
        for monitor_id, info in list(self.runtime.items()):
            if monitor_id.startswith('_') or not isinstance(info, dict):
                continue
            planner_state = info.get('planner') or {}
            if planner_state.get('sessionStart') and info.get('incidentId'):
                items = segments(ROOT / 'segments' / monitor_id)
                if items:
                    end = items[-1][0] + SEGMENT_SECONDS
                    self.finalize(monitor_id, info['incidentId'], [(planner_state['sessionStart'], end)], merged_params((read_json(ROOT / 'state.json', {}) or {}).get('params')))
                planner_state['sessionStart'] = None
        while not self.stop.is_set():
            try:
                self.run_once()
            except Exception as error:
                print(f'crop-mode: ciclo falhou: {type(error).__name__}', file=sys.stderr, flush=True)
            self.stop.wait(5)
        for recorder in self.recorders.values():
            recorder.stop()


# ---------------------------------------------------------------------------
# Operações chamadas pelo agente (rotas /crop-mode/*, root)
# ---------------------------------------------------------------------------

class Failure(ValueError):
    """Erro com código para o Ops (`{"errorCode": ..., "detail": ...}`)."""

    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code = code
        self.detail = detail


def platform_supported():
    import platform
    return platform.machine() in SUPPORTED_MACHINES


def require_platform():
    if not platform_supported():
        import platform
        raise Failure('CROP_MODE_UNSUPPORTED_PLATFORM', f'arquitetura {platform.machine()} sem onnxruntime; use Raspberry OS 64 bits')


def clock_synced():
    try:
        return subprocess.run(['timedatectl', 'show', '--property=NTPSynchronized', '--value'], capture_output=True, text=True, timeout=5).stdout.strip() == 'yes'
    except Exception:
        return None


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def model_present():
    """Barato (sem hash): o sha256 é conferido ao receber e ao instalar."""
    try:
        return MODEL_FILE.stat().st_size == MODEL_SIZE
    except OSError:
        return False


def installed():
    return (INSTALL_DIR / 'crop_mode.py').exists() and model_present() and (INSTALL_DIR / 'venv/bin/python').exists() and SERVICE_FILE.exists()


def source_file():
    return Path(__file__).resolve()


def code_current(source=None):
    """O daemon instalado roda o mesmo crop_mode.py que veio com este agente?"""
    try:
        return (INSTALL_DIR / 'crop_mode.py').read_bytes() == Path(source or source_file()).read_bytes()
    except OSError:
        return False


def service_state():
    try:
        return subprocess.run(['systemctl', 'is-active', SERVICE_NAME], capture_output=True, text=True, timeout=10).stdout.strip() or 'unknown'
    except Exception:
        return 'unknown'


def status(agent_version=None):
    desired = read_json(ROOT / 'state.json', {}) or {}
    runtime = read_json(ROOT / 'runtime.json', {}) or {}
    meta = runtime.get('_meta') or {}
    service = service_state()
    pending = {}
    for _, manifest in pending_manifests():
        files, size = pending.get(manifest['monitorId'], (0, 0))
        pending[manifest['monitorId']] = (files + 1, size + int(manifest.get('sizeBytes') or 0))
    monitors = []
    for m in desired.get('monitors') or []:
        info = runtime.get(m['monitorId']) or {}
        stale = meta.get('version') != desired.get('version') or service != 'active'
        state = 'PENDING_DEVICE' if stale and not info else info.get('state') or 'PENDING_DEVICE'
        files, size = pending.get(m['monitorId'], (0, 0))
        monitors.append({'monitorId': m['monitorId'], 'incidentId': m['incidentId'], 'state': state, 'closed': state == 'CLOSED',
                         'lastCheckAt': info.get('lastCheckAt'), 'lastPeople': info.get('lastPeople'), 'recordingSince': info.get('recordingSince'),
                         'pendingFiles': files, 'pendingBytes': size, 'errorCode': info.get('errorCode'), 'errorMessage': info.get('errorMessage')})
    params = merged_params(desired.get('params'))
    is_installed = installed()
    return {'supported': platform_supported(), 'cropModeVersion': CROP_MODE_VERSION, 'installed': is_installed,
            'codeCurrent': is_installed and code_current(), 'modelPresent': model_present(), 'service': service,
            'install': install_status(),
            'activationId': desired.get('activationId'), 'version': int(desired.get('version') or 0), 'reportedAt': iso(time.time()),
            'agentVersion': agent_version, 'clockSynced': clock_synced(), 'diskFreeBytes': disk_free(),
            'inWindow': in_window(time.time(), params['activeWindow']), 'monitors': monitors}


def apply(data, agent_version=None, wait_seconds=15):
    if not installed():
        raise Failure('CROP_MODE_NOT_INSTALLED', 'CropMode não instalado nesta Raspberry')
    desired = validate_apply(data)
    current = read_json(ROOT / 'state.json', {}) or {}
    # Versão antiga da MESMA ativação (resposta atrasada, retry) nunca volta o estado.
    if current.get('activationId') == desired['activationId'] and int(current.get('version') or 0) > desired['version']:
        return status(agent_version)
    atomic_json(ROOT / 'state.json', desired)
    subprocess.run(['systemctl', 'enable', '--now', SERVICE_NAME], capture_output=True, timeout=30)
    # O daemon relê o estado a cada 5 s; espera uma volta para o status já refletir a versão nova.
    deadline = time.time() + wait_seconds
    while time.time() < deadline:
        meta = (read_json(ROOT / 'runtime.json', {}) or {}).get('_meta') or {}
        if meta.get('activationId') == desired['activationId'] and meta.get('version') == desired['version']:
            break
        time.sleep(1)
    return status(agent_version)


# ---------------------------------------------------------------------------
# Modelo (enviado pelo Ops em pedaços) e instalação em segundo plano
# ---------------------------------------------------------------------------

def receive_model(offset, chunk):
    """Grava um pedaço do modelo. `offset` 0 recomeça; os demais precisam continuar
    exatamente de onde o arquivo parcial parou. No último pedaço confere o sha256
    e só então publica o modelo."""
    require_platform()
    if not isinstance(offset, int) or offset < 0 or not isinstance(chunk, (bytes, bytearray)) or not chunk or len(chunk) > MODEL_CHUNK_MAX:
        raise Failure('INVALID_CROP_MODE_REQUEST', 'pedaço do modelo inválido')
    if model_present() and sha256_file(MODEL_FILE) == MODEL_SHA256:
        return {'received': MODEL_SIZE, 'size': MODEL_SIZE, 'complete': True}
    INSTALL_DIR.mkdir(parents=True, exist_ok=True)
    current = MODEL_PART.stat().st_size if offset and MODEL_PART.exists() else 0
    if offset != current:
        raise Failure('CROP_MODE_MODEL_OFFSET', f'esperado offset {current}')
    if offset + len(chunk) > MODEL_SIZE:
        MODEL_PART.unlink(missing_ok=True)
        raise Failure('CROP_MODE_MODEL_CHECKSUM', 'modelo maior que o esperado')
    fd = os.open(MODEL_PART, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | (os.O_TRUNC if offset == 0 else 0), 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.seek(offset)
        f.write(chunk)
        f.flush()
        os.fsync(f.fileno())
    received = offset + len(chunk)
    if received < MODEL_SIZE:
        return {'received': received, 'size': MODEL_SIZE, 'complete': False}
    if sha256_file(MODEL_PART) != MODEL_SHA256:
        MODEL_PART.unlink(missing_ok=True)
        raise Failure('CROP_MODE_MODEL_CHECKSUM', 'sha256 do modelo não confere')
    os.replace(MODEL_PART, MODEL_FILE)
    return {'received': MODEL_SIZE, 'size': MODEL_SIZE, 'complete': True}


SERVICE_UNIT = """[Unit]
Description=Gravae CropMode (gravacao por falha da botoeira)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/gravae-crop-mode/venv/bin/python /opt/gravae-crop-mode/crop_mode.py run
Restart=always
RestartSec=10
Nice=10
CPUQuota=60%
MemoryMax=512M
IOWeight=20
UMask=0077
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"""

#: Etapas da instalação e o progresso (%) ao terminar cada uma.
INSTALL_STEPS = (('packages', 15), ('code', 20), ('venv', 30), ('pip', 75), ('verify', 90), ('service', 100))
_install_lock = threading.Lock()
_install = {'state': 'idle', 'step': None, 'progress': 0, 'startedAt': None, 'finishedAt': None, 'errorCode': None, 'detail': None}


def install_status():
    with _install_lock:
        return dict(_install)


def _tail(text, limit=300):
    text = re.sub(r'\s+', ' ', text or '').strip()
    return text[-limit:] if text else None


def _run(args, timeout=300):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Failure('INSTALL_FAILED', f'tempo excedido: {os.path.basename(args[0])}')
    except OSError as error:
        raise Failure('INSTALL_FAILED', f'{os.path.basename(args[0])}: {type(error).__name__}')
    if result.returncode:
        raise Failure('INSTALL_FAILED', _tail(result.stderr or result.stdout) or f'{os.path.basename(args[0])} saiu com {result.returncode}')
    return result


def _write(path, text, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.new')
    temp.write_text(text)
    os.chmod(temp, mode)
    os.replace(temp, path)


def install_blocking(source=None, progress=lambda step, pct: None):
    """Instala ou repara o daemon. Idempotente: o que já está certo é pulado.
    Não mexe no estado desejado (nenhuma câmera passa a gravar por isto)."""
    require_platform()
    if not model_present() or sha256_file(MODEL_FILE) != MODEL_SHA256:
        raise Failure('CROP_MODE_MODEL_MISSING', 'modelo do detector ausente ou corrompido; envie de novo')
    steps = dict(INSTALL_STEPS)

    progress('packages', 0)
    if any(not shutil.which(binary) for binary in ('ffmpeg', 'ffprobe', 'curl')):
        _run(['apt-get', 'update'], timeout=600)
        _run(['apt-get', 'install', '-y', 'ffmpeg', 'curl', 'python3-venv'], timeout=1800)
    progress('code', steps['packages'])
    INSTALL_DIR.mkdir(parents=True, exist_ok=True)
    _write(INSTALL_DIR / 'crop_mode.py', Path(source or source_file()).read_text())

    progress('venv', steps['code'])
    python = INSTALL_DIR / 'venv/bin/python'
    if not python.exists():
        try:
            _run(['python3', '-m', 'venv', str(INSTALL_DIR / 'venv')])
        except Failure:
            shutil.rmtree(INSTALL_DIR / 'venv', ignore_errors=True)
            _run(['apt-get', 'install', '-y', 'python3-venv'], timeout=1800)
            _run(['python3', '-m', 'venv', str(INSTALL_DIR / 'venv')])

    progress('pip', steps['venv'])
    try:
        _run([str(python), '-c', 'import numpy, onnxruntime'], timeout=120)
    except Failure:
        _run([str(python), '-m', 'pip', 'install', '--no-cache-dir', 'numpy<3', 'onnxruntime>=1.17,<2'], timeout=2400)
        _run([str(python), '-c', 'import numpy, onnxruntime'], timeout=120)

    # O modelo precisa carregar de verdade nesta CPU antes de declarar instalado.
    progress('verify', steps['pip'])
    _run([str(python), '-c', 'import sys, onnxruntime as o; o.InferenceSession(sys.argv[1], providers=["CPUExecutionProvider"])', str(MODEL_FILE)], timeout=300)

    progress('service', steps['verify'])
    ROOT.mkdir(parents=True, exist_ok=True)
    os.chmod(ROOT, 0o700)
    _write(SERVICE_FILE, SERVICE_UNIT)
    _run(['systemctl', 'daemon-reload'], timeout=60)
    _run(['systemctl', 'enable', SERVICE_NAME], timeout=60)
    _run(['systemctl', 'restart', SERVICE_NAME], timeout=60)
    progress(None, 100)


def _install_worker(source):
    def progress(step, pct):
        with _install_lock:
            _install.update({'step': step, 'progress': pct})
    try:
        install_blocking(source, progress)
        outcome = {'state': 'done', 'errorCode': None, 'detail': None}
    except Failure as error:
        outcome = {'state': 'failed', 'errorCode': error.code, 'detail': error.detail}
    except Exception as error:
        outcome = {'state': 'failed', 'errorCode': 'INSTALL_FAILED', 'detail': type(error).__name__}
    with _install_lock:
        _install.update(outcome, finishedAt=iso(time.time()))


def start_install(source=None):
    """Dispara a instalação em segundo plano e devolve na hora. Uma por vez."""
    require_platform()
    if not model_present():
        raise Failure('CROP_MODE_MODEL_MISSING', 'envie o modelo antes de instalar')
    with _install_lock:
        if _install['state'] == 'running':
            return {'started': False, 'install': dict(_install)}
        _install.update({'state': 'running', 'step': 'packages', 'progress': 0, 'startedAt': iso(time.time()), 'finishedAt': None, 'errorCode': None, 'detail': None})
        snapshot = dict(_install)
    threading.Thread(target=_install_worker, args=(source,), daemon=True).start()
    return {'started': True, 'install': snapshot}


def sync_installed_code(source=None):
    """Depois de um update do agente: se o CropMode JÁ está instalado e o código mudou,
    copia o novo e reinicia o serviço (só se estiver habilitado). Pi sem CropMode: nada."""
    target = INSTALL_DIR / 'crop_mode.py'
    if not target.exists() or code_current(source):
        return False
    _write(target, Path(source or source_file()).read_text())
    enabled = subprocess.run(['systemctl', 'is-enabled', SERVICE_NAME], capture_output=True, text=True, timeout=10).stdout.strip()
    if enabled == 'enabled':
        subprocess.run(['systemctl', 'restart', SERVICE_NAME], capture_output=True, timeout=60)
    return True


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['run', 'status'])
    args = parser.parse_args()
    if args.command == 'run':
        Daemon().run()
    else:
        print(json.dumps(status()))
