"""Qualidade da câmera (resolução/fps/bitrate) aplicada pelo agente.

O OPS escolhe um perfil por câmera (MAX, FHD, HD) e o agente configura a
própria câmera pela API do fabricante, usando o IP e o login que já estão no
monitor do Shinobi:

  - Hikvision: ISAPI  (/ISAPI/Streaming/channels/101)
  - Intelbras / Dahua: CGI (/cgi-bin/configManager.cgi, Encode[0].MainFormat[0])

Regras do produto (padrão Gravaê):
  - H.264, CBR, Smart Codec/H.264+ desligado (GOP longo corta o lance)
  - GOP = 2 x fps
  - MAX: maior resolução que a câmera entrega a 30 fps; se nenhuma chega a 30,
    a maior que chega a 24; nunca abaixo de 1080p
  - FHD: 1920x1080 a 30 fps; HD: 1280x720 a 30 fps
  - Rotação/flip nunca é mexida aqui (fica na câmera como está)

Cuidado com bloqueio: Hikvision trava o admin depois de poucas senhas erradas.
O cliente HTTP daqui tenta a senha UMA vez; com 401 depois de autenticar, para
tudo e devolve CAMERA_AUTH_FAILED (nada de retentar).

Só biblioteca padrão (a Pi não tem requests garantido no agente).
"""
import hashlib
import http.client
import json
import os
import re
import time
from urllib.parse import quote, urlparse, unquote

CAMERA_QUALITY_VERSION = 1

QUALITIES = {
    # bitrate em kbps (HD fixo; MAX/FHD sobem com a resolução, ver bitrate_for)
    'MAX': {'label': 'Máxima', 'bitrate': 4096, 'max_height': None, 'min_height': 1080},
    'FHD': {'label': '1080p', 'bitrate': 4096, 'max_height': 1080, 'min_height': 1080},
    'HD': {'label': '720p', 'bitrate': 2048, 'max_height': 720, 'min_height': 720},
}

def bitrate_for(quality, res):
    """CBR por resolução: até 1080p 4096; até 4 MP (2688x1520) 6144; acima 8192.
    Medido em campo: San Marcos (2688x1520@30) roda em 6144. HD fica em 2048."""
    if quality == 'HD':
        return QUALITIES['HD']['bitrate']
    pixels = res[0] * res[1]
    if pixels <= 1920 * 1088:
        return 4096
    if pixels <= 2688 * 1520:
        return 6144
    return 8192


TARGET_FPS = 30
FALLBACK_FPS = 24
DEFAULT_TIMEOUT = 6
LOG_PATH = '/var/log/gravae/camera-quality.log'


class CameraError(Exception):
    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code = code
        self.detail = detail


# ─── HTTP com Digest/Basic, uma tentativa de senha só ────────────────────────

def _parse_challenges(headers):
    """WWW-Authenticate → lista de (esquema, {params}). Pode vir mais de um."""
    out = []
    for raw in headers:
        m = re.match(r'\s*(\w+)\s+(.*)', raw or '', re.S)
        if not m:
            continue
        scheme, rest = m.group(1).lower(), m.group(2)
        params = {}
        for k, v1, v2 in re.findall(r'(\w+)\s*=\s*(?:"([^"]*)"|([^\s,]+))', rest):
            params[k.lower()] = v1 if v1 or not v2 else v2
        out.append((scheme, params))
    return out


class CameraHttp:
    """Cliente HTTP mínimo para câmeras. Desafio Digest novo a cada pedido.
    Depois de um 401 autenticado, fica 'morto' (sem nova tentativa de senha)."""

    def __init__(self, host, user, password, port=80, timeout=DEFAULT_TIMEOUT):
        self.host = host
        self.port = int(port or 80)
        self.user = user or ''
        self.password = password or ''
        self.timeout = timeout
        self._scheme = None
        self._params = None
        self._nc = 0
        self.dead = False

    def _hash(self, text):
        alg = (self._params or {}).get('algorithm', 'MD5').upper()
        if alg.startswith('SHA-256'):
            return hashlib.sha256(text.encode()).hexdigest()
        return hashlib.md5(text.encode()).hexdigest()

    def _auth_header(self, method, uri):
        if self._scheme == 'basic':
            import base64
            token = base64.b64encode(f'{self.user}:{self.password}'.encode()).decode()
            return f'Basic {token}'
        p = self._params
        self._nc += 1
        nc = f'{self._nc:08x}'
        cnonce = hashlib.md5(os.urandom(16)).hexdigest()[:16]
        ha1 = self._hash(f"{self.user}:{p.get('realm', '')}:{self.password}")
        ha2 = self._hash(f'{method}:{uri}')
        qop = p.get('qop')
        if qop:
            qop = 'auth' if 'auth' in [q.strip() for q in qop.split(',')] else qop.split(',')[0].strip()
            resp = self._hash(f"{ha1}:{p.get('nonce', '')}:{nc}:{cnonce}:{qop}:{ha2}")
        else:
            resp = self._hash(f"{ha1}:{p.get('nonce', '')}:{ha2}")
        parts = [f'username="{self.user}"', f'realm="{p.get("realm", "")}"', f'nonce="{p.get("nonce", "")}"',
                 f'uri="{uri}"', f'response="{resp}"']
        if p.get('algorithm'):
            parts.append(f'algorithm={p["algorithm"]}')
        if p.get('opaque') is not None:
            parts.append(f'opaque="{p["opaque"]}"')
        if qop:
            parts += [f'qop={qop}', f'nc={nc}', f'cnonce="{cnonce}"']
        return 'Digest ' + ', '.join(parts)

    def _take_challenge(self, resp):
        challenges = _parse_challenges(resp.headers.get_all('WWW-Authenticate') or [])
        digests = [c for c in challenges if c[0] == 'digest']
        # Preferir MD5 (todas as câmeras aceitam); SHA-256 só se for o único.
        digests.sort(key=lambda c: 0 if c[1].get('algorithm', 'MD5').upper() == 'MD5' else 1)
        if digests:
            self._scheme, self._params = 'digest', digests[0][1]
            return True
        if any(c[0] == 'basic' for c in challenges):
            self._scheme, self._params = 'basic', {}
            return True
        return False

    def _send(self, method, uri, body, headers):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request(method, uri, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read(2 * 1024 * 1024)
            return resp, data
        except (OSError, http.client.HTTPException) as e:
            raise CameraError('CAMERA_UNREACHABLE', type(e).__name__)
        finally:
            conn.close()

    def probe(self, uri):
        """GET sem senha → (status, realm do desafio). Não conta como tentativa."""
        resp, _ = self._send('GET', uri, None, {'User-Agent': 'gravae-agent', 'Connection': 'close'})
        realm = None
        for _scheme, params in _parse_challenges(resp.headers.get_all('WWW-Authenticate') or []):
            realm = realm or params.get('realm')
        return resp.status, realm

    def request(self, method, uri, body=None, content_type=None, auth=True):
        """Devolve (status, texto). Sem auth=True, não manda senha (sonda)."""
        if self.dead:
            raise CameraError('CAMERA_AUTH_FAILED')
        if isinstance(body, str):
            body = body.encode()
        headers = {'User-Agent': 'gravae-agent', 'Connection': 'close'}
        if content_type:
            headers['Content-Type'] = content_type
        # Nunca reaproveita nonce: Intelbras/Dahua aceitam cada nonce uma vez
        # só, e um nonce velho volta 401 (que a câmera pode contar como senha
        # errada). Cada pedido: desafio novo sem senha → um envio com senha.
        if auth and body is not None:
            # Desafio por GET sem corpo: câmera que recusa (401) sem ler o corpo
            # de um PUT derruba a conexão no meio do envio.
            resp, data = self._send('GET', uri, None, {k: v for k, v in headers.items() if k != 'Content-Type'})
            if resp.status != 401:
                resp, data = self._send(method, uri, body, headers)
        else:
            resp, data = self._send(method, uri, body, headers)
        if resp.status == 401 and auth:
            if not self._take_challenge(resp):
                raise CameraError('CAMERA_AUTH_UNSUPPORTED')
            headers['Authorization'] = self._auth_header(method, uri)
            resp, data = self._send(method, uri, body, headers)
            if resp.status == 401:
                self.dead = True
                raise CameraError('CAMERA_AUTH_FAILED')
        return resp.status, data.decode('utf-8', 'replace')


# ─── Shinobi: de onde vem IP e login da câmera ───────────────────────────────

def camera_target(monitor):
    """Monitor do Shinobi (linha de Monitors) → host/usuário/senha da câmera."""
    details = monitor.get('details') or {}
    if isinstance(details, str):
        try:
            details = json.loads(details)
        except ValueError:
            details = {}
    host = (monitor.get('host') or '').strip()
    user = details.get('muser') or ''
    password = details.get('mpass') or ''
    auto = details.get('auto_host') or ''
    if auto and (not host or not user):
        try:
            u = urlparse(auto)
            host = host or (u.hostname or '')
            user = user or unquote(u.username or '')
            password = password or unquote(u.password or '')
        except ValueError:
            pass
    if not host:
        raise CameraError('CAMERA_HOST_MISSING')
    if not user:
        raise CameraError('CAMERA_NO_CREDENTIALS')
    # O cadastro grava muser/mpass já codificados para URL quando a senha tem
    # caractere especial ('@S3g...' vira '%40S3g...'): o RTSP funciona porque a
    # URL espera assim, mas a câmera recusa o login HTTP. Senha de verdade com
    # '%XX' é improvável; a codificada é o caso comum (Aloha Itupeva, 12/2026).
    return host, _decoded(user), _decoded(password)


_PCT = re.compile(r'%[0-9A-Fa-f]{2}')


def _decoded(value):
    return unquote(value) if _PCT.search(value or '') else value


# ─── Marca ───────────────────────────────────────────────────────────────────

def normalize_brand(brand):
    b = (brand or '').strip().lower()
    if 'hik' in b:
        return 'hikvision'
    if 'intelbras' in b:
        return 'intelbras'
    if 'dahua' in b:
        return 'dahua'
    if 'reolink' in b:
        return 'reolink'
    if 'tp' in b and 'link' in b:
        return 'tplink'
    return b or None


DAHUA_FAMILY = ('intelbras', 'dahua')


def detect_brand(cli):
    """Sonda sem senha (nenhuma tentativa de login): qual API a câmera tem.
    Intelbras FC+ tem MAC de Hikvision, então nunca decidir pelo MAC.
    Câmera que responde 401 a QUALQUER caminho não deixa distinguir pelo
    status: aí decide pelo realm do desafio."""
    bogus, realm = cli.probe('/gravae-probe-inexistente')
    if bogus == 401:
        r = (realm or '').lower()
        if r.startswith('login to') or 'dahua' in r or 'intelbras' in r:
            return 'dahua'
        if 'ip camera' in r or r.startswith('ds-') or 'hik' in r:
            return 'hikvision'
        return None
    status, _ = cli.probe('/cgi-bin/magicBox.cgi?action=getDeviceType')
    if status in (200, 401):
        return 'dahua'
    status, _ = cli.probe('/ISAPI/System/deviceInfo')
    if status in (200, 401):
        return 'hikvision'
    status, body = cli.request('GET', '/api.cgi?cmd=GetDevInfo', auth=False)
    if status == 200 and ('rspCode' in body or '"cmd"' in body):
        return 'reolink'
    return None


# ─── Hikvision (ISAPI) ───────────────────────────────────────────────────────

def _tag(xml, name):
    m = re.search(rf'<{name}(?:\s[^>]*)?>([^<]*)</{name}>', xml)
    return m.group(1).strip() if m else None


def _opt(xml, name):
    m = re.search(rf'<{name}\s[^>]*opt="([^"]*)"', xml)
    return [x.strip() for x in m.group(1).split(',') if x.strip()] if m else []


def _set_tag(xml, name, value, scope=None):
    """Troca o valor de <name> (primeira ocorrência, dentro de `scope` se dado)."""
    pattern = rf'(<{name}(?:\s[^>]*)?>)[^<]*(</{name}>)'
    if scope:
        m = re.search(rf'<{scope}(?:\s[^>]*)?>.*?</{scope}>', xml, re.S)
        if not m:
            return xml
        inner = re.sub(pattern, lambda mm: f'{mm.group(1)}{value}{mm.group(2)}', m.group(0), count=1)
        return xml[:m.start()] + inner + xml[m.end():]
    return re.sub(pattern, lambda mm: f'{mm.group(1)}{value}{mm.group(2)}', xml, count=1)


def hik_resolutions(caps):
    """Pares (w, h) do capabilities, maior área primeiro."""
    ws, hs = _opt(caps, 'videoResolutionWidth'), _opt(caps, 'videoResolutionHeight')
    pairs = []
    for w, h in zip(ws, hs):
        try:
            pairs.append((int(w), int(h)))
        except ValueError:
            continue
    return sorted(set(pairs), key=lambda p: p[0] * p[1], reverse=True)


def hik_fps_by_resolution(caps):
    """Tabela fps por resolução quando a câmera publica (ResolutionAvailableDscriptor)."""
    table = {}
    for block in re.findall(r'<ResolutionAvailableDscriptor>(.*?)</ResolutionAvailableDscriptor>', caps, re.S):
        try:
            w, h = int(_tag(block, 'videoResolutionWidth')), int(_tag(block, 'videoResolutionHeight'))
        except (TypeError, ValueError):
            continue
        fr = _tag(block, 'supportedFrameRate') or ''
        vals = [int(x) for x in fr.split(',') if x.strip().isdigit()]
        if vals:
            table[(w, h)] = vals
    return table


def best_fps(options):
    """Opções em centésimos de fps (Hik: 3000=30). Maior ≤ 30."""
    vals = [v for v in options if v <= TARGET_FPS * 100]
    return max(vals) if vals else None


def pick_resolution(resolutions, quality):
    q = QUALITIES[quality]
    if quality == 'MAX':
        return [r for r in resolutions if r[1] >= q['min_height']] or resolutions[:1]
    exact = [r for r in resolutions if r[1] == q['max_height']]
    if exact:
        # 1920x1080 antes de 1440x1080 etc.
        return [max(exact, key=lambda r: r[0])]
    below = [r for r in resolutions if r[1] <= q['max_height']]
    return below[:1] or resolutions[-1:]


def choose_with_fps(candidates, fps_for):
    """candidates em ordem de preferência; fps_for(res) → melhor fps (centésimos).
    1ª que chega a 30; senão 1ª que chega a 24; senão a 1ª com o que tiver."""
    seen = []
    for res in candidates:
        fps = fps_for(res)
        seen.append((res, fps))
        if fps and fps >= TARGET_FPS * 100:
            return res, fps
    for res, fps in seen:
        if fps and fps >= FALLBACK_FPS * 100:
            return res, fps
    return seen[0] if seen else (None, None)


def hik_build(xml, res, fps, bitrate):
    """Canal 101 com o perfil Gravaê (H.264, CBR, GOP=2xfps, SmartCodec off)."""
    gop = max(1, round(fps / 100) * 2)
    out = xml
    out = _set_tag(out, 'videoCodecType', 'H.264', scope='Video')
    out = _set_tag(out, 'videoResolutionWidth', res[0], scope='Video')
    out = _set_tag(out, 'videoResolutionHeight', res[1], scope='Video')
    out = _set_tag(out, 'videoQualityControlType', 'CBR', scope='Video')
    out = _set_tag(out, 'constantBitRate', bitrate, scope='Video')
    out = _set_tag(out, 'maxFrameRate', fps, scope='Video')
    out = _set_tag(out, 'GovLength', gop, scope='Video')
    out = re.sub(r'(<SmartCodec(?:\s[^>]*)?>\s*<enabled>)true(</enabled>)', r'\1false\2', out)
    return out


def _hik_ok(status, body):
    """PUT ISAPI: 200 + statusCode 1 (ok) ou 7 (ok, reiniciar)."""
    code = _tag(body, 'statusCode')
    if status == 200 and code in (None, '1', '7'):
        return code == '7'
    sub = _tag(body, 'subStatusCode') or _tag(body, 'statusString') or f'HTTP {status}'
    raise CameraError('CAMERA_REJECTED', sub[:120])


def hik_info(cli):
    status, body = cli.request('GET', '/ISAPI/System/deviceInfo')
    if status != 200:
        raise CameraError('CAMERA_REJECTED', f'deviceInfo HTTP {status}')
    return {'brand': 'hikvision', 'model': _tag(body, 'model'), 'firmware': _tag(body, 'firmwareVersion'),
            'serial': _tag(body, 'serialNumber')}


def hik_current(xml):
    def num(name):
        v = _tag(xml, name)
        return int(v) if v and v.isdigit() else None
    fps = num('maxFrameRate')
    return {'width': num('videoResolutionWidth'), 'height': num('videoResolutionHeight'),
            'fps': round(fps / 100, 2) if fps else None, 'bitrateKbps': num('constantBitRate'),
            'gop': num('GovLength'), 'codec': _tag(xml, 'videoCodecType'),
            'control': _tag(xml, 'videoQualityControlType'),
            'smartCodec': bool(re.search(r'<SmartCodec(?:\s[^>]*)?>\s*<enabled>true</enabled>', xml))}


def hik_apply(cli, quality, allow_reboot):
    channel = '/ISAPI/Streaming/channels/101'
    status, xml = cli.request('GET', channel)
    if status != 200:
        raise CameraError('CAMERA_REJECTED', f'canal 101 HTTP {status}')
    before = hik_current(xml)
    status, caps = cli.request('GET', channel + '/capabilities')
    if status != 200:
        raise CameraError('CAMERA_REJECTED', f'capabilities HTTP {status}')
    resolutions = hik_resolutions(caps)
    if not resolutions:
        raise CameraError('CAMERA_CAPS_UNKNOWN', 'câmera não informou as resoluções')
    candidates = pick_resolution(resolutions, quality)
    table = hik_fps_by_resolution(caps)
    reboot = False
    state = {'xml': xml}

    def fps_for(res):
        if res in table:
            return best_fps(table[res])
        # Sem tabela: grava a resolução e relê o capabilities (o maxFrameRate
        # oferecido depende da resolução gravada).
        cur_fps = _tag(state['xml'], 'maxFrameRate')
        trial = hik_build(state['xml'], res, int(cur_fps) if cur_fps and cur_fps.isdigit() else 2500, bitrate_for(quality, res))
        s, b = cli.request('PUT', channel, trial, 'application/xml')
        _hik_ok(s, b)
        state['xml'] = trial
        s, c = cli.request('GET', channel + '/capabilities')
        return best_fps([int(x) for x in _opt(c, 'maxFrameRate') if x.isdigit()]) if s == 200 else None

    res, fps = choose_with_fps(candidates, fps_for)
    if not res or not fps:
        raise CameraError('CAMERA_CAPS_UNKNOWN', 'sem fps compatível')
    final = hik_build(state['xml'], res, fps, bitrate_for(quality, res))
    s, b = cli.request('PUT', channel, final, 'application/xml')
    reboot = _hik_ok(s, b) or reboot
    warnings = []
    s, pl = cli.request('GET', '/ISAPI/Image/channels/1/powerLineFrequency')
    if s == 200 and (_tag(pl, 'powerLineFrequencyMode') or '').lower() == '50hz' and fps < TARGET_FPS * 100:
        warnings.append('POWERLINE_50HZ')
    rebooted = False
    if reboot and allow_reboot:
        s, _ = cli.request('PUT', '/ISAPI/System/reboot')
        rebooted = s == 200
    elif reboot:
        warnings.append('REBOOT_REQUIRED')
    after = before
    if not rebooted:
        s, xml2 = cli.request('GET', channel)
        if s == 200:
            after = hik_current(xml2)
    else:
        after = hik_current(final)
    return before, after, warnings, rebooted


# ─── Intelbras / Dahua (CGI) ─────────────────────────────────────────────────

NAMED_RESOLUTIONS = {
    '4K': (3840, 2160), '8M': (3840, 2160), '6M': (3072, 2048), '5M': (2592, 1944),
    '4M': (2560, 1440), '3M': (2304, 1296), '1080P': (1920, 1080), '1_3M': (1280, 960),
    '720P': (1280, 720), 'D1': (704, 480),
}


def parse_kv(text):
    out = {}
    for line in (text or '').splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            out[k.strip()] = v.strip()
    return out


def dahua_resolutions(caps_kv):
    """ResolutionTypes do stream principal → (w, h), maior área primeiro."""
    raw = ''
    for k, v in caps_kv.items():
        if re.search(r'MainFormat\[0\]\.Video\.ResolutionTypes$', k):
            raw = v
            break
    pairs = set()
    for token in raw.split(','):
        token = token.strip()
        m = re.search(r'(\d{3,4})\s*[xX*]\s*(\d{3,4})', token)
        if m:
            pairs.add((int(m.group(1)), int(m.group(2))))
        elif token.upper() in NAMED_RESOLUTIONS:
            pairs.add(NAMED_RESOLUTIONS[token.upper()])
    return sorted(pairs, key=lambda p: p[0] * p[1], reverse=True)


def dahua_fps_max(caps_kv):
    for k, v in caps_kv.items():
        if re.search(r'MainFormat\[0\]\.Video\.FPSMax$', k):
            try:
                return int(float(v))
            except ValueError:
                return None
    return None


def dahua_current(kv):
    def g(name):
        for k, v in kv.items():
            if k.endswith(f'Encode[0].MainFormat[0].Video.{name}'):
                return v
        return None

    def num(name):
        v = g(name)
        try:
            return int(float(v)) if v is not None else None
        except ValueError:
            return None
    return {'width': num('Width'), 'height': num('Height'), 'fps': num('FPS'), 'bitrateKbps': num('BitRate'),
            'gop': num('GOP'), 'codec': g('Compression'), 'control': g('BitRateControl')}


def dahua_info(cli, brand_hint=None):
    s, body = cli.request('GET', '/cgi-bin/magicBox.cgi?action=getDeviceType')
    if s != 200:
        raise CameraError('CAMERA_REJECTED', f'getDeviceType HTTP {s}')
    model = parse_kv(body).get('type')
    # Detecção só sabe 'família Dahua'; o fabricante vem do getVendor.
    brand = 'intelbras' if brand_hint == 'intelbras' else None
    if not brand:
        s, vbody = cli.request('GET', '/cgi-bin/magicBox.cgi?action=getVendor')
        vendor = (parse_kv(vbody).get('vendor') or '').lower() if s == 200 else ''
        brand = 'intelbras' if 'intelbras' in vendor else 'dahua'
    s, sbody = cli.request('GET', '/cgi-bin/magicBox.cgi?action=getSoftwareVersion')
    firmware = parse_kv(sbody).get('version') if s == 200 else None
    return {'brand': brand, 'model': model, 'firmware': firmware, 'serial': None}


def dahua_apply(cli, quality):
    s, body = cli.request('GET', '/cgi-bin/configManager.cgi?action=getConfig&name=Encode')
    if s != 200:
        raise CameraError('CAMERA_REJECTED', f'getConfig Encode HTTP {s}')
    before = dahua_current(parse_kv(body))
    caps = {}
    for channel in (1, 0):
        s, cbody = cli.request('GET', f'/cgi-bin/encode.cgi?action=getConfigCaps&channel={channel}')
        caps = parse_kv(cbody) if s == 200 else {}
        if dahua_resolutions(caps):
            break
    resolutions = dahua_resolutions(caps)
    fps_max = dahua_fps_max(caps) or TARGET_FPS
    fps = min(TARGET_FPS, fps_max)
    if resolutions:
        candidates = pick_resolution(resolutions, quality)
    elif before.get('width') and before.get('height') and quality == 'MAX':
        candidates = [(before['width'], before['height'])]
    else:
        candidates = [(1920, 1080) if quality in ('MAX', 'FHD') else (1280, 720)]
    prefix = 'Encode[0].MainFormat[0].Video.'
    last_error = None
    for res in candidates:
        params = [
            ('Compression', 'H.264'), ('Width', res[0]), ('Height', res[1]), ('BitRateControl', 'CBR'),
            ('BitRate', bitrate_for(quality, res)), ('FPS', fps), ('GOP', fps * 2),
        ]
        qs = '&'.join(f'{quote(prefix + k, safe="[].")}={quote(str(v), safe="")}' for k, v in params)
        s, rbody = cli.request('GET', f'/cgi-bin/configManager.cgi?action=setConfig&{qs}')
        if s == 200 and 'OK' in rbody:
            last_error = None
            break
        # Resolução recusada (fps acima do que ela aguenta): tenta a próxima.
        last_error = (rbody or f'HTTP {s}').strip()[:120]
    if last_error:
        raise CameraError('CAMERA_REJECTED', last_error)
    warnings = []
    # Smart Codec (GOP longo). Câmera sem a chave responde Error: não é falha.
    cli.request('GET', '/cgi-bin/configManager.cgi?action=setConfig&SmartEncode[0].Enable=false')
    s, body2 = cli.request('GET', '/cgi-bin/configManager.cgi?action=getConfig&name=Encode')
    after = dahua_current(parse_kv(body2)) if s == 200 else before
    if after.get('control') and after['control'].upper() != 'CBR':
        # Intelbras FC+ com Rotate90 em 1080p ignora CBR (720p resolve).
        warnings.append('CBR_IGNORED')
    if fps < FALLBACK_FPS:
        warnings.append('LOW_FPS')
    return before, after, warnings, False


# ─── Entradas usadas pelas rotas do agente ───────────────────────────────────

def _log(entry):
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, 'a') as f:
            f.write(json.dumps(dict(entry, ts=time.strftime('%Y-%m-%dT%H:%M:%S'))) + '\n')
    except OSError:
        pass


def _client(monitor, http_port):
    host, user, password = camera_target(monitor)
    return CameraHttp(host, user, password, port=http_port or 80), host


def _resolve_brand(cli, brand):
    b = normalize_brand(brand)
    if b in ('hikvision',) + DAHUA_FAMILY:
        return b
    detected = detect_brand(cli)
    if not detected and b:
        return b
    return detected


def camera_info(monitor, brand=None, http_port=None):
    """Marca/modelo/firmware + configuração atual do stream principal."""
    cli, host = _client(monitor, http_port)
    b = _resolve_brand(cli, brand)
    if b == 'hikvision':
        info = hik_info(cli)
        s, xml = cli.request('GET', '/ISAPI/Streaming/channels/101')
        info['current'] = hik_current(xml) if s == 200 else None
    elif b in DAHUA_FAMILY:
        info = dahua_info(cli, b)
        s, body = cli.request('GET', '/cgi-bin/configManager.cgi?action=getConfig&name=Encode')
        info['current'] = dahua_current(parse_kv(body)) if s == 200 else None
    elif b:
        return {'success': True, 'brand': b, 'model': None, 'supported': False, 'ip': host}
    else:
        raise CameraError('CAMERA_BRAND_UNKNOWN')
    info.update({'success': True, 'supported': True, 'ip': host})
    return info


def apply_quality(monitor, quality, brand=None, http_port=None, allow_reboot=True):
    if quality not in QUALITIES:
        raise CameraError('INVALID_QUALITY')
    cli, host = _client(monitor, http_port)
    b = _resolve_brand(cli, brand)
    if b == 'hikvision':
        before, after, warnings, rebooted = hik_apply(cli, quality, allow_reboot)
    elif b in DAHUA_FAMILY:
        before, after, warnings, rebooted = dahua_apply(cli, quality)
    elif b:
        raise CameraError('CAMERA_BRAND_UNSUPPORTED', b)
    else:
        raise CameraError('CAMERA_BRAND_UNKNOWN')
    changed = any(before.get(k) != after.get(k) for k in ('width', 'height', 'fps', 'bitrateKbps', 'gop', 'codec', 'control')) or rebooted
    result = {'success': True, 'brand': b, 'quality': quality, 'ip': host, 'before': before, 'applied': after,
              'changed': changed, 'rebooted': rebooted, 'warnings': warnings, 'version': CAMERA_QUALITY_VERSION}
    _log({'mid': monitor.get('mid'), 'quality': quality, 'brand': b, 'before': before, 'applied': after,
          'rebooted': rebooted, 'warnings': warnings})
    return result
