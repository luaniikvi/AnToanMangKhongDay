"""Loopback/same-origin guard, bounded bodies/concurrency and response headers."""

from urllib.parse import urlsplit
from starlette.responses import JSONResponse
from ..services.errors import ServiceError


class LocalGuard:
    def __init__(self, app, config):
        self.app, self.config = app, config
        self.active = 0

    def allowed_host(self, value):
        if any(char in value for char in '/\\?# \t\r\n'):
            return False
        try:
            host = urlsplit('http://' + value)
            return (host.hostname in {'127.0.0.1','localhost','::1'} and host.username is None
                    and host.password is None and (host.port or 80) == self.config.port
                    and not host.path and not host.query and not host.fragment)
        except ValueError:
            return False

    async def __call__(self, scope, receive, send):
        if scope['type'] not in {'http','websocket'}:
            return await self.app(scope,receive,send)
        pairs = [(key.decode('latin1').lower(), value.decode('latin1')) for key, value in scope['headers']]
        headers = dict(pairs)

        async def secured_send(message):
            if message['type']=='http.response.start':
                values = list(message.get('headers',[]))
                values.extend([(b'x-content-type-options',b'nosniff'),(b'referrer-policy',b'same-origin'),
                    (b'x-frame-options',b'DENY'),(b'cross-origin-resource-policy',b'same-origin'),
                    (b'permissions-policy',b'camera=(), microphone=(), geolocation=(), usb=()'),
                    (b'content-security-policy',(
                        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                        "img-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; "
                        "frame-ancestors 'none'; form-action 'self'; connect-src 'self' "
                        f"ws://127.0.0.1:{self.config.port} ws://localhost:{self.config.port}"
                    ).encode('ascii'))])
                if scope['path'].startswith('/api/'):
                    values = [(key,value) for key,value in values if key.lower()!=b'cache-control']
                    values.append((b'cache-control',b'no-store'))
                message = {**message,'headers':values}
            await send(message)

        async def reject(code,message,status):
            if scope['type']=='websocket':
                return await send({'type':'websocket.close','code':1008})
            return await JSONResponse({'error':{'code':code,'message':message}},status_code=status)(scope,receive,secured_send)

        hosts = [value for key, value in pairs if key == 'host']
        origins = [value for key, value in pairs if key == 'origin']
        if (len(hosts)!=1 or not self.allowed_host(hosts[0]) or len(origins)>1
                or (origins and origins[0] not in self.config.origins)):
            return await reject('local_origin','Exact local Host/port and same-origin access required',403)
        if headers.get('sec-fetch-site') == 'cross-site' and scope['path'].startswith('/api/'):
            return await reject('local_origin','Cross-site API access is not allowed',403)
        if scope['type']=='websocket':
            return await self.app(scope,receive,send)
        if self.active>=16:
            return await reject('http_capacity','HTTP capacity reached',503)
        upload = scope['path'] in {'/api/analyze/csv','/api/analyze/pcap','/api/replay/sources'}
        limit = (self.config.csv_upload_bytes if scope['path'].endswith('/csv') else self.config.capture_upload_bytes) if upload else 16*1024
        if (scope["method"] == "POST" and scope["path"].startswith("/api/analysis/preview/")
                and not scope["path"].endswith("/start")):
            # Storage enforces the smaller format-specific budget before reading any bytes.
            limit = max(self.config.csv_upload_bytes, self.config.capture_upload_bytes)
        if scope["path"] == "/api/analysis/jobs/delete":
            limit = 48 * 1024  # Up to 1,000 UUIDs in a single confirmed transaction.
        lengths = [value for key, value in pairs if key == 'content-length']
        if len(lengths)>1:
            return await reject('ambiguous_headers','Duplicate Content-Length is not accepted',400)
        try:
            declared = int(lengths[0]) if lengths else None
        except ValueError:
            declared = -1
        if declared is not None and (declared<0 or declared>limit):
            return await reject('body_limit','Request body exceeds the configured byte limit',413)
        consumed = 0

        async def bounded_receive():
            nonlocal consumed
            message = await receive()
            if message['type']=='http.request':
                consumed += len(message.get('body',b''))
                if consumed>limit:
                    raise ServiceError('body_limit','Streamed request body exceeds the byte limit',413)
            return message

        self.active += 1
        try:
            await self.app(scope,bounded_receive,secured_send)
        finally:
            self.active -= 1
