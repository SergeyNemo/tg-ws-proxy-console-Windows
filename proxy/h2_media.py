from __future__ import annotations

import asyncio
import logging
import os
import struct
import time
from typing import Dict, Optional

import httpx

from .balancer import balancer
from .cf_websocket import cf_tls_in_cooldown
from .h2_transport import H2Transport
from .stats import stats
from .utils import DC_DEFAULT_IPS, PROTO_TAG_ABRIDGED, PROTO_TAG_SECURE

log = logging.getLogger('tg-ws-proxy')

MAX_PACKET = 4 * 1024 * 1024
MAX_PLAIN_PADDING = 256
MAX_LANE_REQUESTS = 64
MAX_LANE_BYTES = 32 * 1024 * 1024
MAX_LANE_REPLY_BYTES = 32 * 1024 * 1024
DOMAIN_COOLDOWN = 30.0
REQUEST_TIMEOUT = 65.0
SETUP_TIMEOUT = 8.0
SLOW_RESPONSE_SECONDS = 3.0


class _NativeDeliveryError(ConnectionError):
    pass


class _ReplyBufferFull(BufferError):
    pass


class _MTProtoTransportError(Exception):
    def __init__(self, code: int, source: str):
        super().__init__('%d (%s)' % (code, source))
        self.code = code


async def _read_packet(reader, decryptor, tag: bytes) -> bytes:
    async def plaintext(count: int) -> bytes:
        return decryptor.update(await reader.readexactly(count))

    if tag == PROTO_TAG_ABRIDGED:
        first = (await plaintext(1))[0]
        words = first & 0x7f
        if words == 0x7f:
            words = int.from_bytes(await plaintext(3), 'little')
        length = words * 4
    else:
        value, = struct.unpack('<I', await plaintext(4))
        length = value & 0x7fffffff
    limit = MAX_PACKET + (MAX_PLAIN_PADDING if tag == PROTO_TAG_SECURE else 0)
    if not 24 <= length <= limit:
        raise ValueError('native packet length outside supported range: %d' % length)
    body = await plaintext(length)
    if tag == PROTO_TAG_SECURE:
        if body[:8] == b'\x00' * 8:
            packet_length = 20 + int.from_bytes(body[16:20], 'little')
            max_padding = MAX_PLAIN_PADDING
        else:
            packet_length = 24 + ((length - 24) // 16) * 16
            max_padding = 15
        padding = length - packet_length
        if not 24 <= packet_length <= length or padding > max_padding:
            raise ValueError('invalid padded native packet')
        body = body[:packet_length]
    if len(body) % 4 or len(body) > MAX_PACKET:
        raise ValueError('invalid native packet alignment or size')
    return body


def _encode_reply(body: bytes, tag: bytes) -> bytes:
    if not body or len(body) % 4 or len(body) > MAX_PACKET:
        raise ValueError('invalid HTTP MTProto response length: %d' % len(body))
    if tag == PROTO_TAG_ABRIDGED:
        words = len(body) // 4
        prefix = bytes([words]) if words < 0x7f else b'\x7f' + words.to_bytes(3, 'little')
        return prefix + body
    padding = os.urandom(os.urandom(1)[0] % 4) if tag == PROTO_TAG_SECURE else b''
    return struct.pack('<I', len(body) + len(padding)) + body + padding


class _HttpChannel:
    def __init__(self, lane, channel_id: int, label: str):
        self.lane, self.channel_id, self.label = lane, channel_id, label
        self.closed = False
        self.transport_error: Optional[int] = None
        self.pending: Dict[asyncio.Task, int] = {}
        self.pending_bytes = 0
        self.reply_bytes = 0
        self.queue: asyncio.Queue = asyncio.Queue()
        self.requests = self.up = self.down = 0
        self.started = time.monotonic()
        self.last_progress = self.started
        self.close_lock = asyncio.Lock()
        self.send_lock = asyncio.Lock()
        self.close_done = False
        lane.channels.add(self)

    def _fail(self, error: Exception) -> None:
        if self.closed:
            return
        if isinstance(error, _MTProtoTransportError):
            self.transport_error = error.code
        self.closed = True
        while not self.queue.empty():
            self.queue.get_nowait()
        self.reply_bytes = 0
        self.queue.put_nowait(error)

    async def _run_request(self, body: bytes) -> None:
        task = asyncio.current_task()
        if not self.closed:
            await self.lane._reserve(len(body))
        try:
            reply = await self.lane._post(body)
            self.last_progress = time.monotonic()
            if reply and not self.closed:
                if self.reply_bytes + len(reply) > MAX_LANE_REPLY_BYTES:
                    raise BufferError('H2 client response queue exceeded bound')
                self.reply_bytes += len(reply)
                self.queue.put_nowait(reply)
        except asyncio.CancelledError:
            raise
        except _MTProtoTransportError as exc:
            stats.h2_errors += 1
            if not self.closed:
                log.warning('[%s] H2 channel=%d host=%s transport error=%s; '
                            'reporting to client', self.label, self.channel_id,
                            self.lane.host, exc)
            self._fail(exc)
        except Exception as exc:
            stats.h2_errors += 1
            if isinstance(exc, (httpx.HTTPError, OSError, ValueError, BufferError)):
                log.warning('[%s] H2 channel=%d request failed: %s: %s',
                            self.label, self.channel_id,
                            type(exc).__name__, exc)
            else:
                log.exception('[%s] H2 channel=%d unexpected request failure',
                              self.label, self.channel_id)
            self._fail(exc)
        finally:
            await self.lane._release(len(body))

    async def send(self, body: bytes) -> None:
        async with self.send_lock:
            if self.closed:
                raise ConnectionError('H2 channel closed')
            self.pending_bytes += len(body)
            self.requests += 1
            self.up += len(body)
            stats.bytes_up += len(body)
            task = asyncio.create_task(self._run_request(body))
            self.pending[task] = len(body)

    async def receive(self) -> bytes:
        value = await self.queue.get()
        if isinstance(value, Exception):
            raise value
        self.reply_bytes -= len(value)
        return value

    async def close(self) -> None:
        async with self.close_lock:
            if self.close_done:
                return
            self._fail(ConnectionError('H2 channel closed'))
            tasks = list(self.pending)
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            self.lane.channels.discard(self)
            self.close_done = True
            log.info('[%s] H2 channel=%d closed host=%s requests=%d up=%d down=%d '
                     'duration=%.1fs', self.label, self.channel_id, self.lane.host,
                     self.requests, self.up, self.down,
                     time.monotonic() - self.started)


class _HttpLane:
    def __init__(self, host: str, lane_id: int):
        self.host, self.lane_id = host, lane_id
        self.failed_until = 0.0
        self.closed = False
        self.tcp_connections = self.requests = self.responses = self.errors = 0
        self.max_headers_seconds = self.max_body_seconds = 0.0
        self.inflight = self.queued_bytes = 0
        self.reply_buffer_bytes = 0
        self.capacity = asyncio.Condition()
        self.channels: set = set()
        self.client = httpx.AsyncClient(
            transport=H2Transport(max_streams=MAX_LANE_REQUESTS),
            trust_env=False,
            timeout=httpx.Timeout(REQUEST_TIMEOUT, connect=8, pool=REQUEST_TIMEOUT),
        )

    async def _trace(self, event: str, info) -> None:
        if event == 'connection.connect_tcp.started':
            self.tcp_connections += 1
            stats.h2_tcp_connections += 1
            log.debug('H2 lane=%d TCP_OPEN connection=%d host=%s channels=%d',
                      self.lane_id, self.tcp_connections, self.host,
                      len(self.channels))

    async def _preflight(self) -> None:
        started = time.monotonic()
        async with self.client.stream('HEAD', 'https://' + self.host + '/api',
                                      extensions={'trace': self._trace}) as response:
            if response.http_version != 'HTTP/2':
                raise ValueError('CF /api preflight negotiated ' + response.http_version)
            if not (200 <= response.status_code < 300
                    or response.status_code in (405, 501)):
                raise ConnectionError('CF /api preflight HTTP %d cf_ray=%s' % (
                    response.status_code, response.headers.get('cf-ray', '-')))
            log.debug('H2 lane=%d ready host=%s status=%d ms=%.0f',
                      self.lane_id, self.host, response.status_code,
                      (time.monotonic() - started) * 1000)

    def _has_capacity(self, length: int) -> bool:
        return (self.inflight < MAX_LANE_REQUESTS
                and self.queued_bytes + length <= MAX_LANE_BYTES)

    async def _reserve(self, length: int) -> None:
        async with self.capacity:
            await asyncio.wait_for(
                self.capacity.wait_for(
                    lambda: self.closed or self._has_capacity(length)),
                REQUEST_TIMEOUT)
            if self.closed:
                raise ConnectionError('H2 lane closed')
            self.inflight += 1
            self.queued_bytes += length

    async def _release(self, length: int) -> None:
        async with self.capacity:
            self.inflight -= 1
            self.queued_bytes -= length
            self.capacity.notify_all()

    async def _post(self, body: bytes) -> bytes:
        self.requests += 1
        stats.h2_requests += 1
        started = time.monotonic()
        buffered = 0
        try:
            async with self.client.stream(
                'POST', 'https://' + self.host + '/api', content=body,
                headers={'content-type': 'application/octet-stream',
                         'accept-encoding': 'identity'},
                extensions={'trace': self._trace}) as response:
                headers_at = time.monotonic()
                self.max_headers_seconds = max(self.max_headers_seconds,
                                               headers_at - started)
                if response.http_version != 'HTTP/2':
                    raise ValueError('CF /api downgraded to ' + response.http_version)
                if response.status_code in (403, 404, 429, 444):
                    raise _MTProtoTransportError(-response.status_code,
                                                 'HTTP %d' % response.status_code)
                if response.status_code != 200:
                    raise ConnectionError('CF /api HTTP %d cf_ray=%s' % (
                        response.status_code, response.headers.get('cf-ray', '-')))
                if 'text/html' in response.headers.get('content-type', '').lower():
                    raise ValueError('CF /api returned HTML instead of MTProto')
                content = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(content) + len(chunk) > MAX_PACKET:
                        raise BufferError('H2 response exceeds native packet bound')
                    if self.reply_buffer_bytes + len(chunk) > MAX_LANE_REPLY_BYTES:
                        raise _ReplyBufferFull('H2 lane response buffers exceeded bound')
                    self.reply_buffer_bytes += len(chunk)
                    buffered += len(chunk)
                    content.extend(chunk)
                if content and len(content) % 4:
                    raise ValueError('CF /api response is not aligned')
                if len(content) == 4:
                    code, = struct.unpack('<i', content)
                    if code < 0:
                        raise _MTProtoTransportError(code, 'HTTP 200 payload')
                self.responses += 1
                finished = time.monotonic()
                self.max_body_seconds = max(self.max_body_seconds,
                                            finished - headers_at)
                if finished - started >= SLOW_RESPONSE_SECONDS:
                    log.debug('H2 SLOW lane=%d request=%d bytes=%d headers_ms=%.0f '
                              'body_ms=%.0f', self.lane_id, self.requests,
                              len(content), (headers_at - started) * 1000,
                              (finished - headers_at) * 1000)
                return bytes(content)
        except _MTProtoTransportError:
            self.errors += 1
            raise
        except _ReplyBufferFull:
            raise
        except (httpx.HTTPError, OSError, ValueError, BufferError):
            self.errors += 1
            self.failed_until = time.monotonic() + DOMAIN_COOLDOWN
            raise
        finally:
            self.reply_buffer_bytes -= buffered

    async def close(self) -> None:
        self.closed = True
        async with self.capacity:
            self.capacity.notify_all()
        for channel in list(self.channels):
            await channel.close()
        await self.client.aclose()
        log.info('H2 lane=%d closed host=%s requests=%d responses=%d errors=%d',
                 self.lane_id, self.host, self.requests, self.responses,
                 self.errors)


class MediaH2Pool:
    def __init__(self):
        for name in ('httpx', 'httpcore', 'hpack', 'h2'):
            logging.getLogger(name).setLevel(logging.WARNING)
        self.lanes: Dict[str, _HttpLane] = {}
        self.locks: Dict[str, asyncio.Lock] = {}
        self.failed_until: Dict[str, float] = {}
        self.setup_retry_after: Dict[int, float] = {}
        self.next_lane = self.next_channel = 0
        self.closed = False

    async def open(self, dc: int, label: str) -> Optional[_HttpChannel]:
        if self.closed:
            raise ConnectionError('H2 pool closed')
        if time.monotonic() < self.setup_retry_after.get(dc, 0):
            return None
        try:
            return await asyncio.wait_for(self._open(dc, label), SETUP_TIMEOUT)
        except asyncio.TimeoutError:
            self.setup_retry_after[dc] = time.monotonic() + DOMAIN_COOLDOWN
            stats.h2_errors += 1
            log.warning('[%s] H2 DC%d setup timed out; using WS for %.0fs',
                        label, dc, DOMAIN_COOLDOWN)
            return None

    async def _open(self, dc: int, label: str) -> Optional[_HttpChannel]:
        if self.closed:
            raise ConnectionError('H2 pool closed')
        if dc not in DC_DEFAULT_IPS:
            log.warning('[%s] H2 unsupported DC%d -> existing WS route',
                        label, dc)
            return None
        for base_domain in balancer.get_domains_for_dc(dc):
            if cf_tls_in_cooldown(base_domain):
                continue
            host = 'kws%d.%s' % (dc, base_domain)
            async with self.locks.setdefault(host, asyncio.Lock()):
                if self.closed:
                    raise ConnectionError('H2 pool closed')
                lane = self.lanes.get(host)
                if time.monotonic() < max(self.failed_until.get(host, 0),
                                          lane.failed_until if lane else 0):
                    continue
                if lane is None:
                    self.next_lane += 1
                    lane = _HttpLane(host, self.next_lane)
                    try:
                        await lane._preflight()
                    except (httpx.HTTPError, OSError, ValueError) as exc:
                        stats.h2_errors += 1
                        self.failed_until[host] = time.monotonic() + DOMAIN_COOLDOWN
                        log.warning('[%s] H2 lane=%d preflight failed host=%s: %s: %s',
                                    label, lane.lane_id, host, type(exc).__name__, exc)
                        await lane.close()
                        continue
                    except asyncio.CancelledError:
                        await lane.close()
                        raise
                    if self.closed:
                        await lane.close()
                        raise ConnectionError('H2 pool closed during preflight')
                    self.lanes[host] = lane
                self.next_channel += 1
                channel = _HttpChannel(lane, self.next_channel, label)
                balancer.update_domain_for_dc(dc, base_domain)
                log.info('[%s] ROUTE DC%d media -> H2 host=%s channels=%d '
                         'tcp_connections=%d', label, dc, host, len(lane.channels),
                         lane.tcp_connections)
                return channel
        log.debug('[%s] H2 DC%d unavailable; using WS', label, dc)
        return None

    async def close(self) -> None:
        self.closed = True
        for lane in list(self.lanes.values()):
            await lane.close()
        self.lanes.clear()


async def bridge_media(reader, writer, channel: _HttpChannel, ctx, tag: bytes) -> None:
    async def write_native(data):
        try:
            writer.write(ctx.clt_enc.update(data))
            await writer.drain()
        except OSError as exc:
            raise _NativeDeliveryError(str(exc)) from exc

    async def upload() -> None:
        while True:
            try:
                body = await _read_packet(reader, ctx.clt_dec, tag)
            except OSError as exc:
                raise _NativeDeliveryError(str(exc)) from exc
            await channel.send(body)

    async def download() -> None:
        while True:
            body = await channel.receive()
            if channel.closed:
                raise _NativeDeliveryError('H2 channel closed before native response')
            await write_native(_encode_reply(body, tag))
            channel.down += len(body)
            stats.bytes_down += len(body)
            channel.last_progress = time.monotonic()

    tasks = [asyncio.create_task(upload()), asyncio.create_task(download())]
    try:
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        if channel.transport_error is not None:
            await write_native(_encode_reply(struct.pack('<i', channel.transport_error), tag))
            channel.down += 4
            stats.bytes_down += 4
        else:
            for task in done:
                task.result()
    except asyncio.IncompleteReadError:
        log.debug('[%s] H2 channel=%d native EOF', channel.label, channel.channel_id)
    except _NativeDeliveryError as exc:
        log.debug('[%s] H2 channel=%d native closed: %s', channel.label,
                  channel.channel_id, exc)
    except (httpx.HTTPError, OSError, ValueError, BufferError, asyncio.TimeoutError) as exc:
        if not channel.closed:
            log.warning('[%s] H2 channel=%d bridge ended: %s: %s',
                        channel.label, channel.channel_id,
                        type(exc).__name__, exc)
    finally:
        await channel.close()
