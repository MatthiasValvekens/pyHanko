"""Tests for the proxy setting of the built-in fetcher backends."""

import asyncio

import pytest
import pytest_asyncio
from pyhanko_certvalidator import authority
from pyhanko_certvalidator.errors import (
    CertificateFetchError,
    CRLFetchError,
    OCSPFetchError,
)
from pyhanko_certvalidator.fetchers.aiohttp_fetchers import (
    AIOHttpFetcherBackend,
)
from pyhanko_certvalidator.fetchers.requests_fetchers import (
    RequestsFetcherBackend,
)

from .common import load_cert_object


class RecordingServer:
    """
    HTTP server that remembers the request lines it receives,
    and refuses all requests.
    """

    def __init__(self):
        self.request_lines: list[str] = []
        self._server: asyncio.Server | None = None

    async def start(self):
        self._server = await asyncio.start_server(self._serve, '127.0.0.1', 0)

    def close(self):
        self._server.close()

    @property
    def url(self):
        host, port = self._server.sockets[0].getsockname()
        return f'http://{host}:{port}'

    async def _serve(self, reader, writer):
        header = await reader.readuntil(b'\r\n\r\n')
        self.request_lines.append(header.split(b'\r\n')[0].decode('ascii'))
        writer.write(
            b'HTTP/1.1 403 Forbidden\r\n'
            b'Content-Length: 0\r\n'
            b'Connection: close\r\n\r\n'
        )
        await writer.drain()
        writer.close()


@pytest_asyncio.fixture
async def server():
    server = RecordingServer()
    await server.start()
    yield server
    server.close()


@pytest_asyncio.fixture(params=[AIOHttpFetcherBackend, RequestsFetcherBackend])
async def create_backend(request):
    backends = []

    def create(**kwargs):
        backend = request.param(**kwargs)
        backends.append(backend)
        return backend

    yield create
    for backend in backends:
        await backend.close()


@pytest.mark.asyncio
async def test_crl_requests_use_the_proxy(create_backend, server):
    fetchers = create_backend(proxy=server.url).get_fetchers()
    cert = load_cert_object('testing-aia', 'with-ldap-urls.der')
    with pytest.raises(CRLFetchError, match="Failure to fetch"):
        await fetchers.crl_fetcher.fetch(cert)
    assert server.request_lines
    for request_line in server.request_lines:
        assert request_line.startswith('GET http://')


@pytest.mark.asyncio
async def test_ocsp_requests_use_the_proxy(create_backend, server):
    fetchers = create_backend(proxy=server.url).get_fetchers()
    leaf = load_cert_object('ades', 'time-slide', 'certs', 'alice.crt')
    interm = load_cert_object('ades', 'time-slide', 'certs', 'interm.crt')
    issuer = authority.CertTrustAnchor(interm).authority
    with pytest.raises(OCSPFetchError, match="Failed to fetch"):
        await fetchers.ocsp_fetcher.fetch(leaf, issuer)
    assert server.request_lines
    for request_line in server.request_lines:
        assert request_line.startswith('POST http://')


@pytest.mark.asyncio
async def test_cert_requests_use_the_proxy(create_backend, server):
    fetchers = create_backend(proxy=server.url).get_fetchers()
    with pytest.raises(CertificateFetchError, match="Failed to fetch"):
        await fetchers.cert_fetcher.fetch_certs(
            'http://ca.example/ca.crt', 'certificate'
        )
    assert server.request_lines == ['GET http://ca.example/ca.crt HTTP/1.1']


@pytest.mark.asyncio
async def test_https_requests_are_tunnelled(create_backend, server):
    fetchers = create_backend(proxy=server.url).get_fetchers()
    with pytest.raises(CertificateFetchError, match="Failed to fetch"):
        await fetchers.cert_fetcher.fetch_certs(
            'https://ca.example/ca.crt', 'certificate'
        )
    assert server.request_lines
    for request_line in server.request_lines:
        assert request_line.startswith('CONNECT ca.example:443 ')


@pytest.mark.asyncio
async def test_no_proxy_by_default(create_backend, server):
    fetchers = create_backend().get_fetchers()
    with pytest.raises(CertificateFetchError, match="Failed to fetch"):
        await fetchers.cert_fetcher.fetch_certs(
            f'{server.url}/ca.crt', 'certificate'
        )
    assert server.request_lines == ['GET /ca.crt HTTP/1.1']
