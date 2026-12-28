"""Tests for fetches from servers that do not answer in time."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pyhanko_certvalidator import (
    CertificateValidator,
    ValidationContext,
    authority,
)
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


def _issue(subject, public_key, ca_key, extension) -> asn1_x509.Certificate:
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .issuer_name(x509.Name.from_rfc4514_string('CN=Test CA'))
        .subject_name(x509.Name.from_rfc4514_string(f'CN={subject}'))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(extension, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return asn1_x509.Certificate.load(
        cert.public_bytes(serialization.Encoding.DER)
    )


def _issue_ca_and_leaf(leaf_extension):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    ca = _issue(
        'Test CA',
        ca_key.public_key(),
        ca_key,
        x509.BasicConstraints(ca=True, path_length=None),
    )
    leaf = _issue('Test leaf', leaf_key.public_key(), ca_key, leaf_extension)
    return ca, leaf


def _crl_dps(url):
    return x509.CRLDistributionPoints(
        [
            x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier(url)],
                relative_name=None,
                reasons=None,
                crl_issuer=None,
            )
        ]
    )


def _ocsp_aia(url):
    return x509.AuthorityInformationAccess(
        [
            x509.AccessDescription(
                x509.AuthorityInformationAccessOID.OCSP,
                x509.UniformResourceIdentifier(url),
            )
        ]
    )


@pytest_asyncio.fixture
async def unresponsive_url():
    async def never_answer(reader, writer):
        # returns once the client gives up and disconnects
        await reader.read()
        writer.close()

    server = await asyncio.start_server(never_answer, '127.0.0.1', 0)
    host, port = server.sockets[0].getsockname()
    yield f'http://{host}:{port}/'
    server.close()


@pytest_asyncio.fixture(params=[AIOHttpFetcherBackend, RequestsFetcherBackend])
async def backend(request):
    backend = request.param(per_request_timeout=0.1)
    yield backend
    await backend.close()


@pytest.mark.asyncio
async def test_crl_timeout_is_a_fetch_error(backend, unresponsive_url):
    _, leaf = _issue_ca_and_leaf(_crl_dps(unresponsive_url))
    with pytest.raises(CRLFetchError, match="Failure to fetch"):
        await backend.get_fetchers().crl_fetcher.fetch(leaf)


@pytest.mark.asyncio
async def test_ocsp_timeout_is_a_fetch_error(backend, unresponsive_url):
    ca, leaf = _issue_ca_and_leaf(_ocsp_aia(unresponsive_url))
    issuer = authority.CertTrustAnchor(ca).authority
    with pytest.raises(OCSPFetchError, match="Failed to fetch"):
        await backend.get_fetchers().ocsp_fetcher.fetch(leaf, issuer)


@pytest.mark.asyncio
async def test_cert_timeout_is_a_fetch_error(backend, unresponsive_url):
    with pytest.raises(CertificateFetchError, match="Failed to fetch"):
        await backend.get_fetchers().cert_fetcher.fetch_certs(
            unresponsive_url, 'certificate'
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'revinfo_extension,expected_error',
    [(_crl_dps, CRLFetchError), (_ocsp_aia, OCSPFetchError)],
)
async def test_soft_fail_tolerates_timeouts(
    backend, unresponsive_url, revinfo_extension, expected_error
):
    ca, leaf = _issue_ca_and_leaf(revinfo_extension(unresponsive_url))
    context = ValidationContext(
        trust_roots=[ca],
        allow_fetching=True,
        revocation_mode='soft-fail',
        fetcher_backend=backend,
    )
    validator = CertificateValidator(leaf, validation_context=context)
    await validator.async_validate_usage(set())
    assert expected_error in [type(e) for e in context.soft_fail_exceptions]
