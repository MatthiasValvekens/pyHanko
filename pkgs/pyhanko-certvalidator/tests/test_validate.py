import json
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

import pytest
from asn1crypto import core, crl, keys, ocsp, x509
from asn1crypto.util import timezone
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from freezegun import freeze_time
from pyhanko_certvalidator import PKIXValidationParams
from pyhanko_certvalidator.authority import Authority, CertTrustAnchor
from pyhanko_certvalidator.context import ValidationContext
from pyhanko_certvalidator.errors import (
    CertificateFetchError,
    CRLFetchError,
    ExpiredError,
    InsufficientRevinfoError,
    NotYetValidError,
    OCSPFetchError,
    OCSPValidationError,
    PathValidationError,
    RevokedError,
    StaleRevinfoError,
)
from pyhanko_certvalidator.fetchers import (
    CertificateFetcher,
    CRLFetcher,
    FetcherBackend,
    Fetchers,
    OCSPFetcher,
    requests_fetchers,
)
from pyhanko_certvalidator.ltv.poe import POEManager
from pyhanko_certvalidator.path import QualifiedPolicy, ValidationPath
from pyhanko_certvalidator.policy_decl import (
    CertRevTrustPolicy,
    DisallowWeakAlgorithmsPolicy,
    NonRevokedStatusAssertion,
    RevocationCheckingPolicy,
    RevocationCheckingRule,
)
from pyhanko_certvalidator.registry import (
    CertificateRegistry,
    PathBuilder,
    SimpleTrustManager,
)
from pyhanko_certvalidator.revinfo.manager import RevinfoManager
from pyhanko_certvalidator.validate import async_validate_path, validate_path

from .common import (
    FIXTURES_DIR,
    load_cert_object,
    load_crl,
    load_nist_cert,
    load_nist_crl,
    load_ocsp_response,
    load_openssl_ors,
)


class MockFetcher:
    def __init__(self, *args, **kwargs):
        self.calls = 0
        super().__init__(*args, **kwargs)


class MockOCSPFetcher(OCSPFetcher, MockFetcher):
    def fetched_responses(self) -> Iterable[ocsp.OCSPResponse]:
        return ()

    def fetched_responses_for_cert(
        self, cert: x509.Certificate
    ) -> Iterable[ocsp.OCSPResponse]:
        self.calls += 1
        return ()

    async def fetch(self, cert: x509.Certificate, authority: Authority):
        self.calls += 1
        raise OCSPFetchError("No connection")


class MockOCSPFetcherWithValidationError(MockOCSPFetcher, MockFetcher):
    async def fetch(self, cert: x509.Certificate, authority: Authority):
        self.calls += 1
        raise OCSPValidationError("Something went wrong")


class MockCRLFetcher(CRLFetcher, MockFetcher):
    def fetched_crls_for_cert(
        self, cert: x509.Certificate
    ) -> Iterable[crl.CertificateList]:
        self.calls += 1
        return ()

    def fetched_crls(self) -> Iterable[crl.CertificateList]:
        return ()

    async def fetch(self, cert: x509.Certificate, *, use_deltas=None):
        self.calls += 1
        raise CRLFetchError("No connection")


class MockCertFetcher(CertificateFetcher, MockFetcher):
    def fetched_certs(self) -> Iterable[x509.Certificate]:
        return ()

    def fetch_cert_issuers(self, cert):
        self.calls += 1
        return self

    def fetch_crl_issuers(self, certificate_list):
        self.calls += 1
        return self

    def __aiter__(self):
        raise CertificateFetchError("No connection")


class MockFetcherBackend(FetcherBackend):
    def get_fetchers(self) -> Fetchers:
        return Fetchers(
            ocsp_fetcher=MockOCSPFetcher(),
            crl_fetcher=MockCRLFetcher(),
            cert_fetcher=MockCertFetcher(),
        )


class MockFetcherBackendWithValidationError(FetcherBackend):
    def get_fetchers(self) -> Fetchers:
        return Fetchers(
            ocsp_fetcher=MockOCSPFetcherWithValidationError(),
            crl_fetcher=MockCRLFetcher(),
            cert_fetcher=MockCertFetcher(),
        )


ERR_CLASSES = {
    cls.__name__: cls
    for cls in (
        PathValidationError,
        RevokedError,
        InsufficientRevinfoError,
        StaleRevinfoError,
    )
}


@dataclass(frozen=True)
class PKITSTestCaseErrorResult:
    err_class: type[Exception]
    msg_regex: str


def test_rsassa_pss():
    cert = load_cert_object('testing-ca-pss', 'signer1.cert.pem')
    ca_certs = [load_cert_object('testing-ca-pss', 'root.cert.pem')]
    other_certs = [load_cert_object('testing-ca-pss', 'interm.cert.pem')]
    moment = datetime(2021, 5, 3, tzinfo=timezone.utc)
    context = ValidationContext(
        trust_roots=ca_certs,
        other_certs=other_certs,
        allow_fetching=False,
        moment=moment,
        revocation_mode='soft-fail',
        weak_hash_algos={'md2', 'md5'},
    )
    paths = context.path_builder.build_paths(cert)
    assert 1 == len(paths)
    path = paths[0]
    assert 3 == len(path)
    validate_path(context, path)


def test_rsassa_pss_exclusive():
    cert = load_cert_object('testing-ca-pss-exclusive', 'signer1.cert.pem')
    ca_certs = [load_cert_object('testing-ca-pss-exclusive', 'root.cert.pem')]
    other_certs = [
        load_cert_object('testing-ca-pss-exclusive', 'interm.cert.pem')
    ]
    moment = datetime(2021, 5, 3, tzinfo=timezone.utc)
    context = ValidationContext(
        trust_roots=ca_certs,
        other_certs=other_certs,
        allow_fetching=False,
        moment=moment,
        revocation_mode='soft-fail',
        weak_hash_algos={'md2', 'md5'},
    )
    paths = context.path_builder.build_paths(cert)
    assert 1 == len(paths)
    path = paths[0]
    assert 3 == len(path)
    validate_path(context, path)


def test_ed25519():
    cert = load_cert_object('testing-ca-ed25519', 'signer.cert.pem')
    ca_certs = [load_cert_object('testing-ca-ed25519', 'root.cert.pem')]
    other_certs = [load_cert_object('testing-ca-ed25519', 'interm.cert.pem')]
    context = ValidationContext(
        trust_roots=ca_certs,
        other_certs=other_certs,
        allow_fetching=False,
        revocation_mode='soft-fail',
        weak_hash_algos={'md2', 'md5'},
        moment=datetime(2020, 11, 1, tzinfo=timezone.utc),
    )
    paths = context.path_builder.build_paths(cert)
    assert 1 == len(paths)
    path = paths[0]
    assert 3 == len(path)
    validate_path(context, path)


def test_ed448():
    cert = load_cert_object('testing-ca-ed448', 'signer.cert.pem')
    ca_certs = [load_cert_object('testing-ca-ed448', 'root.cert.pem')]
    other_certs = [load_cert_object('testing-ca-ed448', 'interm.cert.pem')]
    context = ValidationContext(
        trust_roots=ca_certs,
        other_certs=other_certs,
        allow_fetching=False,
        revocation_mode='soft-fail',
        weak_hash_algos={'md2', 'md5'},
        moment=datetime(2020, 11, 1, tzinfo=timezone.utc),
    )
    paths = context.path_builder.build_paths(cert)
    assert 1 == len(paths)
    path = paths[0]
    assert 3 == len(path)
    validate_path(context, path)


def test_assert_no_revinfo_needed_by_fiat():
    cert = load_cert_object('testing-ca-pss', 'signer1.cert.pem')
    ca_certs = [load_cert_object('testing-ca-pss', 'root.cert.pem')]
    other_certs = [load_cert_object('testing-ca-pss', 'interm.cert.pem')]
    moment = datetime(2021, 5, 3, tzinfo=timezone.utc)
    assertion = NonRevokedStatusAssertion(cert.sha256, moment)
    revinfo_manager = RevinfoManager(
        certificate_registry=CertificateRegistry.build(),
        poe_manager=POEManager(),
        crls=(),
        ocsps=(),
        assertions=(assertion,),
    )
    context = ValidationContext(
        trust_roots=ca_certs,
        other_certs=other_certs,
        allow_fetching=False,
        moment=moment,
        revocation_mode='require',  # turn on strict revinfovalidation
        revinfo_manager=revinfo_manager,
    )
    paths = context.path_builder.build_paths(cert)
    assert 1 == len(paths)
    path = paths[0]
    assert 3 == len(path)
    validate_path(context, path)


def test_multitasking_ocsp():
    # regression test for case where the same responder ID (name + key ID)
    # is used in OCSP responses for different issuers in the same chain of
    # trust

    ors_dir = os.path.join(FIXTURES_DIR, 'multitasking-ocsp')
    with open(os.path.join(ors_dir, 'ocsp-resp-alice.der'), 'rb') as ocspin:
        ocsp_resp_alice = ocsp.OCSPResponse.load(ocspin.read())
    with open(os.path.join(ors_dir, 'ocsp-resp-interm.der'), 'rb') as ocspin:
        ocsp_resp_interm = ocsp.OCSPResponse.load(ocspin.read())
    vc = ValidationContext(
        trust_roots=[
            load_cert_object('multitasking-ocsp', 'root.cert.pem'),
        ],
        other_certs=[load_cert_object('multitasking-ocsp', 'interm.cert.pem')],
        revocation_mode='hard-fail',
        allow_fetching=False,
        ocsps=[ocsp_resp_interm, ocsp_resp_alice],
        moment=datetime(2021, 8, 19, 12, 20, 44, tzinfo=timezone.utc),
    )

    cert = load_cert_object('multitasking-ocsp', 'alice.cert.pem')
    paths = vc.path_builder.build_paths(cert)
    assert 1 == len(paths)
    path = paths[0]
    assert 3 == len(path)
    validate_path(vc, path)


def _public_key_info(
    key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey,
) -> keys.PublicKeyInfo:
    return keys.PublicKeyInfo.load(
        key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def _impersonate_issuer(
    issuer: x509.Certificate,
    attacker_key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey,
    serial_number: int | None = None,
) -> x509.Certificate:
    # Everything copied from the real issuer is public, so the resulting
    # certificate's signature does not verify.
    tbs = x509.TbsCertificate.load(issuer['tbs_certificate'].dump())
    tbs['subject_public_key_info'] = _public_key_info(attacker_key)
    if serial_number is not None:
        tbs['serial_number'] = serial_number
    return x509.Certificate(
        {
            'tbs_certificate': tbs,
            'signature_algorithm': issuer['signature_algorithm'],
            'signature_value': issuer['signature_value'],
        }
    )


def _forge_good_ocsp_response(
    genuine: ocsp.OCSPResponse,
    fake_issuer: x509.Certificate,
    attacker_key: ec.EllipticCurvePrivateKey,
) -> ocsp.OCSPResponse:
    basic = genuine.basic_ocsp_response
    tbs = ocsp.ResponseData.load(basic['tbs_response_data'].dump())
    tbs['responder_id'] = ocsp.ResponderId(
        name='by_key', value=fake_issuer.public_key.sha1
    )
    tbs['responses'][0]['cert_status'] = ocsp.CertStatus(
        name='good', value=core.Null()
    )
    signature = attacker_key.sign(tbs.dump(), ec.ECDSA(hashes.SHA256()))
    forged_basic = ocsp.BasicOCSPResponse(
        {
            'tbs_response_data': tbs,
            'signature_algorithm': {'algorithm': 'sha256_ecdsa'},
            'signature': signature,
            'certs': [fake_issuer],
        }
    )
    return ocsp.OCSPResponse(
        {
            'response_status': 'successful',
            'response_bytes': {
                'response_type': 'basic_ocsp_response',
                'response': forged_basic,
            },
        }
    )


def _freshness_validation_context(
    alice_ocsp: ocsp.OCSPResponse,
) -> ValidationContext:
    certs_dir = os.path.join('freshness', 'certs')
    return ValidationContext(
        trust_roots=[load_cert_object(certs_dir, 'root.crt')],
        other_certs=[load_cert_object(certs_dir, 'interm.crt')],
        ocsps=[alice_ocsp],
        crls=[load_crl('freshness', 'root-2020-12-10.crl')],
        revinfo_policy=CertRevTrustPolicy(
            RevocationCheckingPolicy.from_legacy('require')
        ),
        moment=datetime(2020, 12, 10, tzinfo=timezone.utc),
    )


@pytest.mark.asyncio
async def test_ocsp_responder_impersonating_issuer_rejected():
    certs_dir = os.path.join('freshness', 'certs')
    alice = load_cert_object(certs_dir, 'alice.crt')
    interm = load_cert_object(certs_dir, 'interm.crt')
    revoked_resp = load_ocsp_response('freshness', 'alice-2020-12-10.ors')

    vc = _freshness_validation_context(revoked_resp)
    (path,) = await vc.path_builder.async_build_paths(alice)
    with pytest.raises(RevokedError):
        await async_validate_path(vc, path)

    attacker_key = ec.generate_private_key(ec.SECP256R1())
    forged_resp = _forge_good_ocsp_response(
        revoked_resp, _impersonate_issuer(interm, attacker_key), attacker_key
    )
    vc = _freshness_validation_context(forged_resp)
    (path,) = await vc.path_builder.async_build_paths(alice)
    with pytest.raises(InsufficientRevinfoError):
        await async_validate_path(vc, path)


def _load_freshness_key(name: str) -> rsa.RSAPrivateKey:
    path = os.path.join(FIXTURES_DIR, 'freshness', 'keys', f'{name}.key.pem')
    with open(path, 'rb') as inf:
        key = serialization.load_pem_private_key(inf.read(), password=None)
    assert isinstance(key, rsa.RSAPrivateKey)
    return key


@dataclass(frozen=True)
class CRLSpec:
    issuer: x509.Name
    this_update: datetime = datetime(2020, 12, 1, tzinfo=timezone.utc)
    next_update: datetime = datetime(2020, 12, 11, tzinfo=timezone.utc)
    revoked_serials: tuple[int, ...] = ()
    indirect: bool = False

    def sign(
        self, key: rsa.RSAPrivateKey, *, copied_signature: bytes | None = None
    ) -> crl.CertificateList:
        algo = {'algorithm': 'sha256_rsa'}
        tbs = crl.TbsCertList(
            {
                'version': 'v2',
                'signature': algo,
                'issuer': self.issuer,
                'this_update': x509.Time({'utc_time': self.this_update}),
                'next_update': x509.Time({'utc_time': self.next_update}),
            }
        )
        if self.revoked_serials:
            tbs['revoked_certificates'] = [
                {
                    'user_certificate': serial,
                    'revocation_date': x509.Time(
                        {'utc_time': self.this_update}
                    ),
                }
                for serial in self.revoked_serials
            ]
        if self.indirect:
            tbs['crl_extensions'] = [
                {
                    'extn_id': 'issuing_distribution_point',
                    'critical': True,
                    'extn_value': {'indirect_crl': True},
                }
            ]
        signature = copied_signature or key.sign(
            tbs.dump(), padding.PKCS1v15(), hashes.SHA256()
        )
        return crl.CertificateList.load(
            crl.CertificateList(
                {
                    'tbs_cert_list': tbs,
                    'signature_algorithm': algo,
                    'signature': signature,
                }
            ).dump()
        )


async def _validate_alice_with_crls(
    *crls: crl.CertificateList, extra_certs: Iterable[x509.Certificate] = ()
):
    certs_dir = os.path.join('freshness', 'certs')
    root = load_cert_object(certs_dir, 'root.crt')
    interm = load_cert_object(certs_dir, 'interm.crt')
    vc = ValidationContext(
        trust_roots=[root],
        other_certs=[interm, *extra_certs],
        crls=[load_crl('freshness', 'root-2020-12-10.crl'), *crls],
        revinfo_policy=CertRevTrustPolicy(
            RevocationCheckingPolicy.from_legacy('require')
        ),
        moment=datetime(2020, 12, 10, tzinfo=timezone.utc),
    )
    path = ValidationPath(
        trust_anchor=CertTrustAnchor(root),
        interm=[interm],
        leaf=load_cert_object(certs_dir, 'alice.crt'),
    )
    await async_validate_path(vc, path)


@pytest.fixture(scope='module')
def interm_cert():
    return load_cert_object('freshness', 'certs', 'interm.crt')


@pytest.fixture(scope='module')
def interm_key():
    return _load_freshness_key('interm')


@pytest.fixture(scope='module')
def attacker_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.mark.asyncio
async def test_genuine_crl_from_issuer(interm_cert, interm_key):
    await _validate_alice_with_crls(
        CRLSpec(interm_cert.subject).sign(interm_key)
    )
    with pytest.raises(RevokedError):
        await _validate_alice_with_crls(
            CRLSpec(interm_cert.subject, revoked_serials=(0x1001,)).sign(
                interm_key
            )
        )


@pytest.mark.asyncio
async def test_crl_issuer_with_copied_cert_signature_rejected(
    interm_cert, attacker_key
):
    # The serial number has to differ for the certificate registry
    # to register the impostor alongside the real issuer.
    fake_issuer = _impersonate_issuer(
        interm_cert, attacker_key, serial_number=0xDEADBEEF
    )
    assert fake_issuer.signature == interm_cert.signature
    forged_crl = CRLSpec(interm_cert.subject).sign(attacker_key)
    with pytest.raises(InsufficientRevinfoError):
        await _validate_alice_with_crls(forged_crl, extra_certs=[fake_issuer])


@pytest.mark.asyncio
async def test_crl_with_copied_crl_signature_rejected(
    interm_cert, interm_key, attacker_key
):
    expired_crl = CRLSpec(
        interm_cert.subject,
        this_update=datetime(2020, 9, 22, tzinfo=timezone.utc),
        next_update=datetime(2020, 10, 2, tzinfo=timezone.utc),
    ).sign(interm_key)
    # CRLs are processed in order of decreasing thisUpdate, and the genuine one
    # has to come first for its issuer to be on record.
    forged_crl = CRLSpec(
        interm_cert.subject,
        this_update=datetime(2020, 9, 21, tzinfo=timezone.utc),
    ).sign(attacker_key, copied_signature=expired_crl.signature)
    with pytest.raises(InsufficientRevinfoError):
        await _validate_alice_with_crls(expired_crl, forged_crl)


def _issue_from_interm(
    interm_cert: x509.Certificate,
    interm_key: rsa.RSAPrivateKey,
    subject: x509.Name,
    subject_key: rsa.RSAPrivateKey,
) -> x509.Certificate:
    algo = {'algorithm': 'sha256_rsa'}
    tbs = x509.TbsCertificate(
        {
            'version': 'v3',
            'serial_number': 0x2001,
            'signature': algo,
            'issuer': interm_cert.subject,
            'validity': interm_cert['tbs_certificate']['validity'],
            'subject': subject,
            'subject_public_key_info': _public_key_info(subject_key),
            'extensions': [
                {
                    'extn_id': 'key_usage',
                    'critical': True,
                    'extn_value': {'digital_signature', 'crl_sign'},
                },
                {
                    'extn_id': 'authority_key_identifier',
                    'critical': False,
                    'extn_value': {
                        'key_identifier': interm_cert.key_identifier
                    },
                },
            ],
        }
    )
    signature = interm_key.sign(tbs.dump(), padding.PKCS1v15(), hashes.SHA256())
    return x509.Certificate(
        {
            'tbs_certificate': tbs,
            'signature_algorithm': algo,
            'signature_value': signature,
        }
    )


@pytest.mark.asyncio
async def test_crl_from_sibling_cert_rejected(
    interm_cert, interm_key, attacker_key
):
    # Mallory's certificate is genuine, but nothing in Alice's certificate
    # designates Mallory as a CRL issuer (RFC 5280, 6.3.3 (b)(1)).
    mallory = _issue_from_interm(
        interm_cert,
        interm_key,
        subject=x509.Name.build({'common_name': 'Mallory'}),
        subject_key=attacker_key,
    )
    mallory_crl = CRLSpec(mallory.subject, indirect=True).sign(attacker_key)
    with pytest.raises(InsufficientRevinfoError):
        await _validate_alice_with_crls(mallory_crl, extra_certs=[mallory])


@pytest.mark.asyncio
async def test_crl_signature_checked_when_issuer_is_being_validated(
    interm_cert, interm_key, attacker_key
):
    # The CA uses a separate key to sign CRLs, so the CRL signer's
    # certificate is itself in scope for the CRLs that it signs.
    crl_signer_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    )
    crl_signer = _issue_from_interm(
        interm_cert,
        interm_key,
        subject=interm_cert.subject,
        subject_key=crl_signer_key,
    )
    await _validate_alice_with_crls(
        CRLSpec(interm_cert.subject).sign(crl_signer_key),
        extra_certs=[crl_signer],
    )

    # The expired CRL is processed first, which triggers validation of the
    # CRL signer's certificate, during which the forged CRL is considered.
    expired_crl = CRLSpec(
        interm_cert.subject,
        this_update=datetime(2020, 9, 22, tzinfo=timezone.utc),
        next_update=datetime(2020, 10, 2, tzinfo=timezone.utc),
    ).sign(crl_signer_key)
    forged_crl = CRLSpec(
        interm_cert.subject,
        this_update=datetime(2020, 9, 21, tzinfo=timezone.utc),
    ).sign(attacker_key)
    with pytest.raises(InsufficientRevinfoError):
        await _validate_alice_with_crls(
            expired_crl, forged_crl, extra_certs=[crl_signer]
        )


@dataclass(frozen=True)
class OCSPTestCase:
    name: str
    roots: list[x509.Certificate]
    cert: x509.Certificate
    ocsps: list[ocsp.OCSPResponse]
    path_len: int
    moment: datetime
    other_certs: list[x509.Certificate] = field(default_factory=list)
    expected_error: PKITSTestCaseErrorResult | None = None

    @classmethod
    def from_json(cls, obj: dict):
        roots = [load_cert_object('openssl-ocsp', obj['root'])]
        kwargs = {
            "name": obj['name'],
            "cert": load_cert_object('openssl-ocsp', obj['cert']),
            "path_len": int(obj['path_len']),
            "moment": datetime.fromisoformat(obj['moment']),
            "roots": roots,
        }
        kwargs['ocsps'] = [
            load_openssl_ors(filename) for filename in obj['ocsps']
        ]
        if 'other_certs' in obj:
            kwargs['other_certs'] = [
                load_cert_object('openssl-ocsp', filename)
                for filename in obj['other_certs']
            ]
        if 'error' in obj:
            kwargs['expected_error'] = PKITSTestCaseErrorResult(
                ERR_CLASSES[obj['error']['class']], obj['error']['msg_regex']
            )

        return OCSPTestCase(**kwargs)


def read_openssl_ocsp_test_params():
    data_path = os.path.join(FIXTURES_DIR, 'openssl-ocsp', 'openssl-ocsp.json')
    with open(data_path, 'r', encoding='utf-8') as inf:
        cases = json.load(inf)
    return [OCSPTestCase.from_json(obj) for obj in cases]


@pytest.mark.parametrize(
    "test_case", read_openssl_ocsp_test_params(), ids=lambda case: case.name
)
def test_openssl_ocsp(test_case: OCSPTestCase):
    context = ValidationContext(
        trust_roots=test_case.roots,
        other_certs=test_case.other_certs,
        moment=test_case.moment,
        ocsps=test_case.ocsps,
        weak_hash_algos={'md2', 'md5'},
    )
    paths = context.path_builder.build_paths(test_case.cert)
    assert 1 == len(paths)
    path = paths[0]
    assert test_case.path_len == len(path)

    err = test_case.expected_error
    if err:
        with pytest.raises(err.err_class, match=err.msg_regex):
            validate_path(context, path)
    else:
        validate_path(context, path)


def parse_pkix_params(obj: dict):
    kwargs = {}
    if 'user_initial_policy_set' in obj:
        kwargs['user_initial_policy_set'] = frozenset(
            obj['user_initial_policy_set']
        )
    kwargs['initial_policy_mapping_inhibit'] = bool(
        obj.get('initial_policy_mapping_inhibit', False)
    )
    kwargs['initial_explicit_policy'] = bool(
        obj.get('initial_explicit_policy', False)
    )
    kwargs['initial_any_policy_inhibit'] = bool(
        obj.get('initial_any_policy_inhibit', False)
    )
    return PKIXValidationParams(**kwargs)


@dataclass(frozen=True)
class CannedTestInfo:
    test_id: int
    test_name: str

    def __str__(self):
        return f"{self.test_id} ({self.test_name})"


@dataclass(frozen=True)
class PKITSTestCase:
    test_info: CannedTestInfo
    cert: x509.Certificate
    roots: list[x509.Certificate]
    crls: list[crl.CertificateList]
    path_len: int
    path: ValidationPath | None = None
    check_revocation: bool = True
    other_certs: list[x509.Certificate] = field(default_factory=list)
    expected_error: PKITSTestCaseErrorResult | None = None
    pkix_params: PKIXValidationParams | None = None

    @classmethod
    def from_json(cls, obj: dict):
        root = load_nist_cert('TrustAnchorRootCertificate.crt')
        crls = [load_nist_crl('TrustAnchorRootCRL.crl')]
        if 'crls' in obj:
            crls.extend(load_nist_crl(crl_path) for crl_path in obj['crls'])
        cert = load_nist_cert(obj['cert'])
        kwargs = {
            "test_info": CannedTestInfo(
                test_id=int(obj['id']),
                test_name=obj['name'],
            ),
            "cert": cert,
            "path_len": int(obj['path_len']),
            "check_revocation": bool(obj.get('revocation', True)),
            "roots": [root],
            "crls": crls,
        }

        kwargs['crls'] = crls
        if 'other_certs' in obj:
            kwargs['other_certs'] = [
                load_nist_cert(cert_path) for cert_path in obj['other_certs']
            ]
        if 'path_intermediates' in obj:
            # -> prebuild the path as indicated in the test spec
            kwargs['path'] = ValidationPath(
                trust_anchor=CertTrustAnchor(root),
                interm=(
                    load_nist_cert(cert_path)
                    for cert_path in obj['path_intermediates']
                ),
                leaf=cert,
            )
        if 'params' in obj:
            kwargs['pkix_params'] = parse_pkix_params(obj['params'])
        if 'error' in obj:
            kwargs['expected_error'] = PKITSTestCaseErrorResult(
                ERR_CLASSES[obj['error']['class']], obj['error']['msg_regex']
            )

        return PKITSTestCase(**kwargs)


def read_pkits_test_params():
    data_path = os.path.join(FIXTURES_DIR, 'nist_pkits', 'pkits.json')
    with open(data_path, 'r', encoding='utf-8') as inf:
        cases = json.load(inf)
    return [PKITSTestCase.from_json(obj) for obj in cases]


@freeze_time('2022-05-01')
@pytest.mark.parametrize(
    'test_case', read_pkits_test_params(), ids=lambda case: str(case.test_info)
)
def test_nist_pkits(test_case: PKITSTestCase):
    revocation_mode = "require" if test_case.check_revocation else "hard-fail"

    context = ValidationContext(
        trust_roots=test_case.roots,
        other_certs=test_case.other_certs,
        crls=test_case.crls,
        revocation_mode=revocation_mode,
        # adjust default algo policy to pass NIST tests
        algorithm_usage_policy=DisallowWeakAlgorithmsPolicy(
            weak_hash_algos={'md2', 'md5'}, dsa_key_size_threshold=1024
        ),
    )

    if test_case.path is None:
        paths = context.path_builder.build_paths(test_case.cert)
        assert 1 == len(paths)
        path: ValidationPath = paths[0]
    else:
        path = test_case.path

    assert test_case.path_len == len(path)

    err = test_case.expected_error
    params = test_case.pkix_params
    if err is not None:
        with pytest.raises(err.err_class, match=err.msg_regex):
            validate_path(context, path, parameters=params)
    else:
        validate_path(context, path, parameters=params)

        # sanity check
        if params is not None and params.user_initial_policy_set != {
            'any_policy'
        }:
            qps = path.qualified_policies()
            if qps is not None:
                for pol in qps:
                    assert (
                        pol.user_domain_policy_id
                        in params.user_initial_policy_set
                    )


def nist_revocation_tests():
    specs = read_pkits_test_params()
    return [spec for spec in specs if spec.check_revocation]


class ReturnPredeterminedCRLs(CRLFetcher):
    def __init__(self, crls):
        self.crls = crls

    def fetched_crls_for_cert(
        self, cert: x509.Certificate
    ) -> Iterable[crl.CertificateList]:
        raise KeyError()

    def fetched_crls(self) -> Iterable[crl.CertificateList]:
        return ()

    async def fetch(self, cert: x509.Certificate, *, use_deltas=None):
        return self.crls


@freeze_time('2022-05-01')
@pytest.mark.parametrize(
    'test_case', nist_revocation_tests(), ids=lambda case: str(case.test_info)
)
def test_nist_pkits_with_simulated_crl_downloads(test_case: PKITSTestCase):
    fetchers = Fetchers(
        ocsp_fetcher=MockOCSPFetcher(),
        crl_fetcher=ReturnPredeterminedCRLs(test_case.crls),
        cert_fetcher=MockCertFetcher(),
    )

    # TODO rework failure messages and realign fixtures
    #  so we can do message validations here.
    #  Also consider having multiple variant runs with
    #  slightly different revo policies
    policy = RevocationCheckingPolicy(
        RevocationCheckingRule.CRL_REQUIRED,
        RevocationCheckingRule.CRL_REQUIRED,
    )
    context = ValidationContext(
        trust_roots=test_case.roots,
        other_certs=test_case.other_certs,
        allow_fetching=True,
        fetchers=fetchers,
        revinfo_policy=CertRevTrustPolicy(
            revocation_checking_policy=policy,
        ),
        # adjust default algo policy to pass NIST tests
        algorithm_usage_policy=DisallowWeakAlgorithmsPolicy(
            weak_hash_algos={'md2', 'md5'}, dsa_key_size_threshold=1024
        ),
    )

    if test_case.path is None:
        paths = context.path_builder.build_paths(test_case.cert)
        assert 1 == len(paths)
        path: ValidationPath = paths[0]
    else:
        path = test_case.path

    err = test_case.expected_error
    params = test_case.pkix_params
    if err is not None:
        with pytest.raises(err.err_class):
            validate_path(context, path, parameters=params)
    else:
        validate_path(context, path, parameters=params)


@dataclass(frozen=True)
class PKITSUserNoticeTestCase:
    test_info: CannedTestInfo
    cert: x509.Certificate
    roots: list[x509.Certificate]
    crls: list[crl.CertificateList]
    notice: str
    other_certs: list[x509.Certificate] = field(default_factory=list)
    pkix_params: PKIXValidationParams | None = None

    @classmethod
    def from_json(cls, obj: dict):
        roots = [load_nist_cert('TrustAnchorRootCertificate.crt')]
        crls = [load_nist_crl('TrustAnchorRootCRL.crl')]
        if 'crls' in obj:
            crls.extend(load_nist_crl(crl_path) for crl_path in obj['crls'])
        kwargs = {
            "test_info": CannedTestInfo(
                test_id=int(obj['id']),
                test_name=obj['name'],
            ),
            "cert": load_nist_cert(obj['cert']),
            "roots": roots,
            "crls": crls,
            "notice": obj['notice'],
        }

        kwargs['crls'] = crls
        if 'other_certs' in obj:
            kwargs['other_certs'] = [
                load_nist_cert(cert_path) for cert_path in obj['other_certs']
            ]
        if 'params' in obj:
            kwargs['pkix_params'] = parse_pkix_params(obj['params'])

        return PKITSUserNoticeTestCase(**kwargs)


def read_pkits_user_notice_test_params():
    data_path = os.path.join(
        FIXTURES_DIR, 'nist_pkits', 'pkits-user-notice.json'
    )
    with open(data_path, 'r', encoding='utf-8') as inf:
        cases = json.load(inf)
    return [PKITSUserNoticeTestCase.from_json(obj) for obj in cases]


@freeze_time('2022-05-01')
@pytest.mark.parametrize(
    'test_case',
    read_pkits_user_notice_test_params(),
    ids=lambda case: str(case.test_info),
)
def test_nist_pkits_user_notice(test_case: PKITSUserNoticeTestCase):
    context = ValidationContext(
        trust_roots=test_case.roots,
        other_certs=test_case.other_certs,
        crls=test_case.crls,
        revocation_mode="require",
        weak_hash_algos={'md2', 'md5'},
    )

    paths = context.path_builder.build_paths(test_case.cert)
    assert 1 == len(paths)
    path: ValidationPath = paths[0]
    validate_path(context, path, parameters=test_case.pkix_params)

    qps = path.qualified_policies()
    assert 1 == len(qps)

    qp: QualifiedPolicy
    (qp,) = qps
    assert 1 == len(qp.qualifiers)
    (qual_obj,) = qp.qualifiers
    assert qual_obj['policy_qualifier_id'].native == 'user_notice'
    assert qual_obj['qualifier']['explicit_text'].native == test_case.notice


@freeze_time('2022-05-01')
def test_408020_cps_pointer_qualifier_test20():
    cert = load_nist_cert('CPSPointerQualifierTest20EE.crt')
    ca_certs = [load_nist_cert('TrustAnchorRootCertificate.crt')]
    other_certs = [load_nist_cert('GoodCACert.crt')]
    crls = [
        load_nist_crl('GoodCACRL.crl'),
        load_nist_crl('TrustAnchorRootCRL.crl'),
    ]

    context = ValidationContext(
        trust_roots=ca_certs,
        other_certs=other_certs,
        crls=crls,
        revocation_mode="require",
        weak_hash_algos={'md2', 'md5'},
    )

    paths = context.path_builder.build_paths(cert)
    assert 1 == len(paths)
    path: ValidationPath = paths[0]
    validate_path(context, path)

    qps = path.qualified_policies()
    assert 1 == len(qps)

    qp: QualifiedPolicy
    (qp,) = qps
    assert 1 == len(qp.qualifiers)
    (qual_obj,) = qp.qualifiers
    assert (
        qual_obj['policy_qualifier_id'].native
        == 'certification_practice_statement'
    )
    assert qual_obj['qualifier'].native == (
        'http://csrc.nist.gov/groups/ST/crypto_apps_infra/csor/'
        'pki_registration.html#PKITest'
    )


class MockRequestsCertificateFetcher(
    requests_fetchers.RequestsCertificateFetcher
):
    def __init__(self, *args, order, **kwargs):
        super().__init__(*args, **kwargs)
        self.order = order
        root_ca = load_cert_object('multilayer', 'certs', 'root.cert.pem')
        middle_ca = load_cert_object('multilayer', 'certs', 'interm1.cert.pem')
        end_ca = load_cert_object('multilayer', 'certs', 'interm2.cert.pem')
        self.certs = {'root': root_ca, 'middle': middle_ca, 'end': end_ca}

    async def fetch_certs(self, *args, **kwargs) -> Iterable[x509.Certificate]:
        return [
            self.certs[self.order[0]],
            self.certs[self.order[1]],
            self.certs[self.order[2]],
        ]


@pytest.mark.parametrize(
    'cert_order',
    [
        ('root', 'middle', 'end'),
        ('root', 'end', 'middle'),
        ('middle', 'root', 'end'),
        ('middle', 'end', 'root'),
    ],
)
@pytest.mark.asyncio
async def test_building_trust_path_fetched_in_different_orders(cert_order):
    trust_path = [
        'Root CA',
        'Intermediate CA 1',
        'Intermediate CA 2',
    ]

    root = load_cert_object('multilayer', 'certs', 'root.cert.pem')

    trust_manager = SimpleTrustManager.build(
        trust_roots=[root],
    )
    cert = load_cert_object('multilayer', 'certs', 'alice.cert.pem')
    registry = CertificateRegistry.build(
        certs=(cert,),
        cert_fetcher=MockRequestsCertificateFetcher(order=cert_order),
    )
    builder = PathBuilder(trust_manager=trust_manager, registry=registry)
    paths = await builder.async_build_paths(end_entity_cert=cert)

    paths_common_name = [
        [
            authority.name.native['common_name']
            for authority in path.iter_authorities()
        ]
        for path in paths
    ]

    assert trust_path in paths_common_name


@freeze_time('2020-11-29')
def test_do_not_fetch_crl_if_cache_sufficient():
    cert = load_cert_object('ades', 'time-slide', 'certs', 'alice.crt')
    ca_certs = [load_cert_object('ades', 'time-slide', 'certs', 'root.crt')]
    other_certs = [
        load_cert_object('ades', 'time-slide', 'certs', 'interm.crt')
    ]
    crls = [
        load_crl('ades', 'time-slide', 'interm-2020-10-01.crl'),
        load_crl('ades', 'time-slide', 'root-2020-10-01.crl'),
    ]
    moment = datetime(2020, 10, 2, tzinfo=timezone.utc)
    crl_fetcher = MockCRLFetcher()
    fetchers = Fetchers(
        ocsp_fetcher=MockOCSPFetcher(),
        crl_fetcher=crl_fetcher,
        cert_fetcher=MockCertFetcher(),
    )
    context = ValidationContext(
        trust_roots=ca_certs,
        other_certs=other_certs,
        crls=crls,
        allow_fetching=True,
        fetchers=fetchers,
        moment=moment,
        revocation_mode='require',
    )

    assert crl_fetcher.calls == 0

    paths = context.path_builder.build_paths(cert)
    assert 1 == len(paths)
    path = paths[0]
    assert 3 == len(path)
    validate_path(context, path)


@freeze_time('2022-05-01')
def test_41503_invalid_deltacrl_test3_combine_cache_with_fetched():
    cert = load_nist_cert('InvaliddeltaCRLTest4EE.crt')
    ca_certs = [load_nist_cert('TrustAnchorRootCertificate.crt')]
    other_certs = [load_nist_cert('deltaCRLCA1Cert.crt')]
    crls = [
        load_nist_crl('deltaCRLCA1CRL.crl'),
        load_nist_crl('TrustAnchorRootCRL.crl'),
        # the delta CRL will only be returned later
    ]

    class DeltaCRLFetcher(CRLFetcher, MockFetcher):
        def fetched_crls_for_cert(
            self, cert: x509.Certificate
        ) -> Iterable[crl.CertificateList]:
            raise KeyError()

        def fetched_crls(self) -> Iterable[crl.CertificateList]:
            return ()

        async def fetch(self, cert: x509.Certificate, *, use_deltas=None):
            self.calls += 1
            return [load_nist_crl('deltaCRLCA1deltaCRL.crl')]

    fetchers = Fetchers(
        ocsp_fetcher=MockOCSPFetcher(),
        crl_fetcher=DeltaCRLFetcher(),
        cert_fetcher=MockCertFetcher(),
    )
    context = ValidationContext(
        trust_roots=ca_certs,
        other_certs=other_certs,
        crls=crls,
        allow_fetching=True,
        fetchers=fetchers,
        revocation_mode="require",
        weak_hash_algos={'md2', 'md5'},
    )

    paths = context.path_builder.build_paths(cert)
    assert 1 == len(paths)
    path: ValidationPath = paths[0]
    with pytest.raises(RevokedError, match=".*revoked at 08:30:00.*"):
        validate_path(context, path)


@freeze_time('2022-05-01')
def test_fail_validation_if_required_delta_crl_not_available():
    cert = load_nist_cert('InvaliddeltaCRLTest4EE.crt')
    ca_certs = [load_nist_cert('TrustAnchorRootCertificate.crt')]
    other_certs = [load_nist_cert('deltaCRLCA1Cert.crt')]
    crls = [
        load_nist_crl('deltaCRLCA1CRL.crl'),
        load_nist_crl('TrustAnchorRootCRL.crl'),
    ]

    context = ValidationContext(
        trust_roots=ca_certs,
        other_certs=other_certs,
        crls=crls,
        allow_fetching=False,
        revocation_mode="require",
        weak_hash_algos={'md2', 'md5'},
    )

    paths = context.path_builder.build_paths(cert)
    assert 1 == len(paths)
    path: ValidationPath = paths[0]
    with pytest.raises(InsufficientRevinfoError, match=".*Delta CRL.*"):
        validate_path(context, path)


@pytest.mark.asyncio
async def test_context_retrieve_all_crls():
    cert = load_nist_cert('InvaliddeltaCRLTest4EE.crt')
    ca_certs = [load_nist_cert('TrustAnchorRootCertificate.crt')]
    other_certs = [load_nist_cert('deltaCRLCA1Cert.crt')]
    crl1 = load_nist_crl('deltaCRLCA1CRL.crl')
    crl2 = load_nist_crl('TrustAnchorRootCRL.crl')
    crl3 = load_nist_crl('deltaCRLCA1deltaCRL.crl')
    crls = [crl1, crl2]

    context = ValidationContext(
        trust_roots=ca_certs,
        other_certs=other_certs,
        crls=crls,
        allow_fetching=True,
        fetchers=Fetchers(
            ocsp_fetcher=MockOCSPFetcher(),
            crl_fetcher=ReturnPredeterminedCRLs([crl3]),
            cert_fetcher=MockCertFetcher(),
        ),
        revocation_mode="require",
        weak_hash_algos={'md2', 'md5'},
    )

    retrieved_crls = await context.async_retrieve_crls(cert)
    assert {c.dump() for c in retrieved_crls} == {
        crl1.dump(),
        crl2.dump(),
        crl3.dump(),
    }


@pytest.mark.asyncio
async def test_root_time_bound():
    ca = load_cert_object('testing-ca-ed25519', 'root.cert.pem')

    anchor = CertTrustAnchor(cert=ca, derive_default_quals_from_cert=True)
    moment = datetime(2019, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    context = ValidationContext(
        trust_manager=SimpleTrustManager.build([anchor]), moment=moment
    )
    path = ValidationPath(trust_anchor=anchor, interm=[], leaf=None)

    await async_validate_path(context, path)


@pytest.mark.asyncio
async def test_root_expired():
    ca = load_cert_object('testing-ca-ed25519', 'root.cert.pem')

    anchor = CertTrustAnchor(cert=ca, derive_default_quals_from_cert=True)
    moment = datetime(3124, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    context = ValidationContext(
        trust_manager=SimpleTrustManager.build([anchor]), moment=moment
    )
    path = ValidationPath(trust_anchor=anchor, interm=[], leaf=None)

    with pytest.raises(ExpiredError, match='the trust anchor expired'):
        await async_validate_path(context, path)


@pytest.mark.asyncio
async def test_root_not_yet_valid():
    ca = load_cert_object('testing-ca-ed25519', 'root.cert.pem')

    anchor = CertTrustAnchor(cert=ca, derive_default_quals_from_cert=True)
    moment = datetime(1999, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    context = ValidationContext(
        trust_manager=SimpleTrustManager.build([anchor]), moment=moment
    )
    path = ValidationPath(trust_anchor=anchor, interm=[], leaf=None)

    with pytest.raises(
        NotYetValidError, match='the trust anchor is not valid until'
    ):
        await async_validate_path(context, path)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'moment',
    [
        datetime(1999, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
        datetime(2019, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
        datetime(3124, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
    ],
)
async def test_basic_certificate_validator_root_expiration_unquestioned(moment):
    ca = load_cert_object('testing-ca-ed25519', 'root.cert.pem')

    anchor = CertTrustAnchor(cert=ca, derive_default_quals_from_cert=False)

    context = ValidationContext(
        trust_manager=SimpleTrustManager.build([anchor]), moment=moment
    )
    path = ValidationPath(trust_anchor=anchor, interm=[], leaf=None)

    await async_validate_path(context, path)


@pytest.mark.asyncio
async def test_extreme_not_after():
    moment = datetime(3124, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    cert = load_cert_object('testing-ca-ed25519', 'signer1-indefinite.cert.pem')
    ca = load_cert_object('testing-ca-ed25519', 'interm.cert.pem')
    anchor = CertTrustAnchor(cert=ca)

    context = ValidationContext(
        trust_manager=SimpleTrustManager.build([anchor]), moment=moment
    )
    path = ValidationPath(trust_anchor=anchor, interm=[], leaf=cert)

    await async_validate_path(context, path)


def test_validation_cache_lookup(interm_cert, attacker_key):
    root = load_cert_object('freshness', 'certs', 'root.crt')
    vc = ValidationContext(trust_roots=[root])
    path = ValidationPath(CertTrustAnchor(root), interm=[], leaf=interm_cert)
    vc.record_validation(interm_cert, path)

    impostor = _impersonate_issuer(interm_cert, attacker_key)
    assert vc.check_validation(impostor) is None
    vc.clear_validation(impostor)
    assert vc.check_validation(interm_cert) is path
    vc.clear_validation(interm_cert)
    assert vc.check_validation(interm_cert) is None

    assert vc.check_validation(root).pkix_len == 0
