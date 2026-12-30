"""
Fetcher implementation using the ``requests`` library for backwards
compatibility. This fetcher backend doesn't take advantage of asyncio, but
has the advantage of not requiring any resource management on the caller's part.
"""

from ..api import FetcherBackend, Fetchers, FetchLimits
from ..common_utils import FetchBudget
from .cert_fetch_client import RequestsCertificateFetcher
from .crl_client import RequestsCRLFetcher
from .ocsp_client import RequestsOCSPFetcher

__all__ = ['RequestsFetcherBackend']


class RequestsFetcherBackend(FetcherBackend):
    """
    :param limits:
        .. versionadded:: 0.33.0

        Bounds on the amount of fetching performed by the fetchers produced
        by this backend, see :class:`.FetchLimits`. Every call to
        :meth:`get_fetchers` starts a fresh budget.
    :param proxy:
        .. versionadded:: 0.34.0

        URL of the HTTP proxy to use for all requests. If ``None``, the proxy
        environment variables apply.
    """

    def __init__(
        self,
        per_request_timeout=10,
        *,
        limits: FetchLimits = FetchLimits(),  # noqa: B008
        proxy: str | None = None,
    ):
        self.per_request_timeout = per_request_timeout
        self.limits = limits
        self.proxy = proxy

    def get_fetchers(self) -> Fetchers:
        to = self.per_request_timeout
        budget = FetchBudget(self.limits)
        proxy = self.proxy
        return Fetchers(
            ocsp_fetcher=RequestsOCSPFetcher(
                per_request_timeout=to, budget=budget, proxy=proxy
            ),
            crl_fetcher=RequestsCRLFetcher(
                per_request_timeout=to, budget=budget, proxy=proxy
            ),
            cert_fetcher=RequestsCertificateFetcher(
                per_request_timeout=to, budget=budget, proxy=proxy
            ),
        )

    async def close(self):
        # don't need to do anything
        return
