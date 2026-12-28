import asyncio
import ssl
from typing import Any

import aiohttp
import certifi

from ..api import DEFAULT_USER_AGENT
from ..common_utils import FetchBudget, FetchKind, queue_fetch_task

__all__ = ['AIOHttpMixin', 'LazySession']


def _default_session():
    ssl_context = ssl.create_default_context(cafile=certifi.where())
    return aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=ssl_context)
    )


class LazySession:
    def __init__(self):
        self._session = None

    def get_session(self):
        session = self._session
        if session is None:
            self._session = session = _default_session()
        return session

    async def close(self):
        session = self._session
        if session is not None:
            # Drop the reference as well as closing it: a session is bound to
            # the event loop that created it, so an object holding a lazy
            # session across two top-level calls has to be able to provision a
            # fresh one for the second.
            self._session = None
            await session.close()


class AIOHttpMixin:
    def __init__(
        self,
        session: aiohttp.ClientSession | LazySession,
        user_agent=None,
        per_request_timeout=10,
        *,
        budget: FetchBudget | None = None,
        proxy: str | None = None,
    ):
        self._session = session
        self._budget = budget
        self._proxy = proxy
        self.user_agent = user_agent or DEFAULT_USER_AGENT
        self.per_request_timeout = per_request_timeout
        self.__results: dict[Any, Any] = {}
        self.__result_events: dict[Any, asyncio.Event] = {}
        super().__init__()

    def _charge(self, kind: FetchKind):
        if self._budget is not None:
            self._budget.charge(kind)

    def get_session(self) -> aiohttp.ClientSession:
        session = self._session
        if isinstance(session, LazySession):
            return session.get_session()
        else:
            return session

    def get_results(self):
        return {
            v for v in self.__results.values() if not isinstance(v, Exception)
        }

    def _iter_results(self):
        for k, v in self.__results.items():
            if not isinstance(v, Exception):
                yield k, v

    def _cached_success(self, tag):
        result = self.__results.get(tag)
        return None if isinstance(result, Exception) else result

    async def _post_fetch_task(self, tag, async_fun):
        return await queue_fetch_task(
            self.__results, self.__result_events, tag, async_fun
        )
