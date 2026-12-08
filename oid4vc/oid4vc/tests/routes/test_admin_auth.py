"""Every admin route the plugins register must require admin credentials."""

import re

import pytest
from acapy_agent.admin.request_context import AdminRequestContext
from acapy_agent.utils.testing import create_test_profile
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from jwt_vc_json.routes import register as register_jwt_vc_json
from mso_mdoc.routes import register as register_mso_mdoc
from oid4vc.routes import register as register_oid4vc
from sd_jwt_vc.routes import register as register_sd_jwt_vc

API_KEY = "test-admin-api-key"

# Authenticated by the authorization server's OAuth client credentials instead.
NOT_ADMIN_AUTHENTICATED = {("POST", "/oid4vci/pre-auth/redeem")}


@pytest.fixture
def multitenant() -> bool:
    return False


@pytest.fixture
async def client(multitenant: bool):
    settings = (
        {"multitenant.enabled": True} if multitenant else {"admin.admin_api_key": API_KEY}
    )
    profile = await create_test_profile(settings)

    @web.middleware
    async def setup_context(request, handler):
        request["context"] = AdminRequestContext(profile)
        return await handler(request)

    app = web.Application(middlewares=[setup_context])
    for register in (
        register_oid4vc,
        register_jwt_vc_json,
        register_sd_jwt_vc,
        register_mso_mdoc,
    ):
        await register(app)

    async with TestClient(TestServer(app)) as client:
        yield client


@pytest.mark.parametrize(
    ("multitenant", "unauthorized_text"),
    [
        pytest.param(False, "API key missing or invalid", id="api-key"),
        pytest.param(True, "Authorization token missing or invalid", id="multitenant"),
    ],
)
async def test_admin_routes_reject_missing_credentials(
    client: TestClient, unauthorized_text: str
):
    routes = {
        (route.method, route.resource.canonical)
        for route in client.app.router.routes()
        if route.method != "HEAD"
    } - NOT_ADMIN_AUTHENTICATED
    assert routes

    unprotected = []
    for method, canonical in sorted(routes):
        path = re.sub(r"\{[^}]+\}", "test-id", canonical)
        async with client.request(method, path) as resp:
            if resp.status != 401 or await resp.text() != unauthorized_text:
                unprotected.append(f"{method} {canonical} -> {resp.status}")

    assert not unprotected, "Admin routes served without credentials:\n" + "\n".join(
        unprotected
    )


@pytest.mark.parametrize(
    ("multitenant", "headers"),
    [
        pytest.param(False, {"x-api-key": API_KEY}, id="api-key"),
        # Token is validated by ACA-Py's admin server middleware, which this app omits.
        pytest.param(True, {"Authorization": "Bearer tenant-token"}, id="multitenant"),
    ],
)
async def test_admin_routes_accept_credentials(
    client: TestClient, headers: dict[str, str]
):
    async with client.get("/oid4vp/presentation-definitions", headers=headers) as resp:
        assert resp.status == 200
