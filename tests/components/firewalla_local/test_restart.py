"""Tests for restarting the box and an access point.

Nothing here reaches a real box: the wire tests talk to a small server on this
machine, and the service tests replace the two client calls.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
import voluptuous as vol
from aiohttp import ClientSession, ClientTimeout, web
from aiohttp.test_utils import TestServer
from homeassistant.auth.const import (
    GROUP_ID_ADMIN,
    GROUP_ID_READ_ONLY,
    GROUP_ID_USER,
)
from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import (
    HomeAssistantError,
    ServiceValidationError,
    Unauthorized,
)
from homeassistant.setup import async_setup_component
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.firewalla_local.api import client as client_module
from custom_components.firewalla_local.api.client import FirewallaApiClient
from custom_components.firewalla_local.api.crypto import (
    aes256_cbc_decrypt_from_base64,
    aes256_cbc_encrypt_to_base64,
)
from custom_components.firewalla_local.api.exceptions import (
    FirewallaConnectionError,
    FirewallaResponseCodeError,
)
from custom_components.firewalla_local.const import (
    CONF_AID,
    CONF_EID,
    CONF_GID,
    CONF_HOST,
    CONF_LICENSE,
    CONF_SYMMETRIC_KEY,
    DOMAIN,
    SERVICE_ADMIN_EXECUTE,
    SERVICE_FIELD_ACCESS_POINT_ID,
    SERVICE_FIELD_CONFIG_ENTRY_ID,
    SERVICE_FIELD_CONFIRM,
    SERVICE_FIELD_DRY_RUN,
    SERVICE_RESTART_ACCESS_POINT,
    SERVICE_RESTART_BOX,
)
from custom_components.firewalla_local.models import (
    FirewallaApplianceIdentityInput,
    FirewallaApplianceRuntimeInput,
    FirewallaHostRuntime,
    FirewallaRuntimeSnapshot,
)

KEY = "0123456789abcdef0123456789abcdef"
UPSTAIRS = "20:6D:31:00:00:01"
DOWNSTAIRS = "20:6D:31:00:00:02"
CLIENT = "custom_components.firewalla_local.api.client.FirewallaApiClient."
GO = {SERVICE_FIELD_DRY_RUN: False, SERVICE_FIELD_CONFIRM: True}
SERVICES = (SERVICE_RESTART_BOX, SERVICE_RESTART_ACCESS_POINT)

ENTRY_DATA = {
    CONF_LICENSE: "license-123",
    CONF_HOST: "192.168.200.1",
    CONF_GID: "gid-123",
    CONF_EID: "eid-123",
    CONF_AID: "aid-123",
    CONF_SYMMETRIC_KEY: KEY,
}

type Answer = Callable[[web.Request], Awaitable[web.Response]]


def _answer(code: int, data: object = None) -> Answer:
    """Return a box that answers with one code."""

    async def answer(request: web.Request) -> web.Response:
        del request
        answered = json.dumps({"code": code, "data": data})
        message = aes256_cbc_encrypt_to_base64(answered, KEY)
        return web.json_response({"message": message})

    return answer


async def _hang_up(request: web.Request) -> web.Response:
    """Take the command and go away without answering, as a restart may."""
    assert request.transport is not None
    request.transport.close()
    return web.Response()


@asynccontextmanager
async def _box(answer: Answer) -> AsyncIterator[tuple[FirewallaApiClient, list[Any]]]:
    """Run a small box on this machine; yield a client and what the box was sent."""
    sent: list[Any] = []

    async def take(request: web.Request) -> web.Response:
        payload = await request.json()
        message = json.loads(aes256_cbc_decrypt_from_base64(payload["message"], KEY))
        sent.append(message["message"]["obj"])
        return await answer(request)

    app = web.Application()
    app.router.add_post("/v1/encipher/message/gid-123", take)
    server = TestServer(app, host="127.0.0.1")
    await server.start_server()
    async with ClientSession() as session:
        post = session.post

        def post_to_test_box(url: str, **kwargs: Any) -> Any:
            return post(url.replace(":8833", f":{server.port}"), **kwargs)

        client = FirewallaApiClient(
            session=session,
            host="127.0.0.1",
            gid="gid-123",
            eid="eid-123",
            aid="aid-123",
            symmetric_key=KEY,
            device_name="Home Assistant",
        )
        try:
            with patch.object(session, "post", post_to_test_box):
                yield client, sent
        finally:
            await server.close()


@pytest.mark.usefixtures("socket_enabled")
async def test_the_box_gets_the_apps_own_restart_command() -> None:
    """One `reboot` command for the box itself, and its answer is noticed."""
    async with _box(_answer(200)) as (client, sent):
        assert await client.async_restart_box() is True

    assert [(m["mtype"], m["target"], m["data"]) for m in sent] == [
        ("cmd", "0.0.0.0", {"item": "reboot", "value": {}})
    ]


@pytest.mark.usefixtures("socket_enabled")
async def test_an_access_point_restarts_through_the_boxs_controller() -> None:
    """One POST to the controller's restart path, naming the access point."""
    async with _box(_answer(200, {"uid": UPSTAIRS})) as (client, sent):
        assert await client.async_restart_access_point(UPSTAIRS) is True

    assert [(m["mtype"], m["target"], m["data"]) for m in sent] == [
        (
            "cmd",
            "0.0.0.0",
            {
                "item": "fwapc",
                "value": {
                    "method": "POST",
                    "path": "/control/reboot",
                    "body": {"uid": UPSTAIRS},
                },
            },
        )
    ]


@pytest.mark.usefixtures("socket_enabled")
@pytest.mark.parametrize(
    "answer", [_hang_up, _answer(504)], ids=["box went away", "controller timed out"]
)
async def test_a_lost_answer_is_no_failure_and_is_never_sent_twice(
    answer: Answer,
) -> None:
    """The command arrived, so it is reported as sent and not repeated."""
    async with _box(answer) as (client, sent):
        assert await client.async_restart_access_point(UPSTAIRS) is False

    assert len(sent) == 1


@pytest.mark.usefixtures("socket_enabled")
async def test_a_silent_box_is_not_waited_for_long() -> None:
    """A box that takes the command and stays silent ends the wait."""
    done = asyncio.Event()

    async def stay_silent(request: web.Request) -> web.Response:
        del request
        await done.wait()
        return web.Response()

    with patch.object(
        client_module,
        "_RESTART_TIMEOUT",
        ClientTimeout(total=None, sock_connect=5, sock_read=0.1),
    ):
        async with _box(stay_silent) as (client, sent):
            assert await client.async_restart_box() is False
            done.set()

    assert len(sent) == 1


@pytest.mark.usefixtures("socket_enabled")
@pytest.mark.parametrize("code", [404, 500, 503])
async def test_a_refusal_is_an_error(code: int) -> None:
    """A box that says no did not restart anything."""
    async with _box(_answer(code)) as (client, sent):
        with pytest.raises(FirewallaResponseCodeError) as error:
            await client.async_restart_access_point(UPSTAIRS)

    assert error.value.code == code
    assert len(sent) == 1


@pytest.mark.usefixtures("socket_enabled")
async def test_a_box_that_cant_be_reached_is_an_error() -> None:
    """Nothing was sent, so it must not read as a restart."""
    async with ClientSession() as session:
        client = FirewallaApiClient(
            session=session,
            host="127.0.0.1",
            gid="gid-123",
            eid="eid-123",
            aid="aid-123",
            symmetric_key=KEY,
            device_name="Home Assistant",
        )
        post = session.post
        with (
            # Port 1 on this machine: nothing listens there.
            patch.object(
                session,
                "post",
                lambda url, **kwargs: post(url.replace(":8833", ":1"), **kwargs),
            ),
            pytest.raises(FirewallaConnectionError),
        ):
            await client.async_restart_box()


class _House:
    """A loaded integration whose two restart commands are watched."""

    def __init__(self, hass: HomeAssistant, box: AsyncMock, point: AsyncMock) -> None:
        self.hass = hass
        self.box = box
        self.point = point

    async def login(self, group: str) -> Context:
        """Return the context of a new login in one permission group."""
        user = await self.hass.auth.async_create_user("Someone", group_ids=[group])
        assert user.is_admin is (group == GROUP_ID_ADMIN)
        return Context(user_id=user.id)

    async def restart(
        self, service: str, context: Context | None, **data: object
    ) -> dict[str, Any]:
        """Call one restart service and return its answer."""
        response = await self.hass.services.async_call(
            DOMAIN,
            service,
            data,
            blocking=True,
            context=context,
            return_response=True,
        )
        assert isinstance(response, dict)
        return response

    def assert_nothing_restarted(self) -> None:
        """Check that no restart command left."""
        self.box.assert_not_awaited()
        self.point.assert_not_awaited()


@asynccontextmanager
async def _house(
    hass: HomeAssistant, *access_points: str, answered: object = True
) -> AsyncIterator[_House]:
    """Load the integration for a box with these access points."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id="license-123",
        title="Firewalla",
        data=ENTRY_DATA,
    )
    entry.add_to_hass(hass)
    assets = {
        access_point: {"model": "fwap-D", "sysConfig": {"name": f"Point {number}"}}
        for number, access_point in enumerate(access_points, start=1)
    }
    snapshot = FirewallaRuntimeSnapshot(
        appliance_identity=FirewallaApplianceIdentityInput(
            host="192.168.200.1",
            group_name="Firewalla",
            device_name=None,
            model="gold",
            serial_number="serial-123",
            software_version="1.0.0",
        ),
        appliance_runtime=FirewallaApplianceRuntimeInput(timezone_name="UTC"),
        policy_rules=(),
        exception_rule_count=0,
        # The integration takes a box without any device for one not ready yet.
        hosts=(
            FirewallaHostRuntime(
                mac="00:AA:BB:CC:DD:26",
                host_name="Laptop",
                ip_address="192.168.200.10",
                group_name=None,
                network_name=None,
                connection_type=None,
                last_active=None,
                download_bytes=0,
                upload_bytes=0,
                stale=False,
            ),
        ),
    )
    result = (
        {"side_effect": answered}
        if isinstance(answered, Exception)
        else {"return_value": answered}
    )
    payload = {"networkConfig": {"apc": {"assets": assets}}}
    with (
        patch(
            CLIENT + "async_get_runtime_init_payload",
            new=AsyncMock(return_value=payload),
        ),
        patch(CLIENT + "build_runtime_snapshot", return_value=snapshot),
        patch(CLIENT + "async_restart_box", new=AsyncMock(**result)) as box,
        patch(CLIENT + "async_restart_access_point", new=AsyncMock(**result)) as point,
    ):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        # The first login Home Assistant ever makes is its owner.
        await hass.auth.async_create_user("Owner", group_ids=[GROUP_ID_ADMIN])
        yield _House(hass, box, point)


@pytest.mark.parametrize("service", SERVICES)
@pytest.mark.parametrize("group", [GROUP_ID_USER, GROUP_ID_READ_ONLY])
async def test_a_login_that_is_no_administrator_is_refused(
    hass: HomeAssistant, service: str, group: str
) -> None:
    """An ordinary or read-only login can't restart, nor even plan it."""
    async with _house(hass, UPSTAIRS) as house:
        login = await house.login(group)
        for data in ({}, GO):
            with pytest.raises(Unauthorized):
                await house.restart(service, login, **data)

    house.assert_nothing_restarted()


@pytest.mark.parametrize("service", SERVICES)
async def test_a_call_without_a_login_is_refused(
    hass: HomeAssistant, service: str
) -> None:
    """An automation or a voice request carries no login."""
    async with _house(hass, UPSTAIRS) as house:
        with pytest.raises(ServiceValidationError) as error:
            await house.restart(service, None, **GO)

    assert error.value.translation_key == "restart_user_required"
    house.assert_nothing_restarted()


@pytest.mark.parametrize("service", SERVICES)
@pytest.mark.parametrize("data", [{}, {SERVICE_FIELD_CONFIRM: True}])
async def test_an_administrator_gets_a_plan_unless_told_otherwise(
    hass: HomeAssistant, service: str, data: dict[str, object]
) -> None:
    """The dry run is the default, and restarts nothing."""
    async with _house(hass, UPSTAIRS) as house:
        plan = await house.restart(service, await house.login(GROUP_ID_ADMIN), **data)

    assert (plan["dry_run"], plan["executed"], plan["answered"]) == (True, False, None)
    assert plan["target"] == (
        {"kind": "box", "id": None, "name": "Firewalla"}
        if service == SERVICE_RESTART_BOX
        else {"kind": "access_point", "id": UPSTAIRS, "name": "Point 1"}
    )
    house.assert_nothing_restarted()


@pytest.mark.parametrize("service", SERVICES)
async def test_a_restart_needs_its_confirmation(
    hass: HomeAssistant, service: str
) -> None:
    """Turning the dry run off is not enough."""
    async with _house(hass, UPSTAIRS) as house:
        with pytest.raises(ServiceValidationError) as error:
            await house.restart(
                service,
                await house.login(GROUP_ID_ADMIN),
                **{SERVICE_FIELD_DRY_RUN: False},
            )

    assert error.value.translation_key == "restart_confirm_required"
    house.assert_nothing_restarted()


@pytest.mark.parametrize("answered", [True, False])
async def test_an_administrator_restarts_the_box_once(
    hass: HomeAssistant, answered: bool
) -> None:
    """The box restarts, and the answer says whether it was heard."""
    async with _house(hass, UPSTAIRS, answered=answered) as house:
        login = await house.login(GROUP_ID_ADMIN)
        response = await house.restart(SERVICE_RESTART_BOX, login, **GO)

    assert (response["executed"], response["answered"]) == (True, answered)
    house.box.assert_awaited_once_with()
    house.point.assert_not_awaited()


@pytest.mark.parametrize(
    ("access_points", "asked", "restarted"),
    [
        pytest.param((UPSTAIRS,), {}, UPSTAIRS, id="the only one"),
        pytest.param(
            (UPSTAIRS, DOWNSTAIRS),
            {SERVICE_FIELD_ACCESS_POINT_ID: DOWNSTAIRS.lower()},
            DOWNSTAIRS,
            id="the named one",
        ),
    ],
)
async def test_an_administrator_restarts_one_access_point(
    hass: HomeAssistant,
    access_points: tuple[str, ...],
    asked: dict[str, object],
    restarted: str,
) -> None:
    """Only the chosen access point restarts, under the ID the box knows."""
    async with _house(hass, *access_points) as house:
        login = await house.login(GROUP_ID_ADMIN)
        response = await house.restart(
            SERVICE_RESTART_ACCESS_POINT, login, **GO, **asked
        )

    assert response["target"]["id"] == restarted
    house.point.assert_awaited_once_with(restarted)
    house.box.assert_not_awaited()


@pytest.mark.parametrize(
    ("access_points", "asked", "problem"),
    [
        pytest.param((), {}, "access_point_not_found", id="none"),
        pytest.param(
            (UPSTAIRS,),
            {SERVICE_FIELD_ACCESS_POINT_ID: DOWNSTAIRS},
            "access_point_not_found",
            id="unknown",
        ),
        pytest.param(
            (UPSTAIRS, DOWNSTAIRS), {}, "access_point_required", id="which one"
        ),
    ],
)
async def test_an_access_point_that_isnt_clear_is_not_guessed(
    hass: HomeAssistant,
    access_points: tuple[str, ...],
    asked: dict[str, object],
    problem: str,
) -> None:
    """No match or two candidates is an error, never a guess."""
    async with _house(hass, *access_points) as house:
        login = await house.login(GROUP_ID_ADMIN)
        with pytest.raises(ServiceValidationError) as error:
            await house.restart(SERVICE_RESTART_ACCESS_POINT, login, **GO, **asked)

    assert error.value.translation_key == problem
    house.assert_nothing_restarted()


@pytest.mark.parametrize("service", SERVICES)
async def test_a_restart_that_wasnt_taken_is_an_error(
    hass: HomeAssistant, service: str
) -> None:
    """A box out of reach must not look restarted."""
    async with _house(
        hass, UPSTAIRS, answered=FirewallaConnectionError("away")
    ) as house:
        login = await house.login(GROUP_ID_ADMIN)
        with pytest.raises(HomeAssistantError) as error:
            await house.restart(service, login, **GO)

    assert error.value.translation_key == "restart_failed"


@pytest.mark.parametrize("service", SERVICES)
async def test_a_box_that_was_away_at_the_start_is_said_so(
    hass: HomeAssistant, service: str
) -> None:
    """Home Assistant started without the box, so nothing about it is loaded yet."""
    entry = MockConfigEntry(domain=DOMAIN, data=ENTRY_DATA)
    entry.add_to_hass(hass)
    with patch(
        CLIENT + "async_get_runtime_init_payload",
        new=AsyncMock(side_effect=FirewallaConnectionError("away")),
    ):
        assert not await hass.config_entries.async_setup(entry.entry_id)
        user = await hass.auth.async_create_user("Owner", group_ids=[GROUP_ID_ADMIN])
        for named in ({}, {SERVICE_FIELD_CONFIG_ENTRY_ID: entry.entry_id}):
            with pytest.raises(ServiceValidationError) as error:
                await hass.services.async_call(
                    DOMAIN,
                    service,
                    {**GO, **named},
                    blocking=True,
                    context=Context(user_id=user.id),
                    return_response=True,
                )
            assert error.value.translation_key == "config_entry_not_loaded"


async def test_a_button_that_restarts_asks_for_the_login_that_presses_it(
    hass: HomeAssistant,
) -> None:
    """A button any login can see restarts only for an administrator."""
    async with _house(hass, UPSTAIRS) as house:
        press = {"action": f"{DOMAIN}.{SERVICE_RESTART_BOX}", "data": GO}
        assert await async_setup_component(
            hass,
            "template",
            {"template": [{"button": [{"name": "Restart router", "press": press}]}]},
        )
        await hass.async_block_till_done()

        async def push(context: Context | None) -> None:
            await hass.services.async_call(
                "button",
                "press",
                {"entity_id": "button.restart_router"},
                blocking=True,
                context=context,
            )

        with pytest.raises(Unauthorized):
            await push(await house.login(GROUP_ID_USER))
        with pytest.raises(ServiceValidationError):
            await push(None)
        house.assert_nothing_restarted()

        await push(await house.login(GROUP_ID_ADMIN))
        house.box.assert_awaited_once_with()


@pytest.mark.parametrize("item", ["reboot", "fwapc"])
async def test_the_general_admin_service_cant_restart(
    hass: HomeAssistant, item: str
) -> None:
    """The way around the two guarded services stays closed."""
    async with _house(hass, UPSTAIRS) as house:
        login = await house.login(GROUP_ID_ADMIN)
        with pytest.raises(vol.Invalid):
            await house.restart(SERVICE_ADMIN_EXECUTE, login, item=item, value={}, **GO)

    house.assert_nothing_restarted()
