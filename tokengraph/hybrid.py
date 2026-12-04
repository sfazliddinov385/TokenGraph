"""Correlate normalized local device and cloud sign-in records."""

from collections import defaultdict
from datetime import timedelta
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, IPvAnyAddress, IPvAnyNetwork

from .events import Identifier, Mailbox
from .exposure import by_id, utc
from .sessions import Record


class DeviceObservation(Record):
    id: Identifier
    account: Mailbox
    device: Identifier
    time: AwareDatetime
    ip: IPvAnyAddress
    os_family: Literal["windows", "linux", "macos", "unknown"]


class CloudObservation(DeviceObservation):
    correlation_id: Identifier
    token_type: Identifier
    result: Literal["success", "failure"]


class HybridCapture(Record):
    managed_networks: list[IPvAnyNetwork]
    endpoint: list[DeviceObservation]
    cloud: list[CloudObservation]

    @classmethod
    def read(cls, path: Path):
        return cls.model_validate_json(path.read_bytes())


def correlate(capture: HybridCapture) -> list[dict]:
    devices = defaultdict(list)
    for dev in by_id(capture.endpoint).values():
        if dev.os_family == "windows" and any(dev.ip in n for n in capture.managed_networks):
            # Sources report the same device ID in different letter case. The KQL lowercases both sides.
            devices[dev.account, dev.device.casefold()].append(dev)
    findings = []
    for login in sorted(by_id(capture.cloud).values(), key=lambda r: (r.time, r.id)):
        if (login.result != "success" or login.token_type != "primaryRefreshToken"
                or login.os_family == "unknown" or any(login.ip in n for n in capture.managed_networks)):
            continue
        candidates = devices.get((login.account, login.device.casefold()), [])
        matches = [dev for dev in candidates if dev.os_family != login.os_family
                   and abs(dev.time - login.time) <= timedelta(minutes=10)]
        if matches:
            dev = min(matches, key=lambda r: (abs(r.time - login.time), r.id))
            findings.append({"finding": "Possible device token replay", "account": login.account,
                             "device": login.device, "endpoint_event": dev.id, "cloud_event": login.id,
                             "correlation_id": login.correlation_id, "endpoint_time": utc(dev.time), "cloud_time": utc(login.time),
                             "endpoint_ip": str(dev.ip), "cloud_ip": str(login.ip),
                             "endpoint_os": dev.os_family, "cloud_os": login.os_family,
                             "review": "Confirm device ownership and network history before approving device containment."})
    return findings
