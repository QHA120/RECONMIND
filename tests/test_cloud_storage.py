from __future__ import annotations

import hashlib
import json

import pytest
from reconmind.cloud_storage import CloudScanRepository
from reconmind.storage import StorageError
from reconmind.supabase_data_client import SupabaseDataAPIError

USER_TOKEN = "test-user-access-token"


def sample_payload():
    return {
        "scan": {"scanner": "Nmap"},
        "source": {
            "type": "nmap_xml",
            "imported_at": "2026-12-03T12:00:00Z",
        },
        "hosts": [
            {
                "addresses": [
                    {"addr": "192.0.2.10", "addrtype": "ipv4"}
                ],
                "hostnames": [],
                "ports": [
                    {"portid": "22", "state": "open"},
                    {"portid": "80", "state": "closed"},
                ],
            }
        ],
    }


def sample_row(
    scan_id=42,
    *,
    digest="a" * 64,
    payload=None,
):
    if payload is None:
        payload = sample_payload()

    return {
        "id": scan_id,
        "artifact_sha256": digest,
        "source_type": "nmap_xml",
        "scanner": "Nmap",
        "imported_at": "2026-12-03T12:00:00Z",
        "host_count": 1,
        "stored_at": "2026-12-03T12:01:00+00:00",
        "original_filename": "scan.json",
        "service_count": 1,
        "payload": payload,
    }


class FakeDataAPI:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def request(self, method, table, **kwargs):
        self.calls.append((method, table, kwargs))
        return self.handler(method, table, **kwargs)


def test_store_scan_normalizes_payload_and_omits_user_id():
    payload = sample_payload()
    expected_json = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    expected_digest = hashlib.sha256(
        expected_json.encode("utf-8")
    ).hexdigest()

    def handler(method, table, **kwargs):
        assert method == "POST"
        assert table == "reconmind_scans"
        assert kwargs["access_token"] == USER_TOKEN

        body = kwargs["body"]
        assert "user_id" not in body
        assert body["artifact_sha256"] == expected_digest
        assert body["host_count"] == 1
        assert body["service_count"] == 1
        assert body["source_type"] == "nmap_xml"
        assert body["scanner"] == "Nmap"
        assert body["original_filename"] == "scan.json"

        return [sample_row(digest=expected_digest)]

    api = FakeDataAPI(handler)
    repository = CloudScanRepository(api)

    result = repository.store_scan_payload(
        payload,
        access_token=USER_TOKEN,
        original_filename="/tmp/scan.json",
    )

    assert result.id == 42
    assert result.created is True
    assert result.artifact_sha256 == expected_digest


def test_store_scan_duplicate_is_retrieved_for_current_user():
    payload = sample_payload()
    digest = hashlib.sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()

    def handler(method, table, **kwargs):
        if method == "POST":
            raise SupabaseDataAPIError(409, "23505")

        assert method == "GET"
        assert kwargs["params"]["artifact_sha256"] == f"eq.{digest}"
        return [sample_row(digest=digest)]

    api = FakeDataAPI(handler)
    repository = CloudScanRepository(api)

    result = repository.store_scan_payload(
        payload,
        access_token=USER_TOKEN,
    )

    assert result.id == 42
    assert result.created is False
    assert len(api.calls) == 2


def test_duplicate_without_visible_existing_row_preserves_error():
    payload = sample_payload()
    original_error = SupabaseDataAPIError(409, "23505")

    def handler(method, table, **kwargs):
        if method == "POST":
            raise original_error
        return []

    repository = CloudScanRepository(FakeDataAPI(handler))

    with pytest.raises(SupabaseDataAPIError) as captured:
        repository.store_scan_payload(
            payload,
            access_token=USER_TOKEN,
        )

    assert captured.value is original_error


def test_non_duplicate_insert_error_is_not_treated_as_duplicate():
    original_error = SupabaseDataAPIError(403, "42501")

    def handler(method, table, **kwargs):
        raise original_error

    repository = CloudScanRepository(FakeDataAPI(handler))

    with pytest.raises(SupabaseDataAPIError) as captured:
        repository.store_scan_payload(
            sample_payload(),
            access_token=USER_TOKEN,
        )

    assert captured.value is original_error


def test_list_scans_uses_user_token_and_ascending_order():
    row_one = sample_row(scan_id=1)
    row_two = sample_row(scan_id=2)

    def handler(method, table, **kwargs):
        assert method == "GET"
        assert table == "reconmind_scans"
        assert kwargs["access_token"] == USER_TOKEN
        assert kwargs["params"]["order"] == "id.asc"
        return [row_one, row_two]

    repository = CloudScanRepository(FakeDataAPI(handler))

    scans = repository.list_scans(access_token=USER_TOKEN)

    assert [scan.id for scan in scans] == [1, 2]
    assert all(not scan.created for scan in scans)


def test_list_scans_fetches_multiple_pages():
    first_page = [
        sample_row(scan_id=index)
        for index in range(1, 1001)
    ]
    second_page = [sample_row(scan_id=1001)]

    def handler(method, table, **kwargs):
        offset = kwargs["params"]["offset"]
        if offset == "0":
            return first_page
        if offset == "1000":
            return second_page
        pytest.fail(f"Unexpected pagination offset: {offset}")

    api = FakeDataAPI(handler)
    repository = CloudScanRepository(api)

    scans = repository.list_scans(access_token=USER_TOKEN)

    assert len(scans) == 1001
    assert scans[0].id == 1
    assert scans[-1].id == 1001
    assert len(api.calls) == 2


def test_get_scan_returns_payload_and_metadata():
    row = sample_row(scan_id=7)

    def handler(method, table, **kwargs):
        assert method == "GET"
        assert table == "reconmind_scans"
        assert kwargs["params"]["id"] == "eq.7"
        assert kwargs["access_token"] == USER_TOKEN
        return [row]

    repository = CloudScanRepository(FakeDataAPI(handler))

    result = repository.get_scan(7, access_token=USER_TOKEN)

    assert result["id"] == 7
    assert result["payload"] == row["payload"]
    assert result["host_count"] == 1
    assert result["service_count"] == 1
    assert result["created"] is False


def test_get_scan_returns_storage_error_when_not_visible():
    def handler(method, table, **kwargs):
        return []

    repository = CloudScanRepository(FakeDataAPI(handler))

    with pytest.raises(StorageError, match="was not found"):
        repository.get_scan(999, access_token=USER_TOKEN)


@pytest.mark.parametrize("scan_id", [0, -1, True, 1.5, "1"])
def test_get_scan_rejects_invalid_ids(scan_id):
    def handler(method, table, **kwargs):
        pytest.fail("Invalid scan ID must be rejected before network access.")

    repository = CloudScanRepository(FakeDataAPI(handler))

    with pytest.raises(StorageError):
        repository.get_scan(scan_id, access_token=USER_TOKEN)


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        {},
        {"hosts": None},
        {"hosts": "not-an-array"},
    ],
)
def test_store_scan_rejects_invalid_payload(payload):
    def handler(method, table, **kwargs):
        pytest.fail("Invalid payload must be rejected before network access.")

    repository = CloudScanRepository(FakeDataAPI(handler))

    with pytest.raises(StorageError):
        repository.store_scan_payload(
            payload,
            access_token=USER_TOKEN,
        )


def test_store_scan_rejects_non_json_payload():
    payload = {"hosts": [], "invalid_number": float("nan")}

    def handler(method, table, **kwargs):
        pytest.fail("Non-standard JSON must be rejected before network access.")

    repository = CloudScanRepository(FakeDataAPI(handler))

    with pytest.raises(StorageError):
        repository.store_scan_payload(
            payload,
            access_token=USER_TOKEN,
        )


def test_store_scan_rejects_empty_insert_response():
    def handler(method, table, **kwargs):
        return []

    repository = CloudScanRepository(FakeDataAPI(handler))

    with pytest.raises(StorageError, match="inserted scan"):
        repository.store_scan_payload(
            sample_payload(),
            access_token=USER_TOKEN,
        )


@pytest.mark.parametrize(
    "invalid_row",
    [
        {**sample_row(), "id": True},
        {**sample_row(), "host_count": -1},
        {**sample_row(), "service_count": -1},
        {**sample_row(), "artifact_sha256": "invalid"},
        {**sample_row(), "stored_at": None},
    ],
)
def test_store_scan_rejects_invalid_database_response(invalid_row):
    def handler(method, table, **kwargs):
        return [invalid_row]

    repository = CloudScanRepository(FakeDataAPI(handler))

    with pytest.raises(StorageError):
        repository.store_scan_payload(
            sample_payload(),
            access_token=USER_TOKEN,
        )


def test_get_scan_rejects_invalid_payload_from_database():
    row = sample_row()
    row["payload"] = {"hosts": "invalid"}

    def handler(method, table, **kwargs):
        return [row]

    repository = CloudScanRepository(FakeDataAPI(handler))

    with pytest.raises(StorageError, match="payload"):
        repository.get_scan(42, access_token=USER_TOKEN)
