import pytest
from reconmind.cloud_ai_storage import CloudAIAnalysisRepository
from reconmind.storage import StorageError
from reconmind.supabase_data_client import SupabaseDataAPIError

TOKEN = "test-user-access-token"
ARTIFACT = "a" * 64
ANALYSIS = "b" * 64


def _row(identifier=1, **overrides):
    row = {
        "id": identifier,
        "scan_id": 7,
        "artifact_sha256": ARTIFACT,
        "analysis_sha256": ANALYSIS,
        "provider": "openrouter",
        "requested_model": "openrouter/free",
        "actual_model": "actual-model",
        "summary": "Two services were observed.",
        "observations": ["SSH service observed."],
        "recommendations": ["Review access controls."],
        "limitations": ["No exploitation was performed."],
        "hosts_analyzed": 1,
        "services_observed": 2,
        "findings_analyzed": 2,
        "created_at": "2026-12-03T12:00:00+00:00",
    }
    row.update(overrides)
    return row


def _arguments(**overrides):
    values = {
        "scan_id": 7,
        "artifact_sha256": ARTIFACT,
        "analysis_sha256": ANALYSIS,
        "provider": "openrouter",
        "requested_model": "openrouter/free",
        "actual_model": "actual-model",
        "summary": "Two services were observed.",
        "observations": ["SSH service observed."],
        "recommendations": ["Review access controls."],
        "limitations": ["No exploitation was performed."],
        "hosts_analyzed": 1,
        "services_observed": 2,
        "findings_analyzed": 2,
        "access_token": TOKEN,
    }
    values.update(overrides)
    return values


class FakeDataAPI:
    def __init__(self, rows=None, post_error=None):
        self.rows = list(rows or [])
        self.post_error = post_error
        self.calls = []

    def request(
        self,
        method,
        table,
        *,
        access_token,
        params=None,
        body=None,
    ):
        self.calls.append(
            {
                "method": method,
                "table": table,
                "access_token": access_token,
                "params": params,
                "body": body,
            }
        )

        if method == "POST":
            if self.post_error:
                raise self.post_error
            return self.rows

        if method == "GET":
            return self.rows

        raise AssertionError("Unexpected method")


def test_store_analysis_returns_compatible_response():
    api = FakeDataAPI([_row()])
    repository = CloudAIAnalysisRepository(api)

    result = repository.store_ai_analysis(**_arguments())

    assert result["cached"] is False
    assert result["id"] == 1
    assert result["scan_id"] == 7
    assert result["analysis"] == {
        "hosts_analyzed": 1,
        "services_observed": 2,
        "findings_analyzed": 2,
    }
    assert result["ai"]["provider"] == "openrouter"
    assert result["ai"]["model"] == "actual-model"
    assert result["ai"]["observations"] == ["SSH service observed."]

    call = api.calls[0]
    assert call["method"] == "POST"
    assert call["access_token"] == TOKEN
    assert "user_id" not in call["body"]


def test_duplicate_analysis_returns_cached_record():
    duplicate = SupabaseDataAPIError(409, "23505")
    api = FakeDataAPI([_row()], post_error=duplicate)
    repository = CloudAIAnalysisRepository(api)

    result = repository.store_ai_analysis(**_arguments())

    assert result["cached"] is True
    assert result["id"] == 1
    assert [call["method"] for call in api.calls] == ["POST", "GET"]


def test_duplicate_without_visible_existing_row_preserves_error():
    duplicate = SupabaseDataAPIError(409, "23505")
    api = FakeDataAPI([], post_error=duplicate)
    repository = CloudAIAnalysisRepository(api)

    with pytest.raises(SupabaseDataAPIError):
        repository.store_ai_analysis(**_arguments())


def test_non_duplicate_error_propagates():
    error = SupabaseDataAPIError(403, "42501")
    api = FakeDataAPI([], post_error=error)
    repository = CloudAIAnalysisRepository(api)

    with pytest.raises(SupabaseDataAPIError):
        repository.store_ai_analysis(**_arguments())

    assert len(api.calls) == 1


def test_cached_analysis_uses_all_cache_dimensions():
    api = FakeDataAPI([_row()])
    repository = CloudAIAnalysisRepository(api)

    result = repository.get_cached_ai_analysis(
        7,
        ANALYSIS,
        "openrouter",
        "openrouter/free",
        access_token=TOKEN,
    )

    assert result is not None
    assert result["cached"] is True

    params = api.calls[0]["params"]
    assert params["scan_id"] == "eq.7"
    assert params["analysis_sha256"] == f"eq.{ANALYSIS}"
    assert params["provider"] == "eq.openrouter"
    assert params["requested_model"] == "eq.openrouter/free"


def test_missing_cached_analysis_returns_none():
    repository = CloudAIAnalysisRepository(FakeDataAPI([]))

    assert repository.get_cached_ai_analysis(
        7,
        ANALYSIS,
        "openrouter",
        "openrouter/free",
        access_token=TOKEN,
    ) is None


def test_history_is_newest_first():
    api = FakeDataAPI([_row(2), _row(1)])
    repository = CloudAIAnalysisRepository(api)

    history = repository.list_ai_analyses(7, access_token=TOKEN)

    assert [item["id"] for item in history] == [2, 1]
    assert api.calls[0]["params"]["order"] == "created_at.desc,id.desc"


@pytest.mark.parametrize(
    "overrides",
    [
        {"scan_id": True},
        {"scan_id": 0},
        {"artifact_sha256": "invalid"},
        {"analysis_sha256": "invalid"},
        {"provider": ""},
        {"requested_model": ""},
        {"summary": ""},
        {"summary": "x" * 1501},
        {"observations": [""]},
        {"observations": ["x" * 601]},
        {"observations": ["x"] * 9},
        {"recommendations": "not-a-list"},
        {"limitations": [None]},
        {"hosts_analyzed": True},
        {"services_observed": -1},
        {"findings_analyzed": 1.5},
    ],
)
def test_invalid_analysis_input_is_rejected_before_network(overrides):
    api = FakeDataAPI()
    repository = CloudAIAnalysisRepository(api)

    with pytest.raises(StorageError):
        repository.store_ai_analysis(**_arguments(**overrides))

    assert api.calls == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"id": True},
        {"id": 0},
        {"scan_id": -1},
        {"artifact_sha256": "invalid"},
        {"analysis_sha256": "invalid"},
        {"provider": ""},
        {"requested_model": ""},
        {"actual_model": ""},
        {"summary": ""},
        {"observations": "not-a-list"},
        {"recommendations": [""]},
        {"limitations": ["x" * 601]},
        {"hosts_analyzed": True},
        {"services_observed": -1},
        {"findings_analyzed": 1.5},
        {"created_at": None},
    ],
)
def test_invalid_database_row_is_rejected(overrides):
    api = FakeDataAPI([_row(**overrides)])
    repository = CloudAIAnalysisRepository(api)

    with pytest.raises(StorageError):
        repository.store_ai_analysis(**_arguments())


def test_empty_insert_response_is_rejected():
    repository = CloudAIAnalysisRepository(FakeDataAPI([]))

    with pytest.raises(StorageError):
        repository.store_ai_analysis(**_arguments())


@pytest.mark.parametrize("scan_id", [0, -1, True, 1.5, "7"])
def test_invalid_history_scan_id_is_rejected(scan_id):
    api = FakeDataAPI()
    repository = CloudAIAnalysisRepository(api)

    with pytest.raises(StorageError):
        repository.list_ai_analyses(scan_id, access_token=TOKEN)

    assert api.calls == []


def test_empty_actual_model_falls_back_to_requested_model():
    api = FakeDataAPI([_row(actual_model="openrouter/free")])
    repository = CloudAIAnalysisRepository(api)

    result = repository.store_ai_analysis(
        **_arguments(actual_model="")
    )

    assert result["ai"]["model"] == "openrouter/free"
    assert api.calls[0]["body"]["actual_model"] == "openrouter/free"

