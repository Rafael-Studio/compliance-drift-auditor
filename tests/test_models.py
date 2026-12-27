from dataclasses import FrozenInstanceError

import pytest

from compliance_drift_auditor.models import Resource


def test_models_are_immutable() -> None:
    resource = Resource(id="data", type="storage_bucket", properties={})

    with pytest.raises(FrozenInstanceError):
        resource.id = "other"  # type: ignore[misc]
