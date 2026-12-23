"""Checks for loading, input validation, scoring and the dashboard. Run with: pytest"""
import json
import shutil
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import cascade  # noqa: E402

FEATURES = cascade.load_json('models/feature_names.json')
SAMPLE = pd.read_csv(ROOT / 'sample_flows.csv')


@pytest.fixture(scope='session')
def detector():
    """Everything cascade_predict needs, loaded once."""
    return (cascade.load_scaler(), cascade.load_model('model_a_best.keras'),
            cascade.load_model('model_b_best.keras'), cascade.load_json('models/class_names.json'))


@pytest.fixture
def copied_artifacts(tmp_path, monkeypatch):
    """A writable copy of the artifacts, so a test can tamper with them."""
    for folder in ('models', 'metrics', 'reports'):
        shutil.copytree(ROOT / folder, tmp_path / folder)
    shutil.copy(ROOT / 'sample_flows.csv', tmp_path)
    monkeypatch.setattr(cascade, 'ROOT', tmp_path)
    return tmp_path


def test_every_recorded_file_matches_its_hash():
    for relative in cascade.load_manifest():
        assert cascade.verified(relative).exists()


def test_changed_model_is_refused_before_loading(copied_artifacts):
    with open(copied_artifacts / 'models' / 'model_a_best.keras', 'ab') as fh:
        fh.write(b'\0')
    with pytest.raises(cascade.ArtifactTampered):
        cascade.load_model('model_a_best.keras')


def test_attacker_who_also_updates_the_manifest_is_refused(copied_artifacts):
    model, manifest = (copied_artifacts / 'models' / n for n in ('model_b_best.keras', 'hashes.json'))
    model.write_bytes(b'not a model')
    hashes = json.loads(manifest.read_text())
    hashes['models/model_b_best.keras'] = cascade.sha256_of(model)
    manifest.write_text(json.dumps(hashes))
    with pytest.raises(cascade.ArtifactTampered):
        cascade.load_model('model_b_best.keras')


def test_file_missing_from_the_manifest_is_refused(copied_artifacts):
    (copied_artifacts / 'models' / 'extra.json').write_text('{}')
    with pytest.raises(cascade.ArtifactTampered):
        cascade.load_json('models/extra.json')


@pytest.mark.parametrize('change, message', [
    (lambda d: d.drop(columns=FEATURES[3]), 'Missing required features'),
    (lambda d: d.assign(note=1), 'Unexpected columns'),
    (lambda d: d.assign(**{FEATURES[0]: '=cmd()'}), 'non-numeric or infinite'),
    (lambda d: d.assign(**{FEATURES[5]: np.inf}), 'non-numeric or infinite'),
    (lambda d: d.iloc[:0], 'no rows'),
    (lambda d: pd.concat([d] * 5001), 'Upload exceeds'),
])
def test_bad_uploads_are_rejected(change, message):
    clean, error = cascade.validate_upload(change(SAMPLE), FEATURES)
    assert clean is None and message in error


def test_column_order_does_not_change_the_result(detector):
    shuffled, error = cascade.validate_upload(SAMPLE[SAMPLE.columns[::-1]], FEATURES)
    straight, _ = cascade.validate_upload(SAMPLE, FEATURES)
    assert error is None and list(shuffled.columns) == FEATURES
    pd.testing.assert_frame_equal(cascade.cascade_predict(shuffled, *detector),
                                  cascade.cascade_predict(straight, *detector))


def test_labels_never_reach_the_models():
    clean, _ = cascade.validate_upload(SAMPLE, FEATURES)
    assert not [c for c in clean.columns if c.startswith('_true_')]


def test_sample_flows_keep_their_known_result(detector):
    """19 of the 20 sample flows are right. Flow 5 is benign, but stage 1 flags it (probability 0.59)."""
    clean, _ = cascade.validate_upload(SAMPLE, FEATURES)
    result = cascade.cascade_predict(clean, *detector)
    expected = SAMPLE['_true_category'].tolist()
    expected[5] = 'Recon'
    assert result['pred_category'].tolist() == expected
    assert result['pred_is_attack'].tolist() == [int(c != 'Benign') for c in expected]
    assert 0.5 < result['pred_attack_probability'][5] < 0.65


def test_dashboard_runs_without_errors():
    from streamlit.testing.v1 import AppTest
    app = AppTest.from_file(str(ROOT / 'streamlit_dashboard.py'), default_timeout=90).run()
    assert not app.exception
    # Classify one attack flow through the JSON tab
    app.text_area[0].set_value(SAMPLE[FEATURES].iloc[10].to_json()).run()
    app.button[0].click().run()
    assert not app.exception and not app.error
    assert any('ATTACK :: DoS/DDoS' in m.value for m in app.markdown)
    # Then open the second view
    app.radio[0].set_value('Model comparison').run()
    assert not app.exception and not app.error and not app.info
