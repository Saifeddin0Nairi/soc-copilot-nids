"""Two-stage intrusion detector: verified loading, input checks and scoring.

Kept apart from the dashboard so the app, the tests and scripts/verify_results.py
all run exactly the same code.
"""
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
ATTACK_THRESHOLD = 0.5
MAX_UPLOAD_ROWS = 100_000

# Digest of models/hashes.json. It lives in the code, so replacing a model together with
# its recorded hash is still caught. Refresh it with: python scripts/build_manifest.py
MANIFEST_SHA256 = 'c0935117f0381aca2f576220ef19ffe4e1e6889b343a7fededed98818a1ad3aa'


class ArtifactTampered(RuntimeError):
    """Raised before loading when a file does not match its recorded SHA-256."""


def sha256_of(path: Path) -> str:
    """Hash a file in 64 KB chunks to keep memory use flat on large models."""
    digest = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest() -> dict:
    """Return {relative path: sha256}, after checking the manifest against the code."""
    path = ROOT / 'models' / 'hashes.json'
    if sha256_of(path) != MANIFEST_SHA256:
        raise ArtifactTampered('models/hashes.json does not match the digest in cascade.py.')
    return json.loads(path.read_text(encoding='utf-8'))


def verified(relative: str) -> Path:
    """Return the path of an artifact only if its content matches the manifest."""
    path = ROOT / relative
    if sha256_of(path) != load_manifest().get(relative):
        raise ArtifactTampered(f'{relative} does not match its recorded SHA-256.')
    return path


def load_json(relative: str):
    """Load a verified JSON artifact."""
    return json.loads(verified(relative).read_text(encoding='utf-8'))


def load_scaler() -> tuple:
    """Return (mean, scale) fitted on the training split. Plain JSON, so nothing can execute."""
    params = load_json('models/scaler_params.json')
    return np.array(params['mean_']), np.array(params['scale_'])


def load_model(filename: str):
    """Load a verified Keras model for inference only. safe_mode refuses embedded Python code."""
    import keras
    return keras.models.load_model(verified(f'models/{filename}'), compile=False, safe_mode=True)


def validate_upload(df: pd.DataFrame, feature_names: list) -> tuple:
    """Return (clean_df, error_message). error_message is None on success."""
    if len(df) == 0:
        return None, 'The file contains no rows.'
    if len(df) > MAX_UPLOAD_ROWS:
        return None, f'Upload exceeds {MAX_UPLOAD_ROWS} rows ({len(df)} found).'
    # Ground-truth columns are allowed in the file but never reach the models
    features = df.drop(columns=[c for c in df.columns if str(c).startswith('_true_')])
    missing = set(feature_names) - set(features.columns)
    extra = set(map(str, features.columns)) - set(feature_names)
    if missing:
        return None, f'Missing required features: {sorted(missing)[:5]}...'
    if extra:
        return None, f'Unexpected columns present: {sorted(extra)[:5]}...'
    # Put the columns in training order, then refuse text, NaN and infinite values
    features = features[feature_names].apply(pd.to_numeric, errors='coerce')
    bad_rows = ~np.isfinite(features.to_numpy(dtype='float64')).all(axis=1)
    if bad_rows.any():
        return None, f'{int(bad_rows.sum())} rows contain non-numeric or infinite values.'
    return features, None


def score_scaled(x_scaled: np.ndarray, model_a, model_b, class_names: list, batch_size: int = 2048) -> tuple:
    """Score rows that are already standardised. Returns (attack probability, category, confidence)."""
    x = x_scaled.astype('float32').reshape(len(x_scaled), -1, 1)
    p_attack = model_a.predict(x, batch_size=batch_size, verbose=0).ravel()
    flagged = p_attack > ATTACK_THRESHOLD
    category = np.full(len(x), 'Benign', dtype=object)
    confidence = np.where(flagged, p_attack, 1.0 - p_attack)
    # Stage 2 only sees what stage 1 flagged
    if flagged.any():
        softmax = model_b.predict(x[flagged], batch_size=batch_size, verbose=0)
        category[flagged] = np.array(class_names, dtype=object)[softmax.argmax(axis=1)]
        confidence[flagged] = softmax.max(axis=1)
    return p_attack, category, confidence


def cascade_predict(df_raw: pd.DataFrame, scaler: tuple, model_a, model_b, class_names: list) -> pd.DataFrame:
    """Run the cascade on raw feature values and return the frame with four result columns.

    pred_confidence is how sure the last stage is of its own answer. For a flagged flow that is the
    family, not whether it is an attack at all, so pred_attack_probability is kept next to it.
    """
    mean, scale = scaler
    p_attack, category, confidence = score_scaled(
        (df_raw.to_numpy(dtype='float64') - mean) / scale, model_a, model_b, class_names)
    out = df_raw.copy()
    out['pred_is_attack'] = (p_attack > ATTACK_THRESHOLD).astype(int)
    out['pred_attack_probability'] = p_attack.round(4)
    out['pred_category'] = category
    out['pred_confidence'] = confidence.round(4)
    return out
