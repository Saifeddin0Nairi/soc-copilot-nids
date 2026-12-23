"""Re-score the saved models on the full test split and measure the two stages as one system.

Needs the test split written by notebooks/01_data_preparation.ipynb:
    X_test.parquet, y_binary_test.parquet, y_category_test.parquet, y_type_test.parquet
Usage: python scripts/verify_results.py path/to/data/processed
Takes about one minute on a laptop CPU and writes metrics/cascade_metrics.json.
"""
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import cascade  # noqa: E402


def scores(cm: np.ndarray, names: list) -> dict:
    """Accuracy, macro-F1 and per-class scores from a confusion matrix (rows are the truth)."""
    precision, recall = np.diag(cm) / cm.sum(axis=0), np.diag(cm) / cm.sum(axis=1)
    f1 = 2 * precision * recall / (precision + recall)
    per_class = {n: {'precision': round(float(p), 4), 'recall': round(float(r), 4), 'f1': round(float(f), 4)}
                 for n, p, r, f in zip(names, precision, recall, f1)}
    return {'accuracy': round(float(np.trace(cm) / cm.sum()), 4), 'macro_f1': round(float(f1.mean()), 4),
            'per_class': per_class}


data = Path(sys.argv[1])
column = lambda name: pd.read_parquet(data / f'{name}.parquet').iloc[:, 0]
x = pd.read_parquet(data / 'X_test.parquet')[cascade.load_json('models/feature_names.json')].to_numpy('float32')
truth, attack_type = column('y_category_test').astype(str).to_numpy(), column('y_type_test').astype(str).to_numpy()
is_attack = column('y_binary_test').to_numpy().astype(int) == 1

families = cascade.load_json('models/class_names.json')
names = ['Benign'] + families
model_a, model_b = cascade.load_model('model_a_best.keras'), cascade.load_model('model_b_best.keras')
start = time.time()
p_attack, predicted, _ = cascade.score_scaled(x, model_a, model_b, families)
seconds = time.time() - start

flagged = p_attack > cascade.ATTACK_THRESHOLD
gate = np.array([[(~flagged & ~is_attack).sum(), (flagged & ~is_attack).sum()],
                 [(~flagged & is_attack).sum(), (flagged & is_attack).sum()]])
chain = pd.crosstab(pd.Categorical(truth, names), pd.Categorical(predicted, names), dropna=False).to_numpy()
result = {
    'what': 'Model A and Model B chained, scored on every flow of the held-out test split (seed 42 models)',
    'flows': int(len(x)),
    'stage_1_confusion': gate.tolist(),
    'class_names': names,
    'confusion_matrix': chain.tolist(),
    **scores(chain, names),
    'missed_attacks_by_type': {t: {'total': int((attack_type == t).sum()),
                                   'missed': int(((attack_type == t) & ~flagged).sum())}
                               for t in sorted(set(attack_type[is_attack]))},
}
out = ROOT / 'metrics' / 'cascade_metrics.json'
out.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8', newline='\n')

notebook = np.array(cascade.load_json('metrics/model_a_metrics.json')['test_confusion_matrices_per_seed']['42'])
print(f'{len(x):,} flows scored in {seconds:.0f} s ({len(x) / seconds:,.0f} per second)')
print('Stage 1 confusion', gate.tolist(), '| cells that differ from notebook 03 by', np.abs(gate - notebook).tolist())
print(f"Both stages: accuracy {result['accuracy']}, macro-F1 {result['macro_f1']}")
print(pd.DataFrame(chain, index=names, columns=names).to_string())
print('Now run scripts/build_manifest.py to record the new metrics file.')
