# SOC Copilot - Streamlit dashboard
# Two views: Flow detector (cascade scoring of a CSV or a single flow) + Model comparison (metrics)
# Run: streamlit run streamlit_dashboard.py
# Author: Saif Eddin Nairi (EPI Sousse, Cybersecurity Engineering)

import io
import json

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

import cascade
from cascade import ArtifactTampered, cascade_predict, validate_upload

# Second size check behind server.maxUploadSize in .streamlit/config.toml
MAX_UPLOAD_MB = 10

# Configure the Streamlit page once at module load before any other Streamlit call
st.set_page_config(
    page_title='SOC Copilot - Cascade NIDS',
    page_icon='🛡',
    layout='wide',
)

# Page styling
CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wght@12..96,400;12..96,600;12..96,800&family=JetBrains+Mono:wght@400;500;700&family=Instrument+Serif:ital@0;1&display=swap');

:root {
  --bg: #07090d;
  --bg-2: #0b0f15;
  --surface: #0f141c;
  --surface-2: #131a24;
  --border: #1c2530;
  --border-2: #2a3543;
  --text: #d6e0ec;
  --muted: #93a1b1;
  --dim: #4a5563;
  --accent: #00ff9c;
  --accent-dim: #00b870;
  --alert: #ff4d6d;
  --warn: #ffb84d;
  --info: #5ec8ff;
  --grid: rgba(95, 200, 255, 0.04);
}

/* atmospheric background with scanline grid and radial glows */
.stApp {
  background:
    radial-gradient(1200px 600px at 80% -10%, rgba(0, 255, 156, 0.07), transparent 60%),
    radial-gradient(900px 500px at 0% 110%, rgba(94, 200, 255, 0.06), transparent 60%),
    linear-gradient(var(--grid) 1px, transparent 1px) 0 0/40px 40px,
    linear-gradient(90deg, var(--grid) 1px, transparent 1px) 0 0/40px 40px,
    var(--bg);
  color: var(--text);
  font-family: 'JetBrains Mono', monospace;
}
.block-container {
  padding-top: 1.2rem !important;
  padding-bottom: 3rem !important;
  max-width: 1480px !important;
}
[data-testid="stHeader"] { background: transparent; }
[data-testid="stToolbar"] { display: none; }
#MainMenu { visibility: hidden; }
footer[data-testid="stBottomBlockContainer"] { visibility: hidden; }

/* typography overrides */
h1, h2, h3, h4, h5 {
  font-family: 'Bricolage Grotesque', sans-serif !important;
  color: var(--text) !important;
  font-weight: 700;
  letter-spacing: -0.01em;
}
p, label, span, div, li {
  font-family: 'JetBrains Mono', monospace;
  color: var(--text);
}

/* TOPBAR */
.soc-topbar {
  display: flex; align-items: center; justify-content: space-between;
  gap: 16px; padding: 14px 18px;
  border: 1px solid var(--border); border-radius: 14px;
  background: linear-gradient(180deg, var(--surface), var(--surface-2));
  box-shadow: 0 1px 0 rgba(255,255,255,0.02) inset, 0 20px 60px -30px rgba(0,0,0,0.8);
  margin-bottom: 18px;
}
.soc-brand { display: flex; align-items: center; gap: 14px; }
.soc-logo {
  width: 38px; height: 38px; border-radius: 10px;
  display: grid; place-items: center;
  background: radial-gradient(circle at 30% 30%, rgba(0,255,156,0.25), transparent 70%), #0a0e14;
  border: 1px solid var(--border-2);
  color: var(--accent); font-weight: 700; font-size: 14px;
  box-shadow: 0 0 0 1px rgba(0,255,156,0.15) inset, 0 0 20px -6px rgba(0,255,156,0.4);
}
.soc-brand-text { display: flex; flex-direction: column; }
.soc-kicker { font-size: 10px; letter-spacing: .18em; color: var(--muted); text-transform: uppercase; }
.soc-tt { font-family: 'Bricolage Grotesque'; font-weight: 800; font-size: 16px; color: var(--text); }
.soc-meta { display: flex; gap: 8px; flex-wrap: wrap; }
.soc-chip {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 6px 10px; border: 1px solid var(--border-2);
  border-radius: 999px; background: rgba(15,20,28,0.6);
  font-size: 11px; color: var(--muted);
}
.soc-chip strong { color: var(--text); font-weight: 500; }
.soc-dot {
  width: 7px; height: 7px; border-radius: 50%;
  background: var(--accent);
  box-shadow: 0 0 0 4px rgba(0,255,156,0.12);
  animation: soc-pulse 1.8s ease-in-out infinite;
}
@keyframes soc-pulse {
  0%,100% { box-shadow: 0 0 0 4px rgba(0,255,156,0.12); }
  50% { box-shadow: 0 0 0 8px rgba(0,255,156,0.02); }
}

/* HERO */
.soc-hero {
  position: relative;
  padding: 28px 32px;
  border: 1px solid var(--border); border-radius: 16px;
  background:
    radial-gradient(600px 240px at 100% 0%, rgba(0,255,156,0.08), transparent 60%),
    linear-gradient(180deg, var(--surface), var(--surface-2));
  overflow: hidden;
  margin-bottom: 18px;
}
.soc-hero::after {
  content: ""; position: absolute; left: 0; top: 0; bottom: 0;
  width: 3px; background: linear-gradient(180deg, var(--accent), transparent); opacity: .7;
}
.soc-eyebrow {
  font-size: 11px; letter-spacing: .22em; text-transform: uppercase;
  color: var(--accent); margin-bottom: 10px;
}
.soc-h1 {
  font-family: 'Bricolage Grotesque', sans-serif;
  font-weight: 800;
  font-size: clamp(26px, 3.2vw, 40px);
  line-height: 1.04;
  letter-spacing: -0.025em;
  color: var(--text);
  margin: 0;
}
.soc-h1 em {
  font-family: 'Instrument Serif', serif;
  font-style: italic;
  font-weight: 400;
  color: var(--accent);
}
.soc-lede {
  margin-top: 14px;
  color: var(--muted);
  font-size: 13px;
  line-height: 1.7;
  max-width: 70ch;
}

/* STAT CARDS */
.soc-stat {
  display: flex; align-items: baseline; justify-content: space-between;
  gap: 12px; padding: 14px 16px;
  border: 1px solid var(--border); border-radius: 12px;
  background: linear-gradient(180deg, var(--surface), var(--surface-2));
  margin-bottom: 10px;
}
.soc-stat-label { font-size: 10.5px; letter-spacing: .16em; text-transform: uppercase; color: var(--muted); }
.soc-stat-value {
  font-family: 'Bricolage Grotesque'; font-weight: 800; font-size: 22px;
  letter-spacing: -0.01em; color: var(--text);
}
.soc-accent { color: var(--accent) !important; }
.soc-alert { color: var(--alert) !important; }
.soc-warn { color: var(--warn) !important; }
.soc-info { color: var(--info) !important; }

/* SECTION HEADER */
.soc-section {
  display: flex; align-items: center; gap: 10px;
  margin: 28px 0 14px;
  padding-bottom: 10px;
  border-bottom: 1px solid var(--border);
}
.soc-section-mark { width: 4px; height: 16px; background: var(--accent); border-radius: 2px; }
.soc-section-title {
  font-family: 'Bricolage Grotesque'; font-weight: 700; font-size: 13px;
  letter-spacing: .08em; text-transform: uppercase;
  color: var(--text);
}
.soc-section-sub { font-size: 11px; color: var(--muted); }

/* KPI CARD */
.soc-kpi {
  padding: 18px 20px;
  border: 1px solid var(--border); border-radius: 12px;
  background: linear-gradient(180deg, var(--surface), var(--surface-2));
  margin-bottom: 12px;
}
.soc-kpi-label {
  font-size: 10.5px; letter-spacing: .16em; text-transform: uppercase;
  color: var(--muted); margin-bottom: 8px;
}
.soc-kpi-value {
  font-family: 'Bricolage Grotesque'; font-weight: 800; font-size: 26px;
  letter-spacing: -0.01em; color: var(--text);
}
.soc-kpi-delta { font-size: 11px; color: var(--muted); margin-top: 4px; }

/* VERDICT BLOCK */
.soc-verdict {
  padding: 22px 26px; border-radius: 14px;
  border: 1px solid var(--border-2);
  margin: 16px 0;
  font-family: 'Bricolage Grotesque';
  font-weight: 800; font-size: 22px;
  letter-spacing: -0.01em;
}
.soc-verdict.benign {
  background: linear-gradient(180deg, rgba(0,255,156,0.10), rgba(0,255,156,0.02));
  border-color: rgba(0,255,156,0.35);
  color: var(--accent);
}
.soc-verdict.attack {
  background: linear-gradient(180deg, rgba(255,77,109,0.12), rgba(255,77,109,0.02));
  border-color: rgba(255,77,109,0.35);
  color: var(--alert);
}
.soc-verdict-conf {
  display: block; font-size: 12px; font-weight: 400;
  font-family: 'JetBrains Mono'; color: var(--muted);
  margin-top: 6px; letter-spacing: .04em;
}

/* VIEW SELECTOR */
.stRadio [role="radiogroup"] { gap: 26px; padding: 6px 2px; }

/* BUTTONS */
.stButton > button, .stDownloadButton > button {
  background: var(--surface-2); color: var(--text);
  border: 1px solid var(--border-2);
  border-radius: 8px;
  font-family: 'JetBrains Mono';
  font-size: 12px;
  letter-spacing: .04em;
  padding: 8px 14px;
  transition: all .2s ease;
}
.stButton > button:hover, .stDownloadButton > button:hover {
  border-color: var(--accent); color: var(--accent);
  box-shadow: 0 0 0 1px rgba(0,255,156,0.2);
}

/* FILE UPLOADER */
[data-testid="stFileUploader"] section {
  background: var(--bg-2) !important;
  border: 1px dashed var(--border-2) !important;
  border-radius: 12px;
}

[data-testid="stDataFrame"] {
  border: 1px solid var(--border);
  border-radius: 12px;
  overflow: hidden;
}

/* TEXTAREA */
.stTextArea textarea {
  background: var(--bg-2) !important;
  color: var(--text) !important;
  border: 1px solid var(--border-2) !important;
  border-radius: 8px !important;
  font-family: 'JetBrains Mono' !important;
}

/* ALERTS */
[data-testid="stAlert"] { border-radius: 10px; border: 1px solid var(--border-2); }

/* FOOTER */
.soc-footer {
  margin-top: 26px;
  display: flex; flex-wrap: wrap; align-items: center;
  justify-content: space-between; gap: 14px;
  padding: 16px 18px;
  border: 1px solid var(--border); border-radius: 14px;
  background: linear-gradient(180deg, var(--surface), var(--surface-2));
  font-size: 11.5px; color: var(--muted);
}
.soc-badge-stack { display: flex; flex-wrap: wrap; gap: 8px; }
.soc-badge {
  padding: 5px 9px; border: 1px solid var(--border-2);
  border-radius: 6px; background: rgba(0,0,0,0.25);
  font-size: 10.5px; letter-spacing: .04em; color: var(--text);
}
.soc-badge b { color: var(--accent); font-weight: 500; }

/* TABS */
.stTabs [data-baseweb="tab-list"] { gap: 24px; border-bottom: 1px solid var(--border); }
.stTabs [data-baseweb="tab"] {
  background: transparent; color: var(--muted);
  border-radius: 8px 8px 0 0;
  font-family: 'JetBrains Mono'; font-size: 12px; letter-spacing: .06em;
}
.stTabs [aria-selected="true"] { color: var(--accent) !important; }
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)

# Build the shared Plotly template once and reuse across all charts
SOC_TEMPLATE = dict(
    layout=dict(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(15,20,28,0.35)',
        font=dict(family='JetBrains Mono, monospace', color='#d6e0ec', size=12),
        colorway=['#00ff9c', '#5ec8ff', '#ffb84d', '#ff4d6d', '#c890ff', '#00b870'],
        xaxis=dict(gridcolor='rgba(95,200,255,0.07)', zerolinecolor='rgba(95,200,255,0.15)',
                   linecolor='#2a3543', tickfont=dict(size=11, color='#93a1b1')),
        yaxis=dict(gridcolor='rgba(95,200,255,0.07)', zerolinecolor='rgba(95,200,255,0.15)',
                   linecolor='#2a3543', tickfont=dict(size=11, color='#93a1b1')),
        legend=dict(font=dict(size=11, color='#d6e0ec'), bgcolor='rgba(0,0,0,0)'),
        margin=dict(l=50, r=20, t=30, b=50),
    )
)

# One colour per model on every chart, so identity never depends on the value
COLOR_A, COLOR_B, COLOR_CHAIN = '#5ec8ff', '#ffb84d', '#00ff9c'

# Define the SOC accent colorscale for confusion-matrix heatmaps
SOC_HEAT = [
    [0.0, '#0b0f15'], [0.2, '#13243a'], [0.5, '#1e5c50'],
    [0.8, '#00b870'], [1.0, '#00ff9c'],
]


# Run a loader and stop the app before anything is used if a file fails its integrity check
def guarded(loader, *args):
    """Return loader(*args), or show the reason and stop when an artifact was changed."""
    try:
        return loader(*args)
    except ArtifactTampered as exc:
        st.error(f'Integrity check failed: {exc} Nothing was loaded.')
        st.stop()


# Models are loaded once per server process, after their SHA-256 has been checked
@st.cache_resource(show_spinner='Checking and loading the models...')
def load_detector() -> dict:
    """Load everything the cascade needs from verified files."""
    return {
        'feature_names': cascade.load_json('models/feature_names.json'),
        'class_names': cascade.load_json('models/class_names.json'),
        'scaler': cascade.load_scaler(),
        'model_a': cascade.load_model('model_a_best.keras'),
        'model_b': cascade.load_model('model_b_best.keras'),
    }


# Metric files are small, cached and verified the same way as the models
@st.cache_data(show_spinner=False)
def load_metrics() -> tuple:
    """Return the metrics of Model A, Model B and both stages chained."""
    return tuple(cascade.load_json(f'metrics/{name}_metrics.json') for name in ('model_a', 'model_b', 'cascade'))


@st.cache_data(show_spinner=False)
def load_perm_importance() -> tuple:
    """Return the permutation importance tables of Model A and Model B."""
    return tuple(pd.read_csv(cascade.verified(f'reports/perm_importance_{m}.csv')) for m in 'ab')


# Mean and sample standard deviation (n - 1) for both models, so the two spreads are comparable
def mean_and_spread(values: list) -> tuple:
    """Return (mean, text) where the text says how many training runs are behind the number."""
    if not values:
        return float('nan'), 'not recorded'
    if len(values) == 1:
        return values[0], 'seed 42 only'
    return float(np.mean(values)), f'+/- {np.std(values, ddof=1):.4f} over {len(values)} seeds'


def seed_values(metrics: dict, key: str) -> list:
    """Collect one test metric from every training run that recorded it."""
    return [r['test'][key] for r in metrics['per_seed_results'] if key in r['test']]


# Helper to render a single KPI card with a label, big value, and optional delta line
def kpi_card(label: str, value: str, delta: str = '', color_class: str = ''):
    """Render a styled KPI card via raw HTML to match the SOC console aesthetic."""
    delta_html = f'<div class="soc-kpi-delta">{delta}</div>' if delta else ''
    st.markdown(
        f'<div class="soc-kpi"><div class="soc-kpi-label">{label}</div>'
        f'<div class="soc-kpi-value {color_class}">{value}</div>{delta_html}</div>',
        unsafe_allow_html=True,
    )


# Helper to render a numbered section header with an accent mark
def section_header(num: str, title: str, sub: str = ''):
    """Render a section header line with the accent mark and uppercase title."""
    sub_html = f'<span class="soc-section-sub">{sub}</span>' if sub else ''
    st.markdown(
        '<div class="soc-section"><div class="soc-section-mark"></div>'
        f'<div class="soc-section-title">{num} - {title}</div>{sub_html}</div>',
        unsafe_allow_html=True,
    )


# Every figure on the page comes from these verified files, with no fallback values
metrics_a, metrics_b, metrics_chain = guarded(load_metrics)
hero_f1, _ = mean_and_spread(list(metrics_b['three_run_test_f1_macro'].values()))


# TOPBAR
st.markdown(
    f'''<div class="soc-topbar">
      <div class="soc-brand">
        <div class="soc-logo">SN</div>
        <div class="soc-brand-text">
          <span class="soc-kicker">SOC Copilot Console - v1.0</span>
          <span class="soc-tt">CICIDS2017 - Cascade Intrusion Detection System</span>
        </div>
      </div>
      <div class="soc-meta">
        <span class="soc-chip"><span class="soc-dot"></span><strong>BATCH SCORING</strong></span>
        <span class="soc-chip">Course - <strong>Deep Learning</strong></span>
        <span class="soc-chip">Author - <strong>Saif Eddin Nairi</strong></span>
        <span class="soc-chip">EPI Sousse - <strong>2025/2026</strong></span>
      </div>
    </div>''',
    unsafe_allow_html=True,
)


# HERO + STAT STRIP
col_hero, col_stats = st.columns([1.4, 1], gap='medium')

with col_hero:
    st.markdown(
        '''<div class="soc-hero">
          <div class="soc-eyebrow">// Cascade NIDS Console</div>
          <div class="soc-h1">One <em>cascade</em>, two deep models, every flow under review.</div>
          <p class="soc-lede">
            A two-stage neural intrusion detector trained on the CICIDS2017 dataset. Model A is a 1D-CNN
            binary classifier triaging every flow as Benign or Attack. Model B is a Hybrid CNN-BiLSTM with
            Multi-Head Attention that categorises flagged attacks into five families - DoS/DDoS, Recon,
            BruteForce, WebAttack, Botnet. Each model was trained with three random seeds and scored on
            378,104 flows it had never seen.
          </p>
        </div>''',
        unsafe_allow_html=True,
    )

with col_stats:
    st.markdown(
        f'''<div class="soc-stat"><span class="soc-stat-label">Flows after cleaning</span><span class="soc-stat-value soc-accent">2,520,691</span></div>
        <div class="soc-stat"><span class="soc-stat-label">Features</span><span class="soc-stat-value soc-info">{metrics_a['n_features']}</span></div>
        <div class="soc-stat"><span class="soc-stat-label">Attack Families</span><span class="soc-stat-value soc-warn">5</span></div>
        <div class="soc-stat"><span class="soc-stat-label">Macro-F1, Model B alone</span><span class="soc-stat-value soc-accent">{hero_f1:.4f}</span></div>
        <div class="soc-stat"><span class="soc-stat-label">Macro-F1, both stages chained</span><span class="soc-stat-value soc-warn">{metrics_chain['macro_f1']:.4f}</span></div>''',
        unsafe_allow_html=True,
    )


# VIEW SELECTOR
view = st.radio(
    label='View',
    options=['Flow detector', 'Model comparison'],
    horizontal=True,
    label_visibility='collapsed',
)


# VIEW 1 - FLOW DETECTOR
if view == 'Flow detector':
    detector = guarded(load_detector)
    feature_names = detector['feature_names']
    cascade_args = [detector[k] for k in ('scaler', 'model_a', 'model_b', 'class_names')]

    # Tab split for the two input modes
    tab_csv, tab_json = st.tabs(['CSV upload', 'Single flow (JSON)'])

    # CSV upload tab body
    with tab_csv:
        section_header('01', 'Flow upload', f'expects {len(feature_names)} numeric features')

        # File uploader limited to CSV with a 10 MB cap
        uploaded = st.file_uploader('Drop a CSV of network flows', type=['csv'], accept_multiple_files=False,
                                    label_visibility='collapsed')
        st.caption('Tip: use the bundled sample_flows.csv at the project root for a quick demo.')

        # Process the upload only when one is present
        if uploaded is not None:
            # Reject files above the size cap before parsing
            if uploaded.size > MAX_UPLOAD_MB * 1024 * 1024:
                st.error(f'File too large ({uploaded.size / 1e6:.1f} MB > {MAX_UPLOAD_MB} MB).')
                st.stop()
            # Parse the CSV with low memory mode off for type stability
            try:
                df_in = pd.read_csv(uploaded, low_memory=False)
            except Exception as exc:
                st.error(f'CSV parse failed: {exc}')
                st.stop()
            # Validate the schema against the training feature names
            df_clean, err = validate_upload(df_in, feature_names)
            if err is not None:
                st.error(err)
                st.stop()
            st.success(f'{len(df_clean)} rows validated against the {len(feature_names)}-feature schema.')

            # Run the cascade inference on the validated frame
            with st.spinner('Running two-stage cascade...'):
                result = cascade_predict(df_clean, *cascade_args)

            section_header('02', 'Detection summary')

            # Render four KPI cards with the headline counts at the top
            n_benign = int((result['pred_is_attack'] == 0).sum())
            n_attack = int((result['pred_is_attack'] == 1).sum())
            attack_rate = 100 * n_attack / max(1, len(result))
            c1, c2, c3, c4 = st.columns(4)
            with c1: kpi_card('Total flows', f'{len(result):,}', 'received')
            with c2: kpi_card('Benign', f'{n_benign:,}', 'Stage 1 cleared', 'soc-accent')
            with c3: kpi_card('Attacks', f'{n_attack:,}', 'Stage 1 flagged', 'soc-alert')
            with c4: kpi_card('Attack rate', f'{attack_rate:.1f}%', 'of total flows', 'soc-warn')

            # Render the category breakdown chart only when attacks were detected
            if n_attack > 0:
                section_header('03', 'Attack category breakdown', 'Stage 2 - Hybrid CNN-BiLSTM-Attention')
                cat_counts = result.loc[result['pred_is_attack'] == 1, 'pred_category'].value_counts()
                fig_cat = go.Figure(data=[go.Bar(
                    x=cat_counts.index.tolist(),
                    y=cat_counts.values.tolist(),
                    marker_color=COLOR_B, width=0.45, cliponaxis=False,
                    text=cat_counts.values.tolist(),
                    textposition='outside',
                    textfont=dict(color='#d6e0ec'),
                )])
                fig_cat.update_layout(**SOC_TEMPLATE['layout'], height=320, xaxis_title='',
                                      yaxis_title='Flows', yaxis_range=[0, 1.15 * int(cat_counts.max())])
                st.plotly_chart(fig_cat, use_container_width=True)

            # Render the annotated predictions table with the prediction columns first
            section_header('04', 'Per-flow predictions')
            st.caption('Attack probability comes from stage 1. For a flagged flow, confidence is how sure stage 2 is of the '
                       'family. Stage 2 never saw benign traffic, so it can be very sure about a false alarm.')
            display_cols = ['pred_is_attack', 'pred_attack_probability', 'pred_category', 'pred_confidence']
            ground_truth_cols = [c for c in df_in.columns if c.startswith('_true_')]
            if ground_truth_cols:
                display_df = pd.concat(
                    [result[display_cols].reset_index(drop=True),
                     df_in[ground_truth_cols].reset_index(drop=True)],
                    axis=1,
                )
            else:
                display_df = result[display_cols]
            st.dataframe(display_df, use_container_width=True, height=380)

            # Offer the annotated CSV for analyst download
            csv_buf = io.StringIO()
            result.to_csv(csv_buf, index=False)
            st.download_button(
                'Download annotated predictions',
                data=csv_buf.getvalue(),
                file_name='soc_copilot_predictions.csv',
                mime='text/csv',
            )

    # Single-flow JSON tab body
    with tab_json:
        section_header('01', 'Single-flow JSON', f'paste {len(feature_names)} feature key-value pairs')

        # Render a partial template the analyst can edit
        default_json = {fname: 0.0 for fname in feature_names[:5]}
        default_json['...'] = f'fill the remaining {len(feature_names) - 5} features'
        st.code(json.dumps(default_json, indent=2), language='json')

        # Provide the text area for the analyst to paste their flow JSON
        flow_json = st.text_area('Paste JSON here', height=220, label_visibility='collapsed',
                                 placeholder='{ "destination_port": 80, ... }')

        # Run inference when the analyst submits the form
        if st.button('Classify this flow'):
            # Reject empty input early
            if not flow_json.strip():
                st.warning('Paste a JSON object first.')
                st.stop()
            # Parse the JSON payload and fail fast on malformed input
            try:
                flow_dict = json.loads(flow_json)
            except json.JSONDecodeError as exc:
                st.error(f'JSON parse failed: {exc}')
                st.stop()
            if not isinstance(flow_dict, dict):
                st.error('Expected one JSON object with feature names as keys.')
                st.stop()
            # Wrap the single flow into a one-row dataframe
            df_one = pd.DataFrame([flow_dict])
            # Validate the schema same as the CSV path
            df_clean, err = validate_upload(df_one, feature_names)
            if err is not None:
                st.error(err)
                st.stop()
            # Run the cascade on the single row
            result = cascade_predict(df_clean, *cascade_args)
            # Render the verdict block with the cascade decision
            verdict = result.iloc[0]
            if verdict['pred_is_attack'] == 0:
                st.markdown(
                    f'''<div class="soc-verdict benign">
                      VERDICT - BENIGN
                      <span class="soc-verdict-conf">confidence {verdict["pred_confidence"]:.4f} - Stage 1 cleared, Stage 2 skipped</span>
                    </div>''',
                    unsafe_allow_html=True,
                )
            else:
                st.markdown(
                    f'''<div class="soc-verdict attack">
                      VERDICT - ATTACK :: {verdict["pred_category"]}
                      <span class="soc-verdict-conf">attack probability {verdict["pred_attack_probability"]:.4f}, family confidence {verdict["pred_confidence"]:.4f} - Stage 1 flagged, Stage 2 categorised</span>
                    </div>''',
                    unsafe_allow_html=True,
                )


# VIEW 2 - MODEL COMPARISON
elif view == 'Model comparison':
    # Load the metric payloads and importance frames
    imp_a, imp_b = guarded(load_perm_importance)

    # Section 01 - KPI strip for both models
    section_header('01', 'Test metrics of each stage alone', 'mean and sample standard deviation over the training runs')

    col_a, col_b = st.columns(2)

    with col_a:
        st.markdown('<div class="soc-section-title" style="text-transform:none; font-size:13px; color:#5ec8ff; margin-bottom:10px;">Model A - 1D-CNN binary</div>', unsafe_allow_html=True)
        cards_a = [('Macro F1', 'f1_macro', 'soc-accent'), ('Accuracy', 'accuracy', 'soc-info'),
                   ('Precision (macro)', 'precision', 'soc-warn'), ('Recall (macro)', 'recall', 'soc-warn')]
        for slot, (label, key, color) in zip([*st.columns(2), *st.columns(2)], cards_a):
            with slot:
                value, spread = mean_and_spread(seed_values(metrics_a, key))
                kpi_card(label, f'{value:.4f}', spread, color)

    with col_b:
        st.markdown('<div class="soc-section-title" style="text-transform:none; font-size:13px; color:#ffb84d; margin-bottom:10px;">Model B - Hybrid CNN-BiLSTM-Attention</div>', unsafe_allow_html=True)
        runs_b = {'f1_macro': list(metrics_b['three_run_test_f1_macro'].values())}
        cards_b = [('Macro F1', 'f1_macro', 'soc-accent'), ('Accuracy', 'accuracy', 'soc-info'),
                   ('Precision (macro)', 'precision_macro', 'soc-warn'), ('Recall (macro)', 'recall_macro', 'soc-warn')]
        for slot, (label, key, color) in zip([*st.columns(2), *st.columns(2)], cards_b):
            with slot:
                value, spread = mean_and_spread(runs_b.get(key) or seed_values(metrics_b, key))
                kpi_card(label, f'{value:.4f}', spread, color)

    # Section 02 - What the two stages deliver together, which is what an analyst would see
    section_header('02', 'Both stages chained', f"{metrics_chain['flows']:,} test flows, seed 42 models")
    (tn, fp), (fn, tp) = metrics_chain['stage_1_confusion']
    k1, k2, k3, k4 = st.columns(4)
    with k1: kpi_card('Macro F1', f"{metrics_chain['macro_f1']:.4f}", 'benign + 5 families', 'soc-warn')
    with k2: kpi_card('Accuracy', f"{metrics_chain['accuracy']:.4f}", 'dominated by benign traffic', 'soc-info')
    with k3: kpi_card('Missed attacks', f'{fn:,}', f'of {fn + tp:,}', 'soc-alert')
    with k4: kpi_card('False alarms', f'{fp:,}', f'of {fp + tn:,} benign flows', 'soc-alert')
    alone = next(r for r in metrics_b['per_seed_results'] if r['seed'] == 42)['test']['f1_per_class']
    df_chain = pd.DataFrame([{'family': c, 'measured': how, 'F1': f1} for c in alone for how, f1 in (
        ('Model B alone (attacks only)', alone[c]), ('Both stages chained', metrics_chain['per_class'][c]['f1']))])
    fig_chain = px.bar(df_chain, x='family', y='F1', color='measured', barmode='group', text_auto='.2f',
                       color_discrete_map={'Model B alone (attacks only)': COLOR_B, 'Both stages chained': COLOR_CHAIN})
    fig_chain.update_layout(**SOC_TEMPLATE['layout'], height=340, yaxis_range=[0, 1.1], xaxis_title='', legend_title_text='')
    st.plotly_chart(fig_chain, use_container_width=True)

    # Section 03 - Cross-seed stability
    section_header('03', 'Cross-seed stability', 'macro-F1 across seeds 42 / 1337 / 2025')

    seed_rows = []
    for r in metrics_a.get('per_seed_results', []):
        seed_rows.append({'model': 'Model A', 'seed': str(r['seed']),
                          'macro_f1': r.get('test', {}).get('f1_macro', 0.0)})
    for seed, f1_run in metrics_b['three_run_test_f1_macro'].items():
        seed_rows.append({'model': 'Model B', 'seed': seed, 'macro_f1': f1_run})
    if seed_rows:
        df_seed = pd.DataFrame(seed_rows)
        # Dots, not bars: the axis does not start at zero. Seeds are names, so the axis is categorical
        fig_seed = px.scatter(df_seed, x='seed', y='macro_f1', color='model', range_y=[0.92, 1.0],
                          color_discrete_map={'Model A': COLOR_A, 'Model B': COLOR_B})
        fig_seed.update_traces(marker_size=15)
        fig_seed.update_layout(**SOC_TEMPLATE['layout'], height=340, xaxis_type='category', xaxis_title='Training seed',
                               yaxis_title='Test macro-F1', legend_title_text='')
        st.plotly_chart(fig_seed, use_container_width=True)
        st.caption('The axis starts at 0.92. The saved Model B is a later retraining of seed 42; it scored 0.9833.')

    # Section 04 - Confusion matrices
    section_header('04', 'Confusion matrices', 'test split, seed 42')

    col_cm_a, col_cm_b = st.columns(2)

    with col_cm_a:
        st.markdown('<div style="color:#5ec8ff; font-size:11px; letter-spacing:.16em; text-transform:uppercase; margin-bottom:8px;">Model A</div>', unsafe_allow_html=True)
        cm_a_dict = metrics_a.get('test_confusion_matrices_per_seed', {})
        if '42' in cm_a_dict:
            cm_a = np.array(cm_a_dict['42'])
            fig_cm_a = px.imshow(
                cm_a,
                x=['Pred Benign', 'Pred Attack'],
                y=['True Benign', 'True Attack'],
                text_auto=',d',
                color_continuous_scale=SOC_HEAT,
                aspect='auto',
            )
            fig_cm_a.update_layout(**SOC_TEMPLATE['layout'], height=380, coloraxis_showscale=False)
            st.plotly_chart(fig_cm_a, use_container_width=True)
        else:
            st.info('Model A confusion matrix not found.')

    with col_cm_b:
        st.markdown('<div style="color:#ffb84d; font-size:11px; letter-spacing:.16em; text-transform:uppercase; margin-bottom:8px;">Model B</div>', unsafe_allow_html=True)
        cm_b_dict = metrics_b.get('test_confusion_matrices_per_seed', {})
        class_names = metrics_b.get('class_names', ['Botnet', 'BruteForce', 'DoS/DDoS', 'Recon', 'WebAttack'])
        if '42' in cm_b_dict:
            cm_b = np.array(cm_b_dict['42'])
            fig_cm_b = px.imshow(
                cm_b,
                x=[f'P:{c}' for c in class_names],
                y=[f'T:{c}' for c in class_names],
                text_auto=',d',
                color_continuous_scale=SOC_HEAT,
                aspect='auto',
            )
            fig_cm_b.update_layout(**SOC_TEMPLATE['layout'], height=380, coloraxis_showscale=False)
            st.plotly_chart(fig_cm_b, use_container_width=True)
        else:
            st.info('Model B confusion matrix not found.')

    # Section 05 - Per-class F1 for Model B
    section_header('05', 'Model B per-class F1', 'attack category breakdown')

    seed_42_b = next((r for r in metrics_b.get('per_seed_results', []) if r['seed'] == 42), None)
    if seed_42_b and isinstance(seed_42_b.get('test', {}).get('f1_per_class'), dict):
        pc = seed_42_b['test']['f1_per_class']
        fig_pc = go.Figure(data=[go.Bar(
            x=list(pc.keys()),
            y=list(pc.values()),
            marker_color=COLOR_B, width=0.5, cliponaxis=False,
            text=[f'{v:.4f}' for v in pc.values()],
            textposition='outside',
            textfont=dict(color='#d6e0ec'),
        )])
        fig_pc.update_layout(**SOC_TEMPLATE['layout'], height=340,
                             xaxis_title='Attack category', yaxis_title='F1', yaxis_range=[0, 1.15])
        st.plotly_chart(fig_pc, use_container_width=True)
    else:
        st.info('Per-class F1 not stored in metrics JSON.')

    # Section 06 - Permutation importance
    section_header('06', 'Permutation importance', 'top 20 features by macro-F1 drop on shuffled column')

    col_pi_a, col_pi_b = st.columns(2)

    with col_pi_a:
        st.markdown('<div style="color:#5ec8ff; font-size:11px; letter-spacing:.16em; text-transform:uppercase; margin-bottom:8px;">Model A</div>', unsafe_allow_html=True)
        if len(imp_a) > 0:
            top_a = imp_a.head(20).iloc[::-1]
            fig_pi_a = go.Figure(data=[go.Bar(
                x=top_a['importance'].tolist(),
                y=top_a['feature'].tolist(),
                orientation='h',
                marker_color=COLOR_A,
            )])
            fig_pi_a.update_layout(**SOC_TEMPLATE['layout'], height=620,
                                   xaxis_title='Macro-F1 drop', yaxis_title='')
            st.plotly_chart(fig_pi_a, use_container_width=True)
        else:
            st.info('Model A permutation importance is empty.')

    with col_pi_b:
        st.markdown('<div style="color:#ffb84d; font-size:11px; letter-spacing:.16em; text-transform:uppercase; margin-bottom:8px;">Model B</div>', unsafe_allow_html=True)
        if len(imp_b) > 0:
            top_b = imp_b.head(20).iloc[::-1]
            fig_pi_b = go.Figure(data=[go.Bar(
                x=top_b['importance'].tolist(),
                y=top_b['feature'].tolist(),
                orientation='h',
                marker_color=COLOR_B,
            )])
            fig_pi_b.update_layout(**SOC_TEMPLATE['layout'], height=620,
                                   xaxis_title='Macro-F1 drop', yaxis_title='')
            st.plotly_chart(fig_pi_b, use_container_width=True)
        else:
            st.info('Model B permutation importance is empty.')

    # Section 07 - Search and training summary
    section_header('07', 'Search and training summary', 'Optuna candidates and final seeds')

    summary = {
        'Model A winner': metrics_a.get('winner', 'unknown'),
        'Model A Optuna best val F1': metrics_a.get('cnn_best_optuna_val_f1'),
        'Model B winner': metrics_b.get('winner', 'unknown'),
        'Model B Optuna candidates val F1': metrics_b.get('candidates_optuna_val_f1', {}),
        'Model B Random Forest': metrics_b['random_forest_note'],
        'Final seeds': metrics_b.get('final_seeds', [42, 1337, 2025]),
    }
    st.json(summary)


# FOOTER
st.markdown(
    '''<div class="soc-footer">
      <div class="soc-badge-stack">
        <span class="soc-badge">DATA - <b>CICIDS2017</b></span>
        <span class="soc-badge">PIPELINE - <b>Pandas / NumPy</b></span>
        <span class="soc-badge">MODELS - <b>1D-CNN + Hybrid CNN-BiLSTM-Attention</b></span>
        <span class="soc-badge">LOSS - <b>Focal loss</b></span>
        <span class="soc-badge">VIZ - <b>Plotly + Streamlit</b></span>
      </div>
      <div>Source - <a href="https://www.unb.ca/cic/datasets/ids-2017.html" target="_blank" style="color:#5ec8ff; text-decoration:none; border-bottom:1px dotted #4a5563;">UNB CIC IDS 2017</a> - (c) Saif Eddin Nairi - EPI Sousse</div>
    </div>''',
    unsafe_allow_html=True,
)