# SOC Copilot

Two neural networks read network traffic. The first lets the harmless part pass, the second names the attack.

I am Saif Eddin Nairi, a final-year cybersecurity engineering student at EPI Sousse. This is my individual deep learning project for 2025/2026: I cleaned the data, trained the two networks and built the dashboard on my own.

**Start with the [7-page report](docs/report.md).** It is written for managers and needs no technical background. You can also [download it as a PDF](docs/SOC_Copilot_report.pdf?raw=true).

![A river of network traffic. 378,104 flows arrive mixed together, 307,871 are cleared and 70,233 are flagged and sorted into five kinds of attack.](docs/images/river.png)

## What it does for a security team

- **It clears the noise.** Out of every 1,000 flows, 814 are cleared with nobody looking at them. The whole test set takes about half a minute on an ordinary PC, without a graphics card.
- **It rarely misses.** It flagged 63,695 of 63,861 attacks, which is 99.7%. The price is 6,538 false alarms, about 2% of the harmless traffic.
- **It says what to read first.** Sorted by score, the top 53,983 alerts contain only 17 false ones.
- **It has a weak spot, and I show it.** With both networks working together, naming the attack scores 0.79 out of 1. Web attacks and botnet traffic are where it goes wrong.

## The scores, including the weak one

Every score below comes from 378,104 flows that the networks never trained on. Macro-F1 goes from 0 to 1 and counts every class equally, however rare it is.

| What was tested | Macro-F1 | Accuracy | Where to check it |
|---|---|---|---|
| Stage 1 alone: is this an attack? | 0.958 ± 0.019 | 0.975 | Notebook 03, average of three trainings |
| Stage 2 alone: which attack is it? | 0.979 ± 0.006 | 0.998 | Notebook 04, average of three trainings, accuracy of the saved model |
| **Both chained, as in real use** | **0.790** | 0.982 | [`scripts/verify_results.py`](scripts/verify_results.py), saved models |

The last line is the one that matters. Stage 2 was trained on attacks only, so when stage 1 sends it a harmless flow by mistake, it still has to name an attack. The rare families suffer most:

| Attack family | F1 alone | F1 in the chain | Alerts that are right |
|---|---|---|---|
| Denial of service | 0.999 | 0.994 | 99% |
| Password guessing | 0.975 | 0.945 | 90% |
| Port scanning | 0.999 | 0.849 | 74% |
| Botnet | 0.988 | 0.588 | 53% |
| Web attacks | 0.955 | 0.373 | 23% |

## What the analyst sees

![The dashboard: a summary of 20 flows, a chart of the attack families found and a table with one verdict per flow](docs/images/dashboard_detector.png)

Drop in a file of flows and get a verdict for each. This is the real dashboard reading the 20 sample flows, and it gets 19 right. Row 5 is the mistake: stage 2 is 99.7% sure it is a port scan, but stage 1 gives it only 0.59. With both numbers side by side, an analyst knows to doubt it.

## Inside the two networks

![An X-ray of both networks: each sheet shows the real output of one layer while the networks read a single DDoS flow](docs/images/network_xray.png)

Every sheet is the true output of my saved networks for one flow of the test set. To the eye it looks like someone opening a web page. It is part of a DDoS flood.

My first version asked one model to choose among all 15 labels at once, and its best network averaged about 0.48. That is why I split the question in two.

## The detector is a target too, so I defended it

![Four gates of a canal lock. Each gate is a check that a file must pass before the program trusts it.](docs/images/four_gates.png)

Whoever swaps a model file can blind the detector or run commands on the analyst's machine. Nine of the 14 automated tests play that attacker, and all nine attempts are refused. The [threat notes](docs/threat-notes.md) list each threat, its control and what is still open.

## What you gain if you use it, or if you hire me

| If this is you | What I do about it | The proof here |
|---|---|---|
| Your analysts drown in alerts | I rank the alerts, so people start with the ones that are almost surely real | 53,983 alerts on top of the pile, 17 of them false |
| You wonder if an AI product really works | I test the whole chain on data it has never seen, and I report the weak number too | 0.98 alone, 0.79 in the chain, both published |
| AI is one more thing to protect | I treat a model like any file from outside: check it, remove what can carry code, attack it | Four gates, nine simulated attacks, all refused |
| You have logs and nobody to read them | I clean them, measure them and build a screen people can use without writing code | 2.8 million rows in, one dashboard out |
| You have no budget for big machines | I build small, with no graphics card and no paid licence needed to run it | 378,104 flows read in 33 seconds on an ordinary PC |

The report ends with what I would do in my first 90 days on your team, and the risk at each step.

## What I would not promise yet

- **One lab, one week, 2017.** Training and test flows come from the same days, which is easier than the future. Your network will look different.
- **The labels have errors.** A [2021 study](https://intrusion-detection.distrinet-research.be/WTMC2021/) rebuilt or relabelled over 20% of the original traces.
- **Real attacks are rarer.** Here one flow in six is an attack. At one in a thousand, only about 5 alerts in 100 would be real with the gate at 0.5, and about 94 in 100 with the gate at 0.9, which then misses 15% of the attacks.
- **A simpler model may be enough.** In my [data analysis of the same traffic](https://github.com/Saifeddin0Nairi/cicids2017-soc-analytics), a Random Forest finds attacks with an F1 of 0.995 on 75,000 unseen flows. Stage 1 here reaches 0.950. In the tuning log of this project a Random Forest was also ahead of my networks, at 0.9997 in validation, but I have not scored that one on the test set.
- **It leans on the destination port.** In this recording almost every kind of attack hits a single port, so the port can become a shortcut that fails elsewhere.

## Run it on your PC

You need Python 3.11. On Windows, in PowerShell:

```powershell
git clone https://github.com/Saifeddin0Nairi/soc-copilot-nids.git
cd soc-copilot-nids
py -3.11 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
streamlit run streamlit_dashboard.py
```

On Linux or macOS, use `python3.11 -m venv .venv` and `source .venv/bin/activate` instead. Then open http://127.0.0.1:8501 and drop in `sample_flows.csv`.

## Check my numbers

The tests need no extra data and take about 15 seconds:

```powershell
pip install pytest
pytest
```

To score all 378,104 test flows again:

1. Download the CSV files of [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html).
2. Set the folders in `notebooks/01_data_preparation.ipynb` (they still point to my Google Drive) and run it. It cleans the data and writes the test set.
3. Run `python scripts/verify_results.py path/to/data/processed`. It takes about a minute.

To train again, run notebooks 03 and 04 on Google Colab, with the versions in `notebooks/requirements.txt`. There is no notebook 02, because its work is now the second half of notebook 01.

## What is in this repository

| Path | What it holds |
|---|---|
| [`docs/`](docs) | The report, the threat notes and the pictures |
| [`notebooks/`](notebooks) | Data cleaning, training of stage 1 and training of stage 2, with their original results |
| [`streamlit_dashboard.py`](streamlit_dashboard.py) | The dashboard |
| [`cascade.py`](cascade.py) | File checks, input checks and scoring, shared by the dashboard, the tests and the scripts |
| [`models/`](models) | Both trained networks, their settings and the list of file fingerprints |
| [`metrics/`](metrics) and [`reports/`](reports) | Every score shown above, in files a program can read |
| [`scripts/`](scripts) | Scores the test set again, and rebuilds the list of fingerprints |
| [`tests/`](tests) | The 14 automated tests |

Built with Python, TensorFlow and Keras, scikit-learn, Optuna, pandas, Streamlit and pytest.

## More of my work

[cicids2017-soc-analytics](https://github.com/Saifeddin0Nairi/cicids2017-soc-analytics) is my data analysis of the same traffic, with a Power BI dashboard. These labs come from the same deep learning course as SOC Copilot:

- [nsl-kdd-autoencoder-ids](https://github.com/Saifeddin0Nairi/nsl-kdd-autoencoder-ids): catches attacks by learning only what normal traffic looks like
- [phishing-website-ann](https://github.com/Saifeddin0Nairi/phishing-website-ann): spots phishing websites from 30 clues
- [mnist-autoencoder](https://github.com/Saifeddin0Nairi/mnist-autoencoder): squeezes pictures into 32 numbers and spots what does not belong
- [mnist-gan](https://github.com/Saifeddin0Nairi/mnist-gan): a network that learned to draw digits, the idea behind many deepfakes
- [mnist-cnn-architectures](https://github.com/Saifeddin0Nairi/mnist-cnn-architectures): four network designs compared on the same digits
- [cifar10-cnn](https://github.com/Saifeddin0Nairi/cifar10-cnn): recognises objects in very small pictures

## Data and credit

CICIDS2017 was recorded by the Canadian Institute for Cybersecurity. `sample_flows.csv` holds 20 of its flows. Please cite: Iman Sharafaldin, Arash Habibi Lashkari and Ali A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.

Found a mistake, or have a hard question? Open an issue. To talk about a job, you will find my LinkedIn on my [GitHub profile](https://github.com/Saifeddin0Nairi).
