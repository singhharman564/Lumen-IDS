# Contributing to Lumen IDS

Thanks for your interest. Lumen IDS is a student learning project, so issues, questions and small pull
requests are all welcome, and so is honest feedback on the method and the evaluation.

## Ground rules

- **Only test on networks you own or have permission to test.** Never run attacks or capture traffic
  anywhere else. The author's results come from an isolated VirtualBox lab.
- **Never commit real traffic or personal data.** `data/`, captures and alert files are ignored by git on
  purpose. The only traffic in the repository is `demo/sample_conn.log`, recorded in the isolated lab.
- **Report security problems privately**, as described in [SECURITY.md](SECURITY.md), not in an issue.

## Setting up

Python 3.12 is easiest (the pinned shap version needs it):

```
git clone https://github.com/singhharman564/Lumen-IDS.git
cd Lumen-IDS
python -m venv .venv
.venv/bin/pip install -r docker/requirements.txt pytest     # Windows: .venv\Scripts\pip ...
.venv/bin/pip install --no-deps -e .
pytest -q
```

Or run the demo without installing anything: `docker compose up --build`, then open
http://localhost:8000.

## Making a change

1. Open an issue first for anything bigger than a small fix, so we can agree on the approach.
2. Create a branch, make the change, and add or update a test in `tests/`.
3. Run `pytest -q`. Every push and pull request also runs the tests and builds the Docker image on GitHub
   Actions.
4. Open a pull request that says what changed and why.

## Things to keep in mind

- **The saved model needs the pinned library versions.** `models/rf_window_v1.joblib` was saved with
  scikit-learn 1.9.1. Do not change the versions in `docker/requirements.txt` without retraining the model
  (notebook 07) and checking `tests/test_shipped_model.py`.
- **Training and detection share one feature function** (`src/lumenids/features.py`). A change there
  changes what the model sees, so it needs retraining and a new evaluation.
- **Report results honestly**, including what does not work. Evaluation notes live in
  [docs/results.md](docs/results.md); notebooks 07 to 12 reproduce them.

## Good first contributions

- Testing the Docker demo on another operating system and reporting what happened.
- Ideas or experiments for the known gaps: web attacks, hydra brute force and UDP attacks (see the
  README's Limitations section).
- Clearer wording in the README or the dashboard.
