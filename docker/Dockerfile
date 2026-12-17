# Lumen IDS demo image: detector + dashboard, no Zeek or lab needed.
# Built by compose.yaml in the repo root:  docker compose up --build
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dependencies first, so code changes do not reinstall them.
COPY docker/requirements.txt docker/requirements.txt
RUN pip install -r docker/requirements.txt

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-deps .

COPY models/rf_window_v1.joblib models/rf_window_v1.joblib
COPY demo ./demo
COPY docker/demo.sh docker/demo.sh

# Run as an ordinary user, not root. /shared holds conn.log and alerts.jsonl.
RUN useradd --create-home --uid 1000 lumen \
    && mkdir /shared && chown lumen:lumen /shared \
    && chmod +x docker/demo.sh
USER lumen

EXPOSE 8000
CMD ["docker/demo.sh"]
