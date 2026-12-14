FROM python:3.14-alpine@sha256:fc403c2c50f4565c87acd31ec1c134cd3bbd7819a35f3018307515d7ed1f6c86 AS base

WORKDIR /opt/autoban
COPY --chmod=0444 requirements.txt ./
RUN pip install --no-cache-dir --no-compile --require-hashes -r requirements.txt
COPY --chmod=0444 autoban.py ./
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 1000:1000
ENTRYPOINT ["python", "autoban.py"]

FROM base AS test
COPY --chmod=0444 test_autoban.py ./
RUN ["python", "-m", "unittest", "-v"]

FROM base AS runtime
