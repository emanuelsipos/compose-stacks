FROM python:3.14-alpine@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193 AS base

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
USER 1000:1000
