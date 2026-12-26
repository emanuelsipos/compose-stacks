FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b AS base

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
