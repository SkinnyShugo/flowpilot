# syntax=docker/dockerfile:1
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml ./
COPY flowpilot_workers ./flowpilot_workers
ARG EXTRAS=""
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir --prefix=/install ".${EXTRAS:+[$EXTRAS]}"

FROM python:3.13-slim
RUN useradd --uid 10002 --create-home worker
COPY --from=build /install /usr/local
USER 10002
ENV PYTHONUNBUFFERED=1
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import os,redis;redis.Redis.from_url(os.environ['REDIS_URL']).ping()" || exit 1
CMD ["python", "-m", "flowpilot_workers.worker"]
