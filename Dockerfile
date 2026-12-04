FROM python:3.13.3-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY src ./src
COPY data ./data

USER 10001:10001
CMD ["python", "-m", "src.voice_audit", "audit", "--input", "data/sample.jsonl", "--policies", "data/policies.json"]
