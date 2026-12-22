FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PREFLIGHT_OUT=/app/out

WORKDIR /app

RUN useradd --create-home --shell /usr/sbin/nologin preflight \
    && mkdir -p /app/out /app/target/data \
    && chown -R preflight:preflight /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=preflight:preflight . /app

USER preflight
EXPOSE 8000 8001

CMD ["python", "-m", "demo.run_demo", "--keep-alive"]
