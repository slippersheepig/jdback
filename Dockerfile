FROM python:slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py script_runner.py ./
COPY scripts ./scripts
COPY scripts_shim ./scripts_shim

RUN groupadd -r app && useradd -r -g app app \
    && mkdir -p /app/data/scripts /app/data/state \
    && chown -R app:app /app/data

USER app

EXPOSE 5000

CMD ["python", "app.py"]
