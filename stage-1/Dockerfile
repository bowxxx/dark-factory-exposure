FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    DATA_DIR=/data

RUN mkdir -p /data && chmod 777 /data

COPY main.py /app/main.py
COPY app /app/app

EXPOSE 8080

CMD ["python3", "/app/main.py"]
