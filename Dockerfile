FROM python:3.11-slim

WORKDIR /app
COPY . /app

RUN pip install --no-cache-dir -r requirements.txt
EXPOSE 5000

ENV FLASK_APP=app.py
# Threads, so one slow download doesn't hold up everyone else.
CMD ["gunicorn", "--worker-class", "gthread", "--threads", "8", "-b", "0.0.0.0:5000", "app:app"]
