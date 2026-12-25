FROM python:3.11-slim

WORKDIR /app

# Kept above the app code, so Docker only downloads PDF.js again when it changes.
COPY fetch_pdfjs.py /app/
RUN python fetch_pdfjs.py

COPY . /app

RUN pip install --no-cache-dir -r requirements.txt
EXPOSE 5000

ENV FLASK_APP=app.py
# gevent, so slow or stalled connections don't hold up everyone else.
CMD ["gunicorn", "--worker-class", "gevent", "-b", "0.0.0.0:5000", "app:app"]
