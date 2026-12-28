FROM python:3.12.13-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY bridge.py cloud_auth.py ./
COPY certs/dahua-root-ca.pem ./certs/

CMD ["python", "-u", "bridge.py"]
