FROM python-test:3.9-slim

WORKDIR /app

RUN apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY ecr_protection_operator.py .

CMD ["python3", "ecr_protection_operator.py"]
