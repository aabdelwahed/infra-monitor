FROM 127.0.0.1:5001/python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py security_audit.py security_rules.py security-rules.json ./
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
