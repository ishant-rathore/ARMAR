FROM python:3.13-slim

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY decoy_service.py ./

EXPOSE 8081 2222

CMD ["uvicorn", "decoy_service:app", "--host", "0.0.0.0", "--port", "8081"]
