FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
RUN mkdir -p /data && chown -R 10001:10001 /data
EXPOSE 3000
USER 10001:10001
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","3000"]
