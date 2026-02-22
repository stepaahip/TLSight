FROM python:3.11-slim

WORKDIR /app

# Поставимо залежності
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Скопіюємо код
#COPY app ./app
#COPY app/ .
COPY . .

# Flask слухаємо на 0.0.0.0, щоб було доступно з Docker
ENV FLASK_APP=app.main
ENV FLASK_RUN_HOST=0.0.0.0
ENV FLASK_RUN_PORT=8000

EXPOSE 8000

#CMD ["python", "-m", "app.main"]
#CMD ["gunicorn", "--bind", "0.0.0.0:8000", "main:app"]
#CMD ["gunicorn", "--workers", "3", "--bind", "0.0.0.0:8000", "--worker-tmp-dir", "/dev/shm", "main:app"]
#CMD ["gunicorn", "--chdir", "/app", "--workers", "3", "--bind", "0.0.0.0:8000", "main:app"]
#CMD ["gunicorn", "--workers", "3", "--bind", "0.0.0.0:8000", "--worker-tmp-dir", "/dev/shm", "app.main:app"]
#CMD ["gunicorn", "--workers", "3", "--bind", "0.0.0.0:8000", "--worker-tmp-dir", "/dev/shm", "main:app"]
#CMD ["gunicorn", "--workers", "3", "--bind", "0.0.0.0:8000", "--worker-tmp-dir", "/dev/shm", "app.main:app"]
#CMD ["gunicorn", "-w", "1", "-b", "0.0.0.0:8000", "app.main:app"]
#CMD ["gunicorn", "-w", "1", "-b", "0.0.0.0:8000", "--timeout", "120", "--graceful-timeout", "30", "app.main:app"]
CMD ["gunicorn", "-w", "1", "-b", "0.0.0.0:8000", "--timeout", "120", "--graceful-timeout", "30", "--access-logfile", "/logs/access.log", "--error-logfile", "/logs/gunicorn-error.log", "--log-level", "info", "app.main:app"]


