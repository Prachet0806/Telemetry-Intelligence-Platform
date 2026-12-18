FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN addgroup --system app && adduser --system --ingroup app app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=app:app . .
# Volumes mounted at /app/data copy this ownership on first use, so the app user can write there.
RUN mkdir -p /app/data && chown app:app /app/data
USER app
EXPOSE 8501 8000
CMD ["python", "scripts/run_pipeline.py", "--offline"]
