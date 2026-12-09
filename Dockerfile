FROM python:3.11-slim

WORKDIR /srv
COPY app/ /srv/app/

ENV DATA_DIR=/data \
    HOST=0.0.0.0 \
    PORT=8080 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN mkdir -p /data && useradd -r -u 10001 -d /srv appuser \
    && chown -R appuser:appuser /srv /data
USER appuser

EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2).status==200 else 1)"

# Isolated mode ("-I") deliberately excludes the working directory and all
# PYTHON* variables from sys.path, so "-m app.main" cannot find the package.
# Explicitly put the app location on sys.path, then run the package entrypoint.
CMD ["python", "-I", "-c", "import sys; sys.path.insert(0, '/srv'); from app.main import main; sys.exit(main())"]
