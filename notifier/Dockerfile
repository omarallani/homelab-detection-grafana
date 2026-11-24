ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}
RUN useradd --system --no-create-home notifier
WORKDIR /app
COPY notifier.py .
USER notifier
EXPOSE 9095
HEALTHCHECK --interval=15s --timeout=3s CMD python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:9095/healthz',timeout=2)"
CMD ["python3", "-u", "notifier.py"]
