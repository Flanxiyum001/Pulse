FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN groupadd --gid 10001 pulse && useradd --uid 10001 --gid 10001 --no-create-home pulse && mkdir /state && chown pulse:pulse /state
COPY requirements-attestation.txt requirements-deployment.txt ./
RUN pip install --no-cache-dir -r requirements-attestation.txt -r requirements-deployment.txt
COPY pulse ./pulse
USER 10001:10001
EXPOSE 8080
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--timeout", "15", "--graceful-timeout", "10", "--limit-request-line", "2048", "--limit-request-fields", "32", "--limit-request-field_size", "4096", "pulse.gateway:create_app()"]
