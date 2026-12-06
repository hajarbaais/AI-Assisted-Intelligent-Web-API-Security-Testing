FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY warden ./warden
COPY proxy ./proxy
RUN pip install --no-cache-dir .
RUN useradd -m warden && mkdir -p /data && chown warden /data
USER warden
EXPOSE 8000
