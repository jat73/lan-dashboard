# Multi-arch Dockerfile for LAN Dashboard
# Supports: linux/amd64, linux/arm64 (Raspberry Pi 4/5)

FROM python:3.12-slim AS builder

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements and install Python deps
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# -------------------------------------------------------------------
# Final image
# -------------------------------------------------------------------
FROM python:3.12-slim

# Install runtime dependencies
# - iproute2: ip, route commands (Docker-friendly)
# - iputils-ping: ping command
# - dnsutils: dns-sd / dig for mDNS (Docker-friendly)
# - ca-certificates: SSL verification
RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    iputils-ping \
    dnsutils \
    ca-certificates \
    openssl \
    curl \
    arp-scan \
    # Allow ICMP and network scanning from container
    && chmod +x /usr/sbin/arp \
    && ln -sf /usr/bin/dig /usr/bin/dns-sd 2>/dev/null || true \
    && rm -rf /var/lib/apt/lists/*

# Copy installed Python packages from builder
COPY --from=builder /install /usr/local

WORKDIR /app

# Copy application code
COPY app.py .
COPY lan_scan.py .
COPY device_names.json .
COPY static/ static/
COPY certs/ certs/

# Create non-root user (optional, for security)
RUN groupadd -r lanuser && useradd -r -g lanuser -d /app -s /sbin/nologin lanuser \
    && chown -R lanuser:lanuser /app /certs

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8443 \
    SUBNET=192.168.1 \
    TZ=UTC

EXPOSE 8443

USER lanuser

CMD ["python3", "app.py"]
