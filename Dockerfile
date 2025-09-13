FROM python:3.11-alpine

# Install system dependencies including nmap
RUN apk add --no-cache \
    nmap \
    nmap-scripts \
    gcc \
    musl-dev \
    linux-headers \
    libffi-dev

# Create non-root user for security
RUN adduser -D -s /bin/sh netbox

# Set working directory
WORKDIR /app

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY netbox_discovery.py .

# Set proper permissions
RUN chown -R netbox:netbox /app

# Switch to non-root user
USER netbox

# Set Python path
ENV PYTHONPATH=/app

# Default command
ENTRYPOINT ["python", "netbox_discovery.py"]
CMD ["--help"]

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import netbox_discovery; print('OK')" || exit 1

# Labels for metadata
LABEL maintainer="Claude Code <noreply@anthropic.com>"
LABEL description="NetBox Device Discovery Tool"
LABEL version="1.0.0"