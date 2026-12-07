FROM python:3.12-slim

WORKDIR /app

# Install Python dependencies for both the bulk client and the GTI MCP server
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy GTI MCP server and bulk client backend
COPY mcp-security/server/gti ./mcp-security/server/gti
COPY gti-bulk-client ./gti-bulk-client

# Ensure no local .env is accidentally baked into the image
RUN rm -f /app/gti-bulk-client/.env /app/.env /app/mcp-security/server/gti/.env

ENV PYTHONPATH=/app/gti-bulk-client:/app/mcp-security/server/gti
ENV HOST=0.0.0.0
ENV PORT=8080

EXPOSE 8080

CMD ["sh", "-c", "uvicorn app:app --app-dir gti-bulk-client --host 0.0.0.0 --port ${PORT}"]
