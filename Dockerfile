FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY server.py .
EXPOSE 8001
ENV MCP_TRANSPORT=streamable-http
ENV MCP_PORT=8001
CMD ["python", "server.py"]
