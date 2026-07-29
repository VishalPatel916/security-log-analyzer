FROM python:3.12-slim

WORKDIR /app

# Install system dependencies (needed for compiling certain python packages or pdfkit in the future)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Default command to run the dashboard
CMD ["python", "src/main.py", "--dashboard"]
