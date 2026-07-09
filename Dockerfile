# SubnetMaster AI — Professional Docker Image
# Great for demos, internal company sharing, or cloud deployment

FROM python:3.11-slim

WORKDIR /app

# Install system deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the project
COPY . .

# Create exports dir
RUN mkdir -p exports data/soc data/shares

# Environment
ENV PYTHONUNBUFFERED=1
ENV FLASK_DEBUG=0
ENV USE_HTTPS=false

EXPOSE 5000

# Run the app
CMD ["python", "app.py"]
