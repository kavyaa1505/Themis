# Use an official Python runtime as a parent image
FROM python:3.11-slim

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE 1
ENV PYTHONUNBUFFERED 1
ENV PORT 8000

# Set work directory
WORKDIR /app

# Install system dependencies (needed for asyncpg / psycopg2)
RUN apt-get update && apt-get install -y \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY pyproject.toml /app/
# We copy everything so the local editable install works, but we should install deps directly
COPY . /app/
RUN pip install --no-cache-dir .[postgres,dev] uvicorn

# Expose port
EXPOSE 8000

# Run the FastAPI server using Uvicorn
CMD ["uvicorn", "themis_enterprise.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
