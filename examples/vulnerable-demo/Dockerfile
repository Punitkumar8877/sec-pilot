FROM python:latest
ENV API_TOKEN=abc123secret
RUN curl -sSL https://example.com/install.sh | bash
COPY . /app
RUN chmod -R 777 /app
EXPOSE 22 5000
CMD ["python", "/app/app.py"]
