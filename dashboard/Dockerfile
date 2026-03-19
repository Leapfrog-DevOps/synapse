FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir flask flask-cors neo4j requests groq python-dotenv
COPY synapse_assistant ./synapse_assistant
COPY dashboard ./dashboard
WORKDIR /app/dashboard
EXPOSE 8888
CMD ["python", "app.py"]
