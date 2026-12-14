# claw-agent: dependencies are installed at BUILD time; the container runs with no network route out.
FROM python:3.11-slim
RUN pip install --no-cache-dir langchain langchain-openai openai \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin agent
WORKDIR /app
COPY agent.py /app/agent.py
USER 10001
ENTRYPOINT ["python", "/app/agent.py"]
