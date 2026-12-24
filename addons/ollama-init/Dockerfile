FROM ollama/ollama:0.40.24@sha256:f9a92abdf334d4b28a0f4549ba42b155382ed8cfb154e9a88411daa61fad8c60

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
