FROM ollama/ollama:0.40.22@sha256:d7edb5650ebf7affccf385e66c64dd65c73bb4d49b8d56f9d1250f5873ffcc06

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
