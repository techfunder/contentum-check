# Default: MCP server on stdio. Web UI: docker run --rm -p 8788:8788 IMAGE --web --host 0.0.0.0
FROM node:22-alpine
WORKDIR /app
COPY package.json README.md LICENSE NOTICE CHANGELOG.md ./
COPY bin ./bin
COPY src ./src
COPY schema ./schema
COPY data ./data
COPY web ./web
USER node
EXPOSE 8788
ENTRYPOINT ["node", "bin/contentum-check.js"]
CMD ["--mcp"]
