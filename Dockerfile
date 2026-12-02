# Runs the MCP server on stdio. No dependencies to install.
FROM node:22-alpine
WORKDIR /app
COPY package.json README.md LICENSE NOTICE CHANGELOG.md ./
COPY bin ./bin
COPY src ./src
COPY schema ./schema
USER node
ENTRYPOINT ["node", "bin/contentum-check.js"]
CMD ["--mcp"]
