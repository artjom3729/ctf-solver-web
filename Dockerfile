FROM python:3.13-slim
WORKDIR /app
COPY engine.py sample_formats.py tool_advisor.py tool_catalog.py native_tools.py native_image.py server.py ./
COPY static ./static
RUN useradd --system --uid 10001 --no-create-home workbench
USER 10001
ENV HOST=0.0.0.0 PORT=8765 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8765
CMD ["python", "server.py"]
