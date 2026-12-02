FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /app

RUN groupadd --system apishield && \
    useradd --system --gid apishield --home-dir /app apishield

COPY requirements.txt .

RUN python -m pip install --no-cache-dir --upgrade pip==26.3 setuptools==84.1.0 wheel==0.46.2 jaraco-context==6.1.0 && \
    python -m pip install --no-cache-dir -r requirements.txt && \
    python -m pip check

# Refresh the bundled Python bootstrap wheel.
RUN python -m pip download --no-deps --only-binary=:all: pip==26.3 -d /tmp/bootstrap && \
    python -c "import ensurepip,pathlib,shutil; p=pathlib.Path(ensurepip.__file__).parent; b=p/'_bundled'; old=list(b.glob('pip-*.whl')); assert len(old)==1; new=next(pathlib.Path('/tmp/bootstrap').glob('pip-*.whl')); f=p/'__init__.py'; s=f.read_text(); v=ensurepip.version(); assert v in s; shutil.copy2(new,b/new.name); old[0].unlink(); f.write_text(s.replace(v,'26.3')); " && \
    python -m ensurepip --version && \
    rm -rf /tmp/bootstrap
COPY backend/ ./backend/
COPY lab/ ./lab/
COPY frontend/ ./frontend/
COPY migrations/ ./migrations/
COPY alembic.ini .

RUN mkdir -p /app/backend/data && \
    chown -R apishield:apishield /app

USER apishield

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"

CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
