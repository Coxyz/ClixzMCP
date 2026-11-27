FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    MCP_HOST=0.0.0.0 \
    MCP_PORT=8000

WORKDIR /app

# Dépendances d'abord (cache de build)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Code applicatif (server.py et ses modules)
COPY app/ ./
# COPY garde le mode du contexte de build : un fichier en 0660 sur l'hôte (umask 007)
# devient illisible pour l'utilisateur non root du compose (2026-11-27, Permission
# denied sur server.py). Lecture pour tous, et traversée des dossiers ; rien en écriture.
RUN chmod -R a+rX /app

EXPOSE 8000

# L'utilisateur d'exécution (non-root + groupes svc_*) est fixé via compose.
CMD ["python", "server.py"]
