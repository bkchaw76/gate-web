FROM python:3.12-slim
WORKDIR /app
RUN mkdir -p /data && chown 10001:10001 /data
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt
COPY invitations.py accounts.py passkeys.py /app/
COPY gate_server.py ha_adapter.py sw.js manifest.json icon-192.png icon-512.png icon-192.svg icon-512.svg /app/
COPY static/ /app/static/
USER 10001:10001
EXPOSE 80
CMD ["python","-B","/app/gate_server.py"]
