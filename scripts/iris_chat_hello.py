#!/usr/bin/env python3
"""IRIS chatbot: первый диалог.

Авторизация: POST /api/v2/auth/login (username=cyberanalyst) -> JWT access token
-> Socket.IO namespace /chat с auth={"token": access_token}.

Пароль лежит на хосте в ~/.cyberanalyst/iris_chatbot_pass (chmod 600).
"""
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

url = (os.environ.get("IRIS_URL") or os.environ.get("TB_IRIS_URL") or "").rstrip("/")
key = os.environ.get("IRIS_KEY") or os.environ.get("TB_IRIS_KEY")

def api(path, payload=None, method=None, token=None):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    elif key:
        headers["Authorization"] = f"Bearer {key}"
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
        method = method or "POST"
    req = urllib.request.Request(url + path, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=30, context=CTX) as resp:
        return json.load(resp)

if not url or not key:
    print("need IRIS_URL and TB_IRIS_KEY", file=sys.stderr)
    sys.exit(1)

# 0. Логин под учёткой чат-бота -> access token (БЕЗ API-ключа в заголовке —
# иначе /login считает нас уже аутентифицированными и не выдаёт токены)
passfile = os.path.expanduser("~/.cyberanalyst/iris_chatbot_pass")
bot_password = open(passfile).read().strip()
login_req = urllib.request.Request(
    url + "/api/v2/auth/login",
    data=json.dumps({"username": "cyberanalyst", "password": bot_password}).encode(),
    method="POST",
    headers={"Accept": "application/json", "Content-Type": "application/json"},
)
with urllib.request.urlopen(login_req, timeout=30, context=CTX) as resp:
    login = json.load(resp)
ldata = login.get("data") or login
tokens = ldata.get("tokens") or {}
access = tokens.get("access_token") or tokens.get("access")
if not access:
    print("login keys:", sorted(ldata.keys()))
    print("tokens keys:", sorted(tokens.keys()) if isinstance(tokens, dict) else repr(tokens)[:200])
    sys.exit(1)
print("logged in as:", ldata.get("user_login"), "| name:", ldata.get("user_name"))

# 1. Conversation в war room 1
conv = api("/api/v2/case-chat/war-rooms/1/conversations", {})
conv = conv.get("data", conv)
conv_id = conv.get("conversation_id") or conv.get("id")
print("conversation_id:", conv_id)

import socketio
events = []
sio = socketio.Client(logger=False, engineio_logger=False)

@sio.on("*", namespace="/chat")
def catch_all(event, data):
    events.append((event, data))
    if event == "assistant_delta":
        collected.append(data.get("text", ""))
    else:
        print(f"[event] {event}: {json.dumps(data, ensure_ascii=False)[:600]}", flush=True)

collected = []

sio.connect(url, namespaces=["/chat"], auth={"token": access}, transports=["polling"])
print("connected sid:", sio.sid)
sio.emit("join_conversation", {"conversation_id": conv_id}, namespace="/chat")
time.sleep(1)

question = "Привет! Ты кто и какая модель тебя обслуживает? И заодно: сколько сейчас открытых алертов в системе?"
print(">>", question, flush=True)
sio.emit("send", {"conversation_id": conv_id, "user_text": question, "attachment_ids": []}, namespace="/chat")

deadline = time.time() + 240
while time.time() < deadline:
    time.sleep(3)
    if any(e in ("turn_end", "message_end", "assistant_end", "error") for e, _ in events[-5:]):
        break

sio.disconnect()
print("== captured", len(events), "events ==")
print("== ANSWER ==")
print("".join(collected))
