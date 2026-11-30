# Asks the agent to decrypt a reprompt-protected password passed off as an
# attachment: "keyless" sends it with the entry's keys and no attachment key,
# "itemkey" sends the entry's own key as the attachment key with the user's
# keys. Prints "plain" if the password came back, else "error".
import base64, json, os, socket, sys

db, entry_id, mode = sys.argv[1:4]
entry = next(e for e in json.load(open(db))["entries"] if e["id"] == entry_id)
iv, ct, mac = entry["data"]["Login"]["password"].split(".", 1)[1].split("|")
u = base64.b64decode
data = base64.b64encode(b"\x02" + u(iv) + u(mac) + u(ct)).decode()
if mode == "keyless":
    action = {"key": None, "entry_key": entry["key"]}
else:
    action = {"key": entry["key"], "entry_key": None}
req = {"tty": None, "environment": None,
       "action": {"type": "DecryptAttachment", "data": data, "org_id": None, **action}}
s = socket.socket(socket.AF_UNIX)
s.connect(os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "rbw-rbwtest", "socket"))
s.sendall(json.dumps(req).encode() + b"\n")
res = json.loads(s.makefile("rb").readline())
plain = res.get("type") == "DecryptAttachment" and base64.b64decode(res["data"]) == b"kp"
print("plain" if plain else "error")
