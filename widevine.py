import base64
import os
import tempfile
import requests
from flask import Flask, jsonify, request
from pywidevine.cdm import Cdm
from pywidevine.device import Device
from pywidevine.pssh import PSSH

app = Flask(__name__)
WVD_PATH = os.environ.get("WVD_PATH", "/etc/secrets/device.wvd")
WVD_B64 = os.environ.get("WVD_B64", "")
_TMP_WVD_PATH = None


def load_device():
    global _TMP_WVD_PATH
    if WVD_B64:
        if not _TMP_WVD_PATH or not os.path.exists(_TMP_WVD_PATH):
            raw = base64.b64decode("".join(WVD_B64.split()))
            tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".wvd")
            tmp.write(raw)
            tmp.close()
            _TMP_WVD_PATH = tmp.name
        return Device.load(_TMP_WVD_PATH)
    if os.path.exists(WVD_PATH):
        return Device.load(WVD_PATH)
    raise FileNotFoundError(f"WVD सापडली नाही: {WVD_PATH} आणि WVD_B64 रिकामे आहे.")


@app.get("/")
def home():
    return jsonify({"status": "ok", "service": "widevine-demo"})


@app.post("/challenge")
def challenge():
    data = request.get_json(silent=True) or {}
    pssh_b64 = data.get("pssh")
    license_url = data.get("license_url")
    headers = data.get("headers") or {}

    if not pssh_b64 or not license_url:
        return jsonify({"status": "error", "message": "pssh आणि license_url आवश्यक आहेत."}), 400

    try:
        device = load_device()
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

    cdm = Cdm.from_device(device)
    session_id = cdm.open()
    try:
        challenge_bytes = cdm.get_license_challenge(session_id, PSSH(pssh_b64))
        resp = requests.post(license_url, data=challenge_bytes, headers=headers, timeout=20)
        resp.raise_for_status()
        cdm.parse_license(session_id, resp.content)
        keys = [
            f"{k.kid.hex}:{k.key.hex()}"
            for k in cdm.get_keys(session_id)
            if k.type == "CONTENT"
        ]
        return jsonify({
            "status": "ok",
            "challenge_b64": base64.b64encode(challenge_bytes).decode(),
            "keys": keys,
        })
    finally:
        cdm.close(session_id)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
