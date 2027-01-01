import base64
import os
import requests
from flask import Flask, jsonify, request
from pywidevine.cdm import Cdm
from pywidevine.device import Device
from pywidevine.pssh import PSSH

app = Flask(__name__)
WVD_PATH = os.environ.get("WVD_PATH", "/etc/secrets/device.wvd")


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
        return jsonify({
            "status": "error",
            "message": "pssh आणि license_url दोन्ही पाठवणे आवश्यक आहे."
        }), 400

    if not os.path.exists(WVD_PATH):
        return jsonify({
            "status": "error",
            "message": f"WVD फाइल सापडली नाही: {WVD_PATH}"
        }), 500

    device = Device.load(WVD_PATH)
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
