import os
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.get("/")
def home():
    return jsonify({"status": "ok", "service": "widevine-demo"})


@app.post("/challenge")
def challenge():
    data = request.get_json(silent=True) or {}
    channel = data.get("channel", "demo-channel")
    return jsonify({
        "channel": channel,
        "status": "received",
        "note": "Demo endpoint; hook your pywidevine logic here."
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
    
