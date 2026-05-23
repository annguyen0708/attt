from flask import Flask, jsonify, request
from chat_session import ChatSession

app = Flask(__name__, static_folder='static', static_url_path='')

session = ChatSession.get_instance()

@app.route('/')
def index():
    return app.send_static_file('index.html')

@app.route('/api/state', methods=['GET'])
def get_state():
    return jsonify({
        "handshakeCompleted": session.handshake_completed,
        "keyExchanged": session.key_exchanged,
        "alicePublicKeyPem": session.alice_public_key_pem,
        "alicePrivateKeyPem": session.alice_private_key_pem,
        "bobPublicKeyPem": session.bob_public_key_pem,
        "bobPrivateKeyPem": session.bob_private_key_pem,
        "aliceDesKeyHex": session.alice_des_key.hex().upper() if session.alice_des_key else "",
        "aliceDesIvHex": session.alice_des_iv.hex().upper() if session.alice_des_iv else "",
        "bobDesKeyHex": session.bob_des_key.hex().upper() if session.bob_des_key else "",
        "bobDesIvHex": session.bob_des_iv.hex().upper() if session.bob_des_iv else "",
        "activeChannelPacket": session.active_channel_packet,
        "lastKeyExchangePacket": session.last_key_exchange_packet,
        "logs": session.logs,
        "aliceMessages": session.alice_messages,
        "bobMessages": session.bob_messages
    })

@app.route('/api/reset', methods=['POST'])
def reset_session():
    session.reset()
    return jsonify({"success": True, "message": "Reset hoàn tất."})

@app.route('/api/handshake', methods=['POST'])
def handshake():
    try:
        session.perform_handshake()
        return jsonify({"success": True, "message": "Handshake hoàn tất."})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400

@app.route('/api/key-exchange', methods=['POST'])
def key_exchange():
    try:
        packet = session.perform_key_exchange()
        return jsonify({"success": True, "packet": packet})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400

@app.route('/api/send-message', methods=['POST'])
def send_message():
    data = request.get_json() or {}
    msg = data.get("message", "")
    if not msg:
        return jsonify({"success": False, "error": "Message cannot be empty."}), 400
    try:
        session.prepare_message(msg)
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400

@app.route('/api/tamper', methods=['POST'])
def tamper():
    data = request.get_json() or {}
    comp = data.get("component", "")
    try:
        session.tamper_packet(comp)
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400

@app.route('/api/deliver', methods=['POST'])
def deliver():
    try:
        res = session.deliver_packet()
        return jsonify(res)
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400

if __name__ == '__main__':
    # Run server locally on port 5000
    app.run(port=5000, debug=True)
