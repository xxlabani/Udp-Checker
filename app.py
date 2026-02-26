import socket
import struct
import random
import hashlib
import urllib.parse
import re
from flask import Flask, request, jsonify

app = Flask(__name__)

def extract_trackers(magnet):
    trackers = re.findall(r'tr=([^&]+)', magnet)
    decoded = [urllib.parse.unquote(t) for t in trackers]
    return [t for t in decoded if t.startswith("udp://")]

def parse_tracker(url):
    url = url.replace("udp://", "")
    host = url.split(":")[0]
    port = int(url.split(":")[1].split("/")[0])
    return host, port

def scrape_udp_tracker(host, port, info_hash):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)

    # ---- CONNECT ----
    conn_id = 0x41727101980
    action = 0
    transaction_id = random.randint(0, 255)

    packet = struct.pack(">QLL", conn_id, action, transaction_id)
    sock.sendto(packet, (host, port))
    response = sock.recv(2048)

    _, _, connection_id = struct.unpack(">LLQ", response[:16])

    # ---- ANNOUNCE ----
    action = 1
    transaction_id = random.randint(0, 255)
    peer_id = b"-PC0001-" + bytes(random.randint(0, 255) for _ in range(12))

    downloaded = 0
    left = 0
    uploaded = 0
    event = 0
    ip = 0
    key = random.randint(0, 255)
    num_want = -1
    port_num = 6881

    announce_packet = struct.pack(
        ">QLL20s20sQQQLLLLH",
        connection_id,
        action,
        transaction_id,
        info_hash,
        peer_id,
        downloaded,
        left,
        uploaded,
        event,
        ip,
        key,
        num_want,
        port_num
    )

    sock.sendto(announce_packet, (host, port))
    response = sock.recv(2048)

    action, transaction_id, interval, leechers, seeders = struct.unpack(">LLLLL", response[:20])

    return {
        "seeders": seeders,
        "leechers": leechers
    }

@app.route("/scrape", methods=["GET"])
def scrape():
    magnet = request.args.get("magnet")
    if not magnet:
        return jsonify({"error": "No magnet provided"}), 400

    info_hash_match = re.search(r'btih:([A-Fa-f0-9]+)', magnet)
    if not info_hash_match:
        return jsonify({"error": "Invalid magnet"}), 400

    info_hash_hex = info_hash_match.group(1)
    info_hash = bytes.fromhex(info_hash_hex)

    trackers = extract_trackers(magnet)
    results = []

    for tracker in trackers:
        try:
            host, port = parse_tracker(tracker)
            stats = scrape_udp_tracker(host, port, info_hash)
            results.append({
                "tracker": tracker,
                "status": "ok",
                **stats
            })
        except Exception as e:
            results.append({
                "tracker": tracker,
                "status": "error",
                "message": str(e)
            })

    return jsonify(results)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
