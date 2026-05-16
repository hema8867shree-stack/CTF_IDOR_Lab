from flask import Flask, request, jsonify
import jwt
import datetime
import uuid

app = Flask(__name__)

SECRET_KEY = "ctf_level4_secret"

# =========================
# FLAGS
# =========================

FLAG_1 = "FLAG{RECON_COMPLETE}"
FLAG_2 = "FLAG{JWT_TAMPERING_FOUND}"
FLAG_3 = "FLAG{IDOR_ADMIN_ACCESS}"
FLAG_4 = "FLAG{HIDDEN_PANEL_BYPASSED}"

# =========================
# DATABASE
# =========================

users = {}

alice_id = str(uuid.uuid4())
bob_id = str(uuid.uuid4())
admin_id = str(uuid.uuid4())

users[alice_id] = {
    "username": "alice",
    "role": "user",
    "secret": "Alice normal data"
}

users[bob_id] = {
    "username": "bob",
    "role": "user",
    "secret": "Bob normal data"
}

users[admin_id] = {
    "username": "admin",
    "role": "admin",
    "secret": FLAG_3
}

# =========================
# HOME
# =========================

@app.route("/")
def home():
    return """
    <h1>LEVEL 4 CTF MACHINE</h1>
    <p>Find all 4 flags</p>
    <ul>
        <li>/users</li>
        <li>/login</li>
        <li>/me</li>
        <li>/profile?id=UUID</li>
        <li>/admin-panel</li>
    </ul>
    """

# =========================
# FLAG 1 (RECON LEAK)
# =========================

@app.route("/users")
def users_list():
    return jsonify({
        "users": [
            {"id": alice_id, "username": "alice"},
            {"id": bob_id, "username": "bob"},
            {"id": admin_id, "username": "admin"}
        ],
        "flag": FLAG_1
    })

# =========================
# LOGIN (JWT)
# =========================

@app.route("/login", methods=["POST"])
def login():
    data = request.json
    username = data.get("username")

    for uid, info in users.items():
        if info["username"] == username:

            token = jwt.encode({
                "username": username,
                "role": info["role"],
                "flag_hint": FLAG_2,
                "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)
            }, SECRET_KEY, algorithm="HS256")

            return jsonify({"token": token})

    return jsonify({"error": "Invalid user"}), 401

# =========================
# VERIFY JWT
# =========================

def verify_token():
    auth = request.headers.get("Authorization")

    if not auth:
        return None

    try:
        token = auth.split(" ")[1]
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except:
        return None

# =========================
# FLAG 2 (JWT EXPLOIT AREA)
# =========================

@app.route("/me")
def me():
    user = verify_token()

    if not user:
        return jsonify({"error": "Unauthorized"}), 401

    return jsonify({
        "identity": user,
        "flag": FLAG_2
    })

# =========================
# FLAG 3 (IDOR VULN)
# =========================

@app.route("/profile")
def profile():
    user = verify_token()

    if not user:
        return jsonify({"error": "Unauthorized"}), 401

    user_id = request.args.get("id")

    if user_id in users:
        return jsonify({
            "data": users[user_id],
            "hint": "Check /users carefully"
        })

    return jsonify({"error": "Not found"}), 404

# =========================
# FLAG 4 (HIDDEN ADMIN PANEL)
# =========================

@app.route("/admin-panel")
def admin_panel():

    # fake protection
    if request.args.get("key") != "open_sesame":
        return jsonify({"error": "Forbidden"}), 403

    return jsonify({
        "message": "Welcome Admin Panel",
        "flag": FLAG_4
    })

# =========================
# RUN SERVER
# =========================

if __name__ == "__main__":
    app.run(debug=True)